import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer } from 'node:https'
import type { AddressInfo, Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { vi } from 'vitest'
import { rewriteSuggestions } from '../../src/cli/rewrite.js'
import type { Adapter, PreparedCall } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { ProtectedResults, type ResultScope } from '../../src/server/protected-results.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner } from '../../src/server/runner/runner.js'
import { toolPaths } from '../../src/server/config.js'
import { discoveryHelpCorrections } from '../../src/shared/discovery-help.js'
import type { ToolName } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import type { TransferScope } from '../../src/shared/api.js'
import { createTestCertificates } from '../fake-service/certificates.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'
import { restrictEveryTool } from '../fixtures/tool-settings.js'

// Runs a pinned tool's real executable through Artium's run path against a loopback vendor fake.
// To record the earlier version, run the parity test in a checkout of the earlier pin with ARTIUM_PARITY_RECORD_PACKAGE set to its installed package directory.
// Both versions cannot be installed together, so the re-pinned package is compared with that recording.

export type VendorRequest = { method: string, path: string, body: string }
export type Vendor = (request: VendorRequest, response: ServerResponse) => void
export type Access = { settings: Record<string, unknown>, credential?: Record<string, unknown>, roleWrites?: boolean, readOnlyCredential?: boolean, rawApi?: 'off' | 'read' | 'read-writes', rawRoutes?: { get: string[], write: string[] }, roleRawApi?: boolean,
  /** "Restrict commands" off, so the vendor decides in place of the stored Safety limits. */
  unrestricted?: boolean,
  /** Runs the steps with a delegated token of this scope in place of the full session. */
  delegated?: { scope: Record<string, unknown>, readOnly: boolean } }
export type Step = { args: string[] | ((previousStdout: string[]) => string[]), files?: Record<string, string>, artifact?: { operation: string, selector: string } }
/** `audit` also observes what the last audit row says about how each call ended. A test can keep its own list of audit events there instead. */
export type ParityCase = { name: string, access: Access, steps: Step[], audit?: boolean }
export type AuditEnd = { event: string, outcome: string, error_code: string | null, exit_code: number | null }
/** `handed` holds, per tool process, the tool's environment variables and the settings files Artium wrote for the call. */
export type Handover = { environment: Record<string, string>, files: Record<string, unknown> }
/**
 * `results` holds the protected results the call stored for the caller to collect, when it stored any.
 * When the harness observes them, `journal` holds the tool's write journals of the call and `audited` the outcome and error code Artium's audit record keeps of the run.
 */
export type Observation = ({ outcome: 'ran', exitCode: number, stdout: string, stderr: string, requests: VendorRequest[], handed: Handover[], results?: string[], journal?: string[], audited?: string } | { outcome: 'refused', code: string, requests: VendorRequest[], audited?: string }) & { audit?: AuditEnd | string[] }
export type Recording = { tool: string, version: string, credentialSchema: Record<string, unknown>, cases: Record<string, Observation[]> }

const fixedEnvironment = (tool: ToolName) => `ARTIUM_TEST_${tool.replace(/-axi$/, '').toUpperCase()}_ORIGIN`

function packageRoot(tool: ToolName): string {
  return process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), `tools/node_modules/@knowttl/${tool}`)
}

const recordingPath = (tool: ToolName) => join(process.cwd(), `test/pin-parity/${tool}.recorded.json`)
const recordingRequested = () => process.env.ARTIUM_PARITY_RECORD_PACKAGE !== undefined
const packageFile = (tool: ToolName, path: string) => JSON.parse(readFileSync(join(packageRoot(tool), path), 'utf8')) as Record<string, unknown>

/** Reads a recorded file. Artium corrects some sentences of the generated help since the recordings were made, so they are corrected here too. */
const readRecorded = <T>(tool: ToolName, path: string): T => JSON.parse(readFileSync(path, 'utf8'), (_, value: unknown) => typeof value !== 'string' ? value
  : (discoveryHelpCorrections[tool as keyof typeof discoveryHelpCorrections] ?? []).reduce((text, [generated, hosted]) => text.replaceAll(generated, hosted), value)) as T

/** The earlier recording and the pinned version to compare with it, or undefined while recording. */
export function earlierRecording(tool: ToolName): { recording: Recording, version: string } | undefined {
  if (recordingRequested()) return undefined
  return { recording: readRecorded<Recording>(tool, recordingPath(tool)), version: packageFile(tool, 'package.json').version as string }
}

/** Writes the observations of the package under ARTIUM_PARITY_RECORD_PACKAGE, and reports whether it did. */
export function record(tool: ToolName, observed: Record<string, Observation[]>, schema = 'axi-credential.schema.json'): boolean {
  if (!recordingRequested()) return false
  writeFileSync(recordingPath(tool), JSON.stringify({ tool, version: packageFile(tool, 'package.json').version, credentialSchema: packageFile(tool, schema), cases: observed }, null, 2) + '\n')
  return true
}

const withoutBreaks = (pem: string) => pem.replace(/\\n|\s/g, '')
/** Masks values that change between runs, such as audit IDs, digests, timestamps and private directories. A real certificate (its text starts with MI) of the case's own credential keeps a fingerprint. */
function stable(text: string, directory: string, credential: string): string {
  return text.replace(/-----BEGIN CERTIFICATE-----((?:\\n|\s)*MI.+?)-----END CERTIFICATE-----(?:\\n|\s)*/gs, (_, pem: string) => withoutBreaks(credential).includes(withoutBreaks(pem))
    ? `<own certificate ${createHash('sha256').update(withoutBreaks(pem)).digest('hex').slice(0, 8)}>` : '<certificate>').replace(/(?:<certificate>)+/g, '<certificates>').replaceAll(directory, '<dir>').replace(/artium-call-\w+/g, 'artium-call-<id>').replace(/\brun-[A-Za-z0-9]{6}\b/g, 'run-<id>')
    .replace(/\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z\b/g, '<time>')
    .replace(/\b(?!11111111-1111-4111-8111-)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g, '<uuid>')
    .replace(/\b[0-9a-f]{16,}\b/g, '<hex>')
    .replace(/\b[A-Za-z0-9_-]{43}\b/g, '<digest>')
}

export async function parityHarness(options: {
  tool: ToolName, adapter: (source: EmbeddedSecretSource, writeLog: string) => Adapter<unknown>, credential: Record<string, unknown> | ((origin: string, port: number) => Record<string, unknown>),
  bin: string, transport?: string, vendor?: (request: VendorRequest, response: ServerResponse, origin: string) => void, configEnvironment?: string,
  /** Serves a vendor that does not speak HTTP, such as LDAP, in place of `vendor`. Always listens on an ephemeral port. */
  listen?: (certificate: { key: Buffer, cert: Buffer }, record: (request: VendorRequest) => void, origin: () => string) => Server,
  /** Replaces the ephemeral localhost port in recorded outputs so comparisons against earlier recordings stay deterministic. */
  recordedPort?: number | '<port>',
  /** Module files to put next to the started script, for a tool whose module Artium loads from there. The preloads then run inside a script of their own. */
  beside?: Record<string, string>, journal?: boolean, audited?: boolean,
}) {
  const directory = mkdtempSync(join(tmpdir(), 'artium-pin-parity-'))
  createTestCertificates(directory, ['localhost'])
  const requests: VendorRequest[] = []
  const certificate = { key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) }
  let origin = ''
  const server = options.listen ? options.listen(certificate, request => requests.push(request), () => origin) : createServer(certificate, (req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      const request = { method: req.method ?? '', path: req.url ?? '', body }
      requests.push(request)
      res.setHeader('content-type', 'application/json; charset=utf-8')
      options.vendor!(request, res, origin)
    })
  })
  await new Promise<void>((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  origin = `https://localhost:${port}`
  const baseCredential = typeof options.credential === 'function' ? options.credential(origin, port) : options.credential
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(directory, 'artium.db'), provider), store = createCredentialStore(db, provider)
  // The recording was made with the stored Safety limits applying.
  restrictEveryTool(db)
  await seedToolUser(db)
  db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(options.tool)
  store.replaceCredential(options.tool, baseCredential, 0, 'synthetic-development-user', Date.now())
  const source = new EmbeddedSecretSource(store), resolver = new SharedIdentityResolver(store, db), audit = new Audit(db, Date.now, () => {})
  writeFileSync(join(directory, 'trusted.crt'), readFileSync(join(directory, 'ca.crt')))
  const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'trusted.crt') }))
  const ownToken = issueTestAccessToken(db, 'synthetic-development-user')
  let token = ownToken
  const adapter = options.adapter(source, join(directory, 'writes.log'))
  const executable = join(packageRoot(options.tool), options.bin)
  const handoverLog = join(directory, 'handover.jsonl'), journals = join(directory, 'writes.log.runs')
  // An adapter that starts the tool with Node itself already names the tool's script in its arguments, so only the preloads go in front.
  const ownScript = toolPaths[options.tool as keyof typeof toolPaths]
  const preload = options.transport ? ['--import', join(process.cwd(), options.transport)] : []
  const launcher = join(directory, 'launcher', 'launcher.mjs')
  if (options.beside) {
    mkdirSync(join(directory, 'launcher'))
    for (const [name, content] of Object.entries(options.beside)) writeFileSync(join(directory, 'launcher', name), content)
    writeFileSync(launcher, `${['test/pin-parity/handover.mjs', ...options.transport ? [options.transport] : []].map(p => `await import(${JSON.stringify(pathToFileURL(join(process.cwd(), p)).href)})`).join('\n')}
process.argv[1] = ${JSON.stringify(executable)}
await import(${JSON.stringify(pathToFileURL(executable).href)})
`)
  }
  const relocate = (call: PreparedCall): PreparedCall => {
    const node = call.executable === process.execPath, script = node ? call.args.map(a => a === ownScript ? executable : a) : [executable, ...call.args]
    const started = options.beside ? { args: script.map(a => a === executable ? launcher : a), fileArguments: call.fileArguments } : undefined
    return { ...call, executable: process.execPath,
    args: ['--import', join(process.cwd(), 'test/pin-parity/handover.mjs'), ...preload, ...script], fileArguments: call.fileArguments?.map(i => i + preload.length + (node ? 2 : 3)), ...started,
    environment: { ...call.environment, [fixedEnvironment(options.tool)]: origin, ARTIUM_PARITY_HANDOVER: handoverLog, ARTIUM_PARITY_PREFIX: `${options.tool.toUpperCase().replaceAll('-', '_')}_`,
      ...options.configEnvironment ? { ARTIUM_PARITY_CONFIG_ENVIRONMENT: options.configEnvironment } : {} } }
  }
  const basePrepare = adapter.prepare.bind(adapter)
  vi.spyOn(adapter, 'prepare').mockImplementation(async (...args) => relocate(await basePrepare(...args)))
  let sequence = 0
  const committed: string[] = []
  class RecordingResults extends ProtectedResults {
    override reserve(scope: ResultScope) {
      const reservation = super.reserve(scope)
      return { ...reservation, commit: (bytes: Buffer) => { committed.push(bytes.toString('utf8')); return reservation.commit(bytes) } }
    }
  }
  const protectedResults = new RecordingResults()

  let storedCredential = JSON.stringify(baseCredential)
  const portPattern = options.recordedPort === undefined ? undefined : new RegExp(`(?<=localhost:)${port}(?!\\d)`, 'gi')
  // A write journal also holds credential revisions and times in milliseconds.
  const settled = (text: string) => {
    const masked = stable(text, directory, storedCredential)
    const ported = portPattern ? masked.replace(portPattern, String(options.recordedPort)) : masked
    return options.journal ? ported.replace(/\b1[789]\d{11}\b/g, '<milliseconds>').replace(/<uuid>:\d+/g, '<uuid>:<revision>') : ported
  }
  const configure = (access: Access) => {
    const credential = JSON.stringify({ ...baseCredential, ...access.credential })
    if (credential !== storedCredential) {
      store.replaceCredential(options.tool, JSON.parse(credential) as Record<string, unknown>, reference().revision, 'synthetic-development-user', Date.now())
      storedCredential = credential
    }
    db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = ? WHERE name = ?').run(JSON.stringify(access.settings), access.unrestricted ? 0 : 1, options.tool)
    db.prepare('UPDATE role_instance_levels SET level = ? WHERE tool = ?').run(access.roleWrites === false ? 'read' : 'write', options.tool)
    db.prepare('UPDATE credentials SET read_only = ? WHERE tool = ?').run(access.readOnlyCredential ? 1 : 0, options.tool)
    const raw = access.rawApi ?? 'off'
    db.prepare('UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(raw, raw === 'off' ? null : JSON.stringify(access.rawRoutes ?? { get: [], write: ['POST **', 'PATCH **', 'PUT **', 'DELETE **'] }), options.tool)
    db.prepare('UPDATE role_tool_access SET raw_api = ? WHERE tool = ?').run(raw !== 'off' && access.roleRawApi !== false ? 1 : 0, options.tool)
    token = ownToken
    if (access.delegated) {
      db.exec('UPDATE delegation_settings SET minting_enabled = 1')
      const delegation = createDelegation(db, 'synthetic-development-user', { label: 'Synthetic parity', scope: access.delegated.scope as never, readOnly: access.delegated.readOnly, reusable: false, expiresAt: Date.now() + 600_000 }, [adapter])
      token = exchangeDelegation(db, delegation.token).accessToken
    }
  }
  const reference = () => {
    const row = db.prepare('SELECT id, revision FROM credentials WHERE tool = ?').get(options.tool) as { id: string, revision: number }
    return { id: row.id, tool: options.tool, revision: row.revision }
  }
  const auditEnd = () => db.prepare('SELECT event, outcome, error_code, exit_code FROM audit ORDER BY id DESC LIMIT 1').get() as AuditEnd
  const artifact = async (args: string[], selection: { operation: string, selector: string }) => {
    const ref = reference()
    const scope = { transferId: `synthetic-transfer-${sequence}`, credentialRevision: ref.revision, selection } as unknown as TransferScope
    const call = relocate(await adapter.prepareArtifact!(args, ref, scope))
    return runner.run(options.tool, 'synthetic-development-user', call.executable, call.args, call.environment, call.secrets, call.limits, {}, call.files)
  }
  const step = async (s: Step, previousStdout: string[]): Promise<[Observation, string]> => {
    requests.length = 0
    committed.length = 0
    protectedResults.clear()
    rmSync(handoverLog, { force: true })
    if (options.journal) rmSync(journals, { recursive: true, force: true })
    const args = typeof s.args === 'function' ? s.args(previousStdout) : s.args
    const sent = () => requests.map(r => ({ ...r, body: settled(r.body) }))
    const handed = () => existsSync(handoverLog) ? readFileSync(handoverLog, 'utf8').trim().split('\n').map(line => JSON.parse(settled(line)) as Handover) : []
    const journaled = () => options.journal && existsSync(journals) ? readdirSync(journals).flatMap(run => existsSync(join(journals, run, 'writes.log')) ? [settled(readFileSync(join(journals, run, 'writes.log'), 'utf8'))] : []) : []
    const requestId = `synthetic-parity-${s.artifact ? 'artifact' : sequence++}`
    const audited = () => {
      const row = options.audited ? db.prepare("SELECT outcome, error_code FROM audit WHERE request_id = ? AND event = 'run-terminal'").get(requestId) as { outcome: string, error_code: string | null } | undefined : undefined
      return row ? { audited: [row.outcome, ...row.error_code ? [row.error_code] : []].join(' ') } : {}
    }
    try {
      const result = s.artifact ? await artifact(args, s.artifact)
        : await runTool(db, audit, runner, token, { args, ...s.files ? { files: Object.entries(s.files).map(([name, content]) => ({ name, contentBase64: Buffer.from(content).toString('base64') })) } : {} }, adapter, resolver, { requestId, clientAddress: '192.0.2.1', protectedResults })
      const stdout = rewriteSuggestions(result.stdout, options.tool)
      return [{ outcome: 'ran', exitCode: result.exitCode, stdout: settled(stdout), stderr: settled(rewriteSuggestions(result.stderr, options.tool)), requests: sent(), handed: handed(),
        ...audited(), ...journaled().length ? { journal: journaled() } : {},
        ...committed.length ? { results: committed.map(text => settled(text)) } : {} }, stdout]
    } catch (error) {
      return [{ outcome: 'refused', code: (error as { code?: string }).code ?? String(error), requests: sent(), ...audited() }, '']
    }
  }
  return {
    port,
    origin,
    async observe(cases: readonly ParityCase[]): Promise<Record<string, Observation[]>> {
      const observed: Record<string, Observation[]> = {}
      for (const c of cases) {
        configure(c.access)
        const steps: Observation[] = [], stdout: string[] = []
        for (const s of c.steps) { const [observation, raw] = await step(s, stdout); steps.push(c.audit ? { ...observation, audit: auditEnd() } : observation); stdout.push(raw) }
        observed[c.name] = steps
      }
      return observed
    },
    async close() {
      vi.restoreAllMocks()
      await runner.shutdown()
      db.close()
      await new Promise(resolve => server.close(resolve))
      rmSync(directory, { recursive: true, force: true })
    },
  }
}

/** Reads the confirmation a native preview printed, so the next step can execute exactly what was previewed. */
export function previewField(previousStdout: string[], field: string): string {
  const line = previousStdout.at(-1)?.split('\n').find(l => l.trimStart().startsWith(`${field}: `))
  if (!line) return '<no preview>'
  const value = line.trimStart().slice(field.length + 2)
  return value.startsWith('"') ? JSON.parse(value) as string : value
}
