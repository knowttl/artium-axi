import { execFile, execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createServer as createTlsServer } from 'node:tls'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { reauthPath } from '../src/cli/reauth.js'

vi.mock('../src/server/health/preflight.js', async importOriginal => {
  const original = await importOriginal<typeof import('../src/server/health/preflight.js')>()
  return {
    ...original,
    preflight: async (tool: string, credential: Record<string, unknown>, trust: readonly import('../src/server/store/trusted-certificates.js').CredentialTrust[]) => {
      if (tool === 'falcon-axi') return
      return original.preflight(tool as import('../src/server/store/credential-store.js').ToolName, credential, trust)
    },
  }
})
import { createAppShell } from '../src/server/app.js'
import { createAwxAdapter } from '../src/server/adapters/awx.js'
import { createFalconAdapter } from '../src/server/adapters/falcon.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { createTestCertificates } from './fake-service/certificates.js'
import { fakeTool } from './fake-tool/tool.js'
import { previewThenSave } from './fixtures/admin-cli.js'
import { seedToolUser } from './fixtures/tokens.js'

const execute = promisify(execFile)

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let tlsServer: ReturnType<typeof createTlsServer>
let url: string
let tlsEndpoint: string
let bundle: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 17).toString('base64') })

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-stage2-live-'))
  bundle = join(directory, 'artium-axi.mjs')
  execFileSync(process.execPath, [resolve('scripts/build-cli.mjs'), bundle], { stdio: 'inherit' })

  const certDir = join(directory, 'certs')
  mkdirSync(certDir)
  createTestCertificates(certDir, ['localhost'])
  const caPem = readFileSync(join(certDir, 'ca.crt'), 'utf8')
  tlsServer = createTlsServer({
    key: readFileSync(join(certDir, 'server.key')),
    cert: readFileSync(join(certDir, 'server.crt'), 'utf8') + '\n' + caPem,
  }, socket => {
    socket.on('data', () => {
      const body = JSON.stringify({ ok: true })
      socket.end(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`)
    })
  })
  tlsServer.on('tlsClientError', () => {})
  await new Promise<void>(resolvePromise => tlsServer.listen(0, '127.0.0.1', resolvePromise))
  tlsEndpoint = `https://localhost:${(tlsServer.address() as AddressInfo).port}`

  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';")
  const store = createCredentialStore(db, key)
  const source = new EmbeddedSecretSource(store)
  const falcon = createFalconAdapter(source)
  const falconPrepare = falcon.prepare.bind(falcon)
  falcon.prepare = async (args, ref, input) => {
    const call = await falconPrepare(args, ref, input)
    return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, 'print', 'healthy'], limits: { timeoutMs: 5_000 } }
  }
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [falcon, createAwxAdapter(source)],
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const response = await app.inject({
      method: req.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url: req.url!,
      headers: req.headers,
      payload: chunks.length ? Buffer.concat(chunks) : undefined,
    })
    res.writeHead(response.statusCode, response.headers as Record<string, string | string[]>)
    res.end(response.rawPayload)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolvePromise, reject) => server.close(err => err ? reject(err) : resolvePromise()))
  if (tlsServer.listening) await new Promise<void>(resolvePromise => tlsServer.close(() => resolvePromise()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

const fingerprintOf = (dryRun: string) => /--access-fingerprint (\S+)/.exec(dryRun)?.[1] ?? ''

async function runCliSubprocess(args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number, stdout: string, stderr: string }> {
  try {
    const result = await execute(process.execPath, [bundle, ...args], { cwd: directory, env, timeout: 15_000 })
    return { code: 0, stdout: result.stdout, stderr: result.stderr }
  } catch (error) {
    const failed = error as { code?: number, stdout?: string, stderr?: string }
    return { code: typeof failed.code === 'number' ? failed.code : 1, stdout: failed.stdout ?? '', stderr: failed.stderr ?? '' }
  }
}

test('Stage 2 end-to-end live workflow passes with zero canary secret leaks in stdout, stderr, or SQLite audit', async () => {
  const adminPassword = 'CANARY-local-password'
  const falconSecret = 'CANARY-stage2-falcon-secret-777888'
  const awxToken = 'CANARY-stage2-awx-token-333444'

  const adminPwFile = join(directory, 'admin-pw.txt')
  const falconSecretFile = join(directory, 'falcon-secret.txt')
  const awxTokenFile = join(directory, 'awx-token.txt')
  for (const [path, value] of [[adminPwFile, adminPassword], [falconSecretFile, falconSecret], [awxTokenFile, awxToken]] as const) {
    writeFileSync(path, `${value}\n`, { mode: 0o600 })
    chmodSync(path, 0o600)
  }

  const captured: string[] = []
  const run = async (args: string[], env: NodeJS.ProcessEnv) => {
    const res = await runCliSubprocess(args, env)
    captured.push(res.stdout, res.stderr)
    return res
  }

  const adminConfig = join(directory, 'cfg-admin')
  const adminEnv: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: directory,
    XDG_CONFIG_HOME: adminConfig,
    ARTIUM_AXI_URL: url,
    ARTIUM_AXI_TEST_HTTP: '1',
  }

  expect((await run(['login', '--username', 'synthetic-user', '--password-file', adminPwFile], adminEnv)).code).toBe(0)
  expect((await run(['admin', 'reauth', '--password-file', adminPwFile], adminEnv)).code).toBe(0)
  const cachedTicket = JSON.parse(readFileSync(reauthPath(process.platform, adminEnv), 'utf8')).ticket as string

  const schemaRes = await run(['admin', 'tools', 'schema', 'falcon-axi'], adminEnv)
  expect(schemaRes.code).toBe(0)
  expect(schemaRes.stdout).toContain('clientId')
  expect(schemaRes.stdout).toContain('clientSecret')

  const dryBefore = await run([
    'admin', 'instances', 'create', 'falcon-axi', 'prod',
    '--field', 'clientId=falcon-cid-1', '--field', 'region=us-1', '--dry-run',
  ], adminEnv)
  expect(dryBefore.code, dryBefore.stdout).toBe(0)
  expect(dryBefore.stdout).toContain('status: dry-run')
  expect(dryBefore.stdout).toMatch(/clientSecret,"\[redacted\]","\[required\]"/)

  const missingSecret = await run([
    'admin', 'instances', 'create', 'falcon-axi', 'prod',
    '--field', 'clientId=falcon-cid-1', '--field', 'region=us-1', '--access-fingerprint', fingerprintOf(dryBefore.stdout),
  ], adminEnv)
  expect(missingSecret.code).not.toBe(0)
  expect(missingSecret.stdout).toContain('clientSecret')

  const dryAfter = await run([
    'admin', 'instances', 'create', 'falcon-axi', 'prod',
    '--field', 'clientId=falcon-cid-1', '--field', 'region=us-1',
    '--secret-file', `clientSecret=${join(directory, 'never-written.txt')}`, '--dry-run',
  ], adminEnv)
  expect(dryAfter.code, dryAfter.stdout + dryAfter.stderr).toBe(0)
  expect(dryAfter.stdout).toMatch(/clientSecret,"\[redacted\]","\[provided\]"/)
  expect(fingerprintOf(dryAfter.stdout)).toBe(fingerprintOf(dryBefore.stdout))
  expect((db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'falcon-axi'").get() as { n: number }).n).toBe(0)

  const createRes = await run([
    'admin', 'instances', 'create', 'falcon-axi', 'prod',
    '--field', 'clientId=falcon-cid-1', '--field', 'region=us-1',
    '--secret-file', `clientSecret=${falconSecretFile}`, '--access-fingerprint', fingerprintOf(dryAfter.stdout),
  ], adminEnv)
  expect(createRes.code, createRes.stdout).toBe(0)
  expect(createRes.stdout).toContain('status: created')

  const enableRes = await previewThenSave(run, ['admin', 'tools', 'enable', 'falcon-axi'], adminEnv)
  expect(enableRes.code).toBe(0)
  expect(enableRes.stdout).toContain('enabled: true')
  const revAfterEnable = (db.prepare("SELECT revision FROM tools WHERE name = 'falcon-axi'").get() as { revision: number }).revision
  const enableNoop = await previewThenSave(run, ['admin', 'tools', 'enable', 'falcon-axi'], adminEnv)
  expect(enableNoop.code).toBe(0)
  expect(enableNoop.stdout).toContain('status: no-op')
  expect((db.prepare("SELECT revision FROM tools WHERE name = 'falcon-axi'").get() as { revision: number }).revision).toBe(revAfterEnable)

  const testRes = await run(['admin', 'instances', 'test', 'falcon-axi', 'prod'], adminEnv)
  expect(testRes.code).toBe(0)
  expect(testRes.stdout).toContain('status: ok')

  const writeRes = await previewThenSave(run, ['admin', 'tools', 'write-access', 'falcon-axi', '--enable', '--add', 'rtr run'], adminEnv)
  expect(writeRes.code).toBe(0)
  expect(writeRes.stdout).toContain('enabled: true')

  expect((await previewThenSave(run, ['admin', 'instances', 'awx-origin', 'ctrl', '--origin', tlsEndpoint], adminEnv)).code).toBe(0)
  expect((await previewThenSave(run, ['admin', 'instances', 'credential', 'awx-axi', 'ctrl', '--field', 'signIn=token', '--secret-file', `token=${awxTokenFile}`], adminEnv)).code).toBe(0)

  const inspectRes = await run(['admin', 'certs', 'inspect', 'awx-axi', 'ctrl', '--json'], adminEnv)
  expect(inspectRes.code).toBe(0)
  const inspected = JSON.parse(inspectRes.stdout)
  const trustRes = await run([
    'admin', 'certs', 'trust', 'awx-axi', 'ctrl',
    '--inspection', inspected.inspectionId,
    '--fingerprint', inspected.chain[0].fingerprint,
    '--mode', 'pin',
  ], adminEnv)
  expect(trustRes.code).toBe(0)
  expect(trustRes.stdout).toContain('status: trusted')

  const clearRes = await run(['admin', 'reauth', '--clear'], adminEnv)
  expect(clearRes.code).toBe(0)

  const auditRows = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  const combined = captured.join('\n')
  for (const canary of [adminPassword, falconSecret, awxToken, cachedTicket]) {
    expect(combined).not.toContain(canary)
    expect(auditRows).not.toContain(canary)
  }
})
