import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { createTechnitiumAdapter } from '../../src/server/adapters/technitium.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { toolSettings } from '../../src/server/policy/tool-settings.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// A new install: every tool as seeded, "Restrict commands" off, and only the changes an administrator makes.

const user = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
const credential = { origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' }
const input = [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({ parameters: {} })).toString('base64') }]
// A write with a confirmation no preview issued: it passes the access checks only with Read/write on an enabled, unlocked instance, and is then refused for the confirmation.
const preview = ['allowed', 'add', '--input-file', 'input.json'], write = [...preview, '--execute', '--confirm', `00000000-0000-4000-8000-000000000000.${'a'.repeat(64)}`]

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, runner: Runner, audit: Audit, resolver: SharedIdentityResolver
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-fresh-store-'))
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider)
  await seedToolUser(db)
  audit = new Audit(db, Date.now, () => {}); resolver = new SharedIdentityResolver(store, db); runner = await Runner.create(join(directory, 'calls'))
})
afterEach(async () => { vi.restoreAllMocks(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

let requests = 0, refusal = ''
/** A call through `runTool`, with the native tool replaced by a runner that still runs the call's last check before it would start the process. */
async function call(args: string[], files?: typeof input) {
  const started = vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { a[9]?.(); return nativeResult })
  const requestId = `fresh-${requests++}`
  try {
    const result = await runTool(db, audit, runner, issueTestAccessToken(db, user), { args, ...(files ? { files } : {}) }, createTechnitiumAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log')), resolver, { requestId, clientAddress: '192.0.2.1' })
    return started.mock.calls.length === 1 && result.exitCode === 0 ? 'allowed' : `not run: exit ${result.exitCode}`
  } catch (e) { refusal = (e as Error).message; return `denied:${(e as { code?: string }).code}` } finally { started.mockRestore() }
}
const events = () => (db.prepare("SELECT event, outcome FROM audit WHERE event IN ('run-start', 'run-terminal', 'denial') ORDER BY id").all() as { event: string, outcome: string }[]).map(r => `${r.event}:${r.outcome}`)

test('a new install starts every tool disabled with Restrict commands off, and a new instance starts locked', () => {
  expect(db.prepare('SELECT DISTINCT enabled, restrict_commands AS restrictCommands FROM tools').all()).toEqual([{ enabled: 0, restrictCommands: 0 }])
  const instance = store.createInstance('technitium-axi', { name: 'dns', description: '' }, credential, user, Date.now())
  expect(store.listInstances('technitium-axi').find(i => i.id === instance.id)).toMatchObject({ readOnly: true })
})

test('with Restrict commands off a write needs an enabled tool, an unlocked instance and Read/write, its confirmation still applies, and each call is audited', async () => {
  const instance = store.createInstance('technitium-axi', { name: 'dns', description: '' }, credential, user, Date.now())
  expect(await call(write, input)).toBe('denied:TOOL_DISABLED')
  db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'technitium-axi'").run()
  expect(await call(write, input)).toBe('denied:FLAG_BLOCKED')
  expect(refusal).toBe('This instance is locked read only, so no change can be made on it.')
  db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(instance.id)
  expect(await call(write, input)).toBe('denied:UNSUPPORTED_INPUT')
  expect(refusal).toBe('The input file is not a matching upload.')
  expect(await call(preview, input)).toBe('allowed')
  replaceRoleAccess(db, 'synthetic-role', { tools: { 'technitium-axi': { laterLevel: 'none', rawApi: false, instances: { [instance.id]: 'read' } } }, sshHosts: {} }, null, Date.now())
  expect(await call(write, input)).toBe('denied:READ_ONLY_ACCESS')
  expect(await call(['status'])).toBe('allowed')
  expect(events()).toEqual(['denial:TOOL_DISABLED', 'denial:FLAG_BLOCKED', 'run-start:started', 'run-terminal:UNSUPPORTED_INPUT', 'run-start:started', 'run-terminal:completed', 'denial:READ_ONLY_ACCESS', 'run-start:started', 'run-terminal:completed'])
})

test('with Restrict commands off a command that handles credentials keeps the stored settings', async () => {
  const instance = store.createInstance('technitium-axi', { name: 'dns', description: '' }, credential, user, Date.now())
  db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'technitium-axi'").run(); db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(instance.id)
  expect(toolSettings(db, 'technitium-axi', ['allowed add']).vendorDecides).toBe(true)
  expect(toolSettings(db, 'technitium-axi', ['user create-token']).vendorDecides).toBe(false)
  const createToken = ['user', 'create-token', '--user', 'synthetic', '--token-name', 'synthetic'], off = await call(createToken)
  expect(off).toMatch(/^denied:/)
  db.prepare("UPDATE tools SET restrict_commands = 1 WHERE name = 'technitium-axi'").run()
  expect(await call(createToken)).toBe(off)
})

test('Kubernetes keeps its stored limits with Restrict commands off', () => {
  const stored = { allowWrites: false }
  db.prepare("UPDATE tools SET enabled = 1, native_settings = ? WHERE name = 'kubernetes-axi'").run(JSON.stringify(stored))
  expect(toolSettings(db, 'kubernetes-axi', ['apply'])).toMatchObject({ vendorDecides: false, native: stored })
})
