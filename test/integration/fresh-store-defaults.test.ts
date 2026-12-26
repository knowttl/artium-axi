import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { createGhAdapter } from '../../src/server/adapters/gh.js'
import { createUnifiAdapter } from '../../src/server/adapters/standard.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { ProtectedResults } from '../../src/server/protected-results.js'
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
const credential = { origin: 'https://unifi.example.test', apiKey: 'CANARY-unifi-key' }
const input = [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({ count: 1, timeLimitMinutes: 60 })).toString('base64') }]
// A write runs only with Read/write on an enabled, unlocked instance. The native tool then checks its confirmation.
const preview = ['device', 'remove', '--site', '22222222-2222-4222-8222-222222222222', '--device-id', '11111111-1111-4111-8111-111111111111']
const write = [...preview, '--execute', '--confirm', 'a'.repeat(64), '--request-id', '00000000-0000-4000-8000-000000000001']
// A GitHub write's confirmation is issued and checked by the host itself.
const ghComment = ['issue', 'comment', '1', '--body=content', '-R', 'canary/repo']

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, runner: Runner, audit: Audit, resolver: SharedIdentityResolver
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-fresh-store-'))
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider)
  await seedToolUser(db)
  audit = new Audit(db, Date.now, () => {}); resolver = new SharedIdentityResolver(store, db); runner = await Runner.create(join(directory, 'calls'))
})
afterEach(async () => { vi.restoreAllMocks(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

let requests = 0, refusal = '', previewed = ''
const unifi = () => createUnifiAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))
/** A call through `runTool`, with the native tool replaced by a runner that still runs the call's last check before it would start the process. A preview answers without it. */
async function call(args: string[], files?: typeof input, adapter: Adapter<unknown> = unifi()) {
  const started = vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { a[9]?.(); return nativeResult })
  const requestId = `fresh-${requests++}`
  try {
    const result = await runTool(db, audit, runner, issueTestAccessToken(db, user), { args, ...(files ? { files } : {}) }, adapter, resolver, { requestId, clientAddress: '192.0.2.1', protectedResults: new ProtectedResults() })
    previewed = result.stdout
    return result.exitCode !== 0 ? `not run: exit ${result.exitCode}` : started.mock.calls.length === 1 ? 'allowed' : 'previewed'
  } catch (e) { refusal = (e as Error).message; return `denied:${(e as { code?: string }).code}` } finally { started.mockRestore() }
}
const events = () => (db.prepare("SELECT event, outcome FROM audit WHERE event IN ('run-start', 'run-terminal', 'denial') ORDER BY id").all() as { event: string, outcome: string }[]).map(r => `${r.event}:${r.outcome}`)

test('a new install starts every tool disabled with Restrict commands off, and a new instance starts locked', () => {
  expect(db.prepare('SELECT DISTINCT enabled, restrict_commands AS restrictCommands FROM tools').all()).toEqual([{ enabled: 0, restrictCommands: 0 }])
  const instance = store.createInstance('unifi-axi', { name: 'unifi', description: '' }, credential, user, Date.now())
  expect(store.listInstances('unifi-axi').find(i => i.id === instance.id)).toMatchObject({ readOnly: true })
})

test('with Restrict commands off a write needs an enabled tool, an unlocked instance and Read/write, and each call is audited', async () => {
  const instance = store.createInstance('unifi-axi', { name: 'unifi', description: '' }, credential, user, Date.now())
  expect(await call(write)).toBe('denied:TOOL_DISABLED')
  db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'unifi-axi'").run()
  expect(await call(write)).toBe('denied:FLAG_BLOCKED')
  expect(refusal).toBe('This instance is locked read only, so no change can be made on it.')
  db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(instance.id)
  expect(await call(write)).toBe('allowed')
  expect(await call(preview)).toBe('allowed')
  replaceRoleAccess(db, 'synthetic-role', { tools: { 'unifi-axi': { laterLevel: 'none', rawApi: false, instances: { [instance.id]: 'read' } } }, sshHosts: {} }, null, Date.now())
  expect(await call(write)).toBe('denied:READ_ONLY_ACCESS')
  expect(await call(['info'])).toBe('allowed')
  expect(events()).toEqual(['denial:TOOL_DISABLED', 'denial:FLAG_BLOCKED', 'run-start:started', 'run-terminal:completed', 'run-start:started', 'run-terminal:completed', 'denial:READ_ONLY_ACCESS', 'run-start:started', 'run-terminal:completed'])
})

test('with Restrict commands off a write still needs the confirmation its preview issued', async () => {
  const instance = store.createInstance('gh-axi', { name: 'repo', description: '' }, { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }, user, Date.now())
  db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'gh-axi'").run(); db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(instance.id)
  const gh = createGhAdapter(new EmbeddedSecretSource(store))
  expect(await call(ghComment, undefined, gh)).toBe('previewed')
  const confirm = /confirm: ([a-f0-9]{64})/.exec(previewed)![1]!
  expect(await call([...ghComment, '--confirm', 'a'.repeat(64)], undefined, gh)).toBe('denied:INVALID_INPUT')
  expect(refusal).toBe('Confirmation does not match this request, input, credential revision and write policy.')
  expect(await call([...ghComment, '--body=changed', '--confirm', confirm], undefined, gh)).toBe('denied:INVALID_INPUT')
  expect(await call([...ghComment, '--confirm', confirm], undefined, gh)).toBe('allowed')
})

test('with Restrict commands off a command that handles credentials keeps the stored settings', async () => {
  const instance = store.createInstance('unifi-axi', { name: 'unifi', description: '' }, credential, user, Date.now())
  db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'unifi-axi'").run(); db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(instance.id)
  expect(toolSettings(db, 'unifi-axi', ['device remove']).vendorDecides).toBe(true)
  expect(toolSettings(db, 'unifi-axi', ['hotspot voucher create']).vendorDecides).toBe(false)
  const createVouchers = ['hotspot', 'voucher', 'create', '--site', '22222222-2222-4222-8222-222222222222', '--body-file', 'input.json', '--execute', '--confirm', 'a'.repeat(64), '--request-id', '00000000-0000-4000-8000-000000000002']
  expect(await call(createVouchers, input)).toBe('denied:FLAG_BLOCKED')
  db.prepare("UPDATE tools SET restrict_commands = 1 WHERE name = 'unifi-axi'").run()
  expect(await call(createVouchers, input)).toBe('denied:FLAG_BLOCKED')
})

test('Kubernetes keeps its stored limits with Restrict commands off', () => {
  const stored = { allowWrites: false }
  db.prepare("UPDATE tools SET enabled = 1, native_settings = ? WHERE name = 'kubernetes-axi'").run(JSON.stringify(stored))
  expect(toolSettings(db, 'kubernetes-axi', ['apply'])).toMatchObject({ vendorDecides: false, native: stored })
})
