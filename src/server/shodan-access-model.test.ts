import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect, test, vi } from 'vitest'
import { issueTestAccessToken, seedToolUser } from '../../test/fixtures/tokens.js'
import { createApp } from './app.js'
import { createShodanAdapter } from './adapters/shodan.js'
import { Audit } from './audit/audit.js'
import { toolPaths } from './config.js'
import { SharedIdentityResolver } from './policy/identity-resolver.js'
import { Runner } from './runner/runner.js'
import { createCredentialStore, openStore } from './store/db.js'
import { EnvironmentKeyProvider } from './store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type AccessModel, type InstanceLevel } from './store/role-access.js'
import { EmbeddedSecretSource } from './store/secret-source.js'

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) =>
    original.spawn(command, args[0]?.endsWith('/shodan-stream-worker.js') ? [fileURLToPath(new URL('../../test/fake-service/shodan-stream-worker.mjs', import.meta.url))] : args, options) }
})

// Proposal section 7.5: an open session is re-checked every second and stopped when the check fails, in trial through the role model.
async function streamFixture(accessModel: AccessModel) {
  const directory = mkdtempSync(join(tmpdir(), 'shodan-access-model-')), previous = toolPaths['shodan-axi']
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(directory, 'artium.db'), provider), store = createCredentialStore(db, provider)
  await seedToolUser(db)
  store.replaceCredential('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, 0, 'synthetic-development-user', Date.now())
  const credentialId = (db.prepare("SELECT id FROM credentials WHERE tool = 'shodan-axi'").get() as { id: string }).id
  const sessions = { grants: { 'synthetic-development-user': ['OP-046'] }, perUser: 1, perCredential: 1, total: 1, sessionEvents: 10, totalEvents: 10, sessionBytes: 4096, totalBytes: 4096, retentionSeconds: 60, leaseSeconds: 30 }
  db.prepare("UPDATE tools SET enabled=1,native_settings=? WHERE name='shodan-axi'").run(JSON.stringify({ sessions, allowedOperations: { streams: ['OP-046'] } }))
  db.exec("INSERT INTO roles (id, name) VALUES ('new-role', 'New role'), ('other-role', 'Other role')"); setPersonRole(db, 'synthetic-development-user', { roleId: 'new-role', ruleId: null })
  const level = (l: InstanceLevel | 'none') => replaceRoleAccess(db, 'new-role', { tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: l === 'none' ? {} : { [credentialId]: l } } }, sshHosts: {} }, null, Date.now())
  level('read'); db.prepare('UPDATE access_settings SET access_model = ?').run(accessModel)
  const runner = await Runner.create(join(directory, 'calls'))
  const app = createApp({ db, runner, audit: new Audit(db), credentialStore: store, environment: {}, resolver: new SharedIdentityResolver(store, db), adapters: [createShodanAdapter(new EmbeddedSecretSource(store))] })
  Object.assign(toolPaths, { 'shodan-axi': join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi/bin/shodan-axi.js') })
  const headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }, prefix = '/v1/tools/shodan-axi/sessions'
  const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 30000, idleTimeout: 30000 }, limits: {}, acceptUnknownCost: true }
  const start = async () => { const preview = await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: input }); return app.inject({ method: 'POST', url: `${prefix}/start`, headers, payload: { ...input, confirm: preview.json().confirm } }) }
  const show = (id: string) => app.inject({ method: 'GET', url: `${prefix}/${id}`, headers })
  return { db, credentialId, level, start, show, close: async () => { await app.close(); db.close(); Object.assign(toolPaths, { 'shodan-axi': previous }); rmSync(directory, { recursive: true, force: true }) } }
}
const settle = () => new Promise(resolve => setTimeout(resolve, 2500))
const stopped = async (show: (id: string) => Promise<{ json(): { error?: { code: string } } }>, id: string) => { for (let i = 0; i < 400 && !(await show(id)).json().error; i++) await new Promise(resolve => setTimeout(resolve, 50)); return (await show(id)).json() }
const running = async (show: (id: string) => Promise<{ json(): { state?: string } }>, id: string) => { for (let i = 0; i < 100 && (await show(id)).json().state !== 'running'; i++) await new Promise(resolve => setTimeout(resolve, 50)); expect((await show(id)).json()).toMatchObject({ state: 'running' }) }

test('in trial a stream session is stopped once the role no longer gives the instance', async () => {
  const f = await streamFixture('trial')
  try {
    const started = await f.start(); expect(started.statusCode, started.body).toBe(200)
    const id = started.json().id
    await running(f.show, id)
    f.level('none')
    expect((await stopped(f.show, id)).error?.code).toBe('TOOL_NOT_GRANTED')
    f.level('read')
    expect((await f.show(id)).json().error.code).toBe('NOT_FOUND')
  } finally { await f.close() }
}, 30000)

type Fixture = Awaited<ReturnType<typeof streamFixture>>
const role = (f: Fixture, roleId: string) => setPersonRole(f.db, 'synthetic-development-user', { roleId, ruleId: null })
const changes = [
  { name: 'the person moves to a role without the instance', lower: (f: Fixture) => role(f, 'other-role'), giveBack: (f: Fixture) => role(f, 'new-role') },
  { name: 'the tool is turned off', lower: (f: Fixture) => { f.db.exec("UPDATE tools SET enabled = 0 WHERE name = 'shodan-axi'") }, giveBack: (f: Fixture) => { f.db.exec("UPDATE tools SET enabled = 1 WHERE name = 'shodan-axi'") } },
  { name: 'the instance is turned off', lower: (f: Fixture) => { f.db.prepare('UPDATE credentials SET enabled = 0 WHERE id = ?').run(f.credentialId) }, giveBack: (f: Fixture) => { f.db.prepare('UPDATE credentials SET enabled = 1 WHERE id = ?').run(f.credentialId) } },
]

// No request is sent while the access is lowered, because a request re-checks open sessions too. Only the timer can have stopped the stream.
test.each(changes)('in trial an open stream session is stopped at its next re-check once $name', async change => {
  const f = await streamFixture('trial')
  try {
    const started = await f.start(); expect(started.statusCode, started.body).toBe(200)
    const id = started.json().id
    await running(f.show, id)
    change.lower(f); await vi.waitFor(() => expect(f.db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal'").all()).toHaveLength(1), { timeout: 15000, interval: 100 }); change.giveBack(f)
    // The reconciler removes a stream it stops. The worker's own check on an event can stop it first, and then the stream is kept as failed for its retention. Neither leaves it running.
    await vi.waitFor(async () => { const shown = (await f.show(id)).json(); expect(shown.error?.code === 'NOT_FOUND' || shown.state === 'failed', JSON.stringify(shown)).toBe(true) }, { timeout: 15000, interval: 100 })
  } finally { await f.close() }
}, 45000)

test('in trial an open stream session keeps running when the access is given back before the next re-check', async () => {
  const f = await streamFixture('trial')
  try {
    const started = await f.start(); expect(started.statusCode, started.body).toBe(200)
    const id = started.json().id
    await running(f.show, id)
    for (const c of changes) { c.lower(f); c.giveBack(f) }
    await settle()
    expect((await f.show(id)).json()).toMatchObject({ state: 'running' })
  } finally { await f.close() }
}, 30000)

test('in shadow the same role model downgrade leaves the session running', async () => {
  const f = await streamFixture('shadow')
  try {
    const started = await f.start(); expect(started.statusCode, started.body).toBe(200)
    const id = started.json().id
    await running(f.show, id)
    f.level('none'); await settle()
    expect((await f.show(id)).json()).toMatchObject({ state: 'running' })
  } finally { await f.close() }
}, 30000)
