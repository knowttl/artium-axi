import { existsSync, mkdtempSync, rmSync } from 'node:fs'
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
import { EmbeddedSecretSource } from './store/secret-source.js'

const processBoundary = vi.hoisted(() => ({ crash: false, multiple: false }))
vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) =>
    original.spawn(command, args[0]?.endsWith('/shodan-axi.js') && args[1] === 'scan'
      ? ['-e', `process.stdout.write(JSON.stringify(${args.includes('--execute') ? '{status:"submitted",scanId:"synthetic-scan"}' : '{status:"preview",token:"00000000-0000-4000-8000-000000000000",effects:[{operation:"OP-009"}]}'}))`]
      : args[0]?.endsWith('/shodan-stream-worker.js')
      ? processBoundary.crash ? ['-e', 'process.exit(1)']
        : [fileURLToPath(new URL('../../test/fake-service/shodan-stream-worker.mjs', import.meta.url))] : args,
    { ...options, env: { ...options.env, ...(processBoundary.multiple ? { ARTIUM_TEST_MULTIPLE_EVENTS: '1' } : {}) } }) }
})

async function sessionFixture(capacity = 1, leaseSeconds = 1) {
  const directory = mkdtempSync(join(tmpdir(), 'shodan-session-'))
  const previous = toolPaths['shodan-axi']
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  const store = createCredentialStore(db, provider)
  store.replaceCredential('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, 0, 'synthetic-development-user', Date.now())
  const sessions = { perUser: capacity, perCredential: capacity, total: capacity,
    sessionEvents: 10, totalEvents: 10 * capacity, sessionBytes: 4096, totalBytes: 4096 * capacity, retentionSeconds: 60, leaseSeconds }
  db.prepare("UPDATE tools SET enabled=1,native_settings=? WHERE name='shodan-axi'").run(JSON.stringify({ allowedOperations: { streams: ['OP-046'] }, sessions }))
  const runner = await Runner.create(join(directory, 'calls'))
  const app = createApp({ db, runner, audit: new Audit(db), credentialStore: store, environment: {},
    resolver: new SharedIdentityResolver(store, db), adapters: [createShodanAdapter(new EmbeddedSecretSource(store))] })
  Object.assign(toolPaths, { 'shodan-axi': join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi/bin/shodan-axi.js') })
  const headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }
  const prefix = '/v1/tools/shodan-axi/sessions'
  const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: leaseSeconds * 1000, idleTimeout: 1000 }, limits: {}, acceptUnknownCost: true }
  return { app, db, store, directory, headers, prefix, input, close: async () => {
    await app.close(); db.close(); processBoundary.crash = false; processBoundary.multiple = false
    Object.assign(toolPaths, { 'shodan-axi': previous }); rmSync(directory, { recursive: true, force: true })
  } }
}

test('lease expiry, paging retained events, and terminal audit failure handling', async () => {
  const fixture = await sessionFixture(2)
  const { app, db, directory, headers, prefix, input } = fixture
  processBoundary.multiple = true
  try {
    const preview = await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: input })
    const started = await app.inject({ method: 'POST', url: `${prefix}/start`, headers, payload: { ...input, confirm: preview.json().confirm } })
    const id = started.json().id
    const ended = await app.inject({ method: 'GET', url: `${prefix}/${id}?waitMs=5000`, headers })
    expect(ended.json()).toMatchObject({ state: 'expired', cleaned: true })
    const first = await app.inject({ method: 'POST', url: `${prefix}/${id}/read`, headers, payload: { limit: 1 } })
    expect(first.json()).toMatchObject({ cleaned: true, hasMore: true, items: [{ sequence: 1, value: { value: 'synthetic' } }] })
    const second = await app.inject({ method: 'POST', url: `${prefix}/${id}/read`, headers, payload: { limit: 1, continuation: first.json().continuation } })
    expect(second.json()).toMatchObject({ cleaned: true, hasMore: false, items: [{ sequence: 2, value: { value: 'second' } }] })
    expect(existsSync(join(directory, 'tool-logs/shodan-axi/sessions', `session-${id}`))).toBe(false)

    const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
    try {
      db.exec("CREATE TRIGGER refuse_terminal_audit BEFORE INSERT ON audit WHEN NEW.event = 'run-terminal' BEGIN SELECT RAISE(FAIL, 'fail'); END")
      const p2 = await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: input })
      processBoundary.crash = true
      const s2 = await app.inject({ method: 'POST', url: `${prefix}/start`, headers, payload: { ...input, confirm: p2.json().confirm } })
      const failed = await app.inject({ method: 'GET', url: `${prefix}/${s2.json().id}?waitMs=5000`, headers })
      expect(failed.json()).toMatchObject({ cleaned: true, state: 'failed' })
      expect(stderr.mock.calls.map(c => JSON.parse(String(c[0])))).toEqual([expect.objectContaining({ event: 'shodan-session-terminal', code: 'AUDIT_UNAVAILABLE' })])
    } finally { stderr.mockRestore() }
  } finally { await fixture.close() }
})

test('lease extension updates running lease once and refuses replay or oversize extension', async () => {
  const fixture = await sessionFixture()
  const { app, db, headers, prefix, input } = fixture
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] })
  try {
    const settings = JSON.parse((db.prepare("SELECT native_settings FROM tools WHERE name='shodan-axi'").get() as { native_settings: string }).native_settings)
    settings.sessions.leaseSeconds = 10
    db.prepare("UPDATE tools SET native_settings=? WHERE name='shodan-axi'").run(JSON.stringify(settings))
    const preview = await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: input })
    const started = await app.inject({ method: 'POST', url: `${prefix}/start`, headers, payload: { ...input, confirm: preview.json().confirm } })
    const id = started.json().id
    await app.inject({ method: 'POST', url: `${prefix}/${id}/read`, headers, payload: { waitMs: 5000 } })
    expect((await app.inject({ method: 'POST', url: `${prefix}/${id}/extend/preview`, headers, payload: { seconds: 10 } })).statusCode).toBe(400)
    const ext = await app.inject({ method: 'POST', url: `${prefix}/${id}/extend/preview`, headers, payload: { seconds: 2 } })
    const extended = await app.inject({ method: 'POST', url: `${prefix}/${id}/extend`, headers, payload: { confirm: ext.json().confirm } })
    expect(extended.json()).toMatchObject({ state: 'running', expiresAt: started.json().expiresAt + 2000 })
    expect((await app.inject({ method: 'POST', url: `${prefix}/${id}/extend`, headers, payload: { confirm: ext.json().confirm } })).statusCode).toBe(400)
    await vi.advanceTimersByTimeAsync(3000)
    expect((await app.inject({ method: 'GET', url: `${prefix}/${id}?waitMs=5000`, headers })).json()).toMatchObject({ state: 'expired', cleaned: true })
  } finally { await fixture.close(); vi.useRealTimers() }
})

test('multi-instance binding, denial attribution, and instance deletion isolation for sessions and scan collections', async () => {
  const fixture = await sessionFixture(4, 30)
  const { app, db, store, headers, prefix, input } = fixture
  try {
    const settings = JSON.parse((db.prepare("SELECT native_settings FROM tools WHERE name='shodan-axi'").get() as { native_settings: string }).native_settings)
    db.prepare("UPDATE tools SET native_settings=? WHERE name='shodan-axi'").run(JSON.stringify({ ...settings,
      allowedOperations: { ...settings.allowedOperations, scans: ['OP-009'] }, scans: { maxScanCredits: 10, maxRequests: 10 } }))
    const def = store.findInstance('shodan-axi', 'default')!
    const lab = store.createInstance('shodan-axi', { name: 'lab', description: '' }, store.readCredential(def), 'synthetic-development-user', Date.now())
    expect((await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: input })).json()).toMatchObject({ error: { code: 'INSTANCE_REQUIRED' } })
    expect((await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: { ...input, instance: 'missing' } })).json()).toMatchObject({ error: { code: 'INSTANCE_NOT_FOUND' } })
    const pLab = await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: { ...input, instance: 'lab' } })
    expect((await app.inject({ method: 'POST', url: `${prefix}/start`, headers, payload: { ...input, instance: 'default', confirm: pLab.json().confirm } })).statusCode).toBe(400)
    const sLab = await app.inject({ method: 'POST', url: `${prefix}/start`, headers, payload: { ...input, instance: 'lab', confirm: pLab.json().confirm } })
    const pDef = await app.inject({ method: 'POST', url: `${prefix}/preview`, headers, payload: { ...input, instance: 'default' } })
    const sDef = await app.inject({ method: 'POST', url: `${prefix}/start`, headers, payload: { ...input, instance: 'default', confirm: pDef.json().confirm } })

    const scanPrefix = '/v1/tools/shodan-axi/scan-collections'
    // The collecting stream outlives the scan, and the test stops it once the scan is submitted, so no step races a lease.
    const scan = { scope: { kind: 'targets', targets: '192.0.2.1', force: false }, waitSeconds: 30, limit: 10, maxBytes: 4096, idleTimeout: 1000, scanCreditBudget: 1, maxRequests: 1, acceptUnknownCost: true }
    expect((await app.inject({ method: 'POST', url: `${scanPrefix}/preview`, headers, payload: { ...scan, instance: 'lab' } })).json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
    const wLab = store.setInstanceFlags('shodan-axi', 'lab', { readOnly: false }, lab.id, lab.revision, 'synthetic-development-user', Date.now())
    const spLab = await app.inject({ method: 'POST', url: `${scanPrefix}/preview`, headers, payload: { ...scan, instance: 'lab' } })
    expect(spLab.statusCode, spLab.body).toBe(200)
    expect((await app.inject({ method: 'POST', url: `${scanPrefix}/start`, headers, payload: { ...scan, instance: 'default', confirm: spLab.json().confirm } })).statusCode).toBe(400)
    const spLab2 = await app.inject({ method: 'POST', url: `${scanPrefix}/preview`, headers, payload: { ...scan, instance: 'lab' } })
    const ssLab = await app.inject({ method: 'POST', url: `${scanPrefix}/start`, headers, payload: { ...scan, instance: 'lab', confirm: spLab2.json().confirm } })
    expect(ssLab.statusCode, ssLab.body).toBe(200)
    await vi.waitFor(() => expect(db.prepare("SELECT 1 FROM audit WHERE event = 'run-terminal' AND action = 'write' AND outcome = 'completed'").get()).toBeDefined(), { timeout: 30_000, interval: 10 })
    const stream = db.prepare(`SELECT request_id AS id FROM audit WHERE event = 'run-start' AND instance = 'lab' AND arguments LIKE '%"stream"%' ORDER BY id DESC LIMIT 1`).get() as { id: string }
    expect((await app.inject({ method: 'DELETE', url: `${prefix}/${stream.id}`, headers })).json()).toMatchObject({ state: 'closed' })
    let collection = (await app.inject({ method: 'GET', url: `${scanPrefix}/${ssLab.json().id}?waitMs=5000`, headers })).json()
    while (collection.state === 'running') collection = (await app.inject({ method: 'GET', url: `${scanPrefix}/${ssLab.json().id}?waitMs=5000`, headers })).json()
    expect(collection).toMatchObject({ state: 'completed', result: { scanId: 'synthetic-scan' } })

    store.deleteInstance('shodan-axi', 'lab', wLab.id, wLab.revision)
    await app.inject({ method: 'GET', url: `${prefix}/${sLab.json().id}`, headers })
    expect((await app.inject({ method: 'GET', url: `${prefix}/${sLab.json().id}`, headers })).statusCode).toBe(404)
    expect((await app.inject({ method: 'GET', url: `${prefix}/${sDef.json().id}`, headers })).json()).toMatchObject({ instance: 'default', cleaned: false })
  } finally { await fixture.close() }
})
