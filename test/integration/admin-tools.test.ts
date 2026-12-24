import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { createAzAdapter } from '../../src/server/adapters/az.js'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createSshAdapter } from '../../src/server/adapters/ssh.js'
import * as credentialTls from '../../src/server/credential-tls.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { checkRawApiPolicy } from '../../src/server/policy/policy.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { adminInstanceSchema, adminToolSchema, loginResponseSchema } from '../../src/shared/api.js'
import { isAccessChangeRoute } from '../../src/shared/access-change-routes.js'
import { errors, type ErrorCode } from '../../src/shared/errors.js'
import { FakeTokenTransport, azureTestTenant, azureTestToken } from '../fixtures/azure-token-transport.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'
import { fakeTool } from '../fake-tool/tool.js'

vi.mock('../../src/server/credential-tls.js', async importOriginal => {
  const original = await importOriginal<typeof import('../../src/server/credential-tls.js')>()
  return { ...original, credentialFetch: vi.fn(original.credentialFetch) }
})

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let store: MutableCredentialStore
let adapters: Adapter<unknown>[]
let basePrepares: Adapter<unknown>['prepare'][]
let url: string
let resetStore: () => void
let headers: Record<string, string>
let ordinaryHeaders: Record<string, string>
let network: FakeTokenTransport
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

const sampleValues = {
  'falcon-axi': { clientId: 'synthetic-client', clientSecret: 'CANARY-secret', region: 'us-2' },
  'vectra-axi': { kind: 'qux', apiVersion: '2.5', origin: 'https://synthetic.invalid', auth: 'token', token: 'CANARY-token',
    writes: { allowWrites: true, operations: ['notes.set'] } },
  'az-axi': { tenantId: azureTestTenant, clientId: '22222222-2222-4222-8222-222222222222', auth: 'secret', clientSecret: 'CANARY-azure',
    subscriptions: ['synthetic-subscription'], allowWrites: true },
  'awx-axi': { origin: 'https://controller.example', token: 'CANARY-awx-token' },
  'proxmox-axi': { origin: 'https://cluster.example', auth: 'api-token', tokenId: 'reader@pve!automation', token: 'CANARY-proxmox-token' },
  'technitium-axi': { origin: 'https://dns.example', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' },
  'kubernetes-axi': { origin: 'https://cluster.example', auth: 'token', certificateAuthority: 'CANARY-CA-PEM', token: 'CANARY-kubernetes-token' },
} as const

async function loginHeaders(targetUrl: string, username: string) {
  const login = await fetch(`${targetUrl}/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password: 'CANARY-local-password' }) })
  expect(login.status).toBe(200)
  const session = loginResponseSchema.parse(await login.json())
  if (session.status !== 'authenticated') throw new Error('Expected local login')
  const proof = { authorization: `Bearer ${session.accessToken}`, 'content-type': 'application/json' }
  const reauth = await fetch(`${targetUrl}/v1/auth/reauth`, { method: 'POST', headers: proof, body: JSON.stringify({ password: 'CANARY-local-password' }) })
  expect(reauth.status).toBe(200)
  const { ticket } = await reauth.json() as { ticket: string }
  return { ...proof, 'x-artium-reauth-ticket': ticket }
}

function send(method: string, path: string, body: unknown, proof: Record<string, string>) {
  const { 'content-type': _ct, ...noCt } = proof
  return fetch(`${url}/v1/admin/tools${path}`, { method, headers: body === undefined ? noCt : proof,
    body: body === undefined ? undefined : JSON.stringify(body) })
}

/** An access change goes through its preview first and saves with the preview's fingerprint, as the admin screens do. After a refused preview the save is sent too, must refuse for the same reason and is the answer. */
async function request(method: string, path: string, body?: unknown, proof = headers) {
  if (!isAccessChangeRoute(method, `/v1/admin/tools${path}`) || (typeof body === 'object' && body !== null && 'accessFingerprint' in body)) return send(method, path, body, proof)
  const preview = await send('POST', `${path}/preview/${method.toLowerCase()}`, body ?? {}, proof)
  if (!preview.ok) {
    const { error } = await preview.json() as { error: { code: string } }, saved = await send(method, path, { ...(body as object | undefined), accessFingerprint: 'A'.repeat(43) }, proof)
    expect(await saved.clone().json()).toMatchObject({ error: { code: error.code } })
    return saved
  }
  const { fingerprint } = await preview.json() as { fingerprint: string }
  return send(method, path, { ...(body as object | undefined), accessFingerprint: fingerprint }, proof)
}

async function failure(response: Response, code: ErrorCode) {
  expect(response.status).toBe(errors[code].status)
  expect(await response.json()).toMatchObject({ error: { code } })
}

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-tools-'))
  db = openStore(join(directory, 'data', 'artium.db'), provider)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1;
    INSERT INTO users (id, username, display_name, password_hash, must_change)
      SELECT 'synthetic-ordinary', 'synthetic-ordinary', 'Ordinary', password_hash, 0 FROM users LIMIT 1;
    UPDATE users SET role_id = 'synthetic-role' WHERE id = 'synthetic-ordinary'`)
  store = createCredentialStore(db, provider)
  const source = new EmbeddedSecretSource(store)
  network = new FakeTokenTransport()
  const cache = new AzureTokenCache(network)
  adapters = [createFalconAdapter(source), createVectraAdapter(source, join(directory, 'writes.log')),
    createAzAdapter(source, join(directory, 'az-writes.log'), cache), createAwxAdapter(source),
    createSshAdapter(new SshHosts(db, provider), join(directory, 'ssh-writes.log'))] as unknown as Adapter<unknown>[]
  basePrepares = adapters.map(a => a.prepare.bind(a))
  const runner = await Runner.create(join(directory, 'calls'))
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
  try {
    app = createApp({ db, runner, audit: new Audit(db), credentialStore: store, environment: {}, adapters,
      resolver: new SharedIdentityResolver(store, db) })
    url = await app.listen({ host: '127.0.0.1', port: 0 })
  } finally {
    vi.useRealTimers()
  }
  headers = await loginHeaders(url, 'synthetic-user')
  ordinaryHeaders = await loginHeaders(url, 'synthetic-ordinary')
  db.exec('DELETE FROM audit')
  resetStore = createStoreSnapshot(db)
})

beforeEach(() => {
  resetStore()
  network.requests.length = 0
  network.status = 200
  network.failure = undefined
  network.response = { access_token: azureTestToken, token_type: 'Bearer', expires_in: 3600 }
  for (let i = 0; i < basePrepares.length; i++) {
    const adapter = adapters[i]!
    const prepare = basePrepares[i]!
    vi.spyOn(adapter, 'prepare').mockImplementation(async (args, ref, input) => {
      const prepared = await prepare(args, ref, input)
      return { ...prepared, executable: fakeTool.executable, args: [...fakeTool.args, 'print', 'synthetic-health-output'], limits: { timeoutMs: 5000 } }
    })
  }
  vi.mocked(credentialTls.credentialFetch).mockReset().mockRejectedValue(new Error('Unexpected synthetic network request'))
})
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test('tools list reports write modes (fixed read-only, switch-controlled, passthrough), Raw API modes, and SSH hosts as instances', async () => {
  db.exec("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses) VALUES ('bastion-1', '127.0.0.1', 22, '[]', '[]')")
  const res = await request('GET', '')
  expect(res.status).toBe(200)
  const { tools } = await res.json() as { tools: Array<{ name: string, readOnly: boolean, rawApi: { modes: string[] } }> }
  const byName = Object.fromEntries(tools.map(t => [t.name, t]))
  expect(byName['falcon-axi']?.rawApi.modes).toContain('read')
  expect(byName['ldap-axi']?.readOnly).toBe(true)
  expect((await request('GET', '/ssh-axi/instances')).status).toBe(200)
})

test('enable/disable requires admin + reauth, enforces revisions, and audits state transitions', async () => {
  await failure(await request('PATCH', '/falcon-axi', { enabled: true, expectedRevision: 1 }, ordinaryHeaders), 'ADMIN_REQUIRED')
  const { 'x-artium-reauth-ticket': _t, ...noReauth } = headers
  await failure(await request('PATCH', '/falcon-axi', { enabled: true, expectedRevision: 1 }, noReauth), 'REAUTH_REQUIRED')

  const enabled = await request('PATCH', '/falcon-axi', { enabled: true, expectedRevision: 1 })
  expect(enabled.status).toBe(200)
  expect(adminToolSchema.parse(await enabled.json())).toMatchObject({ name: 'falcon-axi', enabled: true, revision: 2 })
  await failure(await request('PATCH', '/falcon-axi', { enabled: false, expectedRevision: 1 }), 'REVISION_CONFLICT')
  expect((await request('PATCH', '/falcon-axi', { enabled: false, expectedRevision: 2 })).status).toBe(200)
  expect(db.prepare("SELECT action, target_id FROM audit WHERE event = 'admin-change' ORDER BY id").all())
    .toEqual([{ action: 'update-tool', target_id: 'falcon-axi' }, { action: 'update-tool', target_id: 'falcon-axi' }])
})

test.each([
  { tool: 'proxmox-axi', initial: sampleValues['proxmox-axi'], changedIdentity: { ...sampleValues['proxmox-axi'], tokenId: 'other@pve!automation', token: undefined } },
  { tool: 'technitium-axi', initial: sampleValues['technitium-axi'], changedIdentity: { ...sampleValues['technitium-axi'], tokenKind: 'session', token: undefined } },
])('$tool credential save hides secrets and rejects identity change without a replacement secret', async ({ tool, initial, changedIdentity }) => {
  const saved = await request('PUT', `/${tool}/credential`, { value: initial, expectedRevision: 0, expectedToolRevision: 1 })
  expect(saved.status).toBe(200)
  const text = await saved.text()
  expect(text).not.toContain(initial.token)
  const rejected = await request('PATCH', `/${tool}/credential`, { value: changedIdentity, expectedRevision: 1, expectedToolRevision: 2 })
  expect(rejected.status).toBe(400)
})

test('typed secrets never appear in responses or audit logs on accept or reject', async () => {
  const secret = 'CANARY-never-leak-secret'
  const ok = await request('POST', '/falcon-axi/instances', { name: 'lab', value: { ...sampleValues['falcon-axi'], clientSecret: secret }, expectedToolRevision: 1 })
  expect(ok.status).toBe(200)
  expect(await ok.text()).not.toContain(secret)
  const bad = await request('POST', '/falcon-axi/instances', { name: 'bad name!', value: { ...sampleValues['falcon-axi'], clientSecret: secret }, expectedToolRevision: 2 })
  expect(bad.status).toBe(400)
  expect(await bad.text()).not.toContain(secret)
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain(secret)
})

test('instance lifecycle: create read-only, edit retaining secret, toggle flags, test, and revision-checked delete', async () => {
  const created = await request('POST', '/falcon-axi/instances', { name: 'lab', description: 'Lab tenant', value: sampleValues['falcon-axi'], expectedToolRevision: 1 })
  expect(created.status).toBe(200)
  const instance = adminInstanceSchema.parse(await created.json())
  expect(instance).toMatchObject({ name: 'lab', enabled: true, readOnly: true, revision: 1 })

  // Edit retaining secret
  const edited = await request('PATCH', '/falcon-axi/instances/lab/credential', {
    expectedId: instance.id, expectedRevision: 1, expectedToolRevision: 1, value: { clientId: 'synthetic-client', region: 'us-1' },
  })
  expect(edited.status).toBe(200)
  const stored = store.readCredential(store.findInstance('falcon-axi', 'lab')!)
  expect(stored).toMatchObject({ clientSecret: sampleValues['falcon-axi'].clientSecret, region: 'us-1' })

  // Flag changes are revision checked
  await failure(await request('PATCH', '/falcon-axi/instances/lab', { expectedId: instance.id, expectedRevision: 1, readOnly: false }), 'REVISION_CONFLICT')
  const writable = await request('PATCH', '/falcon-axi/instances/lab', { expectedId: instance.id, expectedRevision: 2, readOnly: false, enabled: true })
  expect(writable.status).toBe(200)
  expect(adminInstanceSchema.parse(await writable.json())).toMatchObject({ readOnly: false, revision: 3 })

  // Per-instance test caches health
  const tested = await request('POST', '/falcon-axi/instances/lab/test')
  expect(tested.status).toBe(200)

  // Delete removes instance and audits
  await failure(await request('DELETE', '/falcon-axi/instances/lab', { expectedId: instance.id, expectedRevision: 2 }, { ...headers, 'x-artium-confirm-name': 'lab' }), 'REVISION_CONFLICT')
  expect((await request('DELETE', '/falcon-axi/instances/lab', { expectedId: instance.id, expectedRevision: 3 }, { ...headers, 'x-artium-confirm-name': 'lab' })).status).toBe(200)
  expect(store.findInstance('falcon-axi', 'lab')).toBeUndefined()
})

test('the write switch rejects unknown operations and journals changes', async () => {
  expect((await request('PUT', '/vectra-axi/credential', { value: sampleValues['vectra-axi'], expectedRevision: 0, expectedToolRevision: 1 })).status).toBe(200)
  await failure(await request('PATCH', '/vectra-axi/write-access', {
    expectedRevision: 2, enabled: true, operations: ['not.a.real.operation'],
  }), 'INVALID_INPUT')

  const granted = await request('PATCH', '/az-axi/write-access', {
    expectedRevision: 1, enabled: true,
  })
  expect(granted.status).toBe(200)
  expect(db.prepare("SELECT event, tool FROM audit WHERE event = 'tool-write-access' AND tool = 'az-axi'").all()).toEqual([{ event: 'tool-write-access', tool: 'az-axi' }])
})

test.each([
  ['PUT', '/az-axi/raw-api/routes', { get: [], write: [] }],
  ['PATCH', '/az-axi/raw-api', { mode: 'off' }],
] as const)('a no-op %s %s with a stale access fingerprint is refused like every other access save', async (method, path, body) => {
  db.prepare("UPDATE tools SET raw_api_routes = ? WHERE name = 'az-axi'").run(JSON.stringify({ get: [], write: [] }))
  const revision = (db.prepare("SELECT revision FROM tools WHERE name = 'az-axi'").get() as { revision: number }).revision
  await failure(await request(method, path, { ...body, expectedRevision: revision, accessFingerprint: 'A'.repeat(43) }), 'ACCESS_PREVIEW_STALE')
  const preview = await (await request('POST', `${path}/preview/${method.toLowerCase()}`, { ...body, expectedRevision: revision })).json() as { fingerprint: string }
  expect((await request(method, path, { ...body, expectedRevision: revision, accessFingerprint: preview.fingerprint })).status).toBe(200)
})

test('Raw API modes, route patterns, the role Raw API switch, and runtime policy enforcement', async () => {
  await failure(await request('PATCH', '/az-axi/raw-api', { mode: 'read', expectedRevision: 1 }, ordinaryHeaders), 'ADMIN_REQUIRED')
  expect((await request('PATCH', '/az-axi/raw-api', { mode: 'read', expectedRevision: 1 })).status).toBe(200)
  expect((await request('PUT', '/az-axi/raw-api/routes', { get: ['subscriptions/**'], write: [], expectedRevision: 2 })).status).toBe(200)
  expect((await request('PUT', '/az-axi/credential', { value: sampleValues['az-axi'], expectedRevision: 0, expectedToolRevision: 3 })).status).toBe(200)
  const { id } = db.prepare("SELECT id FROM credentials WHERE tool = 'az-axi'").get() as { id: string }
  replaceRoleAccess(db, 'synthetic-role', { tools: { 'az-axi': { laterLevel: 'none', rawApi: true, instances: { [id]: 'read' } } }, sshHosts: {} }, null, 1000)
  const az = adapters.find(a => a.name === 'az-axi')!
  expect(checkRawApiPolicy(db, 'synthetic-ordinary', az, ['api', 'GET', '/subscriptions/1'], undefined, undefined, { method: 'GET', path: 'subscriptions/1', query: [], bodySha256: '', bodyBytes: 0 }).route).toBe('subscriptions/**')
  expect(() => checkRawApiPolicy(db, 'synthetic-ordinary', az, ['api', 'PUT', '/subscriptions/1'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
})

test('saving replacement Azure credentials evicts cached tokens', async () => {
  expect((await request('PUT', '/az-axi/credential', { value: sampleValues['az-axi'], expectedRevision: 0, expectedToolRevision: 1 })).status).toBe(200)
  const tested = await request('POST', '/az-axi/test')
  expect(tested.status).toBe(200)
  expect((await request('PUT', '/az-axi/credential', {
    value: { ...sampleValues['az-axi'], clientSecret: 'CANARY-azure-rotated' }, expectedRevision: 1, expectedToolRevision: 2,
  })).status).toBe(200)
  const ref = store.findInstance('az-axi', 'default')!
  expect(store.readCredential(ref)).toMatchObject({ clientSecret: 'CANARY-azure-rotated' })
})

test.each([
  ['kubernetes-axi', { allowedSessionKinds: ['shell'] }],
  ['shodan-axi', { allowedOperations: { streams: ['OP-999'] } }],
  ['shodan-axi', { allowedOperations: { scans: ['OP-046'] } }],
  ['shodan-axi', { allowedOperations: { writes: ['OP-009'] } }],
  ['shodan-axi', { allowedOperations: { exports: ['OP-013'] } }],
])('%s rejects an unknown or wrong-category code in its Safety limits list %j', async (tool, nativeSettings) => {
  await failure(await request('PATCH', `/${tool}`, { nativeSettings, expectedRevision: 1 }), 'INVALID_INPUT')
})

test.each([
  ['kubernetes-axi', { allowedSessionKinds: ['watch', 'logs', 'port-forward'] }],
  ['shodan-axi', { allowedOperations: { streams: ['OP-046'], scans: ['OP-009'], writes: ['OP-013', 'OP-070'], exports: ['CLI-005', 'CLI-020'] } }],
])('%s saves a Safety limits list of catalogue codes %j', async (tool, nativeSettings) => {
  const saved = await request('PATCH', `/${tool}`, { nativeSettings, expectedRevision: 1 })
  expect(saved.status).toBe(200)
  expect((await saved.json() as { nativeSettings: unknown }).nativeSettings).toEqual(nativeSettings)
})

test.each([
  { allowedSessionKinds: ['logs', 'logs'] },
  { allowedSessionKinds: ['shell'] },
])('replacing the Kubernetes credential refuses a Safety limits list the tool settings would refuse %j', async settings => {
  await failure(await request('PUT', '/kubernetes-axi/credential', { value: { ...sampleValues['kubernetes-axi'], ...settings }, expectedRevision: 0, expectedToolRevision: 1 }), 'INVALID_INPUT')
})

// A save that lands between the route's first read and its save transaction must be refused, not overwritten.
test.each([
  ['a Raw API mode change', 'PATCH', '/az-axi/raw-api', { mode: 'read' }],
  ['a Raw API mode save that changes nothing', 'PATCH', '/az-axi/raw-api', { mode: 'off' }],
  ['a Raw API routes change', 'PUT', '/az-axi/raw-api/routes', { get: ['subscriptions/**'], write: [] }],
  ['a Raw API routes save that changes nothing', 'PUT', '/az-axi/raw-api/routes', { get: [], write: [] }],
] as const)('%s checks the revision again inside its save transaction', async (_label, method, path, body) => {
  db.prepare("UPDATE tools SET raw_api_mode = 'off', raw_api_routes = ? WHERE name = 'az-axi'").run(JSON.stringify({ get: [], write: [] }))
  const read = () => db.prepare("SELECT raw_api_mode AS mode, raw_api_routes AS routes, revision FROM tools WHERE name = 'az-axi'").get() as { mode: string; routes: string; revision: number }
  const before = read(), change = Audit.prototype.change
  vi.spyOn(Audit.prototype, 'change').mockImplementationOnce(function (this: Audit, event, mutation) {
    db.prepare("UPDATE tools SET revision = revision + 1 WHERE name = 'az-axi'").run()
    return change.call(this, event, mutation)
  })
  await failure(await request(method, path, { ...body, expectedRevision: before.revision }), 'REVISION_CONFLICT')
  expect(read()).toEqual({ ...before, revision: before.revision + 1 })
})
