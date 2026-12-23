import { createHash } from 'node:crypto'
import { decode } from '@toon-format/toon'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createKubernetesAdapter } from '../../src/server/adapters/kubernetes.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { replaceRoleAccess, setPersonRole } from '../../src/server/store/role-access.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { withFakeService } from '../fake-service/fixture.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

const prefix = '/v1/tools/kubernetes-axi/workspaces'
const user = 'synthetic-development-user'
const secret = 'CANARY-workspace-credential+/='
const binary = Buffer.from([0, 255, 254, 128, 13, 10, 1, 0])
const digest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex')
const descriptor = (path: string, bytes = binary) => ({ path, bytes: bytes.length, sha256: digest(bytes) })

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
let headers: { authorization: string }
let adapter: Adapter<unknown>
let credentials: MutableCredentialStore

beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'artium-workspaces-test-'))
  const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
  db = openStore(join(directory, 'data', 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'kubernetes-axi'")
  credentials = createCredentialStore(db, key)
  credentials.replaceCredential('kubernetes-axi', { origin: 'https://127.0.0.1:1', auth: 'token',
    namespace: 'synthetic', certificateAuthority: 'CANARY-CA-PEM', token: secret }, 0, user, Date.now())
  adapter = await createKubernetesAdapter(new EmbeddedSecretSource(credentials),
    join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'), join(directory, 'requests'))
  app = createApp({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'calls')),
    resolver: new SharedIdentityResolver(credentials, db), adapters: [adapter], credentialStore: credentials, environment: {} })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, user)}` }
  await app.ready()
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); await rm(directory, { recursive: true, force: true }) })

test('workspace create, upload, digest verification, traversal rejection, and ownership isolation', async () => {
  const created = await app.inject({ method: 'POST', url: prefix, headers, payload: { files: [descriptor('nested/input.bin')], lifetimeSeconds: 300 } })
  expect(created.statusCode, created.body).toBe(200)
  const id = created.json<{ id: string }>().id

  // Valid upload succeeds
  const uploaded = await app.inject({ method: 'PUT', url: `${prefix}/${id}/files/nested/input.bin`,
    headers: { ...headers, 'content-type': 'application/octet-stream' }, payload: binary })
  expect(uploaded.statusCode, uploaded.body).toBe(200)

  // Wrong digest on a fresh workspace is rejected
  const created2 = await app.inject({ method: 'POST', url: prefix, headers, payload: { files: [descriptor('nested/input.bin')], lifetimeSeconds: 300 } })
  const badDigest = await app.inject({ method: 'PUT', url: `${prefix}/${created2.json().id}/files/nested/input.bin`,
    headers: { ...headers, 'content-type': 'application/octet-stream' }, payload: Buffer.from('wrong') })
  expect(badDigest.statusCode).toBe(400)

  // Path traversal rejected
  const traversal = await app.inject({ method: 'POST', url: prefix, headers, payload: { files: [descriptor('../escape.bin')], lifetimeSeconds: 300 } })
  expect(traversal.statusCode).toBe(400)

  // Read-only delegated token cannot create workspaces
  const ro = createDelegation(db, user, { label: 'RO', scope: { tools: [{ tool: 'kubernetes-axi' }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600_000 }, [adapter])
  const roHeaders = { authorization: `Bearer ${exchangeDelegation(db, ro.token).accessToken}` }
  expect((await app.inject({ method: 'POST', url: prefix, headers: roHeaders, payload: { files: [descriptor('a.bin')], lifetimeSeconds: 300 } })).statusCode).toBe(403)
})

test('read-only Kubernetes permits server-dry-run and preview while denying confirmation', async () => withFakeService(async ({ directory: fakeDirectory, port, send }) => {
  const ref = credentials.findCredential('kubernetes-axi')!
  credentials.replaceCredential('kubernetes-axi', { origin: `https://localhost:${port}`, auth: 'token', namespace: 'synthetic',
    certificateAuthority: await readFile(join(fakeDirectory, 'ca.crt'), 'utf8'), token: 'CANARY-kubernetes-token' }, ref.revision!, user, Date.now())
  db.exec(`UPDATE tools SET native_settings = '{"allowWrites":true,"acquireCredential":true}' WHERE name = 'kubernetes-axi';
    UPDATE credentials SET read_only = 1 WHERE tool = 'kubernetes-axi'`)
  const run = (args: string[]) => app.inject({ method: 'POST', url: '/v1/tools/kubernetes-axi/run', headers, payload: { args } })
  const dry = await run(['server-dry-run', '--', 'create', 'configmap', 'synthetic-dry', '--from-literal=mode=dry'])
  expect(dry.json(), dry.body).toMatchObject({ exitCode: 0 })
  expect(JSON.parse(await send('/__evidence')).mutations).toBe(0)
  const prepared = decode((await run(['prepare', '--', 'create', 'token', 'synthetic-account', '--duration=600s'])).json().stdout) as { request: string }
  expect((await run(['preview', prepared.request])).json()).toMatchObject({ exitCode: 0 })
  expect((await run(['confirm', prepared.request])).statusCode).toBe(400)
}))

test('in the role model a Read only holder opens their own saved preview, also on a locked instance, and still cannot confirm it', async () => withFakeService(async ({ directory: fakeDirectory, port, send }) => {
  const ref = credentials.findCredential('kubernetes-axi')!
  credentials.replaceCredential('kubernetes-axi', { origin: `https://localhost:${port}`, auth: 'token', namespace: 'synthetic',
    certificateAuthority: await readFile(join(fakeDirectory, 'ca.crt'), 'utf8'), token: 'CANARY-kubernetes-token' }, ref.revision!, user, Date.now())
  const id = credentials.findCredential('kubernetes-axi')!.id
  db.exec(`UPDATE tools SET native_settings = '{"allowWrites":true}' WHERE name = 'kubernetes-axi'; UPDATE credentials SET read_only = 0 WHERE tool = 'kubernetes-axi'`)
  const level = (instanceLevel: 'read' | 'write') => replaceRoleAccess(db, 'synthetic-role', { tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { [id]: instanceLevel } } }, sshHosts: {} }, null, Date.now())
  level('write'); setPersonRole(db, user, { roleId: 'synthetic-role', ruleId: null }); db.exec("UPDATE access_settings SET access_model = 'trial'")
  const run = (args: string[]) => app.inject({ method: 'POST', url: '/v1/tools/kubernetes-axi/run', headers, payload: { args } })
  const preparing = await run(['prepare', '--', 'create', 'configmap', 'synthetic-preview', '--from-literal=mode=preview'])
  expect(preparing.json(), preparing.body).toMatchObject({ exitCode: 0 })
  const { request } = decode(preparing.json().stdout) as { request: string }
  level('read')
  const opened = await run(['preview', request])
  expect(opened.json(), opened.body).toMatchObject({ exitCode: 0 })
  const confirmDigest = /digest: ?"?([a-f0-9]{64})/.exec(opened.json().stdout)?.[1]
  expect(confirmDigest, opened.json().stdout).toMatch(/^[a-f0-9]{64}$/)
  expect((await run(['confirm', request, '--digest', confirmDigest!])).json()).toMatchObject({ error: { code: 'READ_ONLY_ACCESS' } })
  db.exec("UPDATE credentials SET read_only = 1 WHERE tool = 'kubernetes-axi'"); level('write')
  expect((await run(['preview', request])).json()).toMatchObject({ exitCode: 0 })
  expect(JSON.parse(await send('/__evidence')).mutations).toBe(0)
}))

