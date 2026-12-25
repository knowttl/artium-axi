import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createAzAdapter } from '../../src/server/adapters/az.js'
import { createBeyondtrustAdapter } from '../../src/server/adapters/beyondtrust.js'
import { createCheckpointAdapter } from '../../src/server/adapters/checkpoint.js'
import { createGiteaAdapter } from '../../src/server/adapters/gitea.js'
import { createHaAdapter } from '../../src/server/adapters/ha.js'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { createLdapAdapter } from '../../src/server/adapters/ldap.js'
import { createProxmoxAdapter } from '../../src/server/adapters/proxmox.js'
import { createTechnitiumAdapter } from '../../src/server/adapters/technitium.js'
import { createTenableAdapter } from '../../src/server/adapters/tenable.js'
import { createUnifiAdapter } from '../../src/server/adapters/unifi.js'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import type { MutableCredentialStore, ToolName } from '../../src/server/store/credential-store.js'
import { fakeTool } from '../fake-tool/tool.js'
import { FakeTokenTransport, azureTestTenant, azureTestToken } from '../fixtures/azure-token-transport.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let store: MutableCredentialStore
let adapters: Adapter<unknown>[]
let basePrepares: Adapter<unknown>['prepare'][]
let resetStore: () => void
let headers: { authorization: string }
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

const credentials: Partial<Record<ToolName, { value: Record<string, unknown>, secret: string, readArgs: string[], writeArgs?: string[] }>> = {
  'ha-axi': { value: { origin: 'https://home.example', token: 'CANARY-ha-token' }, secret: 'CANARY-ha-token', readArgs: ['actions', 'list'] },
  'beyondtrust-axi': { value: { host: 'example.pm.beyondtrustcloud.com', clientId: 'synthetic-client', clientSecret: 'CANARY-bt-secret' }, secret: 'CANARY-bt-secret', readArgs: ['about'] },
  'technitium-axi': { value: { origin: 'https://dns.example', auth: 'token', tokenKind: 'api', token: 'CANARY-tech-token' }, secret: 'CANARY-tech-token', readArgs: ['zone', 'list'] },
  'checkpoint-axi': { value: { region: 'us', clientId: 'synthetic-client', clientSecret: 'CANARY-cp-secret' }, secret: 'CANARY-cp-secret', readArgs: ['doctor'] },
  'hybrid-axi': { value: { apiKey: 'CANARY-hybrid-key' }, secret: 'CANARY-hybrid-key', readArgs: ['doctor'] },
  'proxmox-axi': { value: { origin: 'https://cluster.example', auth: 'api-token', tokenId: 'reader@pve!auto', token: 'CANARY-pve-token' }, secret: 'CANARY-pve-token', readArgs: ['home'] },
  'tenable-axi': { value: { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, secret: 'CANARY-tenable-secret', readArgs: ['asset', 'list'] },
  'vectra-axi': { value: { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example', auth: 'token', token: 'CANARY-vectra-token' }, secret: 'CANARY-vectra-token', readArgs: ['host', 'list'] },
  'ldap-axi': { value: { url: 'ldaps://directory.test:636', auth: 'simple', bindDn: 'uid=reader', bindPassword: 'CANARY-ldap-password' }, secret: 'CANARY-ldap-password', readArgs: ['user', 'list'] },
  'unifi-axi': { value: { origin: 'https://controller.example', apiKey: 'CANARY-unifi-key' }, secret: 'CANARY-unifi-key', readArgs: ['site', 'list'] },
  'gitea-axi': { value: { origin: 'https://forge.example', tokenOrigin: 'https://forge.example', token: 'CANARY-gitea-token' }, secret: 'CANARY-gitea-token', readArgs: ['repo', 'list'] },
  'az-axi': { value: { tenantId: azureTestTenant, clientId: '22222222-2222-4222-8222-222222222222', auth: 'secret', clientSecret: 'CANARY-az-secret', subscriptions: ['synthetic-sub'] }, secret: 'CANARY-az-secret', readArgs: ['resource', 'list'] },
}

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-tools-e2e-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  store = createCredentialStore(db, provider)
  const source = new EmbeddedSecretSource(store)
  const network = new FakeTokenTransport()
  network.response = { access_token: azureTestToken, token_type: 'Bearer', expires_in: 3600 }
  const cache = new AzureTokenCache(network)
  adapters = [
    createHaAdapter(source), createBeyondtrustAdapter(source, join(directory, 'bt-writes.log')), createTechnitiumAdapter(source),
    createCheckpointAdapter(source, join(directory, 'cp-writes.log')), createHybridAdapter(source, join(directory, 'hybrid-writes.log')), createProxmoxAdapter(source),
    createTenableAdapter(source, join(directory, 'tenable-writes.log')), createVectraAdapter(source, join(directory, 'vectra-writes.log')),
    createLdapAdapter(source), createUnifiAdapter(source), createGiteaAdapter(source, join(directory, 'gitea-writes.log')),
    createAzAdapter(source, join(directory, 'az-writes.log'), cache),
  ] as unknown as Adapter<unknown>[]
  basePrepares = adapters.map(a => a.prepare.bind(a))
  for (const [tool, spec] of Object.entries(credentials) as [ToolName, NonNullable<(typeof credentials)[ToolName]>][]) {
    db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool)
    store.replaceCredential(tool, spec.value, 0, actor, Date.now())
  }
  app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db, Date.now, () => {}),
    adapters, credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, actor)}` }
  resetStore = createStoreSnapshot(db)
})

beforeEach(() => {
  resetStore()
  for (let i = 0; i < adapters.length; i++) {
    const adapter = adapters[i]!
    const prepare = basePrepares[i]!
    vi.spyOn(adapter, 'prepare').mockImplementation(async (args, ref, input) => {
      const call = await prepare(args, ref, input)
      return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, 'print', `ok:${adapter.name}`], limits: { timeoutMs: 5000 } }
    })
  }
})
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test.each(Object.entries(credentials) as [ToolName, NonNullable<(typeof credentials)[ToolName]>][])(
  '%s executes audited read end-to-end and redacts secrets from output and audit',
  async (tool, { secret, readArgs }) => {
    const res = await app.inject({ method: 'POST', url: `/v1/tools/${tool}/run`, headers, payload: { args: readArgs } })
    expect(res.statusCode, res.body).toBe(200)
    expect(res.json().exitCode).toBe(0)
    expect(res.body).not.toContain(secret)
    const auditRows = db.prepare('SELECT event, outcome FROM audit WHERE tool = ? ORDER BY id').all(tool)
    expect(auditRows.length).toBeGreaterThanOrEqual(2)
    expect(JSON.stringify(auditRows)).not.toContain(secret)
  },
)

test('Proxmox named instance selection routes to the requested instance and rejects unknown instances', async () => {
  store.createInstance('proxmox-axi', { name: 'lab', description: 'Lab PVE' },
    { origin: 'https://lab-pve.example', auth: 'api-token', tokenId: 'lab@pve!auto', token: 'CANARY-lab-pve-token' }, actor, Date.now())
  const ok = await app.inject({ method: 'POST', url: '/v1/tools/proxmox-axi/run', headers, payload: { args: ['home'], instance: 'lab' } })
  expect(ok.statusCode, ok.body).toBe(200)
  expect(ok.body).not.toContain('CANARY-lab-pve-token')
  const missing = await app.inject({ method: 'POST', url: '/v1/tools/proxmox-axi/run', headers, payload: { args: ['home'], instance: 'nonexistent' } })
  expect([400, 404]).toContain(missing.statusCode)
})

test('write-gate blocks mutating commands when writes are disabled across write-capable tools', async () => {
  for (const [tool, writeArgs] of [
    ['ha-axi', ['actions', 'call', 'light.turn_on', '--confirm']],
    ['proxmox-axi', ['task', 'cancel', '--confirm']],
    ['az-axi', ['api', 'PUT', '/subscriptions/synthetic-sub/resourceGroups/rg']],
  ] as const) {
    const res = await app.inject({ method: 'POST', url: `/v1/tools/${tool}/run`, headers, payload: { args: [...writeArgs] } })
    expect(res.statusCode, `${tool}: ${res.body}`).toBeGreaterThanOrEqual(400)
    expect(res.statusCode).toBeLessThan(500)
  }
})
