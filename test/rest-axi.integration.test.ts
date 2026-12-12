import { mkdtempSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { decode } from '@toon-format/toon'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../src/server/app.js'
import { createRestAdapter, executeRestRequest, validateAndBuildRestTarget } from '../src/server/adapters/rest.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { createRestInstanceConfigSchema, type RestAuth, type RestInstanceConfig, type ValidatedRestTarget } from '../src/shared/rest-axi.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { allowRawApi, issueTestAccessToken, seedToolUser } from './fixtures/tokens.js'

// Compile-time branded target & auth-schema witnesses
const typeConfig: RestInstanceConfig = createRestInstanceConfigSchema().parse({
  baseUrl: 'https://api.example.test/v1',
  auth: { type: 'oauth2-client-credentials', tokenUrl: 'https://auth.example.test/oauth/token', clientId: 'id', clientSecret: 'CANARY-secret', scope: 'items.read' },
})
const typeTarget: ValidatedRestTarget = validateAndBuildRestTarget(typeConfig, { method: 'GET', rawPath: '/items', query: [['limit', '5']] })
export const acType01Witness = () => executeRestRequest(typeTarget, { config: typeConfig, callerHeaders: [] })
export const acType02RejectRawPath = () =>
  // @ts-expect-error raw path string cannot be passed to executeRestRequest
  executeRestRequest('/items', { config: typeConfig, callerHeaders: [] })
// @ts-expect-error api-key auth requires header/query placement
export const acType02RejectMissingApiKeyIn: RestAuth = { type: 'api-key', name: 'X-Api-Key', value: 'CANARY-api-key' }

interface UpstreamHit { method: string; url: string; authorization?: string; apiKey?: string; body: string }

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let store: ReturnType<typeof createCredentialStore>
let upstream: ReturnType<typeof createHttpServer>
let upstreamOrigin: string
let resetStore: () => void
let headers: { authorization: string }
const hits: UpstreamHit[] = []
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

const authCases = [
  { name: 'bearer', auth: { type: 'bearer', token: 'CANARY-bearer-secret' } as RestAuth, secret: 'CANARY-bearer-secret', check: (h: UpstreamHit) => h.authorization === 'Bearer CANARY-bearer-secret' },
  { name: 'header-key', auth: { type: 'api-key', in: 'header', name: 'X-Service-Key', prefix: 'ApiKey ', value: 'CANARY-header-key' } as RestAuth, secret: 'CANARY-header-key', check: (h: UpstreamHit) => h.apiKey === 'ApiKey CANARY-header-key' },
  { name: 'query-key', auth: { type: 'api-key', in: 'query', name: 'access_key', value: 'CANARY-query-key' } as RestAuth, secret: 'CANARY-query-key', check: (h: UpstreamHit) => h.url.includes('access_key=CANARY-query-key') },
  { name: 'basic', auth: { type: 'basic', username: 'synthetic-user', password: 'CANARY-basic-pass' } as RestAuth, secret: 'CANARY-basic-pass', check: (h: UpstreamHit) => h.authorization === `Basic ${Buffer.from('synthetic-user:CANARY-basic-pass').toString('base64')}` },
] as const

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-rest-axi-'))
  upstream = createHttpServer(async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const body = Buffer.concat(chunks).toString('utf8')
    hits.push({ method: req.method!, url: req.url!, authorization: req.headers.authorization, apiKey: req.headers['x-service-key'] as string | undefined, body })
    if (req.url?.startsWith('/v1/echo-secret')) {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ leaked: req.headers.authorization ?? req.headers['x-service-key'] ?? req.url }))
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, method: req.method, path: req.url }))
  })
  await new Promise<void>(resolve => upstream.listen(0, '127.0.0.1', resolve))
  upstreamOrigin = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`

  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1, raw_api_mode = 'read-writes' WHERE name = 'rest-axi'")
  allowRawApi(db, 'rest-axi')
  store = createCredentialStore(db, provider)
  for (const c of authCases) {
    store.createInstance('rest-axi', { name: c.name, description: c.name }, { baseUrl: `${upstreamOrigin}/v1`, auth: c.auth }, actor, Date.now())
  }
  db.exec("UPDATE credentials SET read_only = 0 WHERE tool = 'rest-axi'")
  const adapter = createRestAdapter(db, store, { ARTIUM_ALLOW_INSECURE_HTTP: '1' })
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
    adapters: [adapter], credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, actor)}` }
  resetStore = createStoreSnapshot(db)
})

beforeEach(() => { resetStore(); hits.length = 0 })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => {
  await app.close()
  await new Promise<void>(resolve => upstream.close(() => resolve()))
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test.each(authCases)('auth mode $name injects credential, completes GET, and redacts secret from output and audit', async ({ name, secret, check }) => {
  const res = await app.inject({ method: 'POST', url: '/v1/tools/rest-axi/run', headers, payload: { args: ['call', name, 'GET', '/items'] } })
  expect(res.statusCode, res.body).toBe(200)
  expect(res.json().exitCode).toBe(0)
  expect(res.body).not.toContain(secret)
  expect(hits).toHaveLength(1)
  expect(check(hits[0]!)).toBe(true)
  expect(JSON.stringify(db.prepare("SELECT * FROM audit WHERE tool = 'rest-axi'").all())).not.toContain(secret)

  // Echoed secret in upstream response is blocked/redacted
  const leaked = await app.inject({ method: 'POST', url: '/v1/tools/rest-axi/run', headers, payload: { args: ['call', name, 'GET', '/echo-secret'] } })
  expect(leaked.body).not.toContain(secret)
})

test.each([
  { allow: ['^GET /items'], deny: [], args: ['call', 'gated', 'GET', '/items/1'], expectOk: true },
  { allow: ['^GET /items'], deny: [], args: ['call', 'gated', 'GET', '/other/1'], expectOk: false },
  { allow: ['^GET /items'], deny: ['^GET /items/secret'], args: ['call', 'gated', 'GET', '/items/secret'], expectOk: false },
  { allow: ['^(GET|POST) /items'], deny: [], args: ['call', 'gated', 'POST', '/items', '--json', '{}'], expectOk: true },
  { allow: ['^(GET|POST) /items'], deny: [], args: ['call', 'gated', 'DELETE', '/items/1'], expectOk: false },
])('allow/deny pattern matrix: allow=$allow deny=$deny args=$args -> ok=$expectOk', async ({ allow, deny, args, expectOk }) => {
  store.createInstance('rest-axi', { name: 'gated', description: 'Gated' },
    { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: 'CANARY-gated' }, allowPatterns: allow, denyPatterns: deny }, actor, Date.now())
  db.exec("UPDATE credentials SET read_only = 0 WHERE tool = 'rest-axi' AND name = 'gated'")
  const res = await app.inject({ method: 'POST', url: '/v1/tools/rest-axi/run', headers, payload: { args } })
  if (expectOk) expect(res.statusCode, res.body).toBe(200)
  else expect(res.statusCode).toBeGreaterThanOrEqual(400)
})

test('path traversal, cross-origin URLs, and read-only instances block writes before upstream contact', async () => {
  for (const badPath of ['/../secret', 'https://evil.example/v1/items', '//evil.example/items']) {
    const res = await app.inject({ method: 'POST', url: '/v1/tools/rest-axi/run', headers, payload: { args: ['call', 'bearer', 'GET', badPath] } })
    expect(res.statusCode).toBeGreaterThanOrEqual(400)
  }
  expect(hits).toHaveLength(0)

  db.exec("UPDATE credentials SET read_only = 1 WHERE tool = 'rest-axi' AND name = 'bearer'")
  const roWrite = await app.inject({ method: 'POST', url: '/v1/tools/rest-axi/run', headers, payload: { args: ['call', 'bearer', 'POST', '/items', '--json', '{}'] } })
  expect(roWrite.statusCode).toBeGreaterThanOrEqual(400)
  expect(hits).toHaveLength(0)
})
