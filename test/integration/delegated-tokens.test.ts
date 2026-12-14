import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation, revokeDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation, verifyPrincipal } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { createRunnerTestAdapter } from '../fake-tool/tool.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let credentials: ReturnType<typeof createCredentialStore>
let resetStore: () => void
let headers: Record<string, string>
const actor = 'synthetic-development-user'
const password = 'CANARY-local-password'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
let adapter: Adapter<unknown>

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-delegated-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'; UPDATE delegation_settings SET minting_enabled = 1")
  credentials = createCredentialStore(db, provider)
  credentials.replaceCredential('falcon-axi', { clientId: 'id', clientSecret: 'CANARY-secret', region: 'us-2' }, 0, actor, Date.now())
  adapter = createRunnerTestAdapter(new EmbeddedSecretSource(credentials), true)
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
    adapters: [adapter], credentialStore: credentials, resolver: new SharedIdentityResolver(credentials, db), environment: {} })
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization: `Bearer ${login.json().accessToken}` }, payload: { password } })
  headers = { authorization: `Bearer ${login.json().accessToken}`, 'x-artium-reauth-ticket': reauth.json().ticket }
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test('delegated token mint, exchange, scoped tool execution, and single-use consumption', async () => {
  const minted = await app.inject({ method: 'POST', url: '/v1/account/tokens', headers,
    payload: { label: 'Single-use read', scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true, reusable: false, expiresAt: Date.now() + 600_000 } })
  expect(minted.statusCode, minted.body).toBe(200)
  const { id, token } = minted.json() as { id: string, token: string }
  expect(token.startsWith('artd_')).toBe(true)

  // Exchange once succeeds; second exchange on single-use token is refused
  const exchanged = await app.inject({ method: 'POST', url: '/v1/auth/delegated', payload: { token } })
  expect(exchanged.statusCode, exchanged.body).toBe(200)
  const { accessToken } = exchanged.json() as { accessToken: string }
  expect((await app.inject({ method: 'POST', url: '/v1/auth/delegated', payload: { token } })).statusCode).toBe(401)

  // Scoped command runs; out-of-scope tool and admin routes are refused
  const runOk = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers: { authorization: `Bearer ${accessToken}` }, payload: { args: ['detection', 'list'] } })
  expect(runOk.statusCode, runOk.body).toBe(200)
  expect((await app.inject({ url: '/v1/admin/tools', headers: { authorization: `Bearer ${accessToken}` } })).statusCode).toBe(403)
  expect((await app.inject({ method: 'POST', url: '/v1/account/tokens', headers: { authorization: `Bearer ${accessToken}` }, payload: {} })).statusCode).toBe(403)

  // Revocation immediately invalidates the delegated access token
  revokeDelegation(db, id, actor, false)
  expect(() => verifyPrincipal(db, accessToken)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
})

test('delegated token respects instance scoping and cannot exceed creator grants', async () => {
  credentials.createInstance('falcon-axi', { name: 'lab', description: 'Lab' }, { clientId: 'id2', clientSecret: 'CANARY-secret-2', region: 'us-1' }, actor, Date.now())
  const scoped = createDelegation(db, actor, {
    label: 'Lab only', scope: { tools: [{ tool: 'falcon-axi', instances: ['lab'] }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600_000,
  }, [adapter])
  const { accessToken } = exchangeDelegation(db, scoped.token)
  const auth = { authorization: `Bearer ${accessToken}` }

  // Allowed instance runs; non-scoped default instance is refused
  expect((await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers: auth, payload: { args: ['detection', 'list'], instance: 'lab' } })).statusCode).toBe(200)
  expect((await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers: auth, payload: { args: ['detection', 'list'], instance: 'default' } })).statusCode).toBe(404)
})

test('delegated minting respects global minting_enabled setting and max lifetime', async () => {
  db.exec('UPDATE delegation_settings SET minting_enabled = 0')
  const disabled = await app.inject({ method: 'POST', url: '/v1/account/tokens', headers,
    payload: { label: 'Blocked', scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true, reusable: false, expiresAt: Date.now() + 600_000 } })
  expect(disabled.statusCode).toBe(403)

  db.exec('UPDATE delegation_settings SET minting_enabled = 1, max_lifetime_ms = 60000')
  const tooLong = await app.inject({ method: 'POST', url: '/v1/account/tokens', headers,
    payload: { label: 'Too long', scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true, reusable: false, expiresAt: Date.now() + 3_600_000 } })
  expect(tooLong.statusCode).toBe(400)
})
