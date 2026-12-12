import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { toolsResponseSchema } from '../../src/shared/api.js'
import { cliVersion } from '../../src/shared/version.js'
import { fakeTool } from '../fake-tool/tool.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let store: ReturnType<typeof createCredentialStore>
let resetStore: () => void
let headers: { authorization: string }
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-health-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'")
  store = createCredentialStore(db, provider)
  store.replaceCredential('falcon-axi', { clientId: 'synthetic-client', clientSecret: 'CANARY-secret', region: 'us-2' }, 0, actor, Date.now())
  const adapter = createFalconAdapter(new EmbeddedSecretSource(store))
  const prepare = adapter.prepare.bind(adapter)
  adapter.prepare = async (args, ref, input) => {
    const call = await prepare(args, ref, input)
    return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, 'print', 'healthy'], limits: { timeoutMs: 5000 } }
  }
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
    adapters: [adapter], credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, actor)}` }
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test('/health/live reports server liveness without leaking credentials', async () => {
  const live = await app.inject({ url: '/health/live' })
  expect(live.statusCode).toBe(200)
  expect(live.body).not.toContain('CANARY-secret')
})

test('/v1/tools returns enabled tools for caller and enforces minimum CLI version header', async () => {
  const ok = await app.inject({ url: '/v1/tools', headers: { ...headers, 'x-artium-cli-version': cliVersion } })
  expect(ok.statusCode).toBe(200)
  const parsed = toolsResponseSchema.parse(ok.json())
  expect(parsed.tools.map(t => t.name)).toContain('falcon-axi')
  expect(ok.body).not.toContain('CANARY-secret')

  const outdated = await app.inject({ url: '/v1/tools', headers: { ...headers, 'x-artium-cli-version': '0.0.1' } })
  expect(outdated.statusCode).toBe(426)
  expect(outdated.json().error.code).toBe('CLI_OUTDATED')
})

test('admin credential test updates cached tool health and hides secrets', async () => {
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })
  const tested = await app.inject({ method: 'POST', url: '/v1/admin/tools/falcon-axi/test',
    headers: { ...headers, 'x-artium-reauth-ticket': reauth.json().ticket } })
  expect(tested.statusCode, tested.body).toBe(200)
  expect(tested.json().status).toBe('ok')
  expect(tested.body).not.toContain('CANARY-secret')
})
