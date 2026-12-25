import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { errorResponseSchema, runSuccessSchema } from '../../src/shared/api.js'
import { createRunnerTestAdapter } from '../fake-tool/tool.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
let headers: { authorization: string }
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-api-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'")
  const store = createCredentialStore(db, provider)
  store.replaceCredential('falcon-axi', { clientId: 'synthetic-client', clientSecret: 'CANARY-secret', region: 'us-2' }, 0, actor, Date.now())
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
    adapters: [createRunnerTestAdapter(new EmbeddedSecretSource(store), true)], credentialStore: store,
    resolver: new SharedIdentityResolver(store, db), environment: {} })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, actor)}` }
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test('unauthenticated requests are rejected with 401 and unknown routes return structured 404', async () => {
  const unauth = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', payload: { args: ['detection', 'list'] } })
  expect(unauth.statusCode).toBe(401)
  expect(errorResponseSchema.parse(unauth.json()).error.code).toBe('TOKEN_INVALID')

  const missing = await app.inject({ url: '/v1/nonexistent', headers })
  expect(missing.statusCode).toBe(404)
  expect(errorResponseSchema.parse(missing.json()).error).toMatchObject({ code: 'NOT_FOUND', message: 'The endpoint does not exist.', next: 'Use a supported API endpoint and tool name.' })
})

test('tool run endpoint validates input, blocks forbidden flags, executes permitted read, and returns structured result', async () => {
  const invalid = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers, payload: { args: 'not-an-array' } })
  expect(invalid.statusCode).toBe(400)
  expect(errorResponseSchema.parse(invalid.json()).error.code).toBe('INVALID_INPUT')

  const blocked = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers, payload: { args: ['detection', 'list', '--'] } })
  expect(blocked.statusCode).toBe(400)
  expect(errorResponseSchema.parse(blocked.json()).error.code).toBe('FLAG_BLOCKED')

  const ok = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers, payload: { args: ['detection', 'list'] } })
  expect(ok.statusCode, ok.body).toBe(200)
  expect(runSuccessSchema.parse(ok.json())).toMatchObject({ source: 'falcon-axi', exitCode: 0, stdout: 'synthetic result' })
  expect(ok.body).not.toContain('CANARY-secret')
})

test('disabled tool and revoked role access are refused and audited as denials', async () => {
  db.exec("UPDATE tools SET enabled = 0 WHERE name = 'falcon-axi'")
  const disabled = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers, payload: { args: ['detection', 'list'] } })
  expect(disabled.statusCode).toBe(403)
  expect(errorResponseSchema.parse(disabled.json()).error.code).toBe('TOOL_DISABLED')

  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'; UPDATE users SET role_id = NULL")
  const denied = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers, payload: { args: ['detection', 'list'] } })
  expect(denied.statusCode).toBe(403)
  expect(errorResponseSchema.parse(denied.json()).error.code).toBe('TOOL_NOT_GRANTED')
  expect(db.prepare("SELECT outcome FROM audit WHERE event = 'denial' ORDER BY id").all())
    .toEqual([{ outcome: 'TOOL_DISABLED' }, { outcome: 'TOOL_NOT_GRANTED' }])
})
