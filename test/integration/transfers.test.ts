import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { ArtifactStore, artifactDefaults } from '../../src/server/artifacts.js'
import { transferLimits, transferRoutesFor } from '../../src/shared/api.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { transferTargetDigest } from '../../src/server/transfer.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { restrictEveryTool } from '../fixtures/tool-settings.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
let headers: { authorization: string }
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const selection = { operation: 'hash-download-bin' as const, selector: 'a'.repeat(64), type: 'bin' as const }

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-transfers-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'hybrid-axi'")
  restrictEveryTool(db)
  const store = createCredentialStore(db, provider)
  store.replaceCredential('hybrid-axi', { apiKey: 'CANARY-hybrid-key' }, 0, actor, Date.now())
  const adapter = createHybridAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))
  const audit = new Audit(db, Date.now, () => {})
  const artifactsDir = join(directory, 'artifacts')
  mkdirSync(artifactsDir, { mode: 0o700 })
  const artifacts = await ArtifactStore.create(audit, artifactsDir, {
    inspect: async root => ({
      mountinfo: `1 2 0:1 / ${root} rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=1048576k`,
      filesystemType: 0x01021994, capacityBytes: transferLimits.reservedBytes, freeBytes: transferLimits.reservedBytes,
      memoryMax: artifactDefaults.containerBytes, memoryCurrent: 0, swapMax: 0, swapCurrent: 0,
    }),
  })
  app = createApp({ db, audit, runner: await Runner.create(join(directory, 'calls')),
    adapters: [adapter], credentialStore: store, resolver: new SharedIdentityResolver(store, db), artifactStore: artifacts, environment: {} } as never)
  headers = { authorization: `Bearer ${issueTestAccessToken(db, actor)}` }
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test('transfer prepare requires authentication and valid selection, and refuses delegated tokens', async () => {
  const routes = transferRoutesFor('hybrid-axi')
  const payload = { selection, targetDigest: transferTargetDigest('/tmp/out.bin') }
  const unauth = await app.inject({ method: 'POST', url: routes.prepare.path, payload })
  expect(unauth.statusCode).toBe(401)

  const invalid = await app.inject({ method: 'POST', url: routes.prepare.path, headers,
    payload: { selection: { operation: 'hash-download-bin', selector: 'not-a-sha256', type: 'bin' }, targetDigest: payload.targetDigest } })
  expect(invalid.statusCode).toBe(400)

  const del = createDelegation(db, actor, { label: 'Delegated', scope: { tools: [{ tool: 'hybrid-axi' }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600_000 }, [])
  const delHeaders = { authorization: `Bearer ${exchangeDelegation(db, del.token).accessToken}` }
  const refused = await app.inject({ method: 'POST', url: routes.prepare.path, headers: delHeaders, payload })
  expect(refused.statusCode).toBe(403)
})

test('transfer prepare enforces write-gate and retrieve rejects unknown transfer id', async () => {
  const routes = transferRoutesFor('hybrid-axi')
  const payload = { selection, targetDigest: transferTargetDigest('/tmp/out.bin') }
  const blocked = await app.inject({ method: 'POST', url: routes.prepare.path, headers, payload })
  expect([400, 403]).toContain(blocked.statusCode)
  expect(blocked.json().error.code).toBe('FLAG_BLOCKED')
  expect(blocked.body).not.toContain('CANARY-hybrid-key')

  const missing = await app.inject({ method: 'POST', url: routes.retrieve.path, headers,
    payload: { selection, transferId: '00000000-0000-4000-8000-000000000000', confirm: createHash('sha256').update('x').digest('hex') } })
  expect([400, 404]).toContain(missing.statusCode)
})
