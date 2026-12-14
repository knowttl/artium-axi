import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { exchangeDelegation, issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let adminToken: string
let adminTicket: string
let nonAdminToken: string
let delegatedToken: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 5).toString('base64') })
const canarySecret = 'CANARY-overview-secret-never-shown'

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-overview-api-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-client', clientSecret: canarySecret, region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  const adminLogin = issueLoginTokens(db, 'synthetic-development-user')
  if (adminLogin.status !== 'authenticated') throw new Error('expected authenticated')
  adminToken = adminLogin.accessToken
  adminTicket = issueRecentAuthTicket(db, adminToken).ticket

  const userLogin = issueLoginTokens(db, '00000000-0000-4000-8000-000000000010')
  if (userLogin.status !== 'authenticated') throw new Error('expected authenticated')
  nonAdminToken = userLogin.accessToken

  const created = createDelegation(db, 'synthetic-development-user', {
    label: 'Delegated',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  delegatedToken = exchangeDelegation(db, created.token).accessToken
})

afterEach(async () => {
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('GET /v1/admin/overview returns non-secret summary behind authorizeAdmin', async () => {
  const ok = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket },
  })
  expect(ok.statusCode).toBe(200)
  const body = ok.json()
  expect(body.summary).toContain('serving 1 enabled tool')
  expect(body.counts.toolsEnabled).toBe(1)
  expect(body.counts.usersTotal).toBe(2)
  expect(Array.isArray(body.stats)).toBe(true)
  expect(Array.isArray(body.attention)).toBe(true)
  expect(Array.isArray(body.steps)).toBe(true)
  expect(ok.body).not.toContain(canarySecret)

  const nonAdmin = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${nonAdminToken}` },
  })
  expect(nonAdmin.statusCode).toBe(403)
  expect(nonAdmin.json().error.code).toBe('ADMIN_REQUIRED')

  const delegated = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${delegatedToken}` },
  })
  expect(delegated.statusCode).toBe(403)
  expect(delegated.json().error.code).toBe('DELEGATED_SCOPE_DENIED')

  const noTicket = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${adminToken}` },
  })
  expect(noTicket.statusCode).toBe(401)
  expect(noTicket.json().error.code).toBe('REAUTH_REQUIRED')
})
