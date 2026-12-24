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
import { ProviderCredentials } from '../src/server/store/provider-credentials.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let adminToken: string
let adminTicket: string
let nonAdminToken: string
let delegatedToken: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const canarySecret = 'CANARY-sso-provider-client-secret-never-shown'
const providerId = '00000000-0000-4000-8000-000000000101'
const roleId = '00000000-0000-4000-8000-000000000102'
const ruleId = '00000000-0000-4000-8000-000000000103'
const matchedUserId = '00000000-0000-4000-8000-000000000104'

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-parity-api-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1, max_lifetime_ms = 7200000, sso_window_ms = 86400000 WHERE id = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
    INSERT INTO users (id, username, display_name, source, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('${matchedUserId}', 'sso-alice', 'SSO Alice', 'sso', NULL, 0, 0, 0, 'synthetic-development-user');
    INSERT INTO sso_providers (id, name, kind, issuer, enabled, updated_at, updated_by)
      VALUES ('${providerId}', 'Acme OIDC', 'oidc', 'https://idp.example.test', 0, 1000, 'synthetic-development-user');
    INSERT INTO roles (id, name, updated_at, updated_by)
      VALUES ('${roleId}', 'analysts', 1000, 'synthetic-development-user');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id, updated_at, updated_by)
      VALUES ('${ruleId}', '${providerId}', 'groups', 'soc-team', '${roleId}', 1000, 'synthetic-development-user');
    INSERT INTO identities (provider_id, issuer, subject, user_id, claim_values, claims_at, created_at)
      VALUES ('${providerId}', 'https://idp.example.test', 'sub-alice', '${matchedUserId}', '{"groups":["soc-team","other"]}', 1700000000000, 1700000000000);
  `)
  const store = createCredentialStore(db, key)
  // A role reaches a tool only through an instance, so the falcon tokens below need one.
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-client', clientSecret: 'CANARY-falcon-secret', region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
  const providerCredentials = new ProviderCredentials(db, key)
  providerCredentials.replace(providerId, { clientId: 'oidc-client', auth: 'secret', clientSecret: canarySecret }, 0, 'synthetic-development-user', Date.now())

  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    providerCredentials,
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

test('GET /v1/admin/token-settings returns current delegation policy behind authorizeAdmin', async () => {
  const res = await app.inject({
    method: 'GET',
    url: '/v1/admin/token-settings',
    headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket },
  })
  expect(res.statusCode).toBe(200)
  expect(res.json()).toEqual({
    mintingEnabled: true,
    maxLifetimeMs: 7_200_000,
    ssoWindowMs: 86_400_000,
  })
})

test('GET /v1/admin/sso/providers/schema returns entra and oidc schemas including virtual certificatePem with no secrets', async () => {
  const res = await app.inject({
    method: 'GET',
    url: '/v1/admin/sso/providers/schema',
    headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket },
  })
  expect(res.statusCode).toBe(200)
  expect(res.body).not.toContain(canarySecret)
  const body = res.json()
  expect(Object.keys(body.providers).sort()).toEqual(['entra', 'oidc'])
  expect(body.providers.entra.fields.map((f: { name: string }) => f.name)).toContain('tenantId')
  expect(body.providers.entra.secretFields.map((f: { name: string }) => f.name)).toEqual(expect.arrayContaining(['clientSecret', 'privateKey', 'certificatePem']))
  expect(body.providers.oidc.fields.map((f: { name: string }) => f.name)).toEqual(expect.arrayContaining(['clientId', 'auth']))
  expect(body.providers.oidc.secretFields.find((f: { name: string }) => f.name === 'certificatePem')?.pem).toBe(true)
})

test('GET /v1/admin/sso/role-rules/:id/matches returns matched users and 404 for unknown rule', async () => {
  const res = await app.inject({
    method: 'GET',
    url: `/v1/admin/sso/role-rules/${ruleId}/matches`,
    headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket },
  })
  expect(res.statusCode).toBe(200)
  expect(res.body).not.toContain(canarySecret)
  expect(res.json()).toEqual({
    ruleId,
    providerId,
    claim: 'groups',
    value: 'soc-team',
    roleId,
    matches: [{ id: matchedUserId, username: 'sso-alice', claimsAt: new Date(1700000000000).toISOString() }],
  })

  const missing = await app.inject({
    method: 'GET',
    url: '/v1/admin/sso/role-rules/00000000-0000-4000-8000-000000009999/matches',
    headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket },
  })
  expect(missing.statusCode).toBe(404)
  expect(missing.json().error.code).toBe('NOT_FOUND')
})

test('Stage 3 parity routes reject non-admin, delegated, and ticketless callers before lookup', async () => {
  const urls = [
    '/v1/admin/token-settings',
    '/v1/admin/sso/providers/schema',
    `/v1/admin/sso/role-rules/${ruleId}/matches`,
    '/v1/admin/sso/role-rules/00000000-0000-4000-8000-000000009999/matches',
  ]
  for (const url of urls) {
    const nonAdmin = await app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${nonAdminToken}` } })
    expect([nonAdmin.statusCode, nonAdmin.json().error.code], `non-admin ${url}`).toEqual([403, 'ADMIN_REQUIRED'])

    const delegated = await app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${delegatedToken}` } })
    expect([delegated.statusCode, delegated.json().error.code], `delegated ${url}`).toEqual([403, 'DELEGATED_SCOPE_DENIED'])

    const ticketless = await app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${adminToken}` } })
    expect([ticketless.statusCode, ticketless.json().error.code], `ticketless ${url}`).toEqual([401, 'REAUTH_REQUIRED'])
  }
})
