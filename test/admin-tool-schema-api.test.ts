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

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 12).toString('base64') })
const canarySecret = 'CANARY-tool-schema-secret-never-shown'

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-tool-schema-api-'))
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

test('GET /v1/admin/tools/:tool/schema returns fields, secretFields, certificatePem, rest-axi auth object, writePolicy, and userGrantPolicies', async () => {
  const headers = { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket }

  const falconRes = await app.inject({ method: 'GET', url: '/v1/admin/tools/falcon-axi/schema', headers })
  expect(falconRes.statusCode).toBe(200)
  expect(falconRes.body).not.toContain(canarySecret)
  const falcon = falconRes.json()
  expect(falcon.tool).toBe('falcon-axi')
  expect(falcon.fields.map((f: { name: string }) => f.name)).toEqual(expect.arrayContaining(['clientId', 'region', 'memberCid']))
  expect(falcon.secretFields.map((f: { name: string }) => f.name)).toContain('clientSecret')
  expect(falcon.writePolicy.capable).toBe(true)
  expect(Array.isArray(falcon.writePolicy.supportedOperations)).toBe(true)
  expect(falcon.writePolicy.supportedOperations.length).toBeGreaterThan(0)

  const azRes = await app.inject({ method: 'GET', url: '/v1/admin/tools/az-axi/schema', headers })
  expect(azRes.statusCode).toBe(200)
  const az = azRes.json()
  const azCert = az.secretFields.find((f: { name: string }) => f.name === 'certificatePem')
  expect(azCert).toBeDefined()
  expect(azCert.pem).toBe(true)

  const mgRes = await app.inject({ method: 'GET', url: '/v1/admin/tools/mg-axi/schema', headers })
  expect(mgRes.statusCode).toBe(200)
  const mg = mgRes.json()
  expect(mg.secretFields.some((f: { name: string, pem: boolean }) => f.name === 'certificatePem' && f.pem)).toBe(true)

  const restRes = await app.inject({ method: 'GET', url: '/v1/admin/tools/rest-axi/schema', headers })
  expect(restRes.statusCode).toBe(200)
  const rest = restRes.json()
  const restAuth = rest.secretFields.find((f: { name: string }) => f.name === 'auth')
  expect(restAuth).toBeDefined()
  expect(restAuth.type).toBe('object')
  expect(rest.fields.find((f: { name: string }) => f.name === 'openApiUrl')?.clearable).toBe(true)

  const shodanRes = await app.inject({ method: 'GET', url: '/v1/admin/tools/shodan-axi/schema', headers })
  expect(shodanRes.statusCode).toBe(200)
  const shodan = shodanRes.json()
  expect(Object.keys(shodan.userGrantPolicies)).toEqual(expect.arrayContaining(['sessions', 'scans', 'writes', 'exports']))
})

test('GET /v1/admin/tools/:tool/schema enforces authorizeAdmin before param parsing', async () => {
  const nonAdmin = await app.inject({
    method: 'GET',
    url: '/v1/admin/tools/nonexistent-tool/schema',
    headers: { authorization: `Bearer ${nonAdminToken}` },
  })
  expect(nonAdmin.statusCode).toBe(403)
  expect(nonAdmin.json().error.code).toBe('ADMIN_REQUIRED')

  const delegated = await app.inject({
    method: 'GET',
    url: '/v1/admin/tools/nonexistent-tool/schema',
    headers: { authorization: `Bearer ${delegatedToken}` },
  })
  expect(delegated.statusCode).toBe(403)
  expect(delegated.json().error.code).toBe('DELEGATED_SCOPE_DENIED')

  const noTicket = await app.inject({
    method: 'GET',
    url: '/v1/admin/tools/nonexistent-tool/schema',
    headers: { authorization: `Bearer ${adminToken}` },
  })
  expect(noTicket.statusCode).toBe(401)
  expect(noTicket.json().error.code).toBe('REAUTH_REQUIRED')
})
