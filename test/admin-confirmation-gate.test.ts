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
let targetUserId: string
let targetRoleId: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 2).toString('base64') })

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-confirm-gate-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000011', 'alice', 'Alice', 'x', 0, 0, 0, 'synthetic-development-user');
    INSERT INTO roles (id, name, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000020', 'soc-analyst', 0, 'synthetic-development-user');
  `)
  targetUserId = '00000000-0000-4000-8000-000000000011'
  targetRoleId = '00000000-0000-4000-8000-000000000020'

  const store = createCredentialStore(db, key)
  // A role reaches a tool only through an instance, so the falcon tokens below need one.
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-client', clientSecret: 'CANARY-falcon-secret', region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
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

test('Bearer Tier-3 routes require x-artium-confirm-name (428), return 404 for missing target, and execute with exact name', async () => {
  const adminHeaders = { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket }
  const previewedSave = async (method: 'POST' | 'DELETE', url: string, name: string) => {
    const headers = { ...adminHeaders, 'x-artium-confirm-name': name }
    const preview = await app.inject({ method: 'POST', url: `${url}/preview/${method.toLowerCase()}`, headers, payload: { expectedRevision: 1 } })
    expect(preview.statusCode, preview.body).toBe(200)
    return app.inject({ method, url, headers, payload: { expectedRevision: 1, accessFingerprint: preview.json().fingerprint } })
  }

  const missingHeader = await app.inject({
    method: 'POST',
    url: `/v1/admin/users/${targetUserId}/archive`,
    headers: adminHeaders,
    payload: { expectedRevision: 1 },
  })
  expect(missingHeader.statusCode).toBe(428)
  expect(missingHeader.json().error.code).toBe('CONFIRMATION_REQUIRED')

  const wrongHeader = await app.inject({
    method: 'POST',
    url: `/v1/admin/users/${targetUserId}/archive`,
    headers: { ...adminHeaders, 'x-artium-confirm-name': 'wrong-name' },
    payload: { expectedRevision: 1 },
  })
  expect(wrongHeader.statusCode).toBe(428)
  expect(wrongHeader.json().error.code).toBe('CONFIRMATION_REQUIRED')

  const missingTarget = await app.inject({
    method: 'POST',
    url: '/v1/admin/users/00000000-0000-4000-8000-000000000099/archive',
    headers: adminHeaders,
    payload: { expectedRevision: 1 },
  })
  expect(missingTarget.statusCode).toBe(404)
  expect(missingTarget.json().error.code).toBe('NOT_FOUND')

  const unpreviewed = await app.inject({
    method: 'POST',
    url: `/v1/admin/users/${targetUserId}/archive`,
    headers: { ...adminHeaders, 'x-artium-confirm-name': 'alice' },
    payload: { expectedRevision: 1 },
  })
  expect(unpreviewed.statusCode).toBe(428)
  expect(unpreviewed.json().error.code).toBe('ACCESS_PREVIEW_REQUIRED')

  const okArchive = await previewedSave('POST', `/v1/admin/users/${targetUserId}/archive`, 'alice')
  expect(okArchive.statusCode).toBe(200)
  expect(okArchive.json().archivedAt).not.toBeNull()

  const roleMissingConfirm = await app.inject({
    method: 'DELETE',
    url: `/v1/admin/roles/${targetRoleId}`,
    headers: adminHeaders,
    payload: { expectedRevision: 1 },
  })
  expect(roleMissingConfirm.statusCode).toBe(428)

  const roleOk = await previewedSave('DELETE', `/v1/admin/roles/${targetRoleId}`, 'soc-analyst')
  expect(roleOk.statusCode).toBe(200)
  expect(roleOk.json()).toEqual({ id: targetRoleId, deleted: true })

  const revokeAllNoConfirm = await app.inject({
    method: 'POST',
    url: '/v1/admin/tokens/revoke-all',
    headers: adminHeaders,
  })
  expect(revokeAllNoConfirm.statusCode).toBe(428)
  expect(revokeAllNoConfirm.json().error.code).toBe('CONFIRMATION_REQUIRED')

  const revokeAllOk = await app.inject({
    method: 'POST',
    url: '/v1/admin/tokens/revoke-all',
    headers: { ...adminHeaders, 'x-artium-confirm-name': 'revoke-all' },
  })
  expect(revokeAllOk.statusCode).toBe(204)
})

test('unauthenticated, non-admin, and delegated callers get 401/403 with denial audit before any target lookup (no oracle)', async () => {
  const existingUrl = `/v1/admin/users/${targetUserId}/archive`
  const missingUrl = '/v1/admin/users/00000000-0000-4000-8000-000000000099/archive'

  const cases = [
    { name: 'unauthenticated', headers: {}, status: 401, code: 'TOKEN_INVALID' },
    { name: 'non-admin', headers: { authorization: `Bearer ${nonAdminToken}` }, status: 403, code: 'ADMIN_REQUIRED' },
    { name: 'delegated', headers: { authorization: `Bearer ${delegatedToken}` }, status: 403, code: 'DELEGATED_SCOPE_DENIED' },
    { name: 'missing-ticket', headers: { authorization: `Bearer ${adminToken}` }, status: 401, code: 'REAUTH_REQUIRED' },
  ]

  for (const item of cases) {
    const beforeDenials = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = ?").get(item.code) as { n: number }).n
    const existing = await app.inject({ method: 'POST', url: existingUrl, headers: item.headers, payload: { expectedRevision: 1 } })
    const missing = await app.inject({ method: 'POST', url: missingUrl, headers: item.headers, payload: { expectedRevision: 1 } })
    expect(existing.statusCode, item.name).toBe(item.status)
    expect(missing.statusCode, item.name).toBe(item.status)
    expect(existing.json().error.code, item.name).toBe(item.code)
    expect(missing.json().error.code, item.name).toBe(item.code)
    const afterDenials = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = ?").get(item.code) as { n: number }).n
    expect(afterDenials, item.name).toBeGreaterThanOrEqual(beforeDenials + 2)
  }

  const user = db.prepare('SELECT archived_at FROM users WHERE id = ?').get(targetUserId) as { archived_at: number | null }
  expect(user.archived_at).toBeNull()
})
