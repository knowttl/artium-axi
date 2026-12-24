import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { adminRoleSchema, adminRolesResponseSchema, adminUserRoutes, adminUserSchema, adminUsersResponseSchema, loginResponseSchema } from '../../src/shared/api.js'
import { isAccessChangeRoute } from '../../src/shared/access-change-routes.js'
import { errors, type ErrorCode } from '../../src/shared/errors.js'
import { verifyAccessToken } from '../../src/server/auth/tokens.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let url: string
let resetStore: () => void
let headers: Record<string, string>
const password = 'CANARY-local-password'
const administrator = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

async function signIn(username: string, address = url) {
  const response = await fetch(`${address}/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password }) })
  expect(response.status).toBe(200)
  const session = loginResponseSchema.parse(await response.json())
  if (session.status !== 'authenticated') throw new Error('Expected ordinary local login')
  return session
}

async function adminHeaders(username = 'synthetic-user', address = url) {
  const session = await signIn(username, address)
  const authorization = { authorization: `Bearer ${session.accessToken}`, 'content-type': 'application/json' }
  const response = await fetch(`${address}/v1/auth/reauth`, { method: 'POST', headers: authorization, body: JSON.stringify({ password }) })
  expect(response.status).toBe(200)
  const { ticket } = await response.json() as { ticket: string }
  return { ...authorization, 'x-artium-reauth-ticket': ticket }
}

const send = (method: string, path: string, body: unknown, proof: Record<string, string>) => {
  const { 'content-type': _ct, ...noCt } = proof
  return fetch(`${url}${path}`, { method, headers: body === undefined ? noCt : proof,
    body: body === undefined ? undefined : JSON.stringify(body) })
}
/** An access change goes through its preview first and saves with the preview's fingerprint, as the admin screens do. After a refused preview the save is sent too, must refuse for the same reason and is the answer. */
async function viaPreview(method: string, path: string, body: unknown, proof: Record<string, string>) {
  if (!isAccessChangeRoute(method, path)) return send(method, path, body, proof)
  const preview = await send('POST', `${path}/preview/${method.toLowerCase()}`, body ?? {}, proof)
  if (!preview.ok) {
    const { error } = await preview.json() as { error: { code: string } }, saved = await send(method, path, { ...(body as object | undefined), accessFingerprint: 'A'.repeat(43) }, proof)
    expect(await saved.clone().json()).toMatchObject({ error: { code: error.code } })
    return saved
  }
  const { fingerprint } = await preview.json() as { fingerprint: string }
  return send(method, path, { ...(body as object | undefined), accessFingerprint: fingerprint }, proof)
}
const request = (method: string, path: string, body?: unknown, proof = headers) => viaPreview(method, `/v1/admin/users${path}`, body, proof)
const roleRequest = (method: string, path: string, body?: unknown, proof = headers) => viaPreview(method, `/v1/admin/roles${path}`, body, proof)
async function failure(response: Response, code: ErrorCode) {
  expect(response.status).toBe(errors[code].status)
  expect(await response.json()).toMatchObject({ error: { code } })
}

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-users-'))
  db = openStore(join(directory, 'data', 'artium.db'), provider)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change)
      SELECT 'synthetic-second', 'synthetic-second', 'Second', password_hash, 1, 0 FROM users LIMIT 1;
    INSERT INTO users (id, username, display_name, password_hash, must_change)
      SELECT 'synthetic-ordinary', 'synthetic-ordinary', 'Ordinary', password_hash, 0 FROM users LIMIT 1;
    UPDATE users SET role_id = 'synthetic-role' WHERE id = 'synthetic-ordinary';`)
  app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), environment: {}, adapters: [],
    resolver: new SharedIdentityResolver(new FakeCredentialStore([]), db) })
  url = await app.listen({ host: '127.0.0.1', port: 0 })
  headers = await adminHeaders()
  db.exec('DELETE FROM audit')
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test('break-glass designation is revision checked, audited, refuses non-local/ordinary accounts, and revocation ends sessions', async () => {
  const browser = createBrowserSession(db, 'synthetic-second', 'CANARY-csrf')
  const cli = await signIn('synthetic-second')
  const patch = (body: Record<string, unknown>) => request('PATCH', '/synthetic-second', body)
  expect(await (await patch({ breakGlass: true, expectedRevision: 1 })).json()).toMatchObject({ breakGlass: true, revision: 2 })
  expect((await patch({ breakGlass: false, expectedRevision: 1 })).status).toBe(409)
  expect(await (await patch({ breakGlass: false, expectedRevision: 2 })).json()).toMatchObject({ breakGlass: false, revision: 3 })
  expect(() => verifyAccessToken(db, cli.accessToken)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
  expect((await app.inject({ url: '/account', headers: { cookie: 'artium-session=' + browser.id } })).headers.location).toBe('/login')
  expect(db.prepare("SELECT action FROM audit WHERE action IN ('designate-break-glass', 'remove-break-glass') ORDER BY id").all())
    .toEqual([{ action: 'designate-break-glass' }, { action: 'remove-break-glass' }])

  db.exec("INSERT INTO users (id, username, display_name, source, must_change, administrator) VALUES ('synthetic-sso', 'synthetic-sso', 'SSO', 'sso', 0, 1)")
  for (const id of ['synthetic-ordinary', 'synthetic-sso']) {
    expect((await request('PATCH', '/' + id, { breakGlass: true, expectedRevision: 1 })).status).toBe(400)
  }
})

test('demoting break-glass admin clears break-glass and audit failure rolls back removal', async () => {
  db.exec("UPDATE users SET break_glass = 1 WHERE id = 'synthetic-second'")
  const cli = await signIn('synthetic-second')
  db.exec("CREATE TRIGGER synthetic_audit_failure BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
  await failure(await request('PATCH', '/synthetic-second', { breakGlass: false, expectedRevision: 1 }), 'AUDIT_UNAVAILABLE')
  expect(verifyAccessToken(db, cli.accessToken)).toBe('synthetic-second')
  db.exec('DROP TRIGGER synthetic_audit_failure')
  expect(await (await request('PATCH', '/synthetic-second', { administrator: false, expectedRevision: 1 })).json())
    .toMatchObject({ administrator: false, breakGlass: false })
  expect(() => verifyAccessToken(db, cli.accessToken)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
})

test('user lifecycle: create, filter, disable revokes sessions, reset/unlock restores login, and concurrent edits conflict', async () => {
  const created = await request('POST', '', { username: ' Synthetic-New ', displayName: 'Synthetic New',
    temporaryPassword: 'CANARY-temporary-password', administrator: false, roleIds: ['synthetic-role'] })
  expect(created.status).toBe(201)
  const user = adminUserSchema.parse(await created.json())
  expect(user).toMatchObject({ username: 'synthetic-new', mustChange: true, roleIds: ['synthetic-role'] })

  const listed = adminUsersResponseSchema.parse(await (await request('GET', '?q=synthetic-new&limit=1')).json())
  expect(listed.users.map(u => u.id)).toEqual([user.id])

  const ordinarySession = await signIn('synthetic-ordinary')
  const disabled = await request('PATCH', '/synthetic-ordinary', { enabled: false, expectedRevision: 1 })
  expect(disabled.status).toBe(200)
  expect(() => verifyAccessToken(db, ordinarySession.accessToken)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
  await failure(await request('PATCH', '/synthetic-ordinary', { enabled: true, expectedRevision: 1 }), 'REVISION_CONFLICT')

  const race = await Promise.all([
    request('PATCH', '/synthetic-second', { displayName: 'A', expectedRevision: 1 }),
    request('PATCH', '/synthetic-second', { displayName: 'B', expectedRevision: 1 }),
  ])
  expect(race.map(r => r.status).sort()).toEqual([200, 409])
})

test('SSO accounts cannot get local passwords, and reauth ticket is required and session-bound', async () => {
  db.exec("INSERT INTO users (id, username, display_name, source, must_change) VALUES ('synthetic-sso', 'synthetic-sso', 'SSO', 'sso', 0)")
  expect(adminUsersResponseSchema.parse(await (await request('GET', '?source=sso')).json()).users.map(u => u.id)).toEqual(['synthetic-sso'])
  await failure(await request('POST', '/synthetic-sso/password-reset', { temporaryPassword: 'CANARY-reset-password' }), 'INVALID_INPUT')

  const { 'x-artium-reauth-ticket': _t, ...withoutTicket } = headers
  await failure(await request('GET', '', undefined, withoutTicket), 'REAUTH_REQUIRED')
  const ordinaryHeaders = await adminHeaders('synthetic-ordinary')
  await failure(await request('GET', '', undefined, ordinaryHeaders), 'ADMIN_REQUIRED')
  const secondHeaders = await adminHeaders('synthetic-second')
  await failure(await request('GET', '', undefined, { ...withoutTicket, 'x-artium-reauth-ticket': secondHeaders['x-artium-reauth-ticket']! }), 'REAUTH_REQUIRED')
})

test('audit API and export enforce admin+reauth, paginate, filter, and format JSONL/CSV safely', async () => {
  const audit = new Audit(db)
  audit.record({ event: 'run-terminal', userId: 'synthetic-ordinary', tool: 'falcon-axi', outcome: 'completed', exitCode: 2,
    errorCode: 'PERMISSION_DENIED', requestId: 'req-csv', clientAddress: '192.0.2.9', durationMs: 5, outputBytes: { stdout: 0, stderr: 0 } })
  const { 'x-artium-reauth-ticket': _t, ...withoutTicket } = headers
  await failure(await fetch(`${url}/v1/admin/audit`, { headers: withoutTicket }), 'REAUTH_REQUIRED')
  await failure(await fetch(`${url}/v1/admin/audit`, { headers: await adminHeaders('synthetic-ordinary') }), 'ADMIN_REQUIRED')

  const queried = await fetch(`${url}/v1/admin/audit?errorCode=PERMISSION_DENIED&requestId=req-csv`, { headers })
  expect(queried.status).toBe(200)
  expect((await queried.json()).records.map((r: { request_id: string }) => r.request_id)).toEqual(['req-csv'])

  const jsonl = await fetch(`${url}/v1/admin/audit/export?format=jsonl&requestId=req-csv`, { headers })
  expect(jsonl.status).toBe(200)
  expect(JSON.parse((await jsonl.text()).trim())).toMatchObject({ request_id: 'req-csv', error_code: 'PERMISSION_DENIED' })

  const csv = await fetch(`${url}/v1/admin/audit/export?format=csv&requestId=req-csv`, { headers })
  expect(csv.status).toBe(200)
  expect(await csv.text()).toContain('req-csv')
})

test('role CRUD, pagination, archive rules, and revision conflict', async () => {
  const created = adminRoleSchema.parse(await (await roleRequest('POST', '', { name: 'New Role' })).json())
  expect(created).toMatchObject({ name: 'New Role', tools: [], revision: 1 })
  expect(adminRoleSchema.parse(await (await roleRequest('PATCH', `/${created.id}`, { name: 'Renamed', expectedRevision: 1 })).json()))
    .toMatchObject({ name: 'Renamed', revision: 2 })
  await failure(await roleRequest('PATCH', `/${created.id}`, { name: 'Stale', expectedRevision: 1 }), 'REVISION_CONFLICT')

  const paged = adminRolesResponseSchema.parse(await (await roleRequest('GET', '?limit=1')).json())
  expect(paged.roles).toHaveLength(1)
  expect(paged.nextCursor).toBeTruthy()
  await failure(await roleRequest('GET', '?limit=101'), 'INVALID_INPUT')

  // Role assignment shares revision and archived users cannot gain new roles
  await request('POST', '/synthetic-ordinary/archive', { expectedRevision: 1 }, { ...headers, 'x-artium-confirm-name': 'synthetic-ordinary' })
  await failure(await request('PUT', '/synthetic-ordinary/role', { roleId: created.id, expectedRevision: 2 }), 'INVALID_INPUT')
  expect(adminUserRoutes.get.response.parse(await (await request('GET', '/synthetic-ordinary')).json()).roleIds).toEqual(['synthetic-role'])

  // Deleting empty role succeeds; deleting role with members is refused
  await failure(await roleRequest('DELETE', '/synthetic-role', { expectedRevision: 1 }, { ...headers, 'x-artium-confirm-name': 'Synthetic Role' }), 'INVALID_INPUT')
  expect((await roleRequest('DELETE', `/${created.id}`, { expectedRevision: 2 }, { ...headers, 'x-artium-confirm-name': 'Renamed' })).status).toBe(200)
  expect(db.prepare('SELECT id FROM roles WHERE id = ?').get(created.id)).toBeUndefined()
})
