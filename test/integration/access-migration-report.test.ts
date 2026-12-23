import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { browserCookie, createBrowserSession } from '../../src/server/auth/tokens.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { ProviderCredentials } from '../../src/server/store/provider-credentials.js'
import { readPersonRole } from '../../src/server/store/role-access.js'
import { loginResponseSchema } from '../../src/shared/api.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string, db: Database.Database, app: ReturnType<typeof createApp>, url: string, resetStore: () => void
let admin: Record<string, string>, unconfirmed: Record<string, string>, ordinary: Record<string, string>
const password = 'CANARY-local-password', provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 3).toString('base64') })

async function bearer(username: string) {
  const response = await fetch(`${url}/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }) })
  const session = loginResponseSchema.parse(await response.json()); if (session.status !== 'authenticated') throw new Error('Expected ordinary local login')
  return { authorization: `Bearer ${session.accessToken}` }
}
async function confirmed(username: string) {
  const auth = await bearer(username), response = await fetch(`${url}/v1/auth/reauth`, { method: 'POST', headers: { ...auth, 'content-type': 'application/json' }, body: JSON.stringify({ password }) })
  return { ...auth, 'x-artium-reauth-ticket': ((await response.json()) as { ticket: string }).ticket }
}

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-migration-'))
  db = openStore(join(directory, 'data', 'artium.db'), provider)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1;
    INSERT INTO users (id, username, display_name, password_hash, must_change) SELECT 'synthetic-ordinary', 'synthetic-ordinary', 'Ordinary', password_hash, 0 FROM users LIMIT 1;
    INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test');
    INSERT INTO users (id, username, display_name, source, must_change) VALUES ('synthetic-sso', 'synthetic-sso', 'SSO', 'sso', 0);
    INSERT INTO roles (id, name) VALUES ('linked', 'Linked'), ('target', 'Target');`)
  app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), environment: {}, adapters: [], providerCredentials: new ProviderCredentials(db, provider), resolver: new SharedIdentityResolver(new FakeCredentialStore([]), db) })
  url = await app.listen({ host: '127.0.0.1', port: 0 })
  admin = await confirmed('synthetic-user'); unconfirmed = await bearer('synthetic-user'); ordinary = await confirmed('synthetic-ordinary')
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const get = (path: string, headers: Record<string, string>) => fetch(`${url}${path}`, { headers })

test('the report is JSON or CSV with the audit export\'s access rule and no-store header', async () => {
  const json = await get('/v1/admin/access-migration/report', admin), body = await json.json() as { fingerprint: string; summary: { gains: number } }
  expect([json.status, json.headers.get('cache-control'), json.headers.get('x-artium-report-fingerprint')]).toEqual([200, 'no-store', body.fingerprint])
  expect(body.summary.gains).toBe(0)
  const csv = await get('/v1/admin/access-migration/report?format=csv', admin)
  expect([csv.status, csv.headers.get('content-type'), csv.headers.get('cache-control'), csv.headers.get('content-disposition')]).toEqual([200, 'text/csv; charset=utf-8', 'no-store', 'attachment; filename="artium-access-migration.csv"'])
  expect((await csv.text()).split('\r\n')[0]).toBe('category,subject_kind,subject,person_state,tool,target,target_name,call,detail,scenario,old,new')
  for (const headers of [unconfirmed, ordinary, {}]) {
    const [report, audit] = await Promise.all([get('/v1/admin/access-migration/report', headers), get('/v1/admin/audit/export?format=csv', headers)])
    expect(report.status).toBeGreaterThanOrEqual(400)
    expect([report.status, (await report.json() as { error: { code: string } }).error.code]).toEqual([audit.status, (await audit.json() as { error: { code: string } }).error.code])
  }
  expect((await get('/v1/admin/access-migration/report?format=xml', admin)).status).toBe(400)
})

test('today\'s rule and role routes keep working in shadow after the rebuild links people to rules', async () => {
  const send = (method: string, path: string, payload: unknown, confirmName?: string) => fetch(`${url}${path}`, { method, headers: { ...admin, 'content-type': 'application/json', ...(confirmName ? { 'x-artium-confirm-name': confirmName } : {}) }, body: JSON.stringify(payload) })
  const created = await send('POST', '/v1/admin/sso/role-rules', { providerId: 'idp', claim: 'groups', value: 'Synthetic.Linked', roleId: 'linked' }), rule = await created.json() as { id: string; revision: number }
  db.prepare('INSERT INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)').run('synthetic-sso', 'linked', rule.id)
  expect((await get('/v1/admin/access-migration/report', admin)).status).toBe(200)
  expect(readPersonRole(db, 'synthetic-sso')).toEqual({ roleId: 'linked', ruleId: rule.id })
  const retargeted = await send('PATCH', `/v1/admin/sso/role-rules/${rule.id}`, { providerId: 'idp', claim: 'groups', value: 'Synthetic.Linked', roleId: 'target', expectedRevision: rule.revision })
  expect(retargeted.status).toBe(200)
  db.prepare('INSERT INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)').run('synthetic-sso', 'target', rule.id)
  await get('/v1/admin/access-migration/report', admin)
  expect(readPersonRole(db, 'synthetic-sso')).toEqual({ roleId: 'target', ruleId: rule.id })
  const deleted = await send('DELETE', `/v1/admin/sso/role-rules/${rule.id}`, { expectedRevision: (await retargeted.json() as { revision: number }).revision }, 'Synthetic.Linked')
  expect(deleted.status).toBe(200)
  const role = await (await get('/v1/admin/roles/target', admin)).json() as { revision: number }
  expect((await send('DELETE', '/v1/admin/roles/target', { expectedRevision: role.revision }, 'Target')).status).toBe(200)
  expect(readPersonRole(db, 'synthetic-sso')).toBeNull()
})

test('in shadow, today\'s admin neither lists, shows nor changes a generated role', async () => {
  const send = (method: string, path: string, payload: unknown, confirmName?: string) => fetch(`${url}${path}`, { method, headers: { ...admin, 'content-type': 'application/json', ...(confirmName ? { 'x-artium-confirm-name': confirmName } : {}) }, body: JSON.stringify(payload) })
  db.prepare("INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-ordinary', 'linked'), ('synthetic-ordinary', 'target')").run()
  expect((await get('/v1/admin/access-migration/report', admin)).status).toBe(200)
  const generated = readPersonRole(db, 'synthetic-ordinary')!.roleId, name = (db.prepare('SELECT name FROM roles WHERE id = ?').get(generated) as { name: string }).name
  expect(name).toMatch(/\(generated /)
  expect(((await (await get('/v1/admin/roles?limit=100', admin)).json()) as { roles: { id: string }[] }).roles.map(r => r.id).sort()).toEqual(['linked', 'synthetic-role', 'target'])
  const browser = { cookie: `${browserCookie}=${createBrowserSession(db, 'synthetic-development-user', 'CANARY-csrf').id}` }
  for (const page of ['/admin/roles', '/admin/invitations', '/admin/settings/sign-in/idp?tab=rules']) {
    const response = await get(page, browser), html = await response.text();
    expect([page, response.status, html.includes('Linked'), html.includes(generated), html.includes('(generated ')]).toEqual([page, 200, true, false, false])
  }
  const user = await (await get('/v1/admin/users/synthetic-ordinary', admin)).json() as { revision: number }
  const attempts = await Promise.all([
    get(`/v1/admin/roles/${generated}`, admin), get(`/v1/admin/roles/${generated}/members`, admin),
    send('PATCH', `/v1/admin/roles/${generated}`, { name: 'Renamed', expectedRevision: 1 }), send('DELETE', `/v1/admin/roles/${generated}`, { expectedRevision: 1 }, name),
    send('PUT', '/v1/admin/users/synthetic-ordinary/roles', { roleIds: ['linked', generated], expectedRevision: user.revision }),
    send('POST', '/v1/admin/sso/role-rules', { providerId: 'idp', claim: 'groups', value: 'Synthetic.Generated', roleId: generated }),
    send('POST', '/v1/admin/sso/invitations', { providerId: 'idp', expectedUsername: 'invitee', displayName: 'Invitee', roleIds: [generated], expiresInDays: 7 }),
  ])
  expect(attempts.map(r => r.status)).toEqual([404, 404, 404, 404, 404, 404, 404])
  expect(db.prepare('SELECT name FROM roles WHERE id = ?').get(generated)).toEqual({ name })
  db.prepare("DELETE FROM user_roles WHERE user_id = 'synthetic-ordinary' AND role_id = 'target'").run()
  await get('/v1/admin/access-migration/report', admin)
  expect(db.prepare('SELECT 1 FROM roles WHERE id = ?').get(generated)).toBeUndefined()
})

test('in shadow the effective-access route answers from a rebuild of the current old records, not a stale role', async () => {
  const send = (method: string, path: string, payload: unknown) => fetch(`${url}${path}`, { method, headers: { ...admin, 'content-type': 'application/json' }, body: JSON.stringify(payload) })
  const effective = async () => (await (await get('/v1/admin/users/synthetic-sso/effective-access', admin)).json() as { accessModel: string; role: unknown }) 
  const rule = await (await send('POST', '/v1/admin/sso/role-rules', { providerId: 'idp', claim: 'groups', value: 'Synthetic.Linked', roleId: 'linked' })).json() as { id: string; revision: number }
  db.prepare('INSERT INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)').run('synthetic-sso', 'linked', rule.id)
  expect(await effective()).toEqual(expect.objectContaining({ accessModel: 'shadow', role: { id: 'linked', name: 'Linked', roleRuleId: rule.id } }))
  expect((await send('PATCH', `/v1/admin/sso/role-rules/${rule.id}`, { providerId: 'idp', claim: 'groups', value: 'Synthetic.Linked', roleId: 'target', expectedRevision: rule.revision })).status).toBe(200)
  db.prepare('INSERT INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)').run('synthetic-sso', 'target', rule.id)
  expect((await effective()).role).toEqual({ id: 'target', name: 'Target', roleRuleId: rule.id })
})
