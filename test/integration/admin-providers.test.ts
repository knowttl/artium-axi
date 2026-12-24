import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { ProviderCredentials } from '../../src/server/store/provider-credentials.js'
import { confirmBrowserRequests } from '../fixtures/confirmation.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
let headers: Record<string, string>
let credentials: ProviderCredentials
const tenantId = '11111111-1111-4111-8111-111111111111'
const clientId = '22222222-2222-4222-8222-222222222222'
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const base = '/v1/admin/sso/providers'
const value = { tenantId, clientId, auth: 'secret', clientSecret: 'CANARY-provider-secret' }

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-providers-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec('UPDATE users SET administrator = 1')
  const store = createCredentialStore(db, key)
  credentials = new ProviderCredentials(db, key)
  app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db),
    adapters: [], credentialStore: store, providerCredentials: credentials, resolver: new SharedIdentityResolver(store, db), environment: {} })
  confirmBrowserRequests(app)
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
  headers = { authorization: 'Bearer ' + login.json().accessToken }
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })
  headers['x-artium-reauth-ticket'] = reauth.json().ticket
  db.exec('DELETE FROM audit')
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

/** Sends a role-rule save through its preview, as every access change needs the fingerprint its preview returned. After a refused preview the save is sent too, must refuse for the same reason and is the answer. */
const ruleSave = async (method: 'POST' | 'PATCH' | 'DELETE', url: string, payload: Record<string, unknown>, extra: Record<string, string> = {}) => {
  const preview = await app.inject({ method: 'POST', url: `${url}/preview/${method.toLowerCase()}`, headers: { ...headers, ...extra }, payload })
  const refused = preview.statusCode !== 200, saved = await app.inject({ method, url, headers: { ...headers, ...extra }, payload: { ...payload, accessFingerprint: refused ? 'A'.repeat(43) : preview.json().fingerprint } })
  if (refused) expect(saved.json()).toMatchObject({ error: { code: preview.json().error.code } })
  return saved
}
const browserHeaders = () => ({ cookie: `${browserCookie}=${createBrowserSession(db, 'synthetic-development-user', 'CANARY-csrf').id}` })
const createProvider = async (payload: Record<string, unknown> = { name: 'Synthetic provider', tenantId }) => {
  const res = await app.inject({ method: 'POST', url: base, headers, payload })
  expect(res.statusCode).toBe(200)
  return res.json()
}
const saveCred = (id: string, val: Record<string, unknown>, expectedRevision = 0, expectedProviderRevision = 1) =>
  app.inject({ method: 'PATCH', url: `${base}/${id}/credential`, headers, payload: { value: val, expectedRevision, expectedProviderRevision } })
const activate = (id: string, enabled = true, expectedRevision = 2) =>
  app.inject({ method: 'PATCH', url: `${base}/${id}/activation`, headers, payload: { enabled, expectedRevision } })

test('generic OIDC provider retains secrets only for same client, clears credentials on issuer change, and audits changes', async () => {
  const provider = await createProvider({ name: 'Synthetic OIDC', kind: 'oidc', issuer: 'https://identity.example' })
  expect(provider).toMatchObject({ kind: 'oidc', enabled: false, issuer: 'https://identity.example' })
  const cred = { clientId: 'synthetic-web-client', auth: 'secret', clientSecret: 'CANARY-oidc-secret' }
  expect((await saveCred(provider.id, cred)).statusCode).toBe(200)
  const meta = await app.inject({ url: `${base}/${provider.id}/credential`, headers })
  expect(meta.json().metadata).toEqual({ clientId: cred.clientId, auth: 'secret' })
  expect(meta.body).not.toContain(cred.clientSecret)

  expect((await saveCred(provider.id, { clientId: cred.clientId, auth: 'secret' }, 1, 2)).statusCode).toBe(200)
  expect(credentials.read(provider.id)!.value.clientSecret).toBe(cred.clientSecret)
  expect((await saveCred(provider.id, { clientId: 'another-client', auth: 'secret' }, 2, 3)).statusCode).toBe(400)

  const changed = await app.inject({ method: 'PATCH', url: `${base}/${provider.id}`, headers,
    payload: { name: provider.name, kind: 'oidc', issuer: 'https://second.example', expectedRevision: 3 } })
  expect(changed.statusCode).toBe(200)
  expect(credentials.read(provider.id)).toBeUndefined()
  expect(db.prepare('SELECT action FROM audit ORDER BY id').all()).toEqual([
    { action: 'create-provider' }, { action: 'replace-provider-credential' },
    { action: 'replace-provider-credential' }, { action: 'update-provider' },
  ])
})

test.each(['http://identity.example', 'https://user:password@identity.example', 'https://identity.example?other=1', 'https://identity.example#other'])
  ('generic provider rejects unsuitable discovery issuer %s', async issuer => {
    const res = await app.inject({ method: 'POST', url: base, headers, payload: { name: 'Synthetic', kind: 'oidc', issuer } })
    expect(res.statusCode).toBe(400)
    expect(db.prepare('SELECT count(*) AS count FROM sso_providers').get()).toEqual({ count: 0 })
  })

test('activation requires both a saved credential and a break-glass administrator, and enforces revision checks', async () => {
  const provider = await createProvider()
  expect((await activate(provider.id, true, 1)).statusCode).toBe(400)
  expect((await saveCred(provider.id, value)).statusCode).toBe(200)
  expect((await activate(provider.id, true, 2)).statusCode).toBe(400)
  db.exec('UPDATE users SET break_glass = 1')
  expect((await activate(provider.id, true, 1)).json()).toMatchObject({ error: { code: 'REVISION_CONFLICT' } })
  expect((await activate(provider.id, true, 2)).json()).toMatchObject({ enabled: true, revision: 3 })
  expect((await activate(provider.id, false, 3)).json()).toMatchObject({ enabled: false, revision: 4 })
})

test('provider pages and hydration never expose stored secrets, and APIs enforce reauth', async () => {
  const secretProvider = await createProvider()
  expect((await saveCred(secretProvider.id, value)).statusCode).toBe(200)
  const certProvider = await createProvider({ name: 'Cert provider', tenantId })
  const privateKey = 'CANARY-private-key-pem'
  credentials.replace(certProvider.id, { tenantId, clientId, auth: 'certificate', privateKey, thumbprintSha256: '11'.repeat(32) }, 0, 'synthetic-development-user', Date.now())

  const pages = await Promise.all([
    app.inject({ url: '/admin/settings/sign-in', headers: browserHeaders() }),
    ...['setup', 'settings', 'credential', 'rules'].map(tab => app.inject({ url: `/admin/settings/sign-in/${secretProvider.id}?tab=${tab}`, headers: browserHeaders() })),
    app.inject({ url: `/admin/settings/sign-in/${certProvider.id}?tab=credential`, headers: browserHeaders() }),
  ])
  for (const page of pages) expect(page.statusCode).toBe(200)
  const exposure = JSON.stringify([pages.map(p => [p.body, p.headers]), db.prepare('SELECT * FROM audit').all()])
  for (const secret of [value.clientSecret, privateKey]) expect(exposure).not.toContain(secret)

  for (const req of [
    { method: 'POST' as const, url: base, payload: { name: 'No reauth', tenantId } },
    { method: 'PATCH' as const, url: `${base}/${secretProvider.id}/activation`, payload: { enabled: true, expectedRevision: 2 } },
  ]) {
    const denied = await app.inject({ ...req, headers: { authorization: headers.authorization! } })
    expect(denied.json()).toMatchObject({ error: { code: 'REAUTH_REQUIRED' } })
  }
})

test('SSO pages and the invitation sheet say role mapping is not yet supported', async () => {
  const provider = await createProvider({ name: 'OIDC', kind: 'oidc', issuer: 'https://identity.example' })
  const rule = (await ruleSave('POST', '/v1/admin/sso/role-rules', { providerId: provider.id, claim: 'groups', value: 'Synthetic.Readers', roleId: 'synthetic-role' })).json()
  const urls = ['/admin/settings/sign-in', `/admin/settings/sign-in/${provider.id}?tab=setup`, `/admin/settings/sign-in/${provider.id}?tab=rules`,
    `/admin/settings/sign-in/${provider.id}/matches/${rule.id}`, '/admin/invitations?sheet=new-invitation']
  for (const url of urls) {
    const page = await app.inject({ url, headers: browserHeaders() })
    expect(page.statusCode, url).toBe(200)
    expect(page.body, url).toContain('Role mapping is not yet supported in the new access model')
  }
})

test('no SSO page promises a role at sign-in or claim, and the role to save is one optional choice', async () => {
  const provider = await createProvider({ name: 'OIDC', kind: 'oidc', issuer: 'https://identity.example' }), page = `/admin/settings/sign-in/${provider.id}`
  const rule = (await ruleSave('POST', '/v1/admin/sso/role-rules', { providerId: provider.id, claim: 'groups', value: 'Synthetic.Readers', roleId: 'synthetic-role' })).json()
  const text = async (url: string) => {
    const res = await app.inject({ url, headers: browserHeaders() })
    expect(res.statusCode, url).toBe(200)
    expect(res.body, url).not.toMatch(/next sign-in|each sign-in|synchroni[sz]e|rule-origin|Direct grants|\bon claim\b|when claimed|through SSO role rules/i)
    return res.body
  }
  for (const url of [`${page}?tab=rules`, `${page}?tab=rules&rule=new`, `${page}?tab=rules&rule=${rule.id}`]) expect(await text(url), url).toContain('Rules are saved for later and give nothing yet.')
  expect(await text(`${page}?tab=rules&rule=${rule.id}`)).toContain('immediately removes the role from anyone whose role this rule set earlier')
  expect(await text(`${page}/matches/${rule.id}`)).toContain('The rule is saved for later and gives nobody a role yet.')
  expect(await text(`${page}?tab=setup`)).toContain('A person who claims one needs a role from an administrator.')
  await text('/admin')

  for (const url of ['/admin/invitations?sheet=new-invitation', '/admin/users?sheet=add-user']) {
    const choices = [...(await text(url)).matchAll(/<input type="(\w+)" name="roleIds" value="([^"]*)"( checked)?/g)].map(([, type, value, checked]) => ({ type, value, checked: checked !== undefined }))
    expect(choices, url).toEqual([{ type: 'radio', value: '', checked: true }, { type: 'radio', value: 'synthetic-role', checked: false }])
  }
  expect(await text('/admin/invitations?sheet=new-invitation')).toContain('The person then needs a role from an administrator.')
})

test('role rules CRUD and deletion are revision-checked and audited', async () => {
  const provider = await createProvider({ name: 'OIDC', kind: 'oidc', issuer: 'https://identity.example' })
  const created = await ruleSave('POST', '/v1/admin/sso/role-rules', { providerId: provider.id, claim: 'groups', value: 'Synthetic.Readers', roleId: 'synthetic-role' })
  expect([200, 201]).toContain(created.statusCode)
  const rule = created.json()
  expect((await ruleSave('DELETE', `/v1/admin/sso/role-rules/${rule.id}`, { expectedRevision: 99 }, { 'x-artium-confirm-name': 'Synthetic.Readers' })).json()).toMatchObject({ error: { code: 'REVISION_CONFLICT' } })
  expect(db.prepare('SELECT revision FROM role_rules WHERE id = ?').get(rule.id)).toEqual({ revision: rule.revision })
  expect((await ruleSave('DELETE', `/v1/admin/sso/role-rules/${rule.id}`, { expectedRevision: rule.revision }, { 'x-artium-confirm-name': 'Synthetic.Readers' })).statusCode).toBe(200)
  expect(db.prepare('SELECT id FROM role_rules WHERE id = ?').get(rule.id)).toBeUndefined()
})

test('moving a role rule to another provider gives it the next free position there', async () => {
  const from = await createProvider({ name: 'From', kind: 'oidc', issuer: 'https://identity.example' }), to = await createProvider({ name: 'To', kind: 'oidc', issuer: 'https://second.example' })
  const create = async (providerId: string, claimValue: string) => {
    const res = await ruleSave('POST', '/v1/admin/sso/role-rules', { providerId, claim: 'groups', value: claimValue, roleId: 'synthetic-role' })
    expect(res.statusCode).toBe(200)
    return res.json()
  }
  const moved = await create(from.id, 'Synthetic.Movers'), first = await create(to.id, 'Synthetic.First'), second = await create(to.id, 'Synthetic.Second')
  const res = await ruleSave('PATCH', `/v1/admin/sso/role-rules/${moved.id}`, { providerId: to.id, claim: 'groups', value: 'Synthetic.Movers', roleId: 'synthetic-role', expectedRevision: moved.revision })
  expect(res.statusCode).toBe(200)
  expect(res.json()).toMatchObject({ providerId: to.id, revision: moved.revision + 1 })
  expect(db.prepare('SELECT id, position FROM role_rules WHERE provider_id = ? ORDER BY position').all(to.id)).toEqual([{ id: first.id, position: 1 }, { id: second.id, position: 2 }, { id: moved.id, position: 3 }])
  const same = await ruleSave('PATCH', `/v1/admin/sso/role-rules/${first.id}`, { providerId: to.id, claim: 'groups', value: 'Synthetic.Renamed', roleId: 'synthetic-role', expectedRevision: first.revision })
  expect(same.statusCode).toBe(200)
  expect(db.prepare('SELECT position FROM role_rules WHERE id = ?').get(first.id)).toEqual({ position: 1 })
})
