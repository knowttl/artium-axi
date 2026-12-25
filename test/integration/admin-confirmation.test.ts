import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { confirmationRoutes } from '../../src/shared/confirmation-routes.js'
import { mintConfirmation } from '../../src/server/admin/confirmation-token.js'
import { createAppShell } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let resetStore: () => void
let routes: string[]
let headers: Record<string, string>
let csrf: string
const now = Date.UTC(2026, 0, 1)
const owner = 'synthetic-development-user'
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const revokeAll = '/v1/admin/tokens/revoke-all'
const formHeader = { 'content-type': 'application/x-www-form-urlencoded' }

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-confirmation-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  new FakeCredentialStore([{ reference: { tool: 'falcon-axi', id: 'synthetic-falcon' }, value: {} }]).seed(db)
  db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'; UPDATE delegation_settings SET minting_enabled = 1")
  const store = createCredentialStore(db, key)
  routes = []
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [], credentialStore: store,
    resolver: new SharedIdentityResolver(store, db), environment: {},
    onRoute: (method, url) => routes.push(...[method].flat().map(name => `${name} ${url}`)) }).app
  resetStore = createStoreSnapshot(db)
})
beforeEach(async () => {
  vi.spyOn(Date, 'now').mockReturnValue(now)
  resetStore()
  headers = browserHeaders()
  db.prepare('UPDATE sessions SET reauthenticated_at = ?').run(now)
  csrf = pageForm(await tokenPage(), revokeAll).inputs._csrf!
})
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const browserHeaders = () => ({ host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, owner, 'CANARY-csrf').id}; _csrf=CANARY-csrf` })
const mint = (id: string) => createDelegation(db, owner, { label: `Synthetic ${id}`, scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true, reusable: true, expiresAt: now + 3600000 }, [], id as never, now)
const revoked = () => db.prepare('SELECT id FROM delegations WHERE revoked_at IS NOT NULL ORDER BY id').all().map(r => (r as { id: string }).id)
const tokenPage = async () => (await app.inject({ url: '/admin/tokens', headers })).body
const post = (url: string, payload: Record<string, unknown>, as = headers) => app.inject({ method: 'POST', url, headers: as, payload: { _csrf: csrf, ...payload } })
const postForm = (url: string, inputs: Record<string, string>, as: Record<string, string> = headers) =>
  app.inject({ method: 'POST', url, headers: { ...as, ...formHeader }, payload: new URLSearchParams(inputs).toString() })

function pageForm(body: string, action: string) {
  const [, tag, content] = body.match(new RegExp(`<form([^>]*action="${action}"[^>]*)>(.*?)</form>`, 's')) ?? []
  const attrs = (m: string) => Object.fromEntries([...m.matchAll(/([\w-]+)="([^"]*)"/g)].map(x => [x[1]!, x[2]!]))
  const inputs = Object.fromEntries([...(content ?? '').matchAll(/<input([^>]*)>/g)].map(x => attrs(x[1]!)).filter(i => i.name).map(i => [i.name!, i.value ?? '']))
  return { attributes: attrs(tag ?? ''), inputs }
}

test('every confirmation route is registered, and confirmation tokens stay outside native inputs', async () => {
  expect(Object.keys(confirmationRoutes).filter(r => !routes.includes(r))).toEqual([])
  const revoke = pageForm(await tokenPage(), revokeAll)
  expect(revoke.attributes['data-confirm-token']).toMatch(/^\d+\.[\w-]+$/)
  expect(Object.keys(revoke.inputs)).not.toContain('_confirm')
})

test('native post without confirmation renders confirmation step without leaking extra fields or cross-origin referer, and confirming completes once', async () => {
  mint('token-live')
  const page = pageForm(await tokenPage(), revokeAll)
  const step = await postForm(revokeAll, { ...page.inputs, temporaryPassword: 'CANARY-typed-secret' },
    { ...headers, referer: 'https://elsewhere.example/admin/tokens' })
  expect(step.statusCode).toBe(200)
  expect(step.body).not.toContain('CANARY-typed-secret')
  expect(step.body).not.toContain('elsewhere.example')
  expect(revoked()).toEqual([])
  const completed = await postForm(revokeAll, pageForm(step.body, revokeAll).inputs)
  expect([completed.statusCode, completed.headers.location]).toEqual([303, '/admin'])
  expect(revoked()).toEqual(['token-live'])
})

test('scripted requests require action-, target-, and session-bound confirmation tokens and reject malformed ones', async () => {
  mint('token-a')
  mint('token-b')
  expect((await post(revokeAll, {})).json().error.code).toBe('CONFIRMATION_REQUIRED')
  const page = await tokenPage()
  const forAll = pageForm(page, revokeAll).attributes['data-confirm-token']!
  const forA = pageForm(page, '/v1/admin/tokens/token-a/revoke').attributes['data-confirm-token']!
  for (const [url, token] of [['/v1/admin/tokens/token-a/revoke', forAll], ['/v1/admin/tokens/token-b/revoke', forA], [revokeAll, forA]] as const) {
    expect((await post(url, { _confirm: token })).json().error.code).toBe('CONFIRMATION_REQUIRED')
  }
  expect((await post(revokeAll, { _confirm: forAll }, browserHeaders())).json().error.code).toBe('CONFIRMATION_REQUIRED')
  for (const bad of ['', 'garbage', `${now}.`, `${now + 1}.${forAll.split('.')[1]}`]) {
    expect((await post(revokeAll, { _confirm: bad })).json().error.code).toBe('CONFIRMATION_REQUIRED')
  }
  expect(revoked()).toEqual([])
  const ok = await post(revokeAll, { _confirm: forAll }, { ...headers, accept: 'application/json' })
  expect(ok.statusCode).toBe(204)
  expect(revoked()).toEqual(['token-a', 'token-b'])
})

test('lapsed confirmation returns a fresh confirmation token for the same action and session', async () => {
  mint('token-live')
  const issued = pageForm(await tokenPage(), revokeAll).attributes['data-confirm-token']!
  vi.spyOn(Date, 'now').mockReturnValue(now + 20 * 60000)
  expect((await app.inject({ url: '/admin/tokens', headers })).statusCode).toBe(200)
  vi.spyOn(Date, 'now').mockReturnValue(now + 40 * 60000)
  db.prepare('UPDATE sessions SET reauthenticated_at = ?').run(now + 40 * 60000)
  const lapsed = await post(revokeAll, { _confirm: issued })
  expect([lapsed.statusCode, lapsed.json().error.code]).toEqual([428, 'CONFIRMATION_REQUIRED'])
  const fresh = lapsed.headers['x-artium-confirmation'] as string
  expect(fresh).toBeTruthy()
  expect((await post(revokeAll, { _confirm: fresh })).statusCode).toBe(204)
  expect(revoked()).toEqual(['token-live'])
})

test('bearer-authenticated revoke-all requires x-artium-confirm-name, and native post to script-required route is rejected with 409', async () => {
  mint('token-live')
  const archive = `/v1/admin/users/${owner}/archive`
  const archivePage = (await app.inject({ url: `/admin/users/${owner}`, headers })).body
  expect((await postForm(archive, pageForm(archivePage, archive).inputs)).statusCode).toBe(409)

  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
  const bearer = { authorization: `Bearer ${login.json().accessToken}` }
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: bearer, payload: { password: 'CANARY-local-password' } })
  const authHeaders = { ...bearer, 'x-artium-reauth-ticket': reauth.json().ticket }
  expect((await app.inject({ method: 'POST', url: revokeAll, headers: authHeaders, payload: {} })).statusCode).toBe(428)
  const res = await app.inject({ method: 'POST', url: revokeAll, headers: { ...authHeaders, 'x-artium-confirm-name': 'revoke-all' }, payload: {} })
  expect(res.statusCode).toBe(204)
  expect(revoked()).toEqual(['token-live'])
})

test.each([
  ['POST', '/v1/admin/ssh/credential-delete', 'credential-one', { id: 'credential-one', expectedRevision: 1, confirm: true }, 'ssh_credentials', 'credential-one'],
  ['POST', '/v1/admin/ssh/host-delete', 'host-one', { id: 'host-one', expectedRevision: 1, confirm: true }, 'ssh_hosts', 'host-one'],
  ['DELETE', '/v1/admin/sso/role-rules/rule-one', 'Group.One', { expectedRevision: 1 }, 'role_rules', 'rule-one'],
  ['DELETE', '/v1/admin/tools/falcon-axi/instances/instance-one', 'instance-one', { expectedId: 'instance-id', expectedRevision: 1 }, 'credentials', 'instance-id'],
] as const)('%s %s requires exact typed target name before deleting', async (method, url, name, payload, table, id) => {
  db.exec(`INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('provider-one', 'Provider', 'oidc', 'https://example.test', 1);
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('rule-one', 'provider-one', 'groups', 'Group.One', 'synthetic-role');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses) VALUES ('host-one', '127.0.0.1', 22, '[]', '[]');
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at)
      VALUES ('credential-one', 'ssh-axi', 1, 'synthetic', X'00', X'00', X'00', 0);
    INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag)
      VALUES ('instance-id', 'falcon-axi', 'instance-one', 1, 'synthetic', zeroblob(12), X'00', zeroblob(16))`)
  const session = headers.cookie!.split(`${browserCookie}=`)[1]!.split(';')[0]!
  const sessionId = (await app.inject({ method: 'GET', url: '/reauth?status=1', headers: { cookie: `${browserCookie}=${session}` } })).json().sessionId
  const confirmation = mintConfirmation(sessionId, method, url, name)
  const req = (typed: string, extra: Record<string, string> = {}) => app.inject({ method, url, headers, payload: { _csrf: csrf, ...payload, _confirm: confirmation, _confirmName: typed, ...extra } })
  expect((await req('wrong-name')).json().error.code).toBe('CONFIRMATION_REQUIRED')
  expect(db.prepare(`SELECT id FROM ${table} WHERE id = ?`).get(id)).toEqual({ id })
  const preview = await app.inject({ method: 'POST', url: `${url}/preview/${method.toLowerCase()}`, headers: { ...headers, 'x-artium-confirm-name': name }, payload: { _csrf: csrf, ...payload } })
  expect(preview.statusCode, preview.body).toBe(200)
  expect((await req(name, { accessFingerprint: preview.json().fingerprint })).statusCode).toBe(200)
  expect(db.prepare(`SELECT id FROM ${table} WHERE id = ?`).get(id)).toBeUndefined()
})

test('unauthenticated or missing-session requests cannot bypass confirmation', async () => {
  mint('token-live')
  const res = await app.inject({ method: 'POST', url: revokeAll, headers: { host: 'localhost', origin: 'http://localhost' }, payload: {} })
  expect(res.statusCode).toBe(401)
  expect(revoked()).toEqual([])
})

// Proposal section 6.3: an access change saves only with its preview's fingerprint, which a form posted without the page script cannot carry.
test('a native post to an access change answers with the page-script page, before and after its confirmation, and saves nothing', async () => {
  db.exec("INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('provider-one', 'Provider', 'oidc', 'https://example.test', 1)")
  const url = '/v1/admin/sso/role-rules', inputs = { _csrf: csrf, providerId: 'provider-one', claim: 'groups', value: 'Group.One', roleId: 'synthetic-role' }
  const session = headers.cookie!.split(`${browserCookie}=`)[1]!.split(';')[0]!
  const sessionId = (await app.inject({ method: 'GET', url: '/reauth?status=1', headers: { cookie: `${browserCookie}=${session}` } })).json().sessionId
  for (const extra of [{}, { _confirm: mintConfirmation(sessionId, 'POST', url, '') }] as Record<string, string>[]) {
    const response = await postForm(url, { ...inputs, ...extra })
    expect([response.statusCode, response.headers['content-type']], `${Object.keys(extra)}`).toEqual([409, expect.stringMatching(/^text\/html/)])
    expect(response.body).toContain('Page script required')
  }
  expect(db.prepare('SELECT COUNT(*) AS n FROM role_rules').get()).toEqual({ n: 0 })
})
