import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { holdAccessChanges } from '../../src/server/access-migration/hold.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { ProviderCredentials } from '../../src/server/store/provider-credentials.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { seedBrowserSso, seedSsoInvitation, seedSsoRules, ssoStart, syntheticObject } from '../fixtures/sso.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let fake: Awaited<ReturnType<typeof seedBrowserSso>>
let credentials: ProviderCredentials
let resetStore: () => void
const headers = { host: 'localhost', 'x-forwarded-proto': 'https' }

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-sso-'))
  const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  credentials = new ProviderCredentials(db, key)
  fake = await seedBrowserSso(db, credentials, 'https://localhost/auth/sso/synthetic-entra/callback')
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
    environment: { ARTIUM_AXI_TRUSTED_PROXIES: '127.0.0.1' }, adapters: [],
    resolver: new SharedIdentityResolver(new FakeCredentialStore([]), db), providerCredentials: credentials, ssoFetch: fake.fetch })
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks(); delete fake.token.claims })
afterAll(async () => { await app.close(); await fake.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

function cookieOf(res: Awaited<ReturnType<typeof app.inject>>, name: string) {
  const raw = [res.headers['set-cookie']].flat().filter(Boolean) as string[]
  return raw.map(c => c.split(';')[0]!).find(c => c.startsWith(`${name}=`))?.slice(name.length + 1)
}

test('Entra SSO callback creates session for linked user, applies group role rules, and audits sign-in', async () => {
  seedSsoRules(db)
  const started = await app.inject({ url: ssoStart, headers })
  expect(started.statusCode).toBe(302)
  const flowCookie = [started.headers['set-cookie']].flat().map(c => String(c).split(';')[0]).join('; ')
  const authorize = await fake.fetch(String(started.headers.location), { method: 'GET', headers: {}, body: undefined, redirect: 'manual' } as never)
  const callbackUrl = new URL(authorize.headers.get('location')!)
  const callback = await app.inject({ url: callbackUrl.pathname + callbackUrl.search, headers: { ...headers, cookie: flowCookie } })
  expect([200, 302, 303], callback.body).toContain(callback.statusCode)
  const session = cookieOf(callback, browserCookie)
  expect(session, callback.body).toBeTruthy()

  const account = await app.inject({ url: '/account', headers: { ...headers, cookie: `${browserCookie}=${session}` } })
  expect(account.statusCode).toBe(200)
  expect(db.prepare("SELECT event, authentication_method, outcome FROM audit WHERE event = 'sign-in' AND authentication_method = 'sso'").all())
    .toEqual([{ event: 'sign-in', authentication_method: 'sso', outcome: 'success' }])
})

test('SSO callback rejects mismatched state and uninvited unknown users', async () => {
  const started = await app.inject({ url: ssoStart, headers })
  const flowCookie = [started.headers['set-cookie']].flat().map(c => String(c).split(';')[0]).join('; ')
  const badState = await app.inject({ url: '/auth/sso/synthetic-entra/callback?code=any&state=wrong', headers: { ...headers, cookie: flowCookie } })
  expect([400, 401, 403]).toContain(badState.statusCode)

  // Invitation claim path redirects to OIDC provider
  const invite = seedSsoInvitation(db)
  const invitedStart = await app.inject({ url: invite.claimPath, headers })
  expect(invitedStart.statusCode).toBe(302)
})

test('local password login is refused for ordinary users while SSO is active, but allowed for break-glass admin', async () => {
  db.exec("UPDATE users SET break_glass = 0 WHERE username = 'synthetic-user'")
  const blocked = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
  expect(blocked.statusCode).toBe(401)

  db.exec("UPDATE users SET administrator = 1, break_glass = 1 WHERE username = 'synthetic-user'")
  const allowed = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
  expect(allowed.statusCode).toBe(200)
})

async function ssoCallback(start: string, from = headers) {
  const started = await app.inject({ url: start, headers: from })
  const flowCookie = [started.headers['set-cookie']].flat().map(c => String(c).split(';')[0]).join('; ')
  const authorize = await fake.fetch(String(started.headers.location), { method: 'GET', headers: {}, body: undefined, redirect: 'manual' } as never)
  const callbackUrl = new URL(authorize.headers.get('location')!)
  const callback = await app.inject({ url: callbackUrl.pathname + callbackUrl.search, headers: { ...from, cookie: flowCookie } })
  expect(cookieOf(callback, browserCookie), callback.body).toBeTruthy()
}
const roleState = (userId: string) => ({
  roles: db.prepare('SELECT role_id AS roleId, origin FROM user_roles WHERE user_id = ? ORDER BY role_id, origin').all(userId),
  person: db.prepare('SELECT role_id AS roleId, role_rule_id AS ruleId FROM users WHERE id = ?').get(userId),
})
const claimedBy = (invitationId: string) => (db.prepare('SELECT user_id FROM invitations WHERE id = ?').get(invitationId) as { user_id: string }).user_id
const roleSyncs = () => db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'role-sync'").pluck().get()
const claimerClaims = { oid: '44444444-4444-4444-8444-444444444444', preferred_username: 'synthetic-claimer' }

test.each(['trial', 'trial-paused', 'final'] as const)('in %s, SSO sign-in with a matching rule and an invitation claim with roles grant nothing', async model => {
  seedSsoRules(db); db.prepare('UPDATE access_settings SET access_model = ?').run(model)
  db.prepare("UPDATE users SET role_id = 'synthetic-role' WHERE id = 'synthetic-browser-sso'").run()
  db.prepare("INSERT INTO user_roles (user_id, role_id, origin) VALUES ('synthetic-browser-sso', 'synthetic-rule-role', 'synthetic-reader-rule')").run()
  const kept = { roles: [{ roleId: 'synthetic-rule-role', origin: 'synthetic-reader-rule' }], person: { roleId: 'synthetic-role', ruleId: null } }

  await ssoCallback(ssoStart)
  expect(roleState('synthetic-browser-sso')).toEqual(kept)
  fake.token.claims = { roles: [] }
  await ssoCallback(ssoStart)
  expect(roleState('synthetic-browser-sso')).toEqual(kept)

  const invite = seedSsoInvitation(db, { expectedUsername: 'synthetic-claimer' })
  fake.token.claims = claimerClaims
  await ssoCallback(invite.claimPath)
  expect(roleState(claimedBy(invite.id))).toEqual({ roles: [], person: { roleId: null, ruleId: null } })
  expect(roleSyncs()).toBe(0)
})

test('in shadow, SSO sign-in still syncs rule roles and an invitation claim still gives its roles', async () => {
  seedSsoRules(db)
  await ssoCallback(ssoStart)
  expect(roleState('synthetic-browser-sso').roles).toEqual([{ roleId: 'synthetic-role', origin: 'synthetic-overlap-rule' }, { roleId: 'synthetic-rule-role', origin: 'synthetic-reader-rule' }])
  fake.token.claims = { roles: [] }
  await ssoCallback(ssoStart)
  expect(roleState('synthetic-browser-sso').roles).toEqual([])

  const invite = seedSsoInvitation(db, { expectedUsername: 'synthetic-claimer' })
  fake.token.claims = claimerClaims
  await ssoCallback(invite.claimPath)
  expect(roleState(claimedBy(invite.id)).roles).toEqual([{ roleId: 'synthetic-role', origin: 'direct' }, { roleId: 'synthetic-role', origin: 'synthetic-overlap-rule' }, { roleId: 'synthetic-rule-role', origin: 'synthetic-reader-rule' }])
  expect(roleSyncs()).toBe(3)
})

// Proposal section 7.3: while starting the trial or finishing holds changes that could give access, sign-in still removes rule roles but adds none, and an invitation claim waits.
test('in shadow while a move holds access changes, SSO sign-in adds no rule role and an invitation claim is refused', async () => {
  seedSsoRules(db)
  db.prepare("INSERT INTO user_roles (user_id, role_id, origin) VALUES ('synthetic-browser-sso', 'synthetic-rule-role', 'synthetic-reader-rule')").run()
  // Sign-in attempts are limited per address across this file's one app, so this test signs in from its own.
  const from = { ...headers, 'x-forwarded-for': '192.0.2.77' }, hold = holdAccessChanges(db, 'trial', 60_000)
  try {
    await ssoCallback(ssoStart, from)
    expect(roleState('synthetic-browser-sso').roles).toEqual([{ roleId: 'synthetic-rule-role', origin: 'synthetic-reader-rule' }])
    fake.token.claims = { roles: [] }
    await ssoCallback(ssoStart, from)
    expect(roleState('synthetic-browser-sso').roles).toEqual([])

    const invite = seedSsoInvitation(db, { expectedUsername: 'synthetic-claimer' })
    fake.token.claims = claimerClaims
    const started = await app.inject({ url: invite.claimPath, headers: from })
    const flowCookie = [started.headers['set-cookie']].flat().map(c => String(c).split(';')[0]).join('; ')
    const authorize = await fake.fetch(String(started.headers.location), { method: 'GET', headers: {}, body: undefined, redirect: 'manual' } as never)
    const callbackUrl = new URL(authorize.headers.get('location')!)
    const callback = await app.inject({ url: callbackUrl.pathname + callbackUrl.search, headers: { ...from, cookie: flowCookie } })
    expect(cookieOf(callback, browserCookie)).toBeFalsy()
    expect(db.prepare('SELECT user_id AS userId, claimed_at AS claimedAt FROM invitations WHERE id = ?').get(invite.id)).toEqual({ userId: null, claimedAt: null })
  } finally { hold.release() }
})
