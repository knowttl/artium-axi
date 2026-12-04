import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { createAppShell } from '../../src/server/app.js'
import { ArtiumError } from '../../src/shared/errors.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { authDefaults, ssoDefaults, deviceDefaults, tokenDefaults } from '../../src/server/config.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { ProviderCredentials } from '../../src/server/store/provider-credentials.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { seedToolUser, issueTestAccessToken } from '../fixtures/tokens.js'
import { seedBrowserSso, seedSsoInvitation, seedSsoRules, ssoStart, syntheticObject, syntheticTenant } from '../fixtures/sso.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { delegationPaused, exchangeDelegation, hashToken, requireRecentAuth, verifyAccessToken } from '../../src/server/auth/tokens.js'

let directory: string
let db: Database.Database
let shell: ReturnType<typeof createAppShell>
let app: ReturnType<typeof createAppShell>['app']
let fake: Awaited<ReturnType<typeof seedBrowserSso>>
let credentials: ProviderCredentials
const headers = { host: 'localhost', 'x-forwarded-proto': 'https' }

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-sso-'))
  const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  credentials = new ProviderCredentials(db, key)
  fake = await seedBrowserSso(db, credentials, 'https://localhost/auth/sso/synthetic-entra/callback')
  shell = createAppShell({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'calls')), environment: { ARTIUM_AXI_TRUSTED_PROXIES: '127.0.0.1' },
    adapters: [], resolver: new SharedIdentityResolver(new FakeCredentialStore([]), db), providerCredentials: credentials,
    ssoFetch: fake.fetch })
  shell.mount({ name: 'test-session-probe', prefixes: ['/admin/test-session'], register(s) {
    s.app.get('/admin/test-session', async (r, reply) => {
      try { return s.services.readBrowserSession(r) }
      catch (error) { if (error instanceof ArtiumError) return reply.code(401).send({ code: error.code }); throw error }
    })
  } })
  app = shell.app
})

async function readSession(token: string) {
  const res = await app.inject({ method: 'GET', url: '/admin/test-session', headers: { ...headers, cookie: `${browserCookie}=${token}` } })
  if (res.statusCode !== 200) throw new ArtiumError(res.json().code)
  return res.json()
}

afterEach(async () => {
  vi.restoreAllMocks()
  await app.close()
  await fake.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

async function start(path = ssoStart, sessionToken?: string) {
  const response = await app.inject({ url: path, headers: { ...headers, ...(sessionToken ? { cookie: `${browserCookie}=${sessionToken}` } : {}) } })
  expect(response.statusCode).toBe(302)
  const authorization = new URL(response.headers.location!)
  expect(authorization.searchParams.get('code_challenge_method')).toBe('S256')
  const issued = await fetch(fake.url + '/authorize' + authorization.search, { redirect: 'manual' })
  expect(issued.status).toBe(302)
  const cookie = response.cookies.find(cookie => cookie.name === 'artium-sso')!
  expect(cookie).toMatchObject({ httpOnly: true, secure: true, sameSite: 'Lax', maxAge: 600 })
  return { url: issued.headers.get('location')!, cookie: `${cookie.name}=${cookie.value}` }
}

async function signedIn() {
  const response = await finish(await start())
  return response.cookies.find(cookie => cookie.name === browserCookie)!.value
}

test('successful SSO sign-in resumes a paused delegation', async () => {
  const now = Date.now()
  vi.spyOn(Date, 'now').mockReturnValue(now)
  db.prepare(`INSERT INTO delegations (id, creator_id, token_hash, label, scope_json, read_only, single_use, created_at, expires_at)
    VALUES ('synthetic-delegation', 'synthetic-browser-sso', ?, 'Synthetic', '{}', 1, 0, ?, ?)`).run(hashToken('synthetic-token'), now, now + 600000)
  expect(() => exchangeDelegation(db, 'synthetic-token')).toThrow('paused until its creator signs in again via SSO')
  await signedIn()
  expect(exchangeDelegation(db, 'synthetic-token').status).toBe('authenticated')
})

test('SSO reauth requires a new provider login and updates only the initiating session', async () => {
  const first = await signedIn()
  const second = await signedIn()
  const transaction = await start(ssoStart + '?reauth=1', first)
  expect(fake.authorizations.at(-1)).toMatchObject({ prompt: 'login' })
  const response = await finish(transaction)
  expect(response.statusCode).toBe(200)
  expect(response.body).toContain('/reauth?complete=1')
  expect(response.cookies.some(cookie => cookie.name === browserCookie || cookie.name === '_csrf')).toBe(false)
  expect((await readSession(first)).reauthenticated_at).not.toBeNull()
  expect((await readSession(second)).reauthenticated_at).toBeNull()
  expect(db.prepare("SELECT authentication_method, provider_id, subject, user_id FROM audit WHERE event = 'reauth'").get())
    .toEqual({ authentication_method: 'sso', provider_id: 'synthetic-entra', subject: `${syntheticTenant}:${syntheticObject}`, user_id: 'synthetic-browser-sso' })
  expect((await finish(transaction)).body).toContain('SSO_STATE_INVALID')
})

test('successful SSO reauth renews the delegation inactivity deadline', async () => {
  const now = Date.now()
  const clock = vi.spyOn(Date, 'now').mockReturnValue(now)
  const sessionToken = await signedIn()
  db.prepare('UPDATE delegation_settings SET sso_window_ms = 86400000 WHERE id = 1').run()
  clock.mockReturnValue(now + 1000)
  fake.token.claims = { auth_time: Math.floor((now + 1000) / 1000) }
  expect((await finish(await start(ssoStart + '?reauth=1', sessionToken))).statusCode).toBe(200)
  expect(delegationPaused(db, 'synthetic-browser-sso', now + 86400000)).toBe(false)
  expect(delegationPaused(db, 'synthetic-browser-sso', now + 86401000)).toBe(true)
})

test.each([
  { label: 'missing', value: null }, { label: 'stale', value: 1 },
  { label: 'future', value: 9_999_999_999 }, { label: 'non-numeric', value: 'fresh' },
])('SSO reauth refuses $label auth_time', async ({ value }) => {
  const sessionToken = await signedIn()
  fake.token.claims = { auth_time: value }
  const response = await finish(await start(ssoStart + '?reauth=1', sessionToken))
  expect(response.body).toContain('SSO_TOKEN_INVALID')
  expect((await readSession(sessionToken)).reauthenticated_at).toBeNull()
  expect(db.prepare("SELECT event, outcome FROM audit ORDER BY id DESC LIMIT 1").get()).toEqual({ event: 'reauth', outcome: 'SSO_TOKEN_INVALID' })
})

test('SSO reauth refuses a different identity without changing the signed-in user', async () => {
  const sessionToken = await signedIn()
  fake.token.claims = { oid: '44444444-4444-4444-8444-444444444444' }
  expect((await finish(await start(ssoStart + '?reauth=1', sessionToken))).body).toContain('SSO_TOKEN_INVALID')
  expect(await readSession(sessionToken)).toMatchObject({ user_id: 'synthetic-browser-sso', reauthenticated_at: null })
})

test.each(['revoked', 'expired', 'identity changed', 'user disabled', 'audit unavailable'])('SSO reauth cannot authorize a session after %s', async failure => {
  const sessionToken = await signedIn()
  const transaction = await start(ssoStart + '?reauth=1', sessionToken)
  if (failure === 'revoked') db.prepare('UPDATE sessions SET revoked_at = ?').run(Date.now())
  if (failure === 'expired') db.prepare('UPDATE sessions SET expires_at = ?').run(Date.now())
  if (failure === 'identity changed') db.prepare('UPDATE identities SET subject = ?').run('changed-subject')
  if (failure === 'user disabled') db.exec("UPDATE users SET disabled = 1 WHERE id = 'synthetic-browser-sso'")
  if (failure === 'audit unavailable') db.exec("CREATE TRIGGER synthetic_reauth_audit_failure BEFORE INSERT ON audit WHEN NEW.event = 'reauth' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
  expect((await finish(transaction)).statusCode).toBeGreaterThanOrEqual(400)
  expect(db.prepare('SELECT reauthenticated_at FROM sessions').get()).toEqual({ reauthenticated_at: null })
})

test('SSO reauth cannot start without its session or use an invitation', async () => {
  expect((await app.inject({ url: ssoStart + '?reauth=1', headers })).statusCode).toBe(401)
  expect((await app.inject({ url: seedSsoInvitation(db).claimPath + '&reauth=1', headers })).body).toContain('INVALID_INPUT')
})

async function signOut(sessionToken: string, providerLogout = false) {
  const cookie = `${browserCookie}=${sessionToken}; _csrf=${(await readSession(sessionToken)).csrf_token}`
  const page = await app.inject({ url: '/account', headers: { ...headers, cookie } })
  const csrf = /name="_csrf" value="([^"]+)"/.exec(page.body)![1]!
  return app.inject({ method: 'POST', url: '/logout', headers: { ...headers, origin: 'https://localhost',
    cookie },
    payload: { _csrf: csrf, ...(providerLogout ? { providerLogout: 'true' } : {}) } })
}

test('optional provider sign-out revokes the local session before offering the discovered end-session endpoint', async () => {
  const sessionToken = await signedIn()
  const response = await signOut(sessionToken, true)
  expect(response.statusCode).toBe(200)
  expect(response.body).not.toContain('action="/theme"')
  const link = /<a [^>]*data-provider-signout[^>]*>/.exec(response.body)![0]
  const destination = new URL(/ href="([^"]+)"/.exec(link)![1]!.replaceAll('&amp;', '&'))
  expect(destination.pathname).toBe(`/${syntheticTenant}/v2.0/logout`)
  expect(destination.searchParams.get('post_logout_redirect_uri')).toBe('https://localhost/login')
  expect(destination.searchParams.get('client_id')).toBe('33333333-3333-4333-8333-333333333333')
  await expect(readSession(sessionToken)).rejects.toMatchObject({ code: 'TOKEN_INVALID' })
  expect(db.prepare('SELECT revoked_at FROM session_families').get()).toMatchObject({ revoked_at: expect.any(Number) })
  expect(db.prepare("SELECT event, outcome FROM audit ORDER BY id DESC LIMIT 1").get()).toEqual({ event: 'sign-out', outcome: 'success' })
})

test('ordinary sign-out stays in artium', async () => {
  const sessionToken = await signedIn()
  expect((await signOut(sessionToken)).headers.location).toBe('/login')
  await expect(readSession(sessionToken)).rejects.toMatchObject({ code: 'TOKEN_INVALID' })
})

test('provider failure leaves artium signed out and explains the remaining provider session', async () => {
  const sessionToken = await signedIn()
  db.exec('UPDATE sso_providers SET enabled = 0')
  const response = await signOut(sessionToken, true)
  expect(response.statusCode).toBe(200)
  expect(response.body).not.toContain('action="/theme"')
  expect(response.body).toContain('provider session may still be active')
  await expect(readSession(sessionToken)).rejects.toMatchObject({ code: 'TOKEN_INVALID' })
})

async function finish(transaction: Awaited<ReturnType<typeof start>>) {
  return app.inject({ url: transaction.url, headers: { ...headers, cookie: transaction.cookie } })
}

test.each(['sign-in', 'reauth', 'device'])('SSO %s completion retains its continuation without a theme switch', async flow => {
  const session = flow === 'reauth' ? await signedIn() : undefined
  const device = flow === 'device' ? await deviceRequest() : undefined
  const suffix = session ? '?reauth=1' : device ? '?device=' + device.userCode : ''
  const response = await finish(await start(ssoStart + suffix, session))
  expect(response.body).not.toContain('action="/theme"')
  const cookies = response.cookies.filter(cookie => cookie.value).map(cookie => `${cookie.name}=${cookie.value}`)
  if (session) cookies.push(`${browserCookie}=${session}`)
  const cookie = cookies.join('; ')
  const destination = device ? '/device?code=' + device.userCode : session ? '/reauth?complete=1' : '/account'
  expect(response.body).toContain(`href="${destination}"`)
  const page = await app.inject({ url: destination, headers: { ...headers, cookie } })
  expect(page.statusCode).toBe(200)
  expect(page.body).toContain(device ? 'Approve' : session ? 'Confirmation complete' : 'Your account')
})

test('certificate-authenticated SSO issues an artium session without persisting provider tokens or recent-auth privilege', async () => {
  const response = await finish(await start())
  expect(response.statusCode).toBe(200)
  const cookie = response.cookies.find(cookie => cookie.name === browserCookie)!
  expect(cookie).toMatchObject({ secure: true, httpOnly: true, sameSite: 'Strict' })
  expect(await readSession(cookie.value)).toMatchObject({ user_id: 'synthetic-browser-sso', reauthenticated_at: null })
  expect(db.prepare('SELECT count(*) AS count FROM tokens').get()).toEqual({ count: 0 })
  expect(db.prepare('SELECT authentication_method, provider_id, subject, user_id, outcome FROM audit').all()).toEqual([
    { authentication_method: 'sso', provider_id: 'synthetic-entra', subject: `${syntheticTenant}:${syntheticObject}`, user_id: 'synthetic-browser-sso', outcome: 'success' },
  ])
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain('CANARY-')
  const account = await app.inject({ url: '/account', headers: { ...headers, cookie: `${browserCookie}=${cookie.value}` } })
  expect(account.statusCode).toBe(200)
  expect(account.body).toContain('SSO sign-in')
  expect(account.body).not.toContain('href="/password"')
})

test('secret-authenticated SSO exchanges the code with the encrypted client secret', async () => {
  fake.configuration.authentication = { kind: 'secret', secret: 'CANARY-sso-secret' }
  const current = credentials.read('synthetic-entra')!
  credentials.replace('synthetic-entra', { tenantId: current.value.tenantId, clientId: current.value.clientId,
    auth: 'secret', clientSecret: 'CANARY-sso-secret' }, current.revision, 'synthetic-development-user', Date.now())
  const response = await finish(await start())
  expect(response.statusCode).toBe(200)
  expect(db.prepare('SELECT user_id FROM sessions').get()).toEqual({ user_id: 'synthetic-browser-sso' })
})

test.each([
  { label: 'wrong audience', claims: { aud: 'other-client' } },
  { label: 'wrong authorized party', claims: { azp: 'other-client' } },
  { label: 'wrong nonce', claims: { nonce: 'other-nonce' } },
  { label: 'expired token', claims: { exp: 1 } },
  { label: 'future issue time', claims: { iat: 9_999_999_999 } },
  { label: 'missing immutable object id', claims: { oid: null } },
  { label: 'wrong tenant', claims: { tid: '44444444-4444-4444-8444-444444444444' } },
])('rejects $label before issuing a session', async ({ claims }) => {
  fake.token.claims = claims
  const response = await finish(await start())
  expect(response.statusCode).toBe(401)
  expect(response.body).toContain('SSO_TOKEN_INVALID')
  expect(response.body).not.toContain('action="/theme"')
  expect(db.prepare('SELECT count(*) AS count FROM sessions').get()).toEqual({ count: 0 })
  expect(db.prepare('SELECT outcome FROM audit').get()).toEqual({ outcome: 'SSO_TOKEN_INVALID' })
})

test('an expired transaction cannot exchange its authorization code', async () => {
  const transaction = await start()
  vi.spyOn(Date, 'now').mockReturnValue(Date.now() + ssoDefaults.transactionMs)
  const response = await finish(transaction)
  expect(response.statusCode).toBe(400)
  expect(response.body).toContain('SSO_STATE_INVALID')
  expect(response.body).not.toContain('action="/theme"')
})

test('callback requires the initiating browser cookie', async () => {
  const transaction = await start()
  const response = await finish({ ...transaction, cookie: '' })
  expect(response.statusCode).toBe(400)
  expect(response.body).toContain('SSO_STATE_INVALID')
})

test('a transaction cannot be replayed even with its original browser cookie', async () => {
  const transaction = await start()
  expect((await finish(transaction)).statusCode).toBe(200)
  expect((await finish(transaction)).body).toContain('SSO_STATE_INVALID')
  expect(db.prepare('SELECT count(*) AS count FROM sessions').get()).toEqual({ count: 1 })
})

test('callback is bound to its original state', async () => {
  const transaction = await start()
  const url = new URL(transaction.url)
  url.searchParams.set('state', 'CANARY-wrong-state')
  expect((await finish({ ...transaction, url: url.href })).body).toContain('SSO_STATE_INVALID')
  expect(db.prepare('SELECT count(*) AS count FROM sessions').get()).toEqual({ count: 0 })
})

test('callback is bound to its original provider', async () => {
  const transaction = await start()
  const url = new URL(transaction.url)
  url.pathname = '/auth/sso/other-provider/callback'
  expect((await finish({ ...transaction, url: url.href })).body).toContain('SSO_STATE_INVALID')
  expect(db.prepare('SELECT count(*) AS count FROM sessions').get()).toEqual({ count: 0 })
})

test.each(['disabled', 'settings changed', 'credential replaced'])('rejects a callback after provider is %s', async change => {
  const transaction = await start()
  if (change === 'disabled') db.exec('UPDATE sso_providers SET enabled = 0')
  if (change === 'settings changed') db.exec('UPDATE sso_providers SET revision = revision + 1')
  if (change === 'credential replaced') {
    const current = credentials.read('synthetic-entra')!
    credentials.replace('synthetic-entra', current.value, current.revision, 'synthetic-development-user', Date.now())
  }
  expect((await finish(transaction)).body).toContain('SSO_PROVIDER_ERROR')
  expect(db.prepare('SELECT count(*) AS count FROM sessions').get()).toEqual({ count: 0 })
})

test('disabled provider has no login link and cannot start SSO', async () => {
  db.exec('UPDATE sso_providers SET enabled = 0')
  expect((await app.inject({ url: '/login', headers })).body).not.toContain(ssoStart)
  expect((await app.inject({ url: ssoStart, headers })).body).toContain('SSO_PROVIDER_ERROR')
})

test('disabled linked user cannot establish a session', async () => {
  db.exec("UPDATE users SET disabled = 1 WHERE id = 'synthetic-browser-sso'")
  expect((await finish(await start())).statusCode).toBe(403)
  expect(db.prepare('SELECT outcome, user_id FROM audit').get()).toEqual({ outcome: 'USER_DISABLED', user_id: 'synthetic-browser-sso' })
  expect(db.prepare('SELECT count(*) AS count FROM sessions').get()).toEqual({ count: 0 })
})

test('audit failure rolls back the SSO session', async () => {
  const transaction = await start()
  db.exec("CREATE TRIGGER synthetic_audit_failure BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
  const response = await finish(transaction)
  expect(response.statusCode).toBe(503)
  expect(response.body).toContain('AUDIT_UNAVAILABLE')
  expect(response.cookies.some(cookie => cookie.name === browserCookie)).toBe(false)
  expect(db.prepare('SELECT count(*) AS count FROM session_families').get()).toEqual({ count: 0 })
})

test.each(['/auth/sso/synthetic-entra/callback', ssoStart + '?unsupported=true'])('%s is address-rate-limited and audited', async url => {
  const request = { url, headers }
  for (let index = 0; index < authDefaults.addressAttempts; index++) expect((await app.inject(request)).statusCode).toBe(400)
  const response = await app.inject(request)
  expect(response.statusCode).toBe(429)
  expect(db.prepare("SELECT count(*) AS count FROM audit WHERE outcome = 'AUTH_RATE_LIMITED'").get()).toEqual({ count: 1 })
})

function invitedIdentity() {
  fake.token.claims = { oid: '44444444-4444-4444-8444-444444444444', preferred_username: 'synthetic-invited' }
}

test('claim creates an SSO account with invitation roles and matching rule grants, never administrator access', async () => {
  invitedIdentity()
  seedSsoRules(db)
  const invite = seedSsoInvitation(db)
  expect((await finish(await start(invite.claimPath))).statusCode).toBe(200)
  const user = db.prepare("SELECT id, source, password_hash, administrator FROM users WHERE username = 'synthetic-invited'").get() as { id: string }
  expect(user).toMatchObject({ source: 'sso', password_hash: null, administrator: 0 })
  expect(db.prepare('SELECT role_id, origin FROM user_roles WHERE user_id = ? ORDER BY role_id, origin').all(user.id)).toEqual([
    { role_id: 'synthetic-role', origin: 'direct' }, { role_id: 'synthetic-role', origin: 'synthetic-overlap-rule' },
    { role_id: 'synthetic-rule-role', origin: 'synthetic-reader-rule' },
  ])
  expect(db.prepare('SELECT event FROM audit ORDER BY id').all()).toEqual([{ event: 'invite-claim' }, { event: 'role-sync' }, { event: 'sign-in' }])
})

test.each(['wrong username', 'expired during exchange', 'revoked during exchange', 'resent during exchange', 'already claimed'])('claim refuses %s without consuming a valid invitation or granting access', async failure => {
  invitedIdentity()
  const invite = seedSsoInvitation(db)
  if (failure === 'wrong username') fake.token.claims!.preferred_username = 'Synthetic-Invited'
  const transaction = await start(invite.claimPath)
  if (failure === 'expired during exchange') {
    const expiredAt = Date.now()
    vi.spyOn(Date, 'now').mockReturnValue(expiredAt)
    db.prepare('UPDATE invitations SET expires_at = ? WHERE id = ?').run(expiredAt, invite.id)
  }
  if (failure === 'revoked during exchange') db.prepare('UPDATE invitations SET revoked_at = ? WHERE id = ?').run(Date.now(), invite.id)
  if (failure === 'resent during exchange') db.prepare('UPDATE invitations SET token_hash = ? WHERE id = ?').run('rotated', invite.id)
  if (failure === 'already claimed') expect((await finish(await start(invite.claimPath))).statusCode).toBe(200)
  expect((await finish(transaction)).body).toContain('SSO_INVITE_INVALID')
  expect(db.prepare("SELECT count(*) AS count FROM sessions").get()).toEqual({ count: failure === 'already claimed' ? 1 : 0 })
  if (failure === 'wrong username') expect(db.prepare('SELECT claimed_at FROM invitations WHERE id = ?').get(invite.id)).toEqual({ claimed_at: null })
})

test('local link preserves user id, name, administrator and direct roles, removes password and revokes old sessions and tokens', async () => {
  invitedIdentity()
  const userId = 'synthetic-development-user'
  db.prepare('UPDATE users SET administrator = 1, break_glass = 1 WHERE id = ?').run(userId)
  const session = createBrowserSession(db, userId, 'synthetic-csrf')
  const token = issueTestAccessToken(db, userId)
  const invite = seedSsoInvitation(db, { userId })
  expect((await finish(await start(invite.claimPath))).statusCode).toBe(200)
  expect(db.prepare('SELECT username, display_name, password_hash, source, must_change, break_glass FROM users WHERE id = ?').get(userId))
    .toEqual({ username: 'synthetic-user', display_name: 'Synthetic User', password_hash: null, source: 'sso', must_change: 0, break_glass: 0 })
  await expect(readSession(session.id)).rejects.toMatchObject({ code: 'TOKEN_INVALID' })
  expect(() => verifyAccessToken(db, token)).toThrow()
  expect(db.prepare('SELECT user_id FROM identities WHERE subject = ?').get(`${syntheticTenant}:44444444-4444-4444-8444-444444444444`)).toEqual({ user_id: userId })
  expect(db.prepare("SELECT event FROM audit WHERE event = 'identity-link'").get()).toEqual({ event: 'identity-link' })
})

test('sign-in removes only this provider rule grants while retaining direct and other-provider grants', async () => {
  seedSsoRules(db)
  db.exec(`INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-browser-sso', 'synthetic-role');
    INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('other-provider', 'Synthetic other', 'oidc', 'https://other.example');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('other-rule', 'other-provider', 'roles', 'Other', 'synthetic-role');
    INSERT INTO user_roles (user_id, role_id, origin) VALUES ('synthetic-browser-sso', 'synthetic-role', 'other-rule')`)
  expect((await finish(await start())).statusCode).toBe(200)
  fake.token.claims = { roles: [] }
  expect((await finish(await start())).statusCode).toBe(200)
  expect(db.prepare("SELECT origin FROM user_roles WHERE user_id = 'synthetic-browser-sso' ORDER BY origin").all())
    .toEqual([{ origin: 'direct' }, { origin: 'other-rule' }])
  expect(db.prepare("SELECT arguments FROM audit WHERE event = 'role-sync' ORDER BY id DESC LIMIT 1").get()).toEqual({
    arguments: JSON.stringify({ added: [], removed: ['synthetic-overlap-rule', 'synthetic-reader-rule'] }),
  })
})

test('claim audit failure rolls back invitation consumption, identity, account and grants', async () => {
  invitedIdentity()
  seedSsoRules(db)
  const invite = seedSsoInvitation(db)
  const transaction = await start(invite.claimPath)
  db.exec("CREATE TRIGGER synthetic_claim_audit_failure BEFORE INSERT ON audit WHEN NEW.event = 'invite-claim' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
  expect((await finish(transaction)).body).toContain('AUDIT_UNAVAILABLE')
  expect(db.prepare('SELECT claimed_at, user_id FROM invitations WHERE id = ?').get(invite.id)).toEqual({ claimed_at: null, user_id: null })
  expect(db.prepare("SELECT id FROM users WHERE username = 'synthetic-invited'").get()).toBeUndefined()
  expect(db.prepare('SELECT count(*) AS count FROM sessions').get()).toEqual({ count: 0 })
})

async function deviceRequest() {
  const response = await app.inject({ method: 'POST', url: '/v1/auth/device', headers, payload: {} })
  expect(response.statusCode).toBe(200)
  return response.json() as { deviceCode: string, userCode: string, expiresAt: number, intervalMs: number }
}

async function deviceBrowser(code: string) {
  const response = await finish(await start(ssoStart + '?device=' + code))
  expect(response.statusCode).toBe(200)
  expect(response.body).toContain('/device?code=' + code)
  const cookies = response.cookies.map(cookie => `${cookie.name}=${cookie.value}`).join('; ')
  const page = await app.inject({ url: '/device?code=' + code, headers: { ...headers, cookie: cookies } })
  const csrf = /name="_csrf" value="([^"]+)"/.exec(page.body)![1]
  return { page, headers: { ...headers, origin: 'https://localhost', cookie: cookies }, csrf }
}

test.each(['approve', 'deny'])('CLI %s result has no theme switch', async decision => {
  const device = await deviceRequest()
  const browser = await deviceBrowser(device.userCode)
  const result = await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision } })
  expect(result.body).toContain(`Request ${decision === 'approve' ? 'approved' : 'denied'}`)
  expect(result.body).not.toContain('action="/theme"')
})

test('an approved CLI request remains visible until collected', async () => {
  const device = await deviceRequest()
  const browser = await deviceBrowser(device.userCode)
  const approval = await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision: 'approve' } })
  expect(approval.statusCode).toBe(200)
  const page = await app.inject({ url: '/device?code=' + device.userCode, headers: browser.headers })
  expect(page.statusCode).toBe(200)
  expect(page.body).toContain('This request is already approved. Return to your terminal.')
})

test('bearer SSO reauthentication issues a single ticket bound to the initiating family after approval', async () => {
  const token = issueTestAccessToken(db, 'synthetic-browser-sso')
  const authorization = { authorization: `Bearer ${token}` }
  const requested = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization, payload: {} })
  expect(requested.statusCode).toBe(200)
  const device = requested.json()
  expect(device.verificationUri).toContain('/device')
  const browser = await deviceBrowser(device.userCode)
  expect(browser.page.body).toContain('Approve CLI identity confirmation')
  expect((await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision: 'approve' } })).statusCode).toBe(200)
  const collected = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization,
    payload: { deviceCode: device.deviceCode } })
  expect(collected.statusCode).toBe(200)
  expect(requireRecentAuth(db, token, collected.json().ticket)).toBe('synthetic-browser-sso')
  const other = issueTestAccessToken(db, 'synthetic-browser-sso')
  expect(() => requireRecentAuth(db, other, collected.json().ticket)).toThrow('Recent identity confirmation')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization,
    payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('DEVICE_CODE_INVALID')
  expect(db.prepare("SELECT authentication_method FROM audit WHERE event = 'reauth'").get()).toEqual({ authentication_method: 'sso' })
})

test.each([
  { failure: 'denial', code: 'DEVICE_DENIED' },
  { failure: 'expiry', code: 'DEVICE_CODE_EXPIRED' },
  { failure: 'revoked CLI', code: 'TOKEN_INVALID' },
  { failure: 'expired CLI', code: 'TOKEN_EXPIRED' },
  { failure: 'disabled user', code: 'USER_DISABLED' },
  { failure: 'revoked browser', code: 'TOKEN_INVALID' },
  { failure: 'disabled provider', code: 'SSO_PROVIDER_ERROR' },
  { failure: 'audit failure', code: 'AUDIT_UNAVAILABLE' },
])('bearer SSO reauthentication refuses $failure without a ticket', async ({ failure, code }) => {
  const token = issueTestAccessToken(db, 'synthetic-browser-sso')
  const authorization = { authorization: `Bearer ${token}` }
  const device = (await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization, payload: {} })).json()
  const browser = await deviceBrowser(device.userCode)
  await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision: failure === 'denial' ? 'deny' : 'approve' } })
  if (failure === 'expiry') vi.spyOn(Date, 'now').mockReturnValue(device.expiresAt)
  if (failure === 'revoked CLI') db.prepare('UPDATE tokens SET revoked_at = ?').run(Date.now())
  if (failure === 'expired CLI') db.prepare('UPDATE tokens SET expires_at = ?').run(Date.now())
  if (failure === 'disabled user') db.exec("UPDATE users SET disabled = 1 WHERE id = 'synthetic-browser-sso'")
  if (failure === 'revoked browser') db.prepare('UPDATE sessions SET revoked_at = ?').run(Date.now())
  if (failure === 'disabled provider') db.exec('UPDATE sso_providers SET enabled = 0')
  if (failure === 'audit failure') db.exec("CREATE TRIGGER synthetic_ticket_audit_failure BEFORE INSERT ON audit WHEN NEW.event = 'reauth' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
  const response = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization,
    payload: { deviceCode: device.deviceCode } })
  expect(response.json().error.code).toBe(code)
  expect(db.prepare('SELECT COUNT(*) AS count FROM recent_auth_tickets').get()).toEqual({ count: 0 })
})

test('bearer SSO reauthentication cannot be collected by another token or the login endpoint', async () => {
  const token = issueTestAccessToken(db, 'synthetic-browser-sso')
  const authorization = { authorization: `Bearer ${token}` }
  const device = (await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization, payload: {} })).json()
  const other = issueTestAccessToken(db, 'synthetic-browser-sso')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization: `Bearer ${other}` },
    payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('DEVICE_CODE_INVALID')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/device/poll',
    payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('DEVICE_CODE_INVALID')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization,
    payload: { deviceCode: device.deviceCode } })).json()).toEqual({ status: 'pending' })
  expect((await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization,
    payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('DEVICE_POLL_LIMITED')
})

test('bearer SSO reauthentication refuses approval by a different SSO user', async () => {
  const token = issueTestAccessToken(db, 'synthetic-development-user')
  db.exec("UPDATE users SET source = 'sso', password_hash = NULL WHERE id = 'synthetic-development-user'")
  const authorization = { authorization: `Bearer ${token}` }
  const device = (await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization, payload: {} })).json()
  expect((await finish(await start(ssoStart + '?device=' + device.userCode))).body).toContain('SSO_TOKEN_INVALID')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: authorization,
    payload: { deviceCode: device.deviceCode } })).json()).toEqual({ status: 'pending' })
  expect(db.prepare('SELECT COUNT(*) AS count FROM recent_auth_tickets').get()).toEqual({ count: 0 })
})

test('device approval requires a fresh SSO sign-in, displays the request and issues a single 8-hour CLI family', async () => {
  const device = await deviceRequest()
  const browser = await deviceBrowser(device.userCode)
  expect(fake.authorizations.at(-1)).toMatchObject({ prompt: 'login' })
  expect(browser.page.body).toMatch(/<dt[^>]*>Requested from<\/dt><dd[^>]*><span[^>]*>127\.0\.0\.1<\/span><\/dd>/)
  expect(browser.page.body).toMatch(/<dt[^>]*>When<\/dt><dd[^>]*><time datetime="[^"]+"/i)
  expect(browser.page.body).toContain('Never approve a code someone sent you')
  expect(browser.page.headers['content-security-policy']).toContain("script-src 'self'")
  expect((await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision: 'approve' } })).statusCode).toBe(200)
  const issuedAt = Date.now()
  vi.spyOn(Date, 'now').mockReturnValue(issuedAt)
  const tokens = await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })
  expect(tokens.json()).toMatchObject({ status: 'authenticated' })
  expect(tokens.json().familyExpiresAt).toBe(issuedAt + tokenDefaults.ssoFamilyMs)
  expect(verifyAccessToken(db, tokens.json().accessToken)).toBe('synthetic-browser-sso')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('DEVICE_CODE_INVALID')
  expect(db.prepare("SELECT client_address, arguments FROM audit WHERE event = 'device-approve'").get())
    .toEqual({ client_address: '127.0.0.1', arguments: JSON.stringify({ requestingAddress: '127.0.0.1' }) })
  const refreshed = await app.inject({ method: 'POST', url: '/v1/auth/refresh', payload: { refreshToken: tokens.json().refreshToken } })
  expect(refreshed.json().familyExpiresAt).toBe(tokens.json().familyExpiresAt)
})

test('This wasn\'t me denies the CLI request without issuing tokens', async () => {
  const device = await deviceRequest()
  const browser = await deviceBrowser(device.userCode)
  expect((await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision: 'deny' } })).body).toContain('Request denied')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('DEVICE_DENIED')
  expect(db.prepare('SELECT COUNT(*) AS count FROM tokens').get()).toEqual({ count: 0 })
  expect(db.prepare("SELECT event FROM audit WHERE event = 'device-deny'").get()).toEqual({ event: 'device-deny' })
})

test('device codes expire at ten minutes for browser entry and CLI polling', async () => {
  const device = await deviceRequest()
  vi.spyOn(Date, 'now').mockReturnValue(device.expiresAt)
  expect((await app.inject({ url: '/device?code=' + device.userCode, headers })).body).toContain('DEVICE_CODE_EXPIRED')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('DEVICE_CODE_EXPIRED')
})

test('device polling enforces the interval while normal pending polls continue', async () => {
  const device = await deviceRequest()
  const poll = () => app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })
  expect((await poll()).json()).toEqual({ status: 'pending' })
  expect((await poll()).json().error.code).toBe('DEVICE_POLL_LIMITED')
  vi.spyOn(Date, 'now').mockReturnValue(Date.now() + deviceDefaults.intervalMs)
  expect((await poll()).json()).toEqual({ status: 'pending' })
})

test.each(['/v1/auth/device', '/device?code=ZZZZ-ZZZZ'])('device address limit bounds creation or code entry at %s', async path => {
  const request = path.startsWith('/v1/') ? { method: 'POST' as const, url: path, payload: {} } : { url: path }
  for (let index = 0; index < authDefaults.addressAttempts; index++) await app.inject({ ...request, headers })
  const response = await app.inject({ ...request, headers })
  expect(response.statusCode).toBe(429)
  expect(response.body).toContain('AUTH_RATE_LIMITED')
})

test.each([null, 1, 9_999_999_999])('device sign-in refuses missing, stale or future auth_time: %s', async authTime => {
  const device = await deviceRequest()
  fake.token.claims = { auth_time: authTime }
  expect((await finish(await start(ssoStart + '?device=' + device.userCode))).body).toContain('SSO_TOKEN_INVALID')
  expect(db.prepare('SELECT COUNT(*) AS count FROM sessions').get()).toEqual({ count: 0 })
})

test('an unrelated browser session cannot approve a device request and CSRF remains mandatory', async () => {
  const device = await deviceRequest()
  const unrelated = await signedIn()
  expect((await app.inject({ url: '/device?code=' + device.userCode, headers: { ...headers, cookie: `${browserCookie}=${unrelated}` } })).body)
    .toContain('Confirm your identity with a fresh provider sign-in')
  expect((await app.inject({ method: 'POST', url: '/device', headers: { ...headers, cookie: `${browserCookie}=${unrelated}` },
    payload: { code: device.userCode, decision: 'approve' } })).statusCode).toBe(403)
})

test('failed approval audit leaves the device pending', async () => {
  const device = await deviceRequest()
  const browser = await deviceBrowser(device.userCode)
  db.exec("CREATE TRIGGER synthetic_device_audit_failure BEFORE INSERT ON audit WHEN NEW.event = 'device-approve' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
  expect((await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision: 'approve' } })).body).toContain('AUDIT_UNAVAILABLE')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })).json()).toEqual({ status: 'pending' })
})

test('revoking the approving browser session prevents CLI collection', async () => {
  const device = await deviceRequest()
  const browser = await deviceBrowser(device.userCode)
  await app.inject({ method: 'POST', url: '/device', headers: browser.headers,
    payload: { _csrf: browser.csrf, code: device.userCode, decision: 'approve' } })
  db.prepare('UPDATE sessions SET revoked_at = ?').run(Date.now())
  expect((await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })).json().error.code).toBe('TOKEN_INVALID')
})

test('replacing the session cookie after browser guards cannot satisfy device approval proof', async () => {
  let swapTo: string | null = null
  app.addHook('preHandler', async request => {
    if (swapTo && request.url.startsWith('/device')) request.cookies[browserCookie] = swapTo
  })
  const device = await deviceRequest()
  const fresh = await deviceBrowser(device.userCode)
  const freshToken = fresh.headers.cookie.split('; ').find(part => part.startsWith(`${browserCookie}=`))!.slice(browserCookie.length + 1)
  const otherToken = await signedIn()
  const otherCsrfCookie = (await readSession(otherToken)).csrf_token
  const otherCookie = `${browserCookie}=${otherToken}; _csrf=${otherCsrfCookie}`
  const accountPage = await app.inject({ url: '/account', headers: { ...headers, cookie: otherCookie } })
  const otherCsrf = /name="_csrf" value="([^"]+)"/.exec(accountPage.body)![1]!
  swapTo = freshToken
  const page = await app.inject({ url: '/device?code=' + device.userCode, headers: { ...headers, cookie: otherCookie } })
  expect(page.body).toContain('Confirm your identity with a fresh provider sign-in')
  expect(page.body).not.toContain('name="decision" value="approve"')
  const approval = await app.inject({ method: 'POST', url: '/device', headers: { ...headers, origin: 'https://localhost', cookie: otherCookie },
    payload: { _csrf: otherCsrf, code: device.userCode, decision: 'approve' } })
  expect(approval.statusCode).toBe(400)
  expect(approval.body).toContain('DEVICE_CODE_INVALID')
  expect((await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode: device.deviceCode } })).json()).toEqual({ status: 'pending' })
})
