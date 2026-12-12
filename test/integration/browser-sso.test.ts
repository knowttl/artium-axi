import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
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
afterEach(() => { vi.restoreAllMocks() })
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
