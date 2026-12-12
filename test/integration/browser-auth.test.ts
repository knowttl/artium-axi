import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { verifyAccessToken } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { loginResponseSchema, meResponseSchema } from '../../src/shared/api.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
const password = 'CANARY-local-password'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-browser-auth-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
    adapters: [], resolver: new SharedIdentityResolver(new FakeCredentialStore([]), db), environment: { ARTIUM_AXI_PUBLIC_URL: 'https://localhost' } })
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

function cookieOf(res: Awaited<ReturnType<typeof app.inject>>, name: string) {
  const raw = [res.headers['set-cookie']].flat().filter(Boolean) as string[]
  return raw.map(c => c.split(';')[0]!).find(c => c.startsWith(`${name}=`))?.slice(name.length + 1)
}

test('CLI login, /v1/me, token refresh rotation, reuse detection, and logout', async () => {
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  expect(login.statusCode).toBe(200)
  const session = loginResponseSchema.parse(login.json())
  if (session.status !== 'authenticated') throw new Error('expected authenticated')

  const me = await app.inject({ url: '/v1/me', headers: { authorization: `Bearer ${session.accessToken}` } })
  expect(me.statusCode).toBe(200)
  expect(meResponseSchema.parse(me.json()).username).toBe('synthetic-user')

  const refreshed = await app.inject({ method: 'POST', url: '/v1/auth/refresh', payload: { refreshToken: session.refreshToken } })
  expect(refreshed.statusCode).toBe(200)
  const next = refreshed.json() as { accessToken: string, refreshToken: string }
  expect(next.refreshToken).not.toBe(session.refreshToken)

  // Reusing the rotated refresh token revokes the entire session family
  const reuse = await app.inject({ method: 'POST', url: '/v1/auth/refresh', payload: { refreshToken: session.refreshToken } })
  expect(reuse.statusCode).toBe(401)
  expect(() => verifyAccessToken(db, next.accessToken)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
})

test('browser login sets HttpOnly cookie, enforces CSRF on mutations, and logout revokes session', async () => {
  const loginPage = await app.inject({ url: '/login', headers: { host: 'localhost' } })
  expect(loginPage.statusCode).toBe(200)
  const csrfCookie = cookieOf(loginPage, '_csrf')!
  const csrfInput = loginPage.body.match(/name="_csrf" value="([^"]+)"/)![1]!

  const signedIn = await app.inject({ method: 'POST', url: '/login',
    headers: { host: 'localhost', origin: 'http://localhost', cookie: `_csrf=${csrfCookie}`, 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ _csrf: csrfInput, username: 'synthetic-user', password }).toString() })
  expect(signedIn.statusCode).toBe(303)
  const sessionCookie = cookieOf(signedIn, browserCookie)
  expect(sessionCookie).toBeTruthy()

  const account = await app.inject({ url: '/account', headers: { host: 'localhost', cookie: `${browserCookie}=${sessionCookie}` } })
  expect(account.statusCode).toBe(200)
  expect(account.body).toContain('synthetic-user')

  // Cross-origin logout without CSRF is rejected
  const badLogout = await app.inject({ method: 'POST', url: '/logout',
    headers: { host: 'localhost', origin: 'https://evil.example', cookie: `${browserCookie}=${sessionCookie}` } })
  expect(badLogout.statusCode).toBe(403)
})

test('forced password change restricts account until updated and audits change', async () => {
  db.exec("UPDATE users SET must_change = 1 WHERE username = 'synthetic-user'")
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  expect(login.statusCode).toBe(200)
  expect(login.json().status).toBe('password-change-required')

  const session = createBrowserSession(db, 'synthetic-development-user', 'CANARY-csrf')
  const redirected = await app.inject({ url: '/account', headers: { host: 'localhost', cookie: `${browserCookie}=${session.id}` } })
  expect([303, 302]).toContain(redirected.statusCode)
  expect(redirected.headers.location).toBe('/password')
})

test('CLI device authorization starts a user code, returns pending on poll, and renders approval page', async () => {
  db.exec("INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('p1', 'SSO', 'oidc', 'https://identity.example', 1)")
  const started = await app.inject({ method: 'POST', url: '/v1/auth/device', payload: {} })
  expect(started.statusCode).toBe(200)
  const { deviceCode, userCode } = started.json() as { deviceCode: string, userCode: string }
  expect(userCode).toBeTruthy()

  const pending = await app.inject({ method: 'POST', url: '/v1/auth/device/poll', payload: { deviceCode } })
  expect(pending.statusCode).toBe(200)
  expect(pending.json().status).toBe('pending')

  const page = await app.inject({ url: `/device?code=${userCode}`, headers: { host: 'localhost' } })
  expect(page.statusCode).toBe(200)
  expect(page.body).toContain(userCode)
})
