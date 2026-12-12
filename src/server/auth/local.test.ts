import argon2 from 'argon2'
import Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { Audit } from '../audit/audit.js'
import { passwordDefaults } from '../config.js'
import { createServerShell } from '../shell.js'
import { migrate } from '../store/db.js'
import { LocalAuthProvider, hashPassword } from './local.js'
import { browserCookie, createBrowserSession } from './sessions.js'
import { issueLoginTokens, verifyAccessToken } from './tokens.js'
import { issueTestAccessToken } from '../../../test/fixtures/tokens.js'

const prodDefaults = { ...passwordDefaults }
let db: Database.Database
let provider: LocalAuthProvider
const password = 'CANARY-local-password'

beforeAll(() => { Object.assign(passwordDefaults, { memoryCost: 1024, timeCost: 1 }) })
afterAll(() => { Object.assign(passwordDefaults, prodDefaults) })

beforeEach(() => {
  db = new Database(':memory:')
  db.pragma('foreign_keys = ON')
  migrate(db)
  provider = new LocalAuthProvider(db)
})
afterEach(() => { db.close(); vi.restoreAllMocks() })

async function account(mustChange = 1) {
  const hash = await hashPassword(password)
  db.prepare('INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, ?, ?, ?)')
    .run('synthetic-user', 'synthetic-user', 'Synthetic User', hash, mustChange)
  return hash
}

test('production defaults hash with Argon2id m=65536,t=3,p=1 and reject invalid lengths', async () => {
  for (const bad of ['', 'x'.repeat(513), '😀'.repeat(129)]) {
    expect(() => hashPassword(bad)).toThrow(expect.objectContaining({ code: 'PASSWORD_INVALID' }))
  }
  Object.assign(passwordDefaults, prodDefaults)
  try {
    const hash = await hashPassword(' spaces remain ')
    expect(hash).toMatch(/^\$argon2id\$v=19\$m=65536,p=1,t=3\$/)
    expect(await argon2.verify(hash, ' spaces remain ')).toBe(true)
    expect(await argon2.verify(hash, ' spaces remain x')).toBe(false)
  } finally { Object.assign(passwordDefaults, { memoryCost: 1024, timeCost: 1 }) }
})

test('canonical lookup, constant-cost dummy verification, disabled accounts, and SSO break-glass policy', async () => {
  const hash = await account()
  expect(await provider.signIn(' Synthetic-USER ', password)).toEqual({ userId: 'synthetic-user', mustChange: true })
  const verify = vi.spyOn(argon2, 'verify')
  await expect(provider.signIn('unknown', password)).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  expect(verify.mock.calls[0][0]).toMatch(/^\$argon2id\$v=19\$m=1024,p=1,t=1\$/)
  await expect(provider.signIn('synthetic-user', 'CANARY-wrong')).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  expect(verify.mock.calls[1][0]).toBe(hash)

  db.exec('UPDATE users SET disabled = 1')
  await expect(provider.signIn('synthetic-user', password)).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  db.exec(`UPDATE users SET disabled = 0, must_change = 0;
    INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('entra', 'Entra', 'entra', 'https://identity.example', 1)`)
  await expect(provider.signIn('synthetic-user', password)).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  db.exec('UPDATE users SET administrator = 1, break_glass = 1')
  expect(await provider.signIn('synthetic-user', password)).toEqual({ userId: 'synthetic-user', mustChange: false })
})

test('SSO recheck after async verify, password-change token policy, and unusable dev accounts', async () => {
  const hash = await account(1)
  const proof = issueLoginTokens(db, 'synthetic-user')
  if (proof.status !== 'password-change-required') throw new Error('Expected temporary token')
  const signIn = provider.signIn('synthetic-user', password)
  db.exec("INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('entra', 'Entra', 'entra', 'https://identity.example', 1)")
  await expect(signIn).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  await expect(provider.changePassword('synthetic-user', password, 'CANARY-new', new Audit(db),
    { requestId: 'r', clientAddress: null }, Date.now(), proof.passwordChangeToken)).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  expect(db.prepare('SELECT password_hash FROM users').get()).toEqual({ password_hash: hash })

  db.exec("DELETE FROM sso_providers; UPDATE users SET password_hash = 'unusable'")
  const verify = vi.spyOn(argon2, 'verify')
  await expect(provider.signIn('synthetic-user', password)).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  await expect(provider.changePassword('synthetic-user', password, 'CANARY-new', new Audit(db), { requestId: 'r', clientAddress: null })).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  expect(verify).toHaveBeenCalledTimes(2)
})

test('hashing concurrency limit is shared across providers and releases after failure', async () => {
  let finish!: (v: boolean) => void
  let fail!: (e: Error) => void
  vi.spyOn(argon2, 'verify')
    .mockImplementationOnce(() => new Promise(r => { finish = r }))
    .mockImplementationOnce(() => new Promise((_, rej) => { fail = rej }))
  const first = provider.signIn('unknown', password)
  const second = new LocalAuthProvider(db).signIn('unknown', password)
  await expect(hashPassword(password)).rejects.toMatchObject({ code: 'AUTH_BUSY' })
  await expect(provider.signIn('unknown', password)).rejects.toMatchObject({ code: 'AUTH_BUSY' })
  const p1 = expect(first).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  const p2 = expect(second).rejects.toThrow('synthetic failure')
  finish(false); fail(new Error('synthetic failure'))
  await Promise.all([p1, p2])
  expect(await hashPassword(password)).toMatch(/^\$argon2id\$/)
})

test('password change revokes sessions, audits method, rejects bad inputs, and rolls back on audit failure', async () => {
  const hash = await account(1)
  const token = issueTestAccessToken(db, 'synthetic-user')
  db.exec(`INSERT INTO sessions (id, family_id, user_id, csrf_token, created_at, last_seen_at, expires_at)
    SELECT 'browser', id, user_id, 'CANARY-csrf', created_at, created_at, expires_at FROM session_families`)
  await expect(provider.changePassword('synthetic-user', 'wrong', 'CANARY-new', new Audit(db), { requestId: 'r', clientAddress: null })).rejects.toMatchObject({ code: 'SIGN_IN_FAILED' })
  await expect(provider.changePassword('synthetic-user', password, '', new Audit(db), { requestId: 'r', clientAddress: null })).rejects.toMatchObject({ code: 'PASSWORD_INVALID' })
  db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'fail'); END")
  await expect(provider.changePassword('synthetic-user', password, 'CANARY-new', new Audit(db), { requestId: 'r', clientAddress: null })).rejects.toMatchObject({ code: 'AUDIT_UNAVAILABLE' })
  expect(db.prepare('SELECT password_hash FROM users').get()).toEqual({ password_hash: hash })
  expect(verifyAccessToken(db, token)).toBe('synthetic-user')
  db.exec('DROP TRIGGER fail_audit; UPDATE users SET administrator = 1, break_glass = 1')
  const stream = vi.fn()
  await provider.changePassword('synthetic-user', password, 'CANARY-new', new Audit(db, Date.now, stream), { requestId: 'r', clientAddress: '192.0.2.1' })
  expect(await provider.signIn('synthetic-user', 'CANARY-new')).toEqual({ userId: 'synthetic-user', mustChange: false })
  expect(() => verifyAccessToken(db, token)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
  expect(JSON.parse(stream.mock.calls[0]![0])).toMatchObject({ event: 'password-change', authentication_method: 'break-glass' })
})

test('browser password change rejects GET, substituted-reader, and revoked proofs without changing password', async () => {
  const hash = await account(1)
  const audit = new Audit(db, Date.now, () => {})
  const shell = createServerShell({ db, audit, environment: {} }).installBrowserSecurity()
  shell.mount({ name: 'probe', prefixes: ['/admin/csrf', '/admin/get-proof', '/password'], register(s) {
    s.app.get('/admin/csrf', async (_r, reply) => ({ csrf: reply.generateCsrf() }))
    s.app.get('/admin/get-proof', async req => {
      await provider.changePassword('synthetic-user', undefined, 'CANARY-new', audit, { requestId: req.id, clientAddress: req.ip }, Date.now(), s.services.captureBrowserSession(req))
      return { ok: true }
    })
    s.app.post('/password', async req => {
      const proof = s.services.captureBrowserSession(req)
      if ((req.body as { mode?: string } | undefined)?.mode === 'substituted') {
        const cached = proof.read()
        await provider.changePassword('synthetic-user', undefined, 'CANARY-new', audit, { requestId: req.id, clientAddress: req.ip }, Date.now(), { ...proof, read: () => cached })
        return { ok: true }
      }
      const p = provider.changePassword('synthetic-user', undefined, 'CANARY-new', audit, { requestId: req.id, clientAddress: req.ip }, Date.now(), proof)
      db.prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = 'synthetic-user'").run(Date.now())
      await p
      return { ok: true }
    })
  } })
  try {
    const csrfRes = await shell.app.inject({ method: 'GET', url: '/admin/csrf' })
    const csrfCookie = csrfRes.cookies.find(c => c.name === '_csrf')!.value
    const csrfToken = csrfRes.json().csrf
    const session = createBrowserSession(db, 'synthetic-user', csrfCookie)
    const cookie = `${browserCookie}=${session.id}; _csrf=${csrfCookie}`
    expect((await shell.app.inject({ method: 'GET', url: '/admin/get-proof', headers: { cookie } })).statusCode).toBe(403)
    expect((await shell.app.inject({ method: 'POST', url: '/password', headers: { cookie, origin: 'http://localhost:80' }, payload: { _csrf: csrfToken, mode: 'substituted' } })).statusCode).toBe(403)
    expect((await shell.app.inject({ method: 'POST', url: '/password', headers: { cookie, origin: 'http://localhost:80' }, payload: { _csrf: csrfToken } })).statusCode).toBe(401)
    expect(db.prepare('SELECT password_hash, must_change FROM users').get()).toEqual({ password_hash: hash, must_change: 1 })
  } finally { await shell.app.close() }
})
