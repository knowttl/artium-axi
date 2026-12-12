import Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { migrate } from '../store/db.js'
import { exchangeDelegation, hashToken, issueLoginTokens, issueRecentAuthTicket, logout, refreshTokens, requireRecentAuth, revokeUserSessions, verifyAccessFamily, verifyAccessToken, verifyPasswordToken, verifyPrincipal } from './tokens.js'
import { Audit } from '../audit/audit.js'
import { issueTestAccessToken } from '../../../test/fixtures/tokens.js'
import { browserCookie, createBrowserSession } from './sessions.js'
import { createServerShell } from '../shell.js'

let db: Database.Database
const now = 1_800_000_000_000
const ctx = { requestId: 'synthetic-req', clientAddress: '192.0.2.1' }

beforeEach(() => {
  db = new Database(':memory:')
  db.pragma('foreign_keys = ON')
  migrate(db)
  db.prepare("INSERT INTO users (id, username, display_name, password_hash) VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash')").run()
})
afterEach(() => { db.close(); vi.unstubAllEnvs(); vi.restoreAllMocks() })

function seedDelegation(token = 'synthetic-delegation', singleUse = 0) {
  db.prepare(`INSERT INTO delegations (id, creator_id, token_hash, label, scope_json, read_only, single_use, created_at, expires_at)
    VALUES ('delegation', 'synthetic-user', ?, 'Synthetic', '{}', 1, ?, ?, ?)`).run(hashToken(token), singleUse, now, now + 86_400_000)
}

test('SSO inactivity pauses delegation exchange/verify/refresh for SSO creators only and resumes on sign-in', () => {
  const day = 86_400_000
  db.exec('UPDATE users SET must_change = 0; UPDATE delegation_settings SET sso_window_ms = 86400000')
  seedDelegation()
  expect(exchangeDelegation(db, 'synthetic-delegation', now).status).toBe('authenticated')
  db.prepare("UPDATE users SET source = 'sso', password_hash = NULL, last_sso_sign_in_at = ?").run(now - day + 1)
  const session = exchangeDelegation(db, 'synthetic-delegation', now)
  const audit = new Audit(db)
  for (const act of [() => exchangeDelegation(db, 'synthetic-delegation', now + 1),
    () => verifyPrincipal(db, session.accessToken, now + 1), () => refreshTokens(db, session.refreshToken, audit, ctx, now + 1)]) {
    expect(act).toThrow('paused until its creator signs in again via SSO')
  }
  db.prepare('UPDATE users SET last_sso_sign_in_at = ?').run(now + 1)
  expect(verifyPrincipal(db, session.accessToken, now + 1).delegation?.id).toBe('delegation')
  expect(refreshTokens(db, session.refreshToken, audit, ctx, now + 1).status).toBe('authenticated')
})

test('delegated sessions refuse ordinary verification, recent-auth, browser cookies, and revoked/expired/disabled states', async () => {
  vi.spyOn(Date, 'now').mockReturnValue(now)
  const token = issueTestAccessToken(db, 'synthetic-user', now)
  seedDelegation('s', 1)
  db.exec("UPDATE session_families SET delegation_id = 'delegation'")
  expect(verifyPrincipal(db, token, now).delegation?.id).toBe('delegation')
  for (const fn of [() => verifyAccessToken(db, token, now), () => verifyAccessFamily(db, token),
    () => verifyPasswordToken(db, token, now), () => issueRecentAuthTicket(db, token, now),
    () => requireRecentAuth(db, token, 't', now)]) expect(fn).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))

  const session = createBrowserSession(db, 'synthetic-user', 'csrf', now)
  db.exec("UPDATE session_families SET delegation_id = 'delegation'")
  const shell = createServerShell({ db, audit: new Audit(db, Date.now, () => {}), environment: {} }).installBrowserSecurity()
  shell.mount({ name: 'probe', prefixes: ['/admin/session'], register(s) { s.app.get('/admin/session', async r => s.services.readBrowserSession(r, now)) } })
  try {
    expect((await shell.app.inject({ method: 'GET', url: '/admin/session', headers: { cookie: `${browserCookie}=${session.id}` } })).json().error.code).toBe('DELEGATED_SCOPE_DENIED')
  } finally { await shell.app.close() }

  db.exec('UPDATE delegations SET revoked_at = 1')
  expect(() => verifyPrincipal(db, token, now)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
  db.exec(`UPDATE delegations SET revoked_at = NULL, expires_at = ${now}`)
  expect(() => verifyPrincipal(db, token, now)).toThrow(expect.objectContaining({ code: 'TOKEN_EXPIRED' }))
  db.exec(`UPDATE delegations SET expires_at = ${now + 1000}; UPDATE users SET disabled = 1`)
  expect(() => verifyPrincipal(db, token, now)).toThrow(expect.objectContaining({ code: 'USER_DISABLED' }))
})

test('delegated refresh rotates once, audits rejections, and rolls back atomically on audit failure', () => {
  db.exec('UPDATE users SET must_change = 0')
  const session = issueLoginTokens(db, 'synthetic-user', now)
  if (session.status !== 'authenticated') throw new Error('Expected session')
  seedDelegation('s', 1)
  db.exec(`UPDATE session_families SET delegation_id = 'delegation';
    CREATE TRIGGER fail_audit BEFORE INSERT ON audit WHEN NEW.event = 'delegation-access' AND NEW.outcome = 'success'
      BEGIN SELECT RAISE(ABORT, 'fail'); END`)
  const lines: string[] = []
  const audit = new Audit(db, () => now, l => lines.push(l))
  expect(() => refreshTokens(db, session.refreshToken, audit, ctx, now)).toThrow(expect.objectContaining({ code: 'AUDIT_UNAVAILABLE' }))
  expect(db.prepare('SELECT consumed_at, revoked_at FROM tokens WHERE hash = ?').get(hashToken(session.refreshToken))).toEqual({ consumed_at: null, revoked_at: null })
  db.exec('DROP TRIGGER fail_audit')
  const rotated = refreshTokens(db, session.refreshToken, audit, ctx, now)
  expect(verifyPrincipal(db, rotated.accessToken, now).delegation?.id).toBe('delegation')
  expect(() => refreshTokens(db, session.refreshToken, audit, ctx, now)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
  expect(db.prepare("SELECT outcome FROM audit WHERE event = 'delegation-access' ORDER BY id").all())
    .toEqual([{ outcome: 'AUDIT_UNAVAILABLE' }, { outcome: 'success' }, { outcome: 'TOKEN_INVALID' }])
})

test('recent-auth ticket replaces previous, survives refresh, caps at family deadline, and dies on revocation', () => {
  db.exec('UPDATE users SET must_change = 0')
  const session = issueLoginTokens(db, 'synthetic-user', now)
  if (session.status !== 'authenticated') throw new Error('Expected session')
  const first = issueRecentAuthTicket(db, session.accessToken, now)
  const second = issueRecentAuthTicket(db, session.accessToken, now + 1)
  expect(() => requireRecentAuth(db, session.accessToken, first.ticket, now + 1)).toThrow(expect.objectContaining({ code: 'REAUTH_REQUIRED' }))
  const rotated = refreshTokens(db, session.refreshToken, new Audit(db), ctx, now + 1)
  expect(requireRecentAuth(db, rotated.accessToken, second.ticket, now + 1)).toBe('synthetic-user')
  logout(db, rotated.accessToken, new Audit(db), ctx, now + 2)
  expect(() => requireRecentAuth(db, rotated.accessToken, second.ticket, now + 2)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))

  const t2 = issueTestAccessToken(db, 'synthetic-user', now)
  db.prepare('UPDATE session_families SET expires_at = ?').run(now + 100)
  expect(issueRecentAuthTicket(db, t2, now).expiresAt).toBe(now + 100)
  revokeUserSessions(db, 'synthetic-user', now)
  expect(() => verifyAccessToken(db, t2, now)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
})

test('security: token expiry, family deadline, disabled owner, invalid token states, and NODE_ENV fixture guard', () => {
  const token = issueTestAccessToken(db, 'synthetic-user', now)
  expect(hashToken(token)).not.toBe(token)
  expect(verifyAccessToken(db, token, now + 3_599_999)).toBe('synthetic-user')
  expect(() => verifyAccessToken(db, token, now + 3_600_000)).toThrow(expect.objectContaining({ code: 'TOKEN_EXPIRED' }))
  for (const sql of [
    'UPDATE tokens SET revoked_at = 1', 'UPDATE tokens SET consumed_at = 1',
    "UPDATE tokens SET type = 'refresh'", 'UPDATE session_families SET revoked_at = 1',
  ]) {
    const t = issueTestAccessToken(db, 'synthetic-user', now)
    db.exec(sql)
    expect(() => verifyAccessToken(db, t, now)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
  }
  expect(() => verifyAccessToken(db, '', now)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
  const disabledToken = issueTestAccessToken(db, 'synthetic-user', now)
  db.exec('UPDATE users SET disabled = 1')
  expect(() => verifyAccessToken(db, disabledToken, now)).toThrow(expect.objectContaining({ code: 'USER_DISABLED' }))
  vi.stubEnv('NODE_ENV', 'production')
  expect(() => issueTestAccessToken(db, 'synthetic-user', now)).toThrow('Token fixture issuance requires NODE_ENV=test')
})
