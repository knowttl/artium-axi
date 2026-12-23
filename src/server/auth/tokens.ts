import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import argon2 from 'argon2'
import type Database from 'better-sqlite3'
import { passwordSchema, userSessionsSchema, type LoginResponse } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { Audit, type AuditEvent } from '../audit/audit.js'
import { authDefaults, browserDefaults, passwordDefaults, tokenDefaults } from '../config.js'
import { readBrowserMutationProof, stmt, type BrowserSessionProof } from '../shell.js'
import { openStore } from '../store/db.js'
import type { KeyProvider } from '../store/key-provider.js'
import type { AccessModel } from '../store/role-access.js'
import { acquireMaintenanceLock } from '../store/maintenance-lock.js'
import { refuseDuringRestoreReview } from '../store/restore-gate.js'

type TokenPair = Extract<LoginResponse, { status: 'authenticated' }>
type AuditContext = { requestId: string; clientAddress: string }
type Counter = { count: number; expiresAt: number }
type Account = { id: string; failed_attempts: number; locked_until: number | null }
interface LocalUser { id: string; password_hash: string; must_change: number; disabled: number }
export interface AuthProvider { signIn(username: string, password: string): Promise<{ userId: string; mustChange: boolean }> }
export const browserCookie = 'artium-session'
export interface BrowserSession {
  id: string; family_id: string; user_id: string; csrf_token: string; username: string; display_name: string
  administrator: number; break_glass: number; must_change: number; source: 'local' | 'sso'; identity_id: string | null
  reauthenticated_at: number | null; created_at: number; last_seen_at: number; expires_at: number; access_model: AccessModel; access_migration_pending: 0 | 1
}

export const hashToken = (token: string): string => createHash('sha256').update(token).digest('hex')
export const canonicalUsername = (username: string): string => username.trim().toLowerCase()
export function checkAuthSettings(env: NodeJS.ProcessEnv): void { if (env.ARTIUM_AXI_DEV !== undefined || env.ARTIUM_AXI_DEV_TOKEN_FILE !== undefined) throw new ArtiumError('DEV_AUTH_INVALID') }

export function browserIdentity(db: Database.Database, session: BrowserSession) {
  const id = stmt(db, 'SELECT id, provider_id, issuer, subject FROM identities WHERE id = ? AND user_id = ?').get(session.identity_id, session.user_id) as { id: string; provider_id: string; issuer: string; subject: string } | undefined
  if (session.source !== 'sso' || !id) throw new ArtiumError('SSO_STATE_INVALID')
  return id
}
export function createBrowserSession(db: Database.Database, userId: string, csrfSecret: string, now = Date.now()) {
  return db.transaction(() => {
    const user = stmt(db, 'SELECT disabled, must_change, administrator FROM users WHERE id = ?').get(userId) as { disabled: number; must_change: number; administrator: number } | undefined
    if (!user || user.disabled) throw new ArtiumError('SIGN_IN_FAILED')
    refuseDuringRestoreReview(db, userId)
    const id = randomBytes(32).toString('base64url'), family = randomUUID(), expiry = now + (user.must_change ? tokenDefaults.passwordChangeMs : browserDefaults.absoluteMs)
    stmt(db, 'INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').run(family, userId, now, expiry)
    stmt(db, 'INSERT INTO sessions (id, family_id, user_id, csrf_token, created_at, last_seen_at, expires_at, reauthenticated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(hashToken(id), family, userId, csrfSecret, now, now, expiry, now)
    return { id, mustChange: Boolean(user.must_change), administrator: Boolean(user.administrator) }
  }).immediate()
}
export const browserReauthRemainingMs = (s: BrowserSession, now = Date.now()): number => s.reauthenticated_at === null ? 0 : Math.max(0, s.reauthenticated_at + authDefaults.recentAuthMs - now)
export const recentBrowserAuth = (s: BrowserSession, now = Date.now()): boolean => browserReauthRemainingMs(s, now) > 0

const issueToken = (db: Database.Database, type: string, familyId: string, userId: string, expiresAt: number): string => {
  const token = randomBytes(32).toString('base64url')
  stmt(db, 'INSERT INTO tokens (hash, type, family_id, user_id, expires_at) VALUES (?, ?, ?, ?, ?)').run(hashToken(token), type, familyId, userId, expiresAt)
  return token
}
const issuePair = (db: Database.Database, familyId: string, userId: string, familyExpiresAt: number, now: number): TokenPair => {
  const accessExpiresAt = Math.min(now + tokenDefaults.accessMs, familyExpiresAt)
  return { status: 'authenticated', accessToken: issueToken(db, 'access', familyId, userId, accessExpiresAt), refreshToken: issueToken(db, 'refresh', familyId, userId, familyExpiresAt), accessExpiresAt, familyExpiresAt }
}

export function delegationPaused(db: Database.Database, userId: string, now = Date.now()): boolean {
  const r = stmt(db, 'SELECT users.source, users.last_sso_sign_in_at, delegation_settings.sso_window_ms FROM users CROSS JOIN delegation_settings WHERE users.id = ? AND delegation_settings.id = 1').get(userId) as { source: string; last_sso_sign_in_at: number | null; sso_window_ms: number }
  return r.source === 'sso' && (r.last_sso_sign_in_at === null || r.last_sso_sign_in_at + r.sso_window_ms <= now)
}
const requireActiveDelegation = (db: Database.Database, userId: string, now: number) => { if (delegationPaused(db, userId, now)) throw new ArtiumError('TOKEN_INVALID', 'This token is paused until its creator signs in again via SSO.', 'Ask the creator to sign in again via SSO.') }

function verifyToken(db: Database.Database, token: string, types: readonly string[], now: number) {
  const r = stmt(db, `SELECT tokens.user_id, tokens.family_id, tokens.type, tokens.expires_at, users.disabled, users.source, session_families.expires_at AS family_expires_at, session_families.delegation_id, delegations.scope_json, delegations.read_only, delegations.expires_at AS delegation_expires_at, delegations.revoked_at AS delegation_revoked_at, delegations.creator_id FROM tokens JOIN session_families ON session_families.id = tokens.family_id JOIN users ON users.id = tokens.user_id LEFT JOIN delegations ON delegations.id = session_families.delegation_id WHERE tokens.hash = ? AND tokens.revoked_at IS NULL AND tokens.consumed_at IS NULL AND session_families.revoked_at IS NULL`).get(hashToken(token)) as
    { user_id: string; family_id: string; type: string; expires_at: number; family_expires_at: number; disabled: number; source: 'local' | 'sso'; delegation_id: string | null; scope_json: string | null; read_only: number | null; delegation_expires_at: number | null; delegation_revoked_at: number | null; creator_id: string | null } | undefined
  if (!r || !types.includes(r.type) || (r.delegation_id !== null && (r.creator_id !== r.user_id || r.delegation_revoked_at !== null))) throw new ArtiumError('TOKEN_INVALID')
  if (r.expires_at <= now || r.family_expires_at <= now || (r.delegation_expires_at !== null && r.delegation_expires_at <= now)) throw new ArtiumError('TOKEN_EXPIRED')
  if (r.disabled) throw new ArtiumError('USER_DISABLED')
  refuseDuringRestoreReview(db, r.user_id)
  if (r.delegation_id !== null) requireActiveDelegation(db, r.user_id, now)
  return r
}
const verifyUndelegated = (db: Database.Database, token: string, types: readonly string[], now: number) => { const r = verifyToken(db, token, types, now); if (r.delegation_id !== null) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); return r }
export const verifyAccessToken = (db: Database.Database, token: string, now = Date.now()): string => verifyUndelegated(db, token, ['access'], now).user_id
export const verifyAccessFamily = (db: Database.Database, token: string): string => verifyUndelegated(db, token, ['access'], Date.now()).family_id
export const verifyAccessSession = (db: Database.Database, token: string, now = Date.now()): { userId: string, familyId: string } => { const r = verifyUndelegated(db, token, ['access'], now); return { userId: r.user_id, familyId: r.family_id } }
export const verifyPasswordToken = (db: Database.Database, token: string, now = Date.now()) => verifyUndelegated(db, token, ['access', 'password-change'], now)
export function verifyPrincipal(db: Database.Database, token: string, now = Date.now()) {
  const r = verifyToken(db, token, ['access'], now)
  return { userId: r.user_id, familyId: r.family_id, source: r.source, delegation: r.delegation_id === null ? null : { id: r.delegation_id, scopeJson: r.scope_json!, readOnly: !!r.read_only, expiresAt: r.delegation_expires_at! } }
}
export function verifyFamilyPrincipal(db: Database.Database, familyId: string, now = Date.now()) {
  const r = stmt(db, `SELECT f.user_id, f.expires_at, f.revoked_at, u.disabled, u.source, f.delegation_id, d.creator_id, d.scope_json, d.read_only, d.expires_at AS delegation_expires_at, d.revoked_at AS delegation_revoked_at FROM session_families f JOIN users u ON u.id = f.user_id LEFT JOIN delegations d ON d.id = f.delegation_id WHERE f.id = ?`).get(familyId) as
    { user_id: string; expires_at: number; revoked_at: number | null; disabled: number; source: 'local' | 'sso'; delegation_id: string | null; creator_id: string | null; scope_json: string | null; read_only: number | null; delegation_expires_at: number | null; delegation_revoked_at: number | null } | undefined
  if (!r || r.revoked_at !== null || (r.delegation_id !== null && (r.creator_id !== r.user_id || r.delegation_revoked_at !== null))) throw new ArtiumError('TOKEN_INVALID')
  if (r.expires_at <= now || (r.delegation_expires_at !== null && r.delegation_expires_at <= now)) throw new ArtiumError('TOKEN_EXPIRED')
  if (r.disabled) throw new ArtiumError('USER_DISABLED')
  refuseDuringRestoreReview(db, r.user_id)
  if (r.delegation_id !== null) requireActiveDelegation(db, r.user_id, now)
  return { userId: r.user_id, familyId, source: r.source, delegation: r.delegation_id === null ? null : { id: r.delegation_id, scopeJson: r.scope_json!, readOnly: !!r.read_only, expiresAt: r.delegation_expires_at! } }
}
export function issueRecentAuthTicket(db: Database.Database, accessToken: string, now = Date.now()) {
  const r = verifyUndelegated(db, accessToken, ['access'], now), ticket = randomBytes(32).toString('base64url'), expiresAt = Math.min(now + authDefaults.recentAuthMs, r.family_expires_at)
  stmt(db, 'INSERT INTO recent_auth_tickets (family_id, hash, expires_at) VALUES (?, ?, ?) ON CONFLICT(family_id) DO UPDATE SET hash = excluded.hash, expires_at = excluded.expires_at').run(r.family_id, hashToken(ticket), expiresAt)
  return { ticket, expiresAt }
}
export function requireRecentAuth(db: Database.Database, accessToken: string, ticket: string, now = Date.now()): string {
  const r = verifyUndelegated(db, accessToken, ['access'], now)
  const proof = stmt(db, 'SELECT expires_at FROM recent_auth_tickets WHERE family_id = ? AND hash = ?').get(r.family_id, hashToken(ticket)) as { expires_at: number } | undefined
  if (!proof || proof.expires_at <= now) throw new ArtiumError('REAUTH_REQUIRED')
  return r.user_id
}
export function issueLoginTokens(db: Database.Database, userId: string, now = Date.now()): LoginResponse {
  return db.transaction((): LoginResponse => {
    const u = stmt(db, 'SELECT disabled, must_change, source FROM users WHERE id = ?').get(userId) as { disabled: number; must_change: number; source: string } | undefined
    if (!u || u.disabled) throw new ArtiumError('SIGN_IN_FAILED')
    refuseDuringRestoreReview(db, userId)
    const familyId = randomUUID(), familyExpiresAt = now + (u.source === 'sso' ? tokenDefaults.ssoFamilyMs : tokenDefaults.familyMs)
    stmt(db, 'INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').run(familyId, userId, now, familyExpiresAt)
    if (u.must_change) { const exp = now + tokenDefaults.passwordChangeMs; return { status: 'password-change-required', passwordChangeToken: issueToken(db, 'password-change', familyId, userId, exp), passwordChangeExpiresAt: exp } }
    return issuePair(db, familyId, userId, familyExpiresAt, now)
  }).immediate()
}
function findSessionToken(db: Database.Database, token: string, types: readonly string[]) {
  const r = stmt(db, `SELECT tokens.type, tokens.family_id, tokens.user_id, tokens.expires_at, tokens.consumed_at, tokens.revoked_at, session_families.expires_at AS family_expires_at, session_families.revoked_at AS family_revoked_at, users.disabled, session_families.delegation_id, delegations.creator_id, delegations.expires_at AS delegation_expires_at, delegations.revoked_at AS delegation_revoked_at FROM tokens JOIN session_families ON session_families.id = tokens.family_id JOIN users ON users.id = tokens.user_id LEFT JOIN delegations ON delegations.id = session_families.delegation_id WHERE tokens.hash = ?`).get(hashToken(token)) as
    { type: string; family_id: string; user_id: string; expires_at: number; consumed_at: number | null; revoked_at: number | null; family_expires_at: number; family_revoked_at: number | null; disabled: number; delegation_id: string | null; creator_id: string | null; delegation_expires_at: number | null; delegation_revoked_at: number | null } | undefined
  if (!r || !types.includes(r.type) || r.revoked_at !== null || r.family_revoked_at !== null || (r.delegation_id !== null && (r.creator_id !== r.user_id || r.delegation_revoked_at !== null))) throw new ArtiumError('TOKEN_INVALID')
  return r
}
export function revokeFamily(db: Database.Database, familyId: string, now: number): void {
  for (const sql of ['UPDATE session_families SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', 'UPDATE tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL', 'UPDATE sessions SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL']) stmt(db, sql).run(now, familyId)
}
export function refreshTokens(db: Database.Database, token: string, audit: Audit, ctx: AuditContext, now = Date.now()): TokenPair {
  const del = stmt(db, "SELECT delegations.id, delegations.creator_id FROM tokens JOIN session_families ON session_families.id = tokens.family_id JOIN delegations ON delegations.id = session_families.delegation_id WHERE tokens.hash = ? AND tokens.type = 'refresh'").get(hashToken(token)) as { id: string; creator_id: string } | undefined
  let reused: ReturnType<typeof findSessionToken> | undefined
  try {
    const rotate = () => {
      const r = findSessionToken(db, token, ['refresh'])
      if (r.expires_at <= now || r.family_expires_at <= now || (r.delegation_expires_at !== null && r.delegation_expires_at <= now)) throw new ArtiumError('TOKEN_EXPIRED')
      if (r.consumed_at !== null) { reused = r; throw new ArtiumError('TOKEN_INVALID') }
      if (r.disabled) throw new ArtiumError('USER_DISABLED')
      refuseDuringRestoreReview(db, r.user_id)
      if (r.delegation_id !== null) requireActiveDelegation(db, r.user_id, now)
      stmt(db, 'UPDATE tokens SET consumed_at = ? WHERE hash = ?').run(now, hashToken(token))
      return issuePair(db, r.family_id, r.user_id, r.family_expires_at, now)
    }
    return del ? audit.change({ ...ctx, event: 'delegation-access', userId: del.creator_id, delegationId: del.id, tool: null, outcome: 'success' }, rotate).value : db.transaction(rotate).immediate()
  } catch (e) {
    if (reused) audit.change({ ...ctx, event: 'token-reuse', userId: reused.user_id, delegationId: reused.delegation_id, tool: null, outcome: 'TOKEN_INVALID' }, () => revokeFamily(db, reused!.family_id, now))
    if (del) audit.record({ ...ctx, event: 'delegation-access', userId: del.creator_id, delegationId: del.id, tool: null, outcome: e instanceof ArtiumError ? e.code : 'failure' })
    throw e
  }
}
export function logout(db: Database.Database, token: string, audit: Audit, ctx: AuditContext, now = Date.now()): void {
  const r = findSessionToken(db, token, ['access', 'refresh'])
  audit.change({ ...ctx, event: 'sign-out', userId: r.user_id, delegationId: r.delegation_id, tool: null, outcome: 'success' }, () => revokeFamily(db, r.family_id, now))
}
export function revokeUserSessions(db: Database.Database, userId: string, now: number): void {
  for (const [t, c] of [['delegations', 'creator_id'], ['session_families', 'user_id'], ['tokens', 'user_id'], ['sessions', 'user_id']]) stmt(db, `UPDATE ${t} SET revoked_at = ? WHERE ${c} = ? AND revoked_at IS NULL`).run(now, userId)
}
export function exchangeDelegation(db: Database.Database, token: string, now = Date.now()): TokenPair {
  const r = stmt(db, 'SELECT d.id, d.creator_id, d.expires_at, d.revoked_at, d.single_use, d.consumed_at, u.disabled, u.must_change FROM delegations d JOIN users u ON u.id = d.creator_id WHERE token_hash = ?').get(hashToken(token)) as
    { id: string; creator_id: string; expires_at: number; revoked_at: number | null; single_use: number; consumed_at: number | null; disabled: number; must_change: number } | undefined
  if (!r || r.revoked_at !== null || r.disabled || r.must_change || (r.single_use && r.consumed_at !== null)) throw new ArtiumError('TOKEN_INVALID')
  if (r.expires_at <= now) throw new ArtiumError('TOKEN_EXPIRED')
  requireActiveDelegation(db, r.creator_id, now)
  refuseDuringRestoreReview(db, r.creator_id)
  if (r.single_use) stmt(db, 'UPDATE delegations SET consumed_at = ? WHERE id = ?').run(now, r.id)
  const familyId = randomUUID(); stmt(db, 'INSERT INTO session_families (id, user_id, created_at, expires_at, delegation_id) VALUES (?, ?, ?, ?, ?)').run(familyId, r.creator_id, now, r.expires_at, r.id)
  return issuePair(db, familyId, r.creator_id, r.expires_at, now)
}
export function listUserSessions(db: Database.Database, userId: string, currentFamily: string | null = null, now = Date.now()) {
  const rows = stmt(db, `SELECT f.id, f.created_at AS createdAt, CASE WHEN s.id IS NULL THEN 'cli' ELSE 'browser' END AS kind, CASE WHEN s.id IS NOT NULL AND f.id = ? THEN ? ELSE s.last_seen_at END AS lastSeenAt, CASE WHEN s.id IS NULL THEN min(f.expires_at, t.expires_at) ELSE min(f.expires_at, s.expires_at, (CASE WHEN f.id = ? THEN ? ELSE s.last_seen_at END) + ?) END AS expiresAt FROM session_families f LEFT JOIN sessions s ON s.family_id = f.id LEFT JOIN (SELECT family_id, max(expires_at) AS expires_at FROM tokens WHERE revoked_at IS NULL AND consumed_at IS NULL GROUP BY family_id) t ON t.family_id = f.id WHERE f.user_id = ? AND f.delegation_id IS NULL AND f.revoked_at IS NULL AND f.expires_at > ? AND ((s.id IS NOT NULL AND s.revoked_at IS NULL AND s.expires_at > ? AND s.last_seen_at + ? > ?) OR (s.id IS NULL AND t.expires_at > ?)) ORDER BY f.created_at DESC, f.id`).all(currentFamily, now, currentFamily, now, browserDefaults.idleMs, userId, now, now, browserDefaults.idleMs, now, now) as { id: string; kind: string; createdAt: number; lastSeenAt: number | null; expiresAt: number }[]
  return userSessionsSchema.parse({ sessions: rows.map(r => ({ ...r, current: r.id === currentFamily })) })
}
export function revokeUserSession(db: Database.Database, userId: string, familyId: string, now: number): void {
  if (!stmt(db, 'SELECT 1 FROM session_families WHERE id = ? AND user_id = ? AND delegation_id IS NULL').get(familyId, userId)) throw new ArtiumError('NOT_FOUND')
  revokeFamily(db, familyId, now)
}

const dummyHashes = new Map<string, Promise<string>>([['65536:3:1', Promise.resolve('$argon2id$v=19$m=65536,p=1,t=3$vNZ3Sa+H+g+67iTEmnJxbQ$4dkx0/sgcEmrkpSfYhnbOS9a/6SskDG33I0aMQmBdCI')]])
let activeHashes = 0
const argonOpts = () => ({ type: argon2.argon2id as 2, memoryCost: passwordDefaults.memoryCost, timeCost: passwordDefaults.timeCost, parallelism: passwordDefaults.parallelism, raw: false as const })
const getDummyHash = () => { const k = `${passwordDefaults.memoryCost}:${passwordDefaults.timeCost}:${passwordDefaults.parallelism}`; let c = dummyHashes.get(k); if (!c) dummyHashes.set(k, c = argon2.hash('artium-dummy-password', argonOpts())); return c }
async function hashing<T>(op: () => Promise<T>): Promise<T> { if (activeHashes >= passwordDefaults.concurrentHashes) throw new ArtiumError('AUTH_BUSY'); activeHashes++; try { return await op() } finally { activeHashes-- } }
const verifyPassword = async (hash: string | undefined, password: string) => { const usable = hash !== undefined && hash !== 'unusable'; const matches = await hashing(async () => argon2.verify(usable ? hash : await getDummyHash(), password)); return usable && matches }
export function hashPassword(password: string): Promise<string> { if (!passwordSchema.safeParse(password).success) throw new ArtiumError('PASSWORD_INVALID'); return hashing(() => argon2.hash(password, argonOpts())) }
export function readPasswordFile(file: string | undefined): string { try { if (!file) throw new Error(); return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readFileSync(file)) } catch { throw new ArtiumError('PASSWORD_FILE_INVALID') } }
export function readUsername(value: string | undefined): string { const u = canonicalUsername(value ?? ''); if (!u || u === 'synthetic-development-user' || /[\s\p{Cc}]/u.test(u)) throw new ArtiumError('USERNAME_INVALID'); return u }

function needsBootstrap(db: Database.Database): boolean {
  if (db.prepare('SELECT id FROM bootstrap_metadata').get()) return false
  if (db.prepare("SELECT 1 FROM users UNION ALL SELECT 1 FROM roles UNION ALL SELECT 1 FROM credentials UNION ALL SELECT 1 FROM audit UNION ALL SELECT 1 FROM key_rotations UNION ALL SELECT 1 FROM tools WHERE enabled != 0 OR pinned_version != '' OR native_settings != '{}' OR revision != 1 LIMIT 1").get()) throw new ArtiumError('BOOTSTRAP_INCONSISTENT')
  return true
}
export async function bootstrapAdministrator(db: Database.Database, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  if (!needsBootstrap(db)) return
  const displayName = env.ARTIUM_AXI_ADMIN_USERNAME, username = readUsername(displayName), hash = await hashPassword(readPasswordFile(env.ARTIUM_AXI_ADMIN_PASSWORD_FILE))
  db.transaction(() => { if (!needsBootstrap(db)) return; db.prepare('INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES (?, ?, ?, ?, 1, 1)').run(randomUUID(), username, displayName!, hash); db.prepare('INSERT INTO bootstrap_metadata (id, bootstrapped_at) VALUES (1, ?)').run(Date.now()) }).immediate()
}
export async function recoverAdministrator(file: string, provider: KeyProvider, enteredUsername: string, passwordFile: string): Promise<string> {
  const username = readUsername(enteredUsername), release = acquireMaintenanceLock(file)
  try {
    if (!existsSync(file)) throw new ArtiumError('RECOVERY_FAILED')
    const db = openStore(file, provider)
    try {
      const user = db.prepare("SELECT id FROM users WHERE username = ? AND source = 'local'").get(username) as { id: string } | undefined
      if (!user || !db.prepare('SELECT id FROM bootstrap_metadata').get()) throw new ArtiumError('RECOVERY_FAILED')
      const hash = await hashPassword(readPasswordFile(passwordFile)), now = Date.now()
      new Audit(db, Date.now, () => {}).change({ event: 'admin-change', action: 'recover-admin', targetId: user.id, userId: null, tool: null, requestId: randomUUID(), clientAddress: null, outcome: 'success' }, () => {
        db.prepare('UPDATE users SET password_hash=?, administrator=1, break_glass=1, disabled=0, must_change=1, failed_attempts=0, locked_until=NULL, revision=revision+1, updated_at=?, updated_by=NULL WHERE id=?').run(hash, now, user.id)
        revokeUserSessions(db, user.id, now)
      })
      return user.id
    } finally { db.close() }
  } catch (e) { throw e instanceof ArtiumError ? e : new ArtiumError('RECOVERY_FAILED') } finally { release() }
}
export function localAuthenticationMethod(db: Database.Database, userId: string): 'local' | 'break-glass' {
  const user = stmt(db, "SELECT break_glass, administrator FROM users WHERE id = ? AND source = 'local' AND disabled = 0").get(userId) as { break_glass: number; administrator: number } | undefined
  if (!user) throw new ArtiumError('SIGN_IN_FAILED')
  const breakGlass = Boolean(user.break_glass && user.administrator)
  if (!breakGlass && stmt(db, 'SELECT 1 FROM sso_providers WHERE enabled = 1').get()) throw new ArtiumError('SIGN_IN_FAILED')
  return breakGlass ? 'break-glass' : 'local'
}
export class LocalAuthProvider implements AuthProvider {
  constructor(private readonly db: Database.Database) {}
  private readUser = (userId: string) => stmt(this.db, "SELECT id, password_hash, must_change, disabled FROM users WHERE id = ? AND source = 'local'").get(userId) as LocalUser | undefined
  async signIn(username: string, password: string) {
    const user = stmt(this.db, "SELECT id, password_hash, must_change, disabled FROM users WHERE username = ? AND source = 'local'").get(canonicalUsername(username)) as LocalUser | undefined
    const matches = await verifyPassword(user?.password_hash, password)
    if (!user || !matches || user.disabled) throw new ArtiumError('SIGN_IN_FAILED')
    const cur = this.readUser(user.id)
    if (!cur || cur.disabled || cur.password_hash !== user.password_hash) throw new ArtiumError('SIGN_IN_FAILED')
    localAuthenticationMethod(this.db, cur.id)
    return { userId: cur.id, mustChange: Boolean(cur.must_change) }
  }
  async changePassword(userId: string, currentPassword: string | undefined, newPassword: string, audit: Audit, ctx: { requestId: string; clientAddress: string | null }, now = Date.now(), proof?: string | BrowserSessionProof): Promise<void> {
    const user = this.readUser(userId); localAuthenticationMethod(this.db, userId)
    const verifyProof = () => {
      if (typeof proof === 'string') { const tok = verifyPasswordToken(this.db, proof); if (tok.user_id !== userId) throw new ArtiumError('TOKEN_INVALID'); return { restricted: tok.type === 'password-change', recent: false } }
      if (proof) { const s = readBrowserMutationProof(this.db, proof); if (s.user_id !== userId) throw new ArtiumError('TOKEN_INVALID'); return { restricted: Boolean(s.must_change), recent: recentBrowserAuth(s) } }
      return { restricted: false, recent: false }
    }
    const { restricted, recent } = verifyProof(); let passwordConfirmed = false
    if (!restricted && !recent) { if (currentPassword === undefined || !await verifyPassword(user?.password_hash, currentPassword)) throw new ArtiumError('SIGN_IN_FAILED'); passwordConfirmed = true }
    if (!user || user.disabled || (restricted && !user.must_change)) throw new ArtiumError('SIGN_IN_FAILED')
    const hash = await hashPassword(newPassword), event: AuditEvent = { event: 'password-change', userId, tool: null, outcome: 'success', ...ctx }
    audit.change(event, () => {
      event.authenticationMethod = localAuthenticationMethod(this.db, userId)
      const cur = verifyProof(); if (!cur.restricted && !cur.recent && !passwordConfirmed) throw new ArtiumError('SIGN_IN_FAILED')
      if (!stmt(this.db, 'UPDATE users SET password_hash=?, must_change=0, revision=revision+1, updated_at=?, updated_by=? WHERE id=? AND password_hash=? AND disabled=0').run(hash, now, userId, userId, user.password_hash).changes) throw new ArtiumError('SIGN_IN_FAILED')
      revokeUserSessions(this.db, userId, now)
    })
  }
}

export class AuthRateLimits {
  private readonly usernames = new Map<string, Counter>(); private readonly addresses = new Map<string, Counter>()
  clearUsername = (username: string) => { this.usernames.delete(hashToken(canonicalUsername(username))) }
  admitAddress = (address: string, now = Date.now()) => this.consume(this.addresses, hashToken(address), authDefaults.addressAttempts, now)
  recordFailure = (username: string, now = Date.now()) => this.consume(this.usernames, hashToken(canonicalUsername(username)), authDefaults.usernameAttempts, now)
  admit(username: string, address: string, now = Date.now()): void {
    this.admitAddress(address, now); const key = hashToken(canonicalUsername(username)); let c = this.usernames.get(key)
    if (c && c.expiresAt <= now) { this.usernames.delete(key); c = undefined }
    if (!c && this.usernames.size >= authDefaults.counterKeys) this.prune(this.usernames, now)
    if (c ? c.count >= authDefaults.usernameAttempts : this.usernames.size >= authDefaults.counterKeys) throw new ArtiumError('AUTH_RATE_LIMITED')
  }
  private prune(counters: Map<string, Counter>, now: number) { for (const [k, c] of counters) if (c.expiresAt <= now) counters.delete(k) }
  private consume(counters: Map<string, Counter>, key: string, limit: number, now: number): void {
    let c = counters.get(key); if (c && c.expiresAt <= now) { counters.delete(key); c = undefined }
    if (c) { if (c.count >= limit) throw new ArtiumError('AUTH_RATE_LIMITED'); c.count++ }
    else { if (counters.size >= authDefaults.counterKeys) { this.prune(counters, now); if (counters.size >= authDefaults.counterKeys) throw new ArtiumError('AUTH_RATE_LIMITED') }; counters.set(key, { count: 1, expiresAt: now + authDefaults.windowMs }) }
  }
}

export class AuthAttempts {
  private readonly limits = new AuthRateLimits(); private readonly provider: LocalAuthProvider
  constructor(private readonly db: Database.Database, private readonly audit: Audit) { this.provider = new LocalAuthProvider(db) }
  clearUsername = (username: string) => this.limits.clearUsername(username)
  private account = (username: string) => stmt(this.db, 'SELECT id, failed_attempts, locked_until FROM users WHERE username = ?').get(username) as Account | undefined
  async signIn(username: string, password: string, context: AuditContext) {
    const canonical = canonicalUsername(username), now = Date.now()
    try {
      this.limits.admit(canonical, context.clientAddress, now)
      const account = this.account(canonical); if (account?.locked_until && account.locked_until > now) throw new ArtiumError('ACCOUNT_LOCKED')
      let identity: Awaited<ReturnType<LocalAuthProvider['signIn']>>
      try { identity = await this.provider.signIn(canonical, password) }
      catch (e) {
        if (e instanceof ArtiumError && e.code === 'SIGN_IN_FAILED') {
          this.limits.recordFailure(canonical)
          if (account) {
            const cur = this.account(canonical)!; if (cur.locked_until !== null && cur.locked_until > Date.now()) throw e
            const failed = cur.locked_until !== null && cur.locked_until <= Date.now() ? 1 : cur.failed_attempts + 1
            const update = () => stmt(this.db, 'UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(failed, failed >= authDefaults.usernameAttempts ? Date.now() + authDefaults.windowMs : null, account.id)
            if (failed === authDefaults.usernameAttempts) this.audit.change({ ...context, event: 'lockout', userId: account.id, tool: null, outcome: 'ACCOUNT_LOCKED' }, update); else update()
          }
        }
        throw e
      }
      const cur = this.account(canonical); if (cur?.locked_until && cur.locked_until > Date.now()) throw new ArtiumError('ACCOUNT_LOCKED')
      stmt(this.db, 'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(identity.userId)
      return identity
    } catch (e) { if (e instanceof ArtiumError && e.code === 'AUTH_RATE_LIMITED') this.audit.record({ ...context, event: 'sign-in', userId: null, tool: null, outcome: e.code }); throw e }
  }
}
