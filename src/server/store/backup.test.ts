import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { setImmediate } from 'node:timers/promises'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { backupStore, restoreStore } from './backup.js'
import { createCredentialStore, openStore, validateSchema } from './db.js'
import { EnvironmentKeyProvider } from './key-provider.js'
import { acquireMaintenanceLock } from './maintenance-lock.js'
import { exchangeDelegation, issueLoginTokens, issueRecentAuthTicket, logout, refreshTokens, verifyAccessToken, verifyPasswordToken } from '../auth/tokens.js'
import { createDelegation } from '../auth/delegations.js'
import { browserCookie, createBrowserSession } from '../auth/sessions.js'
import { Audit } from '../audit/audit.js'
import { createServerShell } from '../shell.js'

let directory: string
let file: string
let output: string
let restored: string
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-backup-'))
  file = join(directory, 'source', 'artium.db')
  output = join(directory, 'backup.db')
  restored = join(directory, 'new-volume', 'artium.db')
  const db = openStore(file, provider)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash, must_change, administrator)
    VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'synthetic-hash', 0, 1);
    INSERT INTO bootstrap_metadata VALUES (1, 1);
    INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
    INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role');
    INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'falcon-axi');
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';`)
  createCredentialStore(db, provider).replaceCredential('falcon-axi', { secret: 'CANARY-backup' }, 0, 'synthetic-user', 1)
  db.close()
})
afterEach(() => rmSync(directory, { recursive: true, force: true }))

test('online backup stays consistent while the live owner commits paired changes', async () => {
  const release = acquireMaintenanceLock(file)
  const writer = openStore(file, provider)
  try {
    const insert = writer.prepare("INSERT INTO audit (occurred_at, event, outcome, arguments) VALUES (1, 'synthetic', 'success', ?)")
    writer.transaction(() => { for (let i = 0; i < 200; i++) insert.run('x'.repeat(4096)) })()
    const backup = backupStore(file, output, provider)
    for (let i = 0; i < 5; i++) {
      await setImmediate()
      writer.transaction(() => {
        writer.exec("UPDATE tools SET revision = revision + 1 WHERE name = 'falcon-axi'; UPDATE credentials SET revision = revision + 1 WHERE tool = 'falcon-axi'")
      })()
    }
    expect(await backup).toEqual({ key_id: provider.getKey().id })
    expect(statSync(output).mode & 0o777).toBe(0o600)
    const snapshot = new Database(output, { readonly: true })
    try {
      expect(snapshot.pragma('integrity_check', { simple: true })).toBe('ok')
      expect(snapshot.pragma('foreign_key_check')).toEqual([])
      expect(snapshot.prepare("SELECT revision FROM credentials WHERE tool = 'falcon-axi'").get())
        .toEqual(snapshot.prepare("SELECT revision FROM tools WHERE name = 'falcon-axi'").get())
      expect(snapshot.prepare('SELECT count(*) AS count FROM audit').get()).toEqual({ count: 200 })
    } finally { snapshot.close() }
  } finally { writer.close(); release() }
})

// Stores created before the baseline was squashed keep the per-file migrations' comments, spacing and quotes in their stored table definitions.
function rewriteSchema(change: (db: Database.Database) => void): void {
  const db = new Database(file)
  try { db.unsafeMode(true); db.pragma('writable_schema = ON'); change(db); db.pragma('writable_schema = OFF') } finally { db.close() }
}
function rewriteDefinition(table: string, rewrite: (sql: string) => string): void {
  rewriteSchema(db => {
    const { sql } = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?").get(table) as { sql: string }
    const next = rewrite(sql)
    if (next === sql) throw new Error(`The rewrite of ${table} changed nothing, so the test would prove nothing`)
    db.prepare("UPDATE sqlite_master SET sql = ? WHERE type = 'table' AND name = ?").run(next, table)
  })
}

test.each([
  ['a line comment and spacing', 'identities', (sql: string) => sql.replace('subject TEXT NOT NULL', '-- Entra subjects encode the immutable tid + oid pair; OIDC uses sub.\r\n    subject   TEXT NOT NULL')],
  ['a block comment', 'key_rotations', (sql: string) => sql.replace('new_key_id TEXT', '/* the key in use */ new_key_id TEXT')],
  ['double quotes, backticks and brackets', 'key_rotations', (sql: string) => sql.replace('CREATE TABLE key_rotations', 'CREATE TABLE "key_rotations"').replace('old_key_id TEXT', '`old_key_id` TEXT').replace('new_key_id TEXT', '[new_key_id] TEXT')],
  ['keyword and identifier case', 'key_rotations', (sql: string) => sql.replace('old_key_id TEXT NOT NULL', 'OLD_KEY_ID text not null')],
])('backup accepts a store whose table definition differs only by %s', async (_, table, rewrite) => {
  rewriteDefinition(table, rewrite)
  expect(await backupStore(file, output, provider)).toEqual({ key_id: provider.getKey().id })
})

test.each([
  ['a changed constraint', 'identities', (sql: string) => sql.replace('CHECK (length(subject) > 0)', 'CHECK (length(subject) > 1)')],
  ['a quoted name that holds a column and its type', 'key_rotations', (sql: string) => sql.replace('old_key_id TEXT', '"old_key_id TEXT"')],
  ['a quoted name in place of a string', 'tools', (sql: string) => sql.replace("IN ('off',", `IN ("'off'",`)],
  ['the case of a string', 'tools', (sql: string) => sql.replace("IN ('off',", "IN ('OFF',")],
  ['a block comment never closed', 'key_rotations', (sql: string) => `${sql} /* never closed`],
  ['quoted keywords that turn a constraint into part of the type', 'key_rotations', (sql: string) => sql.replace('old_key_id TEXT NOT NULL', 'old_key_id TEXT "NOT" "NULL"')],
])('backup refuses a store whose table definition has %s', async (_, table, rewrite) => {
  rewriteDefinition(table, rewrite)
  await expect(backupStore(file, output, provider)).rejects.toMatchObject({ code: 'STORE_SCHEMA_INVALID' })
  expect(existsSync(output)).toBe(false)
})

test('the schema check refuses a store missing an automatic index the baseline has', () => {
  rewriteSchema(db => expect(db.prepare("DELETE FROM sqlite_master WHERE name = 'sqlite_autoindex_tools_1'").run().changes).toBe(1))
  const db = new Database(file, { readonly: true })
  try { expect(() => validateSchema(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID' })) } finally { db.close() }
})

test('restore preserves credentials and roles while invalidating all login proofs and delegated tokens', async () => {
  const source = openStore(file, provider)
  const pair = issueLoginTokens(source, 'synthetic-user')
  if (pair.status !== 'authenticated') throw new Error('Expected ordinary login')
  const browser = createBrowserSession(source, 'synthetic-user', 'synthetic-csrf')
  issueRecentAuthTicket(source, pair.accessToken)
  const { token: delegated } = createDelegation(source, 'synthetic-user', { label: 'Synthetic', scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true, reusable: true, expiresAt: Date.now() + 600_000 }, [])
  source.exec("UPDATE users SET must_change = 1 WHERE id = 'synthetic-user'")
  const temporary = issueLoginTokens(source, 'synthetic-user')
  if (temporary.status !== 'password-change-required') throw new Error('Expected temporary login')
  await backupStore(file, output, provider)
  logout(source, pair.accessToken, new Audit(source, Date.now, () => {}), { requestId: 'r', clientAddress: '127.0.0.1' })
  source.close()
  expect(restoreStore(output, restored, provider)).toEqual({ key_id: provider.getKey().id })
  const db = openStore(restored, provider)
  const shell = createServerShell({ db, audit: new Audit(db, Date.now, () => {}), environment: {} }).installBrowserSecurity()
  shell.mount({ name: 'session-probe', prefixes: ['/admin/session'], register(s) { s.app.get('/admin/session', async r => s.services.readBrowserSession(r)) } })
  try {
    expect(() => verifyAccessToken(db, pair.accessToken)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
    expect(() => refreshTokens(db, pair.refreshToken, new Audit(db, Date.now, () => {}), { requestId: 'r', clientAddress: '127.0.0.1' }))
      .toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
    expect(() => verifyPasswordToken(db, temporary.passwordChangeToken)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
    expect(() => exchangeDelegation(db, delegated)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
    expect((await shell.app.inject({ method: 'GET', url: '/admin/session', headers: { cookie: `${browserCookie}=${browser.id}` } })).json().error.code).toBe('TOKEN_INVALID')
    expect(db.prepare('SELECT count(*) AS count FROM recent_auth_tickets').get()).toEqual({ count: 0 })
    const store = createCredentialStore(db, provider)
    expect(store.readCredential(store.findCredential('falcon-axi')!)).toEqual({ secret: 'CANARY-backup' })
    db.exec('UPDATE users SET must_change = 0')
    const fresh = issueLoginTokens(db, 'synthetic-user')
    expect(fresh.status === 'authenticated' && verifyAccessToken(db, fresh.accessToken)).toBe('synthetic-user')
  } finally { await shell.app.close(); db.close() }
})

test('backup refuses overwrite and restore refuses busy locks or existing destination volumes', async () => {
  writeFileSync(output, 'sentinel')
  await expect(backupStore(file, output, provider)).rejects.toMatchObject({ code: 'BACKUP_FAILED' })
  expect(readFileSync(output, 'utf8')).toBe('sentinel')
  rmSync(output)
  await backupStore(file, output, provider)
  const release = acquireMaintenanceLock(restored)
  try { expect(() => restoreStore(output, restored, provider)).toThrow(expect.objectContaining({ code: 'MAINTENANCE_BUSY' })) }
  finally { release() }
  writeFileSync(join(directory, 'new-volume', 'existing-data'), 'sentinel')
  expect(() => restoreStore(output, restored, provider)).toThrow(expect.objectContaining({ code: 'RESTORE_FAILED' }))
})

test.each(['key', 'credential', 'schema', 'missing-table', 'foreign-key', 'corrupt-file'])('restore rejects %s failure without publishing a database', async failure => {
  await backupStore(file, output, provider)
  let supplied = provider
  if (failure === 'key') supplied = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 8).toString('base64') })
  else if (failure === 'corrupt-file') writeFileSync(output, 'not sqlite')
  else {
    const db = new Database(output)
    if (failure === 'credential') db.exec("UPDATE credentials SET ciphertext = x'00'")
    if (failure === 'schema') db.exec('INSERT INTO migrations VALUES (999)')
    if (failure === 'missing-table') db.exec('DROP TABLE audit')
    if (failure === 'foreign-key') { db.pragma('foreign_keys = OFF'); db.exec("INSERT INTO user_roles (user_id, role_id) VALUES ('missing', 'synthetic-role')") }
    db.close()
  }
  expect(() => restoreStore(output, restored, supplied)).toThrow()
  expect(existsSync(restored)).toBe(false)
})
