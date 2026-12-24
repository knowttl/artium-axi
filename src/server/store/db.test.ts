import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parseEnv } from 'node:util'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, it } from 'vitest'
import { decryptCredential, encryptCredential } from './crypto.js'
import type { EncryptedCredential } from './crypto.js'
import { createCredentialStore, openStore } from './db.js'
import { EnvironmentKeyProvider, saveMasterKey } from './key-provider.js'
import { ProviderCredentials } from './provider-credentials.js'
import { backupStore, restoreStore } from './backup.js'
import { rotateKey } from './rotate-key.js'
import { errorDiagnostic } from '../error-diagnostic.js'
import { toolSchema } from '../../shared/api.js'
import { restrictEveryTool } from '../../../test/fixtures/tool-settings.js'

let directory: string
let file: string
const bytes = Buffer.alloc(32, 1)
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: bytes.toString('base64') })
const otherProvider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 2).toString('base64') })
const key = provider.getKey()
const plaintext = Buffer.from('CANARY-persisted-synthetic')

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-store-'))
  file = join(directory, 'artium.db')
})
afterEach(() => rmSync(directory, { recursive: true, force: true }))

function seed(value = plaintext) {
  const db = openStore(file, provider)
  db.prepare('UPDATE tools SET pinned_version = ? WHERE name = ?').run('synthetic-version', 'falcon-axi')
  const row = encryptCredential('synthetic-id', 'falcon-axi', value, key)
  db.prepare(`INSERT INTO credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag)
    VALUES (@id, @tool, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag)`).run(row)
  db.close()
}

it('opens an unconfigured store with every supported tool disabled and restores deleted tools on reopen', () => {
  let db = openStore(file, provider)
  expect(db.prepare('SELECT name, enabled, pinned_version FROM tools ORDER BY name').all())
    .toEqual([...toolSchema.options].sort().map(name => ({ name, enabled: 0, pinned_version: '' })))
  db.exec(`UPDATE tools SET enabled = 1, pinned_version = 'synthetic-falcon', native_settings = '{"synthetic":true}', revision = 3 WHERE name = 'falcon-axi';
    DELETE FROM tools WHERE name = 'az-axi';`)
  const configured = db.prepare('SELECT * FROM tools ORDER BY name').all()
  db.close()
  db = openStore(file, provider)
  try {
    expect(db.prepare("SELECT * FROM tools WHERE name != 'az-axi' ORDER BY name").all()).toEqual(configured)
    expect(db.prepare("SELECT name, enabled, pinned_version FROM tools WHERE name = 'az-axi'").get())
      .toEqual({ name: 'az-axi', enabled: 0, pinned_version: '' })
  } finally { db.close() }
})

it('reopens a real database with WAL, FK, strict file modes, revision binding, and tamper checks', () => {
  seed(Buffer.from('{"synthetic":true}'))
  const db = openStore(file, provider)
  try {
    const row = db.prepare('SELECT * FROM credentials').get() as EncryptedCredential
    expect(decryptCredential(row, key)).toEqual(Buffer.from('{"synthetic":true}'))
    expect(db.pragma('foreign_keys', { simple: true })).toBe(1)
    expect(db.pragma('journal_mode', { simple: true })).toBe('wal')
    expect(db.pragma('synchronous', { simple: true })).toBe(1)
    expect(db.pragma('busy_timeout', { simple: true })).toBe(5000)
    const store = createCredentialStore(db, provider)
    const ref = store.findCredential('falcon-axi')!
    expect(ref.revision).toBe(1)
    expect(store.readCredential(ref)).toEqual({ synthetic: true })
    db.prepare('UPDATE credentials SET revision = revision + 1').run()
    expect(store.readCredential(ref)).toBeUndefined()
  } finally { db.close() }
  expect(statSync(directory).mode & 0o777).toBe(0o700)
  expect(statSync(file).mode & 0o777).toBe(0o600)
  expect(readFileSync(file).includes(Buffer.from('{"synthetic":true}'))).toBe(false)
})

it('migrates legacy native settings written via replaceCredential when createCredentialStore runs again on the same db (#716 regression)', () => {
  const db = openStore(file, provider); restrictEveryTool(db)
  try {
    db.exec("INSERT INTO users (id, username, display_name, password_hash) VALUES ('actor', 'actor', 'Actor', 'h')")
    createCredentialStore(db, provider).replaceCredential('falcon-axi', {
      clientId: 'CANARY-id', clientSecret: 'CANARY-secret', region: 'us-2',
      writes: { allowWrites: false, operations: ['rtr run', 'malquery search'] },
    }, 0, 'actor', 1000)
    const store = createCredentialStore(db, provider)
    expect(store.readToolSettings?.('falcon-axi')).toEqual({ writes: { allowWrites: false, operations: ['rtr run', 'malquery search'] } })
  } finally { db.close() }
})

it.each(['ciphertext', 'id'] as const)('refuses startup after persisted %s corruption', field => {
  seed()
  const db = new Database(file)
  if (field === 'id') db.prepare('UPDATE credentials SET id = ?').run('moved-id')
  else db.prepare('UPDATE credentials SET ciphertext = ?').run(Buffer.from('CANARY-corrupt'))
  db.close()
  expect(() => openStore(file, provider)).toThrow(expect.objectContaining({ code: 'CREDENTIAL_INVALID' }))
})

it('refuses wrong master key, reports requiredKeyId without leaking key bytes, and rejects non-JSON plaintext', () => {
  seed()
  let failure: unknown
  try { openStore(file, otherProvider).close() } catch (error) { failure = error }
  expect(failure).toMatchObject({ code: 'MASTER_KEY_INVALID' })
  expect(errorDiagnostic(failure)).toMatchObject({ requiredKeyId: key.id })
  expect(JSON.stringify(errorDiagnostic(failure))).not.toContain(bytes.toString('base64'))
  const db = openStore(file, provider)
  try {
    expect(() => createCredentialStore(db, provider).readCredential({ id: 'synthetic-id', tool: 'falcon-axi' }))
      .toThrow(expect.objectContaining({ code: 'CREDENTIAL_INVALID' }))
  } finally { db.close() }
})

it('enforces active schema constraints for users, roles, SSO identities, grants, invitations, and instances', () => {
  const db = openStore(file, provider)
  try {
    db.exec(`
      INSERT INTO users (id, username, display_name, password_hash) VALUES ('person', 'synthetic', 'Synthetic', 'CANARY-hash');
      INSERT INTO users (id, username, display_name, source, must_change) VALUES ('sso-person', 'synthetic-sso', 'SSO', 'sso', 0);
      INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('provider', 'Synthetic', 'entra', 'https://identity.example');
      INSERT INTO roles (id, name) VALUES ('reader', 'Reader'), ('other', 'Other');
      INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('rule', 'provider', 'roles', 'Artium.Reader', 'reader');
      INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('family', 'person', 1000, 43201000);
      UPDATE users SET role_id = 'reader', role_rule_id = 'rule' WHERE id = 'sso-person';
      INSERT INTO identities (id, user_id, provider_id, issuer, subject, created_at) VALUES ('id1', 'sso-person', 'provider', 'https://identity.example', 'sub-1', 1000);
      INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, user_id, created_at, created_by, expires_at, role_id)
        VALUES ('invite', 'CANARY-hash', 'provider', 'synthetic-sso', 'SSO', 'sso-person', 1000, 'person', 2000, 'reader');
    `)
    expect(db.prepare('SELECT enabled FROM sso_providers').get()).toEqual({ enabled: 0 })
    expect(db.prepare("SELECT role_id, role_rule_id FROM users WHERE id = 'sso-person'").get()).toEqual({ role_id: 'reader', role_rule_id: 'rule' })
    for (const bad of [
      "INSERT INTO users (id, username, display_name, password_hash) VALUES ('dup', 'synthetic', 'Dup', 'h')",
      "INSERT INTO identities (id, user_id, provider_id, issuer, subject, created_at) VALUES ('id2', 'sso-person', 'provider', 'https://identity.example', 'sub-1', 1000)",
    ]) expect(() => db.exec(bad)).toThrow(/UNIQUE/)
    for (const bad of [
      "UPDATE users SET source = 'directory' WHERE id = 'person'",
      "UPDATE users SET revision = 0 WHERE id = 'person'",
      "UPDATE users SET password_hash = 'h' WHERE id = 'sso-person'",
      "UPDATE users SET must_change = 1 WHERE id = 'sso-person'",
      "INSERT INTO tokens (hash, type, family_id, user_id, expires_at) VALUES ('h', 'admin', 'family', 'person', 2000)",
      'INSERT INTO bootstrap_metadata (id, bootstrapped_at) VALUES (2, 1000)',
      'UPDATE invitations SET expires_at = created_at',
    ]) expect(() => db.exec(bad)).toThrow(/CHECK/)
    for (const bad of [
      "INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('missing', 'falcon-axi', 'read')",
      "INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('reader', 'missing', 'read')",
      "INSERT INTO tokens (hash, type, family_id, user_id, expires_at) VALUES ('h', 'access', 'family', 'sso-person', 2000)",
      "INSERT INTO sessions (id, family_id, user_id, csrf_token, created_at, last_seen_at, expires_at) VALUES ('s', 'family', 'sso-person', 'c', 1, 1, 2)",
      "UPDATE identities SET provider_id = 'missing'",
      "UPDATE invitations SET role_id = 'missing'",
    ]) expect(() => db.exec(bad)).toThrow(/FOREIGN KEY/)
    expect(() => db.exec("UPDATE users SET role_id = 'other' WHERE id = 'sso-person'")).toThrow(/ROLE_RULE_MISMATCH/)
  } finally { db.close() }
})

it('provider credentials survive rotation and backup, and reject tampering', async () => {
  const value = { clientSecret: 'CANARY-provider-secret' }
  const db = openStore(file, provider)
  try {
    db.exec(`INSERT INTO users (id, username, display_name, password_hash) VALUES ('actor', 'actor', 'Actor', 'h');
      INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('provider', 'Synthetic', 'entra', 'https://identity.example');`)
    new ProviderCredentials(db, provider).replace('provider', value, 0, 'actor', 1000)
  } finally { db.close() }
  rotateKey(file, provider, otherProvider)
  const backup = join(directory, 'backup.db')
  const restored = join(directory, 'restored', 'artium.db')
  await backupStore(file, backup, otherProvider)
  restoreStore(backup, restored, otherProvider)
  const reopened = openStore(restored, otherProvider)
  try {
    expect(new ProviderCredentials(reopened, otherProvider).read('provider'))
      .toEqual({ value, revision: 1, updatedAt: 1000, updatedBy: 'actor' })
    reopened.exec('UPDATE provider_credentials SET ciphertext = zeroblob(length(ciphertext))')
  } finally { reopened.close() }
  expect(() => openStore(restored, otherProvider)).toThrow(expect.objectContaining({ code: 'CREDENTIAL_INVALID' }))
  await expect(backupStore(restored, join(directory, 'backup2.db'), otherProvider)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
})

it('resolves key files, saved .env keys with 0600 mode, explicit precedence, and rejects invalid keys', () => {
  const keyFile = join(directory, 'synthetic-key')
  writeFileSync(keyFile, bytes)
  const supplied = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY_FILE: keyFile, ARTIUM_AXI_MASTER_KEY: 'invalid' }).getKey()
  expect(supplied.bytes).toEqual(bytes)
  expect(supplied.id).toBe(createHash('sha256').update(bytes).digest('hex'))
  const envFile = join(directory, '.env')
  writeFileSync(envFile, 'ARTIUM_AXI_MASTER_KEY="obsolete\nkey"\nSYNTHETIC_NOTE="first\nARTIUM_AXI_MASTER_KEY=keep\nlast"\n', { mode: 0o644 })
  saveMasterKey(file, key)
  expect(statSync(envFile).mode & 0o777).toBe(0o600)
  expect(parseEnv(readFileSync(envFile, 'utf8')).ARTIUM_AXI_MASTER_KEY).toBe(bytes.toString('base64'))
  expect(new EnvironmentKeyProvider({ ARTIUM_AXI_DATABASE_FILE: file }).getKey().id).toBe(key.id)
  expect(new EnvironmentKeyProvider({ ARTIUM_AXI_DATABASE_FILE: file, ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 2).toString('base64') }).getKey().bytes)
    .toEqual(Buffer.alloc(32, 2))
  for (const encoded of [undefined, '', 'invalid', Buffer.alloc(31).toString('base64'), Buffer.alloc(33).toString('base64')]) {
    expect(() => openStore(file, new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: encoded }))).toThrow(expect.objectContaining({ code: 'MASTER_KEY_INVALID' }))
  }
  for (const length of [0, 31, 33]) {
    writeFileSync(keyFile, Buffer.alloc(length))
    expect(() => new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY_FILE: keyFile }).getKey()).toThrow(expect.objectContaining({ code: 'MASTER_KEY_INVALID' }))
  }
  expect(() => new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY_FILE: join(directory, 'missing') }).getKey()).toThrow('The master key is missing or invalid.')
})
