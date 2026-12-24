import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { encryptCredential } from './crypto.js'
import { createCredentialStore, openStore } from './db.js'
import { EnvironmentKeyProvider } from './key-provider.js'
import { acquireMaintenanceLock } from './maintenance-lock.js'
import { rotateKey } from './rotate-key.js'
import { SshHosts } from './ssh-hosts.js'

let directory: string
let file: string
const oldProvider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const newProvider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 2).toString('base64') })

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-rotation-'))
  file = join(directory, 'artium.db')
  const db = openStore(file, oldProvider)
  for (const tool of ['az-axi', 'falcon-axi', 'vectra-axi']) {
    const row = encryptCredential(tool, tool, Buffer.from(JSON.stringify({ secret: `CANARY-${tool}` })), oldProvider.getKey())
    db.prepare(`INSERT INTO credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag)
      VALUES (@id, @tool, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag)`).run(row)
  }
  db.close()
})
afterEach(() => rmSync(directory, { recursive: true, force: true }))

test('rotation preserves credential identities and revisions and durably records only key IDs', () => {
  const receipt = rotateKey(file, oldProvider, newProvider)
  expect(receipt).toEqual({ old_key_id: oldProvider.getKey().id, new_key_id: newProvider.getKey().id })
  const db = openStore(file, newProvider)
  try {
    const store = createCredentialStore(db, newProvider)
    expect(store.findCredential('falcon-axi')).toEqual({ id: 'falcon-axi', tool: 'falcon-axi', revision: 1 })
    expect(store.readCredential(store.findCredential('falcon-axi')!)).toEqual({ secret: 'CANARY-falcon-axi' })
    expect(db.prepare('SELECT * FROM key_rotations').all()).toEqual([receipt])
    expect(db.prepare("SELECT action, target_id, outcome FROM audit WHERE action = 'rotate-key'").all())
      .toEqual([{ action: 'rotate-key', target_id: newProvider.getKey().id, outcome: 'success' }])
  } finally { db.close() }
  expect(() => openStore(file, oldProvider)).toThrow(expect.objectContaining({ code: 'MASTER_KEY_INVALID',
    next: `Restart with the master key whose SHA-256 ID is ${newProvider.getKey().id}.` }))
})

test('rotation preserves dedicated SSH identities and encrypted key custody', () => {
  const db = openStore(file, oldProvider)
  const plaintext = Buffer.from(JSON.stringify({ privateKey: 'CANARY-ssh-private-key', passphrase: 'CANARY-ssh-passphrase' }))
  const encrypted = encryptCredential('ordinary-key', 'ssh-axi', plaintext, oldProvider.getKey())
  plaintext.fill(0)
  db.prepare(`INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at)
    VALUES (@id, @tool, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, 1)`).run(encrypted)
  db.exec(`INSERT INTO roles (id, name) VALUES ('reader-role', 'Reader');
    INSERT INTO users (id, username, display_name, password_hash, role_id) VALUES ('reader', 'reader', 'Reader', 'unusable', 'reader-role');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled)
      VALUES ('host', '127.0.0.1', 22, '["ssh-ed25519 YWJj"]', '["127.0.0.1"]', 1);
    INSERT INTO ssh_bindings (host_id, username, credential_id) VALUES ('host', 'ordinary', 'ordinary-key');
    INSERT INTO role_ssh_hosts (role_id, host_id) VALUES ('reader-role', 'host');
    UPDATE tools SET enabled = 1 WHERE name = 'ssh-axi'`)
  db.close()
  rotateKey(file, oldProvider, newProvider)
  const reopened = openStore(file, newProvider)
  try {
    expect(new SshHosts(reopened, newProvider).profile('reader', 'host')).toMatchObject({
      username: 'ordinary', privateKey: 'CANARY-ssh-private-key', passphrase: 'CANARY-ssh-passphrase' })
    expect(createCredentialStore(reopened, newProvider).findCredential('ssh-axi')).toBeUndefined()
    expect(reopened.prepare('SELECT id, revision, key_id FROM ssh_credentials').get()).toEqual({
      id: 'ordinary-key', revision: 1, key_id: newProvider.getKey().id })
  } finally { reopened.close() }
})

test.each(['credential-update', 'metadata', 'receipt', 'audit'])('failure at %s rolls back all rows and the receipt', boundary => {
  const db = openStore(file, oldProvider)
  const rows = db.prepare('SELECT * FROM credentials ORDER BY id').all()
  const trigger = boundary === 'credential-update'
    ? "BEFORE UPDATE ON credentials WHEN OLD.tool = 'vectra-axi'"
    : boundary === 'metadata' ? 'BEFORE UPDATE ON store_metadata'
    : boundary === 'receipt' ? 'BEFORE INSERT ON key_rotations' : "BEFORE INSERT ON audit WHEN NEW.action = 'rotate-key'"
  db.exec(`CREATE TRIGGER synthetic_failure ${trigger} BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`)
  db.close()
  expect(() => rotateKey(file, oldProvider, newProvider)).toThrow()
  const reopened = openStore(file, oldProvider)
  try {
    expect(reopened.prepare('SELECT * FROM credentials ORDER BY id').all()).toEqual(rows)
    expect(reopened.prepare('SELECT * FROM key_rotations').all()).toEqual([])
    expect(reopened.prepare("SELECT * FROM audit WHERE action = 'rotate-key'").all()).toEqual([])
  } finally { reopened.close() }
})

test('empty store rejects old key, same key is refused, and maintenance lock excludes concurrent owners', () => {
  expect(() => rotateKey(file, oldProvider, oldProvider)).toThrow(expect.objectContaining({ code: 'MASTER_KEY_INVALID' }))
  const release = acquireMaintenanceLock(file)
  try {
    expect(() => rotateKey(file, oldProvider, newProvider)).toThrow(expect.objectContaining({ code: 'MAINTENANCE_BUSY' }))
    expect(() => acquireMaintenanceLock(file)).toThrow(expect.objectContaining({ code: 'MAINTENANCE_BUSY' }))
  } finally { release() }
  const db = openStore(file, oldProvider)
  db.exec('DELETE FROM credentials')
  db.close()
  rotateKey(file, oldProvider, newProvider)
  expect(() => openStore(file, oldProvider)).toThrow(expect.objectContaining({ code: 'MASTER_KEY_INVALID' }))
  openStore(file, newProvider).close()
})
