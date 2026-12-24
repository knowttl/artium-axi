import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { toolSchema } from '../../shared/api.js'
import { effectiveAccess } from '../policy/policy.js'
import { backupStore, restoreStore } from './backup.js'
import { migrate, openStore, validateSchema } from './db.js'
import { EnvironmentKeyProvider } from './key-provider.js'
import { readPersonRole, readRoleAccess, replaceRoleAccess, setPersonRole, type RoleAccess } from './role-access.js'
import { ACCESS_FINAL_VERSION, ACCESS_MIGRATION_SQL, ACCESS_MISMATCHES_SQL, ACCESS_MODEL_SQL, ACCESS_RESTORE_REVIEW_SQL, BASELINE_SCHEMA, COMMAND_RESTRICTIONS_SQL } from './schema.js'

// Proposal section 8, phase 4: migration 48 removes the old access model, only from a store that has finished the move.

const oldTables = ['role_tools', 'role_tool_instances', 'user_roles', 'invitation_roles', 'ssh_grants', 'access_settings', 'access_mismatches', 'access_migration_state', 'access_migration_decisions']
const steps = [[43, ACCESS_MODEL_SQL], [44, ACCESS_MIGRATION_SQL], [45, ACCESS_MISMATCHES_SQL], [46, ACCESS_RESTORE_REVIEW_SQL], [47, COMMAND_RESTRICTIONS_SQL]] as const
const kubernetes = { allowedSessionKinds: ['logs'], sessions: { grants: { local: ['logs'] }, lifetimeSeconds: 60, outputBytes: 1024 } }
const shodan = { allowedOperations: { streams: ['OP-046'], scans: ['OP-009'] }, scans: { grants: { local: ['OP-009'] }, maxScanCredits: 10, maxRequests: 10 } }

/** A store with old-model and role-model records at `version`, in the access model `model` from version 43 on. */
function buildStore(db: Database.Database, version: 42 | 43 | 44 | 45 | 46 | 47, model: string) {
  db.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)'); db.exec(BASELINE_SCHEMA)
  for (const tool of toolSchema.options) db.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES (?, 1, 'v')").run(tool)
  db.exec(`
    INSERT INTO users (id, username, display_name, password_hash, administrator) VALUES ('admin', 'admin', 'Admin', 'h', 1), ('local', 'local', 'Local', 'h', 0);
    INSERT INTO users (id, username, display_name, source, must_change) VALUES ('sso', 'sso', 'SSO', 'sso', 0), ('sso-2', 'sso-2', 'SSO 2', 'sso', 0);
    INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('p1', 'One', 'entra', 'https://one.example'), ('p2', 'Two', 'oidc', 'https://two.example');
    INSERT INTO roles (id, name) VALUES ('reader', 'Reader'), ('writer', 'Writer');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('z-first', 'p1', 'groups', 'a', 'reader'), ('a-second', 'p2', 'groups', 'b', 'writer'), ('m-second', 'p1', 'groups', 'b', 'writer'), ('b-third', 'p1', 'groups', 'c', 'reader');
    INSERT INTO identities (id, user_id, provider_id, issuer, subject, created_at) VALUES ('i1', 'sso', 'p1', 'https://one.example', 's1', 1), ('i2', 'sso-2', 'p2', 'https://two.example', 's2', 1);
    INSERT INTO user_roles (user_id, role_id) VALUES ('local', 'reader'), ('local', 'writer');
    INSERT INTO credentials (id, tool, name, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES ('lab', 'gitea-axi', 'lab', 1, 1, 'k', zeroblob(12), x'00', zeroblob(16)), ('prod', 'gitea-axi', 'prod', 0, 1, 'k', zeroblob(12), x'00', zeroblob(16)),
      ('cluster', 'kubernetes-axi', 'cluster', 0, 1, 'k', zeroblob(12), x'00', zeroblob(16));
    INSERT INTO role_tools (role_id, tool, raw_api, all_instances) VALUES ('reader', 'gitea-axi', 0, 1), ('writer', 'gitea-axi', 1, 0);
    INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES ('writer', 'gitea-axi', 'prod');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses) VALUES ('host', '192.0.2.10', 22, '[]', '[]');
    INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('local', 'host', 1, 1);
    INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, created_at, created_by, expires_at) VALUES ('invite', 'CANARY-hash', 'p1', 'new', 'New', 1, 'admin', 2);
    INSERT INTO invitation_roles VALUES ('invite', 'reader');`)
  db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'kubernetes-axi'").run(JSON.stringify(kubernetes))
  db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'shodan-axi'").run(JSON.stringify(shodan))
  for (const [v, sql] of steps) if (v <= version) { db.exec(sql); db.prepare('INSERT INTO migrations (version) VALUES (?)').run(v) }
  if (version < 43) return
  db.prepare('UPDATE access_settings SET access_model = ? WHERE id = 1').run(model)
  db.exec(`INSERT INTO role_tool_access (role_id, tool, raw_api) VALUES ('writer', 'gitea-axi', 1), ('writer', 'kubernetes-axi', 0);
    INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('writer', 'gitea-axi', 'lab', 'read'), ('writer', 'gitea-axi', 'prod', 'write'), ('writer', 'kubernetes-axi', 'cluster', 'read');
    INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES ('writer', 'host', 1);
    UPDATE users SET role_id = 'writer' WHERE id = 'local'; UPDATE users SET role_id = 'reader', role_rule_id = 'z-first' WHERE id = 'sso';
    UPDATE invitations SET role_id = 'reader'`)
}

const tablesOf = (d: Database.Database) => (d.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as { name: string }[]).map(r => r.name)
const rows = (d: Database.Database, tables = tablesOf(d)) => Object.fromEntries(tables.map(t => [t, d.prepare(`SELECT * FROM "${t}" ORDER BY rowid`).all()]))
const schemaOf = (d: Database.Database) => d.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").all()
const freshSchema = () => { const fresh = new Database(':memory:'); try { migrate(fresh); return schemaOf(fresh) } finally { fresh.close() } }
const answers = (d: Database.Database) => ['admin', 'local', 'sso', 'sso-2'].flatMap(u => [effectiveAccess(d, u, 'gitea-axi', 'lab', {}), effectiveAccess(d, u, 'gitea-axi', 'prod', {}), effectiveAccess(d, u, 'kubernetes-axi', 'cluster', {}), effectiveAccess(d, u, 'ssh-axi', 'host', {})])
const settingsOf = (d: Database.Database, tool: string) => JSON.parse((d.prepare('SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings)

let db: Database.Database
beforeEach(() => { db = new Database(':memory:'); db.pragma('foreign_keys = ON') })
afterEach(() => { db.close() })

describe('a store that has finished the move', () => {
  test('upgrades to the schema of a new store, losing the old tables and per-person lists and keeping the role model and every answer', () => {
    buildStore(db, 47, 'final')
    const before = answers(db), kept = rows(db, tablesOf(db).filter(t => !oldTables.includes(t) && t !== 'migrations' && t !== 'tools'))
    expect(before.filter(Boolean).length).toBeGreaterThan(0)
    expect(migrate(db)).toEqual([ACCESS_FINAL_VERSION])
    for (const t of oldTables) expect(tablesOf(db)).not.toContain(t)
    expect(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'legacy_roles'").get()).toBeUndefined()
    expect(schemaOf(db)).toEqual(freshSchema())
    expect(() => validateSchema(db)).not.toThrow()
    expect(rows(db, Object.keys(kept))).toEqual(kept)
    expect(answers(db)).toEqual(before)
    expect(settingsOf(db, 'kubernetes-axi')).toEqual({ allowedSessionKinds: ['logs'], sessions: { lifetimeSeconds: 60, outputBytes: 1024 } })
    expect(settingsOf(db, 'shodan-axi')).toEqual({ allowedOperations: shodan.allowedOperations, scans: { maxScanCredits: 10, maxRequests: 10 } })
    expect(migrate(db)).toEqual([])
  })

  test.each([43, 44, 45, 46] as const)('at version %i upgrades through the remaining migrations to the schema of a new store', version => {
    buildStore(db, version, 'final')
    expect(() => validateSchema(db)).not.toThrow()
    expect(migrate(db).at(-1)).toBe(ACCESS_FINAL_VERSION)
    expect(schemaOf(db)).toEqual(freshSchema())
    expect(() => validateSchema(db)).not.toThrow()
  })
})

describe('a store that has not finished the move', () => {
  test.each(['shadow', 'trial', 'trial-paused'])('in %s is refused with the release to finish it on, and nothing changes', model => {
    buildStore(db, 47, model)
    const schema = schemaOf(db), stored = rows(db)
    expect(() => migrate(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID', message: expect.stringContaining(`Its access model is ${model}.`), next: expect.stringContaining('Start release 0.0.70 with this store, finish the move') }))
    expect(schemaOf(db)).toEqual(schema); expect(rows(db)).toEqual(stored)
  })

  // Release 0.0.66 ends at migration 41 and refuses a store with a later one. Release 0.0.70 opens every store that has migration 41.
  test.each([[42, 'Start release 0.0.70 with this store, finish the move'], [41, 'Start release 0.0.70 with this store, finish the move'], [40, 'Start release 0.0.66 with this store first, then start release 0.0.70 with it, finish the move']])('from before the access model at migration %i is refused with the release that opens it, and nothing changes', (last, next) => {
    buildStore(db, 42, ''); db.prepare('DELETE FROM migrations WHERE version > ?').run(last)
    const schema = schemaOf(db), stored = rows(db)
    expect(() => migrate(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID', message: 'This store is from a release before the role-based access model.', next: expect.stringMatching(new RegExp(`^${next.replaceAll('.', '\\.')}`)) }))
    expect(schemaOf(db)).toEqual(schema); expect(rows(db)).toEqual(stored)
  })
})

describe('SSO rules for the same claim value', () => {
  test('a later rule nobody holds a role through is removed with an audit record, and afterwards a repeat is refused', () => {
    buildStore(db, 47, 'final')
    db.exec("INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('later-a', 'p1', 'groups', 'a', 'writer')")
    migrate(db)
    expect(db.prepare("SELECT id, role_id FROM role_rules WHERE provider_id = 'p1' AND value = 'a'").all()).toEqual([{ id: 'z-first', role_id: 'reader' }])
    expect(db.prepare("SELECT event, action, target_id, outcome, arguments FROM audit WHERE action = 'delete-role-rule'").all())
      .toEqual([{ event: 'admin-change', action: 'delete-role-rule', target_id: 'later-a', outcome: 'success', arguments: JSON.stringify({ settings: [{ path: ['duplicateOf'], before: 'z-first', after: null }, { path: ['roleId'], before: 'writer', after: null }] }) }])
    expect(readPersonRole(db, 'sso')).toEqual({ roleId: 'reader', ruleId: 'z-first' })
    expect(() => db.exec("INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('again', 'p1', 'groups', 'a', 'writer')")).toThrow(/UNIQUE/)
    db.exec("INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('other-provider', 'p2', 'groups', 'a', 'writer')")
  })

  test('a later rule a person holds their role through refuses the upgrade, and nothing changes', () => {
    buildStore(db, 47, 'final')
    db.exec("INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('later-a', 'p1', 'groups', 'a', 'writer'); UPDATE users SET role_id = 'writer', role_rule_id = 'later-a' WHERE id = 'sso-2'")
    const schema = schemaOf(db), stored = rows(db)
    expect(() => migrate(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID', message: expect.stringContaining('later-a') }))
    expect(schemaOf(db)).toEqual(schema); expect(rows(db)).toEqual(stored)
  })
})

describe('the upgraded role model', () => {
  beforeEach(() => { buildStore(db, 47, 'final'); migrate(db) })

  test('a person\'s role and rule must match a real rule and its role', () => {
    expect(readPersonRole(db, 'sso')).toEqual({ roleId: 'reader', ruleId: 'z-first' })
    setPersonRole(db, 'admin', { roleId: 'writer', ruleId: null })
    expect(readPersonRole(db, 'admin')).toEqual({ roleId: 'writer', ruleId: null })
    expect(readPersonRole(db, 'sso-2')).toBeNull()
    expect(readPersonRole(db, 'missing')).toBeUndefined()
    for (const bad of [{ roleId: 'writer', ruleId: 'z-first' }, { roleId: 'missing', ruleId: null }, { roleId: 'reader', ruleId: 'missing' }]) expect(() => setPersonRole(db, 'sso-2', bad)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
    expect(() => db.exec("UPDATE users SET role_id = NULL WHERE id = 'sso'")).toThrow(/ROLE_RULE_MISMATCH/)
    expect(() => db.exec("UPDATE role_rules SET role_id = 'writer' WHERE id = 'z-first'")).toThrow(/ROLE_RULE_MISMATCH/)
    expect(() => db.exec("DELETE FROM role_rules WHERE id = 'z-first'")).toThrow(/FOREIGN KEY/)
    expect(() => setPersonRole(db, 'missing', null)).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    db.exec("UPDATE role_rules SET role_id = 'writer' WHERE id = 'b-third'")
  })

  test('new rules get the next position per provider, and levels reject values outside the model', () => {
    db.exec("INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('new-p2', 'p2', 'groups', 'z', 'reader'), ('new-p1', 'p1', 'groups', 'z', 'reader')")
    expect(db.prepare("SELECT id, position FROM role_rules WHERE id LIKE 'new-%' ORDER BY id").all()).toEqual([{ id: 'new-p1', position: 4 }, { id: 'new-p2', position: 2 }])
    expect(() => db.exec("UPDATE role_rules SET position = 1 WHERE id = 'new-p1'")).toThrow(/UNIQUE/)
    for (const bad of [
      "INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('reader', 'gitea-axi', 'all')",
      "INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('reader', 'ssh-axi', 'write')",
      "INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('reader', 'gitea-axi', 'lab', 'none')",
      "UPDATE invitations SET role_names = '\"Reader\"'",
    ]) expect(() => db.exec(bad), bad).toThrow(/CHECK/)
    expect(() => db.exec("INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('reader', 'falcon-axi', 'lab', 'read')")).toThrow(/INSTANCE_TOOL_MISMATCH/)
  })

  test('role access is stored and read back as one value per role, with every save kept as a version', () => {
    const access: RoleAccess = { tools: { 'gitea-axi': { laterLevel: 'read', rawApi: true, instances: { lab: 'read', prod: 'write' } } }, sshHosts: { host: { sudo: true } } }
    const first = replaceRoleAccess(db, 'writer', access, 'admin', 1000)
    expect(readRoleAccess(db, 'writer')).toEqual(access)
    expect(readRoleAccess(db, 'reader')).toEqual({ tools: {}, sshHosts: {} })
    const smaller: RoleAccess = { tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { prod: 'read' } } }, sshHosts: {} }
    expect(replaceRoleAccess(db, 'writer', smaller, null, 2000)).toBe(first + 1)
    expect(readRoleAccess(db, 'writer')).toEqual(smaller)
    expect(db.prepare("SELECT revision, actor, saved_at, access FROM role_access_versions WHERE role_id = 'writer' ORDER BY revision").all().map(v => ({ ...(v as object), access: JSON.parse((v as { access: string }).access) })))
      .toEqual([{ revision: first, actor: 'admin', saved_at: 1000, access }, { revision: first + 1, actor: null, saved_at: 2000, access: smaller }])
    for (const [bad, code] of [
      [{ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { prod: 'none' } } }, sshHosts: {} }, 'INVALID_INPUT'],
      [{ tools: { 'ssh-axi': { laterLevel: 'none', rawApi: false, instances: {} } }, sshHosts: {} }, 'INVALID_INPUT'],
      [{ tools: { 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { prod: 'read' } } }, sshHosts: {} }, 'INSTANCE_NOT_FOUND'],
      [{ tools: {}, sshHosts: { missing: { sudo: false } } }, 'NOT_FOUND'],
    ] as const) expect(() => replaceRoleAccess(db, 'writer', bad as RoleAccess, null, 3000)).toThrow(expect.objectContaining({ code }))
    expect(readRoleAccess(db, 'writer')).toEqual(smaller)
    expect(() => replaceRoleAccess(db, 'missing', smaller, null, 3000)).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    db.exec("DELETE FROM credentials WHERE id = 'prod'")
    expect(readRoleAccess(db, 'writer')).toEqual({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: {} } }, sshHosts: {} })
  })
})

describe('backups', () => {
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 5).toString('base64') })
  let directory: string
  beforeEach(() => { directory = mkdtempSync(join(tmpdir(), 'artium-access-final-')) })
  afterEach(() => { rmSync(directory, { recursive: true, force: true }) })
  /** A file store at version 47 in `model`, keyed to the test key. Its placeholder credentials are dropped, because a backup decrypts every credential. */
  const fileStoreAt47 = (name: string, model: string) => {
    const file = join(directory, name, 'artium.db'); mkdirSync(join(directory, name), { mode: 0o700 })
    const raw = new Database(file)
    try { raw.pragma('foreign_keys = ON'); buildStore(raw, 47, model); raw.exec('DELETE FROM credentials'); raw.prepare('INSERT INTO store_metadata (id, master_key_id) VALUES (1, ?)').run(provider.getKey().id) } finally { raw.close() }
    return file
  }

  test('a new store and a store upgraded from 47 end with the same definitions and both back up', async () => {
    const fresh = join(directory, 'fresh', 'artium.db'), upgraded = fileStoreAt47('upgraded', 'final')
    const a = openStore(fresh, provider), b = openStore(upgraded, provider)
    try { expect(schemaOf(b)).toEqual(schemaOf(a)) } finally { a.close(); b.close() }
    for (const file of [fresh, upgraded]) expect(await backupStore(file, `${file}.backup`, provider)).toEqual({ key_id: provider.getKey().id })
  })

  test('restoring a backup that has not finished the move is refused, and no store is published', () => {
    const backup = fileStoreAt47('backup', 'trial'), destination = join(directory, 'restored', 'artium.db')
    expect(() => restoreStore(backup, destination, provider)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID', next: expect.stringContaining('Start release 0.0.70') }))
    expect(existsSync(destination)).toBe(false)
  })
})
