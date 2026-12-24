import Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { toolSchema } from '../../shared/api.js'
import { instanceGranted, rawApiGranted } from '../policy/policy.js'
import { migrate, validateSchema } from './db.js'
import { accessBackupDirectory, accessModel, readAccessSettings, readPersonRole, readRoleAccess, replaceRoleAccess, setPersonRole, type RoleAccess } from './role-access.js'
import { recordAccessMismatch, readAccessMismatches } from './access-mismatches.js'
import { ACCESS_MIGRATION_SQL, ACCESS_MISMATCHES_SQL, ACCESS_MODEL_SQL, BASELINE_SCHEMA } from './schema.js'

const oldTables = ['users', 'roles', 'role_rules', 'user_roles', 'role_tools', 'role_tool_instances', 'invitations', 'invitation_roles', 'identities', 'credentials', 'ssh_hosts', 'ssh_grants', 'tools', 'delegation_settings']
const newColumns: Record<string, string[]> = { users: ['role_id', 'role_rule_id'], roles: ['description', 'needs_review'], role_rules: ['position'], invitations: ['role_id', 'role_names'], tools: ['restrict_commands'] }

let db: Database.Database
beforeEach(() => {
  db = new Database(':memory:'); db.pragma('foreign_keys = ON')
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
    INSERT INTO user_roles (user_id, role_id, origin) VALUES ('sso', 'reader', 'z-first');
    INSERT INTO credentials (id, tool, name, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES ('lab', 'gitea-axi', 'lab', 1, 1, 'k', zeroblob(12), x'00', zeroblob(16)), ('prod', 'gitea-axi', 'prod', 0, 1, 'k', zeroblob(12), x'00', zeroblob(16));
    INSERT INTO role_tools (role_id, tool, raw_api, all_instances) VALUES ('reader', 'gitea-axi', 0, 1), ('writer', 'gitea-axi', 1, 0);
    INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES ('writer', 'gitea-axi', 'prod');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses) VALUES ('host', '192.0.2.10', 22, '[]', '[]');
    INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('local', 'host', 1, 1);
    INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, created_at, created_by, expires_at) VALUES ('invite', 'CANARY-hash', 'p1', 'new', 'New', 1, 'admin', 2);
    INSERT INTO invitation_roles VALUES ('invite', 'reader'), ('invite', 'writer');`)
})
afterEach(() => { db.close() })

const snapshot = () => Object.fromEntries(oldTables.map(t => [t, db.prepare(`SELECT * FROM ${t} ORDER BY rowid`).all().map(row => Object.fromEntries(Object.entries(row as object).filter(([k]) => !newColumns[t]?.includes(k))))]))
const oldAnswers = () => ['admin', 'local', 'sso', 'sso-2'].flatMap(u => ['lab', 'prod'].map(c => [instanceGranted(db, u, 'gitea-axi', c), rawApiGranted(db, u, 'gitea-axi', c)]))

test('upgrading a database with data adds the access model without changing old rows or old answers', () => {
  const before = snapshot(), answers = oldAnswers()
  expect(migrate(db)).toEqual([43, 44, 45, 46, 47])
  expect(snapshot()).toEqual(before)
  expect(oldAnswers()).toEqual(answers)
  expect(db.prepare('SELECT id, role_id, role_rule_id FROM users ORDER BY id').all()).toEqual(['admin', 'local', 'sso', 'sso-2'].map(id => ({ id, role_id: null, role_rule_id: null })))
  expect(db.prepare('SELECT id, description, needs_review FROM roles ORDER BY id').all()).toEqual([{ id: 'reader', description: '', needs_review: 0 }, { id: 'writer', description: '', needs_review: 0 }])
  expect(db.prepare('SELECT role_id, role_names FROM invitations').all()).toEqual([{ role_id: null, role_names: null }])
  expect(db.prepare('SELECT provider_id, id, position FROM role_rules ORDER BY provider_id, position').all()).toEqual([
    { provider_id: 'p1', id: 'z-first', position: 1 }, { provider_id: 'p1', id: 'm-second', position: 2 }, { provider_id: 'p1', id: 'b-third', position: 3 }, { provider_id: 'p2', id: 'a-second', position: 1 }])
  for (const t of ['role_tool_access', 'role_instance_levels', 'role_ssh_hosts', 'role_access_versions', 'generated_role_sources']) expect(db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get()).toEqual({ n: 0 })
  expect(readAccessSettings(db)).toEqual({ accessModel: 'shadow', backupDirectory: null, revision: 1 })
  expect(() => validateSchema(db)).not.toThrow()
  expect(migrate(db)).toEqual([])
})

test('an upgraded database has exactly the schema of a new one', () => {
  migrate(db)
  const fresh = new Database(':memory:')
  try {
    migrate(fresh)
    const schema = (d: Database.Database) => d.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").all()
    expect(schema(db)).toEqual(schema(fresh))
    expect(fresh.prepare('SELECT version FROM migrations ORDER BY version').all().at(-1)).toEqual({ version: 47 })
  } finally { fresh.close() }
})

const schemaOf = (d: Database.Database) => d.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").all()
const upTo = (version: 42 | 43 | 44 | 45) => (([[43, ACCESS_MODEL_SQL], [44, ACCESS_MIGRATION_SQL], [45, ACCESS_MISMATCHES_SQL]] as const)).filter(([v]) => v <= version).forEach(([v, sql]) => { db.exec(sql); db.prepare('INSERT INTO migrations (version) VALUES (?)').run(v) })
test.each([[42, [43, 44, 45, 46, 47]], [43, [44, 45, 46, 47]], [44, [45, 46, 47]], [45, [46, 47]]] as const)('a valid store at version %i upgrades through the remaining access migrations to the schema of a new one', (version, remaining) => {
  upTo(version)
  expect(() => validateSchema(db)).not.toThrow()
  expect(migrate(db)).toEqual(remaining)
  expect(() => validateSchema(db)).not.toThrow()
  const fresh = new Database(':memory:')
  try { migrate(fresh); expect(schemaOf(db)).toEqual(schemaOf(fresh)) } finally { fresh.close() }
  expect(migrate(db)).toEqual([])
})

test('schema validation compares a store at version 44 with the 44 schema', () => {
  upTo(44); db.exec('DROP VIEW legacy_roles')
  expect(() => validateSchema(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID' }))
})

test('schema validation refuses a store that skipped version 44', () => {
  upTo(43); db.exec(ACCESS_MISMATCHES_SQL); db.exec('INSERT INTO migrations (version) VALUES (45)')
  expect(() => validateSchema(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID' }))
})

test('a database already at version 43 upgrades to the mismatch table and keeps its access model rows', () => {
  db.exec(ACCESS_MODEL_SQL); db.exec('INSERT INTO migrations (version) VALUES (43)')
  db.prepare("UPDATE access_settings SET access_model = 'trial'").run(); setPersonRole(db, 'local', { roleId: 'writer', ruleId: null })
  expect(() => validateSchema(db)).not.toThrow()
  expect(() => db.prepare('SELECT 1 FROM access_mismatches').get()).toThrow(/no such table/)
  expect(migrate(db)).toEqual([44, 45, 46, 47])
  expect(() => validateSchema(db)).not.toThrow()
  expect(accessModel(db)).toBe('trial'); expect(readPersonRole(db, 'local')).toMatchObject({ roleId: 'writer' })
  recordAccessMismatch(db, { userId: 'local', tool: 'gitea-axi', targetId: 'lab', kind: 'instance', oldAnswer: 'allowed', newAnswer: 'denied' }, 5)
  expect(readAccessMismatches(db)).toMatchObject([{ userId: 'local', targetId: 'lab', count: 1, firstSeenAt: 5 }])
  expect(migrate(db)).toEqual([])
})

test('the upgrade refuses a database where a person has two linked identities, and changes nothing', () => {
  db.exec("INSERT INTO identities (id, user_id, provider_id, issuer, subject, created_at) VALUES ('i3', 'sso', 'p2', 'https://two.example', 's3', 1)")
  const before = snapshot()
  expect(() => migrate(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID', message: expect.stringContaining('two linked SSO identities') }))
  expect(snapshot()).toEqual(before)
  expect(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'role_tool_access'").get()).toBeUndefined()
  expect(db.prepare('SELECT MAX(version) AS v FROM migrations').get()).toEqual({ v: 42 })
})

test('a person\'s role and rule must match a real rule and its role', () => {
  migrate(db)
  setPersonRole(db, 'sso', { roleId: 'reader', ruleId: 'z-first' })
  expect(readPersonRole(db, 'sso')).toEqual({ roleId: 'reader', ruleId: 'z-first' })
  setPersonRole(db, 'local', { roleId: 'writer', ruleId: null })
  expect(readPersonRole(db, 'local')).toEqual({ roleId: 'writer', ruleId: null })
  expect(readPersonRole(db, 'admin')).toBeNull()
  expect(readPersonRole(db, 'missing')).toBeUndefined()
  for (const bad of [{ roleId: 'writer', ruleId: 'z-first' }, { roleId: 'missing', ruleId: null }, { roleId: 'reader', ruleId: 'missing' }]) expect(() => setPersonRole(db, 'sso-2', bad)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  expect(() => db.exec("UPDATE users SET role_id = NULL WHERE id = 'sso'")).toThrow(/ROLE_RULE_MISMATCH/)
  db.exec("UPDATE access_settings SET access_model = 'trial'")
  expect(() => db.exec("UPDATE role_rules SET role_id = 'writer' WHERE id = 'z-first'")).toThrow(/ROLE_RULE_MISMATCH/)
  expect(() => db.exec("DELETE FROM role_rules WHERE id = 'z-first'")).toThrow(/FOREIGN KEY/)
  db.exec("UPDATE access_settings SET access_model = 'shadow'")
  expect(() => setPersonRole(db, 'missing', null)).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
  db.exec("UPDATE role_rules SET role_id = 'writer' WHERE id = 'b-third'")
})

test('new rules get the next position per provider, and settings and levels reject values outside the model', () => {
  migrate(db)
  db.exec("INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('new-p2', 'p2', 'groups', 'z', 'reader'), ('new-p1', 'p1', 'groups', 'z', 'reader')")
  expect(db.prepare("SELECT id, position FROM role_rules WHERE id LIKE 'new-%' ORDER BY id").all()).toEqual([{ id: 'new-p1', position: 4 }, { id: 'new-p2', position: 2 }])
  expect(() => db.exec("UPDATE role_rules SET position = 1 WHERE id = 'new-p1'")).toThrow(/UNIQUE/)
  expect(() => db.exec("INSERT INTO role_rules (id, provider_id, claim, value, role_id, position) VALUES ('taken', 'p2', 'groups', 'y', 'reader', 2)")).toThrow(/UNIQUE/)
  for (const bad of [
    "UPDATE access_settings SET access_model = 'paused'",
    "UPDATE access_settings SET backup_directory = 'relative/path'",
    "INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('reader', 'gitea-axi', 'all')",
    "INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('reader', 'ssh-axi', 'write')",
    "INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('reader', 'gitea-axi', 'lab', 'none')",
    "UPDATE invitations SET role_names = '\"Reader\"'",
  ]) expect(() => db.exec(bad), bad).toThrow(/CHECK/)
  expect(() => db.exec("INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('reader', 'falcon-axi', 'lab', 'read')")).toThrow(/INSTANCE_TOOL_MISMATCH/)
  db.exec(`UPDATE access_settings SET access_model = 'trial-paused', backup_directory = '/backups'; UPDATE invitations SET role_id = 'reader', role_names = '["Reader","Writer"]'`)
  expect([accessModel(db), accessBackupDirectory(db)]).toEqual(['trial-paused', '/backups'])
})

test('role access is stored and read back as one value per role, with every save kept as a version', () => {
  migrate(db)
  const access: RoleAccess = { tools: { 'gitea-axi': { laterLevel: 'read', rawApi: true, instances: { lab: 'read', prod: 'write' } } }, sshHosts: { host: { sudo: true } } }
  expect(replaceRoleAccess(db, 'writer', access, 'admin', 1000)).toBe(1)
  expect(readRoleAccess(db, 'writer')).toEqual(access)
  expect(readRoleAccess(db, 'reader')).toEqual({ tools: {}, sshHosts: {} })
  const smaller: RoleAccess = { tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { prod: 'read' } } }, sshHosts: {} }
  expect(replaceRoleAccess(db, 'writer', smaller, null, 2000)).toBe(2)
  expect(readRoleAccess(db, 'writer')).toEqual(smaller)
  expect(db.prepare("SELECT revision, actor, saved_at, access FROM role_access_versions WHERE role_id = 'writer' ORDER BY revision").all().map(v => ({ ...(v as object), access: JSON.parse((v as { access: string }).access) })))
    .toEqual([{ revision: 1, actor: 'admin', saved_at: 1000, access }, { revision: 2, actor: null, saved_at: 2000, access: smaller }])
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
