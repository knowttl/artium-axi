import Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { issueTestAccessToken } from '../../../test/fixtures/tokens.js'
import { migrate } from '../store/db.js'
import { checkShodanQueryCredits, shodanBinding, shodanExportBinding, shodanOwner, shodanScanBinding, shodanWriteBinding } from './shodan-stream.js'

let db: Database.Database
const credential = { id: 'synthetic-credential', tool: 'shodan-axi' as const, revision: 1 }
const settings = { allowedOperations: { streams: ['OP-046'] }, sessions: { perUser: 2, perCredential: 3, total: 4,
  sessionEvents: 10, totalEvents: 20, sessionBytes: 1024, totalBytes: 2048, retentionSeconds: 60, leaseSeconds: 900 } }
let owner: ReturnType<typeof shodanOwner>

beforeEach(() => {
  db = new Database(':memory:')
  db.pragma('foreign_keys = ON')
  migrate(db)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash, must_change)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic', 'CANARY-hash', 0);
    INSERT INTO tools (name, enabled, pinned_version) VALUES ('shodan-axi', 1, '0.10.0');
    INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic');
    UPDATE users SET role_id = 'synthetic-role';
    INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('synthetic-role', 'shodan-axi', 'write');
    INSERT INTO credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag)
      VALUES ('synthetic-credential', 'shodan-axi', 1, 'synthetic', zeroblob(12), x'00', zeroblob(16));
    INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('synthetic-role', 'shodan-axi', 'synthetic-credential', 'write');`)
  db.prepare("UPDATE tools SET native_settings=? WHERE name='shodan-axi'").run(JSON.stringify(settings))
  const token = issueTestAccessToken(db, 'synthetic-user')
  owner = shodanOwner(db, { headers: { authorization: `Bearer ${token}` } })
})
afterEach(() => { db.close() })

test('session binding requires the operation on the tool-wide list', () => {
  expect(shodanBinding(db, owner, credential, 'OP-046').settings).toEqual(settings.sessions)
  expect(() => shodanBinding(db, owner, credential, 'OP-047')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test.each([
  ["UPDATE credentials SET revision=revision+1 WHERE tool='shodan-axi'", 'REVISION_CONFLICT'],
  ["UPDATE session_families SET revoked_at=1", 'TOKEN_INVALID'],
  ["DELETE FROM role_instance_levels WHERE tool='shodan-axi'", 'TOOL_NOT_GRANTED'],
])('session binding rechecks current access after %s', (change, code) => {
  db.exec(change)
  expect(() => shodanBinding(db, owner, credential, 'OP-046')).toThrow(expect.objectContaining({ code }))
})

test('policy changes alter the session binding', () => {
  const prior = shodanBinding(db, owner, credential, 'OP-046').hash
  db.prepare("UPDATE tools SET native_settings=? WHERE name='shodan-axi'")
    .run(JSON.stringify({ ...settings, sessions: { ...settings.sessions, sessionEvents: 9 } }))
  expect(shodanBinding(db, owner, credential, 'OP-046').hash).not.toBe(prior)
})

test('a binding names its instance and ignores changes to another instance', () => {
  db.exec(`INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag)
    VALUES ('other-credential', 'shodan-axi', 'other', 1, 'synthetic', zeroblob(12), x'00', zeroblob(16));
    INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('synthetic-role', 'shodan-axi', 'other-credential', 'write')`)
  const other = { ...credential, id: 'other-credential' }
  const prior = shodanBinding(db, owner, credential, 'OP-046')
  expect(prior.instance).toBe('default')
  expect(shodanBinding(db, owner, other, 'OP-046').instance).toBe('other')
  db.exec("UPDATE credentials SET revision=revision+1 WHERE id='other-credential'")
  db.exec("UPDATE tools SET revision=revision+1 WHERE name='shodan-axi'")
  expect(shodanBinding(db, owner, credential, 'OP-046').hash).toBe(prior.hash)
  expect(() => shodanBinding(db, owner, other, 'OP-046')).toThrow(expect.objectContaining({ code: 'REVISION_CONFLICT' }))
  db.exec("DELETE FROM credentials WHERE id='other-credential'")
  expect(shodanBinding(db, owner, credential, 'OP-046').hash).toBe(prior.hash)
})

test('session and scan bindings reject a revoked instance grant', () => {
  shodanBinding(db, owner, credential, 'OP-046')
  db.exec("INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES ('kept', 'shodan-axi', 'kept', 1, 'synthetic', zeroblob(12), x'00', zeroblob(16))")
  db.exec("UPDATE role_instance_levels SET credential_id='kept' WHERE credential_id='synthetic-credential'")
  expect(() => shodanBinding(db, owner, credential, 'OP-046')).toThrow(expect.objectContaining({ code: 'INSTANCE_NOT_FOUND' }))
  expect(() => shodanScanBinding(db, owner, credential, [])).toThrow(expect.objectContaining({ code: 'INSTANCE_NOT_FOUND' }))
})

const confirmedSettings = { allowedOperations: { writes: ['OP-013', 'OP-027'], exports: ['CLI-005'] }, writes: { maxQueryCredits: 10, maxRequests: 20 },
  exports: { maxQueryCredits: 10, maxRequests: 20, maxRecords: 1000, maxBytes: 1024, retentionSeconds: 60 } }

function configure(value: object) {
  db.prepare("UPDATE tools SET native_settings=? WHERE name='shodan-axi'").run(JSON.stringify(value))
}

test('write and export bindings return the administrator ceilings for granted operations', () => {
  configure(confirmedSettings)
  expect(shodanWriteBinding(db, owner, credential, ['OP-013', 'OP-027']).settings).toEqual(confirmedSettings.writes)
  expect(shodanExportBinding(db, owner, credential, 'CLI-005').settings).toEqual(confirmedSettings.exports)
})

test.each([
  ['a write operation not on the list', () => shodanWriteBinding(db, owner, credential, ['OP-013', 'OP-037'])],
  ['an export command not on the list', () => shodanExportBinding(db, owner, credential, 'CLI-020')],
  ['a listed write used for an export', () => shodanExportBinding(db, owner, credential, 'OP-013')],
])('%s is refused', (_name, call) => {
  configure(confirmedSettings)
  expect(call).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test('with Restrict commands off, every confirmed write runs except those that set a notifier\'s secrets', () => {
  configure({ writes: confirmedSettings.writes }); db.exec("UPDATE tools SET restrict_commands=0 WHERE name='shodan-axi'")
  const answer = (codes: string[]) => { try { shodanWriteBinding(db, owner, credential, codes); return 'allowed' } catch (e) { return (e as { code: string }).code } }
  const ordinary = [['OP-013'], ['OP-015'], ['OP-016'], ['OP-019'], ['OP-020'], ['OP-021'], ['OP-022'], ['OP-023'], ['OP-024'], ['OP-028'], ['OP-037'], ['OP-038'], ['OP-070'], ['OP-040', 'OP-013', 'OP-019']]
  expect(ordinary.filter(codes => answer(codes) !== 'allowed')).toEqual([])
  expect([answer(['OP-027']), answer(['OP-030'])]).toEqual(['FLAG_BLOCKED', 'FLAG_BLOCKED'])
})

test('write and export bindings are refused without their settings block', () => {
  configure({ allowedOperations: confirmedSettings.allowedOperations, writes: confirmedSettings.writes })
  expect(() => shodanExportBinding(db, owner, credential, 'CLI-005')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
  configure({ allowedOperations: confirmedSettings.allowedOperations, exports: confirmedSettings.exports })
  expect(() => shodanWriteBinding(db, owner, credential, ['OP-013'])).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test('write and export bindings refuse a read-only instance even when granted', () => {
  configure(confirmedSettings)
  db.exec("UPDATE credentials SET read_only=1 WHERE tool='shodan-axi'")
  expect(() => shodanWriteBinding(db, owner, credential, ['OP-013'])).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
  expect(() => shodanExportBinding(db, owner, credential, 'CLI-005')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test.each([
  ['a budget at the ceiling', ['search', 'port:443', '--query-credit-budget', '2'], undefined],
  ['an inline budget at the ceiling', ['domain', 'example.test', '--query-credit-budget=2'], undefined],
  ['a call without a budget', ['info'], undefined],
  ['a budget above the ceiling', ['search', 'port:443', '--query-credit-budget', '3'], 'INVALID_INPUT'],
  ['an inline budget above the ceiling', ['domain', 'example.test', '--query-credit-budget=3'], 'INVALID_INPUT'],
  ['a non-numeric budget', ['search', 'port:443', '--query-credit-budget', 'many'], 'INVALID_INPUT'],
])('query credit ceiling: %s', (_name, args, code) => {
  configure({ queries: { maxQueryCredits: 2 } })
  if (code) expect(() => checkShodanQueryCredits(db, args)).toThrow(expect.objectContaining({ code }))
  else expect(() => checkShodanQueryCredits(db, args)).not.toThrow()
})

test('query credits are unbounded without a queries setting', () => {
  configure(confirmedSettings)
  expect(() => checkShodanQueryCredits(db, ['search', 'port:443', '--query-credit-budget', '1000'])).not.toThrow()
})

test('write and export policy changes alter their binding hashes', () => {
  configure(confirmedSettings)
  const writes = shodanWriteBinding(db, owner, credential, ['OP-013']).hash, exports = shodanExportBinding(db, owner, credential, 'CLI-005').hash
  configure({ ...confirmedSettings, writes: { ...confirmedSettings.writes, maxRequests: 19 } })
  expect(shodanWriteBinding(db, owner, credential, ['OP-013']).hash).not.toBe(writes)
  configure({ ...confirmedSettings, exports: { ...confirmedSettings.exports, maxBytes: 2048 } })
  expect(shodanExportBinding(db, owner, credential, 'CLI-005').hash).not.toBe(exports)
})
