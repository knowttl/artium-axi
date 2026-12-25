import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, expect, test } from 'vitest'

// Proposal sections 6.3 and 6.4: the structural check fails the build when a file outside its owners queries or writes the access tables, reads the tool's write switch and allow-list, or builds a form for the shared submit outside actionForm.
// Section 8, phase 4: it also fails when any file but the migrations names a table of the old access model.

const script = join(import.meta.dirname, '..', 'scripts', 'access-policy.ts')
const roots: string[] = []
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }) })
function run(root: string) { const r = spawnSync(process.execPath, [script, root], { encoding: 'utf8' }); return { status: r.status, output: r.stdout + r.stderr } }
function tree(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'artium-access-policy-')); roots.push(root)
  for (const [name, content] of Object.entries(files)) { mkdirSync(dirname(join(root, name)), { recursive: true }); writeFileSync(join(root, name), content) }
  return run(root)
}

test.each([
  ['an old table read', 'server/planted.ts', "stmt(db, 'SELECT role_id FROM user_roles WHERE user_id = ?')", "server/planted.ts: names the old access model's user_roles, which only the migrations may name"],
  ['an old table read by an access owner', 'server/policy/policy.ts', "stmt(db, 'SELECT 1 FROM role_tools rt JOIN role_tool_instances i ON i.role_id = rt.role_id')", "server/policy/policy.ts: names the old access model's role_tool_instances, role_tools, which only the migrations may name"],
  ['an old table write by the role store', 'server/store/role-access.ts', "stmt(db, 'INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES (?, ?, 1, 0)')", "server/store/role-access.ts: names the old access model's ssh_grants, which only the migrations may name"],
  ['an access model read outside the migrations', 'server/store/db.ts', "stmt(db, 'SELECT access_model FROM access_settings WHERE id = 1')", "server/store/db.ts: names the old access model's access_settings, which only the migrations may name"],
  ['an old invitation role read in a template', 'server/admin/invitations.ts', 'stmt(db, `SELECT role_id FROM invitation_roles WHERE invitation_id = ${id}`)', "server/admin/invitations.ts: names the old access model's invitation_roles, which only the migrations may name"],
  ['the old role view', 'server/admin/roles.ts', "stmt(db, 'SELECT name FROM legacy_roles WHERE id = ?')", "server/admin/roles.ts: names the old access model's legacy_roles, which only the migrations may name"],
  ['a shadow comparison record', 'server/planted.ts', "stmt(db, 'INSERT INTO access_mismatches (key) VALUES (?)')", "server/planted.ts: names the old access model's access_mismatches, which only the migrations may name"],
  ['a role level read', 'server/planted.ts', 'stmt(db, `SELECT level FROM role_instance_levels WHERE role_id = ${id}`)', 'server/planted.ts: queries role_instance_levels outside the access owners'],
  ['an instance lock write', 'server/planted.ts', "stmt(db, 'UPDATE credentials SET read_only = 0 WHERE id = ?')", 'server/planted.ts: writes read_only outside the access mutation contract'],
  ['a person role write', 'server/planted.ts', "stmt(db, 'UPDATE users SET role_id = ?, role_rule_id = NULL WHERE id = ?')", 'server/planted.ts: writes users.role_id, users.role_rule_id outside the access mutation contract'],
  ['a write by a file that may only read', 'server/policy/policy.ts', "stmt(db, \"UPDATE role_instance_levels SET level = 'write'\")", 'server/policy/policy.ts: writes role_instance_levels outside the access mutation contract'],
  ['a write switch read', 'server/planted.ts', "import { toolAllowsWrites } from '../shared/api.js'\nexport const open = toolAllowsWrites('gh-axi', {})", 'server/planted.ts: reads toolAllowsWrites outside the tool-limit wrapper'],
  ['an authorize step called outside the wrapper', 'server/planted.ts', 'adapter.authorizeOperation?.(command, settings)', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['a write switch read inside a template span', 'server/planted.ts', "export const note = `writes ${toolAllowsWrites('gh-axi', {}) ? 'on' : 'off'}`", 'server/planted.ts: reads toolAllowsWrites outside the tool-limit wrapper'],
  ['a person role write with a conflict clause', 'server/planted.ts', "stmt(db, 'UPDATE OR REPLACE users SET role_id = ? WHERE id = ?')", 'server/planted.ts: writes users.role_id outside the access mutation contract'],
  ['a person role write on a quoted table', 'server/planted.ts', 'stmt(db, \'UPDATE "users" SET role_rule_id = NULL\')', 'server/planted.ts: writes users.role_rule_id outside the access mutation contract'],
  ['an instance lock written by REPLACE', 'server/planted.ts', "stmt(db, 'REPLACE INTO credentials (id, read_only) VALUES (?, 1)')", 'server/planted.ts: writes read_only outside the access mutation contract'],
  ['a person role read', 'server/planted.ts', "stmt(db, 'SELECT role_id, role_rule_id FROM users WHERE id = ?')", 'server/planted.ts: queries users.role_id, users.role_rule_id outside the access owners'],
  ['a write switch read from native settings', 'server/planted.ts', 'export const open = JSON.parse(row.native_settings).writes?.allowWrites === true', 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['an allow-list read through a type assertion', 'server/planted.ts', 'export const listed = (s.writes as { operations?: string[] } | undefined)?.operations', 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['an allow-list read through a non-null assertion', 'server/planted.ts', 'export const listed = settings.writes!.operations', 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['a write switch destructured', 'server/planted.ts', 'const { allowWrites } = settings.writes\nexport const open = allowWrites', 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['an allow-list destructured from a nested pattern', 'server/planted.ts', 'const { writes: { operations } } = settings\nexport const listed = operations', 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['an allow-list destructured from the writes object', 'server/planted.ts', 'const { operations } = settings.writes\nexport const listed = operations', 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['an allow-list read by string keys through parentheses', 'server/planted.ts', "export const listed = (settings['writes'])['operations']", 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['a person role write with a schema prefix', 'server/planted.ts', "stmt(db, 'UPDATE main.users SET role_id = ?')", 'server/planted.ts: writes users.role_id outside the access mutation contract'],
  ['a stored settings read', 'server/planted.ts', "stmt(db, 'SELECT native_settings FROM tools WHERE name = ?')", 'server/planted.ts: queries a tool\'s stored settings outside toolSettings'],
  ['a Raw API mode read in a template', 'server/planted.ts', 'stmt(db, `SELECT raw_api_mode FROM tools WHERE name = ${tool}`)', 'server/planted.ts: queries a tool\'s stored settings outside toolSettings'],
  ['a Restrict commands read', 'server/planted.ts', "stmt(db, 'SELECT restrict_commands FROM tools')", 'server/planted.ts: queries a tool\'s stored settings outside toolSettings'],
  ['a stored settings call outside the migration', 'server/planted.ts', "import { storedToolSettings } from './policy/tool-settings.js'\nexport const s = storedToolSettings(db, 'gh-axi')", 'server/planted.ts: reads storedToolSettings or withStoredSettings, which skip "Restrict commands"'],
  ['a call run on the stored settings outside the listed checks', 'server/planted.ts', "import { withStoredSettings } from './policy/tool-settings.js'\nexport const s = withStoredSettings(db, 'gh-axi', () => adapter.prepare(call))", 'server/planted.ts: reads storedToolSettings or withStoredSettings, which skip "Restrict commands"'],
  ['a stored settings column read from a row fetched with SELECT *', 'server/planted.ts', "const row = stmt(db, 'SELECT * FROM tools WHERE name = ?').get(tool) as Row\nexport const s = JSON.parse(row.native_settings)", 'server/planted.ts: queries a tool\'s stored settings outside toolSettings'],
  ['a Restrict commands column destructured from a row', 'server/planted.ts', "const { restrict_commands: on } = stmt(db, 'SELECT * FROM tools').get() as Row\nexport const restricted = on", 'server/planted.ts: queries a tool\'s stored settings outside toolSettings'],
  ['a role table write with a quoted schema and a comment', 'server/planted.ts', 'stmt(db, \'DELETE FROM /* tidy */ "main"."role_instance_levels" WHERE role_id = ?\')', 'server/planted.ts: writes role_instance_levels outside the access mutation contract'],
  ['an authorize step called by its string key', 'server/planted.ts', "adapter['authorizeOperation'](command, settings)", 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an authorize step called through a non-null assertion', 'server/planted.ts', 'adapter.authorizeOperation!(command, settings)', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an authorize step destructured', 'server/planted.ts', 'const { authorizeOperation } = adapter\nauthorizeOperation(command, settings)', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an allow-list read from native settings', 'server/planted.ts', "export const listed = settings.writes['operations'].includes(command)", 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['an authorize step called through call', 'server/planted.ts', 'adapter.authorizeOperation.call(adapter, command, settings)', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an authorize step applied', 'server/planted.ts', 'adapter.authorizeOperation.apply(adapter, [command, settings])', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an authorize step bound', 'server/planted.ts', 'export const check = adapter.authorizeOperation.bind(adapter)', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an authorize step copied to a name', 'server/planted.ts', 'const check = adapter.authorizeOperation\ncheck(command, settings)', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an authorize step copied through a fallback', 'server/planted.ts', 'export const check = adapter.authorizeOperation || (() => undefined)', 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an authorize step called by a parenthesized key', 'server/planted.ts', "adapter[('authorizeOperation')](command, settings)", 'server/planted.ts: reads authorizeOperation outside the tool-limit wrapper'],
  ['an allow-list read by a key typed as const', 'server/planted.ts', "export const listed = settings.writes['operations' as const]", 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['an allow-list destructured by a computed string key', 'server/planted.ts', "const { ['allowWrites']: open } = settings.writes\nexport const on = open", 'server/planted.ts: reads native_settings allow-list outside the tool-limit wrapper'],
  ['a page that builds its own submitted form', 'views/planted.ts', 'export const form = html`<form data-api="" data-method="POST" action="/v1/admin/users">`', 'views/planted.ts: builds a data-api form outside actionForm, so an access change it posts could skip its preview'],
  ['a script that marks a form for the shared submit', 'client/planted.ts', "form.setAttribute('data-api', '')", 'client/planted.ts: builds a data-api form outside actionForm, so an access change it posts could skip its preview'],
  ['a script that marks a form through its dataset', 'client/planted.ts', "form.dataset.api = ''", 'client/planted.ts: builds a data-api form outside actionForm, so an access change it posts could skip its preview'],
  ['a script that marks a form through a dataset key', 'client/planted.ts', "(form as HTMLFormElement).dataset['api'] = ''", 'client/planted.ts: builds a data-api form outside actionForm, so an access change it posts could skip its preview'],
  ['a person role write after a line comment', 'server/planted.ts', "stmt(db, `UPDATE -- tidy\n users SET role_id = ?`)", 'server/planted.ts: writes users.role_id outside the access mutation contract'],
])('it fails on %s', (_label, file, source, failure) => {
  const r = tree({ [file]: source })
  expect(r.status).toBe(1)
  expect(r.output).toContain(failure)
})

const via = (...files: string[]) => `${files[0]}: loads the access policy through ${files.join(' -> ')}`
test.each([
  ['a direct import', { 'server/policy/call-settings.ts': "import { decideAccess } from './policy.js'\nvoid decideAccess" }, via('server/policy/call-settings.ts', 'server/policy/policy.ts')],
  ['type-only names in a runtime import', { 'server/policy/call-settings.ts': "import { type Gate } from './policy.js'" }, via('server/policy/call-settings.ts', 'server/policy/policy.ts')],
  ['type-only names in a runtime re-export', { 'server/store/db.ts': "export { type Gate } from '../policy/policy.js'" }, via('server/store/db.ts', 'server/policy/policy.ts')],
  ['an import through other modules, one of them a page', { 'server/store/db.ts': "import '../policy/tool-settings.js'", 'server/policy/tool-settings.ts': "import '../admin/page.js'", 'server/admin/page.tsx': "import '../policy/policy.js'" }, via('server/store/db.ts', 'server/policy/tool-settings.ts', 'server/admin/page.tsx', 'server/policy/policy.ts')],
])('it fails when the store loads the access policy by %s', (_label, files, failure) => {
  const r = tree(files)
  expect(r.status).toBe(1)
  expect(r.output).toContain(failure)
})

test.each([
  ['a type-only import', "import type { Gate } from '../policy/policy.js'"],
  ['a type-only re-export', "export type { Gate } from '../policy/policy.js'"],
])('it passes when the store takes %s from the access policy', (_label, source) => {
  expect(tree({ 'server/store/db.ts': source })).toMatchObject({ status: 0 })
})

test.each([
  ['an owner reading the tables', 'server/policy/policy.ts', "stmt(db, 'SELECT level FROM role_instance_levels')"],
  ['a contract owner writing them', 'server/store/role-access.ts', "stmt(db, 'DELETE FROM role_instance_levels WHERE role_id = ?')"],
  ['an adapter reading its write switch', 'server/adapters/planted.ts', "import { toolAllowsWrites } from '../../shared/api.js'\nexport const open = toolAllowsWrites('gh-axi', {})"],
  ["the delegations table's own read_only column", 'server/planted.ts', "stmt(db, 'SELECT read_only FROM delegations WHERE id = ?')"],
  ["another table's own role_id", 'server/planted.ts', "stmt(db, 'SELECT role_id FROM role_rules WHERE id = ?')"],
  ['the migrations that made and dropped the old tables', 'server/store/schema.ts', "export const SQL = 'DROP TABLE role_tools; DROP TABLE user_roles; DROP TABLE access_settings;'"],
  ['a word that only contains an old table name', 'server/planted.ts', "stmt(db, 'SELECT user_roles_count FROM stats')"],
  ['operations that are not the write allow-list', 'server/planted.ts', 'export const names = catalogue.operations.map(o => o.name)'],
  ['operations destructured from something other than writes', 'server/planted.ts', 'const { operations } = catalogue\nexport const names = operations'],
  ['a check that an adapter has an authorize step, without calling it', 'server/planted.ts', 'export const gated = Boolean(adapter.authorizeOperation)'],
  ['a variable named like the write switch used as a key', 'server/planted.ts', 'const allowWrites = key\nexport const value = row[allowWrites]'],
  ['a variable named like the allow-list used as a key', 'server/planted.ts', 'const operations = key\nexport const value = settings.writes[operations]'],
  ['a guard that an adapter has an authorize step', 'server/planted.ts', 'if (adapter.authorizeOperation && !(adapter.authorizeOperation as unknown)) run()\nexport const gated = adapter.authorizeOperation ? 1 : 0'],
  ['actionForm marking its form', 'views/ui.ts', 'export const form = html`<form data-api="" action="/v1/admin/users">`'],
  ['an unrelated data attribute', 'views/planted.ts', 'export const form = html`<div data-api-version="1">`'],
  ['an unrelated dataset key', 'client/planted.ts', "form.dataset.apiVersion = '1'\nexport const api = settings.api"],
  ['a settings column named as a key of a value being built', 'server/planted.ts', "export const hashed = JSON.stringify({ revision: 1, native_settings: applied.nativeText })"],
  ['a test file', 'server/planted.test.ts', "stmt(db, 'INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)')"],
])('it passes on %s', (_label, file, source) => {
  expect(tree({ [file]: source })).toMatchObject({ status: 0 })
})
