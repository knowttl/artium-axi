import Database from 'better-sqlite3'
import { afterEach, beforeAll, beforeEach, expect, test } from 'vitest'
import { accessMigrationAdapters, oldRecords } from '../../../test/fixtures/access-migration.js'
import { toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { writePolicies } from '../admin/tools.js'
import type { Adapter } from '../adapters/types.js'
import { delegatedDiscovery } from '../auth/delegations.js'
import { checkRawApiCall, checkToolPolicy, effectiveAccess, instanceGranted, rawApiGranted, roleWriteGranted } from '../policy/policy.js'
import { toolLimits } from '../policy/tool-limits.js'
import { migrate, validateSchema, type ToolName } from './db.js'
import { accessModels, type InstanceTool } from './role-access.js'
import { ACCESS_MIGRATION_SQL, ACCESS_MISMATCHES_SQL, ACCESS_MODEL_SQL, ACCESS_RESTORE_REVIEW_SQL, BASELINE_SCHEMA, COMMAND_RESTRICTIONS_VERSION } from './schema.js'

let adapters: Adapter<unknown>[], db: Database.Database
beforeAll(async () => { adapters = await accessMigrationAdapters() })
afterEach(() => db.close())

/** A store at the last version before "Restrict commands", with every tool enabled. */
function storeAtVersion46() {
  const d = new Database(':memory:'); d.pragma('foreign_keys = ON')
  d.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)'); d.exec(BASELINE_SCHEMA)
  for (const [version, sql] of [[43, ACCESS_MODEL_SQL], [44, ACCESS_MIGRATION_SQL], [45, ACCESS_MISMATCHES_SQL], [46, ACCESS_RESTORE_REVIEW_SQL]] as const) { d.exec(sql); d.prepare('INSERT INTO migrations (version) VALUES (?)').run(version) }
  for (const tool of toolSchema.options) d.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES (?, 1, 'v')").run(tool)
  d.exec("INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('admin', 'admin', 'Admin', 'h', 1, 0); INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test')")
  return d
}

const roles = ['reader', 'writer', 'mixed', 'raw-reader'] as const
const people = [...roles.map(r => `has-${r}`), 'no-role', 'disabled-writer'] as const
/**
 * A generated matrix of every instance tool, each with an unlocked, a locked and a turned-off instance, and settings that differ by tool:
 * writes off, one allowed operation or every allowed operation, each Raw API mode, with and without routes, and the tool itself on or off.
 * Roles are given in both models: Read only, Read/write with Raw API, Read/write on one instance and Read on the others, and Read with Raw API.
 */
function seedMatrix(d: Database.Database) {
  const seed = oldRecords(d), run = (sql: string, ...args: unknown[]) => d.prepare(sql).run(...args)
  for (const p of people) seed.person(p, { disabled: p === 'disabled-writer' })
  for (const r of roles) seed.role(r)
  const tools = adapters.map(a => a.name).filter((t): t is InstanceTool => t !== 'ssh-axi')
  tools.forEach((tool, i) => {
    const ids = { open: `${tool}-open`, locked: `${tool}-locked`, off: `${tool}-off` }
    seed.instance(ids.open, tool); seed.instance(ids.locked, tool, { locked: true }); seed.instance(ids.off, tool, { enabled: false })
    const policy = writePolicies[tool as keyof typeof writePolicies] as typeof writePolicies['gitea-axi'] | undefined, state = policy?.read({}), ops = state?.supportedOperations
    if (policy && state?.capable && i % 3 !== 0) seed.settings(tool, policy.update({}, { enabled: true, operations: ops ? (i % 3 === 1 ? ops.slice(0, 1) : ops.slice(0, 64)) : undefined, expectedRevision: 1 }))
    seed.rawApi(tool, (['off', 'read', 'read-writes'] as const)[i % 3]!, i % 2 ? { get: ['x/*'], write: ['POST x/*'] } : undefined)
    if (i % 7 === 6) seed.toolOff(tool)
    seed.roleTool('reader', tool); seed.roleTool('writer', tool, { rawApi: true, writes: true }); seed.roleTool('mixed', tool, { instances: [ids.open], writes: true }); seed.roleTool('raw-reader', tool, { rawApi: true })
    for (const [role, level, raw] of [['reader', 'read', 0], ['writer', 'write', 1], ['raw-reader', 'read', 1], ['mixed', 'read', 0]] as const) {
      run('INSERT INTO role_tool_access (role_id, tool, later_level, raw_api) VALUES (?, ?, ?, ?)', role, tool, level, raw)
      for (const id of Object.values(ids)) run('INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES (?, ?, ?, ?)', role, tool, id, role === 'mixed' && id === ids.open ? 'write' : level)
    }
  })
  for (const r of roles) { seed.hold(`has-${r}`, r); run('UPDATE users SET role_id = ? WHERE id = ?', r, `has-${r}`) }
  seed.hold('disabled-writer', 'writer'); run("UPDATE users SET role_id = 'writer' WHERE id = 'disabled-writer'")
  return tools
}

const outcome = (fn: () => unknown) => { try { const v = fn(); return v === undefined ? 'allowed' : v } catch (e) { return `denied:${e instanceof ArtiumError ? e.code : String(e)}` } }
const settingsOf = (d: Database.Database, tool: ToolName) => JSON.parse((d.prepare('SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings) as Record<string, unknown>
const commandSample = (tool: ToolName) => (toolManifests[tool] as { commands: { command: string }[] }).commands.map(c => c.command).filter((_, i, all) => all.length <= 60 || i % Math.ceil(all.length / 60) === 0)

/** Every access answer the matrix covers: per person and instance, per tool and command, and per delegated token, in each access model. */
function accessMatrix(d: Database.Database, tools: readonly InstanceTool[]) {
  const answers: Record<string, unknown> = {}, adapterOf = new Map(adapters.map(a => [a.name, a]))
  for (const tool of tools) {
    const adapter = adapterOf.get(tool)!, settings = settingsOf(d, tool)
    for (const command of commandSample(tool)) answers[`${tool} ${command}`] = outcome(() => { const l = toolLimits(adapter, command.split(' '), undefined, settings); return { change: l.change, refusal: l.refusal instanceof ArtiumError ? l.refusal.code : l.refusal === undefined ? null : 'other', dependsOn: l.dependsOn ?? null } })
  }
  for (const model of accessModels) {
    d.prepare('UPDATE access_settings SET access_model = ?').run(model)
    for (const tool of tools) {
      const adapter = adapterOf.get(tool)!
      for (const person of people) {
        answers[`${model} ${person} ${tool}`] = outcome(() => checkToolPolicy(d, person, tool))
        for (const id of [`${tool}-open`, `${tool}-locked`, `${tool}-off`]) answers[`${model} ${person} ${id}`] = {
          effective: effectiveAccess(d, person, tool, id), instance: outcome(() => instanceGranted(d, person, tool, id)), rawApi: outcome(() => rawApiGranted(d, person, tool, id)), roleWrite: outcome(() => roleWriteGranted(d, person, tool, id)),
          policy: outcome(() => checkToolPolicy(d, person, tool, id)),
          rawRead: outcome(() => checkRawApiCall(d, person, adapter, 'read', false, id, 'defer-route')), rawWrite: outcome(() => checkRawApiCall(d, person, adapter, 'write', false, id, { method: 'POST', path: 'x/y', query: [], bodySha256: '', bodyBytes: 0 })),
        }
      }
    }
    // Delegated discovery answers from the old model in shadow and trial-paused and from the role model in trial and final, so one model of each is enough.
    if (model === 'shadow' || model === 'final') for (const person of people) for (const readOnly of [true, false]) {
      const scopeJson = JSON.stringify({ tools: tools.map(tool => ({ tool })) })
      answers[`${model} ${person} token ${readOnly ? 'read' : 'write'}`] = outcome(() => delegatedDiscovery(d, person, { scopeJson, readOnly }, adapters))
    }
  }
  d.prepare("UPDATE access_settings SET access_model = 'shadow'").run()
  return answers
}
const tablesOf = (d: Database.Database) => (d.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('migrations', 'access_mismatches') ORDER BY name").all() as { name: string }[]).map(r => r.name)
const rows = (d: Database.Database) => Object.fromEntries(tablesOf(d).map(t => [t, d.prepare(`SELECT * FROM "${t}" ORDER BY rowid`).all().map(r => { const { restrict_commands: _, ...rest } = r as Record<string, unknown>; return rest })]))

beforeEach(() => { db = storeAtVersion46() })

test('the migration turns "Restrict commands" on for every existing tool and changes no access answer, gaining or losing nothing', () => {
  const tools = seedMatrix(db), before = accessMatrix(db, tools), stored = rows(db)
  const levels = new Set(Object.values(before).flatMap(v => { const e = (v as { effective?: { level: string; rawApi: { level: string } } }).effective; return e ? [`${e.level}/${e.rawApi.level}`] : [] }))
  expect(Object.keys(before).length).toBeGreaterThan(2000)
  expect(levels).toEqual(new Set(['none/none', 'read/none', 'read/read', 'write/none', 'write/read', 'write/write']))
  expect(migrate(db)).toEqual([COMMAND_RESTRICTIONS_VERSION])
  expect(db.prepare('SELECT name, restrict_commands FROM tools ORDER BY name').all()).toEqual([...toolSchema.options].sort().map(name => ({ name, restrict_commands: 1 })))
  expect(rows(db)).toEqual(stored)
  const after = accessMatrix(db, tools), changed = Object.keys(before).filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]))
  expect(changed).toEqual([])
  expect(() => validateSchema(db)).not.toThrow()
}, 120_000)

test('the saved access migration fixture keeps every answer through the migration', () => {
  const seed = oldRecords(db)
  seed.person('p'); seed.role('r'); seed.hold('p', 'r'); seed.instance('g1', 'gitea-axi'); seed.instance('g2', 'gitea-axi', { locked: true }); seed.roleTool('r', 'gitea-axi', { instances: ['g1'], rawApi: true, writes: true })
  seed.settings('gitea-axi', { writes: { allowWrites: true, operations: ['issueCreateIssue'] } }); seed.rawApi('gitea-axi', 'read-writes', { get: ['repos/*/*'], write: ['DELETE repos/*/*'] })
  seed.kubernetesSessions({ r: ['logs'] }); seed.shodanGrants({ streams: { r: ['stream'] } })
  const tools: InstanceTool[] = ['gitea-axi'], before = accessMatrix(db, tools)
  migrate(db)
  expect(accessMatrix(db, tools)).toEqual(before)
})

test('the migration runs once: a second run changes nothing', () => {
  migrate(db); const after = rows(db)
  expect(migrate(db)).toEqual([])
  expect(rows(db)).toEqual(after)
  expect(db.prepare('SELECT MAX(version) AS v FROM migrations').get()).toEqual({ v: COMMAND_RESTRICTIONS_VERSION })
})

test('a failed upgrade leaves the store at the old version with no restriction column', () => {
  db.pragma('foreign_keys = OFF'); db.prepare("INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES ('orphan', 'no-such-tool', 'orphan', 1, 'k', zeroblob(12), x'00', zeroblob(16))").run(); db.pragma('foreign_keys = ON')
  const stored = rows(db)
  expect(() => migrate(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID' }))
  expect(db.prepare('SELECT MAX(version) AS v FROM migrations').get()).toEqual({ v: 46 })
  expect((db.prepare('PRAGMA table_info(tools)').all() as { name: string }[]).map(c => c.name)).not.toContain('restrict_commands')
  expect(rows(db)).toEqual(stored)
})

test('a new store and tools seeded after the migration start restricted, because this version has no unrestricted path yet', () => {
  const fresh = new Database(':memory:')
  try {
    migrate(fresh); fresh.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES ('gh-axi', 0, '')").run()
    expect(fresh.prepare("SELECT restrict_commands FROM tools WHERE name = 'gh-axi'").get()).toEqual({ restrict_commands: 1 })
    expect(() => fresh.prepare("UPDATE tools SET restrict_commands = 2 WHERE name = 'gh-axi'").run()).toThrow(/CHECK constraint/)
  } finally { fresh.close() }
})
