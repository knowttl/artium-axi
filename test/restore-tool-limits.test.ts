import { rmSync } from 'node:fs'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { z } from 'zod'
import { accessRecords } from './fixtures/access-records.js'
import { accessStore, type AccessStore } from './fixtures/access-store.js'
import { buildAccessExport, openRestoreReview, resolveRestoreLine, restoreReview, type AccessExport } from '../src/server/access-migration/restore-review.js'
import type { ToolName } from '../src/server/store/db.js'
import type { InstanceTool } from '../src/server/store/role-access.js'
import { nativeSettingsSchemas, toolSchema } from '../src/shared/api.js'

// The restore review compares each tool's limits whole, so no list says which setting matters. The settings here come from the schemas for the same reason.

let s: AccessStore, db: Database.Database
beforeEach(() => { s = accessStore('artium-tool-limits-'); db = s.db })
afterEach(() => { db.close(); rmSync(s.directory, { recursive: true, force: true }) })

interface Limits { native?: unknown; restrict?: boolean; mode?: string; routes?: unknown }
const save = (tool: ToolName, { native = {}, restrict = true, mode = 'off', routes = null }: Limits) =>
  db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = ?, raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(JSON.stringify(native), Number(restrict), mode, routes === null ? null : JSON.stringify(routes), tool)
const lines = () => restoreReview(db, {})!.lines
/** The review lines when the replaced store had `replaced` and the backup has `backup`, with the export read back from its file text. */
function reviewed(tool: ToolName, replaced: Limits, backup: Limits) {
  save(tool, replaced); const exported = JSON.parse(JSON.stringify(buildAccessExport(db, {}))) as AccessExport
  save(tool, backup); openRestoreReview(db, exported); return lines()
}
const limitLines = (tool: ToolName, replaced: Limits, backup: Limits) => reviewed(tool, replaced, backup).filter(l => l.kind === 'tool-limits').map(l => [l.tool, l.changes?.map(c => c.setting)])

type Schema = { type?: string; properties?: Record<string, Schema>; additionalProperties?: Schema | boolean; items?: Schema; enum?: unknown[]; minimum?: number }
/** Two values of a leaf. A type it does not know fails, so a new kind of setting cannot pass untested. */
function values(schema: Schema, at: string): [unknown, unknown] {
  if (schema.enum && schema.enum.length > 1) return [schema.enum[0], schema.enum[1]]
  if (schema.type === 'boolean') return [false, true]
  if (schema.type === 'integer') return [schema.minimum ?? 0, (schema.minimum ?? 0) + 1]
  if (schema.type === 'string') return ['one', 'two']
  if (schema.type === 'array' && schema.items) { const [a, b] = values(schema.items, at); return [[a], [a, b]] }
  if (schema.type === 'object' && !schema.properties && typeof schema.additionalProperties === 'object') { const [a, b] = values(schema.additionalProperties, at); return [{ key: a }, { key: b }] }
  throw new Error(`The test does not know the type of the setting ${at}.`)
}
/** Every leaf of a settings schema as its path and two values. */
function leaves(schema: Schema, path: string[] = []): { path: string[]; values: [unknown, unknown] }[] {
  if (schema.type !== 'object' || !schema.properties) return [{ path, values: values(schema, path.join('.')) }]
  // Free properties beside fixed ones, or an object with none, would leave a part of the settings untested. Only a tool itself may have no settings.
  if (schema.additionalProperties !== false || (path.length && !Object.keys(schema.properties).length)) throw new Error(`The test does not know the properties of ${path.join('.')}.`)
  return Object.entries(schema.properties).flatMap(([key, child]) => leaves(child, [...path, key]))
}
const leavesOf = (schema: z.ZodType) => leaves(z.toJSONSchema(schema) as Schema)
type Tree = { [key: string]: unknown }
/** The settings with the leaf at the path set to the value, or left out when the value is undefined. */
const withLeaf = (tree: Tree, [key, ...rest]: string[], value: unknown): Tree => ({ ...tree, [key!]: rest.length ? withLeaf((tree[key!] ?? {}) as Tree, rest, value) : value })

describe('a setting that differs from the export', () => {
  test.each(toolSchema.options)('%s has a line for every setting of its schema, changed alone, set or left out', tool => {
    const all = leavesOf(nativeSettingsSchemas[tool]), base = all.reduce<Tree>((tree, l) => withLeaf(tree, l.path, l.values[0]), {})
    expect([...new Set(all.map(l => l.path[0]))].sort()).toEqual(Object.keys(nativeSettingsSchemas[tool].shape).sort())
    for (const { path, values: [first, second] } of all) for (const [before, now] of [[first, second], [second, first], [undefined, first], [first, undefined]])
      expect(limitLines(tool, { native: withLeaf(base, path, before) }, { native: withLeaf(base, path, now) }), `${path.join('.')} ${JSON.stringify(before)} to ${JSON.stringify(now)}`).toEqual([[tool, [path[0]]]])
  })

  test('the walk finds a setting added to a schema and fails on a type it does not know', () => {
    const schema = nativeSettingsSchemas['falcon-axi']
    expect(leavesOf(schema.extend({ added: z.strictObject({ inside: z.boolean() }) })).map(l => l.path.join('.'))).toEqual([...leavesOf(schema).map(l => l.path.join('.')), 'added.inside'])
    for (const unknown of [z.union([z.string(), z.number()]), z.number(), z.null(), z.array(z.union([z.string(), z.number()])), z.strictObject({}), z.looseObject({}), z.looseObject({ inside: z.boolean() }), z.object({ inside: z.boolean() }).catchall(z.boolean())]) expect(() => leavesOf(schema.extend({ added: unknown }))).toThrow('added')
  })

  test.each([[true, false], [false, true]])('"Restrict commands" going from %s to %s has a line on every tool', (before, now) => {
    for (const tool of toolSchema.options) expect(limitLines(tool, { restrict: before }, { restrict: now }), tool).toEqual([[tool, ['restrictCommands']]])
  })

  test('each Raw API mode has a line against every other', () => {
    const modes = ['off', 'read', 'read-writes']
    for (const mode of modes) for (const other of modes) expect(limitLines('gh-axi', { mode }, { mode: other }), `${mode} to ${other}`).toEqual(mode === other ? [] : [['gh-axi', ['rawApiMode']]])
  })

  // `*` allows one path segment and an empty list any path, although both give a person the same `raw API` key.
  test.each([['get', ['*']], ['write', ['*']], ['write', ['POST *']]] as const)('Raw API %s routes going from %j to an empty list have a line, and back', (list, routes) => {
    const limited = { mode: 'read-writes', routes: { get: [], write: [], [list]: routes } }, open = { mode: 'read-writes', routes: { get: [], write: [] } }
    expect(limitLines('gh-axi', limited, open)).toEqual([['gh-axi', ['rawApiRoutes']]]); expect(limitLines('gh-axi', open, limited)).toEqual([['gh-axi', ['rawApiRoutes']]])
  })
})

test('"Show secrets" has a line when the backup turns it on or off, and none when it is off on both sides, stored or not, as in an export from before the setting', () => {
  expect(limitLines('gitea-axi', { native: {} }, { native: { showSecrets: true } })).toEqual([['gitea-axi', ['showSecrets']]])
  expect(limitLines('gitea-axi', { native: { showSecrets: true } }, { native: { showSecrets: false } })).toEqual([['gitea-axi', ['showSecrets']]])
  expect(limitLines('gitea-axi', { native: {} }, { native: { showSecrets: false } })).toEqual([])
  expect(limitLines('gitea-axi', { native: { showSecrets: true } }, { native: { showSecrets: true } })).toEqual([])
})

test('the same limits have no line, whatever their key order, list order or an empty route list left out', () => {
  const native = { writes: { allowWrites: true, operations: ['computer.delete', 'group.create'], allowDeletes: true } }, routes = { get: ['a/*', 'b/*'], write: ['POST a', 'POST b'] }
  expect(reviewed('beyondtrust-axi', { native, routes }, { native, routes })).toEqual([])
  expect(reviewed('beyondtrust-axi', { native, routes }, { native: { writes: { allowDeletes: true, operations: ['group.create', 'computer.delete'], allowWrites: true } }, routes: { write: ['POST b', 'POST a'], get: ['b/*', 'a/*'] } })).toEqual([])
  expect(reviewed('beyondtrust-axi', { routes: null }, { routes: { get: [], write: [] } })).toEqual([])
})

test('settings in the export that Artium never writes still give a review with the line, and never stop it', () => {
  const nested = [[{ toString: null, valueOf: null }], [{ toString: 1 }]]
  save('gh-axi', {}); const exported = buildAccessExport(db, {}), foreign = JSON.parse(JSON.stringify({ ...exported, tools: exported.tools.map(t => t.name === 'gh-axi' ? { ...t, limits: { ...t.limits, nativeSettings: { writes: nested } } } : t) })) as AccessExport
  openRestoreReview(db, foreign); expect(lines()).toMatchObject([{ kind: 'tool-limits', tool: 'gh-axi', changes: [{ setting: 'writes', before: nested }] }])
})

describe('a gain that the calls a person can make do not show', () => {
  const writes = (operations: string[], extra = {}) => ({ writes: { allowWrites: true, operations, ...extra } })
  const deletes = ['computer.deactivate', 'policy.app.remove', 'policy.discard-draft']
  test.each([
    ['BeyondTrust deletes under another name', 'beyondtrust-axi', 'write', writes(deletes), writes(deletes, { allowDeletes: true }), 'writes'],
    ['Falcon RTR beside the write switch of an older setup', 'falcon-axi', 'write', { allowWrites: true, rtr: { enabled: false } }, { allowWrites: true, rtr: { enabled: true } }, 'rtr'],
    ['the Microsoft Graph security pack for a Read only person', 'mg-axi', 'read', { enabledPacks: ['entra'] }, { enabledPacks: ['entra', 'security'] }, 'enabledPacks'],
    ['Microsoft Graph beta routes', 'mg-axi', 'read', {}, { preview: true }, 'preview'],
  ] as const)('%s has a line', (_name, tool, level, replaced, backup, setting) => {
    const records = accessRecords(db); records.instance('target', tool); records.role('holder'); records.give('holder', tool, { target: level }, { rawApi: true }); records.hold('p4', 'holder')
    const found = reviewed(tool, { native: replaced, mode: 'read' }, { native: backup, mode: 'read' })
    expect(found.length).toBeGreaterThan(0)
    expect(found.filter(l => l.kind === 'tool-limits')).toMatchObject([{ tool, subject: tool, confirmName: tool, reduction: 'turn-off-tool', changes: [{ setting, now: (backup as Tree)[setting] }] }])
  })
})

test('an export that does not record limits gives exactly one line for each enabled tool', () => {
  db.prepare("UPDATE tools SET enabled = 0 WHERE name = 'ldap-axi'").run()
  const { tools, ...rest } = buildAccessExport(db, {}); openRestoreReview(db, { ...rest, tools: tools.map(({ name, enabled }) => ({ name, enabled })) })
  expect(lines().map(l => [l.kind, l.tool, l.changes])).toEqual(toolSchema.options.filter(t => t !== 'ldap-axi').sort().map(t => ['tool-limits', t, undefined]))
})

describe('resolving the line', () => {
  const tool: InstanceTool = 'beyondtrust-axi', on = { native: { writes: { allowWrites: true, operations: ['computer.delete'], allowDeletes: true } } }
  const resolve = (key: string, action: 'reduce' | 'accept', name?: string) => resolveRestoreLine(db, {}, key, action, name, 'admin', 1)
  /** A second line that stays, so the review stays open. */
  const keepOpen = () => { db.prepare("UPDATE users SET administrator = 1 WHERE id = 'p4'").run() }

  test('turning the tool off removes it', () => {
    const [line] = reviewed(tool, {}, on); keepOpen(); resolve(line!.key, 'reduce')
    expect(db.prepare('SELECT enabled FROM tools WHERE name = ?').pluck().get(tool)).toBe(0); expect(lines().map(l => l.kind)).toEqual(['administrator'])
  })

  test('accepting it by the tool\'s name removes it until the limits change again', () => {
    const [line] = reviewed(tool, {}, on); keepOpen()
    expect(() => resolve(line!.key, 'accept', 'BeyondTrust')).toThrow(expect.objectContaining({ code: 'CONFIRMATION_REQUIRED' }))
    resolve(line!.key, 'accept', tool); expect(lines().map(l => l.kind)).toEqual(['administrator'])
    for (const changed of [{ ...on, restrict: false }, { ...on, mode: 'read' }, { native: { writes: { ...on.native.writes, operations: ['computer.delete', 'domain.delete'] } } }]) { save(tool, changed); expect(lines().map(l => [l.kind, l.tool])).toEqual([['tool-limits', tool], ['administrator', null]]) }
    save(tool, on); expect(lines().map(l => l.kind)).toEqual(['administrator'])
  })
})
