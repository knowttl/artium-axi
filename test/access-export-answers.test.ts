import { rmSync } from 'node:fs'
import type Database from 'better-sqlite3'
import { afterEach, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { accessAdapters, accessRecords } from './fixtures/access-records.js'
import { accessStore, type AccessStore } from './fixtures/access-store.js'
import { testSettings } from './fixtures/tool-settings.js'
import { restoreText } from '../src/server/access-migration/pages.js'
import { buildAccessExport, openRestoreReview, restoreReview } from '../src/server/access-migration/restore-review.js'
import { toolProducts } from '../src/server/admin/design/status.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { protectedCommand } from '../src/server/policy/credential-commands.js'
import { toolWriteCatalogues } from '../src/server/policy/policy.js'
import type { ToolName } from '../src/server/store/db.js'
import type { InstanceTool } from '../src/server/store/role-access.js'
import { toolManifests } from '../src/shared/tool-manifests.js'

// Each exported change must match what a run of it would be allowed. The adapters' own checks are the oracle, asked with one operation allowed at a time.

let adapters: Map<ToolName, Adapter<unknown>>, s: AccessStore, db: Database.Database
beforeAll(async () => { adapters = new Map((await accessAdapters()).map(a => [a.name, a])) })
beforeEach(() => { s = accessStore('artium-export-answers-'); db = s.db })
afterEach(() => { db.close(); rmSync(s.directory, { recursive: true, force: true }) })

/** p4 holds Read/write on one unlocked instance of the tool. Returns the calls the export lists for it with the settings stored, without the keys of single switches. */
function exporter(tool: InstanceTool) {
  const records = accessRecords(db); records.instance('target', tool); records.role('holder'); records.give('holder', tool, { target: 'write' }); records.hold('p4', 'holder')
  return (native: Record<string, unknown>, restricted: boolean, call = 'change') => reached(tool, native, restricted).filter(([c, detail]) => c === call && !detail.startsWith('switch:')).map(([, detail]) => detail)
}
/** Every call and detail the export lists for p4 on the instance. */
function reached(tool: InstanceTool, native: Record<string, unknown>, restricted: boolean) {
  db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = ? WHERE name = ?').run(JSON.stringify(native), Number(restricted), tool)
  return buildAccessExport(db, {}).access.map(k => k.split('\0')).filter(k => k[0] === 'p4' && k[1] === tool && k[2] === 'target').map(k => [k[3]!, k[4]!] as const)
}
const only = (operations: readonly string[]) => ({ writes: { allowWrites: true, operations }, hostWrites: { allowWrites: true, operations } })
const stored = (tool: InstanceTool, operations: readonly string[]) => tool === 'proxmox-axi' ? { writes: { operations }, hostWrites: only(operations).hostWrites } : tool === 'technitium-axi' ? only(operations) : { writes: only(operations).writes }
type Rows = Partial<Record<'commands' | 'streamCommands', readonly { command: string }[]>>
const commandsOf = (tool: InstanceTool) => (['commands', 'streamCommands'] as const).flatMap(k => ((toolManifests[tool] as Rows)[k] ?? []).map(r => r.command))
const passes = (check: () => void) => { try { check(); return true } catch { return false } }

describe('with "Restrict commands" off', () => {
  // Gitea is stated by name below, because its adapter takes the operation from the request and the native tool matches it to the command.
  test.each(['technitium-axi', 'proxmox-axi', 'unifi-axi', 'beyondtrust-axi', 'vectra-axi'] as const)('%s lists a protected change only when the stored settings allow it', tool => {
    const adapter = adapters.get(tool)!, catalogue = toolWriteCatalogues[tool]!, changes = exporter(tool)
    const runs = (command: string, op: string) => passes(() => adapter.authorizeOperation!(command, testSettings(only([op]))))
    const commands = commandsOf(tool).filter(c => !passes(() => adapter.authorizeOperation!(c, testSettings({}))))
    const operationsRunBy = (list: string[]) => new Set(catalogue.filter(op => list.some(c => runs(c, op))))
    const kept = operationsRunBy(commands.filter(c => protectedCommand(tool, c))), ordinary = operationsRunBy(commands.filter(c => !protectedCommand(tool, c)))
    expect(kept.size).toBeGreaterThan(0); expect(ordinary.size).toBeGreaterThan(0)
    expect([...kept].filter(op => ordinary.has(op))).toEqual([])

    const none = changes({}, false)
    expect(none.filter(op => kept.has(op))).toEqual([]); expect([...ordinary].filter(op => !none.includes(op))).toEqual([])
    const one = [...kept][0]!
    expect(changes(stored(tool, [one]), false).filter(op => kept.has(op))).toEqual([one])
    expect(changes(stored(tool, [...kept]), false).filter(op => kept.has(op)).sort()).toEqual([...kept].sort())
  })

  test('awx-axi lists what its stored switches let the credential commands do beside the changes the vendor decides', () => {
    exporter('awx-axi'); const changes = (native: Record<string, unknown>) => reached('awx-axi', native, false).filter(([call]) => call === 'change').map(([, detail]) => detail)
    const vendor = ['*', 'switch:deletes', 'switch:security-administration'], credentials = 'switch:credential-commands', security = 'switch:credential-commands-security-administration'
    expect(changes({}).sort()).toEqual(vendor); expect(changes({ allowSecurityAdministration: true }).sort()).toEqual(vendor)
    expect(changes({ allowWrites: true }).sort()).toEqual([...vendor, credentials].sort())
    expect(changes({ allowWrites: true, allowSecurityAdministration: true }).sort()).toEqual([...vendor, credentials, security].sort())
  })
})

test('a change that needs a second list or a command pack is listed only when that allows it too', () => {
  const technitium = exporter('technitium-axi')
  expect(technitium({ hostWrites: { allowWrites: true, operations: ['OP-119'] } }, true)).toEqual([])
  expect(technitium({ hostWrites: { allowWrites: true, operations: ['OP-119'] }, writes: { allowWrites: false, operations: ['OP-119'] } }, true)).toEqual([])
  expect(technitium(only(['OP-119']), true)).toEqual(['OP-119'])
})
test('a Proxmox change is listed only when both of its lists allow it', () => {
  const op = 'OP-POST-345014c6ff', changes = exporter('proxmox-axi'), hostWrites = { allowWrites: true, operations: [op] }
  for (const [native, runs] of [[{ hostWrites }, false], [{ hostWrites, writes: { operations: [] } }, false], [{ hostWrites, writes: { operations: [op] } }, true]] as const) {
    expect(changes(native, true)).toEqual(runs ? [op] : [])
  }
})
test('a mail change is listed only with the mail pack on', () => {
  const mg = exporter('mg-axi'), writes = { allowWrites: true, operations: ['mail.message.move', 'entra.user.update'] }
  expect(mg({ writes, enabledPacks: ['entra'] }, true)).toEqual(['entra.user.update'])
  expect(mg({ writes, enabledPacks: ['entra', 'mail'] }, true)).toEqual(['entra.user.update', 'mail.message.move'])
})

describe.each([true, false])('Shodan with "Restrict commands" %s', restricted => {
  const calls = ['shodan-stream', 'shodan-scan', 'shodan-scan-with-stream', 'shodan-write', 'shodan-export']
  const allowedOperations = { streams: ['OP-046'], scans: ['OP-009'], writes: ['OP-013'], exports: ['CLI-005'] }
  const blocks = { sessions: { maxRequests: 1 }, scans: { maxRequests: 1 }, writes: { maxRequests: 1 }, exports: { maxRequests: 1 } }
  test.each([
    ['none', {}, [[], [], [], [], []]],
    ['sessions', { sessions: blocks.sessions }, [['OP-046'], [], [], [], []]],
    ['scans', { scans: blocks.scans }, [[], ['OP-009'], [], [], []]],
    ['sessions and scans', { sessions: blocks.sessions, scans: blocks.scans }, [['OP-046'], ['OP-009'], ['OP-009+OP-046'], [], []]],
    ['writes', { writes: blocks.writes }, [[], [], [], ['OP-013'], []]],
    ['exports', { exports: blocks.exports }, [[], [], [], [], ['CLI-005']]],
  ])('an operation is listed only where its settings block exists: %s', (_name, present, expected) => {
    const listed = exporter('shodan-axi'), known = new Set(Object.values(allowedOperations).flat().concat('OP-009+OP-046'))
    expect(calls.map(call => listed({ allowedOperations, ...present }, restricted, call).filter(d => known.has(d)))).toEqual(expected)
  })
})

// An export from release 0.0.70 names an operation its lists allow without saying whether the switch beside them let it run. The settings on the left are what it was written from.
describe('an export of an earlier release that names an operation a switch kept off', () => {
  const blocks = { sessions: {}, scans: {}, writes: {}, exports: { maxRequests: 1 } }, writes = (operations: string[], extra = {}) => ({ allowWrites: true, operations, ...extra })
  test.each([
    ['beyondtrust-axi', ['change', 'computer.delete'], { writes: writes(['computer.delete'], { allowDeletes: true }) }, 'changes that need Allow deletes'],
    ['falcon-axi', ['change', 'rtr run'], { writes: writes(['rtr run']), rtr: { enabled: true, commands: ['ps'] } }, 'the change rtr run ps'],
    ['technitium-axi', ['change', 'OP-119'], only(['OP-119']), 'changes on both of its write lists'],
    ['proxmox-axi', ['change', 'OP-POST-345014c6ff'], stored('proxmox-axi', ['OP-POST-345014c6ff']), 'changes on both of its write lists'],
    ['mg-axi', ['change', 'mail.message.move'], { writes: writes(['mail.message.move']), enabledPacks: ['entra', 'mail'] }, 'changes in the mail pack'],
    ['gitea-axi', ['change', 'updateRepoSecret'], { writes: writes(['updateRepoSecret']) }, 'changes that handle credentials'],
    ['shodan-axi', ['shodan-export', 'CLI-005'], { allowedOperations: { exports: ['CLI-005'] }, exports: blocks.exports }, 'exports with their limits set'],
  ] as const)('%s lists the switch the backup has on', (tool, [call, detail], native, words) => {
    exporter(tool); const now = reached(tool, native, true)
    expect(now).toContainEqual([call, detail])
    const old = buildAccessExport(db, {}), key = (c: string, d: string) => ['p4', tool, 'target', c, d].join('\0'), known = new Set([key('see', ''), key('read', ''), key('change', 'identity graphql'), key(call, detail)])
    openRestoreReview(db, { ...old, access: old.access.filter(k => !k.startsWith(['p4', tool, 'target', ''].join('\0')) || known.has(k)) })
    const lines = restoreReview(db, {})!.lines.filter(l => l.tool === tool && !l.call?.startsWith('raw-'))
    expect(lines.map(l => restoreText(l, (_, id) => id).title)).toEqual([`p4 has ${words} on ${toolProducts[tool].name} target`])
  })
})
