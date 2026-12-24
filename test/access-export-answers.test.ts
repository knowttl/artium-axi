import { rmSync } from 'node:fs'
import type Database from 'better-sqlite3'
import { afterEach, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { accessAdapters, accessRecords } from './fixtures/access-records.js'
import { accessStore, type AccessStore } from './fixtures/access-store.js'
import { testSettings } from './fixtures/tool-settings.js'
import { buildAccessExport } from '../src/server/access-migration/restore-review.js'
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

/** p4 holds Read/write on one unlocked instance of the tool. Returns the changes the export lists for it with the settings stored. */
function exporter(tool: InstanceTool) {
  const records = accessRecords(db); records.instance('target', tool); records.role('holder'); records.give('holder', tool, { target: 'write' }); records.hold('p4', 'holder')
  return (native: Record<string, unknown>, restricted: boolean, call = 'change') => {
    db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = ? WHERE name = ?').run(JSON.stringify(native), Number(restricted), tool)
    return buildAccessExport(db, {}).access.map(k => k.split('\0')).filter(k => k[0] === 'p4' && k[1] === tool && k[2] === 'target' && k[3] === call).map(k => k[4]!)
  }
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

  test('awx-axi lists each protected command its stored switches allow beside the changes the vendor decides', () => {
    const changes = exporter('awx-axi')
    expect(changes({}, false)).toEqual(['*'])
    const writes = changes({ allowWrites: true }, false)
    expect(writes).toEqual(expect.arrayContaining(['*', 'credential create', 'notification-template edit'])); expect(writes).not.toContain('user token-create')
    expect(changes({ allowWrites: true, allowSecurityAdministration: true }, false)).toEqual(expect.arrayContaining(['credential create', 'user token-create', 'user edit']))
  })
})

test('a change that needs a second list or a command pack is listed only when that allows it too', () => {
  const technitium = exporter('technitium-axi')
  expect(technitium({ hostWrites: { allowWrites: true, operations: ['OP-119'] } }, true)).toEqual([])
  expect(technitium({ hostWrites: { allowWrites: true, operations: ['OP-119'] }, writes: { allowWrites: false, operations: ['OP-119'] } }, true)).toEqual([])
  expect(technitium(only(['OP-119']), true)).toEqual(['OP-119'])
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
