import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'
import { toolSchema } from '../../shared/cli-api.js'
import { ArtiumError } from '../../shared/errors.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { shodanOperationCatalogues } from '../../shared/shodan-operations.js'
import { shodanWriteCommands, type ShodanWriteCommand } from '../../shared/shodan-write.js'
import { createServerAdapters } from '../adapters/all.js'
import { AzureTokenCache } from '../adapters/azure-token-cache.js'
import type { Adapter } from '../adapters/types.js'
import { protectedCommand, settingsKeptTools } from '../policy/credential-commands.js'
import { shodanOperationsAllowed, toolWriteCatalogues } from '../policy/policy.js'
import { prepareLimitRefusal, toolLimits } from '../policy/tool-limits.js'
import { commandSettings, toolSettings, type ToolSettings } from '../policy/tool-settings.js'
import { createCredentialStore, openStore } from '../store/db.js'
import { EnvironmentKeyProvider } from '../store/key-provider.js'
import { SshHosts } from '../store/ssh-hosts.js'
import { shodanWriteOperation } from '../shodan-stream.js'
import type { ToolName } from '../store/credential-store.js'
import { limitsThatStillApply, offeredCommands, readOnlyAfter, restrictMatters, restrictPreview, type PreviewList, type RestrictPreview } from './restrict-commands.js'

// The preview must give, for every command a tool offers, the answer the run's own steps give with the settings before and after the switch.
// The oracle below asks those steps directly: toolLimits, the adapter's prepare limits and its check of the operation alone, and the Shodan operation check the bindings use.

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
let directory: string, db: ReturnType<typeof openStore>, adapters: Map<ToolName, Adapter<unknown>>
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-restrict-preview-')); db = openStore(join(directory, 'artium.db'), key)
  const noSecrets = { getCredential: async () => { throw new ArtiumError('INTERNAL_ERROR', 'The preview never reads a secret.') } }
  adapters = new Map((await createServerAdapters({ db, store: createCredentialStore(db, key), sshHosts: new SshHosts(db, key), source: noSecrets, environment: {}, azureTokens: new AzureTokenCache(),
    toolLog: (tool, file = 'writes.log') => join(directory, tool, file), vectraWriteLog: join(directory, 'vectra.log'), kubernetesRequests: join(directory, 'kubernetes') })).map(a => [a.name, a]))
})
afterAll(() => { db.close(); rmSync(directory, { recursive: true, force: true }) })
const adapter = (tool: ToolName) => adapters.get(tool)!
const preview = (tool: ToolName, stored: Record<string, unknown>) => restrictPreview(adapter(tool), tool, stored)
const listOf = (p: RestrictPreview, command: string) => (Object.keys(p.lists) as PreviewList[]).filter(l => p.lists[l].some(e => e.command === command))
const entry = (p: RestrictPreview, command: string) => Object.values(p.lists).flat().find(e => e.command === command)

type Answer = 'allowed' | 'refused' | 'depends'
const limit = (e: unknown) => e instanceof ArtiumError && e.code === 'FLAG_BLOCKED'
const alone = (a: Adapter<unknown>, command: string, s: ToolSettings) => { try { a.authorizeOperation!(command, s); return 'allowed' } catch (e) { return limit(e) ? 'refused' : 'unknown' } }
type ShodanKind = keyof typeof shodanOperationCatalogues
const streamSelectors = ['OP-046', 'OP-047', 'OP-048', 'OP-049', 'OP-050', 'OP-051', 'OP-052', 'OP-053', 'OP-065'], importNeeds = ['OP-019', 'OP-021', 'OP-023', 'OP-027']
// Every session, scan, write and export Artium runs for Shodan, with the operations each run asks for, written out from docs/commands.md. `alert import` may need more, which its file shows.
const shodanWrites: Record<string, string[]> = {
  'alert create (OP-013)': ['OP-013'], 'alert update (OP-016)': ['OP-016'], 'alert remove (OP-015)': ['OP-015'], 'alert enable (OP-019)': ['OP-019'], 'alert disable (OP-020)': ['OP-020'],
  'alert ignore (OP-021)': ['OP-021'], 'alert ignore --vulns (OP-070)': ['OP-070'], 'alert unignore (OP-022)': ['OP-022'], 'alert notifier add (OP-023)': ['OP-023'], 'alert notifier remove (OP-024)': ['OP-024'],
  'notifier create (OP-027)': ['OP-027'], 'notifier update (OP-030)': ['OP-030'], 'notifier remove (OP-028)': ['OP-028'], 'org add (OP-037)': ['OP-037'], 'org remove (OP-038)': ['OP-038'],
  'alert clear (OP-015)': ['OP-015'], 'alert domain (OP-040, OP-013, OP-019)': ['OP-040', 'OP-013', 'OP-019'], 'alert import (OP-013)': ['OP-013'],
}
const shodanHosted = new Map<string, Partial<Record<ShodanKind, string[]>>>(Object.entries({
  ...Object.fromEntries(streamSelectors.map(o => [`stream (${o})`, { streams: [o] }])),
  'threatnet events (OP-067)': { streams: ['OP-067'] }, 'threatnet backscatter (OP-068)': { streams: ['OP-068'] }, 'threatnet ssh (OP-069)': { streams: ['OP-069'] },
  'scan submit (OP-009)': { scans: ['OP-009'] }, 'scan submit --wait (OP-009, OP-046)': { scans: ['OP-009'], streams: ['OP-046'] },
  ...Object.fromEntries(Object.entries(shodanWrites).map(([c, writes]) => [c, { writes }])),
  'download (CLI-005)': { exports: ['CLI-005'] }, 'alert download (CLI-020)': { exports: ['CLI-020'] },
}))
/** Whether the tool lists home as a command. The others list their dashboard as the bare tool name, which runs without arguments. */
const namesHome = (tool: ToolName) => (toolManifests[tool] as { commands?: readonly { command: string }[] }).commands?.some(r => r.command === 'home') ?? false
// The commands BeyondTrust's own tool counts as deletes, from its deletes.js. It refuses them without Allow deletes, after Artium's own steps.
const beyondtrustDeletes = ['computer deactivate', 'computer delete', 'domain delete', 'group delete', 'policy app remove', 'policy delete', 'policy discard-draft']
/** The run's answer for the command's name alone, asked of its own steps. */
function oracle(a: Adapter<unknown>, command: string, s: ToolSettings): Answer {
  const shodan = a.name === 'shodan-axi' ? shodanHosted.get(command) : undefined
  if (shodan) {
    if (!(Object.keys(shodan) as ShodanKind[]).every(kind => shodanOperationsAllowed(s, kind, shodan[kind]!))) return 'refused'
    return command.startsWith('alert import') && !shodanOperationsAllowed(s, 'writes', importNeeds) ? 'depends' : 'allowed'
  }
  if (a.name === 'beyondtrust-axi' && beyondtrustDeletes.includes(command) && (s.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes !== true) return 'refused'
  const args = command === 'home' && !namesHome(a.name) ? [] : command.split(' ')
  let cls: { command: string; effect: string }
  try { cls = a.classify(args) } catch (e) { return limit(e) ? 'refused' : 'depends' }
  if (a.argumentDependentCommands === 'all' || a.argumentDependentCommands.includes(command) || a.argumentDependentCommands.includes(cls.command)) return 'depends'
  let r: ReturnType<typeof toolLimits>
  try { r = toolLimits(a, args, undefined, s) } catch (e) { return limit(e) ? 'refused' : 'depends' }
  if ([r.command.refusal, ...r.nested.map(n => n.refusal)].some(e => e !== undefined && !limit(e))) return 'depends'
  if (cls.effect === 'write' && !r.command.open && a.authorizeOperation && alone(a, cls.command, s) !== (r.command.refusal === undefined ? 'allowed' : 'refused')) return 'depends'
  if (r.dependsOn) return 'depends'
  const p = prepareLimitRefusal(a, args, undefined, s)
  if (p !== undefined && !limit(p)) return 'depends'
  return r.refusal === undefined && p === undefined ? 'allowed' : 'refused'
}
// az-axi refuses every call of a profile that allows writes and names no scope, unless Restrict commands is off and no list is stored.
const azureRefusesAll = (tool: ToolName, stored: Record<string, unknown>, off: boolean) => tool === 'az-axi' && (off || stored.allowWrites === true) && !(stored.subscriptions as unknown[] | undefined)?.length && !(off && !('subscriptions' in stored))
/** The answer against a side that refuses every call: a command that depends on the request is refused only where its write switch is off. */
const unasked = (a: Adapter<unknown>, command: string, answer: Answer, s: ToolSettings): Answer => answer !== 'depends' ? answer : a.classify(command.split(' ')).effect === 'write' && command !== 'api' && s.allowWrites !== true ? 'refused' : 'allowed'
const expectedList = (before: Answer, after: Answer): PreviewList =>
  before === 'depends' || after === 'depends' ? 'depends' : before === after ? (after === 'allowed' ? 'unchanged' : 'refused') : after === 'allowed' ? 'opens' : 'closes'

/** Every offered command sits in exactly one list, and in the list the run's own answers before and after put it. */
function checkAgainstRun(tool: ToolName, stored: Record<string, unknown>, context: string): void {
  const p = preview(tool, stored), offered = offeredCommands(tool), a = adapter(tool)
  expect(p.unavailable, context).toBeUndefined()
  const listed = Object.values(p.lists).flat().map(e => e.command)
  expect(listed.length, `${context}: every command once`).toBe(offered.length)
  expect(new Set(listed), `${context}: every command once`).toEqual(new Set(offered))
  const wrong = offered.flatMap(c => {
    // A Shodan session, scan, write or export binding takes the tool's settings for no command in particular.
    const commands = tool === 'shodan-axi' && shodanHosted.has(c) ? [] : [c]
    const [before, after] = [false, true].map(off => ({ answer: oracle(a, c, commandSettings(tool, stored, off, commands)), none: azureRefusesAll(tool, stored, off) }))
    const want = expectedList(before!.none ? 'refused' : after!.none ? unasked(a, c, before!.answer, commandSettings(tool, stored, false, commands)) : before!.answer, after!.none ? 'refused' : before!.none ? unasked(a, c, after!.answer, commandSettings(tool, stored, true, commands)) : after!.answer), got = listOf(p, c)
    return got.length === 1 && got[0] === want ? [] : [`${c}: preview ${got.join('+')}, run ${want}`]
  })
  expect(wrong, context).toEqual([])
}

const tools = toolSchema.options.filter(t => !settingsKeptTools[t])

describe('every command the tool offers', () => {
  test('is in exactly one list, for every tool, with nothing stored and with every limit opened', () => {
    for (const tool of tools) {
      checkAgainstRun(tool, {}, `${tool} with nothing stored`)
      checkAgainstRun(tool, commandSettings(tool, tool === 'shodan-axi' ? { sessions: {}, scans: {}, writes: {}, exports: {} } : {}, true, []), `${tool} with every limit opened`)
    }
  })

  test('a command Artium never runs is not offered', () => {
    for (const c of ['auth login', 'auth logout', 'setup', 'config path', 'profile list', 'update']) expect(offeredCommands('awx-axi'), c).not.toContain(c)
    for (const c of ['work-item attach', 'work-item attachment get', 'config', 'config list', 'config show', 'config path', 'config init', 'config add', 'update']) expect(offeredCommands('ado-axi'), c).not.toContain(c)
    for (const c of ['config path', 'export attack download', 'export inventory download', 'hook', 'profile list', 'setup hooks']) expect(offeredCommands('tenable-axi'), c).not.toContain(c)
    expect(offeredCommands('awx-axi')).toEqual(expect.arrayContaining(['job launch', 'auth status'])); expect(offeredCommands('ado-axi')).toContain('work-item get')
  })

  // The transfers a person can start with `artium-axi download`, and the blocked commands beside them that nothing runs.
  test.each<[ToolName, string[], string[]]>([
    ['beyondtrust-axi', ['api-definition download', 'computer log download', 'policy download', 'policy revision download'], ['config path', 'profile list', 'setup hooks']],
    ['checkpoint-axi', ['attachment download', 'attachment download-all', 'email download'], ['config path', 'exception clear', 'profile list', 'setup hooks']],
    ['hybrid-axi', ['hash file', 'report file'], ['config path', 'profile list', 'setup', 'setup hooks']],
  ])('%s offers the blocked commands a transfer runs and no other blocked one, and the switch can open them', (tool, transferred, never) => {
    const blocked = Object.values(toolManifests[tool]).flatMap(rows => Array.isArray(rows) ? rows as { command?: string; effect?: string }[] : []).filter(r => r.effect === 'blocked').map(r => r.command!)
    expect(blocked.filter(c => offeredCommands(tool).includes(c)).sort()).toEqual(transferred)
    for (const c of never) expect(offeredCommands(tool), c).not.toContain(c)
    // Check Point's own check reads the request, so its downloads depend on it.
    expect(transferred.map(c => listOf(preview(tool, {}), c))).toEqual(transferred.map(() => [tool === 'checkpoint-axi' ? 'depends' : 'opens']))
  })

  test('Shodan offers each session, scan, write and export it runs itself, named with the operations it needs', () => {
    const manifest = new Set(Object.values(toolManifests['shodan-axi']).flatMap(rows => Array.isArray(rows) ? (rows as { command?: string }[]).map(r => r.command || 'home') : []))
    expect(offeredCommands('shodan-axi').filter(c => !manifest.has(c)).sort()).toEqual([...shodanHosted.keys()].sort())
  })
  // The operations the write routes ask the binding for, from the input of a run.
  test('a Shodan write is run with the operations it is listed with', () => {
    const bounds = { arguments: [], queryCreditBudget: 1, maxRequests: 1 }, body = { importBody: 'e30=', allowOperations: ['OP-013' as const] }
    const ran = (Object.keys(shodanWriteCommands) as ShodanWriteCommand[]).flatMap(command => [
      `${command} (${shodanWriteOperation({ ...bounds, command, ...(command === 'alert import' ? body : {}) }).split(',').join(', ')})`,
      ...(command === 'alert ignore' ? [`${command} --vulns (${shodanWriteOperation({ ...bounds, command, vulns: 'CVE-2024-0001' })})`] : [])])
    expect(ran.sort()).toEqual(Object.keys(shodanWrites).sort())
  })

  test('a tool that is not installed has no preview, and says so rather than that nothing changes', () => {
    const p = restrictPreview(undefined, 'hybrid-axi', {})
    expect(p.unavailable).toContain('not installed')
    expect(p.changes).toBe(false)
    expect(limitsThatStillApply(undefined, 'hybrid-axi', {}).unavailable).toContain('not installed')
  })

  test('the settings the preview asks with are the ones toolSettings applies to a call of the command, with the switch on and off', () => {
    const stored = { writes: { allowWrites: false, operations: ['submitUrl'] } }
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'hybrid-axi'").run(JSON.stringify(stored))
    for (const restrict of [1, 0]) {
      db.prepare("UPDATE tools SET restrict_commands = ? WHERE name = 'hybrid-axi'").run(restrict)
      for (const c of offeredCommands('hybrid-axi')) expect(commandSettings('hybrid-axi', stored, restrict === 0, [c]), `${c} restrict ${restrict}`).toEqual(toolSettings(db, 'hybrid-axi', [c]).native)
    }
  })
})

// A small seeded generator, so a failure names the seed that reproduces it.
const seed = Number(process.env.ARTIUM_RESTRICT_PREVIEW_SEED ?? 754)
function random(s: number): () => number { return () => { s = (s + 0x6d2b79f5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296 } }
function storedShape(tool: ToolName, r: () => number): Record<string, unknown> {
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!
  const flag = () => pick([true, false, undefined]), set = (o: Record<string, unknown>, k: string, v: unknown) => { if (v !== undefined) o[k] = v; return o }
  const catalogue = [...toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues] ?? []]
  const ops = (all: readonly string[]) => pick([[], all.filter(() => r() < 0.3), [...all], [...all.slice(0, 2), 'synthetic-unknown-operation']])
  const list = (switchless = false) => { const o: Record<string, unknown> = { operations: ops(catalogue) }; if (!switchless) set(o, 'allowWrites', flag()); return o }
  switch (tool) {
    case 'mg-axi': return { ...pick([{}, { enabledPacks: ['entra'] }, { enabledPacks: ['entra', 'security'] }, { enabledPacks: ['entra', 'mail'] }, { enabledPacks: ['entra', 'security', 'mail'] }]), ...pick([{}, { preview: true }, { preview: false }]), ...pick([{}, { writes: list() }]) }
    case 'shodan-axi': {
      const s: Record<string, unknown> = {}
      for (const policy of ['sessions', 'scans', 'writes', 'exports']) if (r() < 0.5) s[policy] = { maxRequests: 10, maxScanCredits: 10 }
      if (r() < 0.7) {
        const codes = (kind: keyof typeof shodanOperationCatalogues) => { const all = shodanOperationCatalogues[kind].map(o => o.id); return pick([[], all.filter(() => r() < 0.4), all, ['OP-013', 'OP-019', 'OP-040'], ['OP-027', 'OP-030', 'OP-999']]) }
        s.allowedOperations = Object.fromEntries((['streams', 'scans', 'writes', 'exports'] as const).filter(() => r() < 0.7).map(k => [k, codes(k)]))
      }
      return s
    }
    case 'falcon-axi': {
      const rtr = r() < 0.6 ? set({ ...pick([{}, { commands: [] }, { commands: ['ls', 'ps'] }, { commands: ['cat', 'cd', 'csrutil', 'env', 'eventlog', 'filehash', 'getsid', 'ifconfig', 'ipconfig', 'ls', 'mount', 'netstat', 'ps', 'reg query', 'users'] }]) }, 'enabled', flag()) : undefined
      const writes = pick([undefined, { allowWrites: flag() ?? false, operations: pick([['rtr run'], ['search start'], ['rtr run', ...catalogue.filter(() => r() < 0.3)]]) }])
      return set(set(set({}, 'allowWrites', flag()), 'writes', writes), 'rtr', rtr)
    }
    case 'awx-axi': return set(set(set(set({}, 'allowWrites', flag()), 'allowDeletes', flag()), 'allowSecurityAdministration', flag()), 'allowConfigurationWrites', pick([true, undefined]))
    case 'checkpoint-axi': return { writes: set({ operations: pick([[], ['event.action.synthetic'], [...catalogue, 'event.action.synthetic', 'event.action.other']]) }, 'allowWrites', flag()) }
    case 'tenable-axi': return { writes: set({ operations: pick([[], ['raw-write'], [...catalogue.filter(() => r() < 0.5), 'raw-write']]) }, 'allowWrites', flag()) }
    case 'technitium-axi': return { ...pick([{}, { writes: list() }]), ...pick([{}, { hostWrites: list() }]) }
    case 'proxmox-axi': return { ...pick([{}, { writes: list(true) }]), ...pick([{}, { hostWrites: list() }]) }
    case 'az-axi': return set(set({}, 'allowWrites', flag()), 'subscriptions', pick([undefined, [], ['a'], ['a', 'b']]))
    case 'ssh-axi': case 'ado-axi': return set({}, 'allowWrites', flag())
    case 'beyondtrust-axi': return pick([{}, { writes: set(list(), 'allowDeletes', flag()) }])
    default: return pick([{}, { writes: list() }])
  }
}

describe('the preview against the run, with random stored settings', () => {
  test(`every tool, seed ${seed}`, () => {
    const r = random(seed)
    for (const tool of tools) for (let round = 0; round < (tool === 'proxmox-axi' ? 5 : 25); round++) {
      const stored = storedShape(tool, r)
      checkAgainstRun(tool, stored, `seed ${seed}, ${tool}, round ${round}, stored ${JSON.stringify(stored)}`)
    }
  }, 60_000)
})

describe('the cases the hand-written preview got wrong', () => {
  test('a Microsoft Graph write bound to a pack opens with the pack, and says so, even with its operation already stored', () => {
    const p = preview('mg-axi', { enabledPacks: ['entra'], writes: { allowWrites: true, operations: ['mail.message.trash'] } })
    expect(listOf(p, 'mail message trash')).toEqual(['opens'])
    expect(entry(p, 'mail message trash')!.note).toBe('Needs the mail pack: off before, on after.')
    // A Read only holder gains the pack's reads too.
    expect(p.lists.opens.find(e => e.command === 'mail message list')?.effect).toBe('read')
  })

  test.each([...beyondtrustDeletes.map(c => [c, 'opens', 'Needs Allow deletes: off before, on after.'] as const), ['group remove-computers', 'unchanged', undefined] as const])('BeyondTrust %s, allowed with Allow deletes off, is listed as %s by the switch', (command, list, note) => {
    const stored = (allowDeletes: boolean) => ({ writes: { allowWrites: true, allowDeletes, operations: [command.replaceAll(' ', '.')] } }), off = preview('beyondtrust-axi', stored(false))
    expect([listOf(off, command), entry(off, command)!.note]).toEqual([[list], note]); expect(listOf(preview('beyondtrust-axi', stored(true)), command)).toEqual(['unchanged'])
  })

  test('Shodan with nothing stored opens nothing, so it stays read only and the switch changes nothing for it', () => {
    const p = preview('shodan-axi', {})
    expect(p.lists.opens).toEqual([])
    expect(p.changes).toBe(false)
    expect(readOnlyAfter(adapter('shodan-axi'), p)).toBe(true)
    // The switch is still offered, because once a kind's settings object exists it opens that kind.
    expect(restrictMatters(adapter('shodan-axi'), 'shodan-axi')).toBe(true)
    expect(listOf(preview('shodan-axi', { sessions: { maxRequests: 10 } }), 'stream (OP-046)')).toEqual(['opens'])
  })

  test('Falcon RTR settings are explained next to rtr run, and the legacy write switch already allows rtr run', () => {
    const p = preview('falcon-axi', { writes: { allowWrites: true, operations: ['rtr run'] }, rtr: { enabled: false } })
    expect(entry(p, 'rtr run')!.note).toContain('Falcon also needs RTR on and the command in its RTR command list: RTR off, 0 commands before, RTR on, 15 commands after.')
    for (const c of offeredCommands('falcon-axi').filter(c => c !== 'rtr run')) expect(entry(p, c)!.note ?? '', c).not.toContain('RTR')
    const legacy = preview('falcon-axi', { allowWrites: true })
    expect(entry(legacy, 'rtr run')!.note).toContain('Its own check allows it before and after.')
    expect(listOf(legacy, 'search start')).toEqual(['opens'])
  })

  test('Check Point event actions stored under a write switch that is off become active, and the command depends on the action named', () => {
    const stored = { writes: { allowWrites: false, operations: ['event.action.synthetic'] } }, p = preview('checkpoint-axi', stored)
    expect(listOf(p, 'event action')).toEqual(['depends'])
    expect(entry(p, 'event action')!.note).toContain('Allowed event actions: none before, event.action.synthetic after.')
    expect(limitsThatStillApply(adapter('checkpoint-axi'), 'checkpoint-axi', stored).storedSettings).toEqual([{ command: 'event action', effect: 'write', note: 'Allowed event actions: event.action.synthetic.' }])
    expect(listOf(preview('checkpoint-axi', {}), 'event action')).toEqual(['refused'])
  })

  test('the Azure preview says for every named write whether a stored list or Azure decides its scope', () => {
    const named = ['tag update', 'security alert update', 'defender alerts update', 'sentinel incident update', 'sentinel incident comment create', 'network nsg rule create']
    const none = 'Stored subscriptions: none, so it is refused with Restrict commands on, and Azure decides which scopes it may change with it off.'
    const notes = (stored: Record<string, unknown>) => { const p = preview('az-axi', stored); return Object.values(p.lists).flat().filter(e => e.note?.includes('Stored subscriptions')) }
    for (const [stored, text] of [[{}, none], [{ subscriptions: ['a'] }, 'Stored subscriptions: 1, and it may change only that one.'], [{ subscriptions: ['a', 'b'] }, 'Stored subscriptions: 2, and it may change only those.']] as const) {
      expect(notes(stored).map(e => e.command).sort()).toEqual([...named].sort())
      for (const e of notes(stored)) expect(e.note, e.command).toContain(text)
    }
    const kept = (stored: Record<string, unknown>) => limitsThatStillApply(adapter('az-axi'), 'az-axi', stored).storedSettings.map(e => e.command).sort()
    expect(kept({})).toEqual([])
    expect(kept({ allowWrites: true })).toEqual([])
    expect(kept({ subscriptions: ['a'] })).toEqual([...named].sort())
    expect(kept({ subscriptions: [] })).toEqual([])
  })

  test('the Azure preview lists every command, reads included, as refused where the stored settings name no scope', () => {
    const all = offeredCommands('az-axi').sort(), lists = (p: RestrictPreview) => Object.fromEntries(Object.entries(p.lists).filter(([, l]) => l.length).map(([k, l]) => [k, l.map(e => e.command).sort()]))
    const named = ['defender alerts update', 'network nsg rule create', 'security alert update', 'sentinel incident comment create', 'sentinel incident update', 'tag update'], never = preview('az-axi', {}).lists.refused.map(e => e.command), others = all.filter(c => ![...named, ...never].includes(c))
    expect(others).toEqual(expect.arrayContaining(['account list', 'api', 'home']))
    const none = 'Stored subscriptions: a list that names none, so every Azure call is refused with Restrict commands off, reads included.'
    const empty = preview('az-axi', { subscriptions: [] })
    expect(lists(empty)).toEqual({ closes: others, refused: [...named, ...never].sort() })
    for (const e of Object.values(empty.lists).flat()) expect(e.note, e.command).toBe(none)
    expect(empty).toMatchObject({ changes: true, writableAfter: false })
    expect(lists(preview('az-axi', { allowWrites: true, subscriptions: [] }))).toEqual({ refused: all })
    // Writes on without a list refuses every call while Restrict commands is on.
    expect(lists(preview('az-axi', { allowWrites: true }))).toEqual({ opens: [...named, ...others].sort(), refused: never.sort() })
    const still = limitsThatStillApply(adapter('az-axi'), 'az-axi', { subscriptions: [] })
    expect(still.stillRefused.map(e => e.command).sort()).toEqual(all)
    expect(still.stillRefused.every(e => e.note === none)).toBe(true)
  })

  test.each([false, true])('Tenable raw write is an open passthrough, and the retired raw-write selection changes and explains nothing with writes %s', allowWrites => {
    const stored = { writes: { allowWrites, operations: ['raw-write'] } }, p = preview('tenable-axi', stored)
    expect(listOf(p, 'raw write')).toEqual(['unchanged'])
    expect(entry(p, 'raw write')!.note).toBeUndefined()
    expect(p.settingChanges).toEqual([])
    expect(limitsThatStillApply(adapter('tenable-axi'), 'tenable-axi', stored).storedSettings).toEqual([])
  })

  test('the bare tool name is listed as home, never as an empty command that keeps its limits', () => {
    for (const tool of Object.keys(toolManifests) as ToolName[]) expect(offeredCommands(tool), tool).not.toContain('')
    expect(listOf(preview('technitium-axi', {}), 'home')).toEqual(['unchanged'])
    for (const tool of ['unifi-axi', 'technitium-axi', 'shodan-axi', 'gitea-axi'] as const) expect(limitsThatStillApply(adapter(tool), tool, {}).keptCommands.map(c => JSON.stringify(c)).join(), tool).not.toMatch(/""|"home"/)
  })

  test('a Technitium write needs both write lists, so one list alone opens nothing before the switch', () => {
    // A command that handles credentials keeps its stored settings, so the case takes an ordinary write.
    const rows = toolManifests['technitium-axi'].commands as readonly { command: string; operation?: string; effect?: string }[]
    const { command, operation: op } = rows.find(r => r.effect === 'write' && r.operation && toolWriteCatalogues['technitium-axi']!.includes(r.operation) && !protectedCommand('technitium-axi', r.command)) as { command: string; operation: string }
    const hostOff = preview('technitium-axi', { writes: { allowWrites: true, operations: [op] }, hostWrites: { allowWrites: false, operations: [op] } })
    expect(entry(hostOff, command)!.note).toContain('Its own check refuses it before and allows it after.')
    const both = preview('technitium-axi', { writes: { allowWrites: true, operations: [op] }, hostWrites: { allowWrites: true, operations: [op] } })
    expect(entry(both, command)!.note).toContain('Its own check allows it before and after.')
  })
})

describe('whether the switch matters, and what still applies', () => {
  test('tools the switch changes nothing for, and Kubernetes, which keeps its limits, get no switch', () => {
    expect(restrictMatters(adapter('ldap-axi'), 'ldap-axi')).toBe(false)
    expect(restrictMatters(adapter('rest-axi'), 'rest-axi')).toBe(false)
    expect(restrictMatters(adapter('kubernetes-axi'), 'kubernetes-axi')).toBe(false)
    for (const tool of tools.filter(t => t !== 'ldap-axi' && t !== 'rest-axi')) expect(restrictMatters(adapter(tool), tool), tool).toBe(true)
  })

  test('SSH opens only closing a delegated connection, and its commands stay open passthroughs', () => {
    const p = preview('ssh-axi', {})
    expect(p.lists.opens.map(e => e.command)).toEqual(['connection close'])
    expect(listOf(p, 'exec')).toEqual(['unchanged'])
  })

  test('the commands that handle credentials keep their stored settings and are listed as still applying', () => {
    const kept = limitsThatStillApply(adapter('vectra-axi'), 'vectra-axi', {}).keptCommands
    expect(kept.length).toBeGreaterThan(0)
    for (const c of kept) expect(offeredCommands('vectra-axi')).toContain(c)
  })
})
