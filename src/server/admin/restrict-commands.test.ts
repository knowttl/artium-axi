import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'
import { toolSchema } from '../../shared/cli-api.js'
import { ArtiumError } from '../../shared/errors.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { userGrantPolicies } from '../../shared/user-grants.js'
import { createServerAdapters } from '../adapters/all.js'
import { AzureTokenCache } from '../adapters/azure-token-cache.js'
import type { Adapter } from '../adapters/types.js'
import mainAnswers from '../../../test/fixtures/main-command-answers.json' with { type: 'json' }
import { confidentialReads, credentialCommands, moreCredentialCommands, protectedCommand, setOnlyCommands, settingsKeptTools } from '../policy/credential-commands.js'
import { shodanOperationsAllowed, toolWriteCatalogues } from '../policy/policy.js'
import { prepareLimitRefusal, toolLimits } from '../policy/tool-limits.js'
import { toolProcessSettings, toolsKnowingShowSecrets, type ToolSettings } from '../policy/call-settings.js'
import { commandSettings, keepsStoredSettings, toolSettings } from '../policy/tool-settings.js'
import { createCredentialStore, openStore } from '../store/db.js'
import { EnvironmentKeyProvider } from '../store/key-provider.js'
import { SshHosts } from '../store/ssh-hosts.js'
import type { ToolName } from '../store/credential-store.js'
import { limitsThatStillApply, offeredCommands, readOnlyAfter, restrictMatters, restrictPreview, secretValues, showSecretsPreview, type PreviewList, type RestrictPreview } from './restrict-commands.js'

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
const shodanOperations = new Map<string, { kind: 'streams' | 'scans' | 'writes' | 'exports'; id: string }>(Object.entries(userGrantPolicies['shodan-axi']!).flatMap(([policy, p]) => p.operations.map(o => [`${o.label} (${o.id})`, { kind: ({ sessions: 'streams', scans: 'scans', writes: 'writes', exports: 'exports' } as const)[policy as 'sessions']!, id: o.id }] as const)))
/** Whether the tool lists home as a command. The others list their dashboard as the bare tool name, which runs without arguments. */
const namesHome = (tool: ToolName) => (toolManifests[tool] as { commands?: readonly { command: string }[] }).commands?.some(r => r.command === 'home') ?? false
/** The run's answer for the command's name alone, asked of its own steps. */
function oracle(a: Adapter<unknown>, command: string, s: ToolSettings): Answer {
  const shodan = a.name === 'shodan-axi' ? shodanOperations.get(command) : undefined
  if (shodan) return shodanOperationsAllowed(s, shodan.kind, [shodan.id]) ? 'allowed' : 'refused'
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
const expectedList = (before: Answer, after: Answer): PreviewList =>
  before === 'depends' || after === 'depends' ? 'depends' : before === after ? (after === 'allowed' ? 'unchanged' : 'refused') : after === 'allowed' ? 'opens' : 'closes'

/** Both switches: "Restrict commands" off (`unrestricted`) or in effect, and "Show secrets" on or off. */
type Switches = { unrestricted: boolean; showSecrets: boolean }
// The tool is told to show the secrets it returns only on the vendor's path with "Show secrets" on, and only a version that knows the setting hides them otherwise.
const showsSecrets = (tool: ToolName, w: Switches) => w.unrestricted && w.showSecrets && !settingsKeptTools[tool] && toolsKnowingShowSecrets.has(tool)
const withoutShow = (s: ToolSettings) => { const { showSecrets: _, ...rest } = s; return rest as ToolSettings }
/** The run's answer with the settings the tool process would get with the switches. */
function runAnswer(tool: ToolName, stored: Record<string, unknown>, c: string, w: Switches): Answer {
  if (c === secretValues) return showsSecrets(tool, w) ? 'allowed' : 'refused'
  // A Shodan session, scan, write or export binding takes the tool's settings for no command in particular.
  const commands = tool === 'shodan-axi' && shodanOperations.has(c) ? [] : [c]
  return oracle(adapter(tool), c, withoutShow(commandSettings(tool, stored, w.unrestricted, commands, w.showSecrets)))
}
/** Every offered command sits in exactly one list, and in the list the run's own answers before and after put it. */
function checkAgainstRun(tool: ToolName, stored: Record<string, unknown>, context: string, from: Switches = { unrestricted: false, showSecrets: false }, to: Switches = { unrestricted: true, showSecrets: false }): void {
  const p = from.showSecrets === to.showSecrets ? restrictPreview(adapter(tool), tool, stored, to.showSecrets) : showSecretsPreview(adapter(tool), tool, stored, to.unrestricted)
  const offered = [...offeredCommands(tool), ...toolsKnowingShowSecrets.has(tool) ? [secretValues] : []]
  expect(p.unavailable, context).toBeUndefined()
  const listed = Object.values(p.lists).flat().map(e => e.command)
  expect(listed.length, `${context}: every command once`).toBe(offered.length)
  expect(new Set(listed), `${context}: every command once`).toEqual(new Set(offered))
  const wrong = offered.flatMap(c => {
    const want = expectedList(runAnswer(tool, stored, c, from), runAnswer(tool, stored, c, to)), got = listOf(p, c)
    return got.length === 1 && got[0] === want ? [] : [`${c}: preview ${got.join('+')}, run ${want}`]
  })
  expect(wrong, context).toEqual([])
}
/** Every pair of the four switch combinations that one switch moves between, which is every change a person can make with one switch. */
const switchChanges: [Switches, Switches, string][] = [
  [{ unrestricted: false, showSecrets: false }, { unrestricted: true, showSecrets: false }, 'Restrict commands off, Show secrets off'],
  [{ unrestricted: false, showSecrets: true }, { unrestricted: true, showSecrets: true }, 'Restrict commands off, Show secrets on'],
  [{ unrestricted: false, showSecrets: false }, { unrestricted: false, showSecrets: true }, 'Show secrets on, Restrict commands on'],
  [{ unrestricted: true, showSecrets: false }, { unrestricted: true, showSecrets: true }, 'Show secrets on, Restrict commands off'],
]

const tools = toolSchema.options.filter(t => !settingsKeptTools[t])

describe('every command the tool offers', () => {
  test('is in exactly one list, for every tool, with nothing stored and with every limit opened', () => {
    for (const tool of tools) {
      for (const [from, to, change] of switchChanges) {
        checkAgainstRun(tool, {}, `${tool} with nothing stored, ${change}`, from, to)
        checkAgainstRun(tool, withoutShow(commandSettings(tool, tool === 'shodan-axi' ? { sessions: {}, scans: {}, writes: {}, exports: {} } : {}, true, [])), `${tool} with every limit opened, ${change}`, from, to)
      }
    }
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
    db.prepare("UPDATE access_settings SET access_model = 'trial'").run()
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
      for (const policy of ['sessions', 'scans', 'writes', 'exports']) if (r() < 0.5) s[policy] = { grants: { 'synthetic-person': userGrantPolicies['shodan-axi']![policy]!.operations.slice(0, 1).map(o => o.id) }, maxRequests: 10, maxScanCredits: 10 }
      if (r() < 0.7) {
        const codes = (policy: string) => { const all = userGrantPolicies['shodan-axi']![policy]!.operations.map(o => o.id); return pick([[], all.filter(() => r() < 0.4), all, ['OP-027', 'OP-030', 'OP-999']]) }
        s.allowedOperations = Object.fromEntries((['streams', 'scans', 'writes', 'exports'] as const).filter(() => r() < 0.7).map(k => [k, codes(k === 'streams' ? 'sessions' : k)]))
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
    case 'ssh-axi': case 'az-axi': case 'ado-axi': return set({}, 'allowWrites', flag())
    case 'beyondtrust-axi': return pick([{}, { writes: set(list(), 'allowDeletes', flag()) }])
    default: return pick([{}, { writes: list() }])
  }
}

describe('the preview against the run, with random stored settings', () => {
  test(`every tool, seed ${seed}`, () => {
    const r = random(seed)
    for (const tool of tools) for (let round = 0; round < (tool === 'proxmox-axi' ? 5 : 25); round++) {
      const stored = storedShape(tool, r), [from, to, change] = switchChanges[round % switchChanges.length]!
      checkAgainstRun(tool, stored, `seed ${seed}, ${tool}, round ${round}, ${change}, stored ${JSON.stringify(stored)}`, from, to)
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

  test('Shodan with nothing stored opens nothing, so it stays read only and the switch changes nothing for it', () => {
    const p = preview('shodan-axi', {})
    expect(p.lists.opens).toEqual([])
    expect(p.changes).toBe(false)
    expect(readOnlyAfter(adapter('shodan-axi'), p)).toBe(true)
    // The switch is still offered, because once a kind's settings object exists it opens that kind.
    expect(restrictMatters(adapter('shodan-axi'), 'shodan-axi')).toBe(true)
    expect(listOf(preview('shodan-axi', { sessions: { grants: {}, maxRequests: 10 } }), 'stream (OP-046)')).toEqual(['opens'])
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

// Recorded from main before "Show secrets" (ed3c52e9): for every tool, the commands that kept their stored settings, the settings the vendor decides
// with nothing stored, and the Restrict commands preview with nothing stored and with every limit opened, without its unchanged list.
type MainAnswers = Record<string, { kept: string[]; vendor: Record<string, unknown>; preview: Record<'nothingStored' | 'everyLimitOpened', Partial<Record<PreviewList, string[]>>> }>
const main = mainAnswers as MainAnswers
const credentialCommandsOf = (tool: ToolName) => [...credentialCommands[tool] ?? [], ...Object.keys(moreCredentialCommands[tool] ?? {}), ...Object.keys(confidentialReads[tool] ?? {})]

describe('with "Show secrets" off, every tool answers as main did', () => {
  test('every command and every credential command keeps the same settings, except the commands that only set a secret, which follow the vendor with Restrict commands off', () => {
    for (const tool of toolSchema.options) {
      const commands = [...new Set([...offeredCommands(tool), ...credentialCommandsOf(tool)])].sort(), setOnly = setOnlyCommands[tool] ?? []
      const kept = commands.filter(c => keepsStoredSettings(tool, c))
      expect(kept, tool).toEqual(main[tool]!.kept.filter(c => !setOnly.includes(c)))
      expect(main[tool]!.kept.filter(c => !kept.includes(c)), tool).toEqual(commands.filter(c => setOnly.includes(c)))
      for (const c of commands) {
        expect(commandSettings(tool, {}, false, [c]), `${tool} ${c} restricted`).toEqual({})
        expect(commandSettings(tool, {}, true, [c]), `${tool} ${c} unrestricted`).toEqual(main[tool]!.kept.includes(c) && !setOnly.includes(c) ? {} : main[tool]!.vendor)
      }
    }
  })

  test('the Restrict commands preview of every tool lists every command as main did, apart from the commands that only set a secret', () => {
    const lists = (p: RestrictPreview, drop: readonly string[]) => Object.fromEntries((Object.keys(p.lists) as PreviewList[]).filter(l => l !== 'unchanged')
      .map(l => [l, p.lists[l].map(e => e.command).filter(c => !drop.includes(c) && c !== secretValues).sort()]).filter(([, v]) => v.length))
    for (const tool of toolSchema.options) {
      const setOnly = setOnlyCommands[tool] ?? [], opened = withoutShow(commandSettings(tool, tool === 'shodan-axi' ? { sessions: {}, scans: {}, writes: {}, exports: {} } : {}, true, []))
      const mainLists = (k: 'nothingStored' | 'everyLimitOpened') => Object.fromEntries(Object.entries(main[tool]!.preview[k]).map(([l, v]) => [l, v!.filter(c => !setOnly.includes(c))]).filter(([, v]) => v.length))
      expect(lists(preview(tool, {}), setOnly), `${tool} with nothing stored`).toEqual(mainLists('nothingStored'))
      expect(lists(preview(tool, opened), setOnly), `${tool} with every limit opened`).toEqual(mainLists('everyLimitOpened'))
    }
  })

  test('a stored "Show secrets" off gives every call the same settings as no stored choice, and the tool process is never told about it', () => {
    db.prepare("UPDATE access_settings SET access_model = 'trial'").run()
    for (const tool of toolSchema.options) for (const restrict of [1, 0]) {
      db.prepare('UPDATE tools SET restrict_commands = ? WHERE name = ?').run(restrict, tool)
      const answers = (stored: string) => {
        db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(stored, tool)
        return [undefined, ...offeredCommands(tool).map(c => [c])].map(commands => { const t = toolSettings(db, tool, commands); return { native: t.native, vendorDecides: t.vendorDecides, process: toolProcessSettings(tool, t) } })
      }
      const absent = answers('{}')
      expect(answers('{"showSecrets":false}'), `${tool} restrict ${restrict}`).toEqual(absent)
      expect(absent.filter(a => Object.hasOwn(a.process, 'showSecrets')), `${tool} restrict ${restrict}`).toEqual([])
    }
    db.prepare("UPDATE tools SET native_settings = '{}', restrict_commands = 1").run()
  })
})

describe('the tools told to show secrets', () => {
  test('are exactly the pinned tools whose installed package publishes showSecrets in its credential schema', () => {
    const packages = join(import.meta.dirname, '..', '..', '..', 'tools', 'node_modules', '@knowttl')
    const publishing = readdirSync(packages).filter(p => existsSync(join(packages, p, 'axi-credential.schema.json')))
      .filter(p => (JSON.parse(readFileSync(join(packages, p, 'axi-credential.schema.json'), 'utf8')) as { properties?: Record<string, unknown> }).properties?.showSecrets !== undefined)
    expect([...toolsKnowingShowSecrets].sort()).toEqual(publishing.sort())
    expect([...toolsKnowingShowSecrets]).toEqual(['beyondtrust-axi'])
  })

  test('no other tool is ever handed showSecrets, whatever both switches say', () => {
    for (const tool of toolSchema.options) for (const c of offeredCommands(tool)) for (const unrestricted of [false, true]) {
      const handed = commandSettings(tool, {}, unrestricted, [c], true)
      expect(Object.hasOwn(handed, 'showSecrets'), `${tool} ${c}`).toBe(unrestricted && toolsKnowingShowSecrets.has(tool) && !keepsStoredSettings(tool, c, true))
    }
  })
})
