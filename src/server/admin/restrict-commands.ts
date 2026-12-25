import { ArtiumError } from '../../shared/errors.js'
import { toolAllowsWrites, toolWriteAllowList, checkpointEventActionOperation, transferCommand, transferOperations, transferTool } from '../../shared/api.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { shodanCollectionStream, shodanOperationCatalogues } from '../../shared/shodan-operations.js'
import { shodanWriteCommands, shodanWriteGrants, type ShodanWriteCommand } from '../../shared/shodan-write.js'
import { azureWriteScope } from '../adapters/az.js'
import { mgManifest } from '../adapters/mg.js'
import type { Adapter } from '../adapters/types.js'
import { mayShowSecrets, settingsKeptTools } from '../policy/credential-commands.js'
import { shodanOperationsAllowed, toolReadOnly, type ShodanOperations } from '../policy/policy.js'
import { beyondtrustDeleteCommand, prepareLimitRefusal, settingsPastSecondGate, toolLimits } from '../policy/tool-limits.js'
import { commandAnswerSettings, keepsStoredSettings, type CallAnswerSettings, type ToolSettings } from '../policy/tool-settings.js'
import type { ToolName } from '../store/credential-store.js'

// What "Restrict commands" and "Show secrets" change for a tool, asked command by command of the run's own steps with the settings before and after the switch, so the preview never keeps a second copy of the rules.

/**
 * How the run answers one command from its name alone. `depends` means part of the answer needs the request, and `reason` says which part.
 * `step` is the answer of the command's own limit check when it ran from the name alone, and `kept` says the command keeps today's stored settings whatever the switch says.
 */
export interface CommandDecision {
  command: string; effect: 'read' | 'write'; answer: 'allowed' | 'refused' | 'depends'; reason?: string; step?: 'allowed' | 'refused'; open: boolean; kept: boolean; note?: SettingNote
  /** The settings the run applied, as text, so a command whose answer needs the request counts as a change only where they differ. */
  settings: string
  /** Set on a hosted Shodan command whose request names further operations, so its `settings` are the ones of them that are listed. */
  batch?: boolean
  /** Set when the settings refuse every call of the tool, so the request decides nothing. */
  refusesAll?: true
}
/** A setting the command also needs, with its value in words. */
export interface SettingNote { label: string; value: string }
/** The settings the run applies to a call of the commands, and whether it tells the tool to show secrets, before or after the switch. */
export type SettingsFor = (commands: readonly string[]) => CallAnswerSettings

const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const
type ManifestRow = { command: string; operation?: string; effect?: string }
const manifestRows = (tool: ToolName) => sections.flatMap(s => ((toolManifests[tool] as Partial<Record<typeof sections[number], readonly ManifestRow[]>>)[s] ?? []).map(r => ({ ...r, stream: s === 'streamCommands' })))
// A Shodan stream with an operation code is started through a stream session, so it is offered as the hosted entries below, not as a command.
const shodanOperationCode = /^OP-\d{3}$/
// An ordinary run refuses a blocked command, so it is offered only where an authenticated transfer runs it instead.
const neverRuns = (tool: ToolName, r: ManifestRow) => r.effect === 'blocked' && !transferOperations.some(o => transferTool(o) === tool && transferCommand(o) === r.command)
/** Every command the tool offers through Artium, by name, and for Shodan every session, scan, write and export it runs itself, named with the operations each needs. */
export function offeredCommands(tool: ToolName): string[] {
  const rows = manifestRows(tool).filter(r => !neverRuns(tool, r) && !(tool === 'shodan-axi' && r.stream && shodanOperationCode.test(r.operation ?? '')))
  return [...new Set([...rows.map(r => r.command || 'home'), ...shodanEntries(tool).map(e => e.command)])]
}
// Some tools list their dashboard as the bare tool name, which a run also calls home.
const bareHome = (tool: ToolName, command: string) => command === 'home' && !manifestRows(tool).some(r => r.command === 'home')
type ShodanGrants = Partial<Record<keyof ShodanOperations, readonly string[]>>
/** A command Artium runs for Shodan itself, with every operation a run asks the lists for and the ones only its request shows. */
interface ShodanEntry { command: string; effect: 'read' | 'write'; needs: ShodanGrants; byRequest: readonly string[] }
const shodanEntry = (name: string, effect: 'read' | 'write', needs: ShodanGrants, byRequest: readonly string[] = []): ShodanEntry => ({ command: `${name} (${Object.values(needs).flat().join(', ')})`, effect, needs, byRequest })
const shodanWriteEntry = (command: ShodanWriteCommand, flag = ''): ShodanEntry => { const { needs, byRequest } = shodanWriteGrants(command, flag === ' --vulns'); return shodanEntry(command + flag, 'write', { writes: needs }, byRequest) }
const shodanHosted: readonly ShodanEntry[] = [
  ...shodanOperationCatalogues.streams.map(o => shodanEntry(o.label, 'read', { streams: [o.id] })),
  ...shodanOperationCatalogues.scans.flatMap(o => [shodanEntry(o.label, 'write', { scans: [o.id] }), shodanEntry(`${o.label} --wait`, 'write', { scans: [o.id], streams: [shodanCollectionStream] })]),
  ...(Object.keys(shodanWriteCommands) as ShodanWriteCommand[]).flatMap(c => [shodanWriteEntry(c), ...(c === 'alert ignore' ? [shodanWriteEntry(c, ' --vulns')] : [])]),
  ...shodanOperationCatalogues.exports.map(o => shodanEntry(o.label, 'write', { exports: [o.id] })),
]
const shodanEntries = (tool: ToolName) => tool === 'shodan-axi' ? shodanHosted : []
/** The answer of the check the Shodan bindings make, which takes every operation of a run together. */
function shodanDecision({ command, effect, needs, byRequest }: ShodanEntry, settings: ToolSettings): CommandDecision {
  const allows = (grants: ShodanGrants) => (Object.keys(grants) as (keyof ShodanOperations)[]).every(kind => shodanOperationsAllowed(settings, kind, grants[kind]!))
  const step = allows(needs) ? 'allowed' as const : 'refused' as const, base = { command, effect, step, open: false, kept: false }
  if (!byRequest.length) return { ...base, answer: step, settings: '' }
  const listed = step === 'allowed' ? byRequest.filter(o => allows({ writes: [o] })) : []
  return { ...base, batch: true, answer: step === 'allowed' && listed.length < byRequest.length ? 'depends' : step, settings: `${step} ${listed.join(' ')}`, reason: `Its file may also need ${byRequest.join(', ')}, and each one it needs must be allowed too.` }
}

const limitRefusal = (e: unknown) => e instanceof ArtiumError && e.code === 'FLAG_BLOCKED'
/** The answer of a limit check, or undefined when it needs the request. */
export const stepOf = (check: () => void): 'allowed' | 'refused' | undefined => { try { check(); return 'allowed' } catch (e) { return limitRefusal(e) ? 'refused' : undefined } }
const fromName = 'Artium checks it with the request\'s arguments.'
/** How the run answers the command from its name alone with the settings, through the adapter's own classify, limit and prepare steps. */
function decide(adapter: Adapter<unknown>, command: string, settings: ToolSettings): Omit<CommandDecision, 'kept' | 'note' | 'settings'> {
  const args = bareHome(adapter.name, command) ? [] : command.split(' '), dependent = adapter.argumentDependentCommands
  let cls: { command: string; effect: 'read' | 'write' }
  try { cls = adapter.classify(args) } catch (e) { return limitRefusal(e) ? { command, effect: 'write', answer: 'refused', open: false } : { command, effect: 'write', answer: 'depends', reason: 'Artium classifies it only with the request\'s arguments.', open: false } }
  const open = !!adapter.openPassthroughs?.includes(cls.command), base = { command, effect: cls.effect, open }
  if (dependent === 'all' || dependent.includes(command) || dependent.includes(cls.command)) return { ...base, effect: 'write', answer: 'depends', reason: 'Whether it writes depends on the request\'s arguments.' }
  let answer: ReturnType<typeof toolLimits>
  try { answer = toolLimits(adapter, args, undefined, settings) } catch (e) { return limitRefusal(e) ? { ...base, answer: 'refused' } : { ...base, answer: 'depends', reason: fromName } }
  const own = answer.command.refusal, nested = answer.nested.find(o => o.refusal !== undefined)?.refusal
  if ((own !== undefined && !limitRefusal(own)) || (nested !== undefined && !limitRefusal(nested))) {
    // The check needs the request. The adapter's own check of the operation alone, which the run uses for nested operations, still says what the settings give.
    const alone = adapter.authorizeOperation && own !== undefined && !limitRefusal(own) ? stepOf(() => adapter.authorizeOperation!(cls.command, settings)) : undefined
    return { ...base, answer: 'depends', reason: fromName, ...(alone ? { step: alone } : {}) }
  }
  const step = answer.refusal === undefined ? 'allowed' as const : 'refused' as const
  // An adapter whose check reads the request's arguments answers the operation alone too. Where the two differ, the arguments decide.
  if (cls.effect === 'write' && !open && adapter.authorizeOperation && stepOf(() => adapter.authorizeOperation!(cls.command, settings)) !== (own === undefined ? 'allowed' : 'refused')) return { ...base, answer: 'depends', reason: 'Its limit depends on the request\'s arguments.' }
  if (answer.dependsOn) return { ...base, answer: 'depends', reason: answer.dependsOn, step }
  const prepared = prepareLimitRefusal(adapter, args, undefined, settings)
  if (prepared !== undefined && !limitRefusal(prepared)) return { ...base, answer: 'depends', reason: 'Artium checks part of its limits with the request\'s arguments when it prepares the call.', step }
  return { ...base, answer: step === 'allowed' && prepared === undefined ? 'allowed' : 'refused', step }
}

const onOff = (on: boolean) => on ? 'on' : 'off'
/** The Check Point event actions the settings allow. Each is named in the allow-list and no catalogue lists them. */
export const allowedEventActions = (tool: ToolName, settings: ToolSettings): string[] =>
  tool === 'checkpoint-axi' && toolAllowsWrites(tool, settings) ? (toolWriteAllowList(tool, settings) ?? []).filter(o => checkpointEventActionOperation.test(o)).sort() : []

// A raw api write is limited by neither the list nor the write switch.
const azureNamedWrites = new Set(manifestRows('az-axi').filter(r => r.effect !== 'read' && r.command !== 'api').map(r => r.command))
/**
 * What a command also needs from settings that the vendor's tool reads itself, or that the run reads beyond the command's name:
 * the stored Azure subscriptions, the Microsoft Graph pack, BeyondTrust's delete switch, Falcon's RTR switch and command list, and the Check Point event actions.
 */
function noteFor(tool: ToolName, command: string, settings: ToolSettings): SettingNote | undefined {
  if (tool === 'az-axi') {
    const { subscriptions: list } = settings, label = 'Stored subscriptions', named = Array.isArray(list) ? list.length : 0
    if (list !== undefined && !named) return { label, value: 'a list that names none, so every Azure call is refused with Restrict commands off, reads included' }
    if (azureNamedWrites.has(command)) return { label, value: named ? `${named}, and it may change only ${named === 1 ? 'that one' : 'those'}` : 'none, so it is refused with Restrict commands on, and Azure decides which scopes it may change with it off' }
  }
  if (tool === 'mg-axi') {
    const pack = (mgManifest.commandPacks as Record<string, string | undefined>)[command]
    return pack ? { label: `Needs the ${pack} pack`, value: onOff(Array.isArray(settings.enabledPacks) && settings.enabledPacks.includes(pack)) } : undefined
  }
  if (tool === 'beyondtrust-axi' && beyondtrustDeleteCommand(command)) return { label: 'Needs Allow deletes', value: onOff((settings.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes === true) }
  if (tool === 'falcon-axi' && command === 'rtr run') {
    const rtr = settings.rtr as { enabled?: unknown; commands?: unknown } | undefined, commands = Array.isArray(rtr?.commands) ? rtr.commands.length : 0
    return { label: 'Falcon also needs RTR on and the command in its RTR command list', value: `RTR ${onOff(rtr?.enabled === true)}, ${commands === 1 ? '1 command' : `${commands} commands`}` }
  }
  if (tool === 'checkpoint-axi' && command === 'event action') {
    const actions = allowedEventActions(tool, settings)
    return { label: 'Allowed event actions', value: actions.length ? actions.join(', ') : 'none' }
  }
  return undefined
}

/**
 * The run's answer for every command the tool offers, with the settings `settingsFor` gives each call.
 * Undefined when the tool's adapter is not installed, so nothing can be asked.
 */
export function commandDecisions(adapter: Adapter<unknown> | undefined, tool: ToolName, settingsFor: SettingsFor): CommandDecision[] | undefined {
  if (!adapter || adapter.name !== tool) return undefined
  const hosted = new Map(shodanEntries(tool).map(e => [e.command, e]))
  const decisions = offeredCommands(tool).map((command): CommandDecision => {
    // Shodan sessions, scans, writes and exports are started through their bindings, never through a tool call.
    const entry = hosted.get(command); if (entry) return shodanDecision(entry, settingsFor([]).native)
    const { native, vendorDecides } = settingsFor([command]), settings = settingsPastSecondGate(tool, native), note = noteFor(tool, command, settings)
    // Azure settings that name no scope refuse the whole call, whatever the command.
    const none = tool === 'az-axi' && azureWriteScope(settings, vendorDecides) === 'nobody'
    return { ...decide(adapter, command, settings), ...(none ? { answer: 'refused', step: 'refused', refusesAll: true } as const : {}), kept: !vendorDecides && keepsStoredSettings(tool, command), ...(note ? { note } : {}), settings: JSON.stringify(settings) }
  })
  return toolToldShowSecrets(adapter) ? [...decisions, secretValuesDecision(settingsFor([]).showSecrets === true)] : decisions
}
/** Whether the installed version of the tool has its own setting to show the secrets it returns. */
export const toolKnowsShowSecrets = (adapter: Adapter<unknown> | undefined): boolean => (adapter?.knowsShowSecrets ?? adapter?.credentialProfile?.knowsShowSecrets) === true
/** Whether such a tool is ever told to show them: not when its named commands can return a credential of the account Artium signs in with. */
export const toolToldShowSecrets = (adapter: Adapter<unknown> | undefined): boolean => !!adapter && toolKnowsShowSecrets(adapter) && mayShowSecrets(adapter.name, [])
/** The name of the entry for the secrets such a tool returns, which it hides unless it is told to show them. */
export const secretValues = 'Secret values in the tool\'s output'
const secretValuesDecision = (shown: boolean): CommandDecision => { const answer = shown ? 'allowed' as const : 'refused' as const; return { command: secretValues, effect: 'read', answer, step: answer, open: false, kept: false, settings: '' } }

export type PreviewList = 'opens' | 'closes' | 'unchanged' | 'refused' | 'depends'
/** `changed` marks a command that depends on the request and gets other settings after the switch, so some request can get another answer. */
export interface PreviewEntry { command: string; effect: 'read' | 'write'; note?: string; changed?: true }
export interface RestrictPreview {
  /** Set when the preview cannot be worked out for the tool, and then every list is empty. */
  unavailable?: string
  lists: Record<PreviewList, PreviewEntry[]>
  /** Whether a Read/write holder can change something after the switch, beyond the tool's open passthroughs. */
  writableAfter: boolean
  /** Commands whose answer stays the same but a setting they also need changes, such as Falcon's rtr run. Each is also in its own list. */
  settingChanges: PreviewEntry[]
  /** Whether anything opens, closes, may change with the request, or changes a setting a command also needs. */
  changes: boolean
}
const emptyLists = (): Record<PreviewList, PreviewEntry[]> => ({ opens: [], closes: [], unchanged: [], refused: [], depends: [] })
const stepWords = (s: CommandDecision['step']) => s === 'allowed' ? 'allows it' : 'refuses it'
/** Why a command depends on the request, and what its own check says before and after when it ran. */
function dependsNote(b: CommandDecision, a: CommandDecision): string {
  const reason = a.reason ?? b.reason ?? fromName
  const step = b.step && a.step ? (b.step === a.step ? ` Its own check ${stepWords(a.step)} before and after.` : ` Its own check ${stepWords(b.step)} before and ${stepWords(a.step)} after.`) : ''
  return `${reason}${step}`
}
/** A note that reads the settings, said once when it stays the same and as before and after when it changes. */
const noteOf = (b: CommandDecision, a: CommandDecision): string | undefined => {
  const n = a.note ?? b.note; if (!n) return undefined
  return b.note?.value === a.note?.value ? `${n.label}: ${n.value}.` : `${n.label}: ${b.note?.value ?? 'none'} before, ${a.note?.value ?? 'none'} after.`
}

/** Sorts each command into exactly one list by comparing the run's answers before and after the switch. */
export function comparePreview(before: readonly CommandDecision[] | undefined, after: readonly CommandDecision[] | undefined): RestrictPreview {
  if (!before || !after) return { unavailable: 'The tool is not installed on this server, so Artium cannot ask it what each command needs.', lists: emptyLists(), settingChanges: [], writableAfter: false, changes: false }
  const lists = emptyLists(), was = new Map(before.map(d => [d.command, d]))
  if (before.length !== after.length || after.some(d => !was.has(d.command))) throw new ArtiumError('INTERNAL_ERROR', 'The commands before and after the switch differ.')
  let changes = false; const settingChanges: PreviewEntry[] = []
  // Where the other side refuses every call, a command that depends on the request is listed by what its own check says.
  const against = (d: CommandDecision, other: CommandDecision): CommandDecision => d.answer === 'depends' && other.refusesAll ? { ...d, answer: d.step ?? 'allowed' } : d
  for (const decided of after) {
    const old = was.get(decided.command)!, a = against(decided, old), b = against(old, decided), note = noteOf(b, a)
    const entry = (why?: string): PreviewEntry => { const text = [why, note].filter(Boolean).join(' '); return { command: a.command, effect: a.effect, ...(text ? { note: text } : {}) } }
    if (a.answer === 'depends' || b.answer === 'depends') { const changed = a.settings !== b.settings; lists.depends.push({ ...entry(dependsNote(b, a)), ...(changed ? { changed: true as const } : {}) }); changes ||= changed }
    else if (b.answer === a.answer) { const e = entry(); lists[a.answer === 'allowed' ? 'unchanged' : 'refused'].push(e); if (b.note?.value !== a.note?.value) { settingChanges.push(e); changes = true } }
    else { lists[a.answer === 'allowed' ? 'opens' : 'closes'].push(entry()); changes = true }
  }
  const writableAfter = after.some(d => d.effect === 'write' && !d.open && (d.answer === 'allowed' || (d.answer === 'depends' && d.step !== 'refused')))
  return { lists, settingChanges, writableAfter, changes }
}

const ask = (adapter: Adapter<unknown> | undefined, tool: ToolName, stored: Record<string, unknown>, unrestricted: boolean, showSecrets: boolean) =>
  commandDecisions(adapter, tool, commands => commandAnswerSettings(tool, stored, unrestricted, commands, showSecrets))
/** What turning "Restrict commands" off would change for the tool with these stored settings and "Show secrets" choice, from the run's answers with the switch on and off. */
export const restrictPreview = (adapter: Adapter<unknown> | undefined, tool: ToolName, stored: Record<string, unknown>, showSecrets = false): RestrictPreview =>
  comparePreview(ask(adapter, tool, stored, false, showSecrets), ask(adapter, tool, stored, true, showSecrets))
/** What turning "Show secrets" on would change for the tool with these stored settings, with "Restrict commands" off (`unrestricted`) or on. */
export const showSecretsPreview = (adapter: Adapter<unknown> | undefined, tool: ToolName, stored: Record<string, unknown>, unrestricted: boolean): RestrictPreview =>
  onlyChanged(comparePreview(ask(adapter, tool, stored, unrestricted, false), ask(adapter, tool, stored, unrestricted, true)))
/** The preview with only the commands that depend on the request and can get another answer. "Show secrets" changes a few commands, so naming every one that depends on its request would hide them. */
export const onlyChanged = (p: RestrictPreview): RestrictPreview => ({ ...p, lists: { ...p.lists, depends: p.lists.depends.filter(e => e.changed) } })

// Shodan opens a kind of operation only where its settings object, with its budgets, exists, so the switch can matter for it only once those objects are there.
const shodanPolicyObjects = (tool: ToolName): Record<string, unknown> => tool === 'shodan-axi' ? Object.fromEntries(['sessions', 'scans', 'writes', 'exports'].map(p => [p, {}])) : {}
const matters = new WeakMap<Adapter<unknown>, boolean>(), secretsMatter = new WeakMap<Adapter<unknown>, boolean>()
/**
 * Whether "Restrict commands" can change anything for the tool, starting from no stored limits and the settings objects it needs.
 * With "Show secrets" on it always can where that switch matters, because it decides whether the choice has an effect.
 */
export function restrictMatters(adapter: Adapter<unknown> | undefined, tool: ToolName, showSecrets = false): boolean {
  if (settingsKeptTools[tool] || !adapter) return false
  let m = matters.get(adapter); if (m === undefined) matters.set(adapter, m = restrictPreview(adapter, tool, shodanPolicyObjects(tool)).changes)
  return m || showSecrets && showSecretsMatters(adapter, tool)
}
/** Whether "Show secrets" can change anything for the tool, with "Restrict commands" off and no stored limits. With "Restrict commands" on it changes nothing. */
export function showSecretsMatters(adapter: Adapter<unknown> | undefined, tool: ToolName): boolean {
  if (settingsKeptTools[tool] || !adapter) return false
  let m = secretsMatter.get(adapter); if (m === undefined) secretsMatter.set(adapter, m = showSecretsPreview(adapter, tool, shodanPolicyObjects(tool), true).changes)
  return m
}

/** Whether the tool can change anything with the settings after the switch, as the tool lists and headers say it. */
export const readOnlyAfter = (adapter: Adapter<unknown> | undefined, preview: RestrictPreview): boolean => toolReadOnly(adapter, preview.writableAfter)

export interface LimitsThatStillApply { unavailable?: string; keptCommands: string[]; stillRefused: PreviewEntry[]; depends: PreviewEntry[]; storedSettings: PreviewEntry[] }
/**
 * The stored limits that still decide something while "Restrict commands" is off and in effect, from the same answers:
 * the commands that keep their stored settings, without the reads that run with nothing stored, the commands still refused, the ones whose answer needs the request,
 * and the commands whose setting note still reads a stored value, found by asking again as if nothing were stored.
 */
export function limitsThatStillApply(adapter: Adapter<unknown> | undefined, tool: ToolName, stored: Record<string, unknown>, showSecrets = false): LimitsThatStillApply {
  const after = (from: Record<string, unknown>) => ask(adapter, tool, from, true, showSecrets)
  const preview = restrictPreview(adapter, tool, stored, showSecrets), decided = after(stored), blank = new Map(after({})?.map(d => [d.command, d]) ?? [])
  const kept = new Set(decided?.filter(d => d.kept && !(d.effect === 'read' && blank.get(d.command)?.answer === 'allowed')).map(d => d.command) ?? []), notKept = (e: PreviewEntry) => !kept.has(e.command)
  const storedSettings = (decided ?? []).filter(d => !d.kept && d.answer !== 'refused' && d.note && d.note.value !== blank.get(d.command)?.note?.value).map(d => ({ command: d.command, effect: d.effect, note: `${d.note!.label}: ${d.note!.value}.` }))
  return { ...(preview.unavailable ? { unavailable: preview.unavailable } : {}), keptCommands: [...kept].sort(), stillRefused: [...preview.lists.refused, ...preview.lists.closes].filter(notKept), depends: preview.lists.depends.filter(notKept), storedSettings }
}
