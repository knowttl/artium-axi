import type Database from 'better-sqlite3'
import { awxCommandLimits } from '../adapters/awx.js'
import type { Adapter } from '../adapters/types.js'
import { namedWriteAllowed, namedWritesAllowed, parseRawApiRoutes, rawApiCommand, rawApiModeAllows, toolWriteCatalogues } from '../policy/policy.js'
import { rawApiEveryRouteCovered, rawApiRouteCovered, rawApiRouteOverlaps, type RawApiRoutes } from '../policy/raw-api.js'
import { checkOperationLimit, operationLimitAllows, settingsPastSecondGate } from '../policy/tool-limits.js'
import { answerSettingsSnapshot, commandSettings, protectedCommandsRunning, toolSettings, type ToolSettings } from '../policy/tool-settings.js'
import type { ToolName } from '../store/credential-store.js'
import type { InstanceTool } from '../store/role-access.js'
import { canonical, type OperationMeasure } from './access-changes.js'
import { allowedEventActions, commandDecisions, comparePreview, onlyChanged, stepOf, type CommandDecision, type PreviewEntry, type PreviewList, type RestrictPreview } from './restrict-commands.js'

// What an edit of a tool's limits opens and closes where no instance level changes, asked of the run's own checks before and after the write.

type AdapterOf = (tool: ToolName) => Adapter<unknown> | undefined

const switchMeasure = (adapterOf: AdapterOf, listed: (p: RestrictPreview) => RestrictPreview): OperationMeasure => (db, tool) => {
  const adapter = adapterOf(tool)
  const ask = (): Answers | undefined => {
    const applied = answerSettingsSnapshot(db, tool), commands = commandDecisions(adapter, tool, applied)
    return commands && { commands, settingsFor: c => settingsPastSecondGate(tool, applied(c).native), eventActions: allowedEventActions(tool, applied([]).native) }
  }
  const before = ask()
  return () => { const after = ask(), preview = listed(comparePreview(before?.commands, after?.commands)); return adapter && before && after ? withOperations(adapter, tool, preview, before, after) : preview }
}
/** The commands the "Restrict commands" switch opens or closes. */
export const restrictCommandsMeasure = (adapterOf: AdapterOf): OperationMeasure => switchMeasure(adapterOf, p => p)
/** The commands the "Show secrets" switch opens or closes. */
export const showSecretsMeasure = (adapterOf: AdapterOf): OperationMeasure => switchMeasure(adapterOf, onlyChanged)

// Settings that decide no call by command: budgets, a description, a switch the adapter ignores, the session kinds effectiveAccess answers, and the ones the commands' own notes or checks read.
const otherwiseShown: Partial<Record<ToolName, readonly string[]>> = {
  'az-axi': ['description'], 'awx-axi': ['allowConfigurationWrites', 'allowDeletes', 'allowSecurityAdministration'], 'kubernetes-axi': ['sessions', 'allowedSessionKinds'], 'falcon-axi': ['rtr'], 'mg-axi': ['enabledPacks'], 'proxmox-axi': ['writes'], 'technitium-axi': ['writes'],
}
const listKey = (tool: ToolName) => tool === 'proxmox-axi' || tool === 'technitium-axi' ? 'hostWrites' : 'writes'
// Every list in a tool's settings is a set, so another order is the same setting.
const sortedLists = (value: unknown): unknown => Array.isArray(value) ? [...value].sort() : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sortedLists(v)])) : value
/** The limits besides the write switch and allow-list, whose effect on a call only the request shows. */
const otherLimits = (tool: ToolName, settings: ToolSettings) => canonical(sortedLists(Object.fromEntries(Object.entries(settings).filter(([k]) => k !== 'allowWrites' && k !== listKey(tool) && !otherwiseShown[tool]?.includes(k)))))

type OperationList = { allowWrites?: boolean; operations?: readonly string[] } | undefined
/** The settings with each of the tool's operation lists cut to the operations. */
const listsCutTo = (settings: ToolSettings, operations: ReadonlySet<string>): ToolSettings =>
  Object.fromEntries(Object.entries(settings).map(([k, v]) => [k, k === 'writes' || k === 'hostWrites' ? { ...v as object, operations: (v as OperationList)?.operations?.filter(o => operations.has(o)) ?? [] } : v])) as ToolSettings
// The restrict preview counts Falcon's RTR commands. An edit can replace one with another, so here they are named.
function noteOf(tool: ToolName, d: CommandDecision, settings: ToolSettings): CommandDecision['note'] {
  if (tool === 'falcon-axi' && d.command === 'rtr run') {
    const rtr = settings.rtr as { enabled?: boolean; commands?: string[] } | undefined
    return { label: 'Falcon also needs RTR on and the command in its RTR command list', value: `RTR ${rtr?.enabled ? 'on' : 'off'} with ${[...rtr?.commands ?? []].sort().join(', ') || 'no commands'}` }
  }
  return d.note
}

/** `off` marks a write while the tool's write switch or an empty allow-list refuses every named write. `batch` marks one whose request names further operations, each of which must be allowed too. */
interface SettingsDecision extends CommandDecision { off: boolean; batch: boolean }
interface Runs { needs: ReadonlySet<string>; batch: boolean }
const runsOf = new WeakMap<Adapter<unknown>, Map<string, Runs>>()
const everyList = (tool: ToolName, operations: Iterable<string>): ToolSettings => { const list = { allowWrites: true, operations: [...operations] }; return commandSettings(tool, { allowWrites: true, writes: list, hostWrites: list }, false, []) }
/** The operations a write command always needs, asked of the adapter's own check by leaving one out at a time. A batch, such as Proxmox's node execute, is refused with those alone. */
function runs(adapter: Adapter<unknown>, tool: ToolName, command: string): Runs {
  let known = runsOf.get(adapter); if (!known) runsOf.set(adapter, known = new Map())
  let r = known.get(command)
  if (!r) {
    const all = toolWriteCatalogues[tool as InstanceTool] ?? [], some = !!adapter.authorizeOperation && operationLimitAllows(adapter, command, everyList(tool, all))
    const needs = new Set(some ? all.filter(o => !operationLimitAllows(adapter, command, everyList(tool, all.filter(x => x !== o)))) : [])
    known.set(command, r = { needs, batch: needs.size > 0 && !operationLimitAllows(adapter, command, everyList(tool, needs)) })
  }
  return r
}
const isBatch = (adapter: Adapter<unknown>, tool: ToolName, command: string) => runs(adapter, tool, command).batch
/** Whether the command's own check can let it run the operation, by itself or in its batch. */
function runsOperation(adapter: Adapter<unknown>, tool: ToolName, command: string, operation: string): boolean {
  if (!adapter.authorizeOperation) return false
  const { needs, batch } = runs(adapter, tool, command)
  return needs.has(operation) || (batch || !needs.size) && operationLimitAllows(adapter, command, everyList(tool, [...needs, operation]))
}
/** Whether a run through the command may use the operation with the settings, asked of the command's own check. */
const operationRuns = (adapter: Adapter<unknown>, tool: ToolName, command: string, operation: string, settings: ToolSettings) => {
  const { needs, batch } = runs(adapter, tool, command)
  return namedWriteAllowed(tool as Exclude<InstanceTool, 'shodan-axi'>, operation, settings) && operationLimitAllows(adapter, command, batch && needs.has(operation) ? settings : listsCutTo(settings, new Set([...needs, operation])))
}

function settingsAnswers(adapter: Adapter<unknown>, db: Database.Database, tool: ToolName) {
  const applied = answerSettingsSnapshot(db, tool), settingsFor = (commands: readonly string[]) => settingsPastSecondGate(tool, applied(commands).native)
  const commands = commandDecisions(adapter, tool, applied)!.map((d): SettingsDecision => {
    const settings = settingsFor([d.command]), note = noteOf(tool, d, settings), limited = d.effect === 'write' && !d.open, batch = limited && (d.batch ?? isBatch(adapter, tool, d.command)), off = limited && !namedWritesAllowed(tool as InstanceTool, settings)
    // An operation's own check answers even where the request's arguments decide the rest.
    const own = d.step ?? (d.answer === 'depends' && d.effect === 'write' && adapter.authorizeOperation ? stepOf(() => checkOperationLimit(db, adapter, d.command, settings)) : undefined)
    // A run checks the write switch, and AWX's delete and security switches, only once it prepares the request.
    const step = own === 'allowed' && (off || limited && tool === 'awx-axi' && stepOf(() => awxCommandLimits(d.command, settings)) === 'refused') ? 'refused' : own
    return { ...d, off, batch, ...(step ? { step } : {}), ...(note ? { note } : {}), settings: d.batch ? d.settings : otherLimits(tool, settings) }
  })
  return { commands, settingsFor, eventActions: allowedEventActions(tool, settingsFor([])) }
}

/**
 * Settles a pair of answers that need the request, so an edit lists only the commands it can change.
 * A changed own check opens or closes the command. With the same check, it can change only through another limit that differs, which matters to writes alone.
 * A batch whose own check opens still needs every operation its request names, so it stays one that depends on the request.
 * An open passthrough is limited only by settings that refuse every call, and while every named write is refused before and after, no other setting changes one.
 */
function settle(b: SettingsDecision, a: SettingsDecision): [CommandDecision, CommandDecision] {
  const answered = (d: CommandDecision, answer: 'allowed' | 'refused') => ({ ...d, answer }), step = (d: CommandDecision) => d.step ?? (d.answer === 'refused' ? 'refused' : 'allowed'), stepB = step(b), stepA = step(a)
  let pair: [CommandDecision, CommandDecision] = [b, a]
  if (b.answer === 'depends' || a.answer === 'depends') {
    if (a.open && a.answer === b.answer) pair = [answered(b, 'allowed'), answered(a, 'allowed')]
    else if (b.off && a.off) pair = [answered(b, 'refused'), answered(a, 'refused')]
    else if (a.batch && stepB !== stepA) pair = stepB === 'refused' ? [answered(b, 'refused'), a] : [b, answered(a, 'refused')]
    else if (stepB !== stepA || a.effect === 'read' || b.settings === a.settings || stepA === 'refused') pair = [answered(b, stepB), answered(a, stepA)]
  }
  // A setting that a refused command also needs changes nothing.
  return pair[0].answer === 'refused' && pair[1].answer === 'refused' ? [{ ...pair[0], note: undefined }, { ...pair[1], note: undefined }] : pair
}

/** What the settings answer before or after a change. */
interface Answers { commands: readonly CommandDecision[]; settingsFor: (commands: readonly string[]) => ToolSettings; eventActions: readonly string[] }
/**
 * The preview with every write operation that opens or closes, named by its code as the allow-list names it, unless a listed command says so already.
 * One command can run several operations, so its own answer can stay the same. A command that depends on the request says it only when it runs no other operation.
 */
function withOperations(adapter: Adapter<unknown>, tool: ToolName, preview: RestrictPreview, before: Answers, after: Answers): RestrictPreview {
  // An operation is asked through the commands that run it, so one that a second list or a missing batch child still refuses is not named. A Check Point event action is in no catalogue, so the ones the allow-list names count too.
  const operations = [...new Set([...toolWriteCatalogues[tool as InstanceTool] ?? [], ...before.eventActions, ...after.eventActions])].sort()
  const running = new Map(after.commands.filter(d => d.effect === 'write' && !d.open).map(d => [d.command, operations.filter(o => runsOperation(adapter, tool, d.command, o))]))
  const listedIn = (list: PreviewList) => new Map(preview.lists[list].map(e => [e.command, e])), shown = { opens: listedIn('opens'), closes: listedIn('closes'), depends: listedIn('depends') }
  let changes = preview.changes
  const add = (list: PreviewList, entry: PreviewEntry) => { preview.lists[list].push(entry); changes = true }
  const explain = (entry: PreviewEntry, opens: boolean) => { if (!entry.note?.includes('Its own check')) { entry.note = `${entry.note} Its limit ${opens ? 'refuses it before and allows it' : 'allows it before and refuses it'} after.`; changes = true } }
  for (const operation of operations) {
    const runners = [...running].filter(([, runs]) => runs.includes(operation)).map(([c]) => c), alone = runners.filter(c => !isBatch(adapter, tool, c))
    const allowedBy = ({ settingsFor }: Answers, commands: readonly string[]) => commands.some(c => operationRuns(adapter, tool, c, operation, settingsFor([c])))
    // No command's name says it runs the operation, as for Gitea's, so its place in the allow-list answers. One that a protected command runs keeps the stored settings, as that command does.
    const listed = ({ settingsFor }: Answers) => namedWriteAllowed(tool as Exclude<InstanceTool, 'shodan-axi'>, operation, settingsFor(protectedCommandsRunning(tool, operation)))
    const answers = (commands: readonly string[]) => runners.length ? [allowedBy(before, commands), allowedBy(after, commands)] : [listed(before), listed(after)]
    const [was, is] = answers(alone), list = is ? 'opens' : 'closes'
    if (was !== is) {
      if (alone.some(c => shown[list].has(c))) continue
      const only = alone.flatMap(c => running.get(c)!.length === 1 ? shown.depends.get(c) ?? [] : [])
      if (only.length) only.forEach(e => explain(e, is)); else add(list, { command: operation, effect: 'write' })
      continue
    }
    const [batchWas, batchIs] = answers(runners), batch = runners.find(c => !alone.includes(c))
    if (is || batchWas === batchIs || !batch) continue
    // An operation the batch always needs opens or closes the batch itself.
    const itself = runs(adapter, tool, batch).needs.has(operation) ? shown.depends.get(batch) : undefined
    if (itself) explain(itself, batchIs!); else add('depends', { command: operation, effect: 'write', note: `${batchIs ? 'Opens' : 'Closes'} only inside ${batch}, with the other operations the request names.` })
  }
  return { ...preview, changes }
}

/** The commands and operations an edit of the tool's stored settings opens or closes. An operation that no listed command shows is named by its code, as the allow-list names it. `storedOf` reads the settings the edit saves. */
export const settingsMeasure = (adapterOf: AdapterOf, storedOf: (tool: ToolName) => Record<string, unknown>): OperationMeasure => (db, tool) => {
  const adapter = adapterOf(tool), stored = () => canonical(storedOf(tool)), storedBefore = stored(), before = adapter && settingsAnswers(adapter, db, tool)
  return () => {
    if (stored() === storedBefore) return undefined
    if (!before) return comparePreview(undefined, undefined)
    const after = settingsAnswers(adapter, db, tool), was = new Map(before.commands.map(d => [d.command, d])), pairs = after.commands.map(a => settle(was.get(a.command)!, a))
    const preview = comparePreview(pairs.map(([b]) => b), pairs.map(([, a]) => a))
    // After settling, a command is still listed as depending on the request only where the edit changes what decides it.
    const named = withOperations(adapter, tool, preview, before, after), beta = [before, after].map(({ settingsFor }) => settingsFor([]).preview === true)
    return [{ ...named, changes: named.changes || named.lists.depends.length > 0 }, ...tool === 'mg-axi' && beta[0] !== beta[1] ? [graphBetaPaths(adapter, toolSettings(db, tool).rawApiMode, beta)] : []]
  }
}

/** The Microsoft Graph beta paths its `preview` setting opens or closes to the Raw API calls the tool's mode allows. No ordinary command takes one. */
function graphBetaPaths(adapter: Adapter<unknown>, mode: string, beta: boolean[]): RestrictPreview & { rawApi: true } {
  const paths = ([['beta GET paths', 'read'], ['beta write paths', 'write']] as const).filter(([, effect]) => rawApiModeAllows(adapter, mode, effect))
  const [before, after] = beta.map(on => paths.map(([command, effect]): CommandDecision => ({ command, effect, answer: on ? 'allowed' : 'refused', open: false, kept: false, settings: '' })))
  return { ...comparePreview(before, after), rawApi: true }
}

const anyOther = { get: 'any other GET route', write: 'any other write route' } as const
const unmatched = { get: 'any GET call with no path Artium can match', write: 'any write call with no path Artium can match' } as const
const partly = { closes: { label: 'Narrowed', value: 'the new list still allows some of its paths' }, opens: { label: 'Widened', value: 'the old list already allowed some of its paths' } }
/**
 * The Raw API routes an edit opens or closes, asked of the run's own mode and route checks.
 * A route that one of the lists lets through only for some of its paths is named as a part of it, because only the rest opens or closes.
 * An empty list limits nothing, so its first route closes every other one. Between two lists of routes, every path that opens or closes is in a named route.
 * Only an empty list lets a call through whose path the run cannot match, such as one with a colon or a Home Assistant WebSocket call, so even `**` is not the same as no list.
 */
export const rawApiRoutesMeasure = (adapterOf: AdapterOf): OperationMeasure => (db, tool) => {
  const adapter = adapterOf(tool), read = () => { const { rawApiMode: mode, rawApiRoutes } = toolSettings(db, tool); return { mode, routes: parseRawApiRoutes(rawApiRoutes) } }, before = read()
  const unlisted = { get: true, write: !!adapter?.openPassthroughs?.some(c => rawApiCommand(adapter, c)) }
  return () => {
    const after = read()
    if (canonical(after) === canonical(before)) return undefined
    if (!adapter) return { ...comparePreview(undefined, undefined), rawApi: true }
    const pairs = (['get', 'write'] as const).flatMap(list => {
      const effect = list === 'get' ? 'read' as const : 'write' as const, write = list === 'write'
      const side = ({ mode, routes }: { mode: string; routes: RawApiRoutes }) => { const on = rawApiModeAllows(adapter, mode, effect); return { on, routes: routes[list], unlimited: on && !routes[list].length && unlisted[list] } }
      const was = side(before), is = side(after)
      const pair = (command: string, allowed: (s: typeof was) => boolean, note?: CommandDecision['note']) => [was, is].map((s): CommandDecision => ({ command, effect, answer: s.on && (s.unlimited || allowed(s)) ? 'allowed' : 'refused', open: false, kept: false, settings: '', ...(note ? { note } : {}) }))
      const named = [...new Set([...was.routes, ...is.routes])].sort().map(route => {
        const covered = (s: typeof was) => rawApiRouteCovered(s.routes, write, route), part = (s: typeof was) => s.on && !s.unlimited && !covered(s) && rawApiRouteOverlaps(s.routes, write, route)
        const name = write ? route : `GET ${route}`, note = part(is) ? partly.closes : part(was) ? partly.opens : undefined
        return note ? pair(`part of ${name}`, covered, note) : pair(name, covered)
      })
      return [...named, ...(was.unlimited || is.unlimited ? [pair(anyOther[list], s => rawApiEveryRouteCovered(s.routes, write)), pair(unmatched[list], () => false)] : [])]
    })
    return { ...comparePreview(pairs.map(p => p[0]!), pairs.map(p => p[1]!)), rawApi: true }
  }
}
