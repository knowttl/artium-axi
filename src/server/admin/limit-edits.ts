import type Database from 'better-sqlite3'
import type { Adapter } from '../adapters/types.js'
import { namedWriteAllowed, parseRawApiRoutes, rawApiCommand, rawApiModeAllows, toolWriteCatalogues } from '../policy/policy.js'
import { rawApiRouteCovered, type RawApiRoutes } from '../policy/raw-api.js'
import { checkOperationLimit } from '../policy/tool-limits.js'
import { commandSettings, toolSettings, type ToolSettings } from '../policy/tool-settings.js'
import type { ToolName } from '../store/credential-store.js'
import type { InstanceTool } from '../store/role-access.js'
import { canonical, type OperationMeasure } from './access-changes.js'
import { allowedEventActions, commandDecisions, comparePreview, stepOf, type CommandDecision, type PreviewEntry } from './restrict-commands.js'

// What an edit of a tool's limits opens and closes where no instance level changes, asked of the run's own checks before and after the write.

type AdapterOf = (tool: ToolName) => Adapter<unknown> | undefined

/** The commands the "Restrict commands" switch opens or closes. */
export const restrictCommandsMeasure = (adapterOf: AdapterOf): OperationMeasure => (db, tool) => {
  const ask = () => commandDecisions(adapterOf(tool), tool, commands => toolSettings(db, tool, commands).native), before = ask()
  return () => comparePreview(before, ask())
}

// Settings that decide no call by command: budgets, a description, a switch the adapter ignores, the session kinds effectiveAccess answers, and the ones the commands' own notes read.
const otherwiseShown: Partial<Record<ToolName, readonly string[]>> = {
  'az-axi': ['description'], 'awx-axi': ['allowConfigurationWrites'], 'kubernetes-axi': ['sessions', 'allowedSessionKinds'], 'falcon-axi': ['rtr'], 'mg-axi': ['enabledPacks'],
}
const listKey = (tool: ToolName) => tool === 'proxmox-axi' || tool === 'technitium-axi' ? 'hostWrites' : 'writes'
/** The limits besides the write switch and allow-list, whose effect on a call only the request shows. */
const otherLimits = (tool: ToolName, settings: ToolSettings) => canonical(Object.fromEntries(Object.entries(settings).filter(([k]) => k !== 'allowWrites' && k !== listKey(tool) && !otherwiseShown[tool]?.includes(k))))

// The restrict preview counts Falcon's RTR commands. An edit can replace one with another, so here they are named. BeyondTrust's own tool reads the delete switch.
function noteOf(tool: ToolName, d: CommandDecision, settings: ToolSettings): CommandDecision['note'] {
  if (tool === 'falcon-axi' && d.command === 'rtr run') {
    const rtr = settings.rtr as { enabled?: boolean; commands?: string[] } | undefined
    return { label: 'Falcon also needs RTR on and the command in its RTR command list', value: `RTR ${rtr?.enabled ? 'on' : 'off'} with ${[...rtr?.commands ?? []].sort().join(', ') || 'no commands'}` }
  }
  if (tool === 'beyondtrust-axi' && d.effect === 'write' && /\bdelete\b/.test(d.command)) return { label: 'Needs Allow deletes', value: (settings.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes ? 'on' : 'off' }
  return d.note
}

function settingsAnswers(adapter: Adapter<unknown>, db: Database.Database, tool: ToolName) {
  const settingsFor = (commands: readonly string[]) => toolSettings(db, tool, commands).native
  const commands = commandDecisions(adapter, tool, settingsFor)!.map((d): CommandDecision => {
    const settings = settingsFor([d.command]), note = noteOf(tool, d, settings)
    // An operation's own check answers even where the request's arguments decide the rest.
    const step = d.step ?? (d.answer === 'depends' && d.effect === 'write' && adapter.authorizeOperation ? stepOf(() => checkOperationLimit(db, adapter, d.command, settings)) : undefined)
    return { ...d, ...(step ? { step } : {}), ...(note ? { note } : {}), settings: otherLimits(tool, settings) }
  })
  // A Check Point event action is in no catalogue, so the ones the allow-list names count too.
  const operations = new Map([...toolWriteCatalogues[tool as InstanceTool] ?? [], ...allowedEventActions(tool, settingsFor([]))].map(o => [o, namedWriteAllowed(tool as Exclude<InstanceTool, 'shodan-axi'>, o, settingsFor([o]))]))
  return { commands, operations }
}

/**
 * Settles a pair of answers that need the request, so an edit lists only the commands it can change.
 * A changed own check opens or closes the command. With the same check, it can change only through another limit that differs, which matters to writes alone.
 * An open passthrough is never limited by these settings.
 */
function settle(b: CommandDecision, a: CommandDecision): [CommandDecision, CommandDecision] {
  const answered = (d: CommandDecision, answer: 'allowed' | 'refused') => ({ ...d, answer }), step = (d: CommandDecision) => d.step ?? (d.answer === 'refused' ? 'refused' : 'allowed'), stepB = step(b), stepA = step(a)
  let pair: [CommandDecision, CommandDecision] = [b, a]
  if (b.answer === 'depends' || a.answer === 'depends') {
    if (a.open) pair = [answered(b, 'allowed'), answered(a, 'allowed')]
    else if (stepB !== stepA || a.effect === 'read' || b.settings === a.settings || stepA === 'refused') pair = [answered(b, stepB), answered(a, stepA)]
  }
  // A setting that a refused command also needs changes nothing.
  return pair[0].answer === 'refused' && pair[1].answer === 'refused' ? [{ ...pair[0], note: undefined }, { ...pair[1], note: undefined }] : pair
}

/** The commands and operations an edit of the tool's stored settings opens or closes. An operation that no listed command shows is named by its code, as the allow-list names it. `storedOf` reads the settings the edit saves. */
export const settingsMeasure = (adapterOf: AdapterOf, storedOf: (tool: ToolName) => Record<string, unknown>): OperationMeasure => (db, tool) => {
  const adapter = adapterOf(tool), stored = () => canonical(storedOf(tool)), storedBefore = stored(), before = adapter && settingsAnswers(adapter, db, tool)
  return () => {
    if (stored() === storedBefore) return undefined
    if (!before) return comparePreview(undefined, undefined)
    const after = settingsAnswers(adapter, db, tool), was = new Map(before.commands.map(d => [d.command, d])), pairs = after.commands.map(a => settle(was.get(a.command)!, a))
    const preview = comparePreview(pairs.map(([b]) => b), pairs.map(([, a]) => a))
    const shown = { opens: [...preview.lists.opens], closes: [...preview.lists.closes] }
    for (const operation of new Set([...before.operations.keys(), ...after.operations.keys()])) {
      const allowed = after.operations.get(operation) ?? false; if (allowed === (before.operations.get(operation) ?? false)) continue
      const alone = { allowWrites: true, operations: [operation] }, settings = commandSettings(tool, { allowWrites: true, writes: alone, hostWrites: alone }, false, [])
      const list = allowed ? 'opens' : 'closes', named = shown[list].some(e => e.effect === 'write' && adapter.authorizeOperation && stepOf(() => checkOperationLimit(db, adapter, e.command, settings)) === 'allowed')
      if (!named) preview.lists[list].push({ command: operation, effect: 'write' })
    }
    return { ...preview, changes: preview.changes || preview.lists.opens.length > 0 || preview.lists.closes.length > 0 }
  }
}

const anyOther = { get: 'any other GET route', write: 'any other write route' } as const
/** The Raw API routes an edit opens or closes, asked of the run's own mode and route checks. An empty list limits nothing, so its first route closes every other one. */
export const rawApiRoutesMeasure = (adapterOf: AdapterOf): OperationMeasure => (db, tool) => {
  const adapter = adapterOf(tool)!, read = () => { const { rawApiMode: mode, rawApiRoutes } = toolSettings(db, tool); return { mode, routes: parseRawApiRoutes(rawApiRoutes) } }, before = read()
  const unlisted = { get: true, write: !!adapter.openPassthroughs?.some(c => rawApiCommand(adapter, c)) }
  return () => {
    const after = read()
    const answers = ({ mode, routes }: { mode: string; routes: RawApiRoutes }) => (['get', 'write'] as const).flatMap(list => {
      const effect = list === 'get' ? 'read' as const : 'write' as const, on = rawApiModeAllows(adapter, mode, effect), every = !routes[list].length && unlisted[list]
      const answer = (command: string, allowed: boolean): CommandDecision => ({ command, effect, answer: on && allowed ? 'allowed' : 'refused', open: false, kept: false, settings: '' })
      return [...[...new Set([...before.routes[list], ...after.routes[list]])].map(route => answer(list === 'get' ? `GET ${route}` : route, every || rawApiRouteCovered(routes[list], list === 'write', route))), answer(anyOther[list], every)]
    })
    return { ...comparePreview(answers(before), answers(after)), rawApi: true }
  }
}
