import type Database from 'better-sqlite3'
import { toolAllowsWrites } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { mgManifest, mgOperation } from '../adapters/mg.js'
import type { Adapter } from '../adapters/types.js'
import type { RunnerInput } from '../runner/input.js'
import type { ToolName } from '../store/credential-store.js'
import { toolLimitError } from './policy.js'
import { readRawApiCall } from './raw-api.js'
import { toolSettings, type AppliedToolSettings, type ToolSettings } from './tool-settings.js'

/**
 * Adapters whose Safety limits are only partly decided from the request and the tool settings.
 * The rest is decided while the call is prepared or runs, so "Check a call" answers "Depends on the request" with this text.
 */
export const toolLimitsDecidedLive: Partial<Record<ToolName, string>> = {
  'awx-axi': 'Deletes, bulk host operations and security administration also need a matching successful dry-run of the same request.',
  'az-axi': "The instance's own Allow writes setting, which is read when the call is prepared.",
  'ado-axi': "The instance's own Allow writes setting, which is read when the call is prepared.",
  'kubernetes-axi': 'A confirmed prepared request runs the command recorded when it was prepared.',
  'proxmox-axi': 'Operations nested in the request body are checked against the allow-list when the call is prepared.',
  'rest-axi': "The instance's allow and deny path patterns.",
}

export interface ToolLimitOperation { command: string; effect: 'read' | 'write'; refusal?: unknown }
export interface ToolLimitAnswer {
  /** Whether the exact request is a change: its command or a nested operation writes, outside the tool's open passthroughs. */
  change: boolean
  /** The request's own command. `refusal` is set when it writes and the tool's Safety limits refuse it. */
  command: ToolLimitOperation & { open: boolean }
  /** Nested operations that are changes, each with its refusal. */
  nested: readonly ToolLimitOperation[]
  /** The first refusal, the request's own command before nested operations. Undefined when the limits allow the request. */
  refusal?: unknown
  /** Set when part of the limit is decided only while the call is prepared or runs. */
  dependsOn?: string
}

/**
 * Whether an Azure raw call can return the password of the caller's own publishing user: its path names that user, or cannot be read.
 * A Resource Manager batch names its paths in the body, so it counts as one that cannot be read.
 */
function azurePublishingUser(adapter: Adapter<unknown>, args: readonly string[], input: RunnerInput | undefined): boolean {
  let path: string | null | undefined
  try { path = readRawApiCall(adapter, args, input)?.path } catch { return true }
  return !path || /publishingusers|^batch$/i.test(path)
}
/**
 * The settings that apply to this exact request. Its own command and every nested operation decide whether a protected command keeps today's settings.
 * A request that cannot be classified keeps them too. An Azure raw call on the caller's own publishing user is not told to show secrets.
 */
export function requestToolSettings(db: Database.Database, adapter: Adapter<unknown>, args: readonly string[], input: RunnerInput | undefined, picked?: (command: string) => boolean): AppliedToolSettings {
  let commands: string[]
  try { commands = [adapter.classify(args, input).command, ...(adapter.nestedOperations?.(args, input) ?? []).map(o => o.command)] } catch { commands = ['unknown'] }
  const settings = toolSettings(db, adapter.name, commands, picked)
  if (!settings.showSecrets || adapter.name !== 'az-axi' || !commands.includes('api') || !azurePublishingUser(adapter, args, input)) return settings
  const { showSecrets: _, ...untold } = settings; return untold
}

const refusalOf = (check: () => void): unknown => { try { check() } catch (e) { return e } return undefined }

/**
 * The tool-limit wrapper: whether an exact request is a change and whether the tool's Safety limits allow it, without side effects.
 * It runs the adapter's own classify and authorize steps and reports their answer, so adapters that enforce their write switch themselves keep doing so.
 * An adapter with no authorize step is answered from the tool's write switch. Raw API calls are limited by `checkRawApiPolicy`, not here.
 * Errors from classification, which means invalid input, are thrown.
 */
/** The refusal of the Safety limit checks the adapter's prepare makes for this request, or undefined when they allow it. */
export function prepareLimitRefusal(adapter: Adapter<unknown>, args: readonly string[], input: RunnerInput | undefined, settings: ToolSettings): unknown {
  return adapter.prepareLimits ? refusalOf(() => adapter.prepareLimits!(args, input, settings)) : undefined
}

export function toolLimits(adapter: Adapter<unknown>, args: readonly string[], input: RunnerInput | undefined, settings: ToolSettings): ToolLimitAnswer {
  const cls = adapter.classify(args, input), open = (command: string) => !!adapter.openPassthroughs?.includes(command)
  const authorize = (command: string, withRequest: boolean) => () => {
    if (adapter.authorizeOperation) { if (withRequest) adapter.authorizeOperation(command, settings, args, input); else adapter.authorizeOperation(command, settings) }
    else if (!toolAllowsWrites(adapter.name, settings)) throw toolLimitError()
  }
  const command = { ...cls, open: open(cls.command), ...(cls.effect === 'write' ? { refusal: refusalOf(authorize(cls.command, true)) } : {}) }
  const nested = (adapter.nestedOperations?.(args, input) ?? []).filter(o => o.effect === 'write' && !open(o.command)).map(o => ({ ...o, refusal: refusalOf(authorize(o.command, false)) }))
  const change = (cls.effect === 'write' && !command.open) || nested.length > 0
  const refusal = (!command.open ? command.refusal : undefined) ?? nested.find(o => o.refusal !== undefined)?.refusal
  return { change, command, nested, ...(change && refusal !== undefined ? { refusal } : {}), ...(change && toolLimitsDecidedLive[adapter.name] ? { dependsOn: toolLimitsDecidedLive[adapter.name] } : {}) }
}

/** The error to throw for a refusal from `toolLimits`. Every `FLAG_BLOCKED` there comes from the Safety limits step, so it is reported with the tool-limit text. */
export const toolLimitRefusal = (refusal: unknown): unknown =>
  refusal instanceof ArtiumError && refusal.code === 'FLAG_BLOCKED' ? toolLimitError() : refusal

/** The tool-wide write switch, for callers that classify the call themselves. */
export function checkToolWriteSwitch(db: Database.Database, tool: ToolName, settings: ToolSettings): void {
  if (!toolAllowsWrites(tool, settings)) throw toolLimitRefusal(new ArtiumError('FLAG_BLOCKED'))
}

/** The adapter's own Safety limits step for an already classified operation, for callers that classify the call themselves. */
export function checkOperationLimit(db: Database.Database, adapter: Adapter<unknown>, command: string, settings: ToolSettings, args?: readonly string[], input?: RunnerInput): void {
  try { adapter.authorizeOperation?.(command, settings, args, input) } catch (e) { throw toolLimitRefusal(e) }
}

/** Whether the adapter's own Safety limits step lets the command run with the settings, asked without a request. */
export const operationLimitAllows = (adapter: Adapter<unknown>, command: string, settings: ToolSettings): boolean => refusalOf(() => adapter.authorizeOperation?.(command, settings)) === undefined

type OperationList = { allowWrites?: boolean; allowDeletes?: boolean; operations?: readonly string[] } | undefined
/**
 * The BeyondTrust operations that need Allow deletes, each with the operation its command always needs.
 * Its tool asks for a second confirmation, `--confirm-delete`, on exactly the commands it counts as deletes, whatever their names say. `--force` needs an operation of its own too.
 */
const beyondtrustDeletes = new Map(toolManifests['beyondtrust-axi'].commands.filter(c => 'confirm-delete' in c.flags).flatMap(c => {
  const operation = c.command.replaceAll(' ', '.'); return [operation, ...('force' in c.flags ? [`${operation}.force`] : [])].map(o => [o, operation] as const)
}))
/** Whether the BeyondTrust command needs Allow deletes. */
export const beyondtrustDeleteCommand = (command: string): boolean => beyondtrustDeletes.has(command.replaceAll(' ', '.'))

/** The second gate a run asks of an operation on the allow-list: the own list of Proxmox and of Technitium, the Microsoft Graph pack and BeyondTrust's delete switch. */
const secondGates: Partial<Record<ToolName, (operation: string, settings: ToolSettings) => boolean>> = {
  'proxmox-axi': (o, s) => !!(s.writes as OperationList)?.operations?.includes(o),
  'technitium-axi': (o, s) => { const own = s.writes as OperationList; return own?.allowWrites === true && !!own.operations?.includes(o) },
  'mg-axi': (o, s) => { const pack = Object.entries(mgManifest.commandPacks).find(([command]) => mgOperation(command) === o)?.[1]; return !pack || Array.isArray(s.enabledPacks) && s.enabledPacks.includes(pack) },
  'beyondtrust-axi': (o, s) => { const needs = beyondtrustDeletes.get(o), writes = s.writes as OperationList; return !needs || writes?.allowDeletes === true && !!writes.operations?.includes(needs) },
}
/** Whether the settings a run of the operation gets let it through the tool's second gate, if it has one. */
export const secondGateAllows = (tool: ToolName, operation: string, settings: ToolSettings): boolean => secondGates[tool]?.(operation, settings) ?? true
/** The settings with the tool's allow-list cut to the operations that a run lets through both gates. */
export function settingsPastSecondGate(tool: ToolName, settings: ToolSettings): ToolSettings {
  const gate = secondGates[tool], key = tool === 'proxmox-axi' || tool === 'technitium-axi' ? 'hostWrites' : 'writes', list = settings[key] as OperationList
  return gate && list?.operations ? { ...settings, [key]: { ...list, operations: list.operations.filter(o => gate(o, settings)) } } : settings
}
