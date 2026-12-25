import type Database from 'better-sqlite3'
import { falconRtrSettingsSchema, falconWriteOperations } from '../../shared/api.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { shodanOperationCatalogues } from '../../shared/shodan-operations.js'
import { shodanWriteCommands } from '../../shared/shodan-write.js'
import type { ToolName } from '../store/credential-store.js'
import type { Adapter } from '../adapters/types.js'
import { applied, parsed, row, settingsForPreview, storedShowSecrets, toolUnrestricted, withCallSettings, type AppliedToolSettings, type ToolSettings } from './call-settings.js'
import { mayShowSecrets, protectedCommand, secretEffect, settingsKeptTools, shodanCredentialGrants } from './credential-commands.js'
import { toolWriteCatalogues } from './policy.js'

export { callToolSettings, callVendorDecidesScope, readableSettings, noToolSettings, processToolSettings, storedToolSettings, toolUnrestricted, withCallSettings, withStoredSettings, type AppliedToolSettings, type ToolSettings } from './call-settings.js'

/** The tool's "Restrict commands" setting as stored, whether or not it has an effect. */
export const restrictCommandsStored = (db: Database.Database, tool: ToolName): boolean => row(db, tool)?.restrict_commands !== 0
const sortedSettings = (v: unknown): unknown => Array.isArray(v) ? [...new Set(v.map(e => JSON.stringify(sortedSettings(e))))].sort().map(e => JSON.parse(e) as unknown) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : 1).map(([k, e]) => [k, sortedSettings(e)])) : v
/** Settings as canonical text. Every list in them is a set, so another key or list order is the same settings. */
export const canonicalSettings = (value: unknown): string | undefined => JSON.stringify(sortedSettings(value))

/**
 * The settings that apply to the tool, or with `commands` to one call whose own and nested commands those are.
 * With "Restrict commands" on, they are today's stored settings.
 * With it off, the vendor decides: the write switch, the allow-lists and the delete, security and pack toggles let every write through.
 * A call still gets today's stored settings when it runs a command no inventory names, a command on a credential Artium itself uses,
 * or a command that returns a secret while "Show secrets" is off. With `picked`, for a delegated token, such a command also needs the token's exact pick.
 * A command that only sets a secret follows the vendor.
 */
export function toolSettings(db: Database.Database, tool: ToolName, commands?: readonly string[], picked?: (command: string) => boolean): AppliedToolSettings {
  const r = row(db, tool), stored = r ? parsed(r.native_settings) ?? {} : {}, showSecrets = !!r && storedShowSecrets(r.native_settings) === true
  const vendorDecides = toolUnrestricted(db, tool) && !commands?.some(c => keepsStoredSettings(tool, c, showSecrets, picked))
  // A delegated token's call shows secrets only when the token picked every command of the call, whichever command returns them.
  return applied(r, vendorDecides ? vendorDecided(tool, stored, showSecrets) : stored, vendorDecides, vendorDecides && showSecrets && mayShowSecrets(tool, commands ?? []) && (!picked || !!commands?.length && commands.every(picked)))
}
/**
 * Whether a call that runs the command keeps today's stored settings whatever "Restrict commands" says: a command no inventory names,
 * one on a credential Artium itself uses, or one that returns a secret unless "Show secrets" is on and, with `picked`, the delegated token picked it.
 */
export function keepsStoredSettings(tool: ToolName, command: string, showSecrets = false, picked?: (command: string) => boolean): boolean {
  if (!inventoried(tool, command)) return true
  const effect = secretEffect(tool, command)
  return effect === 'own' || effect === 'returns' && !(showSecrets && (picked?.(command) ?? true))
}
/** What a call is answered with: the tool's settings, whether the vendor decides them, and whether the tool is told to show secrets. */
export type CallAnswerSettings = Pick<AppliedToolSettings, 'native' | 'vendorDecides' | 'showSecrets'>
/**
 * The settings `toolSettings` applies to one call of the commands from `stored`, with "Restrict commands" in effect and off (`unrestricted`) or not.
 * For the previews of "Restrict commands" and "Show secrets", which ask the run's own steps with the settings before and after the switch.
 */
export function commandAnswerSettings(tool: ToolName, stored: Record<string, unknown>, unrestricted: boolean, commands: readonly string[], showSecrets = false): CallAnswerSettings {
  const vendorDecides = unrestricted && !settingsKeptTools[tool] && !commands.some(c => keepsStoredSettings(tool, c, showSecrets))
  return applied(undefined, vendorDecides ? vendorDecided(tool, stored, showSecrets) : stored, vendorDecides, vendorDecides && showSecrets && mayShowSecrets(tool, commands))
}
/** The tool's settings of `commandAnswerSettings`. */
export const commandSettings = (...a: Parameters<typeof commandAnswerSettings>): ToolSettings => commandAnswerSettings(...a).native
/** What `toolSettings` applies to each call of the tool, from one read of its row, for a preview that asks about every command. */
export function answerSettingsSnapshot(db: Database.Database, tool: ToolName): (commands: readonly string[]) => CallAnswerSettings {
  const r = row(db, tool), stored = r ? settingsForPreview(r.native_settings) : {}, unrestricted = r?.restrict_commands === 0, showSecrets = !!r && storedShowSecrets(r.native_settings) === true
  return commands => commandAnswerSettings(tool, stored, unrestricted, commands, showSecrets)
}
/** The tool's settings of `answerSettingsSnapshot`. */
export const toolSettingsSnapshot = (db: Database.Database, tool: ToolName): (commands: readonly string[]) => ToolSettings => { const answer = answerSettingsSnapshot(db, tool); return commands => answer(commands).native }

const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const
type InventoryRow = { command: string; canonicalCommand?: string; operation?: string; operationId?: string }
const inventoryRows = (tool: ToolName) => { const manifest = toolManifests[tool] as Partial<Record<typeof sections[number], readonly InventoryRow[]>>; return sections.flatMap(s => manifest[s] ?? []) }
const inventoryCommands = new Map<ToolName, Set<string>>()
function inventoried(tool: ToolName, command: string): boolean {
  let known = inventoryCommands.get(tool)
  if (!known) {
    // A transfer names its reviewed write operation rather than a command, so the tool's write catalogue counts as known too.
    inventoryCommands.set(tool, known = new Set(['home', 'version', ...inventoryRows(tool).flatMap(r => [r.command || 'home', ...(r.canonicalCommand ? [r.canonicalCommand] : [])]), ...toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues] ?? []]))
  }
  return known.has(command)
}

/** The write operations a protected command runs, for the tools whose inventory does not name them. A test keeps every tool's equal to its adapter's own check. */
const operationsOf: Partial<Record<ToolName, (command: string) => readonly string[]>> = {
  'gitea-axi': c => c === 'secret set' ? ['updateRepoSecret', 'updateOrgSecret'] : [],
  'beyondtrust-axi': c => [c.replaceAll(' ', '.')],
  'vectra-axi': c => ['qux', 'rux'].map(kind => `${kind}.${c.replace('notification destination', 'notification-destination').replaceAll(' ', '.')}`),
}
const protectedByOperation = new Map<ToolName, Map<string, string[]>>()
/** The protected commands that run the write operation, so its answer can be asked with the settings those commands get. Empty for an operation only ordinary commands run. */
export function protectedCommandsRunning(tool: ToolName, operation: string): readonly string[] {
  let known = protectedByOperation.get(tool)
  if (!known) {
    protectedByOperation.set(tool, known = new Map())
    for (const r of inventoryRows(tool)) if (protectedCommand(tool, r.command)) for (const op of operationsOf[tool]?.(r.command) ?? [r.operation ?? r.operationId ?? []].flat()) known.set(op, [...known.get(op) ?? [], r.command])
  }
  return known.get(operation) ?? []
}

const rtrCommands = falconRtrSettingsSchema.shape.commands.unwrap().element.options
const shodanCatalogue = (category: keyof typeof shodanOperationCatalogues) => shodanOperationCatalogues[category].map(o => o.id)
/** The settings that apply to an ordinary command of the tool with "Restrict commands" off, from its stored settings. */
export const unrestrictedSettings = (tool: ToolName, stored: Record<string, unknown>, showSecrets = false): Record<string, unknown> => vendorDecided(tool, stored, showSecrets)
/**
 * The tool's settings with every permission the vendor decides opened, and every other setting as stored.
 * Kept as stored: budgets and limits, scopes such as Azure subscriptions, Graph preview, Raw API writes kept in an allow-list (Tenable raw-write),
 * Check Point event actions (each is named, so only the stored ones are known) and, unless `showSecrets`, the Shodan grants that set a notifier's secrets.
 */
function vendorDecided(tool: ToolName, s: Record<string, unknown>, showSecrets: boolean): Record<string, unknown> {
  const catalogue = toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues] ?? []
  const listed = (key: string) => ((s[key] as { operations?: unknown } | undefined)?.operations as string[] | undefined) ?? []
  const writes = (key: string, operations: readonly string[] = catalogue, extra: Record<string, unknown> = {}) => ({ ...s[key] as object | undefined, allowWrites: true, operations: [...new Set(operations)], ...extra })
  switch (tool) {
    case 'ssh-axi': case 'ado-axi': case 'az-axi': return { ...s, allowWrites: true }
    case 'awx-axi': return { ...s, allowWrites: true, allowDeletes: true, allowSecurityAdministration: true }
    case 'falcon-axi': return { ...s, allowWrites: true, writes: writes('writes', falconWriteOperations), rtr: { ...s.rtr as object | undefined, enabled: true, commands: [...rtrCommands] } }
    case 'proxmox-axi': return { ...s, writes: { ...s.writes as object | undefined, operations: [...catalogue] }, hostWrites: writes('hostWrites') }
    case 'technitium-axi': return { ...s, writes: writes('writes'), hostWrites: writes('hostWrites') }
    case 'beyondtrust-axi': return { ...s, writes: writes('writes', catalogue, { allowDeletes: true }) }
    case 'mg-axi': return { ...s, enabledPacks: ['entra', 'security', 'mail'], writes: writes('writes') }
    case 'tenable-axi': return { ...s, writes: writes('writes', [...catalogue.filter(o => o !== 'raw-write'), ...listed('writes').filter(o => o === 'raw-write')]) }
    case 'checkpoint-axi': return { ...s, writes: writes('writes', [...catalogue, ...listed('writes').filter(o => o.startsWith('event.action.'))]) }
    case 'gitea-axi': case 'unifi-axi': case 'gh-axi': case 'ha-axi': case 'hybrid-axi': case 'vectra-axi': return { ...s, writes: writes('writes') }
    case 'shodan-axi': {
      // A category opens only where its policy object, which holds the budgets, exists. Without one every binding refuses, so nothing opens.
      const stored = (s.allowedOperations ?? {}) as Partial<Record<'streams' | 'scans' | 'writes' | 'exports', string[]>>
      const writeCodes = [...new Set([...shodanCatalogue('writes'), ...Object.values(shodanWriteCommands).flatMap(c => c.grants)])].filter(c => showSecrets || !shodanCredentialGrants[c] || stored.writes?.includes(c))
      const open = (policy: string, codes: string[], kept: string[] | undefined) => s[policy] ? codes : kept
      const allowedOperations = { streams: open('sessions', shodanCatalogue('streams'), stored.streams), scans: open('scans', shodanCatalogue('scans'), stored.scans), writes: open('writes', writeCodes, stored.writes), exports: open('exports', shodanCatalogue('exports'), stored.exports) }
      return { ...s, allowedOperations: Object.fromEntries(Object.entries(allowedOperations).filter(([, v]) => v !== undefined)) }
    }
    default: return s
  }
}

/**
 * The adapter with every prepare run under the settings that apply to the tool's ordinary commands at that moment.
 * For sessions, streams and exports that Artium authorised from those same settings before it prepares the tool process.
 */
export const withAppliedSettings = (db: Database.Database, adapter: Adapter<unknown>): Adapter<unknown> =>
  ({ ...adapter, prepare: (...a) => withCallSettings(adapter.name, toolSettings(db, adapter.name), () => adapter.prepare(...a)) })
