import type Database from 'better-sqlite3'
import { falconRtrSettingsSchema, falconWriteOperations } from '../../shared/api.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { userGrantPolicies } from '../../shared/user-grants.js'
import type { ToolName } from '../store/credential-store.js'
import type { Adapter } from '../adapters/types.js'
import { secretEffect, settingsKeptTools, shodanCredentialGrants } from './credential-commands.js'
import { toolWriteCatalogues } from './policy.js'
import { applied, parsed, row, storedShowSecrets, toolProcessSettings, toolUnrestricted, withCallSettings, type AppliedToolSettings, type ToolSettings } from './call-settings.js'
export { callToolSettings, noToolSettings, processToolSettings, storedToolSettings, toolUnrestricted, withCallSettings, withStoredSettings, type AppliedToolSettings, type ToolSettings } from './call-settings.js'

/**
 * The settings that apply to the tool, or with `commands` to one call whose own and nested commands those are.
 * With "Restrict commands" on, or when the old model decides, they are today's stored settings.
 * With it off, the vendor decides: the write switch, the allow-lists and the delete, security and pack toggles let every write through.
 * A call still gets today's stored settings when it runs a command no inventory names, a command on a credential Artium itself uses,
 * or a command that returns a secret while "Show secrets" is off. With `picked`, for a delegated token, such a command also needs the token's exact pick of it.
 * Commands that only set a secret follow the vendor.
 */
export function toolSettings(db: Database.Database, tool: ToolName, commands?: readonly string[], picked?: (command: string) => boolean): AppliedToolSettings {
  const r = row(db, tool), stored = r ? parsed(r.native_settings) : {}, showSecrets = r ? storedShowSecrets(r.native_settings) === true : false
  const vendorDecides = toolUnrestricted(db, tool) && !commands?.some(c => keepsStoredSettings(tool, c, showSecrets, picked))
  // The tool process is told to show secrets only on the vendor's path, and for a delegated token only when it picked every command of the call.
  return applied(r, vendorDecides ? vendorDecided(tool, stored, showSecrets) : stored, vendorDecides, vendorDecides && showSecrets && (!picked || (commands ?? []).every(picked)))
}
/**
 * Whether a call that runs the command keeps today's stored settings whatever "Restrict commands" says: a command no inventory names,
 * one on a credential Artium itself uses, or one that returns a secret unless "Show secrets" is on (and, with `picked`, the delegated token picked it).
 */
export function keepsStoredSettings(tool: ToolName, command: string, showSecrets = false, picked?: (command: string) => boolean): boolean {
  if (!inventoried(tool, command)) return true
  const effect = secretEffect(tool, command)
  return effect === 'own' || (effect === 'returns' && !(showSecrets && (picked?.(command) ?? true)))
}
/**
 * The settings the tool process gets for one call of the commands from `stored`, as `toolSettings` and `withCallSettings` decide them,
 * with "Restrict commands" in effect and off (`unrestricted`) or not, and "Show secrets" on or off.
 * For the previews of both switches, which ask the run's own steps with the settings before and after.
 */
export function commandSettings(tool: ToolName, stored: Record<string, unknown>, unrestricted: boolean, commands: readonly string[], showSecrets = false): ToolSettings {
  const vendorDecides = unrestricted && !settingsKeptTools[tool] && !commands.some(c => keepsStoredSettings(tool, c, showSecrets))
  return toolProcessSettings(tool, applied(undefined, vendorDecides ? vendorDecided(tool, stored, showSecrets) : stored, vendorDecides, vendorDecides && showSecrets))
}

const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const
const inventoryCommands = new Map<ToolName, Set<string>>()
function inventoried(tool: ToolName, command: string): boolean {
  let known = inventoryCommands.get(tool)
  if (!known) {
    const manifest = toolManifests[tool] as Partial<Record<typeof sections[number], readonly { command: string; canonicalCommand?: string }[]>>
    // A transfer names its reviewed write operation rather than a command, so the tool's write catalogue counts as known too.
    inventoryCommands.set(tool, known = new Set(['home', 'version', ...sections.flatMap(s => (manifest[s] ?? []).flatMap(r => [r.command || 'home', ...(r.canonicalCommand ? [r.canonicalCommand] : [])])), ...toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues] ?? []]))
  }
  return known.has(command)
}

const rtrCommands = falconRtrSettingsSchema.shape.commands.unwrap().element.options
const shodanCatalogue = (policy: string) => userGrantPolicies['shodan-axi']![policy]!.operations.map(o => o.id)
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
      // A category opens only where its policy object, which holds the budgets and grants, exists. Without one every binding refuses, so nothing opens.
      const stored = (s.allowedOperations ?? {}) as Partial<Record<'streams' | 'scans' | 'writes' | 'exports', string[]>>
      const writeCodes = shodanCatalogue('writes').filter(c => showSecrets || !shodanCredentialGrants[c] || stored.writes?.includes(c))
      const open = (policy: string, codes: string[], kept: string[] | undefined) => s[policy] ? codes : kept
      const allowedOperations = { streams: open('sessions', shodanCatalogue('sessions'), stored.streams), scans: open('scans', shodanCatalogue('scans'), stored.scans), writes: open('writes', writeCodes, stored.writes), exports: open('exports', shodanCatalogue('exports'), stored.exports) }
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
