import type Database from 'better-sqlite3'
import { falconOpenOperations } from '../../shared/api.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { secretEffect, settingsKeptTools, shodanCredentialGrants } from '../policy/credential-commands.js'
import { toolSettings, unrestrictedSettings } from '../policy/tool-settings.js'
import type { ToolName } from '../store/credential-store.js'
import { toolWriteCatalogues } from '../policy/policy.js'

// What "Restrict commands" changes for a tool, worked out from the same settings `toolSettings` applies, so the screens never keep a second list.

/**
 * Every permission the settings give, by name: each switch that is on as its key path, and each listed item as the list's key path and the item.
 * Write operations, the list most tools use, are named by the operation alone. Numbers such as budgets are not permissions and are left out, and so are per-person grants.
 * A list or switch beside an `allowWrites` or `enabled` that is not on gives nothing, at the top level only for AWX, whose other switches need its write switch.
 * Proxmox and Technitium allow an operation only where both write lists do.
 * Operations every setting allows, such as Falcon's open writes and Microsoft Graph's Entra pack, are left out, because no setting opens them.
 */
export function permissionNames(tool: ToolName, settings: Record<string, unknown>): string[] {
  const names = (value: unknown, path: string, switchedOff: boolean): string[] => value === true ? (switchedOff ? [] : [path])
    : Array.isArray(value) ? (switchedOff ? [] : value.filter((v): v is string => typeof v === 'string').map(v => path === 'writes.operations' ? v : `${path} ${v}`))
    : value && typeof value === 'object' ? Object.entries(value).filter(([k]) => k !== 'grants').flatMap(([k, v]) => {
      const o = value as Record<string, unknown>, off = switchedOff || ((path !== '' || tool === 'awx-axi') && k !== 'allowWrites' && Object.hasOwn(o, 'allowWrites') && o.allowWrites !== true) || (k !== 'enabled' && Object.hasOwn(o, 'enabled') && o.enabled !== true)
      return names(v, path ? `${path}.${k}` : k, off)
    }) : []
  return [...new Set(names(tool === 'awx-axi' ? { allowWrites: false, ...settings } : bothWriteLists(tool, settings), '', false).filter(n => !alwaysOpen[tool]?.includes(n)))].sort()
}
const alwaysOpen: Partial<Record<ToolName, readonly string[]>> = { 'falcon-axi': falconOpenOperations, 'mg-axi': ['enabledPacks entra'] }
/** For Proxmox and Technitium, the settings with the write operations both lists allow, named once, in place of the two lists. */
function bothWriteLists(tool: ToolName, settings: Record<string, unknown>): Record<string, unknown> {
  if (tool !== 'proxmox-axi' && tool !== 'technitium-axi') return settings
  type List = { allowWrites?: boolean; operations?: string[] } | undefined
  const allowed = (l: List, switched: boolean) => !switched || l?.allowWrites === true ? l?.operations ?? [] : [], writes = settings.writes as List, host = settings.hostWrites as List
  const hostOps = new Set(allowed(host, true)), { operations: _w, ...writesRest } = writes ?? {}, { operations: _h, ...hostRest } = host ?? {}
  return { ...settings, writes: { ...writesRest, operations: allowed(writes, tool === 'technitium-axi').filter(o => hostOps.has(o)) }, hostWrites: hostRest }
}
/** Whether a Read only holder uses the permission too: the Microsoft Graph packs, the Shodan streams and protected reads open reads. */
export const readPermission = (name: string): boolean => name.startsWith('enabledPacks ') || name.startsWith('allowedOperations.streams ') || name.startsWith('read ')
/** The permissions the tool gives an ordinary command now, as `toolSettings` applies them, and the protected commands it opens. */
export const appliedPermissions = (db: Database.Database, tool: ToolName): string[] => [...permissionNames(tool, toolSettings(db, tool).native), ...openedProtectedCommands(db, tool)].sort()

// Shodan opens a category only where its settings object, with the budgets, exists. Only the objects' presence matters for what opens.
const shodanPolicies = ['sessions', 'scans', 'writes', 'exports']
const policyObjects = (tool: ToolName, has: (policy: string) => boolean): Record<string, unknown> => tool === 'shodan-axi' ? Object.fromEntries(shodanPolicies.filter(has).map(p => [p, {}])) : {}

/** Whether "Restrict commands" changes anything for the tool: with it off some setting opens, once the tool has the settings objects it needs. */
export const restrictMatters = (tool: ToolName): boolean => !settingsKeptTools[tool] && permissionNames(tool, unrestrictedSettings(tool, policyObjects(tool, () => true))).length > 0

const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const
type Row = { command: string; effect?: string }
const manifestRows = (tool: ToolName) => { const m = toolManifests[tool] as Partial<Record<typeof sections[number], readonly Row[]>>; return sections.flatMap(s => (m[s] ?? []).filter(r => r.command).map(r => ({ ...r, read: s === 'commands' && r.effect !== 'write' }))) }
/** The tool's commands that return or show a secret, which "Show secrets" opens while "Restrict commands" is off. */
export const secretCommands = (tool: ToolName): string[] => [...new Set(manifestRows(tool).map(r => r.command).filter(c => secretEffect(tool, c) === 'returns'))].sort()
/** Whether "Show secrets" can change anything for the tool: it has commands that return a secret and does not keep its settings. */
export const showSecretsMatters = (tool: ToolName): boolean => !settingsKeptTools[tool] && secretCommands(tool).length > 0
/**
 * The protected commands the tool opens now, as `toolSettings` decides each one: `read <command>` for a read, which Read only holders use, and `command <command>` for a change.
 */
export const openedProtectedCommands = (db: Database.Database, tool: ToolName): string[] =>
  [...new Set(manifestRows(tool).filter(r => secretEffect(tool, r.command) && toolSettings(db, tool, [r.command]).vendorDecides).map(r => `${r.read ? 'read' : 'command'} ${r.command}`))].sort()

/**
 * The stored limits that still decide something while "Restrict commands" is off and in effect:
 * the protected commands that keep every stored setting, which are those on a credential Artium uses and, unless `showSecrets`, those that return a secret,
 * and the operations the vendor-decided settings never open, which stay as stored. A Shodan category without its settings object opens nothing, so its stored list stays too.
 */
export function limitsThatStillApply(tool: ToolName, stored: Record<string, unknown>, showSecrets = false): { protectedCommands: string[]; keptOperations: string[] } {
  const protectedCommands = [...new Set(manifestRows(tool).map(r => r.command).filter(c => { const e = secretEffect(tool, c); return e === 'own' || (e === 'returns' && !showSecrets) }))].sort()
  const opened = new Set(permissionNames(tool, unrestrictedSettings(tool, policyObjects(tool, p => !!stored[p]), showSecrets)))
  const catalogue = tool === 'shodan-axi' ? Object.keys(shodanCredentialGrants).map(o => `allowedOperations.writes ${o}`) : toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues] ?? []
  return { protectedCommands, keptOperations: [...new Set([...catalogue, ...permissionNames(tool, stored)])].filter(o => !opened.has(o)).sort() }
}
