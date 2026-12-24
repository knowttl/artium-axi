import type Database from 'better-sqlite3'
import { toolManifests } from '../../shared/tool-manifests.js'
import { protectedCommand, settingsKeptTools, shodanCredentialGrants } from '../policy/credential-commands.js'
import { toolSettings, unrestrictedSettings } from '../policy/tool-settings.js'
import type { ToolName } from '../store/credential-store.js'
import { toolWriteCatalogues } from '../policy/policy.js'

// What "Restrict commands" changes for a tool, worked out from the same settings `toolSettings` applies, so the screens never keep a second list.

/**
 * Every permission the settings give, by name: each switch that is on as its key path, and each listed item as the list's key path and the item.
 * Write operations, the list most tools use, are named by the operation alone. Numbers such as budgets are not permissions and are left out.
 */
export function permissionNames(settings: Record<string, unknown>): string[] {
  const names = (value: unknown, path: string): string[] => value === true ? [path]
    : Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string').map(v => path === 'writes.operations' ? v : `${path} ${v}`)
    : value && typeof value === 'object' ? Object.entries(value).flatMap(([k, v]) => names(v, path ? `${path}.${k}` : k)) : []
  return [...new Set(names(settings, ''))].sort()
}

/** The permissions the tool gives an ordinary command now, as `toolSettings` applies them. */
export const appliedPermissions = (db: Database.Database, tool: ToolName): string[] => permissionNames(toolSettings(db, tool).native)

// Shodan opens a category only where its settings object, with the budgets, exists. Only the objects' presence matters for what opens.
const shodanPolicies = ['sessions', 'scans', 'writes', 'exports']
const policyObjects = (tool: ToolName, has: (policy: string) => boolean): Record<string, unknown> => tool === 'shodan-axi' ? Object.fromEntries(shodanPolicies.filter(has).map(p => [p, {}])) : {}

/** Whether "Restrict commands" changes anything for the tool: with it off some setting opens, once the tool has the settings objects it needs. */
export const restrictMatters = (tool: ToolName): boolean => !settingsKeptTools[tool] && permissionNames(unrestrictedSettings(tool, policyObjects(tool, () => true))).length > 0

const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const
/**
 * The stored limits that still decide something while "Restrict commands" is off and in effect:
 * the protected commands, which keep every stored setting, and the operations the vendor-decided settings never open, which stay as stored.
 * A Shodan category without its settings object opens nothing, so its stored list stays too.
 */
export function limitsThatStillApply(tool: ToolName, stored: Record<string, unknown>): { protectedCommands: string[]; keptOperations: string[] } {
  const manifest = toolManifests[tool] as Partial<Record<typeof sections[number], readonly { command: string }[]>>
  const protectedCommands = [...new Set(sections.flatMap(s => (manifest[s] ?? []).map(r => r.command)).filter(c => c && protectedCommand(tool, c)))].sort()
  const opened = new Set(permissionNames(unrestrictedSettings(tool, policyObjects(tool, p => !!stored[p]))))
  const catalogue = tool === 'shodan-axi' ? Object.keys(shodanCredentialGrants).map(o => `allowedOperations.writes ${o}`) : toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues] ?? []
  return { protectedCommands, keptOperations: [...new Set([...catalogue, ...permissionNames(stored)])].filter(o => !opened.has(o)).sort() }
}
