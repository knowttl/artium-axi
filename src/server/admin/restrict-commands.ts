import type Database from 'better-sqlite3'
import { toolManifests } from '../../shared/tool-manifests.js'
import { protectedCommand, settingsKeptTools, shodanCredentialGrants } from '../policy/credential-commands.js'
import { toolSettings, unrestrictedSettings } from '../policy/tool-settings.js'
import type { ToolName } from '../store/credential-store.js'
import { writePolicies } from './tools.js'

// What "Restrict commands" changes for a tool, worked out from the same settings `toolSettings` applies, so the screens never keep a second list.

/** What a tool's write settings allow, by name: each allowed operation, or Allow writes for a tool without an operations list, and each delete or security switch that is on. */
export function allowedWrites(tool: ToolName, settings: Record<string, unknown>): string[] {
  const state = writePolicies[tool].read(settings), names = state.enabled ? state.supportedOperations ? [...state.allowedOperations] : ['Allow writes'] : []
  if (tool === 'awx-axi' && settings.allowDeletes === true) names.push('Allow destructive deletes')
  if (tool === 'awx-axi' && settings.allowSecurityAdministration === true) names.push('Allow security administration')
  if (tool === 'beyondtrust-axi' && (settings.writes as { allowDeletes?: unknown } | undefined)?.allowDeletes === true) names.push('Allow deletes')
  if (tool === 'shodan-axi') for (const [kind, ops] of Object.entries((settings.allowedOperations ?? {}) as Record<string, unknown>)) if (Array.isArray(ops)) names.push(...ops.map(o => `${kind} ${String(o)}`))
  return [...new Set(names)].sort()
}

/** The writes the tool allows for an ordinary command now, as `toolSettings` applies them. */
export const appliedWrites = (db: Database.Database, tool: ToolName): string[] => allowedWrites(tool, toolSettings(db, tool).native)

/** Whether "Restrict commands" changes anything for the tool: with it off some setting opens. */
export const restrictMatters = (tool: ToolName): boolean => !settingsKeptTools[tool] && JSON.stringify(unrestrictedSettings(tool, {})) !== '{}'

const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const
/**
 * The stored limits that still decide something while "Restrict commands" is off and in effect:
 * the protected commands, which keep every stored setting, and the operations the vendor-decided settings never open, which stay as stored.
 */
export function limitsThatStillApply(tool: ToolName, stored: Record<string, unknown>): { protectedCommands: string[]; keptOperations: string[] } {
  const manifest = toolManifests[tool] as Partial<Record<typeof sections[number], readonly { command: string }[]>>
  const protectedCommands = [...new Set(sections.flatMap(s => (manifest[s] ?? []).map(r => r.command)).filter(c => c && protectedCommand(tool, c)))].sort()
  const opened = new Set(allowedWrites(tool, unrestrictedSettings(tool, {})))
  const supported = tool === 'shodan-axi' ? Object.keys(shodanCredentialGrants).map(o => `writes ${o}`) : writePolicies[tool].read(stored).supportedOperations ?? []
  return { protectedCommands, keptOperations: [...new Set([...supported, ...allowedWrites(tool, stored)])].filter(o => !opened.has(o)).sort() }
}
