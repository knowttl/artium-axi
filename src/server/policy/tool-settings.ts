import { AsyncLocalStorage } from 'node:async_hooks'
import type Database from 'better-sqlite3'
import { falconRtrSettingsSchema, falconWriteOperations } from '../../shared/api.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { userGrantPolicies } from '../../shared/user-grants.js'
import { stmt } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import { protectedCommand, settingsKeptTools, shodanCredentialGrants } from './credential-commands.js'
import { roleModelDecides, toolWriteCatalogues } from './policy.js'

declare const appliedBrand: unique symbol
/** A tool's native settings as they apply, made only here, so a reader cannot pass the stored JSON on by mistake. */
export type ToolSettings = Readonly<Record<string, unknown>> & { readonly [appliedBrand]: true }
/**
 * The settings that apply to a tool, or to one call of it.
 * Raw API mode and routes are always the stored ones: every Raw API can reach credential routes, so they stay as configured whatever "Restrict commands" says.
 */
export interface AppliedToolSettings { native: ToolSettings; rawApiMode: string; rawApiRoutes: string | null; vendorDecides: boolean }

type ToolRow = { native_settings: string; raw_api_mode: string; raw_api_routes: string | null; restrict_commands?: number }
const brand = (settings: Record<string, unknown>) => settings as ToolSettings
/** No settings, for a tool with no row. */
export const noToolSettings: ToolSettings = brand({})
const parsed = (stored: string): Record<string, unknown> => { const v: unknown = JSON.parse(stored); return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {} }
// A store from before migration 47 has no restrict_commands column. Every tool there is restricted.
const row = (db: Database.Database, tool: ToolName) => stmt(db, 'SELECT * FROM tools WHERE name = ?').get(tool) as ToolRow | undefined
const applied = (r: ToolRow | undefined, native: Record<string, unknown>, vendorDecides: boolean): AppliedToolSettings =>
  ({ native: brand(native), rawApiMode: r?.raw_api_mode ?? 'off', rawApiRoutes: r?.raw_api_routes ?? null, vendorDecides })

/** Today's stored settings, for the administrator's screens, the access migration and the writers. Enforcement uses `toolSettings`. */
export function storedToolSettings(db: Database.Database, tool: ToolName): AppliedToolSettings {
  const r = row(db, tool); return applied(r, r ? parsed(r.native_settings) : {}, false)
}

/** Whether the tool's "Restrict commands" setting is off and has an effect: the role model decides, and the tool does not keep its settings. */
export function toolUnrestricted(db: Database.Database, tool: ToolName): boolean {
  return row(db, tool)?.restrict_commands === 0 && !settingsKeptTools[tool] && roleModelDecides(db)
}

/**
 * The settings that apply to the tool, or with `commands` to one call whose own and nested commands those are.
 * With "Restrict commands" on, or when the old model decides, they are today's stored settings.
 * With it off, the vendor decides: the write switch, the allow-lists and the delete, security and pack toggles let every write through.
 * A call that runs a protected command, or a command no inventory names, still gets today's stored settings.
 */
export function toolSettings(db: Database.Database, tool: ToolName, commands?: readonly string[]): AppliedToolSettings {
  const r = row(db, tool), stored = r ? parsed(r.native_settings) : {}
  if (!toolUnrestricted(db, tool) || commands?.some(c => protectedCommand(tool, c) || !inventoried(tool, c))) return applied(r, stored, false)
  return applied(r, vendorDecided(tool, stored), true)
}

const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const
const inventoryCommands = new Map<ToolName, Set<string>>()
function inventoried(tool: ToolName, command: string): boolean {
  let known = inventoryCommands.get(tool)
  if (!known) {
    const manifest = toolManifests[tool] as Partial<Record<typeof sections[number], readonly { command: string; canonicalCommand?: string }[]>>
    inventoryCommands.set(tool, known = new Set(['home', 'version', ...sections.flatMap(s => (manifest[s] ?? []).flatMap(r => [r.command || 'home', ...(r.canonicalCommand ? [r.canonicalCommand] : [])]))]))
  }
  return known.has(command)
}

const rtrCommands = falconRtrSettingsSchema.shape.commands.unwrap().element.options
const shodanCatalogue = (policy: string) => userGrantPolicies['shodan-axi']![policy]!.operations.map(o => o.id)
/** The settings that apply to an ordinary command of the tool with "Restrict commands" off, from its stored settings. */
export const unrestrictedSettings = (tool: ToolName, stored: Record<string, unknown>): Record<string, unknown> => vendorDecided(tool, stored)
/**
 * The tool's settings with every permission the vendor decides opened, and every other setting as stored.
 * Kept as stored: budgets and limits, scopes such as Azure subscriptions, Graph preview, Raw API writes kept in an allow-list (Tenable raw-write),
 * Check Point event actions (each is named, so only the stored ones are known) and the Shodan grants that set a notifier's secrets.
 */
function vendorDecided(tool: ToolName, s: Record<string, unknown>): Record<string, unknown> {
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
      const stored = (s.allowedOperations ?? {}) as Partial<Record<'streams' | 'scans' | 'writes' | 'exports', string[]>>
      const writeCodes = shodanCatalogue('writes').filter(c => !shodanCredentialGrants[c] || stored.writes?.includes(c))
      return { ...s, allowedOperations: { streams: shodanCatalogue('sessions'), scans: shodanCatalogue('scans'), writes: writeCodes, exports: shodanCatalogue('exports') } }
    }
    default: return s
  }
}

const callSettings = new AsyncLocalStorage<{ tool: ToolName; native: ToolSettings }>()
/** Runs `fn`, including its awaits, with `settings` as the tool's settings handed to the tool process for this call. */
export const withCallSettings = <T>(tool: ToolName, settings: AppliedToolSettings, fn: () => T): T => callSettings.run({ tool, native: settings.native }, fn)
/** The settings handed to the tool process: the current call's, or today's stored settings outside a call. */
export function processToolSettings(db: Database.Database, tool: ToolName): ToolSettings {
  const call = callSettings.getStore(); return call?.tool === tool ? call.native : storedToolSettings(db, tool).native
}
