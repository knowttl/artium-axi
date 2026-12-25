import { AsyncLocalStorage } from 'node:async_hooks'
import type Database from 'better-sqlite3'
import { falconRtrSettingsSchema, falconWriteOperations } from '../../shared/api.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { shodanOperationCatalogues } from '../../shared/shodan-operations.js'
import { shodanWriteCommands } from '../../shared/shodan-write.js'
import { ArtiumError } from '../../shared/errors.js'
import { stmt } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import type { Adapter } from '../adapters/types.js'
import { protectedCommand, settingsKeptTools, shodanCredentialGrants } from './credential-commands.js'
import { toolWriteCatalogues } from './policy.js'

declare const appliedBrand: unique symbol
/** A tool's native settings as they apply, made only here, so a reader cannot pass the stored JSON on by mistake. */
export type ToolSettings = Readonly<Record<string, unknown>> & { readonly [appliedBrand]: true }
/**
 * The settings that apply to a tool, or to one call of it.
 * Raw API mode and routes are always the stored ones: every Raw API can reach credential routes, so they stay as configured whatever "Restrict commands" says.
 */
export interface AppliedToolSettings {
  native: ToolSettings; rawApiMode: string; rawApiRoutes: string | null; vendorDecides: boolean
  /**
   * Whether the vendor also decides which scopes a write may target when no setting names any: `vendorDecides` with readable stored settings.
   * Damaged stored settings apply as none, so without this a lost scope would look like one nobody stored.
   */
  vendorDecidesScope: boolean
  /** The settings as text for a binding hash: the stored text itself when they are the stored settings, so the hash of a restricted tool stays as before. */
  nativeText: string
}

type ToolRow = { native_settings: string; raw_api_mode: string; raw_api_routes: string | null; restrict_commands?: number }
const brand = (settings: Record<string, unknown>) => settings as ToolSettings
/** No settings, for a tool with no row. */
export const noToolSettings: ToolSettings = brand({})
/** The stored settings, or undefined when they are JSON but not an object. */
export const readableSettings = (stored: string): Record<string, unknown> | undefined => { const v: unknown = JSON.parse(stored); return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : undefined }
const parsed = (stored: string): Record<string, unknown> => readableSettings(stored) ?? {}
// A store from before migration 47 has no restrict_commands column. Every tool there is restricted.
const row = (db: Database.Database, tool: ToolName) => stmt(db, 'SELECT * FROM tools WHERE name = ?').get(tool) as ToolRow | undefined
const applied = (r: ToolRow | undefined, native: Record<string, unknown>, vendorDecides: boolean): AppliedToolSettings =>
  ({ native: brand(native), rawApiMode: r?.raw_api_mode ?? 'off', rawApiRoutes: r?.raw_api_routes ?? null, vendorDecides, vendorDecidesScope: vendorDecides && r !== undefined && readableSettings(r.native_settings) !== undefined, nativeText: vendorDecides ? JSON.stringify(native) : r?.native_settings ?? '{}' })

/** Today's stored settings, for the administrator's screens, the access export and the writers. Enforcement uses `toolSettings`. */
export function storedToolSettings(db: Database.Database, tool: ToolName): AppliedToolSettings {
  const r = row(db, tool); return applied(r, r ? parsed(r.native_settings) : {}, false)
}

/** The tool's "Restrict commands" setting as stored, whether or not it has an effect. */
export const restrictCommandsStored = (db: Database.Database, tool: ToolName): boolean => row(db, tool)?.restrict_commands !== 0
const sortedSettings = (v: unknown): unknown => Array.isArray(v) ? [...new Set(v.map(e => JSON.stringify(sortedSettings(e))))].sort().map(e => JSON.parse(e) as unknown) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : 1).map(([k, e]) => [k, sortedSettings(e)])) : v
/** Settings as canonical text. Every list in them is a set, so another key or list order is the same settings. */
export const canonicalSettings = (value: unknown): string | undefined => JSON.stringify(sortedSettings(value))
/** Whether the tool's "Restrict commands" setting is off and has an effect: the tool does not keep its settings. */
export function toolUnrestricted(db: Database.Database, tool: ToolName): boolean {
  return row(db, tool)?.restrict_commands === 0 && !settingsKeptTools[tool]
}

/**
 * The settings that apply to the tool, or with `commands` to one call whose own and nested commands those are.
 * With "Restrict commands" on, they are today's stored settings.
 * With it off, the vendor decides: the write switch, the allow-lists and the delete, security and pack toggles let every write through.
 * A call that runs a protected command, or a command no inventory names, still gets today's stored settings.
 */
export function toolSettings(db: Database.Database, tool: ToolName, commands?: readonly string[]): AppliedToolSettings {
  const r = row(db, tool), stored = r ? parsed(r.native_settings) : {}, vendorDecides = toolUnrestricted(db, tool) && !commands?.some(c => keepsStoredSettings(tool, c))
  return applied(r, vendorDecides ? vendorDecided(tool, stored) : stored, vendorDecides)
}
/** Whether a call that runs the command keeps today's stored settings whatever "Restrict commands" says: a protected command, or one no inventory names. */
export const keepsStoredSettings = (tool: ToolName, command: string): boolean => protectedCommand(tool, command) || !inventoried(tool, command)
/** What a call is answered with: the tool's settings and whether the vendor decides them. */
export type CallAnswerSettings = Pick<AppliedToolSettings, 'native' | 'vendorDecides'>
/**
 * The settings `toolSettings` applies to one call of the commands from `stored`, with "Restrict commands" in effect and off (`unrestricted`) or not.
 * For the "Restrict commands" preview, which asks the run's own steps with the settings before and after the switch.
 */
export function commandAnswerSettings(tool: ToolName, stored: Record<string, unknown>, unrestricted: boolean, commands: readonly string[]): CallAnswerSettings {
  const vendorDecides = unrestricted && !settingsKeptTools[tool] && !commands.some(c => keepsStoredSettings(tool, c))
  return { native: brand(vendorDecides ? vendorDecided(tool, stored) : stored), vendorDecides }
}
/** The tool's settings of `commandAnswerSettings`. */
export const commandSettings = (...a: Parameters<typeof commandAnswerSettings>): ToolSettings => commandAnswerSettings(...a).native
/** What `toolSettings` applies to each call of the tool, from one read of its row, for a preview that asks about every command. */
export function answerSettingsSnapshot(db: Database.Database, tool: ToolName): (commands: readonly string[]) => CallAnswerSettings {
  const r = row(db, tool), stored = r ? parsed(r.native_settings) : {}, unrestricted = r?.restrict_commands === 0
  return commands => commandAnswerSettings(tool, stored, unrestricted, commands)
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
      // A category opens only where its policy object, which holds the budgets, exists. Without one every binding refuses, so nothing opens.
      const stored = (s.allowedOperations ?? {}) as Partial<Record<'streams' | 'scans' | 'writes' | 'exports', string[]>>
      const writeCodes = [...new Set([...shodanCatalogue('writes'), ...Object.values(shodanWriteCommands).flatMap(c => c.grants)])].filter(c => !shodanCredentialGrants[c] || stored.writes?.includes(c))
      const open = (policy: string, codes: string[], kept: string[] | undefined) => s[policy] ? codes : kept
      const allowedOperations = { streams: open('sessions', shodanCatalogue('streams'), stored.streams), scans: open('scans', shodanCatalogue('scans'), stored.scans), writes: open('writes', writeCodes, stored.writes), exports: open('exports', shodanCatalogue('exports'), stored.exports) }
      return { ...s, allowedOperations: Object.fromEntries(Object.entries(allowedOperations).filter(([, v]) => v !== undefined)) }
    }
    default: return s
  }
}

const callSettings = new AsyncLocalStorage<{ tool: ToolName; native: ToolSettings; vendorDecidesScope: boolean }>()
/** Runs `fn`, including its awaits, with `settings` as the tool's settings handed to the tool process for this call. */
export const withCallSettings = <T>(tool: ToolName, settings: AppliedToolSettings, fn: () => T): T => callSettings.run({ tool, native: settings.native, vendorDecidesScope: settings.vendorDecidesScope }, fn)
/**
 * Runs `fn` with today's stored settings as the tool's settings, for a path Artium starts itself rather than a person's call:
 * health checks, connection tests and credential validation.
 */
export const withStoredSettings = <T>(db: Database.Database, tool: ToolName, fn: () => T): T => withCallSettings(tool, storedToolSettings(db, tool), fn)
/** `vendorDecidesScope` of the current call's settings. False outside a call and for a path that runs with the stored settings. */
export const callVendorDecidesScope = (tool: ToolName): boolean => { const call = callSettings.getStore(); return call?.tool === tool && call.vendorDecidesScope }
/** The current call's settings, or today's stored settings outside a call. For the administrator's credential reads, which never reach a tool process. */
export function processToolSettings(db: Database.Database, tool: ToolName): ToolSettings {
  const call = callSettings.getStore(); return call?.tool === tool ? call.native : storedToolSettings(db, tool).native
}
/**
 * The settings an adapter hands to the tool process. A tool with "Restrict commands" off and in effect has no stored fallback:
 * code that reads them outside `withCallSettings` or `withStoredSettings` is refused, so it cannot silently get the stored settings.
 */
export function callToolSettings(db: Database.Database, tool: ToolName): ToolSettings {
  const call = callSettings.getStore(); if (call?.tool === tool) return call.native
  if (toolUnrestricted(db, tool)) throw new ArtiumError('INTERNAL_ERROR', 'Tool settings were read outside a call.')
  return storedToolSettings(db, tool).native
}
/**
 * The adapter with every prepare run under the settings that apply to the tool's ordinary commands at that moment.
 * For sessions, streams and exports that Artium authorised from those same settings before it prepares the tool process.
 */
export const withAppliedSettings = (db: Database.Database, adapter: Adapter<unknown>): Adapter<unknown> =>
  ({ ...adapter, prepare: (...a) => withCallSettings(adapter.name, toolSettings(db, adapter.name), () => adapter.prepare(...a)) })
