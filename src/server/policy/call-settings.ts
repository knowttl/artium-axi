import { AsyncLocalStorage } from 'node:async_hooks'
import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import type { ToolName } from '../store/credential-store.js'
import { stmt } from '../store/statements.js'
import { roleModelDecides } from './answering-model.js'
import { settingsKeptTools } from './credential-commands.js'

// The stored settings and the settings of the current call, which the credential store reads. Kept apart from tool-settings.ts so the store does not import the policy and the routes.

declare const appliedBrand: unique symbol
/** A tool's native settings as they apply, made only here and in tool-settings.ts, so a reader cannot pass the stored JSON on by mistake. */
export type ToolSettings = Readonly<Record<string, unknown>> & { readonly [appliedBrand]: true }
/**
 * The settings that apply to a tool, or to one call of it.
 * Raw API mode and routes are always the stored ones: every Raw API can reach credential routes, so they stay as configured whatever "Restrict commands" says.
 */
export interface AppliedToolSettings {
  native: ToolSettings; rawApiMode: string; rawApiRoutes: string | null; vendorDecides: boolean
  /** The settings as text for a binding hash: the stored text itself when they are the stored settings, so the hash of a restricted tool stays as before. */
  nativeText: string
  /** Set when "Show secrets" is on and applies to this call, so the tool process is told to show the secrets it returns. */
  showSecrets?: true
}

type ToolRow = { native_settings: string; raw_api_mode: string; raw_api_routes: string | null; restrict_commands?: number }
export const brand = (settings: Record<string, unknown>) => settings as ToolSettings
/** No settings, for a tool with no row. */
export const noToolSettings: ToolSettings = brand({})
/** The stored settings, with "Show secrets" apart: it is Artium's choice for the tool, not a permission the tool's own settings hold. */
export function parsed(stored: string): Record<string, unknown> {
  const v: unknown = JSON.parse(stored); if (!v || typeof v !== 'object' || Array.isArray(v)) return {}
  const { showSecrets: _, ...settings } = v as Record<string, unknown>; return settings
}
export const storedShowSecrets = (stored: string): boolean | undefined => { const v = (JSON.parse(stored) as { showSecrets?: unknown } | null)?.showSecrets; return typeof v === 'boolean' ? v : undefined }
// A store from before migration 47 has no restrict_commands column. Every tool there is restricted.
export const row = (db: Database.Database, tool: ToolName) => stmt(db, 'SELECT * FROM tools WHERE name = ?').get(tool) as ToolRow | undefined
export const applied = (r: ToolRow | undefined, native: Record<string, unknown>, vendorDecides: boolean, showSecrets = false): AppliedToolSettings =>
  ({ native: brand(native), rawApiMode: r?.raw_api_mode ?? 'off', rawApiRoutes: r?.raw_api_routes ?? null, vendorDecides, nativeText: vendorDecides ? JSON.stringify(native) : r?.native_settings ?? '{}', ...showSecrets ? { showSecrets: true as const } : {} })

/** Today's stored settings, for the administrator's screens, the access migration and the writers. Enforcement uses `toolSettings`. */
export function storedToolSettings(db: Database.Database, tool: ToolName): AppliedToolSettings {
  const r = row(db, tool); return applied(r, r ? parsed(r.native_settings) : {}, false)
}

/** Whether the tool's "Restrict commands" setting is off and has an effect: the role model decides, and the tool does not keep its settings. */
export function toolUnrestricted(db: Database.Database, tool: ToolName): boolean {
  return row(db, tool)?.restrict_commands === 0 && !settingsKeptTools[tool] && roleModelDecides(db)
}

/**
 * The tools whose pinned version knows the `showSecrets` setting, read from the credential schema each pinned version publishes, so adopting a version that knows it needs no list.
 * The one place Artium hands its "Show secrets" choice to a tool process. A version that does not know it would refuse its profile, so it gets nothing.
 */
export const toolsKnowingShowSecrets: ReadonlySet<ToolName> = new Set((Object.entries(toolManifests) as [ToolName, { credentialSchema?: { properties?: Record<string, unknown> } }][])
  .filter(([, m]) => m.credentialSchema?.properties?.showSecrets !== undefined).map(([tool]) => tool))
/** The settings the tool process gets for a call: the applied settings, with `showSecrets: true` added only where it is on, applies and the pinned version knows it. */
export const toolProcessSettings = (tool: ToolName, settings: Pick<AppliedToolSettings, 'native' | 'showSecrets'>): ToolSettings =>
  settings.showSecrets && toolsKnowingShowSecrets.has(tool) ? brand({ ...settings.native, showSecrets: true }) : settings.native

const callSettings = new AsyncLocalStorage<{ tool: ToolName; native: ToolSettings }>()
/** Runs `fn`, including its awaits, with `settings` as the tool's settings handed to the tool process for this call. */
export const withCallSettings = <T>(tool: ToolName, settings: AppliedToolSettings, fn: () => T): T => callSettings.run({ tool, native: toolProcessSettings(tool, settings) }, fn)
/**
 * Runs `fn` with today's stored settings as the tool's settings, for a path Artium starts itself rather than a person's call:
 * health checks, connection tests and credential validation.
 */
export const withStoredSettings = <T>(db: Database.Database, tool: ToolName, fn: () => T): T => withCallSettings(tool, storedToolSettings(db, tool), fn)
/** The current call's settings without `showSecrets`, or today's stored settings outside a call, merged into the credential an adapter reads. */
export function processToolSettings(db: Database.Database, tool: ToolName): ToolSettings {
  // The credential is checked against Artium's own schema, which has no showSecrets, so the adapter takes that choice from the call settings instead.
  const call = callSettings.getStore(); if (call?.tool !== tool) return storedToolSettings(db, tool).native
  const { showSecrets: _, ...native } = call.native; return brand(native)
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
