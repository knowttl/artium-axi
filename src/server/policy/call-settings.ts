import { AsyncLocalStorage } from 'node:async_hooks'
import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import { stmt, type ToolName } from '../store/db.js'
import { settingsKeptTools } from './credential-commands.js'

// The stored settings and the settings of the current call, which the credential store reads. Kept apart from tool-settings.ts so the store does not load the access policy.

declare const appliedBrand: unique symbol
/** A tool's native settings as they apply, made only here and in tool-settings.ts, so a reader cannot pass the stored JSON on by mistake. */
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
export const brand = (settings: Record<string, unknown>) => settings as ToolSettings
/** No settings, for a tool with no row. */
export const noToolSettings: ToolSettings = brand({})
/** The stored settings, or undefined when they are JSON but not an object. */
export const readableSettings = (stored: string): Record<string, unknown> | undefined => { const v: unknown = JSON.parse(stored); return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : undefined }
export const parsed = (stored: string): Record<string, unknown> => readableSettings(stored) ?? {}
// A store from before migration 47 has no restrict_commands column. Every tool there is restricted.
export const row = (db: Database.Database, tool: ToolName) => stmt(db, 'SELECT * FROM tools WHERE name = ?').get(tool) as ToolRow | undefined
export const applied = (r: ToolRow | undefined, native: Record<string, unknown>, vendorDecides: boolean): AppliedToolSettings =>
  ({ native: brand(native), rawApiMode: r?.raw_api_mode ?? 'off', rawApiRoutes: r?.raw_api_routes ?? null, vendorDecides, vendorDecidesScope: vendorDecides && r !== undefined && readableSettings(r.native_settings) !== undefined, nativeText: vendorDecides ? JSON.stringify(native) : r?.native_settings ?? '{}' })

/** Today's stored settings, for the administrator's screens, the access export and the writers. Enforcement uses `toolSettings`. */
export function storedToolSettings(db: Database.Database, tool: ToolName): AppliedToolSettings {
  const r = row(db, tool); return applied(r, r ? parsed(r.native_settings) : {}, false)
}

/** Whether the tool's "Restrict commands" setting is off and has an effect: the tool does not keep its settings. */
export function toolUnrestricted(db: Database.Database, tool: ToolName): boolean {
  return row(db, tool)?.restrict_commands === 0 && !settingsKeptTools[tool]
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
