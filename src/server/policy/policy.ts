import type Database from 'better-sqlite3'
import type { z } from 'zod'
import { rawApiRoutesSchema, type rawApiModeSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Adapter } from '../adapters/types.js'
import type { RunnerInput } from '../runner/input.js'
import type { ToolName } from '../store/credential-store.js'
import { matchRawApiRoute, readRawApiCall, type RawApiCall } from './raw-api.js'

export function toolReadOnly(adapter: Adapter<unknown> | undefined, writesEnabled: boolean): boolean {
  return !writesEnabled && !adapter?.openPassthroughs?.length
}

export function instanceGranted(db: Database.Database, userId: string, tool: ToolName, credentialId: string, rawApiOnly = false): boolean {
  return !!db.prepare(`
    SELECT 1 FROM user_roles
    JOIN role_tools ON role_tools.role_id = user_roles.role_id
    WHERE user_roles.user_id = ? AND role_tools.tool = ? AND (? = 0 OR role_tools.raw_api = 1) AND (role_tools.all_instances = 1 OR EXISTS (
      SELECT 1 FROM role_tool_instances WHERE role_tool_instances.role_id = role_tools.role_id
        AND role_tool_instances.tool = role_tools.tool AND role_tool_instances.credential_id = ?)) LIMIT 1
  `).get(userId, tool, Number(rawApiOnly), credentialId)
}

export function checkToolPolicy(db: Database.Database, userId: string, tool: ToolName, credentialId?: string): void {
  const user = db.prepare('SELECT disabled FROM users WHERE id = ?').get(userId) as { disabled: number } | undefined
  if (!user || user.disabled) throw new ArtiumError('USER_DISABLED')
  const configured = db.prepare('SELECT enabled FROM tools WHERE name = ?').get(tool) as { enabled: number } | undefined
  if (!configured?.enabled) throw new ArtiumError('TOOL_DISABLED')
  const grant = db.prepare(`
    SELECT 1 FROM user_roles
    JOIN role_tools ON role_tools.role_id = user_roles.role_id
    WHERE user_roles.user_id = ? AND role_tools.tool = ? LIMIT 1
  `).get(userId, tool)
  if (!grant) throw new ArtiumError('TOOL_NOT_GRANTED')
  if (credentialId !== undefined && !instanceGranted(db, userId, tool, credentialId)) throw new ArtiumError('INSTANCE_NOT_FOUND')
}

export function rawApiModes(adapter: Adapter<unknown> | undefined): z.infer<typeof rawApiModeSchema>[] {
  if (!adapter?.rawApi) return []
  return ['off', 'read', 'read-writes']
}

export function parseRawApiRoutes(stored: string | null) {
  return rawApiRoutesSchema.parse(stored === null ? { get: [], write: [] } : JSON.parse(stored))
}

export function rawApiRouteList(stored: string | null, effect: 'read' | 'write'): readonly string[] {
  return parseRawApiRoutes(stored)[effect === 'write' ? 'write' : 'get']
}

export function rawApiGranted(db: Database.Database, userId: string, tool: ToolName, credentialId?: string): boolean {
  if (credentialId !== undefined) return instanceGranted(db, userId, tool, credentialId, true)
  return !!db.prepare(`
    SELECT 1 FROM user_roles
    JOIN role_tools ON role_tools.role_id = user_roles.role_id
    WHERE user_roles.user_id = ? AND role_tools.tool = ? AND role_tools.raw_api = 1 LIMIT 1
  `).get(userId, tool)
}

export function roleWriteGranted(db: Database.Database, userId: string, tool: ToolName, credentialId?: string): boolean {
  if (credentialId !== undefined) {
    return !!db.prepare(`
      SELECT 1 FROM user_roles
      JOIN role_tools ON role_tools.role_id = user_roles.role_id
      WHERE user_roles.user_id = ? AND role_tools.tool = ? AND role_tools.writes = 1 AND (role_tools.all_instances = 1 OR EXISTS (
        SELECT 1 FROM role_tool_instances WHERE role_tool_instances.role_id = role_tools.role_id
          AND role_tool_instances.tool = role_tools.tool AND role_tool_instances.credential_id = ?)) LIMIT 1
    `).get(userId, tool, credentialId)
  }
  return !!db.prepare(`
    SELECT 1 FROM user_roles
    JOIN role_tools ON role_tools.role_id = user_roles.role_id
    WHERE user_roles.user_id = ? AND role_tools.tool = ? AND role_tools.writes = 1 LIMIT 1
  `).get(userId, tool)
}

export function rawApiCommand(adapter: Adapter<unknown>, command: string): boolean {
  return adapter.rawApi?.commands.some(prefix => command === prefix || command.startsWith(`${prefix} `)) ?? false
}

export function rawApiModeAllows(adapter: Adapter<unknown>, mode: string, effect: 'read' | 'write'): boolean {
  return effect === 'read' ? mode === 'read' || mode === 'read-writes' : mode === 'read-writes' && !!adapter.rawApi?.writes
}

export function checkRawApiPolicy(db: Database.Database, userId: string, adapter: Adapter<unknown>,
  args: readonly string[], input?: RunnerInput, credentialId?: string, request?: RawApiCall | 'defer-route'): { readWrites: boolean, route: string | null } {
  const none = { readWrites: false, route: null }
  const call = adapter.classify(args, input)
  const raw = rawApiCommand(adapter, call.command) || rawApiCommand(adapter, args.join(' '))
  if (!adapter.rawApi || !raw || call.command !== 'unknown' && adapter.rawApi.help(args, input)) return none
  const effect = adapter.rawApi.effect?.(args, input) ?? call.effect
  const { raw_api_mode: mode, raw_api_routes: stored } = db.prepare('SELECT raw_api_mode, raw_api_routes FROM tools WHERE name = ?')
    .get(adapter.name) as { raw_api_mode: string, raw_api_routes: string | null }
  if (!rawApiModeAllows(adapter, mode, effect) || !rawApiGranted(db, userId, adapter.name, credentialId)) throw new ArtiumError('RAW_API_DENIED')
  const write = effect === 'write'
  const list = rawApiRouteList(stored, effect)
  if (write && !list.length && !adapter.openPassthroughs?.includes(call.command)) throw new ArtiumError('RAW_API_DENIED')
  if (request === 'defer-route') return { readWrites: mode === 'read-writes', route: null }
  const callRequest = request ?? readRawApiCall(adapter, args, input)
  const route = list.length ? callRequest && matchRawApiRoute(list, write, callRequest) : undefined
  if (list.length && !route) throw new ArtiumError('RAW_API_DENIED')
  return { readWrites: mode === 'read-writes', route: route ?? null }
}
