import type Database from 'better-sqlite3'
import type { z } from 'zod'
import { accessLevels, roleAccessSchema, roleToolAccessSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { stmt, type ToolName } from './db.js'

// The only module that writes the role access tables and a person's role.
// Admin writes reach it only through the access mutation contract in admin/access-changes.ts.

export { accessLevels, roleAccessSchema, roleToolAccessSchema }
export type AccessLevel = typeof accessLevels[number]
export type InstanceLevel = Exclude<AccessLevel, 'none'>
export const accessModels = ['shadow', 'trial', 'trial-paused', 'final'] as const
export type AccessModel = typeof accessModels[number]
export type InstanceTool = Exclude<ToolName, 'ssh-axi'>

/** A role's whole access. Instances are keyed by credential id and hosts by SSH host id. A missing instance or host means No access, and a host entry means Read/write. */
export type RoleAccess = z.infer<typeof roleAccessSchema>
export type RoleToolAccess = z.infer<typeof roleToolAccessSchema>
/** `ruleId` is the SSO rule that set the role, or null when an admin set it by hand. */
export interface PersonRole { roleId: string; ruleId: string | null }
export interface AccessSettings { accessModel: AccessModel; backupDirectory: string | null; revision: number }

export function readRoleAccess(db: Database.Database, roleId: string): RoleAccess {
  const access: RoleAccess = { tools: {}, sshHosts: {} }
  for (const r of stmt(db, 'SELECT tool, later_level, raw_api FROM role_tool_access WHERE role_id = ? ORDER BY tool').all(roleId) as { tool: InstanceTool; later_level: AccessLevel; raw_api: number }[])
    access.tools[r.tool] = { laterLevel: r.later_level, rawApi: r.raw_api === 1, instances: {} }
  for (const r of stmt(db, 'SELECT tool, credential_id, level FROM role_instance_levels WHERE role_id = ? ORDER BY tool, credential_id').all(roleId) as { tool: InstanceTool; credential_id: string; level: InstanceLevel }[])
    (access.tools[r.tool] ??= { laterLevel: 'none', rawApi: false, instances: {} }).instances[r.credential_id] = r.level
  for (const r of stmt(db, 'SELECT host_id, sudo FROM role_ssh_hosts WHERE role_id = ? ORDER BY host_id').all(roleId) as { host_id: string; sudo: number }[])
    access.sshHosts[r.host_id] = { sudo: r.sudo === 1 }
  return access
}

/** Replaces the role's whole access and records it as the next saved version. Returns that version's revision. */
export function replaceRoleAccess(db: Database.Database, roleId: string, access: RoleAccess, actor: string | null, now: number): number {
  const parsed = roleAccessSchema.safeParse(access); if (!parsed.success) throw new ArtiumError('INVALID_INPUT')
  return db.transaction(() => {
    if (!stmt(db, 'SELECT 1 FROM roles WHERE id = ?').get(roleId)) throw new ArtiumError('NOT_FOUND')
    for (const table of ['role_tool_access', 'role_instance_levels', 'role_ssh_hosts']) stmt(db, `DELETE FROM ${table} WHERE role_id = ?`).run(roleId)
    for (const [tool, t] of Object.entries(parsed.data.tools) as [InstanceTool, RoleToolAccess][]) {
      stmt(db, 'INSERT INTO role_tool_access (role_id, tool, later_level, raw_api) VALUES (?, ?, ?, ?)').run(roleId, tool, t.laterLevel, Number(t.rawApi))
      for (const [credentialId, level] of Object.entries(t.instances)) insertInstanceLevel(db, roleId, tool, credentialId, level)
    }
    for (const [hostId, h] of Object.entries(parsed.data.sshHosts)) insertSshHost(db, roleId, hostId, h.sudo)
    const { revision } = stmt(db, 'SELECT COALESCE(MAX(revision), 0) + 1 AS revision FROM role_access_versions WHERE role_id = ?').get(roleId) as { revision: number }
    stmt(db, 'INSERT INTO role_access_versions (role_id, revision, actor, saved_at, access) VALUES (?, ?, ?, ?, ?)').run(roleId, revision, actor, now, JSON.stringify(parsed.data))
    return revision
  }).immediate()
}
export interface RoleAccessVersion { revision: number; actor: string | null; savedAt: number; access: RoleAccess }
/** Saved versions, newest first, below `beforeRevision`. One more than `limit` is read so the caller knows whether an older page exists. */
export function readRoleAccessVersions(db: Database.Database, roleId: string, beforeRevision: number | undefined, limit: number): { versions: RoleAccessVersion[]; nextBeforeRevision: number | null } {
  const rows = stmt(db, 'SELECT revision, actor, saved_at AS savedAt, access FROM role_access_versions WHERE role_id = ? AND revision < ? ORDER BY revision DESC LIMIT ?').all(roleId, beforeRevision ?? Number.MAX_SAFE_INTEGER, limit + 1) as { revision: number; actor: string | null; savedAt: number; access: string }[]
  const page = rows.slice(0, limit)
  return { versions: page.map(r => ({ ...r, access: JSON.parse(r.access) as RoleAccess })), nextBeforeRevision: rows.length > limit ? page.at(-1)!.revision : null }
}
const sqliteRefused = (e: unknown) => e instanceof Error && /FOREIGN KEY|INSTANCE_TOOL_MISMATCH|ROLE_RULE_MISMATCH/.test(e.message)
function insertInstanceLevel(db: Database.Database, roleId: string, tool: InstanceTool, credentialId: string, level: InstanceLevel) {
  try { stmt(db, 'INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES (?, ?, ?, ?)').run(roleId, tool, credentialId, level) }
  catch (e) { throw sqliteRefused(e) ? new ArtiumError('INSTANCE_NOT_FOUND') : e }
}
function insertSshHost(db: Database.Database, roleId: string, hostId: string, sudo: boolean) {
  if (!stmt(db, 'SELECT 1 FROM ssh_hosts WHERE id = ?').get(hostId)) throw new ArtiumError('NOT_FOUND')
  stmt(db, 'INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES (?, ?, ?)').run(roleId, hostId, Number(sudo))
}

/**
 * The one step that gives roles a level on a target the moment it is created (proposal section 6.1).
 * Every role whose "added later" level for the tool is not No access gets that level on the new instance.
 * For an SSH host, a role whose "added later" level is Read/write gets the host with sudo off. The schema keeps that level at No access today, so no role gets a new host.
 * Callers run it in the transaction that inserts the target, and only on the first insert.
 */
export function copyLaterLevels(db: Database.Database, tool: ToolName, targetId: string): void {
  if (tool === 'ssh-axi') stmt(db, "INSERT INTO role_ssh_hosts (role_id, host_id, sudo) SELECT role_id, ?, 0 FROM role_tool_access WHERE tool = 'ssh-axi' AND later_level = 'write'").run(targetId)
  else stmt(db, "INSERT INTO role_instance_levels (role_id, tool, credential_id, level) SELECT role_id, tool, ?, later_level FROM role_tool_access WHERE tool = ? AND later_level != 'none'").run(targetId, tool)
}

/** The roles `copyLaterLevels` gives a new instance or host of the tool, and at what level, so a screen can say so before it is created. */
export function readLaterLevels(db: Database.Database, tool: ToolName): { roleId: string; name: string; level: InstanceLevel }[] {
  return stmt(db, `SELECT a.role_id AS roleId, r.name, a.later_level AS level FROM role_tool_access a JOIN roles r ON r.id = a.role_id
    WHERE a.tool = ? AND (a.later_level = 'write' OR (a.later_level = 'read' AND a.tool != 'ssh-axi')) ORDER BY r.name, r.id`).all(tool) as { roleId: string; name: string; level: InstanceLevel }[]
}

/** Undefined when the person does not exist. Null when they have no role. */
export function readPersonRole(db: Database.Database, userId: string): PersonRole | null | undefined {
  const r = stmt(db, 'SELECT role_id, role_rule_id FROM users WHERE id = ?').get(userId) as { role_id: string | null; role_rule_id: string | null } | undefined
  return r && (r.role_id === null ? null : { roleId: r.role_id, ruleId: r.role_rule_id })
}
/** Sets or clears a person's one role. A rule id must name a rule that gives that role. */
export function setPersonRole(db: Database.Database, userId: string, role: PersonRole | null): void {
  let changes: number
  try { changes = stmt(db, 'UPDATE users SET role_id = ?, role_rule_id = ? WHERE id = ?').run(role?.roleId ?? null, role?.ruleId ?? null, userId).changes }
  catch (e) { throw sqliteRefused(e) ? new ArtiumError('INVALID_INPUT') : e }
  if (!changes) throw new ArtiumError('NOT_FOUND')
}
/** Clears the role of everyone who has `from.roleId`, or who got their role from `from.ruleId`, as a change to each person. Returns their ids. */
export function clearPersonRoles(db: Database.Database, from: { roleId: string } | { ruleId: string }, actor: string | null, now: number): string[] {
  const [column, id] = 'roleId' in from ? ['role_id', from.roleId] : ['role_rule_id', from.ruleId]
  const rows = stmt(db, `UPDATE users SET role_id = NULL, role_rule_id = NULL, revision = revision + 1, updated_at = ?, updated_by = ? WHERE ${column} = ? RETURNING id`).all(now, actor, id) as { id: string }[]
  return rows.map(r => r.id).sort()
}

export function readAccessSettings(db: Database.Database): AccessSettings {
  const r = stmt(db, 'SELECT access_model, backup_directory, revision FROM access_settings WHERE id = 1').get() as { access_model: AccessModel; backup_directory: string | null; revision: number }
  return { accessModel: r.access_model, backupDirectory: r.backup_directory, revision: r.revision }
}
export const accessModel = (db: Database.Database): AccessModel => readAccessSettings(db).accessModel
export const accessBackupDirectory = (db: Database.Database): string | null => readAccessSettings(db).backupDirectory
