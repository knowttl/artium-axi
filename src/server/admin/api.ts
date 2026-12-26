import { randomUUID } from 'node:crypto'
import { Readable } from 'node:stream'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import type { z } from 'zod'
import { adminAuditExportRoute, adminAuditRecordSchema, adminAuditRoute, adminRoleRoutes, adminRoleSchema, adminUserParamsSchema, adminUserRoutes, adminUserSchema, sessionParamsSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { AdminChangeAction } from '../audit/admin-actions.js'
import type { Audit } from '../audit/audit.js'
import type { AuthAttempts } from '../auth/attempts.js'
import { readUsername } from '../auth/bootstrap.js'
import { hashPassword } from '../auth/local.js'
import { revokeUserSessions } from '../auth/tokens.js'
import { browserCookie } from '../auth/browser.js'
import type { BrowserShell } from '../shell.js'
import { registerToolAdmin, type ToolAdminOptions } from './tools.js'
import { registerProviderAdmin } from './providers.js'
import { registerKeyVaultAdmin } from './key-vaults.js'
import { registerRoleRuleAdmin } from './role-rules.js'
import { registerInvitationAdmin } from './invitations.js'
import { registerSshAdmin } from './ssh.js'
import { registerAccessMigrationAdmin } from '../access-migration/routes.js'
import type { ProviderCredentials } from '../store/provider-credentials.js'
import type { ToolName } from '../store/credential-store.js'
import { roleModelTools } from '../policy/policy.js'
import { listUserSessions, revokeUserSession } from '../auth/user-sessions.js'
import { auditAdminChange, groupBy, parseBody, registerAdminReaders, requireExpectedRevision, stmt } from './forms.js'
import { accessRouteContext, onAccessChange, type AccessReach, type AccessSave } from './access-changes.js'
import { deleteRoleInRoleModel, registerRoleAccessAdmin } from './role-access-routes.js'
import { setPersonRole } from '../store/role-access.js'
import type { SettingChange } from '../audit/settings-diff.js'

type PublicUser = z.infer<typeof adminUserSchema>
type RawUser = Omit<PublicUser, 'enabled' | 'administrator' | 'breakGlass' | 'mustChange' | 'roleIds' | 'roleGrants'> & { disabled: number, administrator: number, breakGlass: number, mustChange: number, roleId: string | null, roleRuleId: string | null }
type RawRole = { id: string, name: string, revision: number, updatedAt: number | null, updatedBy: string | null }
const USER_COLS = 'id, username, display_name AS displayName, source, disabled, administrator, break_glass AS breakGlass, must_change AS mustChange, failed_attempts AS failedAttempts, locked_until AS lockedUntil, revision, updated_at AS updatedAt, updated_by AS updatedBy, archived_at AS archivedAt, role_id AS roleId, role_rule_id AS roleRuleId', ROLE_COLS = 'id, name, revision, updated_at AS updatedAt, updated_by AS updatedBy'

export function registerAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authAttempts: AuthAttempts, tools: ToolAdminOptions, providerCredentials?: ProviderCredentials): (request: FastifyRequest) => string {
  const { app } = shell, authorize = shell.services.authorizeAdmin
  db.function('unicode_lower', { deterministic: true }, (v: string | null) => v === null ? null : v.toLowerCase())
  const on = <R extends { method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string }>(r: R, handler: (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>) => app.route({ method: r.method, url: r.path, handler })
  const uid = (req: FastifyRequest) => parseBody(adminUserParamsSchema, req.params).id

  // A person's one role, in the shape the API has always had: a role set by hand has origin `direct`, and a role an SSO rule set has the rule's id.
  const hydrateUsers = (rows: RawUser[]): PublicUser[] => rows.map(({ disabled, roleId, roleRuleId, ...f }) => adminUserSchema.parse({
    ...f, enabled: !disabled, administrator: Boolean(f.administrator), breakGlass: Boolean(f.breakGlass), mustChange: Boolean(f.mustChange), roleIds: roleId === null ? [] : [roleId], roleGrants: roleId === null ? [] : [{ roleId, origin: roleRuleId ?? 'direct' }],
  }))
  const readUser = (id: string): PublicUser => { const row = stmt(db, `SELECT ${USER_COLS} FROM users WHERE id = ?`).get(id) as RawUser | undefined; if (!row) throw new ArtiumError('NOT_FOUND'); return hydrateUsers([row])[0]! }
  const listUsers = ({ cursor, limit, q, source, status, role }: z.infer<typeof adminUserRoutes.list.input>) => {
    const where = 'archived_at IS NULL AND (? IS NULL OR instr(unicode_lower(username), unicode_lower(?)) > 0 OR instr(unicode_lower(display_name), unicode_lower(?)) > 0) AND (? IS NULL OR source = ?) AND (? IS NULL OR disabled = ?) AND (? IS NULL OR role_id = ?)'
    const filters = [q ?? null, q ?? null, q ?? null, source ?? null, source ?? null, status ?? null, Number(status === 'disabled'), role ?? null, role ?? null]
    const rows = stmt(db, `SELECT ${USER_COLS} FROM users WHERE ${where} AND id > ? ORDER BY id LIMIT ?`).all(...filters, cursor ?? '', limit + 1) as RawUser[], { totalCount } = stmt(db, `SELECT COUNT(*) AS totalCount FROM users WHERE ${where}`).get(...filters) as { totalCount: number }, page = rows.slice(0, limit)
    return adminUserRoutes.list.response.parse({ users: hydrateUsers(page), nextCursor: rows.length > limit ? page.at(-1)!.id : null, totalCount })
  }
  const readUserDetail = (id: string) => {
    const user = readUser(id), enabled = new Map((stmt(db, 'SELECT name, enabled FROM tools').all() as { name: string, enabled: number }[]).map(t => [t.name, t.enabled === 1]))
    return adminUserRoutes.get.response.parse({ ...user, directRoleIds: user.roleGrants.filter(g => g.origin === 'direct').map(g => g.roleId), effectiveTools: roleModelTools(db, id).map(name => ({ name, enabled: user.enabled && enabled.get(name) === true, roleIds: user.roleIds })) })
  }
  const activeTools: ReadonlySet<string> = new Set(toolSchema.options)
  // The role's access in the shape the API has always had: the tools it gives on an existing instance or host, the instances it gives per tool, and the tools where it allows Raw API and Read/write.
  const hydrateRoles = (rows: RawRole[]): z.infer<typeof adminRoleSchema>[] => {
    if (!rows.length) return []
    const ids = JSON.stringify(rows.map(r => r.id))
    const levels = groupBy((stmt(db, `SELECT l.role_id AS roleId, l.tool, c.name, l.level FROM role_instance_levels l JOIN credentials c ON c.id = l.credential_id WHERE l.role_id IN (SELECT value FROM json_each(?))
      UNION ALL SELECT g.role_id, 'ssh-axi', g.host_id, 'write' FROM role_ssh_hosts g WHERE g.role_id IN (SELECT value FROM json_each(?)) ORDER BY 2, 3`).all(ids, ids) as { roleId: string, tool: string, name: string, level: string }[]).filter(r => activeTools.has(r.tool)), r => r.roleId)
    const rawApi = groupBy((stmt(db, 'SELECT role_id AS roleId, tool FROM role_tool_access WHERE raw_api = 1 AND role_id IN (SELECT value FROM json_each(?))').all(ids) as { roleId: string, tool: string }[]).filter(r => activeTools.has(r.tool)), r => r.roleId)
    return rows.map(row => {
      const byTool = groupBy(levels.get(row.id) ?? [], l => l.tool), tools = [...byTool.keys()], raw = new Set((rawApi.get(row.id) ?? []).map(r => r.tool))
      return adminRoleSchema.parse({ ...row, tools, instanceGrants: tools.filter(t => t !== 'ssh-axi').map(tool => ({ tool, instances: byTool.get(tool)!.map(l => l.name) })), rawApiTools: tools.filter(t => raw.has(t)), writeTools: tools.filter(t => t !== 'ssh-axi' && byTool.get(t)!.some(l => l.level === 'write')) })
    })
  }
  const readRole = (id: string) => { const row = stmt(db, `SELECT ${ROLE_COLS} FROM roles WHERE id = ?`).get(id) as RawRole | undefined; if (!row) throw new ArtiumError('NOT_FOUND'); return hydrateRoles([row])[0]! }
  const listRoles = ({ cursor, limit }: z.infer<typeof adminRoleRoutes.list.input>) => { const rows = stmt(db, `SELECT ${ROLE_COLS} FROM roles WHERE id > ? ORDER BY id LIMIT ?`).all(cursor ?? '', limit + 1) as RawRole[], page = rows.slice(0, limit); return adminRoleRoutes.list.response.parse({ roles: hydrateRoles(page), nextCursor: rows.length > limit ? page.at(-1)!.id : null }) }
  const allRoles = () => hydrateRoles(stmt(db, `SELECT ${ROLE_COLS} FROM roles ORDER BY id`).all() as RawRole[])
  const listRoleMembers = (id: string, { cursor, limit }: z.infer<typeof adminRoleRoutes.members.input>) => {
    if (!stmt(db, 'SELECT 1 FROM roles WHERE id = ?').get(id)) throw new ArtiumError('NOT_FOUND')
    const rows = stmt(db, `SELECT ${USER_COLS} FROM users WHERE role_id = ? AND id > ? ORDER BY id LIMIT ?`).all(id, cursor ?? '', limit + 1) as RawUser[], { totalCount } = stmt(db, 'SELECT COUNT(*) AS totalCount FROM users WHERE role_id = ?').get(id) as { totalCount: number }, page = rows.slice(0, limit)
    return adminRoleRoutes.members.response.parse({ users: hydrateUsers(page), totalCount, nextCursor: rows.length > limit ? page.at(-1)!.id : null })
  }

  registerAdminReaders(app, { listUsers, readUserDetail, listRoles, allRoles, readRole, listRoleMembers })
  const access = accessRouteContext(shell, db, audit, authorize); registerRoleAccessAdmin(access)
  registerToolAdmin(shell, db, audit, authorize, tools); registerSshAdmin(shell, db, audit, authorize, tools.sshHosts); registerProviderAdmin(shell, db, audit, authorize, providerCredentials)
  registerRoleRuleAdmin(shell, db, audit, authorize); registerKeyVaultAdmin(shell, audit, authorize, tools.keyVaults); registerInvitationAdmin(shell, db, audit, authorize)
  registerAccessMigrationAdmin(shell, db, audit, authorize)

  const change = <T>(req: FastifyRequest, action: AdminChangeAction, id: string, read: (id: string) => T, mut: (actor: string, now: number) => void, tool: ToolName | null = null): T => auditAdminChange(audit, authorize, req, action, id, (actor, now) => { mut(actor, now); return read(id) }, { tool })
  const accessChange = <T>(save: AccessSave, reach: AccessReach, action: AdminChangeAction, id: string, read: (id: string) => T, mut: (actor: string, now: number) => void): T => save.adminChange(reach, action, id, (actor, now) => { mut(actor, now); return read(id) }, { tool: null })

  on(adminAuditRoute, async req => { authorize(req); return adminAuditRoute.response.parse(audit.query(parseBody(adminAuditRoute.input, req.query))) })
  on(adminAuditExportRoute, async (req, reply) => {
    authorize(req); const { format, ...filters } = parseBody(adminAuditExportRoute.input, req.query), cols = Object.keys(adminAuditRecordSchema.shape) as (keyof z.infer<typeof adminAuditRecordSchema>)[], csv = (v: unknown) => v === null ? '' : `"${String(v).replaceAll('"', '""')}"`, first = audit.query({ ...filters, limit: 100 })
    function* download() {
      if (format === 'csv') yield cols.join(',') + '\r\n'
      for (let page = first; ; page = audit.query({ ...filters, limit: 100, cursor: page.nextCursor! })) { for (const row of page.records) { const r = adminAuditRecordSchema.parse(row); yield format === 'jsonl' ? JSON.stringify(r) + '\n' : cols.map(k => csv(r[k])).join(',') + '\r\n' }; if (!page.nextCursor) return }
    }
    return reply.type(format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson; charset=utf-8').header('Content-Disposition', `attachment; filename="artium-audit.${format}"`).header('Cache-Control', 'no-store').send(Readable.from(download()))
  })

  on(adminUserRoutes.list, async req => { authorize(req); return listUsers(parseBody(adminUserRoutes.list.input, req.query)) })
  on(adminUserRoutes.get, async req => { authorize(req); return readUserDetail(uid(req)) })
  on(adminUserRoutes.sessions, async req => { authorize(req); const id = uid(req); parseBody(adminUserRoutes.sessions.input, req.query); readUser(id); return listUserSessions(db, id, !req.headers.authorization && req.cookies[browserCookie] ? shell.services.readBrowserSession(req).family_id : null) })
  on(adminUserRoutes.revokeSession, async req => { authorize(req); const { id, sessionId } = parseBody(sessionParamsSchema, req.params); parseBody(adminUserRoutes.revokeSession.input, req.body ?? {}); return change(req, adminUserRoutes.revokeSession.auditEvent, sessionId, () => ({ revoked: true as const }), (_a, now) => { readUser(id); revokeUserSession(db, id, sessionId, now) }) })
  on(adminUserRoutes.revokeSessions, async req => { authorize(req); const id = uid(req); parseBody(adminUserRoutes.revokeSessions.input, req.body ?? {}); return change(req, adminUserRoutes.revokeSessions.auditEvent, id, () => ({ revoked: true as const }), (_a, now) => { readUser(id); revokeUserSessions(db, id, now) }) })
  onAccessChange(access, adminUserRoutes.archive, 'person-archive', async (req, _reply, save) => { authorize(req); const id = uid(req), { expectedRevision } = parseBody(adminUserRoutes.archive.input, req.body); return accessChange(save, { people: { ids: [id] } }, adminUserRoutes.archive.auditEvent, id, readUser, (actor, now) => { const u = readUser(id); requireExpectedRevision(u.revision, expectedRevision); if (u.archivedAt !== null) return; stmt(db, 'UPDATE users SET disabled = 1, archived_at = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, now, actor, id); revokeUserSessions(db, id, now) }) })
  onAccessChange(access, adminUserRoutes.create, 'person-create', async (req, reply, save) => {
    // A preview never needs the password, so a dry run sends none and nothing is hashed. Who the person can reach does not depend on it.
    authorize(req); const input = save.previewing ? { temporaryPassword: '', ...parseBody(adminUserRoutes.create.input.partial({ temporaryPassword: true }), req.body) } : parseBody(adminUserRoutes.create.input, req.body)
    const username = readUsername(input.username), hash = save.previewing ? '' : await hashPassword(input.temporaryPassword), id = randomUUID()
    return reply.code(201).send(accessChange(save, { people: { ids: [id] } }, adminUserRoutes.create.auditEvent, id, readUser, (actor, now) => {
      stmt(db, 'INSERT INTO users (id, username, display_name, password_hash, administrator, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)').run(id, username, input.displayName, hash, Number(input.administrator), now, actor)
      if (input.roleIds[0] !== undefined) setPersonRole(db, id, { roleId: input.roleIds[0], ruleId: null })
    }))
  })
  onAccessChange(access, adminUserRoutes.patch, 'person-status', async (req, _reply, save) => {
    authorize(req); const id = uid(req), input = parseBody(adminUserRoutes.patch.input, req.body), action = input.breakGlass === undefined ? adminUserRoutes.patch.auditEvent : input.breakGlass ? 'designate-break-glass' : 'remove-break-glass'
    return accessChange(save, { people: { ids: [id] } }, action, id, readUser, (actor, now) => {
      const cur = readUser(id); requireExpectedRevision(cur.revision, input.expectedRevision); const enabled = input.enabled ?? cur.enabled, admin = input.administrator ?? cur.administrator, bg = input.breakGlass ?? (cur.breakGlass && admin)
      if (bg && (cur.source !== 'local' || !admin)) throw new ArtiumError('INVALID_INPUT', 'Break-glass designation requires a local administrator.', 'Use a local administrator account for emergency password sign-in.')
      if (enabled && cur.archivedAt !== null) throw new ArtiumError('INVALID_INPUT', 'Archived users cannot be enabled.', 'Create a new user if access is needed again.')
      stmt(db, 'UPDATE users SET display_name = ?, disabled = ?, administrator = ?, break_glass = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ? AND revision = ?').run(input.displayName ?? cur.displayName, Number(!enabled), Number(admin), Number(bg), now, actor, id, input.expectedRevision)
      if (!enabled || (cur.breakGlass && !bg)) revokeUserSessions(db, id, now)
    })
  })
  on(adminUserRoutes.unlock, async req => { authorize(req); const id = uid(req); parseBody(adminUserRoutes.unlock.input, req.body ?? {}); const user = change(req, adminUserRoutes.unlock.auditEvent, id, readUser, (actor, now) => { readUser(id); stmt(db, 'UPDATE users SET failed_attempts = 0, locked_until = NULL, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id) }); authAttempts.clearUsername(user.username); return user })
  on(adminUserRoutes.reset, async req => {
    authorize(req); const id = uid(req), input = parseBody(adminUserRoutes.reset.input, req.body); if (readUser(id).source !== 'local') throw new ArtiumError('INVALID_INPUT', 'SSO users do not have a local password.', 'Manage this account at its identity provider.')
    const hash = await hashPassword(input.temporaryPassword), user = change(req, adminUserRoutes.reset.auditEvent, id, readUser, (actor, now) => { if (readUser(id).source !== 'local') throw new ArtiumError('INVALID_INPUT'); stmt(db, 'UPDATE users SET password_hash = ?, must_change = 1, failed_attempts = 0, locked_until = NULL, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(hash, now, actor, id); revokeUserSessions(db, id, now) })
    authAttempts.clearUsername(user.username); return user
  })

  on(adminRoleRoutes.get, async req => { authorize(req); return readRole(uid(req)) })
  on(adminRoleRoutes.list, async req => { authorize(req); return listRoles(parseBody(adminRoleRoutes.list.input, req.query)) })
  on(adminRoleRoutes.members, async req => { authorize(req); return listRoleMembers(uid(req), parseBody(adminRoleRoutes.members.input, req.query)) })
  on(adminRoleRoutes.create, async (req, reply) => { authorize(req); const input = parseBody(adminRoleRoutes.create.input, req.body), id = randomUUID(); return reply.code(201).send(change(req, adminRoleRoutes.create.auditEvent, id, readRole, (actor, now) => { stmt(db, 'INSERT INTO roles (id, name, updated_at, updated_by) VALUES (?, ?, ?, ?)').run(id, input.name, now, actor) })) })
  onAccessChange(access, adminRoleRoutes.delete, 'role-delete', async (req, _reply, save) => {
    authorize(req); const id = uid(req), { expectedRevision } = parseBody(adminRoleRoutes.delete.input, req.body), changes: SettingChange[] = []
    return save.adminChange({ people: { role: id } }, adminRoleRoutes.delete.auditEvent, id, (actor, now) => deleteRoleInRoleModel(db, id, expectedRevision, changes, actor, now), { tool: null, settingsChanges: changes })
  })
  on(adminRoleRoutes.patch, async req => { authorize(req); const id = uid(req), input = parseBody(adminRoleRoutes.patch.input, req.body); return change(req, adminRoleRoutes.patch.auditEvent, id, readRole, (actor, now) => { requireExpectedRevision(readRole(id).revision, input.expectedRevision); stmt(db, 'UPDATE roles SET name = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(input.name, now, actor, id) }) })
  return authorize
}
