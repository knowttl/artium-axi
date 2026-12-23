import { randomUUID } from 'node:crypto'
import { Readable } from 'node:stream'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import type { z } from 'zod'
import { adminAuditExportRoute, adminAuditRecordSchema, adminAuditRoute, adminRoleRoutes, adminRoleSchema, adminRoleToolParamsSchema, adminUserParamsSchema, adminUserRoutes, adminUserSchema, sessionParamsSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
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
import { registerAccessMigrationAdmin, type AccessMigrationAdminDependencies } from '../access-migration/routes.js'
import type { ProviderCredentials } from '../store/provider-credentials.js'
import type { ToolName } from '../store/credential-store.js'
import { rawApiModes } from '../policy/policy.js'
import { listUserSessions, revokeUserSession } from '../auth/user-sessions.js'
import { auditAdminChange, groupBy, parseBody, registerAdminReaders, requireExpectedRevision, stmt } from './forms.js'
import { accessRouteContext, onAccessChange, refuseReplacedAccessRoute, type AccessReach, type AccessSave } from './access-changes.js'
import { deleteRoleInRoleModel, registerRoleAccessAdmin } from './role-access-routes.js'
import { accessModel, setPersonRole } from '../store/role-access.js'
import type { SettingChange } from '../audit/settings-diff.js'

type PublicUser = z.infer<typeof adminUserSchema>
type RawUser = Omit<PublicUser, 'enabled' | 'administrator' | 'breakGlass' | 'mustChange' | 'roleIds' | 'roleGrants'> & { disabled: number, administrator: number, breakGlass: number, mustChange: number }
type RawRole = { id: string, name: string, revision: number, updatedAt: number | null, updatedBy: string | null }
const USER_COLS = 'id, username, display_name AS displayName, source, disabled, administrator, break_glass AS breakGlass, must_change AS mustChange, failed_attempts AS failedAttempts, locked_until AS lockedUntil, revision, updated_at AS updatedAt, updated_by AS updatedBy, archived_at AS archivedAt', ROLE_COLS = 'id, name, revision, updated_at AS updatedAt, updated_by AS updatedBy'

export function registerAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authAttempts: AuthAttempts, tools: ToolAdminOptions, providerCredentials?: ProviderCredentials, accessMoves: Pick<AccessMigrationAdminDependencies, 'backup' | 'holdLimitMs'> = {}): (request: FastifyRequest) => string {
  const { app } = shell, authorize = shell.services.authorizeAdmin
  db.function('unicode_lower', { deterministic: true }, (v: string | null) => v === null ? null : v.toLowerCase())
  const on = <R extends { method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string }>(r: R, handler: (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>) => app.route({ method: r.method, url: r.path, handler })
  const uid = (req: FastifyRequest) => parseBody(adminUserParamsSchema, req.params).id

  const hydrateUsers = (rows: RawUser[]): PublicUser[] => {
    if (!rows.length) return []
    const byUser = groupBy(stmt(db, 'SELECT user_id AS userId, role_id AS roleId, origin FROM user_roles WHERE user_id IN (SELECT value FROM json_each(?)) ORDER BY role_id, origin').all(JSON.stringify(rows.map(r => r.id))) as { userId: string, roleId: string, origin: string }[], g => g.userId)
    return rows.map(({ disabled, ...f }) => { const roleGrants = (byUser.get(f.id) ?? []).map(({ roleId, origin }) => ({ roleId, origin })); return adminUserSchema.parse({ ...f, enabled: !disabled, administrator: Boolean(f.administrator), breakGlass: Boolean(f.breakGlass), mustChange: Boolean(f.mustChange), roleIds: [...new Set(roleGrants.map(g => g.roleId))], roleGrants }) })
  }
  const readUser = (id: string): PublicUser => { const row = stmt(db, `SELECT ${USER_COLS} FROM users WHERE id = ?`).get(id) as RawUser | undefined; if (!row) throw new ArtiumError('NOT_FOUND'); return hydrateUsers([row])[0]! }
  const listUsers = ({ cursor, limit, q, source, status, role }: z.infer<typeof adminUserRoutes.list.input>) => {
    const where = 'archived_at IS NULL AND (? IS NULL OR instr(unicode_lower(username), unicode_lower(?)) > 0 OR instr(unicode_lower(display_name), unicode_lower(?)) > 0) AND (? IS NULL OR source = ?) AND (? IS NULL OR disabled = ?) AND (? IS NULL OR EXISTS(SELECT 1 FROM user_roles WHERE user_id = users.id AND role_id = ?))'
    const filters = [q ?? null, q ?? null, q ?? null, source ?? null, source ?? null, status ?? null, Number(status === 'disabled'), role ?? null, role ?? null]
    const rows = stmt(db, `SELECT ${USER_COLS} FROM users WHERE ${where} AND id > ? ORDER BY id LIMIT ?`).all(...filters, cursor ?? '', limit + 1) as RawUser[], { totalCount } = stmt(db, `SELECT COUNT(*) AS totalCount FROM users WHERE ${where}`).get(...filters) as { totalCount: number }, page = rows.slice(0, limit)
    return adminUserRoutes.list.response.parse({ users: hydrateUsers(page), nextCursor: rows.length > limit ? page.at(-1)!.id : null, totalCount })
  }
  const readUserDetail = (id: string) => {
    const user = readUser(id), byTool = groupBy(stmt(db, 'SELECT DISTINCT role_tools.tool AS name, tools.enabled, user_roles.role_id AS roleId FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id JOIN tools ON tools.name = role_tools.tool WHERE user_roles.user_id = ? ORDER BY role_tools.tool, user_roles.role_id').all(id) as { name: string, enabled: number, roleId: string }[], g => g.name)
    return adminUserRoutes.get.response.parse({ ...user, directRoleIds: user.roleGrants.filter(g => g.origin === 'direct').map(g => g.roleId), effectiveTools: [...byTool.entries()].map(([name, list]) => ({ name, enabled: user.enabled && Boolean(list[0]!.enabled), roleIds: list.map(g => g.roleId) })) })
  }
  const hydrateRoles = (rows: RawRole[]): z.infer<typeof adminRoleSchema>[] => {
    if (!rows.length) return []
    const ids = JSON.stringify(rows.map(r => r.id)), toolsByRole = groupBy(stmt(db, 'SELECT role_id AS roleId, tool, all_instances AS allInstances, raw_api AS rawApi, writes FROM role_tools WHERE role_id IN (SELECT value FROM json_each(?)) ORDER BY tool').all(ids) as { roleId: string, tool: string, allInstances: number, rawApi: number, writes: number }[], r => r.roleId), instByKey = groupBy(stmt(db, 'SELECT rti.role_id AS roleId, rti.tool, c.name FROM role_tool_instances rti JOIN credentials c ON c.id = rti.credential_id WHERE rti.role_id IN (SELECT value FROM json_each(?)) ORDER BY c.name').all(ids) as { roleId: string, tool: string, name: string }[], r => `${r.roleId}\0${r.tool}`)
    return rows.map(row => { const list = toolsByRole.get(row.id) ?? []; return adminRoleSchema.parse({ ...row, tools: list.map(r => r.tool), instanceGrants: list.filter(r => !r.allInstances).map(r => ({ tool: r.tool, instances: (instByKey.get(`${row.id}\0${r.tool}`) ?? []).map(i => i.name) })), rawApiTools: list.filter(r => r.rawApi).map(r => r.tool), writeTools: list.filter(r => r.writes).map(r => r.tool) }) })
  }
  const readRole = (id: string) => { const row = stmt(db, `SELECT ${ROLE_COLS} FROM legacy_roles WHERE id = ?`).get(id) as RawRole | undefined; if (!row) throw new ArtiumError('NOT_FOUND'); return hydrateRoles([row])[0]! }
  const listRoles = ({ cursor, limit }: z.infer<typeof adminRoleRoutes.list.input>) => { const rows = stmt(db, `SELECT ${ROLE_COLS} FROM legacy_roles WHERE id > ? ORDER BY id LIMIT ?`).all(cursor ?? '', limit + 1) as RawRole[], page = rows.slice(0, limit); return adminRoleRoutes.list.response.parse({ roles: hydrateRoles(page), nextCursor: rows.length > limit ? page.at(-1)!.id : null }) }
  const allRoles = () => hydrateRoles(stmt(db, `SELECT ${ROLE_COLS} FROM legacy_roles ORDER BY id`).all() as RawRole[])
  const listRoleMembers = (id: string, { cursor, limit }: z.infer<typeof adminRoleRoutes.members.input>) => {
    if (!stmt(db, 'SELECT 1 FROM legacy_roles WHERE id = ?').get(id)) throw new ArtiumError('NOT_FOUND')
    const idRows = stmt(db, 'SELECT DISTINCT user_id AS id FROM user_roles WHERE role_id = ? AND user_id > ? ORDER BY user_id LIMIT ?').all(id, cursor ?? '', limit + 1) as { id: string }[], { totalCount } = stmt(db, 'SELECT COUNT(DISTINCT user_id) AS totalCount FROM user_roles WHERE role_id = ?').get(id) as { totalCount: number }, page = idRows.slice(0, limit)
    return adminRoleRoutes.members.response.parse({ users: hydrateUsers(page.length ? stmt(db, `SELECT ${USER_COLS} FROM users WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id`).all(JSON.stringify(page.map(r => r.id))) as RawUser[] : []), totalCount, nextCursor: idRows.length > limit ? page.at(-1)!.id : null })
  }

  registerAdminReaders(app, { listUsers, readUserDetail, listRoles, allRoles, readRole, listRoleMembers })
  const access = accessRouteContext(shell, db, audit, authorize); registerRoleAccessAdmin(access)
  registerToolAdmin(shell, db, audit, authorize, tools); registerSshAdmin(shell, db, audit, authorize, tools.sshHosts); registerProviderAdmin(shell, db, audit, authorize, providerCredentials)
  registerRoleRuleAdmin(shell, db, audit, authorize); registerKeyVaultAdmin(shell, audit, authorize, tools.keyVaults); registerInvitationAdmin(shell, db, audit, authorize)
  registerAccessMigrationAdmin(shell, db, audit, authorize, { adapters: tools.adapters, environment: tools.environment, ...(tools.sshHosts ? { sshHosts: tools.sshHosts } : {}), ...accessMoves })

  const change = <T>(req: FastifyRequest, action: string, id: string, read: (id: string) => T, mut: (actor: string, now: number) => void, tool: ToolName | null = null): T => auditAdminChange(audit, authorize, req, action, id, (actor, now) => { mut(actor, now); return read(id) }, { tool })
  const accessChange = <T>(save: AccessSave, reach: AccessReach, action: string, id: string, read: (id: string) => T, mut: (actor: string, now: number) => void): T => save.adminChange(reach, action, id, (actor, now) => { mut(actor, now); return read(id) }, { tool: null })
  const onReplaced = <R extends { method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string }>(r: R, handler: (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>) => on(r, async (req, reply) => { authorize(req); refuseReplacedAccessRoute(db); return handler(req, reply) })
  const bumpRole = (id: string, now: number, actor: string) => stmt(db, 'UPDATE roles SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id)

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
    authorize(req); const input = parseBody(adminUserRoutes.create.input, req.body), username = readUsername(input.username), hash = await hashPassword(input.temporaryPassword), id = randomUUID()
    return reply.code(201).send(accessChange(save, { people: { ids: [id] } }, adminUserRoutes.create.auditEvent, id, readUser, (actor, now) => {
      const roleModel = accessModel(db) !== 'shadow'; if (roleModel && input.roleIds.length > 1) throw new ArtiumError('INVALID_INPUT', 'A person has one role.', 'Choose one role for this person.')
      stmt(db, 'INSERT INTO users (id, username, display_name, password_hash, administrator, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)').run(id, username, input.displayName, hash, Number(input.administrator), now, actor)
      if (roleModel && input.roleIds[0] !== undefined) setPersonRole(db, id, { roleId: input.roleIds[0], ruleId: null })
      if (!roleModel) { const assign = stmt(db, 'INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)'); for (const roleId of input.roleIds) assign.run(id, roleId) }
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
  onReplaced(adminUserRoutes.roles, async req => {
    authorize(req); const id = uid(req), input = parseBody(adminUserRoutes.roles.input, req.body)
    return change(req, adminUserRoutes.roles.auditEvent, id, readUser, (actor, now) => {
      const cur = readUser(id); requireExpectedRevision(cur.revision, input.expectedRevision); const direct = new Set((stmt(db, "SELECT role_id FROM user_roles WHERE user_id = ? AND origin = 'direct'").all(id) as { role_id: string }[]).map(r => r.role_id))
      if (cur.archivedAt !== null && input.roleIds.some(r => !direct.has(r))) throw new ArtiumError('INVALID_INPUT', 'Archived users cannot gain role memberships.', 'Remove retained roles only.')
      stmt(db, "DELETE FROM user_roles WHERE user_id = ? AND origin = 'direct'").run(id); const assign = stmt(db, 'INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)'); for (const roleId of input.roleIds) assign.run(id, roleId)
      stmt(db, 'UPDATE users SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id)
    })
  })

  on(adminRoleRoutes.get, async req => { authorize(req); return readRole(uid(req)) })
  on(adminRoleRoutes.list, async req => { authorize(req); return listRoles(parseBody(adminRoleRoutes.list.input, req.query)) })
  on(adminRoleRoutes.members, async req => { authorize(req); return listRoleMembers(uid(req), parseBody(adminRoleRoutes.members.input, req.query)) })
  on(adminRoleRoutes.create, async (req, reply) => { authorize(req); const input = parseBody(adminRoleRoutes.create.input, req.body), id = randomUUID(); return reply.code(201).send(change(req, adminRoleRoutes.create.auditEvent, id, readRole, (actor, now) => { stmt(db, 'INSERT INTO roles (id, name, updated_at, updated_by) VALUES (?, ?, ?, ?)').run(id, input.name, now, actor) })) })
  onAccessChange(access, adminRoleRoutes.delete, 'role-delete', async (req, _reply, save) => {
    authorize(req); const id = uid(req), { expectedRevision } = parseBody(adminRoleRoutes.delete.input, req.body)
    const changes: SettingChange[] = []; if (accessModel(db) !== 'shadow') return save.adminChange({ people: { role: id } }, adminRoleRoutes.delete.auditEvent, id, (actor, now) => deleteRoleInRoleModel(db, id, expectedRevision, changes, actor, now), { tool: null, settingsChanges: changes })
    return accessChange(save, { people: { role: id } }, adminRoleRoutes.delete.auditEvent, id, () => ({ id, deleted: true as const }), () => {
      requireExpectedRevision(readRole(id).revision, expectedRevision)
      if (stmt(db, 'SELECT 1 FROM user_roles WHERE role_id = ? LIMIT 1').get(id)) throw new ArtiumError('INVALID_INPUT', 'This role still has members.', 'Remove this role from every member before deleting it.')
      if (stmt(db, 'SELECT 1 FROM role_rules WHERE role_id = ? LIMIT 1').get(id)) throw new ArtiumError('INVALID_INPUT', 'This role is used by an SSO rule.', 'Remove or retarget its rules in Sign-in settings before deleting the role.')
      if (stmt(db, 'SELECT 1 FROM invitation_roles WHERE role_id = ? LIMIT 1').get(id)) throw new ArtiumError('INVALID_INPUT', 'This role is retained by an invitation.', 'Keep the role to preserve the invitation and its history.')
      stmt(db, 'DELETE FROM role_tools WHERE role_id = ?').run(id); stmt(db, 'DELETE FROM roles WHERE id = ?').run(id)
    })
  })
  on(adminRoleRoutes.patch, async req => { authorize(req); const id = uid(req), input = parseBody(adminRoleRoutes.patch.input, req.body); return change(req, adminRoleRoutes.patch.auditEvent, id, readRole, (actor, now) => { requireExpectedRevision(readRole(id).revision, input.expectedRevision); stmt(db, 'UPDATE roles SET name = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(input.name, now, actor, id) }) })
  onReplaced(adminRoleRoutes.tools, async req => { authorize(req); const id = uid(req), input = parseBody(adminRoleRoutes.tools.input, req.body); return change(req, adminRoleRoutes.tools.auditEvent, id, readRole, (actor, now) => { requireExpectedRevision(readRole(id).revision, input.expectedRevision); stmt(db, 'DELETE FROM role_tools WHERE role_id = ? AND tool NOT IN (SELECT value FROM json_each(?))').run(id, JSON.stringify(input.tools)); const grant = stmt(db, 'INSERT INTO role_tools (role_id, tool) VALUES (?, ?) ON CONFLICT DO NOTHING'); for (const t of input.tools) grant.run(id, t); bumpRole(id, now, actor) }) })
  onReplaced(adminRoleRoutes.instances, async req => {
    authorize(req); const { id, tool } = parseBody(adminRoleToolParamsSchema, req.params), input = parseBody(adminRoleRoutes.instances.input, req.body)
    return change(req, adminRoleRoutes.instances.auditEvent, id, readRole, (actor, now) => {
      requireExpectedRevision(readRole(id).revision, input.expectedRevision); if (!stmt(db, 'SELECT 1 FROM role_tools WHERE role_id = ? AND tool = ?').get(id, tool)) throw new ArtiumError('INVALID_INPUT', 'This role does not grant that tool.', 'Grant the tool to the role before choosing its instances.')
      const cids = input.scope === 'all' ? [] : input.instances.map(n => { const inst = stmt(db, 'SELECT id FROM credentials WHERE tool = ? AND name = ?').get(tool, n) as { id: string } | undefined; if (!inst) throw new ArtiumError('INSTANCE_NOT_FOUND'); return inst.id })
      stmt(db, 'UPDATE role_tools SET all_instances = ? WHERE role_id = ? AND tool = ?').run(input.scope === 'all' ? 1 : 0, id, tool); stmt(db, 'DELETE FROM role_tool_instances WHERE role_id = ? AND tool = ?').run(id, tool)
      const grant = stmt(db, 'INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES (?, ?, ?)'); for (const cid of cids) grant.run(id, tool, cid); bumpRole(id, now, actor)
    })
  })
  for (const [route, col, listKey, suffix, checkCapable, errMsg, errNext, grantNext] of [
    [adminRoleRoutes.rawApi, 'raw_api', 'rawApiTools', 'role-raw-api', (a: ToolAdminOptions['adapters'][number] | undefined) => rawApiModes(a).length > 0, 'This tool has no raw API routes.', 'Raw API access applies only to tools with raw API routes.', 'Grant the tool to the role before choosing its Raw API access.'],
    [adminRoleRoutes.writes, 'writes', 'writeTools', 'role-writes', (a: ToolAdminOptions['adapters'][number] | undefined) => Boolean(a?.requiresRoleWriteGrant), 'This tool does not use a role write grant.', 'Role write grants apply only to tools that require per-role write authorization.', 'Grant the tool to the role before choosing its write access.'],
  ] as const) onReplaced(route, async req => {
    authorize(req); const { id, tool } = parseBody(adminRoleToolParamsSchema, req.params), input = parseBody(route.input, req.body), role = readRole(id); requireExpectedRevision(role.revision, input.expectedRevision)
    if (!checkCapable(tools.adapters.find(a => a.name === tool))) throw new ArtiumError('INVALID_INPUT', errMsg, errNext)
    if (!role.tools.includes(tool)) throw new ArtiumError('INVALID_INPUT', 'This role does not grant that tool.', grantNext)
    if (role[listKey].includes(tool) === input.enabled) return role
    return change(req, `${input.enabled ? 'grant' : 'revoke'}-${suffix}`, id, readRole, (actor, now) => { stmt(db, `UPDATE role_tools SET ${col} = ? WHERE role_id = ? AND tool = ?`).run(Number(input.enabled), id, tool); bumpRole(id, now, actor) }, tool)
  })
  return authorize
}
