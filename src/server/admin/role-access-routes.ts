import type Database from 'better-sqlite3'
import type { z } from 'zod'
import { adminRoleAccessRoutes, adminUserParamsSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { ensureShadowRebuild } from '../access-migration/rebuild.js'
import { diffSettings, type SettingChange } from '../audit/settings-diff.js'
import { accessModel, clearPersonRoles, readPersonRole, readRoleAccess, replaceRoleAccess, setPersonRole } from '../store/role-access.js'
import { onAccessChange, requireRoleAccessModel, roleTargets, type AccessReach, type AccessRouteContext, type RoleTarget } from './access-changes.js'
import { parseBody, requireExpectedRevision, stmt } from './forms.js'

const readRole = (db: Database.Database, id: string) => { const r = stmt(db, 'SELECT name, revision FROM roles WHERE id = ?').get(id) as { name: string; revision: number } | undefined; if (!r) throw new ArtiumError('NOT_FOUND'); return r }
const bumpUser = (db: Database.Database, id: string, actor: string, now: number) => stmt(db, 'UPDATE users SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id)
const bumpRole = (db: Database.Database, id: string, actor: string, now: number) => stmt(db, 'UPDATE roles SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id)
const ssoSet = () => new ArtiumError('INVALID_INPUT', 'An SSO rule sets this person\'s role.', 'Change the person\'s role through the SSO rule that sets it.')

/**
 * Deleting a role outside `shadow` (proposal section 6.1). Only active people, SSO rules and invitations that are pending or expired but not revoked block it.
 * Archived people lose the role, and claimed or revoked invitations keep its name as text. The old model's rows for the role are removed with it, so its copy never holds more.
 * The role's name and the archived people who lost it are added to `changes` for the audit record.
 */
export function deleteRoleInRoleModel(db: Database.Database, id: string, expectedRevision: number, changes: SettingChange[], actor: string, now: number): { id: string; deleted: true } {
  const role = readRole(db, id); requireExpectedRevision(role.revision, expectedRevision)
  if (stmt(db, 'SELECT 1 FROM users WHERE role_id = ? AND archived_at IS NULL LIMIT 1').get(id)) throw new ArtiumError('INVALID_INPUT', 'This role still has people.', 'Move its people to another role before deleting it.')
  if (stmt(db, 'SELECT 1 FROM role_rules WHERE role_id = ? LIMIT 1').get(id)) throw new ArtiumError('INVALID_INPUT', 'This role is used by an SSO rule.', 'Remove or retarget its rules in Sign-in settings before deleting the role.')
  if (stmt(db, 'SELECT 1 FROM invitations WHERE role_id = ? AND claimed_at IS NULL AND revoked_at IS NULL LIMIT 1').get(id)) throw new ArtiumError('INVALID_INPUT', 'An invitation that can still be claimed or resent gives this role.', 'Revoke the invitation before deleting the role.')
  const archived = clearPersonRoles(db, { roleId: id }, actor, now)
  changes.push({ path: ['name'], before: role.name, after: null }, ...(archived.length ? [{ path: ['archivedPeople'], added: [], removed: archived }] : []))
  stmt(db, 'UPDATE invitations SET role_names = COALESCE(role_names, json_array(?)), role_id = NULL WHERE role_id = ?').run(role.name, id)
  for (const table of ['role_tool_instances', 'role_tools', 'user_roles', 'invitation_roles']) stmt(db, `DELETE FROM ${table} WHERE role_id = ?`).run(id)
  stmt(db, 'DELETE FROM roles WHERE id = ?').run(id)
  return { id, deleted: true }
}

/** Who a change to one person's role can affect. The route and the person page's preview measure the same change with it. */
export const personRoleReach = (userId: string): AccessReach => ({ people: { ids: [userId] } })
/** The write `PUT /v1/admin/users/:id/role` makes, shared with the person page so its preview measures exactly what the save does. */
export function writePersonRole(db: Database.Database, id: string, input: { roleId: string | null; expectedRevision: number }, changes: SettingChange[], actor: string, now: number): z.infer<typeof adminRoleAccessRoutes.personRole.response> {
  const user = stmt(db, 'SELECT revision, archived_at FROM users WHERE id = ?').get(id) as { revision: number; archived_at: number | null } | undefined; if (!user) throw new ArtiumError('NOT_FOUND')
  requireExpectedRevision(user.revision, input.expectedRevision); const current = readPersonRole(db, id)!
  if (current?.ruleId) throw ssoSet()
  if (user.archived_at !== null && input.roleId !== null && input.roleId !== current?.roleId) throw new ArtiumError('INVALID_INPUT', 'Archived people cannot gain a role.', 'Remove the role only.')
  if (input.roleId !== null) readRole(db, input.roleId)
  changes.push(...diffSettings(current?.roleId ?? null, input.roleId, ['role']))
  setPersonRole(db, id, input.roleId === null ? null : { roleId: input.roleId, ruleId: null }); bumpUser(db, id, actor, now)
  return adminRoleAccessRoutes.personRole.response.parse({ userId: id, roleId: input.roleId, roleRuleId: null, revision: user.revision + 1 })
}

/**
 * The person's effective access, as `GET /v1/admin/users/:id/effective-access` answers it. Answers in every state.
 * In shadow and in a paused trial the old model enforces, so the answer is labelled as the role model's.
 */
export function readEffectiveAccess(db: Database.Database, id: string, environment: NodeJS.ProcessEnv): Omit<z.infer<typeof adminRoleAccessRoutes.effectiveAccess.response>, 'targets'> & { targets: RoleTarget[] } {
  // In shadow people's roles are the rebuild's output, so answer from a rebuild of the current old records.
  if (accessModel(db) === 'shadow') ensureShadowRebuild(db)
  const user = stmt(db, 'SELECT u.role_id AS id, u.role_rule_id AS roleRuleId, r.name FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?').get(id) as { id: string | null; roleRuleId: string | null; name: string | null } | undefined
  if (!user) throw new ArtiumError('NOT_FOUND')
  const model = accessModel(db)
  return {
    accessModel: model, answeredBy: 'role-model', enforcedBy: model === 'trial' || model === 'final' ? 'role-model' : 'old-model',
    role: user.id === null ? null : { id: user.id, name: user.name!, roleRuleId: user.roleRuleId },
    targets: roleTargets(db, id, environment),
  }
}

export function registerRoleAccessAdmin(ctx: AccessRouteContext): void {
  const { app, db, authorize, environment } = ctx, idOf = (params: unknown) => parseBody(adminUserParamsSchema, params).id

  onAccessChange(ctx, adminRoleAccessRoutes.access, 'role-access', async (req, _reply, save) => {
    authorize(req); requireRoleAccessModel(db); const id = idOf(req.params), input = parseBody(adminRoleAccessRoutes.access.input, req.body), changes: SettingChange[] = []
    return save.adminChange({ people: { role: id } }, adminRoleAccessRoutes.access.auditEvent, id, (actor, now) => {
      const role = readRole(db, id); requireExpectedRevision(role.revision, input.expectedRevision)
      changes.push(...diffSettings(readRoleAccess(db, id), input.access, ['access']))
      const version = replaceRoleAccess(db, id, input.access, actor, now); bumpRole(db, id, actor, now)
      return adminRoleAccessRoutes.access.response.parse({ roleId: id, revision: role.revision + 1, version, access: readRoleAccess(db, id) })
    }, { tool: null, settingsChanges: changes })
  })

  onAccessChange(ctx, adminRoleAccessRoutes.personRole, 'person-role', async (req, _reply, save) => {
    authorize(req); requireRoleAccessModel(db); const id = idOf(req.params), input = parseBody(adminRoleAccessRoutes.personRole.input, req.body), changes: SettingChange[] = []
    return save.adminChange(personRoleReach(id), adminRoleAccessRoutes.personRole.auditEvent, id, (actor, now) => writePersonRole(db, id, input, changes, actor, now), { tool: null, settingsChanges: changes })
  })

  onAccessChange(ctx, adminRoleAccessRoutes.members, 'role-members', async (req, _reply, save) => {
    authorize(req); requireRoleAccessModel(db); const id = idOf(req.params), input = parseBody(adminRoleAccessRoutes.members.input, req.body), added: string[] = []
    // Membership is a change to each person, so the role's revision stays and only the people's revisions move.
    return save.adminChange({ people: { ids: [...input.add, ...input.remove] } }, adminRoleAccessRoutes.members.auditEvent, id, (actor, now) => {
      const role = readRole(db, id); requireExpectedRevision(role.revision, input.expectedRevision)
      for (const userId of input.add) {
        const user = stmt(db, 'SELECT archived_at, role_id, role_rule_id FROM users WHERE id = ?').get(userId) as { archived_at: number | null; role_id: string | null; role_rule_id: string | null } | undefined
        if (!user) throw new ArtiumError('NOT_FOUND'); if (user.role_rule_id) throw ssoSet()
        if (user.archived_at !== null) throw new ArtiumError('INVALID_INPUT', 'Archived people cannot gain a role.', 'Add only people who are not archived.')
        if (user.role_id === id) continue
        setPersonRole(db, userId, { roleId: id, ruleId: null }); bumpUser(db, userId, actor, now); added.push(userId)
      }
      for (const userId of input.remove) {
        const current = readPersonRole(db, userId); if (current === undefined) throw new ArtiumError('NOT_FOUND')
        if (current?.roleId !== id) throw new ArtiumError('INVALID_INPUT', 'This person is not on the role.', 'Reload the role\'s people and try again.')
        if (current.ruleId) throw ssoSet()
        setPersonRole(db, userId, null); bumpUser(db, userId, actor, now)
      }
      const { memberCount } = stmt(db, 'SELECT COUNT(*) AS memberCount FROM users WHERE role_id = ? AND archived_at IS NULL').get(id) as { memberCount: number }
      return adminRoleAccessRoutes.members.response.parse({ roleId: id, revision: role.revision, memberCount })
    }, { tool: null, settingsChanges: [{ path: ['members'], added, removed: [...input.remove] }] })
  })

  app.route({ method: adminRoleAccessRoutes.history.method, url: adminRoleAccessRoutes.history.path, handler: async req => {
    authorize(req); requireRoleAccessModel(db); const id = idOf(req.params), { beforeRevision, limit } = parseBody(adminRoleAccessRoutes.history.input, req.query); readRole(db, id)
    const rows = stmt(db, 'SELECT revision, actor, saved_at AS savedAt, access FROM role_access_versions WHERE role_id = ? AND revision < ? ORDER BY revision DESC LIMIT ?').all(id, beforeRevision ?? Number.MAX_SAFE_INTEGER, limit + 1) as { revision: number; actor: string | null; savedAt: number; access: string }[]
    const page = rows.slice(0, limit)
    return adminRoleAccessRoutes.history.response.parse({ versions: page.map(r => ({ ...r, access: JSON.parse(r.access) })), nextBeforeRevision: rows.length > limit ? page.at(-1)!.revision : null })
  } })

  app.route({ method: adminRoleAccessRoutes.effectiveAccess.method, url: adminRoleAccessRoutes.effectiveAccess.path, handler: async req => {
    authorize(req); const id = idOf(req.params); parseBody(adminRoleAccessRoutes.effectiveAccess.input, req.query ?? {})
    const { targets, ...access } = readEffectiveAccess(db, id, environment)
    return adminRoleAccessRoutes.effectiveAccess.response.parse({ ...access, targets: targets.map(({ answer, ...t }) => ({ ...t, access: answer })) })
  } })
}
