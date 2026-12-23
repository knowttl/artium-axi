import { randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { adminRoleRuleRoutes, adminRoleRuleSchema, adminUserParamsSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit } from '../audit/audit.js'
import { accessModel, clearPersonRoles } from '../store/role-access.js'
import { accessRouteContext, onAccessChange } from './access-changes.js'
import { parseBody, registerAdminReaders, requireExpectedRevision, stmt } from './forms.js'

const ruleSetsRoles = () => new ArtiumError('INVALID_INPUT', 'This rule set the role of some people in the new access model.', 'Keep the rule and its role until the new access model starts.')
const RULE_COLS = 'id, provider_id AS providerId, claim, value, role_id AS roleId, revision, updated_at AS updatedAt, updated_by AS updatedBy'

export function registerRoleRuleAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string): void {
  const { app } = shell
  const provider = (id: string) => { const r = stmt(db, 'SELECT kind FROM sso_providers WHERE id = ?').get(id) as { kind: string } | undefined; if (!r) throw new ArtiumError('NOT_FOUND'); return r }
  const read = (id: string) => { const r = stmt(db, `SELECT ${RULE_COLS} FROM role_rules WHERE id = ?`).get(id); if (!r) throw new ArtiumError('NOT_FOUND'); return adminRoleRuleSchema.parse(r) }
  const listRoleRules = (providerId: string) => { provider(providerId); return adminRoleRuleRoutes.list.response.parse({ rules: stmt(db, `SELECT ${RULE_COLS} FROM role_rules WHERE provider_id = ? ORDER BY value, role_id, id`).all(providerId) }).rules }
  registerAdminReaders(app, { listRoleRules })

  app.get(adminRoleRuleRoutes.list.path, async req => { authorize(req); return { rules: listRoleRules(parseBody(adminRoleRuleRoutes.list.input, req.query).providerId) } })
  const access = accessRouteContext(shell, db, audit, authorize), kinds = { create: 'sso-rule-create', patch: 'sso-rule-edit', delete: 'sso-rule-delete' } as const
  for (const name of ['create', 'patch', 'delete'] as const) onAccessChange(access, adminRoleRuleRoutes[name], kinds[name], async (req, _reply, save) => {
    authorize(req); const route = adminRoleRuleRoutes[name]
    const input = parseBody<typeof adminRoleRuleRoutes.create.input | typeof adminRoleRuleRoutes.patch.input | typeof adminRoleRuleRoutes.delete.input>(route.input, req.body)
    const id = route === adminRoleRuleRoutes.create ? randomUUID() : parseBody(adminUserParamsSchema, req.params).id
    return save.adminChange({ people: { rule: id } }, route.auditEvent, id, (actor, now) => {
      const cur = 'expectedRevision' in input ? read(id) : null
      if (cur && 'expectedRevision' in input) requireExpectedRevision(cur.revision, input.expectedRevision)
      // A changed or deleted rule removes the role it gave at once. The person gets a role again only at their next sign-in (proposal section 7.5).
      if (cur && (!('providerId' in input) || input.providerId !== cur.providerId || input.roleId !== cur.roleId || input.claim !== cur.claim || input.value !== cur.value)) {
        stmt(db, 'DELETE FROM user_roles WHERE origin = ?').run(id)
        if (accessModel(db) !== 'shadow') clearPersonRoles(db, { ruleId: id }, actor, now)
        // In shadow the role model is only prepared, so a rule that already set someone's role there keeps its role until the model starts.
        else if ((!('providerId' in input) || input.roleId !== cur.roleId) && stmt(db, 'SELECT 1 FROM users WHERE role_rule_id = ? LIMIT 1').get(id)) throw ruleSetsRoles()
      }
      if (!('providerId' in input)) { stmt(db, 'DELETE FROM role_rules WHERE id = ?').run(id); return { id, deleted: true as const } }
      if (provider(input.providerId).kind === 'entra' && input.claim !== 'roles') throw new ArtiumError('INVALID_INPUT')
      if (!stmt(db, 'SELECT 1 FROM legacy_roles WHERE id = ?').get(input.roleId)) throw new ArtiumError('NOT_FOUND')
      if (stmt(db, 'SELECT 1 FROM role_rules WHERE provider_id = ? AND claim = ? AND value = ? AND role_id = ? AND id != ?').get(input.providerId, input.claim, input.value, input.roleId, id)) throw new ArtiumError('INVALID_INPUT', 'This mapping already exists.', 'Edit the existing rule or choose a different claim value or role.')
      if (cur) stmt(db, 'UPDATE role_rules SET position = CASE WHEN provider_id = @providerId THEN position ELSE (SELECT COALESCE(MAX(position), 0) + 1 FROM role_rules WHERE provider_id = @providerId) END, provider_id = @providerId, claim = @claim, value = @value, role_id = @roleId, revision = revision + 1, updated_at = @now, updated_by = @actor WHERE id = @id').run({ providerId: input.providerId, claim: input.claim, value: input.value, roleId: input.roleId, now, actor, id })
      else stmt(db, 'INSERT INTO role_rules (id, provider_id, claim, value, role_id, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)').run(id, input.providerId, input.claim, input.value, input.roleId, now, actor)
      return read(id)
    }, { tool: null })
  })
}
