import type Database from 'better-sqlite3'
import type { BrowserShell } from '../shell.js'
import { z } from 'zod'
import { adminUserParamsSchema, adminUserRoutes, type toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { listUserSessions } from '../auth/user-sessions.js'
import { registerAdminClientAssets } from './client-assets.js'
import { getAdminReaders, lastChange, parseBody, stmt } from './forms.js'
import { sessionsProps } from './session-card.js'
import { describe, statusWord, toolProducts } from './design/status.js'
import { initials } from './chrome.js'
import { renderPage } from './render-page.js'
import type { PersonProps } from '../../views/person.js'
import type { FastifyReply, FastifyRequest } from 'fastify'
import type { AccessCheckContext } from './access-check.js'
import { checkFromForm, personAccessProps, type CheckOutcome } from './person-page.js'
import type { Status } from '../../views/status.js'

type Role = { id: string, name: string, tools: z.infer<typeof toolSchema>[] }
export const roleTools = (role: Role) => role.tools.map(t => toolProducts[t].name).join(', ') || 'No tools yet'
const roleLink = (u: { roleGrants: { roleId: string, origin: string }[] }, id: string, name: string, alwaysOrigin: boolean) => {
  const origins = new Set(u.roleGrants.filter(g => g.roleId === id).map(g => statusWord('grant', g.origin === 'direct' ? 'direct' : 'rule')))
  return { href: '/admin/roles/' + encodeURIComponent(id), label: `${name}${alwaysOrigin || origins.has(statusWord('grant', 'rule')) ? ` · ${[...origins].sort().join(', ')}` : ''}` }
}
const signInState = (u: { source: string, breakGlass: boolean }) => u.source === 'sso' ? 'sso' : u.breakGlass ? 'break-glass' : 'password'
const personQuery = z.strictObject({ sheet: z.enum(['reset-password', 'change-role']).optional(), role: z.string().max(64).optional(), stale: z.literal('1').optional(), denied: z.literal('1').optional(), check: z.string().max(300).optional() })
const locked = (u: { lockedUntil: number | null }) => u.lockedUntil !== null && u.lockedUntil > Date.now()

export function registerUsersPage(shell: BrowserShell, db: Database.Database, accessCheck: AccessCheckContext): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  registerAdminClientAssets(app)
  app.get('/admin/users', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { sheet: open, ...filters } = Object.fromEntries(Object.entries(req.query as Record<string, unknown>).filter(([, v]) => v !== '')), query = parseBody(adminUserRoutes.list.input, filters)
    if (!z.enum(['add-user']).optional().safeParse(open).success) throw new ArtiumError('INVALID_INPUT')
    const readers = getAdminReaders(app), users = readers.listUsers(query), roles = readers.allRoles(), roleNames = new Map(roles.map(r => [r.id, r.name])), params = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)]))
    const link = (cursor?: string) => { const n = new URLSearchParams(params); n.delete('cursor'); if (cursor) n.set('cursor', cursor); return '/admin/users?' + n }, filtered = Boolean(query.q || query.source || query.status || query.role)
    const selects: [name: 'source' | 'status' | 'role', label: string, options: [string, string][]][] = [['source', 'Sign-in', [['local', 'Password'], ['sso', 'SSO']]], ['status', 'Status', [['enabled', 'Enabled'], ['disabled', 'Disabled']]], ['role', 'Role', roles.map(r => [r.id, r.name])]]
    return renderPage(reply, 'People', 'people', {
      filters: { q: query.q ?? '', limit: query.limit, clear: filtered, count: `${users.totalCount} ${users.totalCount === 1 ? 'person' : 'people'}`, selects: selects.map(([name, label, options]) => ({ name, label, options, value: query[name] ?? '' })) },
      people: users.users.map(u => ({ href: '/admin/users/' + encodeURIComponent(u.id), name: u.displayName, initials: initials(u.displayName), username: u.username, you: u.id === current.user_id, signIn: describe('signIn', signInState(u)), administrator: u.administrator, status: describe('person', u.enabled ? (locked(u) ? 'locked' : 'enabled') : 'disabled'), enabled: u.enabled, roles: u.roleIds.map(id => roleLink(u, id, roleNames.get(id) ?? id, false)) })),
      empty: filtered ? 'Nobody matches these filters. Clear the filters or add a user.' : 'Add a local user, or invite someone to sign in with SSO.',
      pager: { summary: `Showing ${users.users.length} of ${users.totalCount}`, first: query.cursor ? link() : null, next: users.nextCursor ? link(users.nextCursor) : null },
      addUser: { open: open === 'add-user', closeHref: link(query.cursor), csrf: reply.generateCsrf(), roles: roles.map(r => ({ id: r.id, name: r.name, detail: roleTools(r) })) },
    }, current, 'Everyone who can sign in. Tool access comes from their roles.', [{ label: 'Invite with SSO', href: '/admin/invitations?sheet=new-invitation', variant: 'secondary', icon: 'mail' }, { label: 'Add user', href: link(query.cursor).replace('?', '?sheet=add-user&'), variant: 'primary', icon: 'plus', sheet: 'sheet-add-user' }])
  })
  const personPage = async (req: FastifyRequest, reply: FastifyReply, check: CheckOutcome | null) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { id } = parseBody(adminUserParamsSchema, req.params), open = parseBody(personQuery, check ? {} : req.query)
    const readers = getAdminReaders(app), user = readers.readUserDetail(id), roles = readers.allRoles(), roleNames = new Map(roles.map(r => [r.id, r.name])), ruleOrigins = user.roleGrants.filter(g => g.origin !== 'direct')
    const kindByRule = ruleOrigins.length ? new Map((stmt(db, 'SELECT role_rules.id, sso_providers.kind FROM role_rules JOIN sso_providers ON sso_providers.id = role_rules.provider_id WHERE role_rules.id IN (SELECT value FROM json_each(?))').all(JSON.stringify([...new Set(ruleOrigins.map(g => g.origin))])) as { id: string, kind: string }[]).map(r => [r.id, r.kind])) : new Map<string, string>()
    const ruleGrants = ruleOrigins.map(g => ({ role: roleNames.get(g.roleId) ?? g.roleId, provider: kindByRule.get(g.origin) === 'entra' ? 'Entra ID' : 'OpenID Connect', rule: g.origin }))
    const identity = (state: Status) => ({ initials: initials(user.displayName), username: user.username, signIn: describe('signIn', signInState(user)), state, administrator: user.administrator }), respond = (props: PersonProps) => renderPage(reply, 'People', 'person', props, current, undefined, undefined, user.displayName), changed = lastChange(db, user)
    if (user.archivedAt !== null) return respond({ identity: identity(describe('person', 'archived')), changed, ruleGrants, active: null, archived: { at: new Date(user.archivedAt).toISOString(), roles: user.roleIds.map(rid => roleLink(user, rid, roleNames.get(rid) ?? rid, true)) } })
    const access = await personAccessProps(accessCheck, { id: user.id, displayName: user.displayName, revision: user.revision, archived: false }, reply, current.user_id, open, check)
    const page = '/admin/users/' + encodeURIComponent(id), path = '/v1' + page, csrf = reply.generateCsrf(), sessions = listUserSessions(db, user.id, current.family_id), toolStatus = new Map(readers.listTools().map(t => [t.name, t.health.status])), isLocked = locked(user)
    return respond({ identity: identity(describe('person', user.enabled ? (isLocked ? 'locked' : 'enabled') : 'disabled')), changed, ruleGrants, archived: null,
      active: { csrf, path, revision: user.revision, displayName: user.displayName, administrator: user.administrator, enabled: user.enabled, menu: { auditHref: '/admin/audit?user=' + encodeURIComponent(user.id), breakGlass: user.source === 'local' && user.administrator ? { designated: user.breakGlass } : null }, linkToSso: user.source === 'local' && user.enabled ? `/admin/invitations?userId=${encodeURIComponent(user.id)}&sheet=new-invitation` : null, roles: roles.map(r => ({ id: r.id, name: r.name, detail: roleTools(r) + (user.directRoleIds.includes(r.id) ? ' · Direct' : '') })), directRoleIds: user.directRoleIds, tools: user.effectiveTools.map(t => ({ name: t.name, product: toolProducts[t.name].name, mark: toolProducts[t.name].mark, access: describe('access', t.enabled ? 'yes' : user.enabled ? 'tool-disabled' : 'person-disabled'), failing: t.enabled && toolStatus.get(t.name) === 'error', grantedBy: t.roleIds.map(rid => roleLink(user, rid, roleNames.get(rid) ?? rid, true)) })), sessions: sessionsProps(csrf, path + '/sessions', sessions.sessions), facts: { method: user.source === 'sso' ? 'SSO' : user.breakGlass ? 'Break-glass password' : 'Local password', failedAttempts: user.failedAttempts, lockedUntil: isLocked ? new Date(user.lockedUntil!).toISOString() : null, password: user.source === 'local' ? (user.mustChange ? 'Password change required' : 'Set by them') : null }, reset: user.source === 'local' ? { open: open.sheet === 'reset-password', closeHref: page } : null, access } })
  }
  app.get('/admin/users/:id', (req, reply) => personPage(req, reply, null))
  // Check a call as a plain form post, so it works before scripts load. Nothing is run or saved.
  app.post('/admin/users/:id/check', async (req, reply) => {
    requireBrowserAdmin(req, false); const { id } = parseBody(adminUserParamsSchema, req.params), user = getAdminReaders(app).readUserDetail(id)
    return personPage(req, reply, await checkFromForm(accessCheck, user, (req.body ?? {}) as Record<string, unknown>))
  })
}
