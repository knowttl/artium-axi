import type Database from 'better-sqlite3'
import type { BrowserShell } from '../shell.js'
import { adminRoleRoutes, adminUserParamsSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Adapter } from '../adapters/types.js'
import { describe, rawApiModeWords, toolProducts, toolState } from './design/status.js'
import { initials } from './chrome.js'
import { getAdminReaders, lastChange, parseBody, plural, stmt } from './forms.js'
import { renderPage } from './render-page.js'
import { renderRoleEditorPage, showsRoleEditor } from './role-editor.js'

const roleCounts = (db: Database.Database, table: 'user_roles' | 'role_rules' | 'invitation_roles', col: string) => new Map((stmt(db, `SELECT role_id AS id, COUNT(DISTINCT ${col}) AS count FROM ${table} GROUP BY role_id`).all() as { id: string, count: number }[]).map(r => [r.id, r.count]))

export function registerRolesPages(shell: BrowserShell, db: Database.Database, adapters: readonly Adapter<unknown>[] = []): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell, writeGrantTools = new Set(adapters.filter(a => a.requiresRoleWriteGrant).map(a => a.name))
  app.get('/admin/roles', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { dialog, sheet: open, q: search, ...filters } = req.query as Record<string, unknown>, query = parseBody(adminRoleRoutes.list.input, filters)
    if ((dialog !== undefined && dialog !== 'new-role') || (open !== undefined && open !== 'new-role') || (search !== undefined && (typeof search !== 'string' || search.length > 100))) throw new ArtiumError('INVALID_INPUT')
    const q = typeof search === 'string' ? search.trim() : ''
    const params = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])); if (dialog) return reply.redirect('/admin/roles?' + new URLSearchParams([...params, ['sheet', 'new-role']]))
    const readers = getAdminReaders(app), page = q ? { roles: readers.allRoles().filter(r => r.name.toLowerCase().includes(q.toLowerCase())).sort((l, r) => l.name.localeCompare(r.name)), nextCursor: null } : readers.listRoles(query), enabled = new Set(readers.listTools().filter(t => t.enabled).map(t => t.name)), members = roleCounts(db, 'user_roles', 'user_id'), rules = roleCounts(db, 'role_rules', 'id'), { total } = stmt(db, 'SELECT COUNT(*) AS total FROM legacy_roles').get() as { total: number }
    return renderPage(reply, 'Roles', 'roles', { roles: page.roles.map(r => ({ href: '/admin/roles/' + encodeURIComponent(r.id), name: r.name, members: members.get(r.id) ?? 0, rules: rules.get(r.id) ?? 0, tools: r.tools.map(t => ({ name: toolProducts[t].name, enabled: enabled.has(t) })) })), filters: { q, count: q ? `${page.roles.length} of ${plural(total, 'role')}` : plural(total, 'role') }, pager: { summary: plural(total, 'role'), first: query.cursor && !q ? `/admin/roles?limit=${query.limit}` : null, next: page.nextCursor ? `/admin/roles?cursor=${encodeURIComponent(page.nextCursor)}&limit=${query.limit}` : null }, newRole: { open: open === 'new-role', closeHref: '/admin/roles', csrf: reply.generateCsrf() } }, current, 'A role is a set of tools. Give roles to people, or map them from SSO groups.', [{ label: 'New role', href: '/admin/roles?sheet=new-role', variant: 'primary', icon: 'plus', sheet: 'sheet-new-role' }])
  })
  app.get('/admin/roles/:id', async (req, reply) => {
    requireBrowserAdmin(req, false)
    if (showsRoleEditor(db, req.query)) return renderRoleEditorPage(app, db, req, reply, readBrowserSession(req), parseBody(adminUserParamsSchema, req.params).id)
    const current = readBrowserSession(req), { sheet: open, ...filters } = req.query as Record<string, unknown>, { id } = parseBody(adminUserParamsSchema, req.params), query = parseBody(adminRoleRoutes.members.input, filters)
    if (open !== undefined && open !== 'rename-role') throw new ArtiumError('INVALID_INPUT')
    const path = '/admin/roles/' + encodeURIComponent(id), readers = getAdminReaders(app), role = readers.readRole(id), members = readers.listRoleMembers(id, query), tools = readers.listTools(), toolMap = new Map(tools.map(t => [t.name, t])), mq = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)]))
    const { rules } = stmt(db, 'SELECT COUNT(*) AS rules FROM role_rules WHERE role_id = ?').get(role.id) as { rules: number }, { invitations } = stmt(db, 'SELECT COUNT(*) AS invitations FROM invitation_roles WHERE role_id = ?').get(role.id) as { invitations: number }
    const blocked = ([[members.totalCount, 'member'], [rules, 'SSO rule'], [invitations, 'invitation']] as const).filter(([c]) => c > 0).map(([c, w]) => plural(c, w)), advice = [members.totalCount ? 'Remove the role from each member.' : '', rules ? 'Remove or retarget its rules in Sign-in & SSO.' : '', invitations ? 'Invitation history keeps the role.' : ''].filter(Boolean).join(' '), roleToolsSet = new Set(role.tools)
    return renderPage(reply, 'Roles', 'role', {
      csrf: reply.generateCsrf(), path: '/v1' + path, name: role.name, changed: lastChange(db, role), afterMove: `${path}?view=after-move`,
      tools: toolSchema.options.map(name => { const t = toolMap.get(name)!, granted = roleToolsSet.has(name); return { name, product: toolProducts[name].name, mark: toolProducts[name].mark, granted, state: toolState(t), note: granted && !t.enabled ? 'members can’t use it yet' : null } }),
      rawApi: tools.filter(t => t.rawApi.modes.length > 0 && roleToolsSet.has(t.name)).map(t => ({ name: t.name, product: toolProducts[t.name].name, mode: rawApiModeWords[t.rawApi.mode].label, off: t.rawApi.mode === 'off', allowed: role.rawApiTools.includes(t.name) })),
      writes: tools.filter(t => writeGrantTools.has(t.name) && roleToolsSet.has(t.name)).map(t => ({ name: t.name, product: toolProducts[t.name].name, enabled: t.writeAccess.enabled, operations: t.writeAccess.allowedOperations.length, allowed: role.writeTools.includes(t.name) })),
      members: { people: members.users.map(u => ({ href: '/admin/users/' + encodeURIComponent(u.id), name: u.displayName, initials: initials(u.displayName), username: u.username, grants: [...new Set(u.roleGrants.filter(g => g.roleId === role.id).map(g => g.origin === 'direct' ? 'direct' as const : 'rule' as const))].map(o => describe('grant', o)), state: describe('person', u.archivedAt !== null ? 'archived' : u.enabled ? 'enabled' : 'disabled') })), pager: { summary: `Showing ${members.users.length} of ${members.totalCount}`, first: query.cursor ? `${path}?limit=${query.limit}` : null, next: members.nextCursor ? `${path}?cursor=${encodeURIComponent(members.nextCursor)}&limit=${query.limit}` : null } },
      blocked: blocked.length ? `Only an unused role can be deleted. Blocked by: ${blocked.join(', ')}. ${advice}` : null, rename: { open: open === 'rename-role', closeHref: `${path}?${mq}` },
    }, current, `${plural(members.totalCount, 'member')} · ${plural(role.tools.length, 'tool')}`, [{ label: 'Rename role', href: `${path}?${new URLSearchParams([...mq, ['sheet', 'rename-role']])}`, variant: 'secondary', icon: 'pen', sheet: 'sheet-rename-role' }], role.name)
  })
}
