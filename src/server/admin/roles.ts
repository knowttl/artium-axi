import type Database from 'better-sqlite3'
import type { BrowserShell } from '../shell.js'
import { adminRoleRoutes, adminUserParamsSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { toolProducts } from './design/status.js'
import { getAdminReaders, parseBody, plural, stmt } from './forms.js'
import { renderPage } from './render-page.js'
import { renderRoleEditorPage } from './role-editor.js'

const roleCounts = (db: Database.Database, from: 'users WHERE archived_at IS NULL' | 'role_rules') => new Map((stmt(db, `SELECT role_id AS id, COUNT(*) AS count FROM ${from} GROUP BY role_id`).all() as { id: string, count: number }[]).map(r => [r.id, r.count]))

export function registerRolesPages(shell: BrowserShell, db: Database.Database): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  app.get('/admin/roles', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { dialog, sheet: open, q: search, ...filters } = req.query as Record<string, unknown>, query = parseBody(adminRoleRoutes.list.input, filters)
    if ((dialog !== undefined && dialog !== 'new-role') || (open !== undefined && open !== 'new-role') || (search !== undefined && (typeof search !== 'string' || search.length > 100))) throw new ArtiumError('INVALID_INPUT')
    const q = typeof search === 'string' ? search.trim() : ''
    const params = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])); if (dialog) return reply.redirect('/admin/roles?' + new URLSearchParams([...params, ['sheet', 'new-role']]))
    const readers = getAdminReaders(app), page = q ? { roles: readers.allRoles().filter(r => r.name.toLowerCase().includes(q.toLowerCase())).sort((l, r) => l.name.localeCompare(r.name)), nextCursor: null } : readers.listRoles(query), enabled = new Set(readers.listTools().filter(t => t.enabled).map(t => t.name)), members = roleCounts(db, 'users WHERE archived_at IS NULL'), rules = roleCounts(db, 'role_rules'), { total } = stmt(db, 'SELECT COUNT(*) AS total FROM roles').get() as { total: number }
    return renderPage(reply, 'Roles', 'roles', { roles: page.roles.map(r => ({ href: '/admin/roles/' + encodeURIComponent(r.id), name: r.name, members: members.get(r.id) ?? 0, rules: rules.get(r.id) ?? 0, tools: r.tools.map(t => ({ name: toolProducts[t].name, enabled: enabled.has(t) })) })), filters: { q, count: q ? `${page.roles.length} of ${plural(total, 'role')}` : plural(total, 'role') }, pager: { summary: plural(total, 'role'), first: query.cursor && !q ? `/admin/roles?limit=${query.limit}` : null, next: page.nextCursor ? `/admin/roles?cursor=${encodeURIComponent(page.nextCursor)}&limit=${query.limit}` : null }, newRole: { open: open === 'new-role', closeHref: '/admin/roles', csrf: reply.generateCsrf() } }, current, 'A role sets what its members can do on each tool instance and SSH host. Each person has at most one role.', [{ label: 'New role', href: '/admin/roles?sheet=new-role', variant: 'primary', icon: 'plus', sheet: 'sheet-new-role' }])
  })
  app.get('/admin/roles/:id', async (req, reply) => {
    requireBrowserAdmin(req, false)
    return renderRoleEditorPage(app, db, req, reply, readBrowserSession(req), parseBody(adminUserParamsSchema, req.params).id)
  })
}
