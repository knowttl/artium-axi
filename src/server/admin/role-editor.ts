import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import { roleAccessChanges, type AccessNames, type Level, type RoleAccess } from '../../views/role-access-changes.js'
import type { RoleEditorProps, RoleEditorTab, RoleEditorTool } from '../../views/pages-role.js'
import { ensureShadowRebuild } from '../access-migration/rebuild.js'
import { writeReach, type WriteReach } from '../policy/policy.js'
import type { BrowserSession } from '../auth/sessions.js'
import type { PluginApp } from '../shell.js'
import { accessModel, readRoleAccess, readRoleAccessVersions, type AccessModel, type InstanceTool } from '../store/role-access.js'
import { initials } from './chrome.js'
import { rawChangesOnlyWords } from './person-access.js'
import { mintConfirmation } from './confirmation-token.js'
import { describe, toolProducts } from './design/status.js'
import { getAdminReaders, iso, parseBody, plural, stmt } from './forms.js'
import { readInstanceRows } from './instances.js'
import { renderPage } from './render-page.js'

// The role page of the role access model (proposal sections 2.2 and 7.3). Live in trial, trial-paused and final, and a read-only "After the move" preview in shadow.

const queryShape = z.object({
  view: z.literal('after-move').optional(), tab: z.enum(['access', 'people', 'sso', 'history']).default('access'), sheet: z.enum(['rename-role', 'add-people']).optional(),
  q: z.string().max(256).default(''), show: z.enum(['all']).optional(), limited: z.literal('1').optional(), people: z.string().max(256).default(''),
  page: z.coerce.number().int().min(1).max(10_000).default(1), before: z.coerce.number().int().positive().optional(), restore: z.coerce.number().int().positive().optional(),
}).strict()
const pageSize = 25, candidateLimit = 50, historyLimit = 10
const peopleCount = (n: number) => n === 1 ? '1 person' : `${n} people`
const like = (q: string) => `%${q.toLowerCase().replace(/[\\%_]/g, c => `\\${c}`)}%`

/** Whether `/admin/roles/:id` shows this page: always outside shadow, and in shadow only as the labelled preview. */
export const showsRoleEditor = (db: Database.Database, query: unknown): boolean => accessModel(db) !== 'shadow' || (query as Record<string, unknown> | null)?.view === 'after-move'

/** What the role page says beside Read/write on an unlocked instance when the tool's settings stop some of what Read/write gives. */
function writeNoteOf(reach: WriteReach): string | null {
  if (reach.named) return null
  const rawOnly = rawChangesOnlyWords(reach); if (rawOnly) return rawOnly
  const runs = [...reach.open, ...(reach.rawWrites ? ['raw API changes'] : [])]
  if (!runs.length) return 'Read/write works as Read only here until the tool’s write settings turn a change on.'
  return `Read/write runs only ${runs.join(' and ')} here until the tool’s write settings turn a named change on.${reach.rawWrites ? ' Raw API changes also need raw API calls allowed below.' : ''}`
}

function accessTools(app: PluginApp, db: Database.Database, access: RoleAccess): { tools: RoleEditorTool[]; names: AccessNames } {
  const readers = getAdminReaders(app), names: AccessNames = { tools: {}, instances: {}, hosts: {} }, sudoHosts = new Set((stmt(db, 'SELECT host_id FROM ssh_bindings WHERE sudo = 1').all() as { host_id: string }[]).map(r => r.host_id))
  const tools = readers.listTools().map((tool): RoleEditorTool => {
    const product = toolProducts[tool.name], href = `/admin/tools/${tool.name}`; names.tools[tool.name] = product.name
    if (tool.name === 'ssh-axi') {
      const off = describe('health', 'disabled').word
      const hosts = readInstanceRows(app, db, tool).map(h => { names.hosts[h.name] = h.name; const granted = h.name in access.sshHosts; return { id: h.name, endpoint: h.endpoint, granted, sudo: granted && access.sshHosts[h.name]!.sudo, sudoAccount: sudoHosts.has(h.name), locked: h.readOnly, off: h.status.word === off } })
      return { tool: tool.name, product: product.name, mark: product.mark, enabled: tool.enabled, href, laterLevel: 'none', rawApi: { offered: false, checked: false, disabledReason: null }, instances: [], hosts, writeNote: null,
        hasAccess: hosts.some(h => h.granted), limited: !tool.enabled || hosts.some(h => h.granted && (h.locked || h.off || (h.sudo && !h.sudoAccount))) }
    }
    const given = access.tools[tool.name], instances = readers.listInstances(tool.name).map(i => { names.instances[i.id] = i.name; return { id: i.id, name: i.name, description: i.description, level: (given?.instances[i.id] ?? 'none') as Level, locked: i.readOnly, off: !i.enabled } })
    const rawOff = tool.rawApi.mode === 'off', rawChecked = given?.rawApi ?? false
    const stored = stmt(db, 'SELECT raw_api_mode, raw_api_routes FROM tools WHERE name = ?').get(tool.name) as { raw_api_mode: string; raw_api_routes: string | null }
    const writeNote = writeNoteOf(writeReach(tool.name as InstanceTool, tool.nativeSettings, stored.raw_api_mode, stored.raw_api_routes))
    return {
      tool: tool.name, product: product.name, mark: product.mark, enabled: tool.enabled, href, laterLevel: given?.laterLevel ?? 'none', instances, hosts: null, writeNote,
      rawApi: { offered: tool.rawApi.modes.length > 0, checked: rawChecked, disabledReason: rawOff ? 'Raw API mode is Off for this tool, so raw calls are refused for everyone. Turn it on in the tool’s Raw API settings first.' : null },
      hasAccess: instances.some(i => i.level !== 'none') || (given?.laterLevel ?? 'none') !== 'none' || rawChecked,
      limited: (instances.some(i => i.level !== 'none') && !tool.enabled) || instances.some(i => i.level !== 'none' && (i.off || (i.level === 'write' && (i.locked || !!writeNote)))) || (rawChecked && rawOff),
    }
  }).sort((a, b) => a.product.localeCompare(b.product))
  return { tools, names }
}

function members(db: Database.Database, roleId: string, q: string, page: number) {
  const where = "u.role_id = ? AND u.archived_at IS NULL AND (? = '' OR lower(u.display_name) LIKE ? ESCAPE '\\' OR lower(u.username) LIKE ? ESCAPE '\\')", args = [roleId, q, like(q), like(q)]
  const { total } = stmt(db, `SELECT COUNT(*) AS total FROM users u WHERE ${where}`).get(...args) as { total: number }
  const rows = stmt(db, `SELECT u.id, u.username, u.display_name AS name, u.role_rule_id AS rule, u.disabled FROM users u WHERE ${where} ORDER BY lower(u.display_name), u.id LIMIT ? OFFSET ?`).all(...args, pageSize, (page - 1) * pageSize) as { id: string; username: string; name: string; rule: string | null; disabled: number }[]
  return { total, rows }
}

function candidates(db: Database.Database, roleId: string, q: string) {
  const rows = stmt(db, `SELECT u.id, u.username, u.display_name AS name, u.role_rule_id AS rule, r.name AS role FROM users u LEFT JOIN roles r ON r.id = u.role_id
    WHERE u.archived_at IS NULL AND u.role_id IS NOT ? AND (? = '' OR lower(u.display_name) LIKE ? ESCAPE '\\' OR lower(u.username) LIKE ? ESCAPE '\\') ORDER BY lower(u.display_name), u.id LIMIT ?`).all(roleId, q, like(q), like(q), candidateLimit + 1) as { id: string; username: string; name: string; rule: string | null; role: string | null }[]
  return { more: rows.length > candidateLimit, list: rows.slice(0, candidateLimit).map(r => ({ id: r.id, name: r.name, initials: initials(r.name), username: r.username, role: r.role, sso: r.rule !== null })) }
}

const sameAccess = (a: RoleAccess, b: RoleAccess, names: AccessNames) => roleAccessChanges(a, b, names).length === 0
const noAccess: RoleAccess = { tools: {}, sshHosts: {} }

function deleteBlocked(db: Database.Database, roleId: string, memberCount: number, rules: number): string | null {
  const { invitations } = stmt(db, 'SELECT COUNT(*) AS invitations FROM invitations WHERE role_id = ? AND claimed_at IS NULL AND revoked_at IS NULL').get(roleId) as { invitations: number }
  const blocked = ([[memberCount, 'person', 'people'], [rules, 'SSO rule', 'SSO rules'], [invitations, 'open invitation', 'open invitations']] as const).filter(([n]) => n > 0).map(([n, one, many]) => `${n} ${n === 1 ? one : many}`)
  return blocked.length ? `Only an unused role can be deleted. Blocked by ${blocked.join(', ')}.` : null
}

export function renderRoleEditorPage(app: PluginApp, db: Database.Database, req: FastifyRequest, reply: FastifyReply, current: BrowserSession, id: string) {
  const query = parseBody(queryShape, req.query ?? {}), model: AccessModel = accessModel(db), live = model !== 'shadow'
  // In shadow people's roles and the role model are the rebuild's output, so the preview reads a rebuild of the current old records.
  if (!live) ensureShadowRebuild(db)
  const role = stmt(db, 'SELECT id, name, revision FROM roles WHERE id = ?').get(id) as { id: string; name: string; revision: number } | undefined
  if (!role) throw new ArtiumError('NOT_FOUND')
  const base = `/admin/roles/${encodeURIComponent(id)}`, api = `/v1${base}`, view: [string, string][] = live ? [] : [['view', 'after-move']]
  const href = (params: [string, string][]) => { const s = new URLSearchParams([...view, ...params]).toString(); return s ? `${base}?${s}` : base }
  const tab: RoleEditorTab = query.tab, tabParams: [string, string][] = tab === 'access' ? [] : [['tab', tab]]
  const { memberCount } = stmt(db, 'SELECT COUNT(*) AS memberCount FROM users WHERE role_id = ? AND archived_at IS NULL').get(id) as { memberCount: number }
  const { rules } = stmt(db, 'SELECT COUNT(*) AS rules FROM role_rules WHERE role_id = ?').get(id) as { rules: number }
  const generated = (stmt(db, 'SELECT r.id, r.name FROM generated_role_sources g JOIN roles r ON r.id = g.role_id WHERE g.source_role_id = ? ORDER BY r.name').all(id) as { id: string; name: string }[])
    .map(g => ({ name: g.name, href: `/admin/roles/${encodeURIComponent(g.id)}${live ? '' : '?view=after-move'}` }))
  const saved = readRoleAccess(db, id), { tools, names } = accessTools(app, db, saved)
  let restore: { revision: number; access: RoleAccess } | null = null
  if (live && tab === 'access' && query.restore !== undefined) {
    const version = readRoleAccessVersions(db, id, query.restore + 1, 1).versions[0]
    if (version?.revision !== query.restore) throw new ArtiumError('NOT_FOUND')
    restore = { revision: version.revision, access: version.access }
  }
  const people = tab === 'people' ? (() => {
    const q = query.q.trim(), m = members(db, id, q, query.page), add = candidates(db, id, query.people.trim()), list = (page: number) => href([['tab', 'people'], ...(q ? [['q', q]] as [string, string][] : []), ...(page > 1 ? [['page', String(page)]] as [string, string][] : [])])
    const first = (query.page - 1) * pageSize
    return {
      q, filtered: q !== '', summary: m.total ? `Showing ${first + 1} to ${first + m.rows.length} of ${peopleCount(m.total)}` : peopleCount(0),
      previous: query.page > 1 ? list(query.page - 1) : null, next: first + m.rows.length < m.total ? list(query.page + 1) : null,
      rows: m.rows.map(r => ({ id: r.id, href: `/admin/users/${encodeURIComponent(r.id)}`, name: r.name, initials: initials(r.name), username: r.username, sso: r.rule !== null, state: describe('person', r.disabled ? 'disabled' : 'enabled') })),
      add: { open: live && query.sheet === 'add-people', closeHref: list(query.page), q: query.people, candidates: add.list, more: add.more },
    }
  })() : null
  const history = tab === 'history' ? (() => {
    const page = readRoleAccessVersions(db, id, query.before, historyLimit), oldest = page.versions.at(-1)
    const previous = oldest ? readRoleAccessVersions(db, id, oldest.revision, 1).versions[0]?.access ?? noAccess : noAccess
    const actors = new Map((stmt(db, 'SELECT id, display_name AS name FROM users WHERE id IN (SELECT value FROM json_each(?))').all(JSON.stringify(page.versions.map(v => v.actor).filter(Boolean))) as { id: string; name: string }[]).map(u => [u.id, u.name]))
    return {
      versions: page.versions.map((v, i) => {
        const current = query.before === undefined && i === 0 && sameAccess(v.access, saved, names)
        return { revision: v.revision, actor: v.actor === null ? 'the move to the new access model' : actors.get(v.actor) ?? 'a removed person', at: iso(v.savedAt)!, changes: roleAccessChanges(page.versions[i + 1]?.access ?? previous, v.access, names), current, restoreHref: live && !sameAccess(v.access, saved, names) ? href([['restore', String(v.revision)], ['show', 'all']]) : null }
      }),
      older: page.nextBeforeRevision === null ? null : href([['tab', 'history'], ['before', String(page.nextBeforeRevision)]]), newer: query.before === undefined ? null : href([['tab', 'history']]),
    }
  })() : null
  const accessFilters = tab === 'access' ? { q: query.q, show: query.show === 'all' || !tools.some(t => t.hasAccess) ? 'all' as const : 'with-access' as const, limitedOnly: query.limited === '1' } : null
  const props: RoleEditorProps = {
    live, accessModel: model, role, page: href(tabParams), api, csrf: reply.generateCsrf(), tab, generated,
    confirm: live ? { access: mintConfirmation(current.id, 'PUT', `${api}/access`, ''), members: mintConfirmation(current.id, 'PUT', `${api}/members`, '') } : null,
    tabs: ([['access', 'Access', null], ['people', 'People', String(memberCount)], ['sso', 'SSO rules', String(rules)], ['history', 'History', null]] as const).map(([t, label, note]) => ({ label, note, href: href(t === 'access' ? [] : [['tab', t]]), current: t === tab })),
    names, access: accessFilters && { baseline: saved, tools, ...accessFilters, restore, memberCount },
    people, history, rename: { open: live && query.sheet === 'rename-role', closeHref: href(tabParams) }, deleteBlocked: live ? deleteBlocked(db, id, memberCount, rules) : null,
  }
  const toolCount = tools.filter(t => t.hasAccess).length
  return renderPage(reply, 'Roles', 'roleEditor', props, current, `${peopleCount(memberCount)} · ${plural(toolCount, 'tool')} with access${live ? '' : ' · After the move'}`, undefined, role.name)
}

