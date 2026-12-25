import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { adminAccessRestoreRoutes, adminRoleAccessRoutes } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { NeedsReviewProps, RestoreLineView } from '../../views/pages-migration.js'
import { previewAccessChange } from '../admin/access-changes.js'
import { toolProducts } from '../admin/design/status.js'
import { stmt } from '../admin/forms.js'
import { renderPage } from '../admin/render-page.js'
import { rawApiCapabilities } from '../policy/policy.js'
import { canonicalSettings } from '../policy/tool-settings.js'
import type { BrowserShell } from '../shell.js'
import type { ToolName } from '../store/db.js'
import { setPersonRole, type InstanceTool } from '../store/role-access.js'
import type { AccessCall } from './access-calls.js'
import { readGeneratedRoles } from './needs-review.js'
import { restoreReview, settingChanges, type RestoreLine, type SettingChange } from './restore-review.js'
import { effectLines } from '../../views/role-access-changes.js'

// The Needs review and restore review screens of proposal sections 7.1 and 7.3, rendered from the same previews and restore review the admin API answers with.

const needsReviewPath = '/admin/access-migration/needs-review', restorePath = '/admin/access-restore'
const personHref = (id: string) => `/admin/users/${encodeURIComponent(id)}`, roleHref = (id: string) => `/admin/roles/${encodeURIComponent(id)}`
const product = (tool: ToolName) => toolProducts[tool].name
const toolNames: Record<string, string> = Object.fromEntries(Object.entries(toolProducts).map(([tool, p]) => [tool, p.name]))

const callWords: Record<AccessCall, (detail: string) => string> = {
  'has-tool': () => 'use of the tool', see: () => 'seeing the instance', read: () => 'read', change: d => d === '*' ? 'changes' : `the change ${d}`,
  // An empty route list and the one-segment pattern `*` have the same key, so `*` says neither.
  'raw-read': d => d === '*' ? 'raw API reads on the paths the tool allows' : `raw API reads ${d}`, 'raw-change': d => d === '*' ? 'raw API changes on the paths the tool allows' : `raw API changes ${d}`, 'kubernetes-session': d => `${d} sessions`,
  'shodan-stream': d => `stream ${d}`, 'shodan-scan': d => `scan ${d}`, 'shodan-scan-with-stream': d => `scan with stream ${d}`, 'shodan-write': d => `change ${d}`, 'shodan-export': d => `export ${d}`,
  'ssh-list': () => 'listing the host', 'ssh-connect': d => d === 'sudo' ? 'sudo connections' : 'connections', 'ssh-command': d => d === 'sudo' ? 'sudo commands' : 'commands',
}

// The names the Safety limits page gives a setting. Another setting keeps the name it has in Advanced.
const settingLabels: Readonly<Record<string, string>> = {
  restrictCommands: 'Restrict commands', allowWrites: 'Allow writes', 'writes.allowWrites': 'Allow writes', 'writes.allowDeletes': 'Allow deletes', allowDeletes: 'Allow destructive deletes', allowSecurityAdministration: 'Allow security administration',
  rawApiMode: 'Raw API mode', 'rawApiRoutes.get': 'Raw API GET routes', 'rawApiRoutes.write': 'Raw API write routes',
}
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
/** What an empty list allows. An empty Raw API list is no limit, except for the write routes of a tool that needs each one listed. */
const emptyList = (tool: ToolName, setting: string) => setting === 'rawApiRoutes.get' || (setting === 'rawApiRoutes.write' && rawApiCapabilities[tool as InstanceTool]?.openWrites) ? 'any path' : 'none'
const itemWords = (list: readonly unknown[]) => list.map(v => typeof v === 'string' ? v : JSON.stringify(v)).join(', ')
/** One setting's difference in words, down to each part that differs. Two lists show what was added and removed, because a full operations list is too long to compare by eye. */
function changeWords(tool: ToolName, path: readonly string[], before: unknown, now: unknown): string[] {
  const setting = path.join('.'), name = Object.hasOwn(settingLabels, setting) ? settingLabels[setting] : path.join(' / ')
  if ((isObject(before) || before === undefined) && (isObject(now) || now === undefined)) {
    const parts = settingChanges(before ?? {}, now ?? {}).flatMap(c => changeWords(tool, [...path, c.setting], c.before, c.now))
    if (parts.length) return parts
  }
  if (Array.isArray(before) && Array.isArray(now) && before.length && now.length) {
    const missing = (from: unknown[], other: unknown[]) => { const known = new Set(other.map(canonicalSettings)); return from.filter(v => !known.has(canonicalSettings(v))) }, added = missing(now, before), removed = missing(before, now)
    return [`${name}: ${[...added.length ? [`adds ${itemWords(added)}`] : [], ...removed.length ? [`removes ${itemWords(removed)}`] : []].join(' and ')}`]
  }
  const value = (v: unknown) => v === undefined ? 'not set' : typeof v === 'boolean' ? v ? 'on' : 'off' : Array.isArray(v) ? itemWords(v) || emptyList(tool, setting) : isObject(v) && !Object.keys(v).length ? 'empty' : typeof v === 'string' ? v : JSON.stringify(v)
  return [`${name}: ${value(before)} before, ${value(now)} now`]
}
const limitWords = (tool: ToolName, changes: readonly SettingChange[]) => changes.flatMap(c => changeWords(tool, [c.setting], c.before, c.now))

/** The words the restore review page shows for one line. */
const restoreText = (l: RestoreLine, targetName: (tool: ToolName, id: string) => string): Omit<RestoreLineView, 'key' | 'confirmName' | 'members'> => {
  const where = l.tool ? `${product(l.tool)}${l.target ? ` ${targetName(l.tool, l.target)}` : ''}` : ''
  switch (l.kind) {
    case 'tool-on': return { title: `${where} is on`, detail: 'The tool was off in the replaced store.', reduction: { action: 'Turn off the tool', takesAway: 'Nobody can use this tool while it is off.' }, accept: 'accept' }
    case 'tool-limits': return { title: l.changes ? `${where} has other limits` : `The export does not record the limits of ${where}`, detail: l.changes ? l.changes.length ? 'These settings differ from the replaced store.' : 'Its limits differ from the replaced store.' : 'It may allow more than the replaced store did.', advice: l.changes?.length ? undefined : 'Check its Safety limits and Advanced tabs before you accept it.', changes: limitWords(l.tool!, l.changes ?? []), reduction: { action: 'Turn off the tool', takesAway: 'Nobody can use this tool while it is off.' }, accept: 'accept' }
    case 'target-on': return { title: `${l.subject} is on`, detail: `This ${l.tool === 'ssh-axi' ? 'host' : 'instance'} of ${product(l.tool!)} was off in the replaced store.`, reduction: { action: `Turn off ${l.subject}`, takesAway: 'Nobody can use it while it is off.' }, accept: 'accept' }
    case 'target-unlocked': return { title: `${l.subject} is unlocked`, detail: `This ${l.tool === 'ssh-axi' ? 'host' : 'instance'} of ${product(l.tool!)} was locked read only in the replaced store.`, reduction: { action: `Lock ${l.subject} read only`, takesAway: l.tool === 'ssh-axi' ? 'No command runs on it for anyone.' : 'Changes through it are blocked for everyone.' }, accept: 'accept' }
    case 'person-enabled': return { title: `${l.subject} is enabled`, detail: 'This person was disabled or archived in the replaced store.', reduction: { action: `Disable ${l.subject}`, takesAway: 'Their sign-in is blocked and all their sessions are revoked.' }, accept: 'accept' }
    case 'administrator': return { title: `${l.subject} is an administrator`, detail: 'This person was not an administrator in the replaced store.', reduction: { action: `Remove administrator from ${l.subject}`, takesAway: 'They lose administrator access and any break-glass designation, and all their sessions are revoked.' }, accept: 'accept' }
    case 'invitation-open': return { title: `Invitation ${l.subject} is open`, detail: 'This invitation was claimed or revoked in the replaced store.', reduction: { action: 'Revoke the invitation', takesAway: 'Its link stops working.' }, accept: 'accept' }
    case 'access': return { title: `${l.subject} has ${callWords[l.call as AccessCall]?.(l.detail ?? '') ?? l.call} on ${where}`, detail: 'The replaced store did not give this.', reduction: { action: `Remove ${l.subject}'s role`, takesAway: 'They lose everything their role gives.' }, accept: 'accept' }
    case 'role-members': return { title: `People on ${l.subject}`, detail: 'Confirm that these people should keep this role.', reduction: null, accept: 'confirm' }
  }
}

/** Registers the Needs review and restore review pages for administrators. */
export function registerAccessMigrationPages(shell: BrowserShell, db: Database.Database): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin, environment } } = shell
  const query = (req: FastifyRequest) => req.query as Record<string, string | undefined>
  const usernames = () => new Map((stmt(db, 'SELECT id, username FROM users').all() as { id: string; username: string }[]).map(u => [u.id, u.username]))

  app.get(needsReviewPath, async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { sheet, role, to, stale } = query(req), names = usernames()
    if (sheet !== undefined && sheet !== 'move') throw new ArtiumError('INVALID_INPUT')
    const roleNames = new Map((stmt(db, 'SELECT id, name FROM roles ORDER BY name').all() as { id: string; name: string }[]).map(r => [r.id, r.name]))
    const generated = readGeneratedRoles(db).filter(g => g.people.length || g.invitations.length), generatedIds = new Set(readGeneratedRoles(db).map(g => g.id))
    const back = needsReviewPath
    const props: NeedsReviewProps = {
      csrf: reply.generateCsrf(), move: null,
      generated: generated.map(g => ({ id: g.id, name: g.name, href: roleHref(g.id), sources: g.sources.map(s => ({ name: roleNames.get(s) ?? s, href: roleHref(s) })), people: g.people.map(p => ({ name: names.get(p) ?? p, href: personHref(p) })), invitations: g.invitations.length, moveHref: g.people.length ? `${back}?${new URLSearchParams({ sheet: 'move', role: g.id })}` : null })),
    }
    if (sheet === 'move') {
      const from = generated.find(g => g.id === role)
      if (!from || !from.people.length) throw new ArtiumError('NOT_FOUND')
      const options = [...roleNames].filter(([id]) => !generatedIds.has(id)).map(([id, name]) => ({ id, name }))
      const target = to === undefined ? null : options.find(o => o.id === to) ?? null
      if (to !== undefined && !target) throw new ArtiumError('INVALID_INPUT')
      let preview: NonNullable<NeedsReviewProps['move']>['preview'] = null
      if (target) {
        const effect = previewAccessChange(db, { kind: 'role-members', people: { ids: from.people } }, environment, () => { for (const id of from.people) setPersonRole(db, id, { roleId: target.id, ruleId: null }) })
        const { revision } = stmt(db, 'SELECT revision FROM roles WHERE id = ?').get(target.id) as { revision: number }
        const people = effect.groups.flatMap(g => g.people.map(p => ({ name: p.username, href: personHref(p.id), changes: effectLines(g, toolNames).map(l => l.text) })))
        preview = { action: adminRoleAccessRoutes.members.path.replace(':id', encodeURIComponent(target.id)), revision, add: from.people, fingerprint: effect.fingerprint, people, peopleAffected: effect.peopleAffected }
      }
      props.move = { closeHref: back, role: { id: from.id, name: from.name }, options, selected: target?.id ?? null, formAction: back, stale: stale === '1', preview }
    }
    return renderPage(reply, 'Needs review', 'accessNeedsReview', props, current, 'Generated roles that still have people or open invitations. This page stays until it is empty.')
  })

  app.get(restorePath, async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), review = restoreReview(db, environment)
    const targetName = (tool: ToolName, id: string) => tool === 'ssh-axi' ? id : (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(id) as { name: string } | undefined)?.name ?? id
    return renderPage(reply, 'Restore review', 'accessRestore', {
      csrf: reply.generateCsrf(), action: adminAccessRestoreRoutes.resolve.path, closeAction: adminAccessRestoreRoutes.close.path, open: review !== null, mode: review?.mode ?? null,
      lines: (review?.lines ?? []).map(l => ({ key: l.key, confirmName: l.confirmName, members: l.members ?? [], ...restoreText(l, targetName) })),
    }, current, 'What a restored backup gives beyond the store it replaced. Only administrators are let in until the list is empty.')
  })
}
