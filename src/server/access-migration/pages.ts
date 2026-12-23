import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { adminAccessMigrationRoutes, adminAccessRestoreRoutes, adminRoleAccessRoutes } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { DecisionCard, MigrationProps, MoveSheet, NeedsReviewProps, PersonChanges, RestoreLineView } from '../../views/pages-migration.js'
import { previewAccessChange, type TargetAnswer, type TargetEffect } from '../admin/access-changes.js'
import { toolProducts } from '../admin/design/status.js'
import { stmt } from '../admin/forms.js'
import { renderPage } from '../admin/render-page.js'
import type { BrowserShell } from '../shell.js'
import type { ToolName } from '../store/db.js'
import { readAccessSettings, setPersonRole } from '../store/role-access.js'
import { parseShodanOperation } from './decisions.js'
import { buildAccessMigrationReport, readGeneratedRoles, reportCalls, type AccessMigrationDependencies, type ReportRow } from './report.js'
import { readRestoreReview, restoreReview, type RestoreLine } from './restore-review.js'
import { type AccessMove, type AccessMoves, type MovePerson, type MovePreview } from './trial.js'

// The migration screens of proposal section 2.2, rendered from the same report, previews and restore review the admin API answers with.

// A page view reads only, so the move previews it shows skip the backup directory's write probe. The POST preview and the move itself still probe.
const unprobed = { probe: false }
const reportPath = '/v1/admin/access-migration/report', migrationPath = '/admin/access-migration', needsReviewPath = `${migrationPath}/needs-review`, restorePath = '/admin/access-restore'
const personHref = (id: string) => `/admin/users/${encodeURIComponent(id)}`, roleHref = (id: string) => `/admin/roles/${encodeURIComponent(id)}`
const plural = (n: number, word: string, many = `${word}s`) => `${n} ${n === 1 ? word : many}`
const product = (tool: ToolName) => toolProducts[tool].name

type Change = Pick<ReportRow, 'tool' | 'targetName' | 'call' | 'detail'>
const callWords: Record<ReportRow['call'], (detail: string) => string> = {
  'has-tool': () => 'use of the tool', see: () => 'seeing the instance', read: () => 'read', change: d => d === '*' ? 'changes' : `the change ${d}`,
  'raw-read': d => `raw API reads ${d}`, 'raw-change': d => `raw API changes ${d}`, 'kubernetes-session': d => `${d} sessions`,
  'shodan-stream': d => `stream ${d}`, 'shodan-scan': d => `scan ${d}`, 'shodan-scan-with-stream': d => `scan with stream ${d}`, 'shodan-write': d => `change ${d}`, 'shodan-export': d => `export ${d}`,
  'ssh-list': () => 'listing the host', 'ssh-connect': d => d === 'sudo' ? 'sudo connections' : 'connections', 'ssh-command': d => d === 'sudo' ? 'sudo commands' : 'commands',
}
/** One phrase per target, such as "read and the change hosts-update on Vectra lab". */
function phrases(changes: readonly Change[]): string[] {
  const byTarget = new Map<string, { where: string; calls: string[] }>()
  for (const c of [...changes].sort((a, b) => reportCalls.indexOf(a.call) - reportCalls.indexOf(b.call))) {
    const where = c.targetName ? `${product(c.tool)} ${c.targetName}` : product(c.tool), entry = byTarget.get(where) ?? byTarget.set(where, { where, calls: [] }).get(where)!
    entry.calls.push(callWords[c.call](c.detail))
  }
  // Losing read takes seeing with it, so the phrase names only the read.
  for (const t of byTarget.values()) if (t.calls.includes('read')) t.calls = t.calls.filter(c => c !== 'seeing the instance')
  return [...byTarget.values()].map(t => `${t.calls.length > 3 ? `${t.calls.slice(0, 3).join(', ')} and ${t.calls.length - 3} more` : t.calls.join(', ')} on ${t.where}`)
}
const moverPeople = (people: readonly MovePerson[]): PersonChanges[] => people.map(p => ({ name: p.username, href: personHref(p.id), changes: phrases(p.changes) }))
function lossPeople(rows: readonly ReportRow[]): PersonChanges[] {
  const people = new Map<string, { name: string; id: string; rows: ReportRow[] }>()
  for (const r of rows) if (r.category === 'loss' && r.subject.kind === 'person') (people.get(r.subject.id) ?? people.set(r.subject.id, { name: r.subject.username, id: r.subject.id, rows: [] }).get(r.subject.id)!).rows.push(r)
  return [...people.values()].sort((a, b) => a.name < b.name ? -1 : 1).map(p => ({ name: p.name, href: personHref(p.id), changes: phrases(p.rows) }))
}

const levelWords = { none: 'No access', read: 'Read only', write: 'Read/write' } as const
function answerWords(a: TargetAnswer | null): string {
  if (!a) return 'No access'
  if ('ordinary' in a) return a.sudo.command.allowed ? 'Read/write with sudo' : a.ordinary.connect.allowed ? 'Read/write' : a.ordinary.list.allowed ? 'Listed only' : 'No access'
  return levelWords[a.level]
}
const effectPhrase = (t: TargetEffect) => `${answerWords(t.before)} to ${answerWords(t.after)} on ${product(t.tool)} ${t.targetName}`

function cardOf(card: ReturnType<typeof buildAccessMigrationReport>['cards'][number], username: (id: string) => string): DecisionCard {
  const shodan = card.tool === 'shodan-axi' ? parseShodanOperation(card.operation) : undefined, read = card.tool === 'kubernetes-axi' ? ['watch', 'logs'].includes(card.operation) : shodan?.category === 'streams'
  const title = card.tool === 'kubernetes-axi' ? `Kubernetes ${card.operation} sessions` : `Shodan ${({ streams: 'stream', scans: 'scan', writes: 'change', exports: 'export' } as const)[shodan!.category]} ${shodan!.code}`
  return { key: `${card.tool}:${card.operation}`.replace(/[^a-zA-Z0-9-]/g, '-'), tool: card.tool, title, operation: card.operation, holders: card.holders.map(username), wouldGain: card.wouldGain.map(username), level: read ? 'Read only or higher' : 'Read/write', decision: card.decision }
}

const moveText: Record<AccessMove, Pick<MoveSheet, 'name' | 'title' | 'paragraphs' | 'peopleHeading' | 'empty' | 'submit' | 'cancel' | 'destructive' | 'confirmation'>> = {
  trial: { name: 'start-trial', title: 'Start the trial?', paragraphs: ['The new model starts deciding every call. Every loss below is accepted, and nobody gains access an admin did not choose by name.', 'Changes that could give access are held for a moment. The report is rebuilt and must still match this sign-off. A backup of the old records is written and checked, then the old model\'s copy is written and checked in one step. If any part fails, nothing switches.', 'While the trial runs, going back is one setting on this page.'],
    peopleHeading: 'Who loses access', empty: 'Nobody loses anything.', submit: 'Start the trial', cancel: 'Stay in shadow', destructive: false, confirmation: { title: 'Start the trial?', action: 'Start the trial', consequence: 'Backup and the old model\'s copy written and checked. The trial has started: the new model now decides.' } },
  pause: { name: 'go-back', title: 'Go back to the old access model?', paragraphs: ['The old model takes over at once. Nobody gains access, and nothing removed during the trial comes back.', 'Sign-ins, invitations and edits keep using the new model. The old model cannot hold Read only on something writable, so these people lose that access until you resume the trial.'],
    peopleHeading: 'Who loses access', empty: 'Nobody loses anything. The old model can hold everything the roles give.', submit: 'Go back', cancel: 'Stay in the trial', destructive: true, confirmation: { title: 'Go back to the old access model?', action: 'Go back', consequence: 'The old model is deciding. Nobody gained access.' } },
  resume: { name: 'resume', title: 'Resume the trial?', paragraphs: ['The new model decides again at once. These people get back the access the old model\'s copy could not hold. Nobody gets more than their role gives.'],
    peopleHeading: 'Who gets access back', empty: 'Nobody gets anything back. The copy held everything the roles give.', submit: 'Resume the trial', cancel: 'Stay paused', destructive: false, confirmation: { title: 'Resume the trial?', action: 'Resume the trial', consequence: 'The new model is deciding again.' } },
  finish: { name: 'finish', title: 'Finish the move?', paragraphs: ['This cannot be undone. A backup is written and checked first. After that the old model cannot be switched on again with a setting.', 'The only way back is restoring that backup with a release that still has the old model. A restore is an outage: it needs an empty volume, ends every session, revokes every delegated token and opens a restore review that lets in only administrators.'],
    peopleHeading: 'Who loses access', empty: 'Nobody loses access. The new model already decides.', submit: 'Finish the move', cancel: 'Stay in the trial', destructive: true, confirmation: { title: 'Finish the move?', action: 'Finish the move', consequence: 'The move is finished. The new model is the only one.' } },
}
const sheetMoves: Record<string, AccessMove> = { 'start-trial': 'trial', 'go-back': 'pause', resume: 'resume', finish: 'finish' }

function moveSheet(move: AccessMove, preview: MovePreview): MoveSheet {
  const facts: MoveSheet['facts'] = []
  if (preview.report) facts.push(['Report', preview.report.fingerprint.slice(0, 12)], ['Gains chosen by name', String(preview.report.summary.chosen)], ['Losses accepted', String(preview.report.summary.losses)])
  if (preview.backupRequired) facts.push(['Backup directory', preview.backupDirectory ?? 'Not set'])
  return { ...moveText[move], closeHref: migrationPath, action: adminAccessMigrationRoutes[move].path, fingerprint: preview.fingerprint, allowed: preview.allowed, blockers: preview.blockers.map(b => b.message), people: moverPeople(preview.effect.people), facts }
}

const restoreText = (l: RestoreLine, targetName: (tool: ToolName, id: string) => string): Omit<RestoreLineView, 'key' | 'confirmName' | 'members'> => {
  const where = l.tool ? `${product(l.tool)}${l.target ? ` ${targetName(l.tool, l.target)}` : ''}` : ''
  switch (l.kind) {
    case 'tool-on': return { title: `${where} is on`, detail: 'The tool was off in the replaced store.', reduction: 'Turn off the tool', accept: 'accept' }
    case 'target-on': return { title: `${l.subject} is on`, detail: `This ${l.tool === 'ssh-axi' ? 'host' : 'instance'} of ${product(l.tool!)} was off in the replaced store.`, reduction: `Turn off ${l.subject}`, accept: 'accept' }
    case 'target-unlocked': return { title: `${l.subject} is unlocked`, detail: `This ${l.tool === 'ssh-axi' ? 'host' : 'instance'} of ${product(l.tool!)} was locked read only in the replaced store.`, reduction: `Lock ${l.subject} read only`, accept: 'accept' }
    case 'person-enabled': return { title: `${l.subject} is enabled`, detail: 'This person was disabled or archived in the replaced store.', reduction: `Disable ${l.subject}`, accept: 'accept' }
    case 'administrator': return { title: `${l.subject} is an administrator`, detail: 'This person was not an administrator in the replaced store.', reduction: `Remove administrator from ${l.subject}`, accept: 'accept' }
    case 'invitation-open': return { title: `Invitation ${l.subject} is open`, detail: 'This invitation was claimed or revoked in the replaced store.', reduction: 'Revoke the invitation', accept: 'accept' }
    case 'access': return { title: `${l.subject} has ${callWords[l.call as ReportRow['call']]?.(l.detail ?? '') ?? l.call} on ${where}`, detail: 'The replaced store did not give this.', reduction: `Remove ${l.subject}'s role`, accept: 'accept' }
    case 'role-members': return { title: `People on ${l.subject}`, detail: 'Confirm that these people should keep this role.', reduction: null, accept: 'confirm' }
  }
}

export interface AccessMigrationPagesDependencies extends AccessMigrationDependencies { moves: AccessMoves }

/** Registers the Migration review and its trial controls, Needs review and the restore review pages for administrators. */
export function registerAccessMigrationPages(shell: BrowserShell, db: Database.Database, deps: AccessMigrationPagesDependencies): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin, environment } } = shell
  const query = (req: FastifyRequest) => req.query as Record<string, string | undefined>
  const usernames = () => new Map((stmt(db, 'SELECT id, username FROM users').all() as { id: string; username: string }[]).map(u => [u.id, u.username]))
  const needsReviewCount = () => readGeneratedRoles(db).filter(g => g.people.length || g.invitations.length).length

  app.get(migrationPath, async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { sheet } = query(req), settings = readAccessSettings(db), model = settings.accessModel
    const move = sheet === undefined ? undefined : sheetMoves[sheet]
    if (sheet !== undefined && move === undefined) throw new ArtiumError('INVALID_INPUT')
    const props: MigrationProps = { csrf: reply.generateCsrf(), accessModel: model, restoreReviewOpen: readRestoreReview(db) !== null, needsReview: { href: needsReviewPath, count: needsReviewCount() }, report: null, review: null, start: null, controls: null, paused: null, sheet: null }
    if (model === 'shadow') {
      const report = buildAccessMigrationReport(db, deps), names = usernames(), username = (id: string) => names.get(id) ?? id, losses = lossPeople(report.rows)
      const preview = deps.moves.preview('trial', unprobed), generated = report.generatedRoles.filter(g => g.people.length || g.invitations.length)
      props.report = { csv: `${reportPath}?format=csv`, json: `${reportPath}?format=json`, fingerprint: report.fingerprint }
      props.review = {
        counts: { gains: report.summary.gains, chosen: report.summary.chosen, losses: report.summary.losses, lossPeople: losses.length, later: report.summary.later },
        // SSO role mapping is deferred, so the rule-order and SSO-role cards are not built. Where they would apply, the not-supported notice is shown.
        ssoNotice: report.ruleOrder.length > 0, decisionAction: adminAccessMigrationRoutes.decision.path, cards: report.cards.map(c => cardOf(c, username)), losses,
        generated: { roles: generated.length, people: new Set(generated.flatMap(g => g.people)).size },
      }
      const problem = preview.blockers.find(b => b.code === 'backup-directory')?.message ?? null
      props.start = { sheetHref: `${migrationPath}?sheet=start-trial`, allowed: preview.allowed, blockers: preview.blockers.map(b => b.message), backup: { directory: settings.backupDirectory ?? '', problem: settings.backupDirectory === null ? null : problem, revision: settings.revision, action: adminAccessMigrationRoutes.backupDirectory.path } }
      if (move === 'trial') props.sheet = moveSheet(move, preview)
    } else if (model === 'trial') props.controls = { goBackHref: `${migrationPath}?sheet=go-back`, finishHref: `${migrationPath}?sheet=finish` }
    else if (model === 'trial-paused') {
      const resume = deps.moves.preview('resume', unprobed)
      props.paused = { resumeHref: `${migrationPath}?sheet=resume`, people: moverPeople(resume.effect.people) }
      if (move === 'resume') props.sheet = moveSheet(move, resume)
    }
    if (model === 'trial' && (move === 'pause' || move === 'finish')) props.sheet = moveSheet(move, deps.moves.preview(move, unprobed))
    return renderPage(reply, 'Access migration', 'accessMigration', props, current, 'This page exists only during the move. Nobody gains access unless you choose it here by name.', undefined, 'Move to the new access model')
  })

  app.get(needsReviewPath, async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { sheet, role, to, stale } = query(req), model = readAccessSettings(db).accessModel, names = usernames()
    if (sheet !== undefined && sheet !== 'move') throw new ArtiumError('INVALID_INPUT')
    const roleNames = new Map((stmt(db, 'SELECT id, name FROM roles ORDER BY name').all() as { id: string; name: string }[]).map(r => [r.id, r.name]))
    const generated = readGeneratedRoles(db).filter(g => g.people.length || g.invitations.length), generatedIds = new Set(readGeneratedRoles(db).map(g => g.id))
    const canMove = model !== 'shadow', back = needsReviewPath
    const props: NeedsReviewProps = {
      csrf: reply.generateCsrf(), migrationHref: migrationPath, move: null,
      moveUnavailable: canMove ? null : 'The old model decides until the trial starts, so people can be moved off a generated role only once the trial runs.',
      generated: generated.map(g => ({ id: g.id, name: g.name, href: roleHref(g.id), sources: g.sources.map(s => ({ name: roleNames.get(s) ?? s, href: roleHref(s) })), people: g.people.map(p => ({ name: names.get(p) ?? p, href: personHref(p) })), invitations: g.invitations.length, moveHref: canMove && g.people.length ? `${back}?${new URLSearchParams({ sheet: 'move', role: g.id })}` : null })),
      losses: model === 'shadow' ? lossPeople(buildAccessMigrationReport(db, deps).rows) : [],
    }
    if (sheet === 'move') {
      const from = generated.find(g => g.id === role)
      if (!from || !canMove || !from.people.length) throw new ArtiumError('NOT_FOUND')
      const options = [...roleNames].filter(([id]) => !generatedIds.has(id)).map(([id, name]) => ({ id, name }))
      const target = to === undefined ? null : options.find(o => o.id === to) ?? null
      if (to !== undefined && !target) throw new ArtiumError('INVALID_INPUT')
      let preview: NonNullable<NeedsReviewProps['move']>['preview'] = null
      if (target) {
        const effect = previewAccessChange(db, { kind: 'role-members', people: { ids: from.people } }, environment, () => { for (const id of from.people) setPersonRole(db, id, { roleId: target.id, ruleId: null }) })
        const { revision } = stmt(db, 'SELECT revision FROM roles WHERE id = ?').get(target.id) as { revision: number }
        const people = effect.groups.flatMap(g => g.people.map(p => ({ name: p.username, href: personHref(p.id), changes: g.targets.map(effectPhrase) })))
        preview = { action: adminRoleAccessRoutes.members.path.replace(':id', encodeURIComponent(target.id)), revision, add: from.people, fingerprint: effect.fingerprint, people, peopleAffected: effect.peopleAffected }
      }
      props.move = { closeHref: back, role: { id: from.id, name: from.name }, options, selected: target?.id ?? null, formAction: back, stale: stale === '1', preview }
    }
    return renderPage(reply, 'Needs review', 'accessNeedsReview', props, current, 'Generated roles and losses not yet resolved. This page stays until it is empty.', undefined, undefined, { href: migrationPath, label: 'Access migration' })
  })

  app.get(restorePath, async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), review = restoreReview(db, deps)
    const targetName = (tool: ToolName, id: string) => tool === 'ssh-axi' ? id : (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(id) as { name: string } | undefined)?.name ?? id
    return renderPage(reply, 'Restore review', 'accessRestore', {
      csrf: reply.generateCsrf(), action: adminAccessRestoreRoutes.resolve.path, closeAction: adminAccessRestoreRoutes.close.path, open: review !== null, mode: review?.mode ?? null,
      lines: (review?.lines ?? []).map(l => ({ key: l.key, confirmName: l.confirmName, members: l.members ?? [], ...restoreText(l, targetName) })),
    }, current, 'What a restored backup gives beyond the store it replaced. Only administrators are let in until the list is empty.')
  })
}
