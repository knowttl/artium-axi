import { attrs, html, type HtmlPart, type RawHtml } from './html.js'
import { actionForm, badge, banner, btn, emptyCard, hid, panel, revisionInput, sheetCancel, sheetFrame, ssoRoleMappingNotice, tbl, textInput, type Confirmation } from './ui.js'

// The migration screens of proposal section 2.2: Migration review, Start trial, the trial controls, Needs review and the restore review.

export type AccessModelName = 'shadow' | 'trial' | 'trial-paused' | 'final'
/** One person and what a change does to them, as short phrases such as "read on Vectra lab". */
export interface PersonChanges { name: string, href: string | null, changes: string[] }
export interface DecisionCard {
  key: string, tool: 'kubernetes-axi' | 'shodan-axi', title: string, operation: string, holders: string[], wouldGain: string[], level: string, decision: 'on' | 'off' | null
}
/** A move of proposal section 7.3 previewed for its sheet. The form sends the fingerprint back. */
export interface MoveSheet {
  name: 'start-trial' | 'go-back' | 'resume' | 'finish', closeHref: string, title: string, paragraphs: string[], action: string, fingerprint: string
  allowed: boolean, blockers: string[], peopleHeading: string, people: PersonChanges[], empty: string, facts: [string, HtmlPart][], submit: string, cancel: string, destructive: boolean, confirmation: Confirmation
}
export interface MigrationProps {
  csrf: string, accessModel: AccessModelName, restoreReviewOpen: boolean, needsReview: { href: string, count: number }
  report: { csv: string, json: string, fingerprint: string } | null
  review: {
    counts: { gains: number, chosen: number, losses: number, lossPeople: number, later: number }
    ssoNotice: boolean, decisionAction: string, cards: DecisionCard[], losses: PersonChanges[], generated: { roles: number, people: number }
  } | null
  start: { sheetHref: string, allowed: boolean, blockers: string[], backup: { directory: string, problem: string | null, revision: number, action: string } } | null
  controls: { goBackHref: string, finishHref: string } | null
  paused: { resumeHref: string, people: PersonChanges[] } | null
  sheet: MoveSheet | null
}

const plural = (n: number, word: string, many = `${word}s`) => `${n} ${n === 1 ? word : many}`
const names = (list: string[]) => list.length <= 1 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list.at(-1)}`
const regexLiteral = (text: string) => text.replace(/[\^$\\.*+?()[\]{}|/]/g, '\\$&')

const stages: [AccessModelName[], string, string][] = [
  [['shadow'], 'Shadow', 'The old model decides. Differences are measured.'],
  [['trial', 'trial-paused'], 'Trial', 'The new model decides. Going back is one setting.'],
  [['final'], 'Finished', 'The old model can no longer be switched on.'],
]
const stageList = (model: AccessModelName) => html`<ol class="steps" aria-label="Stages of the move">${stages.map(([states, title, detail], i) => {
  const current = states.includes(model), done = stages.findIndex(([s]) => s.includes(model)) > i
  return html`<li class="step${current ? ' current' : done ? ' done' : ''}"${attrs({ 'aria-current': current ? 'step' : undefined })}><span class="mark" aria-hidden="true">${i + 1}</span><div><b>${title}${model === 'trial-paused' && current ? ' (paused)' : ''}</b><span>${model === 'trial-paused' && current ? 'Paused. The old model decides from its copy.' : detail}</span></div></li>`
})}</ol>`

export const peopleList = (people: PersonChanges[], verb: 'loses' | 'gets back' | null, label: string): RawHtml => html`<ul class="item-list divided" aria-label="${label}">${people.map(p => html`<li class="list-row"><div class="grow stack gap-0"><strong>${p.href ? html`<a href="${p.href}">${p.name}</a>` : p.name}</strong>${p.changes.map(c => html`<span class="supporting">${verb ? html`<span class="migration-${verb === 'gets back' ? 'gain' : 'loss'}">${verb}</span> ` : ''}${c}</span>`)}</div></li>`)}</ul>`

function counts(c: NonNullable<MigrationProps['review']>['counts']): RawHtml {
  const stat = (label: string, value: number, note: string) => html`<div class="card stat-card"><div class="card-body stack gap-1"><span class="label-text">${label}</span><p class="display-3">${value}</p><span class="supporting">${note}</span></div></div>`
  return html`<section aria-labelledby="migration-counts"><h2 class="sr-only" id="migration-counts">Differences</h2><div class="stat-grid">
    ${stat('Gains', c.gains, c.chosen ? `Not chosen by name. ${plural(c.chosen, 'gain')} chosen on the cards below.` : 'Nobody gains access unless you choose it by name.')}
    ${stat('Losses', c.lossPeople, `${plural(c.lossPeople, 'person loses', 'people lose')} something, in ${plural(c.losses, 'difference')}.`)}
    ${stat('Later only', c.later, 'Differences for people who join later, or after an unlock or a new instance.')}
  </div></section>`
}

function decisionCard(card: DecisionCard, action: string, csrf: string): RawHtml {
  const state = card.decision === null ? badge('Needs your decision', 'warning') : badge(card.decision === 'on' ? 'On for everyone' : 'Off for everyone', 'success')
  const id = `decision-${card.key}`
  const form = (choice: 'on' | 'off', children: HtmlPart, confirmation: Confirmation) => actionForm({ action, method: 'PUT', csrf, confirmation, successMessage: 'Decision saved.', children: html`${hid('tool', card.tool)}${hid('operation', card.operation)}${hid('choice', choice)}${children}` })
  const holders = card.holders.length ? `${names(card.holders)} can use it today.` : 'Nobody holds it today.'
  const gainers = card.wouldGain.length ? `${names(card.wouldGain)} would gain it.` : 'Nobody would gain it now.'
  return html`<section class="card migration-card" aria-labelledby="${id}-title"><div class="card-head"><div class="grow"><h2 id="${id}-title">${card.title}</h2><p class="supporting">${holders} The new model has no per-person permissions, so one answer applies to everyone with ${card.level} on the tool.</p></div>${state}</div>
    <div class="card-body stack gap-3">
      <div class="option${card.decision === 'off' ? ' chosen' : ''}"><div class="grow stack gap-1"><strong>Off for everyone</strong><span>${card.holders.length ? html`${names(card.holders)} <span class="migration-loss">${card.holders.length === 1 ? 'loses' : 'lose'}</span> it.` : 'Nobody loses anything.'} Nobody gains anything.</span>
        ${form('off', btn({ type: 'submit', label: card.decision === 'off' ? 'Loss accepted' : `Accept the loss for ${plural(card.holders.length, 'person', 'people')}`, variant: 'secondary', size: 'sm', disabled: card.decision === 'off' }),
          { title: `Turn ${card.title} off for everyone?`, action: 'Accept the loss', consequence: card.holders.length ? `${names(card.holders)} ${card.holders.length === 1 ? 'loses' : 'lose'} ${card.title} when the trial starts. Nobody gains anything.` : 'Nobody loses or gains anything.' })}</div></div>
      <div class="option${card.decision === 'on' ? ' chosen' : ''}"><div class="grow stack gap-1"><strong>On for everyone with ${card.level} on the tool</strong><span>${card.wouldGain.length ? html`${names(card.wouldGain)} <span class="migration-gain">${card.wouldGain.length === 1 ? 'gains' : 'gain'}</span> it.` : 'Nobody gains it now.'} Nobody loses anything. Everyone given ${card.level} later gets it too.</span>
        ${card.decision === 'on' ? btn({ type: 'button', label: 'Turned on', variant: 'secondary', size: 'sm', disabled: true }) : form('on', html`<div class="row wrap gap-2 end">${textInput({ label: `Type ${card.operation} to turn it on for everyone`, name: 'confirmName', id: `${id}-typed`, size: 'sm', controlClassName: 'mono', autoComplete: 'off', spellCheck: false, required: true, pattern: regexLiteral(card.operation), attrs: { title: `Type ${card.operation} exactly.` } })}${btn({ type: 'submit', label: 'Turn on for everyone', variant: 'secondary', size: 'sm' })}</div>`,
          { title: `Turn ${card.title} on for everyone?`, action: 'Turn on', consequence: `${gainers} Everyone given ${card.level} on the tool later gets it too.` })}</div></div>
    </div></section>`
}

function startCard(start: NonNullable<MigrationProps['start']>, report: NonNullable<MigrationProps['report']>, csrf: string): RawHtml {
  const reason = start.blockers.length ? html`<ul class="stack gap-1 migration-blockers" id="start-trial-reason">${start.blockers.map(b => html`<li>${b}</li>`)}</ul>` : html`<p class="supporting" id="start-trial-reason">Every card is decided and the backup directory is set.</p>`
  return panel({ title: 'Start the trial', description: html`You sign off report <code>${report.fingerprint.slice(0, 12)}</code>. A backup of the old records is written to the backup directory and checked. Then the old model's copy is written and checked, so going back straight away keeps every loss accepted above.`, children: html`<div class="stack gap-4">
    ${actionForm({ action: start.backup.action, method: 'PUT', csrf, confirmation: { title: 'Change the backup directory?', action: 'Save directory', consequence: 'The backups taken when the trial starts and when it finishes are written here.' }, successMessage: 'Backup directory saved.', children: html`<div class="stack gap-2">${revisionInput(start.backup.revision)}
      ${textInput({ label: 'Backup directory', name: 'directory', value: start.backup.directory, controlClassName: 'mono', autoComplete: 'off', spellCheck: false, required: true, maxLength: 4096, description: 'An absolute path to a writable mount outside the data volume. Keep the master key somewhere else.', attrs: start.backup.problem ? { 'aria-invalid': 'true' } : undefined })}
      ${start.backup.problem ? html`<p class="message" role="status">${start.backup.problem}</p>` : ''}
      <div class="row">${btn({ type: 'submit', label: 'Save directory', variant: 'secondary', size: 'sm' })}</div></div>` })}
    <div class="row wrap gap-3 center">${btn({ href: start.sheetHref, label: 'Sign off this report and start the trial', variant: 'primary', disabled: !start.allowed, id: 'start-trial', attrs: { 'aria-describedby': 'start-trial-reason' } })}${reason}</div>
  </div>` })
}

function moveSheet(s: MoveSheet, csrf: string): RawHtml {
  return sheetFrame({ name: s.name, open: true, closeHref: s.closeHref, returnFocusId: ({ 'start-trial': 'start-trial', 'go-back': 'go-back', resume: 'resume', finish: 'finish' } as const)[s.name], title: s.title, description: s.paragraphs[0] ?? '', children: actionForm({
    action: s.action, method: 'POST', csrf, confirmation: s.confirmation, successUrl: '/admin/access-migration', successMessage: s.confirmation.consequence,
    children: html`<div class="sheet-body stack gap-3"><p class="message" data-sheet-message="" role="alert" tabindex="-1"></p>${s.paragraphs.slice(1).map(p => html`<p>${p}</p>`)}
      ${s.facts.length ? html`<dl class="kv">${s.facts.map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>` : ''}
      ${s.blockers.length ? banner({ status: 'warning', role: 'status', title: 'This step cannot run yet', children: html`<ul class="stack gap-1">${s.blockers.map(b => html`<li>${b}</li>`)}</ul>` }) : ''}
      <h3>${s.peopleHeading}</h3>${s.people.length ? peopleList(s.people, s.name === 'resume' ? 'gets back' : 'loses', s.peopleHeading) : html`<p class="supporting">${s.empty}</p>`}
      ${hid('accessFingerprint', s.fingerprint)}</div>
      <div class="sheet-foot">${btn({ href: s.closeHref, label: s.cancel, variant: 'ghost', attrs: { 'data-sheet-close': '' } })}${btn({ type: 'submit', label: s.submit, variant: s.destructive ? 'destructive' : 'primary', disabled: !s.allowed })}</div>`,
  }) })
}

export function renderMigration(p: MigrationProps): RawHtml {
  const { review, start, controls, paused, report } = p
  return html`<div class="stack gap-4">
    ${stageList(p.accessModel)}
    ${p.restoreReviewOpen ? banner({ status: 'warning', role: 'status', title: 'A restore review is open', description: 'Only administrators are let in until every line of the restore review is resolved.', endContent: btn({ href: '/admin/access-restore', label: 'Open the restore review', variant: 'secondary', size: 'sm' }) }) : ''}
    ${review ? html`${counts(review.counts)}
      ${review.ssoNotice ? ssoRoleMappingNotice() : ''}
      ${review.cards.length ? review.cards.map(c => decisionCard(c, review.decisionAction, p.csrf)) : ''}
      ${panel({ title: review.losses.length ? `${plural(review.losses.length, 'person loses', 'people lose')} something` : 'Nobody loses anything', description: 'What each person loses when the trial starts. Starting the trial accepts these losses. Where today\'s access cannot be kept exactly, the lower answer is chosen.', children: review.losses.length ? peopleList(review.losses, 'loses', 'Losses') : undefined })}
      ${panel({ title: review.generated.roles ? `${plural(review.generated.roles, 'generated role')} for ${plural(review.generated.people, 'person', 'people')}` : 'No generated roles', description: review.generated.roles ? 'These people hold several roles or per-person access today. Each group gets one generated role with exactly today\'s access. They stay on Needs review until you move the people to a role you want to keep.' : 'Every person keeps one of today\'s roles.', link: { href: p.needsReview.href, label: 'Open Needs review' } })}` : ''}
    ${report ? panel({ title: 'Comparison report', description: html`Every person's old and new answer on every instance and host. Fingerprint <code>${report.fingerprint.slice(0, 12)}</code>.`, actions: html`<div class="row wrap gap-2">${btn({ href: report.csv, label: 'Export CSV', variant: 'secondary', size: 'sm', icon: 'download' })}${btn({ href: report.json, label: 'Export JSON', variant: 'ghost', size: 'sm' })}</div>` }) : ''}
    ${start && report ? startCard(start, report, p.csrf) : ''}
    ${controls ? panel({ title: 'The trial is running', description: 'The new model decides every call and every edit works. Going back is one setting and never gives anyone more than they have at that moment.', actions: html`<div class="row wrap gap-2">${btn({ href: controls.goBackHref, label: 'Go back', variant: 'secondary', id: 'go-back' })}${btn({ href: controls.finishHref, label: 'Finish', variant: 'primary', id: 'finish' })}</div>` }) : ''}
    ${paused ? panel({ title: 'The old model is deciding again', description: `You went back. Nobody gained access. The old model decides from its copy of the new records, and sign-ins, invitations and edits still use the new model. ${paused.people.length ? `${plural(paused.people.length, 'person has', 'people have')} less than their role gives until you resume.` : 'Nobody has less than their role gives.'}`, actions: btn({ href: paused.resumeHref, label: 'Resume the trial', variant: 'primary', id: 'resume' }), children: paused.people.length ? peopleList(paused.people, 'loses', 'People with less than their role gives') : undefined }) : ''}
    ${p.accessModel === 'final' ? banner({ status: 'success', role: 'status', title: 'The move is finished', description: 'The new model is the only one. The old model cannot be switched on again with a setting.' }) : ''}
    ${p.needsReview.count && !review ? panel({ title: `${plural(p.needsReview.count, 'item')} on Needs review`, description: 'Generated roles stay until their people are moved to a role you want to keep.', link: { href: p.needsReview.href, label: 'Open Needs review' } }) : ''}
    ${p.sheet ? moveSheet(p.sheet, p.csrf) : ''}
  </div>`
}

export interface GeneratedRoleView { id: string, name: string, href: string, sources: { name: string, href: string }[], people: { name: string, href: string }[], invitations: number, moveHref: string | null }
export interface NeedsReviewProps {
  csrf: string, moveUnavailable: string | null, generated: GeneratedRoleView[], losses: PersonChanges[], migrationHref: string
  move: {
    closeHref: string, role: { id: string, name: string }, options: { id: string, name: string }[], selected: string | null, formAction: string, stale: boolean
    preview: { action: string, revision: number, add: string[], fingerprint: string, people: PersonChanges[], peopleAffected: number } | null
  } | null
}

function moveRoleSheet(m: NonNullable<NeedsReviewProps['move']>, csrf: string): RawHtml {
  const chooser = html`<form method="get" action="${m.formAction}" class="stack gap-2">${hid('sheet', 'move')}${hid('role', m.role.id)}<div class="field"><label for="move-target">Move to</label><select id="move-target" name="to" class="input" required>${m.options.map(o => html`<option value="${o.id}"${attrs({ selected: o.id === m.selected || undefined })}>${o.name}</option>`)}</select></div><div class="row">${btn({ type: 'submit', label: 'Preview the move', variant: 'secondary', size: 'sm' })}</div></form>`
  const target = m.options.find(o => o.id === m.selected)
  return sheetFrame({ name: 'move', open: true, query: ['sheet', 'role', 'to', 'stale'], returnFocusId: `move-${m.role.id}`, closeHref: m.closeHref, title: `Move the people on ${m.role.name}?`, description: 'Choose an existing role. The preview lists what each person gains and loses before you confirm.', children: html`<div class="sheet-body stack gap-3">${chooser}
    ${m.stale ? banner({ status: 'warning', role: 'alert', title: 'What this change does changed since your preview. Nothing was saved.', description: 'Review the new effect below, then move the people again.' }) : ''}
    ${m.preview && target ? actionForm({ action: m.preview.action, method: 'PUT', csrf, previewedOnPage: true, staleUrl: `${m.formAction}?${new URLSearchParams({ sheet: 'move', role: m.role.id, to: target.id, stale: '1' })}`, successMessage: `People moved to ${target.name}.`, confirmation: { title: `Move ${plural(m.preview.add.length, 'person', 'people')} to ${target.name}?`, action: 'Move people', consequence: `${plural(m.preview.peopleAffected, 'person', 'people')} change access. Each person's access applies on their next call.` }, children: html`<div class="stack gap-3"><p class="message" data-sheet-message="" role="alert" tabindex="-1"></p>
      <h3>What changes</h3>${m.preview.people.length ? peopleList(m.preview.people, null, 'What changes') : html`<p class="supporting">Nobody's access changes. The generated role is left without people.</p>`}
      ${revisionInput(m.preview.revision)}${hid('add', JSON.stringify(m.preview.add), 'json')}${hid('remove', '[]', 'json')}${hid('accessFingerprint', m.preview.fingerprint)}
      <div class="sheet-foot">${sheetCancel(m.closeHref)}${btn({ type: 'submit', label: 'Move people', variant: 'primary' })}</div></div>` }) : ''}</div>` })
}

export function renderNeedsReview(p: NeedsReviewProps): RawHtml {
  return html`<div class="stack gap-4">
    ${p.moveUnavailable ? banner({ status: 'info', role: 'status', title: 'Moving people starts with the trial', description: p.moveUnavailable }) : ''}
    ${!p.generated.length && !p.losses.length ? emptyCard({ title: 'Nothing needs review', description: 'There are no generated roles with people and no unresolved losses.', actions: btn({ href: p.migrationHref, label: 'Open the migration page', variant: 'secondary' }) }) : ''}
    ${p.generated.map(g => html`<section class="card" aria-labelledby="generated-${g.id}"><div class="card-head"><div class="grow"><h2 id="generated-${g.id}"><a href="${g.href}">${g.name}</a></h2><p class="supporting">Built from ${g.sources.length ? g.sources.map((s, i) => html`${i ? ', ' : ''}<a href="${s.href}">${s.name}</a>`) : 'no role'}. It does not follow changes to those roles.${g.invitations ? ` ${plural(g.invitations, 'open invitation')} ${g.invitations === 1 ? 'points' : 'point'} at it.` : ''}</p></div>
      ${g.moveHref ? btn({ href: g.moveHref, label: 'Move these people to an existing role', variant: 'secondary', size: 'sm', id: `move-${g.id}` }) : btn({ label: 'Move these people to an existing role', variant: 'secondary', size: 'sm', disabled: true, attrs: { 'aria-describedby': 'move-unavailable' } })}</div>
      <div class="card-body">${g.people.length ? html`<ul class="item-list divided" aria-label="People on ${g.name}">${g.people.map(u => html`<li class="list-row"><a href="${u.href}">${u.name}</a></li>`)}</ul>` : html`<p class="supporting">No people, only invitations.</p>`}</div></section>`)}
    ${p.losses.length ? panel({ title: `Unresolved losses for ${plural(p.losses.length, 'person', 'people')}`, description: 'Starting the trial accepts these losses. They are listed here until then.', link: { href: p.migrationHref, label: 'Open the migration page' }, children: peopleList(p.losses, 'loses', 'Unresolved losses') }) : ''}
    ${p.moveUnavailable ? html`<p class="sr-only" id="move-unavailable">${p.moveUnavailable}</p>` : ''}
    ${p.move ? moveRoleSheet(p.move, p.csrf) : ''}
  </div>`
}

export interface RestoreLineView { key: string, title: string, detail: string, reduction: string | null, confirmName: string, accept: 'accept' | 'confirm', members: string[] }
export interface RestoreReviewProps { csrf: string, action: string, closeAction: string, open: boolean, mode: 'export' | 'no-export' | null, lines: RestoreLineView[] }

export function renderRestoreReview(p: RestoreReviewProps): RawHtml {
  if (!p.open) return emptyCard({ title: 'No restore review is open', description: 'After a backup is restored, this page lists what the restore gives beyond the export of the replaced store. Everyone is let in again.', actions: btn({ href: '/admin', label: 'Open the overview', variant: 'secondary' }) })
  if (!p.lines.length) return html`<div class="stack gap-4">
    ${banner({ status: 'warning', role: 'status', title: 'Nothing is left to resolve. Only administrators are let in until you close the review.', description: 'The restore gives nothing beyond the replaced store. Closing the review lets everyone in again.' })}
    ${actionForm({ action: p.closeAction, method: 'POST', csrf: p.csrf, successMessage: 'Restore review closed.', successUrl: '/admin/access-restore', confirmation: { title: 'Close the restore review?', action: 'Close the review', consequence: 'Everyone is let in again. This changes no access.' }, children: btn({ type: 'submit', label: 'Close the review', variant: 'primary' }) })}
  </div>`
  return html`<div class="stack gap-4">
    ${banner({ status: 'warning', role: 'status', title: `${plural(p.lines.length, 'line')} left. Only administrators are let in.`, description: p.mode === 'export' ? 'Each line is something the restore gives beyond the export of the replaced store. Apply the offered reduction, or accept it by typing its name. Everyone is let in again when the last line is resolved.' : 'The replaced store could not be read, so every open invitation was revoked. Confirm the people on each role by typing its name.' })}
    ${tbl('Restore review', ['What the restore gives', { label: 'Resolve', cls: 'end' }], p.lines.map((l, i) => html`<tr><td data-label="What the restore gives"><div class="stack gap-0"><strong>${l.title}</strong><span class="supporting">${l.detail}</span>${l.members.length ? html`<span class="supporting">People: ${names(l.members)}</span>` : ''}</div></td>
      <td data-label="Resolve" class="end"><div class="stack gap-2">
        ${l.reduction ? actionForm({ action: p.action, method: 'POST', csrf: p.csrf, successMessage: 'Reduction applied.', confirmation: { title: `${l.reduction}?`, action: l.reduction, consequence: `${l.title}. ${l.detail} This only takes access away.` }, children: html`${hid('line', l.key)}${hid('action', 'reduce')}${btn({ type: 'submit', label: l.reduction, variant: 'secondary', size: 'sm' })}` }) : ''}
        ${actionForm({ action: p.action, method: 'POST', csrf: p.csrf, successMessage: l.accept === 'accept' ? 'Line accepted.' : 'Role confirmed.', confirmation: { title: l.accept === 'accept' ? `Accept ${l.title}?` : `Confirm the people on ${l.confirmName}?`, action: l.accept === 'accept' ? 'Accept' : 'Confirm', consequence: l.accept === 'accept' ? 'The restored access stays as it is.' : 'These people keep this role.' }, children: html`<div class="row wrap gap-2 end">${hid('line', l.key)}${hid('action', l.accept)}${textInput({ label: `Type ${l.confirmName} to ${l.accept} it`, name: 'confirmName', id: `restore-line-${i}`, size: 'sm', autoComplete: 'off', spellCheck: false, required: true, pattern: regexLiteral(l.confirmName), maxLength: 512 })}${btn({ type: 'submit', label: l.accept === 'accept' ? 'Accept by name' : 'Confirm by name', variant: 'ghost', size: 'sm' })}</div>` })}
      </div></td></tr>`))}
  </div>`
}
