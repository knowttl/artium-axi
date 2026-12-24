import { attrs, html, type RawHtml } from './html.js'
import { actionForm, banner, btn, emptyCard, hid, revisionInput, sheetCancel, sheetFrame, tbl, textInput } from './ui.js'

// The screens the role model keeps from the move (proposal sections 7.1 and 7.3): Needs review and the restore review.

/** One person and what a change does to them, as short phrases such as "read on Vectra lab". */
export interface PersonChanges { name: string, href: string | null, changes: string[] }

const plural = (n: number, word: string, many = `${word}s`) => `${n} ${n === 1 ? word : many}`
const names = (list: string[]) => list.length <= 1 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list.at(-1)}`
const regexLiteral = (text: string) => text.replace(/[\^$\\.*+?()[\]{}|/]/g, '\\$&')

export const peopleList = (people: PersonChanges[], verb: 'loses' | 'gets back' | null, label: string): RawHtml => html`<ul class="item-list divided" aria-label="${label}">${people.map(p => html`<li class="list-row"><div class="grow stack gap-0"><strong>${p.href ? html`<a href="${p.href}">${p.name}</a>` : p.name}</strong>${p.changes.map(c => html`<span class="supporting">${verb ? html`<span class="migration-${verb === 'gets back' ? 'gain' : 'loss'}">${verb}</span> ` : ''}${c}</span>`)}</div></li>`)}</ul>`

export interface GeneratedRoleView { id: string, name: string, href: string, sources: { name: string, href: string }[], people: { name: string, href: string }[], invitations: number, moveHref: string | null }
export interface NeedsReviewProps {
  csrf: string, generated: GeneratedRoleView[]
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
    ${!p.generated.length ? emptyCard({ title: 'Nothing needs review', description: 'There are no generated roles with people or open invitations.', actions: btn({ href: '/admin/roles', label: 'Open roles', variant: 'secondary' }) }) : ''}
    ${p.generated.map(g => html`<section class="card" aria-labelledby="generated-${g.id}"><div class="card-head"><div class="grow"><h2 id="generated-${g.id}"><a href="${g.href}">${g.name}</a></h2><p class="supporting">Built from ${g.sources.length ? g.sources.map((s, i) => html`${i ? ', ' : ''}<a href="${s.href}">${s.name}</a>`) : 'no role'}. It does not follow changes to those roles.${g.invitations ? ` ${plural(g.invitations, 'open invitation')} ${g.invitations === 1 ? 'points' : 'point'} at it.` : ''}</p></div>
      ${g.moveHref ? btn({ href: g.moveHref, label: 'Move these people to an existing role', variant: 'secondary', size: 'sm', id: `move-${g.id}` }) : ''}</div>
      <div class="card-body">${g.people.length ? html`<ul class="item-list divided" aria-label="People on ${g.name}">${g.people.map(u => html`<li class="list-row"><a href="${u.href}">${u.name}</a></li>`)}</ul>` : html`<p class="supporting">No people, only invitations.</p>`}</div></section>`)}
    ${p.move ? moveRoleSheet(p.move, p.csrf) : ''}
  </div>`
}

/** A `key` can hold NUL characters, which HTML replaces, so the forms carry it as JSON. `advice` shows in the line only, never in a confirmation. `reductionCloses` is whether the reduction resolves every line left. */
export interface RestoreLineView { key: string, title: string, detail: string, advice?: string, reduction: string | null, reductionCloses: boolean, confirmName: string, accept: 'accept' | 'confirm', members: string[], changes?: string[] }
export interface RestoreReviewProps { csrf: string, action: string, closeAction: string, open: boolean, mode: 'export' | 'no-export' | null, lines: RestoreLineView[] }

const closesReview = 'No line is left after this, so the review closes and people who are not administrators are let in again.'

export function renderRestoreReview(p: RestoreReviewProps): RawHtml {
  if (!p.open) return emptyCard({ title: 'No restore review is open', description: 'After a backup is restored, this page lists what the restore gives beyond the export of the replaced store. Everyone is let in again.', actions: btn({ href: '/admin', label: 'Open the overview', variant: 'secondary' }) })
  if (!p.lines.length) return html`<div class="stack gap-4">
    ${banner({ status: 'warning', role: 'status', title: 'Nothing is left to resolve. Only administrators are let in until you close the review.', description: 'The restore gives nothing beyond the replaced store. Closing the review lets everyone in again.' })}
    ${actionForm({ action: p.closeAction, method: 'POST', csrf: p.csrf, successMessage: 'Restore review closed.', successUrl: '/admin/access-restore', confirmation: { title: 'Close the restore review?', action: 'Close the review', consequence: 'Everyone is let in again. This changes no access.' }, children: btn({ type: 'submit', label: 'Close the review', variant: 'primary' }) })}
  </div>`
  return html`<div class="stack gap-4">
    ${banner({ status: 'warning', role: 'status', title: `${plural(p.lines.length, 'line')} left. Only administrators are let in.`, description: p.mode === 'export' ? 'Each line is something the restore gives beyond the export of the replaced store, or a tool whose limits differ from it or are not recorded in it. Apply the offered reduction, or accept it by typing its name. Everyone is let in again when the last line is resolved.' : 'The replaced store could not be read, so every open invitation was revoked. Confirm the people on each role by typing its name.' })}
    ${tbl('Restore review', ['What the restore gives', { label: 'Resolve', cls: 'end' }], p.lines.map((l, i) => html`<tr><td data-label="What the restore gives"><div class="stack gap-0"><strong>${l.title}</strong><span class="supporting">${l.detail}${l.advice ? ` ${l.advice}` : ''}</span>${(l.changes ?? []).map(c => html`<span class="supporting">${c}</span>`)}${l.members.length ? html`<span class="supporting">People: ${names(l.members)}</span>` : ''}</div></td>
      <td data-label="Resolve" class="end"><div class="stack gap-2">
        ${l.reduction ? actionForm({ action: p.action, method: 'POST', csrf: p.csrf, successMessage: 'Reduction applied.', confirmation: { title: `${l.reduction}?`, action: l.reduction, consequence: l.reductionCloses ? `This takes access away. ${l.title}. ${l.detail} ${closesReview}` : `This only takes access away. ${l.title}. ${l.detail}` }, children: html`${hid('line', JSON.stringify(l.key), 'json')}${hid('action', 'reduce')}${btn({ type: 'submit', label: l.reduction, variant: 'secondary', size: 'sm' })}` }) : ''}
        ${actionForm({ action: p.action, method: 'POST', csrf: p.csrf, successMessage: l.accept === 'accept' ? 'Line accepted.' : 'Role confirmed.', confirmation: { title: l.accept === 'accept' ? `Accept ${l.title}?` : `Confirm the people on ${l.confirmName}?`, action: l.accept === 'accept' ? 'Accept' : 'Confirm', consequence: `${l.accept === 'accept' ? 'The restored access stays as it is.' : 'These people keep this role.'}${p.lines.length === 1 ? ` ${closesReview}` : ''}` }, children: html`<div class="row wrap gap-2 end">${hid('line', JSON.stringify(l.key), 'json')}${hid('action', l.accept)}${textInput({ label: `Type ${l.confirmName} to ${l.accept} it`, name: 'confirmName', id: `restore-line-${i}`, size: 'sm', autoComplete: 'off', spellCheck: false, required: true, pattern: regexLiteral(l.confirmName), maxLength: 512 })}${btn({ type: 'submit', label: l.accept === 'accept' ? 'Accept by name' : 'Confirm by name', variant: 'ghost', size: 'sm' })}</div>` })}
      </div></td></tr>`))}
  </div>`
}
