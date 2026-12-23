import { attrs, html, type HtmlPart, type RawHtml } from './html.js'
import { actionForm, banner, btn, copyField, emptyState, fieldWrap, formMessage, hid, icon, panel, revisionInput, sheetCancel, sheetFrame, statusBadge, tbl, textInput, type Status } from './ui.js'

// What a person can use and why (proposal sections 2.2, 2.5 and 7.3). The server works out every word. These only lay them out.

/** One target the person can use, or an admin can see. `rawApi` is null for a tool with no Raw API. `roleGives` is set where less is enforced than the role gives. */
export interface AccessRow {
  toolId: string, tool: string, mark: string, target: string, ssh: boolean, level: Status, sudo: string | null, rawApi: string | null
  why: string, limited: boolean, roleGives: string | null, cli: string
}
export type AccessModelName = 'shadow' | 'trial' | 'trial-paused' | 'final'

export interface RoleCardProps {
  role: { name: string, description: string, href: string } | null, ssoRule: string | null
  change: { href: string, label: string } | null, unavailable: string | null
}
export function renderRoleCard({ role, ssoRule, change, unavailable }: RoleCardProps): RawHtml {
  return panel({
    title: 'Role', description: 'One role sets everything this person can use.',
    actions: change ? btn({ href: change.href, label: change.label, variant: 'primary', size: 'sm', attrs: { 'data-sheet': 'sheet-change-role', id: 'change-role-opener' } })
      : btn({ type: 'button', label: role ? 'Change role' : 'Assign a role', variant: 'primary', size: 'sm', disabled: true, attrs: { 'aria-describedby': 'change-role-unavailable' } }),
    children: html`<div class="stack gap-3">
      ${role ? html`<div class="row center gap-2"><span class="tool-ico" aria-hidden="true">${icon('shield')}</span><div class="stack gap-0"><a class="label-text" href="${role.href}">${role.name}</a>${role.description ? html`<span class="supporting">${role.description}</span>` : ''}</div></div>`
        : banner({ status: 'warning', title: 'No role', description: 'This person can sign in but cannot use any tool.' })}
      ${unavailable ? html`<p class="supporting" id="change-role-unavailable">${unavailable}${ssoRule ? html` Rule <code>${ssoRule}</code>.` : ''}</p>` : ''}
    </div>`,
  })
}

export interface AccessTableProps {
  title: string, description: string, rows: AccessRow[], withDenied: boolean, deniedHref: string, emptyText: string, note: string | null
}
export function renderAccessTable({ title, description, rows, withDenied, deniedHref, emptyText, note }: AccessTableProps): RawHtml {
  const toggle = btn({ href: deniedHref, label: withDenied ? 'Hide denied instances' : 'Show denied instances', variant: 'ghost', size: 'sm' })
  return html`<section class="card card-flush" aria-labelledby="effective-access-title"><div class="card-head"><div class="grow"><h2 id="effective-access-title">${title}</h2><p class="supporting">${description}</p></div>${toggle}</div>
    ${note ? html`<div class="card-body">${banner({ status: 'warning', role: 'status', title: note })}</div>` : ''}
    ${rows.length ? tbl(title, ['Tool', 'Instance or host', 'Access', 'Raw API', 'Why'], rows.map(r => html`<tr${attrs({ 'data-access-row': `${r.toolId}/${r.target}` })}>
      <th scope="row"><div class="row center gap-2"><span class="tool-ico" aria-hidden="true">${r.mark}</span><span class="label-text">${r.tool}</span></div></th>
      <td><code>${r.target}</code></td>
      <td><div class="stack gap-1"><span>${statusBadge(r.level)}</span>${r.sudo ? html`<span class="supporting">${r.sudo}</span>` : ''}${r.roleGives ? html`<span class="supporting">${r.roleGives}</span>` : ''}</div></td>
      <td>${r.rawApi ?? html`<span class="supporting">Not offered</span>`}</td>
      <td><span class="supporting">${r.limited ? html`${icon('lock')} ` : ''}${r.why}</span></td>
    </tr>`)) : html`<div class="card-body">${emptyState({ title: 'No tool access', headingLevel: 3, description: emptyText })}</div>`}
    <div class="card-foot"><span class="supporting">${withDenied ? 'Denied instances are shown to you only. This person cannot see them.' : 'Instances not listed are hidden from this person.'}</span></div>
  </section>`
}

export interface ChangeRoleProps {
  open: boolean, closeHref: string, pageHref: string, personName: string
  roles: { id: string, name: string, detail: string, current: boolean }[], chosen: string | null, current: string | null
  preview: { lines: string[], peopleAffected: number } | null, stale: boolean, error: string | null
  save: { action: string, csrf: string, revision: number }, ready: { roleId: string | null, roleName: string, fingerprint: string, consequence: string, title: `${string}?` } | null
}
export function renderChangeRoleSheet(p: ChangeRoleProps): RawHtml {
  const option = (value: string, name: string, detail: string, current: boolean) => html`<label class="check"><input type="radio" name="role" value="${value}"${attrs({ checked: p.chosen === value || undefined })} /><span><strong>${name}${current ? ' (current)' : ''}</strong><span>${detail}</span></span></label>`
  const firstName = p.personName.split(' ')[0]
  return sheetFrame({
    name: 'change-role', open: p.open, query: ['sheet', 'role', 'stale'], returnFocusId: 'change-role-opener', closeHref: p.closeHref,
    title: `${p.current ? 'Change role' : 'Assign a role'} for ${p.personName}`, description: 'One role per person. The new role replaces the current one.',
    children: html`<div class="sheet-body stack gap-4">
      ${p.stale ? banner({ status: 'warning', role: 'alert', title: 'What this change does changed since your preview. Nothing was saved.', description: 'Review the new effect below, then save again.' }) : ''}
      ${p.error ? banner({ status: 'error', role: 'alert', title: p.error }) : ''}
      <form method="get" action="${p.pageHref}" class="stack gap-3"${attrs({ 'data-preview-match': p.ready ? p.chosen ?? 'none' : undefined })}>${hid('sheet', 'change-role')}
        <fieldset class="options"><legend>Role</legend>${p.roles.map(r => option(r.id, r.name, r.detail, r.current))}${option('none', 'No role', 'Can sign in but cannot use any tool.', p.current === null)}</fieldset>
        <div>${btn({ type: 'submit', label: 'Show what changes', variant: 'secondary', size: 'sm', attrs: { 'data-preview-again': 'Show what changes again' } })}</div>
      </form>
      <section class="stack gap-2" aria-labelledby="change-role-preview" role="status"><h3 id="change-role-preview">What changes for ${firstName}</h3>
        ${!p.preview ? html`<p class="supporting">Pick a different role and choose Show what changes.</p>`
          : p.preview.lines.length ? html`<ul class="stack gap-1">${p.preview.lines.map(l => html`<li>${l}</li>`)}</ul>` : html`<p class="supporting">No change in what they can use.</p>`}
        ${p.preview ? html`<p class="supporting">It applies on their next call, including calls with existing sessions and tokens.</p>` : ''}
      </section>
    </div>
    ${actionForm({ action: p.save.action, method: 'PUT', csrf: p.save.csrf, previewedOnPage: true, className: 'sheet-actions', successMessage: 'Role changed.', successUrl: p.closeHref,
      confirmation: { title: p.ready?.title ?? 'Change role?', action: 'Change role', consequence: p.ready?.consequence ?? '' },
      attributes: p.ready ? { 'data-stale-url': `${p.pageHref}?sheet=change-role&role=${encodeURIComponent(p.chosen ?? 'none')}&stale=1` } : undefined,
      children: html`${revisionInput(p.save.revision)}${p.ready ? html`${hid('roleId', JSON.stringify(p.ready.roleId), 'json')}${hid('accessFingerprint', p.ready.fingerprint)}` : ''}
        <div class="sheet-foot">${formMessage()}${sheetCancel(p.closeHref)}${btn({ type: 'submit', label: p.ready ? `Save role: ${p.ready.roleName}` : 'Save role', variant: 'primary', disabled: !p.ready, attrs: { 'data-preview-save': p.ready ? '' : undefined } })}</div>` })}`,
  })
}

export interface CheckAnswerProps {
  title: string, tone: 'success' | 'error' | 'info' | 'warning', decided: string | null, detail: string, next: string | null, sentence: string
  safetyLimits: string | null, routes: string[], roleGives: string | null
}
export interface CheckCallProps {
  action: string, csrf: string, answeredBy: string
  targets: { label: string, options: { value: string, label: string }[] }[], kinds: { label: string, options: { value: string, label: string }[] }[]
  values: { target: string, call: string, command: string, method: string, path: string }, answer: CheckAnswerProps | null, error: string | null
}
const select = (id: string, name: string, groups: CheckCallProps['targets'], value: string) => html`<select class="select" id="${id}" name="${name}">${groups.map(g => html`<optgroup label="${g.label}">${g.options.map(o => html`<option value="${o.value}"${attrs({ selected: o.value === value || undefined })}>${o.label}</option>`)}</optgroup>`)}</select>`
export function renderCheckCall({ action, csrf, answeredBy, targets, kinds, values, answer, error }: CheckCallProps): RawHtml {
  const methods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']
  return panel({
    title: 'Check a call', description: 'Ask the server what would happen. Nothing is run.',
    children: targets.length ? html`<form method="post" action="${action}" class="stack gap-3" id="check-a-call">${hid('_csrf', csrf)}
      ${fieldWrap({ label: 'Tool and instance', inputId: 'check-target', children: select('check-target', 'target', targets, values.target) })}
      ${fieldWrap({ label: 'Kind of call or exact request', inputId: 'check-call', description: 'For an exact command or raw request, fill in the fields below.', children: select('check-call', 'call', kinds, values.call) })}
      ${textInput({ label: 'Exact command', name: 'command', id: 'check-command', value: values.command, description: 'The arguments after the tool name, for example: host list. It is classified, never run.', controlClassName: 'mono', autoComplete: 'off', spellCheck: false, maxLength: 4096 })}
      <div class="row wrap gap-2 end">${fieldWrap({ label: 'Raw method', inputId: 'check-method', children: html`<select class="select" id="check-method" name="method">${methods.map(m => html`<option${attrs({ selected: m === values.method || undefined })}>${m}</option>`)}</select>` })}
        <div class="grow">${textInput({ label: 'Raw path', name: 'path', id: 'check-path', value: values.path, controlClassName: 'mono', autoComplete: 'off', spellCheck: false, maxLength: 4096 })}</div></div>
      <div class="row between center wrap gap-2"><span class="supporting">${answeredBy}</span>${btn({ type: 'submit', label: 'Check', variant: 'secondary', size: 'sm' })}</div>
    </form>
    ${error ? banner({ status: 'error', role: 'alert', title: error }) : ''}${answer ? renderCheckAnswer(answer) : ''}` : html`<p class="supporting">No tool has an instance or host yet.</p>`,
  })
}
function renderCheckAnswer(a: CheckAnswerProps): RawHtml {
  const extra: HtmlPart = html`${a.decided ? html`<p><strong>What decided:</strong> ${a.decided}</p>` : ''}${a.next ? html`<p>${a.next}</p>` : ''}
    ${a.routes.length ? html`<ul>${a.routes.map(r => html`<li><code>${r}</code></li>`)}</ul>` : ''}${a.roleGives ? html`<p>${a.roleGives}</p>` : ''}
    ${a.safetyLimits ? html`<p><a href="${a.safetyLimits}">Open the tool's Safety limits</a></p>` : ''}`
  return html`<div class="stack gap-2" id="check-answer" tabindex="-1">${banner({ status: a.tone, role: 'status', title: a.title, description: a.detail, children: extra })}${copyField('The answer as one sentence', a.sentence)}</div>`
}

/** The access parts of an active person's page. In shadow there is no Role card or change sheet, because the old model decides and the role routes are refused. */
export interface PersonAccessProps { model: AccessModelName, roleCard: RoleCardProps | null, table: AccessTableProps, changeRole: ChangeRoleProps | null, check: CheckCallProps }

export interface YourAccessProps { roleName: string | null, rows: AccessRow[], note: string | null }
export function renderYourAccess({ roleName, rows, note }: YourAccessProps): RawHtml {
  return html`<section class="card card-flush" aria-labelledby="your-access-title"><div class="card-head"><div class="grow"><h2 id="your-access-title">Your access</h2><p class="supporting">${roleName ? `From your role, ${roleName}.` : 'From your role.'} Ask an administrator if you need something else.</p></div></div>
    ${note ? html`<div class="card-body">${banner({ status: 'info', role: 'status', title: note })}</div>` : ''}
    ${rows.length ? tbl('Your access', ['Tool', 'Instance or host', 'You can', 'Raw API', 'Use it with'], rows.map(r => html`<tr>
      <th scope="row"><div class="row center gap-2"><span class="tool-ico" aria-hidden="true">${r.mark}</span><span class="label-text">${r.tool}</span></div></th>
      <td><code>${r.target}</code></td>
      <td><div class="stack gap-1"><span>${statusBadge(r.level)}</span>${r.sudo ? html`<span class="supporting">${r.sudo}</span>` : ''}${r.limited && r.why ? html`<span class="supporting">${icon('lock')} ${r.why}</span>` : ''}${r.roleGives ? html`<span class="supporting">${r.roleGives}</span>` : ''}</div></td>
      <td>${r.rawApi ?? html`<span class="supporting">Not offered</span>`}</td>
      <td><code>${r.cli}</code></td>
    </tr>`)) : html`<div class="card-body">${emptyState({ title: 'You do not have access to any tool yet', headingLevel: 3, description: 'An administrator needs to give you a role.' })}</div>`}
  </section>`
}
