import { attrs, html, raw, type HtmlPart, type RawHtml } from './html.js'
import { levelWords, type AccessNames, type Level, type RoleAccess, type RoleAccessChange } from './role-access-changes.js'
import { badge, banner, btn, emptyCard, emptyState, formMessage, icon, moreMenu, actionForm, revisionInput, pagerFooter, sheet, sheetFrame, sheetTriggerAttrs, ssoRoleMappingNotice, statusBadge, tabsNav, tbl, textInput, timeEl, type Status, type TabLink } from './ui.js'

// The role page of the role access model (proposal section 2.2): Access, People, SSO rules and History.
// In shadow the same screens are a read-only preview labelled "After the move" (section 7.3), because the old model still decides.

export interface RoleEditorInstance { id: string, name: string, description: string, level: Level, locked: boolean, off: boolean }
export interface RoleEditorHost { id: string, endpoint: string, granted: boolean, sudo: boolean, sudoAccount: boolean, locked: boolean, off: boolean }
export interface RoleEditorTool {
  tool: string, product: string, mark: string, enabled: boolean, laterLevel: Level, href: string
  rawApi: { offered: boolean, checked: boolean, disabledReason: string | null }
  instances: RoleEditorInstance[], hosts: RoleEditorHost[] | null, hasAccess: boolean, limited: boolean, writeNote: string | null
}
export interface RoleEditorPerson { id: string, href: string, name: string, initials: string, username: string, sso: boolean, state: Status }
export interface RoleEditorCandidate { id: string, name: string, initials: string, username: string, role: string | null, sso: boolean }
export interface RoleEditorVersion { revision: number, actor: string, at: string, changes: RoleAccessChange[], current: boolean, restoreHref: string | null }
export type RoleEditorTab = 'access' | 'people' | 'sso' | 'history'

export interface RoleEditorProps {
  live: boolean, accessModel: 'shadow' | 'trial' | 'trial-paused' | 'final'
  role: { id: string, name: string, revision: number }, page: string, api: string, csrf: string
  confirm: { access: string, members: string } | null, names: AccessNames, tab: RoleEditorTab, tabs: TabLink[], generated: { name: string, href: string }[]
  access: { baseline: RoleAccess, tools: RoleEditorTool[], q: string, show: 'with-access' | 'all', limitedOnly: boolean, restore: { revision: number, access: RoleAccess } | null, memberCount: number } | null
  people: { q: string, rows: RoleEditorPerson[], summary: string, previous: string | null, next: string | null, filtered: boolean, add: { open: boolean, closeHref: string, q: string, candidates: RoleEditorCandidate[], more: boolean } } | null
  history: { versions: RoleEditorVersion[], older: string | null, newer: string | null } | null
  rename: { open: boolean, closeHref: string }, deleteBlocked: string | null
}

const levelsOf = (tool: RoleEditorTool): Level[] => tool.hosts ? ['none', 'write'] : ['none', 'read', 'write']
const radios = (name: string, levels: Level[], checked: Level | null, extra?: Record<string, string>) => html`<span class="seg level-seg">${levels.map(l => html`<label><input type="radio" name="${name}" value="${l}"${attrs({ checked: l === checked || undefined, ...extra })} /><span>${levelWords[l]}</span></label>`)}</span>`
/** A radio group named for its target. Until the page is interactive, and in the preview, it reads as the level's word. */
function levelControl(live: boolean, name: string, label: string, levels: Level[], level: Level | null, o?: { untracked?: boolean, text?: string }) {
  const text = html`<span class="level-text">${o?.text ?? (level ? levelWords[level] : 'Per instance')}</span>`
  if (!live) return html`<div class="level" role="group" aria-label="${label}">${text}</div>`
  return html`<fieldset class="level"><legend class="sr-only">${label}</legend>${text}${radios(name, levels, level, o?.untracked ? { 'data-untracked': '' } : undefined)}</fieldset>`
}

function toolSummary(t: RoleEditorTool): string {
  const parts: string[] = []
  if (t.hosts) { const on = t.hosts.filter(h => h.granted).length; if (on) parts.push(`Read/write on ${on}`); if (t.hosts.length - on) parts.push(`No access on ${t.hosts.length - on}`) }
  else for (const l of ['write', 'read', 'none'] as const) { const n = t.instances.filter(i => i.level === l).length; if (n) parts.push(`${levelWords[l]} on ${n}`) }
  if (!t.hosts && t.laterLevel !== 'none') parts.push(`Added later: ${levelWords[t.laterLevel]}`)
  if (t.rawApi.checked) parts.push('Raw API')
  return parts.join(' · ') || (t.hosts ? 'No hosts yet' : 'No instances yet')
}
const commonLevel = (levels: Level[]): Level | null => levels.length && levels.every(l => l === levels[0]) ? levels[0]! : null
/** Why Read/write gives less here. With level controls it shows while Read/write is chosen, and in the preview when the saved level is Read/write. */
const reason = (text: string | null, shown: boolean) => text ? html`<span class="supporting lock-reason${shown ? ' shown' : ''}">${text}</span>` : ''
const lockNote = (locked: boolean, ssh: boolean) => locked ? html`<span class="lock-note">${icon('lock')}${ssh ? 'Locked: commands blocked' : 'Locked read only'}</span>` : ''

function toolRow(t: RoleEditorTool, live: boolean, hidden: boolean): RawHtml {
  const ssh = Boolean(t.hosts), targets = t.hosts ?? t.instances, unit = ssh ? 'host' : 'instance', id = `tool-${t.tool}`
  const all = commonLevel(t.hosts ? t.hosts.map(h => h.granted ? 'write' : 'none') : t.instances.map(i => i.level))
  const scope = targets.length === 1 ? `The 1 ${unit}` : `All ${targets.length} ${unit}s`
  const head = html`<div class="tool-head">
    ${live ? btn({ label: `Show ${t.product} ${unit}s`, icon: 'chevd', iconOnly: true, variant: 'ghost', size: 'sm', className: 'tool-toggle', hidden: true, attrs: { 'aria-expanded': 'true', 'aria-controls': `${id}-body`, 'data-tool-toggle': '' } }) : ''}
    <span class="tool-ico" aria-hidden="true">${t.mark}</span>
    <div class="grow stack gap-0"><h3 id="${id}-name">${t.product}</h3><span class="supporting" data-tool-summary="">${toolSummary(t)}</span>${t.enabled ? '' : html`<span class="supporting">${icon('info')} The tool is turned off, so members can’t use it until it is turned on.</span>`}</div>
    ${targets.length ? html`<div class="tool-all"><span class="supporting">${scope}</span><span class="badge badge-neutral" data-per-instance=""${attrs({ hidden: all !== null || undefined })}>Per ${unit}</span>${levelControl(live, `all.${t.tool}`, `${t.product}: every ${unit} at once`, levelsOf(t), all, { untracked: true })}</div>` : ''}
  </div>`
  const instanceRows = t.hosts
    ? t.hosts.map(h => html`<div class="target-row" data-target="">
        <div class="grow stack gap-0"><strong class="mono">${h.id}</strong><span class="supporting row wrap gap-2"><span>${h.endpoint}</span>${lockNote(h.locked, true)}${h.off ? html`<span>Turned off</span>` : ''}${h.sudoAccount ? '' : html`<span id="host-${h.id}-no-sudo">No sudo account</span>`}</span></div>
        ${levelControl(live, `host.${h.id}`, `${h.id} level`, ['none', 'write'], h.granted ? 'write' : 'none')}
        ${live ? html`<label class="check sudo"><input type="checkbox" name="sudo.${h.id}"${attrs({ checked: h.sudo || undefined, 'data-sudo-account': h.sudoAccount ? '' : undefined, disabled: !h.sudoAccount || undefined, 'aria-describedby': h.sudoAccount ? undefined : `host-${h.id}-no-sudo` })} /><span>sudo<span class="sr-only"> on ${h.id}</span></span></label>` : html`<span class="supporting">${h.sudo ? 'sudo' : ''}</span>`}
      </div>`)
    : t.instances.map(i => html`<div class="target-row" data-target="">
        <div class="grow stack gap-0"><strong class="mono">${i.name}</strong><span class="supporting row wrap gap-2">${i.description ? html`<span>${i.description}</span>` : ''}${lockNote(i.locked, false)}${i.off ? html`<span>Turned off</span>` : ''}<span class="badge badge-info" data-changed-from="" hidden></span></span>${reason(i.locked ? 'Read/write works as Read only here until the instance is unlocked.' : t.writeNote, !live && i.level === 'write')}</div>
        ${levelControl(live, `level.${t.tool}.${i.id}`, `${i.name} level`, ['none', 'read', 'write'], i.level)}
      </div>`)
  const later = ssh
    ? html`<div class="target-row later"><div class="grow stack gap-0"><strong>Hosts added later</strong><span class="supporting">New hosts are never given to a role on their own. Give each one here after it is added.</span></div><div class="level"><span class="level-text level-fixed">No access</span></div></div>`
    : html`<div class="target-row later"><div class="grow stack gap-0"><strong>Instances added later</strong><span class="supporting">Copied onto each new ${t.product} instance when it is added. Changing this never changes the ones above.</span></div>${levelControl(live, `later.${t.tool}`, `${t.product} instances added later`, ['none', 'read', 'write'], t.laterLevel)}</div>`
  const raw = t.rawApi.offered ? html`<div class="target-row"><div class="grow stack gap-0"><strong id="${id}-raw">Allow raw API calls</strong><span class="supporting" id="${id}-raw-hint">${t.rawApi.disabledReason ?? 'Raw reads on instances this role can reach. Raw changes only where the level is Read/write and the route is listed in the tool’s Raw API routes.'}</span></div>${live
    ? html`<input type="checkbox" class="raw-check" name="raw.${t.tool}" aria-labelledby="${id}-raw ${id}-name" aria-describedby="${id}-raw-hint"${attrs({ checked: t.rawApi.checked || undefined, disabled: t.rawApi.disabledReason !== null || undefined, 'data-keep': t.rawApi.disabledReason !== null ? '' : undefined })} />`
    : html`<span class="level-text">${t.rawApi.checked ? 'Allowed' : 'Not allowed'}</span>`}</div>` : ''
  return html`<section class="tool-access" aria-labelledby="${id}-name" data-tool="${t.tool}" data-tool-search="${`${t.product} ${t.tool}`.toLowerCase()}"${attrs({ 'data-has-access': t.hasAccess ? '' : undefined, 'data-limited': t.limited ? '' : undefined, hidden: hidden || undefined })}>
    ${head}<div class="tool-body stack gap-2" id="${id}-body">${live ? html`<div class="row"><button type="button" class="btn btn-secondary btn-sm" data-tool-undo="" hidden>Undo changes to this tool</button></div>` : ''}${ssh ? html`<p class="supporting row gap-1">${icon('info')}A host is either usable or not listed. A host lock blocks commands for everyone. Connections can still open.</p>` : ''}${targets.length ? '' : html`<p class="supporting">No ${unit}s yet. Add one on the tool page, then give it here.</p>`}${instanceRows}${later}${raw}</div>
  </section>`
}

function accessTab(p: RoleEditorProps, a: NonNullable<RoleEditorProps['access']>): RawHtml {
  const shown = (t: RoleEditorTool) => (a.show === 'all' || t.hasAccess) && (!a.limitedOnly || t.limited) && (!a.q || `${t.product} ${t.tool}`.toLowerCase().includes(a.q.toLowerCase()))
  const visible = a.tools.filter(shown).length, link = (show: 'with-access' | 'all') => `${p.page}${p.page.includes('?') ? '&' : '?'}${new URLSearchParams([...(a.q ? [['q', a.q]] : []), ...(show === 'all' ? [['show', 'all']] : []), ...(a.limitedOnly ? [['limited', '1']] : [])])}`.replace(/[?&]$/, '')
  const filters = html`<form class="filters" method="get" action="${p.page.split('?')[0]}" data-role-filter="">${p.live ? '' : html`<input type="hidden" name="view" value="after-move" />`}${a.show === 'all' ? html`<input type="hidden" name="show" value="all" data-show-input="" />` : html`<input type="hidden" name="show" value="" data-show-input="" disabled />`}
    ${textInput({ label: 'Filter tools', hideLabel: true, type: 'search', name: 'q', value: a.q, size: 'sm', startIcon: 'search', placeholder: 'Filter tools', maxLength: 100, attrs: { 'data-tool-filter': '' } })}
    <nav class="btn-group" aria-label="Which tools">${(['with-access', 'all'] as const).map(s => btn({ href: link(s), label: s === 'all' ? `All tools ${a.tools.length}` : 'With access', variant: a.show === s ? 'secondary' : 'ghost', size: 'sm', attrs: { 'aria-current': a.show === s ? 'true' : undefined, 'data-show': s } }))}</nav>
    <label class="check inline"><input type="checkbox" name="limited" value="1" data-limited-filter=""${attrs({ checked: a.limitedOnly || undefined })} /><span>Only limited by a lock or tool limit</span></label>
    ${btn({ type: 'submit', label: 'Apply', variant: 'secondary', size: 'sm', attrs: { 'data-hide-on-hydrate': '' } })}<span class="count-note supporting" data-tools-shown="" aria-live="polite">${visible} of ${a.tools.length} tools shown</span></form>`
  const rows = html`${a.tools.map(t => toolRow(t, p.live, !shown(t)))}<div data-tools-empty=""${attrs({ hidden: visible > 0 || undefined })}>${emptyState({ title: a.show === 'with-access' && !a.q && !a.limitedOnly ? 'This role gives no tools yet' : 'No tools match these filters', description: a.show === 'with-access' && !a.q && !a.limitedOnly ? 'Show all tools to choose what this role gives.' : 'Clear the filters to see every tool.', headingLevel: 3, actions: btn({ href: link('all'), label: 'Show all tools', variant: 'secondary', size: 'sm', attrs: { 'data-show': 'all' } }) })}</div>`
  const card = html`<section class="card role-access"><div class="card-head"><div class="grow"><h2>Tool and instance access</h2><p class="supporting">${p.live ? 'Set every instance of a tool at once, or set each one. Nothing changes until you review and save.' : 'What this role gives after the move. Nothing here can be changed until the trial starts.'}</p></div></div>
    <div class="tool-list">${rows}</div><div class="card-foot"><span class="supporting">Read/write still respects each tool’s safety limits and any lock.</span><span class="supporting">${a.memberCount === 1 ? '1 person has this role' : `${a.memberCount} people have this role`}</span></div></section>`
  if (!p.live) return html`<div class="stack gap-4">${filters}${card}</div>`
  const restore = a.restore ? html`<script type="application/json" data-role-restore="">${raw(JSON.stringify(a.restore.access).replace(/</g, '\\u003c'))}</script>${banner({ status: 'info', role: 'status', title: `Version ${a.restore.revision} is loaded as a draft`, description: 'Nothing is saved yet. Review and save to restore it, or discard the changes to keep the current access.', attrs: { 'data-restore-banner': '' } })}` : ''
  return html`<div class="stack gap-4">${filters}${restore}<form class="stack gap-4" action="${p.api}/access" method="post" data-role-editor="" data-revision="${p.role.revision}"><fieldset data-hydration-gate="" disabled class="stack gap-4">${card}
    <div class="save-bar" role="region" aria-label="Unsaved changes" data-save-bar="" hidden><span data-save-count="" aria-live="polite"></span><div class="row gap-2">${btn({ type: 'button', label: 'Discard', variant: 'ghost', size: 'sm', attrs: { 'data-discard': '' } })}${btn({ type: 'button', label: 'Review and save', variant: 'primary', size: 'sm', id: 'review-and-save', attrs: { 'data-review': '' } })}</div></div>
  </fieldset></form></div>`
}

function peopleTab(p: RoleEditorProps, pp: NonNullable<RoleEditorProps['people']>): RawHtml {
  const editable = p.live, base = p.page.split('?')[0]!, addHref = `${p.page}${p.page.includes('?') ? '&' : '?'}sheet=add-people`
  const filters = html`<form class="filters" method="get" action="${base}" data-filter-form="">${p.live ? '' : html`<input type="hidden" name="view" value="after-move" />`}<input type="hidden" name="tab" value="people" />${textInput({ label: 'Search people', hideLabel: true, type: 'search', name: 'q', value: pp.q, size: 'sm', startIcon: 'search', placeholder: 'Search name or username', maxLength: 256 })}${btn({ type: 'submit', label: 'Apply', variant: 'secondary', size: 'sm' })}${pp.filtered ? btn({ href: `${base}?${new URLSearchParams([...(p.live ? [] : [['view', 'after-move']]), ['tab', 'people']])}`, label: 'Clear', variant: 'ghost', size: 'sm' }) : ''}<span class="count-note supporting">${pp.summary}</span></form>`
  const rows = pp.rows.map(r => html`<tr><td><div class="row center gap-2"><span class="avatar" aria-hidden="true">${r.initials}</span><div class="stack gap-0"><a class="row-link" href="${r.href}"><strong>${r.name}</strong></a><span class="supporting">${r.username}</span></div></div></td>
    <td>${r.sso ? badge('SSO rule', 'info') : html`<span class="supporting">Set by hand</span>`}</td><td>${statusBadge(r.state)}</td>
    <td class="num">${editable ? r.sso ? html`<span class="row gap-2 center end"><span class="supporting" id="remove-${r.id}-why">An SSO rule sets this role</span>${btn({ label: `Remove ${r.name}`, children: 'Remove', variant: 'ghost', size: 'sm', disabled: true, attrs: { 'aria-describedby': `remove-${r.id}-why` } })}</span>` : html`<fieldset data-hydration-gate="" disabled class="inline-gate">${btn({ label: `Remove ${r.name} from ${p.role.name}`, children: 'Remove', variant: 'ghost', size: 'sm', attrs: { 'data-remove-member': r.id, 'data-member-name': r.name } })}</fieldset>` : ''}</td></tr>`)
  const card = pp.rows.length ? html`<div class="card card-flush"><div class="card-head"><div class="grow"><h2>People with this role</h2><p class="supporting">Each person has one role. Adding someone moves them from the role they have now.</p></div>${editable ? btn({ href: addHref, label: 'Add people', variant: 'primary', size: 'sm', icon: 'plus', attrs: sheetTriggerAttrs('sheet-add-people') }) : ''}</div>${tbl(`People with ${p.role.name}`, ['Name', 'How', 'Status', { label: 'Actions', srOnly: true }], rows, 'role-people')}${pp.previous || pp.next ? pagerFooter(pp.summary, { href: pp.previous, label: 'Previous' }, { href: pp.next, label: 'Next' }) : ''}</div>`
    : emptyCard({ title: pp.filtered ? 'Nobody matches this search' : 'Nobody has this role yet', description: pp.filtered ? 'Clear the search to see everyone with this role.' : 'Add people to give them this role’s access.', headingLevel: 2, actions: editable && !pp.filtered ? btn({ href: addHref, label: 'Add people', variant: 'primary', size: 'sm', icon: 'plus', attrs: sheetTriggerAttrs('sheet-add-people') }) : undefined })
  return html`<div class="stack gap-4">${filters}${card}${editable ? addPeopleSheet(p, pp.add) : ''}</div>`
}

function addPeopleSheet(p: RoleEditorProps, add: NonNullable<RoleEditorProps['people']>['add']): RawHtml {
  const list = add.candidates.map(c => html`<li class="candidate" data-candidate="${c.id}" data-candidate-search="${`${c.name} ${c.username}`.toLowerCase()}"><label class="check"><input type="checkbox" name="add" value="${c.id}"${attrs({ disabled: c.sso || undefined, 'aria-describedby': `candidate-${c.id}-from` })} /><span class="row center gap-2"><span class="avatar" aria-hidden="true">${c.initials}</span><span class="stack gap-0"><strong>${c.name}</strong><span class="supporting">${c.username}</span></span></span></label>
    <p class="supporting" id="candidate-${c.id}-from">${c.sso ? 'An SSO rule sets this person’s role, so it can only change through that rule.' : c.role ? `Leaves ${c.role}` : 'Has no role now'}</p><div class="candidate-effect" data-candidate-effect="" aria-live="polite"></div></li>`)
  return sheetFrame({ name: 'add-people', open: add.open, closeHref: add.closeHref, title: `Add people to ${p.role.name}`, description: 'Each person shows the role they leave and what they gain and lose. Nothing is saved until you add them.', children: html`<form class="stack" action="${p.api}/members" method="post" data-add-people=""><div class="sheet-body stack gap-3"><fieldset data-hydration-gate="" disabled>${formMessage()}
    ${textInput({ label: 'Search people', type: 'search', name: 'people', value: add.q, size: 'sm', startIcon: 'search', placeholder: 'Search name or username', maxLength: 256, attrs: { 'data-candidate-filter': '' } })}
    ${add.candidates.length ? html`<ul class="candidates" aria-label="People who can be added">${list}</ul><p class="supporting" data-candidates-empty="" hidden>Nobody listed matches. Press Enter to search everyone.</p>` : html`<p class="supporting">Everyone already has this role, or nobody matches the search.</p>`}${add.more ? html`<p class="supporting">Only the first ${add.candidates.length} matches are listed. Typing filters these, and Enter searches everyone.</p>` : ''}<p class="supporting" data-candidates-empty="" hidden>Nobody matches the search.</p>
  </fieldset></div><div class="sheet-foot">${btn({ href: add.closeHref, label: 'Cancel', variant: 'ghost', attrs: { 'data-sheet-close': '' } })}${btn({ type: 'submit', label: 'Add people', variant: 'primary', ariaDisabled: true, attrs: { 'data-add-submit': '' } })}</div></form>` })
}

function historyTab(p: RoleEditorProps, h: NonNullable<RoleEditorProps['history']>): RawHtml {
  if (!h.versions.length) return emptyCard({ title: 'No saved versions yet', description: 'Each time this role’s access is saved, the version appears here with who saved it and what changed.', headingLevel: 2 })
  return html`<div class="stack gap-3"><ol class="versions stack gap-3">${h.versions.map(v => html`<li class="card"><div class="card-head"><div class="grow"><h2>Version ${v.revision}${v.current ? html` ${badge('Current', 'success')}` : ''}</h2><p class="supporting">Saved by ${v.actor} at ${timeEl(v.at)}</p></div>${v.restoreHref ? btn({ href: v.restoreHref, label: `Restore version ${v.revision}`, children: 'Restore this version', variant: 'secondary', size: 'sm' }) : ''}</div>
    <div class="card-body">${v.changes.length ? html`<ul class="change-list">${v.changes.map(c => html`<li><span>${c.subject}</span><span class="change-levels">${badge(c.before)}<span aria-hidden="true">→</span><span class="sr-only">to</span>${badge(c.after, c.gives ? 'info' : 'neutral')}</span></li>`)}</ul>` : html`<p class="supporting">No access changed in this version.</p>`}</div></li>`)}</ol>
    ${h.older || h.newer ? html`<nav class="row" aria-label="Versions">${btn({ href: h.newer ?? undefined, disabled: !h.newer, label: 'Newer', variant: 'secondary', size: 'sm' })}${btn({ href: h.older ?? undefined, disabled: !h.older, label: 'Older', variant: 'secondary', size: 'sm' })}</nav>` : ''}</div>`
}

export const generatedRolesNote = (generated: RoleEditorProps['generated']): HtmlPart => generated.length ? banner({ status: 'info', role: 'note', title: `${generated.length === 1 ? '1 generated role was' : `${generated.length} generated roles were`} built from this role and ${generated.length === 1 ? 'does' : 'do'} not follow its changes`,
  description: html`${generated.map((g, i) => html`${i ? ', ' : ''}<a href="${g.href}">${g.name}</a>`)}` }) : ''

export function renderRoleEditor(p: RoleEditorProps): RawHtml {
  const notice = p.live
    ? p.accessModel === 'trial-paused' ? banner({ status: 'warning', role: 'status', title: 'The trial is paused', description: 'The old access model decides each call from its copy, so some people can have less than this role gives until the trial resumes. Saving still changes the role.' }) : ''
    : banner({ status: 'info', role: 'status', title: 'After the move', description: html`A read-only preview of this role in the new access model. Today’s access model still decides, and role changes here start with the trial. <a href="${p.page.split('?')[0]}">Back to today’s role page</a>.` })
  const body = p.tab === 'access' && p.access ? accessTab(p, p.access) : p.tab === 'people' && p.people ? peopleTab(p, p.people) : p.tab === 'history' && p.history ? historyTab(p, p.history) : ssoRoleMappingNotice()
  const review = p.live && p.confirm ? sheetFrame({ name: 'review', open: false, closeHref: p.page, returnFocusId: 'review-and-save', title: `Review changes to ${p.role.name}`, description: 'Nothing is saved yet.',
    children: html`<div class="sheet-body stack gap-4" data-review-body="">${formMessage()}<div data-review-content="" class="stack gap-4"></div></div><div class="sheet-foot">${btn({ type: 'button', label: 'Keep editing', variant: 'ghost', attrs: { 'data-sheet-close': '' } })}${btn({ type: 'button', label: 'Save role', variant: 'primary', attrs: { 'data-review-save': '' } })}</div>` }) : ''
  const roleData = p.live && p.confirm ? html`<script type="application/json" data-role-editor-data="">${raw(JSON.stringify({ roleId: p.role.id, roleName: p.role.name, revision: p.role.revision, api: p.api, csrf: p.csrf, confirm: p.confirm, baseline: p.access?.baseline ?? null, names: p.names, generated: p.generated }).replace(/</g, '\\u003c'))}</script>` : ''
  const more = p.live ? moreMenu('More role actions', p.deleteBlocked ? html`<p class="supporting popover-note">${p.deleteBlocked}</p>` : actionForm({ action: p.api, method: 'DELETE', csrf: p.csrf, successUrl: '/admin/roles', successMessage: 'Role deleted.', confirmation: { consequence: `Delete ${p.role.name}? This cannot be undone.`, title: `Delete ${p.role.name}?`, action: 'Delete role', typedName: p.role.name }, children: html`${revisionInput(p.role.revision)}${btn({ type: 'submit', label: 'Delete role…', variant: 'destructive', size: 'sm' })}` })) : ''
  return html`<div class="stack gap-4 role-editor">${notice}${generatedRolesNote(p.generated)}<div class="row between center wrap gap-2">${tabsNav(`${p.role.name} sections`, p.tabs)}${p.live ? html`<div class="row gap-2">${btn({ href: `${p.page}${p.page.includes('?') ? '&' : '?'}sheet=rename-role`, label: 'Rename', variant: 'secondary', size: 'sm', attrs: sheetTriggerAttrs('sheet-rename-role') })}${more}</div>` : ''}</div>${body}${review}${roleData}
    ${p.live ? sheet({ name: 'rename-role', open: p.rename.open, closeHref: p.rename.closeHref, title: 'Rename role', description: 'Renaming keeps its people and access.', submit: 'Rename', action: p.api, method: 'PATCH', csrf: p.csrf, successMessage: 'Role renamed.', children: html`${revisionInput(p.role.revision)}${textInput({ label: 'Role name', name: 'name', value: p.role.name, autoComplete: 'off', required: true })}` }) : ''}</div>`
}
