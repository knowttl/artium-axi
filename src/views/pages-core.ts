import { renderAccessTable, renderChangeRoleSheet, renderCheckCall, renderRoleCard, type PersonAccessProps } from './access.js'
import { attrs, html, raw, type HtmlPart, type RawHtml } from './html.js'
import { actionForm, badge, badgeVariants, banner, btn, chk, claimLinkDialog, emptyCard, fieldWrap, filterForm, hid, icon, lastChange, moreMenu, pagerFooter, panel, revisionInput, roleOptions, sheet, ssoRoleMappingNotice, sheetTriggerAttrs, statusBadge, swRow, tbl, textInput, timeEl, tokenChip, type RoleOption, type Status, type Tone } from './ui.js'

export interface OverviewProps {
  stats: { label: string, value: string, note: string, tone?: Tone }[]
  attention: { mark: string, title: string, text: string, status?: Status, href: string, action: string }[]
  attentionEmpty: string
  tools: { name: string, product: string, state: Status, writes: Status, roles: string, checkedAt: string | null }[]
  setupSummary: string
  steps: { title: string, done: boolean, detail: string, href: string, action: string }[]
  changes: { mark: string, title: string, actor: string, at: string }[]
}

export function renderOverview({ stats, attention, attentionEmpty, tools, setupSummary, steps, changes }: OverviewProps): RawHtml {
  const next = steps.findIndex(s => !s.done)
  return html`<div class="stack gap-4">
    <section aria-labelledby="overview-summary"><h2 class="sr-only" id="overview-summary">Summary</h2><div class="stat-grid">
      ${stats.map(s => html`<div class="card stat-card"><div class="card-body stack gap-1"><span class="label-text">${s.label}</span><p class="display-3">${s.value}</p>${s.tone ? badge(s.note, badgeVariants[s.tone]) : html`<span class="supporting">${s.note}</span>`}</div></div>`)}
    </div></section>
    ${panel({ title: 'Needs attention', description: attention.length ? 'Each item names the broken link and the fix.' : 'No problems reported.',
      children: attention.length ? html`<ul class="item-list">${attention.map(i => html`<li class="list-row"><span aria-hidden="true">${badge(i.mark, 'neutral')}</span><div class="grow"><div class="row wrap center gap-2"><strong>${i.title}</strong>${i.status ? statusBadge(i.status) : ''}</div><p class="supporting">${i.text}</p></div>${btn({ href: i.href, label: i.action, variant: 'secondary', size: 'sm' })}</li>`)}</ul>` : html`<p class="supporting">${attentionEmpty}</p>` })}
    ${panel({ title: 'Tools', description: 'Enabled tools and their last check.', link: { href: '/admin/tools', label: 'All tools' },
      children: tools.length ? tbl('Enabled tools', ['Tool', 'State', 'Writes', 'Roles', 'Last checked'], tools.map(t => html`<tr>
        <td><div class="stack gap-0"><a href="/admin/tools/${t.name}">${t.product}</a><span class="supporting">${t.name}</span></div></td>
        <td>${statusBadge(t.state)}</td><td>${t.writes.tone === 'warn' ? badge(t.writes.word, 'warning') : t.writes.word}</td>
        <td>${t.roles}</td><td>${timeEl(t.checkedAt, 'Not checked')}</td>
      </tr>`), 'link-rows') : html`<p class="supporting">No tools are enabled yet. Connect one to start.</p>` })}
    ${panel({ title: 'Finish setting up', description: setupSummary,
      children: html`<ol class="vsteps" aria-label="Setup steps">${steps.map((s, i) => html`<li class="vstep${s.done ? ' done' : i === next ? ' current' : ''}"><span class="mark">${s.done ? icon('check') : i + 1}</span><div class="grow"><strong>${s.title}</strong><p class="supporting">${s.detail}</p></div>${i === next ? btn({ href: s.href, label: s.action, variant: 'secondary', size: 'sm' }) : ''}</li>`)}</ol>` })}
    ${panel({ title: 'Recent changes', link: { href: '/admin/audit', label: 'Audit log' },
      children: changes.length ? html`<ul class="item-list">${changes.map(c => html`<li class="list-row"><span aria-hidden="true">${badge(c.mark, 'neutral')}</span><div class="grow"><strong>${c.title}</strong><p class="supporting">${c.actor} · ${timeEl(c.at)}</p></div></li>`)}</ul>` : html`<p class="supporting">No administration changes yet.</p>` })}
  </div>`
}

export interface SessionRow { id: string, kind: 'browser' | 'cli', current: boolean, createdAt: string, lastSeenAt: string | null, expiresAt: string }
export interface SessionsProps { csrf: string, path: string, sessions: SessionRow[] }

export function renderSignOutEverywhere({ csrf, path, sessions, inMenu = false }: SessionsProps & { inMenu?: boolean }): RawHtml {
  return actionForm({
    action: path + '/revoke', method: 'POST', csrf,
    confirmation: { consequence: `Sign out all ${sessions.length} active browser and CLI sessions now?${sessions.some(s => s.current) ? ' This includes this browser.' : ''}`, title: 'Sign out everywhere', action: 'Sign out everywhere' },
    children: inMenu ? btn({ type: 'submit', label: 'Sign out everywhere…', variant: 'ghost', icon: 'logout' }) : btn({ type: 'submit', label: 'Sign out everywhere', variant: 'secondary', size: 'sm' }),
  })
}

export function renderSessions({ csrf, path, sessions }: SessionsProps): RawHtml {
  return panel({
    title: 'Sessions', description: 'Browser sessions and CLI sign-ins. Revoking one ends it now; they can sign in again while their account is enabled.',
    actions: sessions.length ? renderSignOutEverywhere({ csrf, path, sessions }) : undefined,
    children: sessions.length ? html`<div class="table-wrap session-list"><table class="tbl session-table" aria-label="${sessions.length} active sessions">
      <thead><tr><th scope="col">Session</th><th scope="col">Signed in</th><th scope="col">Last browser activity</th><th scope="col">Expires</th><th scope="col"><span class="sr-only">Action</span></th></tr></thead>
      <tbody>${sessions.map(s => html`<tr>
        <td><div class="row center gap-2">${icon(s.kind === 'browser' ? 'monitor' : 'terminal')}<div class="stack gap-0"><span class="label-text">${s.kind === 'browser' ? 'Browser' : 'CLI'}${s.current ? ' (This browser)' : ''}</span><span class="supporting"><code>${s.id}</code></span></div></div></td>
        <td data-label="Signed in">${timeEl(s.createdAt)}</td><td data-label="Last browser activity">${timeEl(s.lastSeenAt, 'Not tracked for CLI')}</td><td data-label="Expires">${timeEl(s.expiresAt)}</td>
        <td>${actionForm({ action: `${path}/${encodeURIComponent(s.id)}/revoke`, method: 'POST', csrf, confirmation: { title: 'Revoke session', action: 'Revoke', consequence: `Revoke this ${s.kind === 'browser' ? 'browser session' : 'CLI session and all its access and refresh tokens'}?${s.current ? ' This signs you out now.' : ''}` }, children: btn({ type: 'submit', label: 'Revoke', variant: 'ghost', size: 'sm' }) })}</td>
      </tr>`)}</tbody>
    </table></div>` : html`<p class="supporting">No active sessions. A new session appears when they sign in.</p>`,
  })
}

export const temporaryPasswordHint = 'At most 512 UTF-8 bytes. Share it securely; they must replace it at first sign-in.'
export interface PeopleProps {
  filters: { q: string, limit: number, selects: { name: string, label: string, value: string, options: [string, string][] }[], clear: boolean, count: string }
  people: { href: string, name: string, initials: string, username: string, you: boolean, signIn: Status, administrator: boolean, roles: { href: string, label: string }[], status: Status, enabled: boolean }[]
  empty: string, pager: { summary: string, first: string | null, next: string | null }, addUser: { open: boolean, closeHref: string, csrf: string, roles: RoleOption[] }
}

export function renderPeople({ filters, people, empty, pager, addUser }: PeopleProps): RawHtml {
  return html`<div class="stack gap-4">
    ${filterForm({
      action: '/admin/users', apply: 'until-hydrated',
      trailing: html`${filters.clear ? btn({ href: '/admin/users', label: 'Clear', variant: 'ghost', size: 'sm' }) : ''}<span class="count-note supporting">${filters.count}</span>`,
      children: html`${textInput({ label: 'Search', hideLabel: true, type: 'search', name: 'q', value: filters.q, size: 'sm', startIcon: 'search', placeholder: 'Search name or username', maxLength: 256 })}
        ${filters.selects.map(s => html`<label class="filter${s.value ? ' set' : ''}">${!s.value ? icon('plus') : ''}<span>${s.label}</span><select name="${s.name}"><option value="">Any</option>${s.options.map(([v, t]) => html`<option value="${v}"${v === s.value ? raw(' selected') : ''}>${t}</option>`)}</select></label>`)}
        ${hid('limit', filters.limit)}`,
    })}
    ${people.length ? html`<div class="card card-flush"><h2 class="sr-only">People</h2>${tbl('People', ['Name', 'Sign-in', 'Roles', 'Status', { label: 'Open', srOnly: true }], people.map(p => html`<tr${p.enabled ? '' : raw(' class="dim"')}>
      <td><div class="row center gap-2"><span class="avatar" aria-hidden="true">${p.initials}</span><div class="stack gap-0"><a class="row-link" href="${p.href}"><strong>${p.name}</strong></a><span class="supporting">${p.username}${p.you ? ' · you' : ''}</span></div></div></td>
      <td><div class="row wrap gap-1">${statusBadge(p.signIn)}${p.administrator ? badge('Admin', 'neutral') : ''}</div></td>
      <td>${p.roles.length ? html`<div class="row wrap gap-1">${p.roles.map(r => tokenChip(r.label, { href: r.href, className: 'row-chip' }))}</div>` : html`<span class="supporting">No roles</span>`}</td>
      <td>${statusBadge(p.status)}</td><td class="num">${icon('chev')}</td>
    </tr>`), 'link-rows people-list')}${pagerFooter(pager.summary, { href: pager.first, label: 'First page' }, { href: pager.next, label: 'Next' })}</div>`
      : emptyCard({ title: 'No matching people', description: empty, headingLevel: 2 })}
    ${sheet({
      name: 'add-user', open: addUser.open, closeHref: addUser.closeHref, title: 'Add a local user', description: 'For people without SSO, or a break-glass admin.',
      submit: 'Add user', action: '/v1/admin/users', csrf: addUser.csrf,
      consequence: 'Create this local account? They can sign in with the temporary password and must replace it first. Tool access comes from the selected roles.',
      children: html`${textInput({ label: 'Display name', name: 'displayName', required: true })}
        ${textInput({ label: 'Username', name: 'username', description: 'No spaces. It can’t be renamed later.', autoComplete: 'off', spellCheck: false, controlClassName: 'mono', required: true })}
        ${textInput({ label: 'Temporary password', name: 'temporaryPassword', type: 'password', description: temporaryPasswordHint, autoComplete: 'new-password', required: true })}
        ${roleOptions('Roles', addUser.roles, [])}
        ${chk('administrator', 'Administrator', { desc: 'Can manage people, roles, tools and sign-in. Tool access still comes from roles.', bool: true })}`,
    })}
  </div>`
}

interface Link { href: string, label: string }
export interface PersonProps {
  identity: { initials: string, username: string, signIn: Status, state: Status, administrator: boolean }
  changed: { actor: string, at: string | null, revision: number }, ruleGrants: { role: string, provider: string, rule: string }[]
  archived: { at: string, roles: Link[] } | null
  active: {
    csrf: string, path: string, revision: number, displayName: string, administrator: boolean, enabled: boolean, linkToSso: string | null
    menu: { auditHref: string, breakGlass: { designated: boolean } | null }, roles: RoleOption[], directRoleIds: string[]
    tools: { name: string, product: string, mark: string, access: Status, failing: boolean, grantedBy: Link[] }[], sessions: SessionsProps
    facts: { method: string, failedAttempts: number, lockedUntil: string | null, password: string | null }, reset: { open: boolean, closeHref: string } | null
    access: PersonAccessProps
  } | null
}

export function renderPerson({ identity, changed, ruleGrants, archived, active }: PersonProps): RawHtml {
  const { username } = identity
  const chips = (links: Link[]) => html`<div class="row wrap gap-1">${links.map(l => tokenChip(l.label, { href: l.href, className: 'row-chip' }))}</div>`
  const grants = ruleGrants.length ? html`<ul class="item-list">${ruleGrants.map(g => html`<li class="list-row">${badge('SSO rule', 'info')}<div class="grow"><strong>${g.role}</strong><p class="supporting">From ${g.provider} rule <code>${g.rule}</code></p></div></li>`)}</ul>` : ''
  const legacy = (active: NonNullable<PersonProps['active']>) => html`${panel({ title: 'Roles', description: 'Direct roles are set here. Roles from SSO rules sync at each sign-in.',
          children: actionForm({ action: active.path + '/roles', method: 'PUT', csrf: active.csrf, confirmation: { consequence: `Replace ${username}’s direct roles with this selection? Tool access changes on the next call.`, title: 'Save roles', action: 'Save roles' },
            children: html`<div class="stack gap-3">${roleOptions('Direct roles', active.roles, active.directRoleIds)}${grants}<div class="row between center wrap gap-3"><span class="supporting">Saving replaces direct roles and keeps rule grants. Changes apply on their next tool call.</span>${revisionInput(active.revision)}${btn({ type: 'submit', label: 'Save roles', variant: 'primary', size: 'sm' })}</div></div>` }) })}
        ${panel({ title: 'What can they use?', description: 'All tools from all their roles. A disabled person or tool cannot run calls.',
          children: active.tools.length ? tbl('Tools they can use', ['Tool', 'Can run calls', 'Granted by'], active.tools.map(t => html`<tr>
            <td><div class="row center gap-2"><span class="tool-ico" aria-hidden="true">${t.mark}</span><div class="stack gap-0"><span class="label-text">${t.product}</span><span class="supporting">${t.name}</span></div></div></td>
            <td><div class="row wrap center gap-1">${statusBadge(t.access)}${t.failing ? html`<span class="supporting">(currently failing)</span>` : ''}</div></td><td>${chips(t.grantedBy)}</td>
          </tr>`)) : html`<p class="supporting">No tools granted. Assign a role that grants tools.</p>` })}`
  const dangerRow = (title: string, text: string, control: HtmlPart) => html`<div class="row between center gap-3"><div class="stack gap-0"><span class="label-text">${title}</span><span class="supporting">${text}</span></div>${control}</div>`
  return html`<div class="stack gap-4">
    <div class="person-identity row between center wrap gap-3">
      <div class="row center wrap gap-3"><span class="avatar lg" aria-hidden="true">${identity.initials}</span><code>${username}</code>${statusBadge(identity.signIn)}${statusBadge(identity.state)}${identity.administrator ? badge('Admin', 'neutral') : ''}</div>
      ${active ? html`<div class="row center gap-2">${active.linkToSso ? btn({ href: active.linkToSso, label: 'Link to SSO', variant: 'secondary', icon: 'link' }) : ''}${moreMenu('More actions', html`
        ${active.reset ? btn({ href: active.reset.closeHref + '?sheet=reset-password', label: 'Reset password…', variant: 'ghost', icon: 'key', attrs: sheetTriggerAttrs('sheet-reset-password') }) : ''}
        ${active.sessions.sessions.length ? renderSignOutEverywhere({ ...active.sessions, inMenu: true }) : ''}
        ${active.menu.breakGlass ? actionForm({
          action: active.path, method: 'PATCH', csrf: active.csrf,
          confirmation: active.menu.breakGlass.designated
            ? { consequence: `Remove ${username}’s break-glass designation and revoke all their sessions?`, title: 'Remove break-glass designation', action: 'Remove designation' }
            : { consequence: `Designate ${username} for emergency local password access when SSO is enabled? Reserve this for emergency access; every use is flagged in the audit log.`, title: 'Make break-glass admin', action: 'Designate' },
          children: html`${revisionInput(active.revision)}${hid('breakGlass', String(!active.menu.breakGlass.designated), 'boolean')}${btn({ type: 'submit', label: active.menu.breakGlass.designated ? 'Remove break-glass designation…' : 'Make break-glass admin…', variant: 'ghost', icon: 'shield' })}`,
        }) : ''}<hr />${btn({ href: active.menu.auditHref, label: 'View in audit log', variant: 'ghost', icon: 'list' })}
      `)}</div>` : ''}
    </div>
    ${archived ? banner({ status: 'info', title: 'Archived person', description: html`Archived at ${timeEl(archived.at)}. Sign-in is blocked, all sessions are revoked, and history is retained. This page is read-only.` }) : ''}
    <div class="grid2">
      ${active ? html`<div class="stack gap-4">
        ${active.access.roleCard ? html`${renderRoleCard(active.access.roleCard)}${renderAccessTable(active.access.table)}` : html`${legacy(active)}${renderAccessTable(active.access.table)}`}
        ${renderSessions(active.sessions)}
        ${panel({ title: 'Danger zone', children: html`<div class="stack gap-3">
          ${dangerRow(active.enabled ? 'Disable access' : 'Enable access', active.enabled ? 'Blocks sign-in and ends all their sessions now. You can enable them again later.' : 'Lets them sign in again. Revoked sessions stay signed out.',
            actionForm({ action: active.path, method: 'PATCH', csrf: active.csrf,
              confirmation: active.enabled ? { consequence: `Disable ${username}? Sign-in is blocked and all their browser and CLI sessions are revoked immediately.`, title: 'Disable access', action: 'Disable' } : { consequence: `Enable ${username}? They can sign in again; revoked sessions stay signed out.`, title: 'Enable access', action: 'Enable' },
              children: html`${revisionInput(active.revision)}${hid('enabled', String(!active.enabled), 'boolean')}${btn({ type: 'submit', label: active.enabled ? 'Disable…' : 'Enable…', variant: active.enabled ? 'destructive' : 'secondary', size: 'sm' })}` }))}
          ${dangerRow('Archive person', 'Permanent. Hides them from People, blocks sign-in and revokes all sessions. History and role membership are kept.',
            actionForm({ action: active.path + '/archive', method: 'POST', csrf: active.csrf, successUrl: '/admin/users',
              confirmation: { title: 'Archive person', action: 'Archive', typedName: username, consequence: `Archive ${username}? All browser and CLI sessions are revoked, sign-in is blocked, and history is retained. This cannot be undone here.` },
              children: html`${revisionInput(active.revision)}${btn({ type: 'submit', label: 'Archive…', variant: 'destructive', size: 'sm' })}` }))}
        </div>` })}
      </div>` : archived ? html`<div class="stack gap-4">${panel({ title: 'Roles', description: 'Membership is retained. This account stays archived.', children: html`${archived.roles.length ? chips(archived.roles) : html`<p class="supporting">No retained roles remain.</p>`}${grants}` })}</div>` : ''}
      <div class="stack gap-4">
        ${active ? html`
          ${renderCheckCall(active.access.check)}
          ${panel({ title: 'Profile', children: actionForm({ action: active.path, method: 'PATCH', csrf: active.csrf,
            confirmation: { consequence: `Update ${username}’s profile and administrator capability? Administrator access changes immediately.`, title: 'Save profile', action: 'Save profile' },
            children: html`<div class="stack gap-3">${revisionInput(active.revision)}${textInput({ label: 'Display name', name: 'displayName', value: active.displayName, required: true })}${chk('administrator', 'Administrator', { desc: 'Manage people, roles, tools and sign-in. Changes immediately.', checked: active.administrator, bool: true })}<div>${btn({ type: 'submit', label: 'Save profile', variant: 'secondary', size: 'sm' })}</div></div>` }) })}
          ${panel({ title: 'Sign-in', children: html`<div class="stack gap-3"><dl class="kv"><dt>Method</dt><dd>${active.facts.method}</dd><dt>Failed sign-ins</dt><dd>${active.facts.failedAttempts}</dd><dt>Locked</dt><dd>${active.facts.lockedUntil === null ? 'No' : html`Until ${timeEl(active.facts.lockedUntil)}`}</dd>${active.facts.password !== null ? html`<dt>Password</dt><dd>${active.facts.password}</dd>` : ''}</dl>
            ${active.facts.lockedUntil !== null ? actionForm({ action: active.path + '/unlock', method: 'POST', csrf: active.csrf, confirmation: { consequence: `Clear ${username}’s failed sign-in attempts and lockout? Their password and sessions stay unchanged.`, title: 'Unlock', action: 'Unlock' }, children: btn({ type: 'submit', label: 'Unlock', variant: 'secondary', size: 'sm', icon: 'unlock' }) }) : ''}</div>` })}
        ` : ''}${lastChange(changed.actor, changed.at, changed.revision)}
      </div>
    </div>
    ${active?.access.changeRole ? renderChangeRoleSheet(active.access.changeRole) : ''}
    ${active?.reset ? sheet({
      name: 'reset-password', open: active.reset.open, closeHref: active.reset.closeHref, title: 'Reset password', description: `Set a new temporary password for ${username}.`,
      submit: 'Reset password', action: active.path + '/password-reset', csrf: active.csrf,
      consequence: `Reset ${username}’s password? All their sessions are revoked and they must change the temporary password on next sign-in.`,
      children: html`${textInput({ label: 'Temporary password', name: 'temporaryPassword', type: 'password', description: temporaryPasswordHint, autoComplete: 'new-password', required: true })}${banner({ status: 'warning', title: 'All their sessions end', description: 'They are signed out everywhere and must change the temporary password at their next sign-in.' })}`,
    }) : ''}
  </div>`
}

export interface RolesProps {
  roles: { href: string, name: string, tools: { name: string, enabled: boolean }[], members: number, rules: number }[]
  pager: { summary: string, first: string | null, next: string | null }, newRole: { open: boolean, closeHref: string, csrf: string }
}

export function renderRoles({ roles, pager, newRole }: RolesProps): RawHtml {
  const toolChips = (tools: RolesProps['roles'][number]['tools']) => {
    if (!tools.length) return html`<span class="supporting">No tools yet</span>`
    const shown = tools.length > 4 ? 3 : 4, rest = tools.slice(shown).map(t => t.name).join(', ')
    return html`<div class="row wrap gap-1">${tools.slice(0, shown).map(t => t.enabled ? tokenChip(t.name) : html`<span title="Tool disabled">${tokenChip(t.name, { dotOff: true })}<span class="sr-only"> (disabled)</span></span>`)}${rest ? html`<span title="${rest}">${tokenChip(`+${tools.length - shown}`)}<span class="sr-only"> more: ${rest}</span></span>` : ''}</div>`
  }
  return html`<div class="stack gap-4">
    ${roles.length ? html`<div class="card card-flush"><h2 class="sr-only">Roles</h2>${tbl('Roles and tool grants', ['Role', 'Tools', { label: 'Members', cls: 'count' }, { label: 'SSO rules', cls: 'count' }, { label: 'Open', srOnly: true }], roles.map(r => html`<tr>
      <th scope="row"><a class="row-link" href="${r.href}"><strong>${r.name}</strong></a></th><td>${toolChips(r.tools)}</td>
      <td class="count" data-label="Members">${r.members}</td><td class="${r.rules ? 'count' : 'count faint'}" data-label="SSO rules">${r.rules}</td><td class="num">${icon('chev')}</td>
    </tr>`), 'link-rows roles-list')}<div class="card-note row center gap-2"><span class="dot off" aria-hidden="true"></span><span class="supporting">Grey dot: the tool is disabled, so members can't use it yet.</span></div>${pagerFooter(pager.summary, { href: pager.first, label: 'First' }, { href: pager.next, label: 'Next' })}</div>`
      : emptyCard({ title: 'No roles yet', headingLevel: 2, description: 'A role is a set of tools. Create one, choose its tools, then give it to people.', actions: btn({ href: '/admin/roles?sheet=new-role', label: 'New role', variant: 'primary', icon: 'plus', attrs: sheetTriggerAttrs('sheet-new-role') }) })}
    ${sheet({ name: 'new-role', open: newRole.open, closeHref: newRole.closeHref, title: 'New role', description: 'Name it for the people who need it, such as Read-only analysts. You choose its tools next.', submit: 'Create role', action: '/v1/admin/roles', csrf: newRole.csrf, successUrl: '/admin/roles/{id}', successMessage: 'Role created. Choose the tools it grants.', children: textInput({ label: 'Role name', name: 'name', autoComplete: 'off', required: true }) })}
  </div>`
}

export interface RoleProps {
  csrf: string, path: string, name: string, changed: { actor: string, at: string | null, revision: number }
  tools: { name: string, product: string, mark: string, granted: boolean, state: Status, note: string | null }[]
  rawApi: { name: string, product: string, mode: string, off: boolean, allowed: boolean }[]
  writes?: { name: string, product: string, enabled: boolean, operations: number, allowed: boolean }[]
  members: { people: { href: string, name: string, initials: string, username: string, grants: Status[], state: Status }[], pager: { summary: string, first: string | null, next: string | null } }
  blocked: string | null, rename: { open: boolean, closeHref: string }, afterMove?: string
}

export function renderRole({ csrf, path, name, changed, tools, rawApi, writes = [], members, blocked, rename, afterMove }: RoleProps): RawHtml {
  const toggleRow = (product: string, desc: string, action: string, consequence: string, ariaLabel: string, allowed: boolean) => html`<div class="row between center wrap gap-3">
    <div class="stack gap-0"><span class="label-text">${product}</span><span class="supporting">${desc}</span></div>
    ${actionForm({ className: 'row', action, method: 'PUT', csrf, confirmation: { consequence, action: 'Save access' },
      children: html`<div class="row center gap-2">${revisionInput(changed.revision)}${swRow('enabled', 'Allow', undefined, allowed, ariaLabel)}${btn({ type: 'submit', label: 'Save', variant: 'secondary', size: 'sm' })}</div>` })}
  </div>`
  return html`<div class="stack gap-4">${afterMove ? banner({ status: 'info', role: 'note', title: 'The access model is moving to roles with levels', description: 'Today’s settings below still decide. See what this role gives after the move, as a read-only preview.', endContent: btn({ href: afterMove, label: 'After the move', variant: 'secondary', size: 'sm' }) }) : ''}${lastChange(changed.actor, changed.at, changed.revision)}
    ${panel({ title: 'Tools this role grants', description: 'Changes apply to every member on their next call.',
      children: actionForm({ action: path + '/tools', method: 'PUT', csrf, trackChanges: true, confirmation: { consequence: `Replace ${name}’s tool grants? Changes apply to every member on the next call.`, action: 'Save tools' },
        children: html`<div class="stack gap-3">${revisionInput(changed.revision)}<fieldset class="tiles"><legend class="sr-only">Granted tools</legend><input name="tools" type="hidden" disabled data-type="array" />${tools.map(t => html`<label class="tile"><input type="checkbox" name="tools" value="${t.name}"${t.granted ? raw(' checked') : ''} /><span class="tool-ico" aria-hidden="true">${t.mark}</span><span class="tile-text"><strong>${t.product}</strong><span class="status"><span class="dot ${t.state.tone}" aria-hidden="true"></span>${t.state.word}${t.note ? html`<span class="hint">· ${t.note}</span>` : ''}</span></span></label>`)}</fieldset><div class="row between center wrap gap-3"><span class="supporting">Saving replaces the whole selection. A tool must also be enabled before members can run it.</span><div class="row gap-2">${btn({ type: 'submit', label: 'Save tools', variant: 'primary', size: 'sm', ariaDisabled: true, attrs: { 'data-dirty-submit': '' } })}${btn({ type: 'reset', label: 'Discard', variant: 'ghost', size: 'sm', hidden: true, attrs: { 'data-dirty-reset': '' } })}</div></div></div>` }) })}
    ${writes.length ? panel({ title: 'Dedicated write access', description: 'Lets members execute administrator-enabled dedicated writes on instances granted to this role.',
      children: html`<div class="stack gap-3">${writes.map(t => toggleRow(t.product, t.enabled ? `Tool writes: On (${t.operations} ${t.operations === 1 ? 'operation' : 'operations'}).` : 'Tool writes: Off. Members cannot run dedicated writes until an administrator enables them.', `${path}/tools/${t.name}/writes`, `Change ${name}’s dedicated write access to ${t.product}? Changes apply to every member on the next call.`, `Allow writes for ${t.product}`, t.allowed))}</div>` }) : ''}
    ${panel({ title: 'Raw API access', description: 'Lets members make raw API calls through the tools below. The tool’s Raw API mode sets what those calls may do.',
      children: rawApi.length ? html`<div class="stack gap-3">${rawApi.map(t => toggleRow(t.product, `Tool mode: ${t.mode}.${t.off ? ' Members cannot make raw calls until an administrator changes it.' : ''}`, `${path}/tools/${t.name}/raw-api`, `Change ${name}’s Raw API access to ${t.product}? Changes apply to every member on the next call.`, `Allow Raw API for ${t.product}`, t.allowed))}</div>` : html`<p class="supporting">Grant a tool with raw API routes to offer this.</p>` })}
    ${panel({ title: 'Members', description: 'Give or remove this role on a person’s page, or map it from SSO groups with a role rule.',
      children: members.people.length ? html`<div class="stack gap-3">${tbl(`Members of ${name}`, ['Name', 'How', 'Status'], members.people.map(p => html`<tr>
        <th scope="row"><div class="row center gap-2"><span class="avatar" aria-hidden="true">${p.initials}</span><div class="stack gap-0"><a class="row-link" href="${p.href}"><strong>${p.name}</strong></a><span class="supporting">${p.username}</span></div></div></th>
        <td><div class="row wrap gap-1">${p.grants.map(statusBadge)}</div></td><td>${statusBadge(p.state)}</td>
      </tr>`), 'link-rows people-list')}${pagerFooter(members.pager.summary, { href: members.pager.first, label: 'First' }, { href: members.pager.next, label: 'Next' }, false)}</div>` : html`<p class="supporting">No members yet. Give this role to people on their page in People.</p>` })}
    ${panel({ title: 'Delete role', description: blocked ?? 'Deletes the role and its tool grants. This cannot be undone.',
      actions: blocked ? btn({ label: 'Delete…', variant: 'destructive', size: 'sm', disabled: true }) : actionForm({ action: path, method: 'DELETE', csrf, successUrl: '/admin/roles', successMessage: 'Role deleted.', confirmation: { consequence: `Delete ${name}? Its tool grants will be removed. This cannot be undone.`, action: 'Delete role', typedName: name }, children: html`${revisionInput(changed.revision)}${btn({ type: 'submit', label: 'Delete…', variant: 'destructive', size: 'sm' })}` }) })}
    ${sheet({ name: 'rename-role', open: rename.open, closeHref: rename.closeHref, title: 'Rename role', description: 'Renaming keeps its members and grants.', submit: 'Rename', action: path, method: 'PATCH', csrf, successMessage: 'Role renamed.', children: html`${revisionInput(changed.revision)}${textInput({ label: 'Role name', name: 'name', value: name, autoComplete: 'off', required: true })}` })}
  </div>`
}

export interface InvitationsProps {
  csrf: string, path: string, banner: { status: 'info' | 'warning', title: string, text: string, link: { href: string, label: string } } | null
  invitations: { id: string, name: string, initials: string, detail: string, username: string, provider: string, roles: string[], status: Status, expiresAt: string, actions: { resend: { open: boolean, closeHref: string, href: string }, revision: number } | null }[]
  pager: { summary: string, first: string | null, next: string | null }
  create: { open: boolean, closeHref: string, title: string, description: string, providers: { id: string, name: string, enabled: boolean }[], roles: RoleOption[], userId: string | null, displayName: string, roleMappingDeferred: boolean } | null
}

export function renderInvitations({ csrf, path, banner: b, invitations, pager, create }: InvitationsProps): RawHtml {
  const lifetime = () => textInput({ label: 'Expires in', name: 'expiresInDays', value: '7', inputMode: 'numeric', description: 'Choose 1 to 30 days.', required: true, pattern: '0*([1-9]|[12][0-9]|30)', attrs: { 'data-type': 'number' } })
  return html`<div class="stack gap-4">
    ${b ? banner({ status: b.status, role: 'status', title: b.title, description: b.text, endContent: btn({ href: b.link.href, label: b.link.label, variant: 'secondary', size: 'sm' }) }) : ''}
    ${invitations.length ? html`<div class="card card-flush"><h2 class="sr-only">Invitations</h2>${tbl('Invitations', ['Person', 'Expected username', 'Provider', 'Roles on claim', 'Status', 'Expires', { label: 'Actions', srOnly: true }], invitations.map(i => html`<tr${attrs({ 'data-invitation': i.id })}>
      <td><div class="row center gap-2"><span class="avatar" aria-hidden="true">${i.initials}</span><div class="stack gap-0"><span class="label-text">${i.name}</span><span class="supporting">${i.detail}</span></div></div></td>
      <td><code>${i.username}</code></td><td><span class="supporting">${i.provider}</span></td>
      <td>${i.roles.length ? html`<div class="row wrap gap-1">${i.roles.map(r => tokenChip(r))}</div>` : html`<span class="supporting">None</span>`}</td>
      <td>${statusBadge(i.status)}</td><td><span class="supporting">${timeEl(i.expiresAt)}</span></td>
      <td>${i.actions ? html`<div class="row center gap-1">${btn({ href: i.actions.resend.href, label: 'Resend', variant: 'ghost', size: 'sm', attrs: sheetTriggerAttrs(`sheet-resend-${i.id}`) })}${actionForm({ action: `${path}/${encodeURIComponent(i.id)}/revoke`, method: 'POST', csrf, confirmation: { consequence: 'Revoke this invitation? The link can no longer be claimed. Existing accounts and access are unchanged.', title: 'Revoke invitation', action: 'Revoke' }, children: html`${revisionInput(i.actions.revision)}${btn({ type: 'submit', label: 'Revoke', variant: 'ghost', size: 'sm' })}` })}</div>` : ''}</td>
    </tr>`), 'invitations-list')}${pagerFooter(pager.summary, { href: pager.first, label: 'First page' }, { href: pager.next, label: 'Next' })}</div>`
      : emptyCard({ title: 'No invitations yet', headingLevel: 2, description: 'Create an invitation to let someone sign in with SSO for the first time. To keep a local account’s history, open that person and choose Link to SSO.' })}
    ${create ? sheet({
      name: 'new-invitation', open: create.open, closeHref: create.closeHref, title: create.title, description: create.description,
      submit: 'Create invitation', action: path, csrf, claimLink: true, confirmAction: 'Create link',
      consequence: 'Create a one-time invitation link? It is shown once; copy it before closing the result and send it securely yourself.',
      children: html`${fieldWrap({ label: 'Provider', inputId: 'invite-provider', children: html`<select class="select" id="invite-provider" name="providerId" required>${create.providers.map(p => html`<option value="${p.id}">${p.name}${p.enabled ? '' : ' (not enabled yet)'}</option>`)}</select>` })}
        ${create.userId ? hid('userId', create.userId) : ''}${textInput({ label: 'Display name', name: 'displayName', value: create.displayName, required: true, maxLength: 256 })}
        ${textInput({ label: 'Expected username', name: 'expectedUsername', description: 'The exact preferred_username claim the provider sends: the Entra ID sign-in name, or the OpenID Connect username. It must match when the link is claimed. Accounts are never linked by email.', autoComplete: 'off', spellCheck: false, controlClassName: 'mono', required: true, maxLength: 256 })}
        ${create.roleMappingDeferred ? ssoRoleMappingNotice() : ''}${roleOptions('Roles to add when claimed', create.roles, [])}${lifetime()}`,
    }) : ''}
    ${invitations.filter(i => i.actions).map(i => sheet({ name: `resend-${i.id}`, open: i.actions!.resend.open, closeHref: i.actions!.resend.closeHref, title: 'Resend invitation', description: `A new link for ${i.name}. The old link stops working immediately.`, submit: 'Resend invitation', action: `${path}/${encodeURIComponent(i.id)}/resend`, csrf, claimLink: true, confirmAction: 'Resend', consequence: 'Replace this invitation link? The old link immediately stops working. Send the new link securely yourself.', children: html`${revisionInput(i.actions!.revision)}${lifetime()}` }))}
    ${claimLinkDialog()}
  </div>`
}
