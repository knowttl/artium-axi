import { renderAccessTable, renderChangeRoleSheet, renderCheckCall, renderRoleCard, type PersonAccessProps } from './access.js'
import { attrs, html, raw, type HtmlPart, type RawHtml } from './html.js'
import { actionForm, badge, badgeVariants, banner, btn, chk, claimLinkDialog, emptyCard, fieldWrap, filterRow, hid, icon, lastChange, moreMenu, pagerFooter, panel, revisionInput, roleOptions, sheet, ssoRoleMappingNotice, sheetTriggerAttrs, statusBadge, tbl, textInput, timeEl, tokenChip, trackedForm, type RoleOption, type Status, type Tone } from './ui.js'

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
    confirmation: { consequence: `${sessions.length === 1 ? 'The one active session ends now.' : `All ${sessions.length} active browser and CLI sessions end now.`}${sessions.some(s => s.current) ? ' This includes this browser.' : ''}`, title: 'Sign out everywhere?', action: 'Sign out everywhere' },
    children: inMenu ? btn({ type: 'submit', label: 'Sign out everywhere…', variant: 'ghost', icon: 'logout' }) : btn({ type: 'submit', label: 'Sign out everywhere', variant: 'secondary', size: 'sm' }),
  })
}

export function renderSessions({ csrf, path, sessions }: SessionsProps): RawHtml {
  return panel({
    title: 'Sessions', description: 'Browser sessions and CLI sign-ins. Revoking one ends it now and does not block a new sign-in.',
    actions: sessions.length ? renderSignOutEverywhere({ csrf, path, sessions }) : undefined,
    children: sessions.length ? html`<div class="table-wrap session-list"><table class="tbl session-table" aria-label="${sessions.length} active sessions">
      <thead><tr><th scope="col">Session</th><th scope="col">Signed in</th><th scope="col">Last browser activity</th><th scope="col">Expires</th><th scope="col"><span class="sr-only">Action</span></th></tr></thead>
      <tbody>${sessions.map(s => html`<tr>
        <th scope="row"><div class="row center gap-2">${icon(s.kind === 'browser' ? 'monitor' : 'terminal')}<div class="stack gap-0"><span class="label-text">${s.kind === 'browser' ? 'Browser' : 'CLI'}${s.current ? ' (This browser)' : ''}</span><span class="supporting"><code>${s.id}</code></span></div></div></th>
        <td data-label="Signed in">${timeEl(s.createdAt)}</td><td data-label="Last browser activity">${timeEl(s.lastSeenAt, 'Not tracked for CLI')}</td><td data-label="Expires">${timeEl(s.expiresAt)}</td>
        <td class="actions-cell">${actionForm({ action: `${path}/${encodeURIComponent(s.id)}/revoke`, method: 'POST', csrf, confirmation: { title: 'Revoke this session?', action: 'Revoke', consequence: `${s.kind === 'browser' ? 'The browser session ends now.' : 'The CLI session and all its access and refresh tokens end now.'}${s.current ? ' This signs you out now.' : ''}` }, children: btn({ type: 'submit', label: 'Revoke', variant: 'ghost', size: 'sm' }) })}</td>
      </tr>`)}</tbody>
    </table></div>` : html`<p class="supporting">No active sessions. A new session appears when they sign in.</p>`,
  })
}

/** Why a password can be refused: `localAuthenticationMethod` takes only break-glass administrators while any provider is enabled. */
const passwordNeedsBreakGlass = 'While an SSO provider is enabled, this password signs them in only after they become a break-glass admin.'
export const temporaryPasswordHint = 'At most 512 UTF-8 bytes. Share it securely; they must replace it at first sign-in.'
export interface PeopleProps {
  filters: { q: string, limit: number, selects: { name: string, label: string, value: string, options: [string, string][] }[], clear: boolean, count: string }
  people: { href: string, name: string, initials: string, username: string, you: boolean, signIn: Status, administrator: boolean, roles: { href: string, label: string }[], status: Status, enabled: boolean }[]
  empty: string, pager: { summary: string, first: string | null, next: string | null }, addUser: { open: boolean, closeHref: string, csrf: string, roles: RoleOption[], ssoEnabled: boolean }
}

export function renderPeople({ filters, people, empty, pager, addUser }: PeopleProps): RawHtml {
  return html`<div class="stack gap-4">
    ${filterRow({
      action: '/admin/users', label: 'Filter people', search: { name: 'q', label: 'Search people', value: filters.q, placeholder: 'Search name or username', maxLength: 256 },
      selects: filters.selects.map(f => ({ ...f, any: `Any ${f.label.toLowerCase()}` })), hidden: hid('limit', filters.limit), count: filters.count, clearHref: filters.clear ? '/admin/users' : null,
    })}
    ${people.length ? html`<div class="card card-flush"><h2 class="sr-only">People</h2>${tbl('People', ['Name', 'Sign-in', 'Roles', 'Status', { label: 'Open', srOnly: true }], people.map(p => html`<tr${p.enabled ? '' : raw(' class="dim"')}>
      <th scope="row"><div class="row center gap-2"><span class="avatar" aria-hidden="true">${p.initials}</span><div class="stack gap-0"><a class="row-link" href="${p.href}"><strong>${p.name}</strong></a><span class="supporting">${p.username}${p.you ? ' · you' : ''}</span></div></div></th>
      <td><div class="row wrap gap-1">${statusBadge(p.signIn)}${p.administrator ? badge('Admin', 'neutral') : ''}</div></td>
      <td>${p.roles.length ? html`<div class="row wrap gap-1">${p.roles.map(r => tokenChip(r.label, { href: r.href, className: 'row-chip' }))}</div>` : html`<span class="supporting">No roles</span>`}</td>
      <td>${statusBadge(p.status)}</td><td class="num">${icon('chev')}</td>
    </tr>`), 'link-rows people-list')}${pagerFooter(pager.summary, { href: pager.first, label: 'First page' }, { href: pager.next, label: 'Next' })}</div>`
      : emptyCard({ title: 'No matching people', description: empty, headingLevel: 2 })}
    ${sheet({
      name: 'add-user', open: addUser.open, closeHref: addUser.closeHref, title: 'Add a local user', description: addUser.ssoEnabled ? 'For a break-glass admin. Invite anyone else with SSO.' : 'For people without SSO, or a break-glass admin.',
      submit: 'Add user', action: '/v1/admin/users', csrf: addUser.csrf,
      confirmation: { title: 'Add this local user?', action: 'Add user', consequence: `${addUser.ssoEnabled ? passwordNeedsBreakGlass : 'They can sign in with the temporary password and must replace it first.'} Tool access comes from the selected role.` },
      children: html`${textInput({ label: 'Display name', name: 'displayName', required: true })}
        ${textInput({ label: 'Username', name: 'username', description: 'No spaces. It can’t be renamed later.', autoComplete: 'off', spellCheck: false, controlClassName: 'mono', required: true })}
        ${textInput({ label: 'Temporary password', name: 'temporaryPassword', type: 'password', description: temporaryPasswordHint, autoComplete: 'new-password', required: true })}
        ${roleOptions('Role', addUser.roles)}
        ${chk('administrator', 'Administrator', { desc: 'Can manage people, roles, tools and sign-in. Tool access still comes from the role.', bool: true })}`,
    })}
  </div>`
}

interface Link { href: string, label: string }
export interface PersonProps {
  identity: { initials: string, username: string, signIn: Status, state: Status, administrator: boolean }
  changed: { actor: string | null, at: string | null, revision: number }
  archived: { at: string, roles: Link[] } | null
  active: {
    csrf: string, path: string, revision: number, displayName: string, administrator: boolean, enabled: boolean, linkToSso: string | null
    menu: { auditHref: string, breakGlass: { designated: boolean } | null }, sessions: SessionsProps
    facts: { method: string, failedAttempts: number, lockedUntil: string | null, password: string | null }, passwordRefused: boolean, reset: { open: boolean, closeHref: string } | null
    access: PersonAccessProps
  } | null
}

export function renderPerson({ identity, changed, archived, active }: PersonProps): RawHtml {
  const { username } = identity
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
            ? { consequence: 'All their sessions are revoked. While SSO is enabled, their local password no longer signs them in.', title: `Remove ${username}’s break-glass designation?`, action: 'Remove designation' }
            : { consequence: 'An enabled SSO provider no longer refuses their local password. Every use is flagged in the audit log.', title: `Designate ${username} as a break-glass admin?`, action: 'Designate' },
          children: html`${revisionInput(active.revision)}${hid('breakGlass', String(!active.menu.breakGlass.designated), 'boolean')}${btn({ type: 'submit', label: active.menu.breakGlass.designated ? 'Remove break-glass designation…' : 'Make break-glass admin…', variant: 'ghost', icon: 'shield' })}`,
        }) : ''}<hr />${btn({ href: active.menu.auditHref, label: 'View in audit log', variant: 'ghost', icon: 'list' })}
      `)}</div>` : ''}
    </div>
    ${archived ? banner({ status: 'info', title: 'Archived person', description: html`Archived at ${timeEl(archived.at)}. Sign-in is blocked, all sessions are revoked, and history is retained. This page is read-only.` }) : ''}
    <div class="grid2">
      ${active ? html`<div class="stack gap-4">
        ${renderRoleCard(active.access.roleCard)}${renderAccessTable(active.access.table)}
        ${renderSessions(active.sessions)}
        ${panel({ title: 'Danger zone', children: html`<div class="stack gap-3">
          ${dangerRow(active.enabled ? 'Disable access' : 'Enable access', active.enabled ? 'Blocks sign-in and ends all their sessions now. You can enable them again later.' : 'Their account is no longer disabled. Revoked sessions stay signed out.',
            actionForm({ action: active.path, method: 'PATCH', csrf: active.csrf,
              confirmation: active.enabled ? { consequence: 'Sign-in is blocked and all their browser and CLI sessions are revoked immediately.', title: `Disable ${username}?`, action: 'Disable' } : { consequence: `Their account is no longer disabled. ${active.passwordRefused ? passwordNeedsBreakGlass + ' ' : ''}Revoked sessions stay signed out.`, title: `Enable ${username}?`, action: 'Enable' },
              children: html`${revisionInput(active.revision)}${hid('enabled', String(!active.enabled), 'boolean')}${btn({ type: 'submit', label: active.enabled ? 'Disable…' : 'Enable…', variant: active.enabled ? 'destructive' : 'secondary', size: 'sm' })}` }))}
          ${dangerRow('Archive person', 'Permanent. Hides them from People, blocks sign-in and revokes all sessions. History and role membership are kept.',
            actionForm({ action: active.path + '/archive', method: 'POST', csrf: active.csrf, successUrl: '/admin/users',
              confirmation: { title: `Archive ${username}?`, action: 'Archive', typedName: username, consequence: `All browser and CLI sessions are revoked, sign-in is blocked, and history is retained. This cannot be undone here.` },
              children: html`${revisionInput(active.revision)}${btn({ type: 'submit', label: 'Archive…', variant: 'destructive', size: 'sm' })}` }))}
        </div>` })}
      </div>` : archived ? html`<div class="stack gap-4">${panel({ title: 'Roles', description: 'Membership is retained. This account stays archived.', children: html`${archived.roles.length ? html`<div class="row wrap gap-1">${archived.roles.map(l => tokenChip(l.label, { href: l.href, className: 'row-chip' }))}</div>` : html`<p class="supporting">No retained roles remain.</p>`}` })}</div>` : ''}
      <div class="stack gap-4">
        ${active ? html`
          ${renderCheckCall(active.access.check)}
          ${panel({ title: 'Profile', children: trackedForm({ action: active.path, method: 'PATCH', csrf: active.csrf,
            confirmation: { consequence: 'A changed display name or administrator setting applies immediately.', title: `Save ${username}’s profile?`, action: 'Save profile' },
            children: html`<div class="stack gap-3">${revisionInput(active.revision)}${textInput({ label: 'Display name', name: 'displayName', value: active.displayName, required: true })}${chk('administrator', 'Administrator', { desc: 'Manage people, roles, tools and sign-in. Changes immediately.', checked: active.administrator, bool: true })}</div>` }) })}
          ${panel({ title: 'Sign-in', children: html`<div class="stack gap-3"><dl class="kv"><dt>Method</dt><dd>${active.facts.method}</dd><dt>Failed sign-ins</dt><dd>${active.facts.failedAttempts}</dd><dt>Locked</dt><dd>${active.facts.lockedUntil === null ? 'No' : html`Until ${timeEl(active.facts.lockedUntil)}`}</dd>${active.facts.password !== null ? html`<dt>Password</dt><dd>${active.facts.password}</dd>` : ''}</dl>
            ${active.menu.breakGlass && !active.menu.breakGlass.designated ? html`<p class="supporting">Make break-glass admin, under More actions, keeps an enabled SSO provider from refusing this password. Reserve it for emergency access.</p>` : ''}
            ${active.facts.lockedUntil !== null ? actionForm({ action: active.path + '/unlock', method: 'POST', csrf: active.csrf, confirmation: { consequence: 'Their failed sign-in attempts and lockout are cleared. Their password and sessions stay unchanged.', title: `Unlock ${username}?`, action: 'Unlock' }, children: btn({ type: 'submit', label: 'Unlock', variant: 'secondary', size: 'sm', icon: 'unlock' }) }) : ''}</div>` })}
        ` : ''}${lastChange(changed.actor, changed.at)}
      </div>
    </div>
    ${active?.access.changeRole ? renderChangeRoleSheet(active.access.changeRole) : ''}
    ${active?.reset ? sheet({
      name: 'reset-password', open: active.reset.open, closeHref: active.reset.closeHref, title: 'Reset password', description: `Set a new temporary password for ${username}.`,
      submit: 'Reset password', action: active.path + '/password-reset', csrf: active.csrf,
      confirmation: { title: `Reset ${username}’s password?`, action: 'Reset password', consequence: active.passwordRefused ? `All their sessions are revoked. ${passwordNeedsBreakGlass}` : 'All their sessions are revoked and they must change the temporary password on next sign-in.' },
      children: html`${textInput({ label: 'Temporary password', name: 'temporaryPassword', type: 'password', description: temporaryPasswordHint, autoComplete: 'new-password', required: true })}${banner({ status: 'warning', title: 'All their sessions end', description: active.passwordRefused ? `They are signed out everywhere. ${passwordNeedsBreakGlass}` : 'They are signed out everywhere and must change the temporary password at their next sign-in.' })}`,
    }) : ''}
  </div>`
}

export interface RolesProps {
  roles: { href: string, name: string, tools: { name: string, enabled: boolean }[], members: number, rules: number }[]
  filters: { q: string, count: string }, pager: { summary: string, first: string | null, next: string | null }, newRole: { open: boolean, closeHref: string, csrf: string }
}

export function renderRoles({ roles, filters, pager, newRole }: RolesProps): RawHtml {
  const toolChips = (tools: RolesProps['roles'][number]['tools']) => {
    if (!tools.length) return html`<span class="supporting">No tools yet</span>`
    const shown = tools.length > 4 ? 3 : 4, rest = tools.slice(shown).map(t => t.name).join(', ')
    return html`<div class="row wrap gap-1">${tools.slice(0, shown).map(t => t.enabled ? tokenChip(t.name) : html`<span title="Tool disabled">${tokenChip(t.name, { dotOff: true })}<span class="sr-only"> (disabled)</span></span>`)}${rest ? html`<span title="${rest}">${tokenChip(`+${tools.length - shown}`)}<span class="sr-only"> more: ${rest}</span></span>` : ''}</div>`
  }
  return html`<div class="stack gap-4">
    ${filterRow({ action: '/admin/roles', label: 'Filter roles', search: { name: 'q', label: 'Search roles', value: filters.q, placeholder: 'Search roles', maxLength: 100 }, count: filters.count, clearHref: filters.q ? '/admin/roles' : null })}
    ${roles.length ? html`<div class="card card-flush"><h2 class="sr-only">Roles</h2>${tbl('Roles and tool grants', ['Role', 'Tools', { label: 'Members', cls: 'count' }, { label: 'SSO rules', cls: 'count' }, { label: 'Open', srOnly: true }], roles.map(r => html`<tr>
      <th scope="row"><a class="row-link" href="${r.href}"><strong>${r.name}</strong></a></th><td>${toolChips(r.tools)}</td>
      <td class="count" data-label="Members">${r.members}</td><td class="${r.rules ? 'count' : 'count faint'}" data-label="SSO rules">${r.rules}</td><td class="num">${icon('chev')}</td>
    </tr>`), 'link-rows roles-list')}<div class="card-note row center gap-2"><span class="dot off" aria-hidden="true"></span><span class="supporting">Grey dot: the tool is disabled, so members can't use it yet.</span></div>${pagerFooter(pager.summary, { href: pager.first, label: 'First' }, { href: pager.next, label: 'Next' })}</div>`
      : filters.q ? emptyCard({ title: 'No roles match', headingLevel: 2, description: `No role name contains "${filters.q}".`, actions: btn({ href: '/admin/roles', label: 'Clear', variant: 'secondary' }) })
      : emptyCard({ title: 'No roles yet', headingLevel: 2, description: 'A role sets what its members can do on each tool instance and SSH host. Create one, set its access, then give it to people.', actions: btn({ href: '/admin/roles?sheet=new-role', label: 'New role', variant: 'primary', icon: 'plus', attrs: sheetTriggerAttrs('sheet-new-role') }) })}
    ${sheet({ name: 'new-role', open: newRole.open, closeHref: newRole.closeHref, title: 'New role', description: 'Name it for the people who need it, such as Read-only analysts. You set its access next.', submit: 'Create role', action: '/v1/admin/roles', csrf: newRole.csrf, successUrl: '/admin/roles/{id}', successMessage: 'Role created. Set its access next.', children: textInput({ label: 'Role name', name: 'name', autoComplete: 'off', required: true }) })}
  </div>`
}

export interface InvitationsProps {
  csrf: string, path: string, banner: { status: 'info' | 'warning', title: string, text: string, link: { href: string, label: string } } | null
  invitations: { id: string, name: string, initials: string, detail: string, username: string, provider: string, roles: string[], status: Status, expiresAt: string, actions: { resend: { open: boolean, closeHref: string, href: string }, revision: number } | null }[]
  pager: { summary: string, first: string | null, next: string | null }
  create: { open: boolean, closeHref: string, title: string, description: string, providers: { id: string, name: string, enabled: boolean }[], roles: RoleOption[], userId: string | null, displayName: string } | null
}

export function renderInvitations({ csrf, path, banner: b, invitations, pager, create }: InvitationsProps): RawHtml {
  const lifetime = () => textInput({ label: 'Expires in', name: 'expiresInDays', value: '7', inputMode: 'numeric', description: 'Choose 1 to 30 days.', required: true, pattern: '0*([1-9]|[12][0-9]|30)', attrs: { 'data-type': 'number' } })
  return html`<div class="stack gap-4">
    ${b ? banner({ status: b.status, role: 'status', title: b.title, description: b.text, endContent: btn({ href: b.link.href, label: b.link.label, variant: 'secondary', size: 'sm' }) }) : ''}
    ${invitations.length ? html`<div class="card card-flush"><h2 class="sr-only">Invitations</h2>${tbl('Invitations', ['Person', 'Expected username', 'Provider', 'Saved role', 'Status', 'Expires', { label: 'Actions', srOnly: true }], invitations.map(i => html`<tr${attrs({ 'data-invitation': i.id })}>
      <td><div class="row center gap-2"><span class="avatar" aria-hidden="true">${i.initials}</span><div class="stack gap-0"><span class="label-text">${i.name}</span><span class="supporting">${i.detail}</span></div></div></td>
      <td><code>${i.username}</code></td><td><span class="supporting">${i.provider}</span></td>
      <td>${i.roles.length ? html`<div class="row wrap gap-1">${i.roles.map(r => tokenChip(r))}</div>` : html`<span class="supporting">None</span>`}</td>
      <td>${statusBadge(i.status)}</td><td><span class="supporting">${timeEl(i.expiresAt)}</span></td>
      <td>${i.actions ? html`<div class="row center gap-1">${btn({ href: i.actions.resend.href, label: 'Resend', variant: 'ghost', size: 'sm', attrs: sheetTriggerAttrs(`sheet-resend-${i.id}`) })}${actionForm({ action: `${path}/${encodeURIComponent(i.id)}/revoke`, method: 'POST', csrf, confirmation: { consequence: 'The link can no longer be claimed. Existing accounts and access are unchanged.', title: 'Revoke this invitation?', action: 'Revoke' }, children: html`${revisionInput(i.actions.revision)}${btn({ type: 'submit', label: 'Revoke', variant: 'ghost', size: 'sm' })}` })}</div>` : ''}</td>
    </tr>`), 'invitations-list')}${pagerFooter(pager.summary, { href: pager.first, label: 'First page' }, { href: pager.next, label: 'Next' })}</div>`
      : emptyCard({ title: 'No invitations yet', headingLevel: 2, description: 'Create an invitation to let someone sign in with SSO for the first time. To keep a local account’s history, open that person and choose Link to SSO.' })}
    ${create ? sheet({
      name: 'new-invitation', open: create.open, closeHref: create.closeHref, title: create.title, description: create.description,
      submit: 'Create invitation', action: path, csrf, claimLink: true,
      confirmation: { title: 'Create a one-time invitation link?', action: 'Create link', consequence: 'It is shown once.' },
      children: html`${fieldWrap({ label: 'Provider', inputId: 'invite-provider', children: html`<select class="select" id="invite-provider" name="providerId" required>${create.providers.map(p => html`<option value="${p.id}">${p.name}${p.enabled ? '' : ' (not enabled yet)'}</option>`)}</select>` })}
        ${create.userId ? hid('userId', create.userId) : ''}${textInput({ label: 'Display name', name: 'displayName', value: create.displayName, required: true, maxLength: 256 })}
        ${textInput({ label: 'Expected username', name: 'expectedUsername', description: 'The exact preferred_username claim the provider sends: the Entra ID sign-in name, or the OpenID Connect username. It must match when the link is claimed. Accounts are never linked by email.', autoComplete: 'off', spellCheck: false, controlClassName: 'mono', required: true, maxLength: 256 })}
        ${ssoRoleMappingNotice()}${roleOptions('Role to save for later', create.roles)}${lifetime()}`,
    }) : ''}
    ${invitations.filter(i => i.actions).map(i => sheet({ name: `resend-${i.id}`, open: i.actions!.resend.open, closeHref: i.actions!.resend.closeHref, title: 'Resend invitation', description: `A new link for ${i.name}. The old link stops working immediately.`, submit: 'Resend invitation', action: `${path}/${encodeURIComponent(i.id)}/resend`, csrf, claimLink: true, confirmation: { title: 'Resend this invitation?', action: 'Resend', consequence: 'The old link stops working immediately. The new link is shown once.' }, children: html`${revisionInput(i.actions!.revision)}${lifetime()}` }))}
    ${claimLinkDialog()}
  </div>`
}
