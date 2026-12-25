import { renderYourAccess, type YourAccessProps } from './access.js'
import { renderCredentialEditor, type CredentialEditorProps } from './credentials.js'
import { html, raw, type HtmlPart, type RawHtml } from './html.js'
import { renderSessions, type SessionsProps } from './pages-core.js'
import { actionForm, badge, banner, btn, copyBlock, copyField, createdTokenDialog, emptyState, fieldWrap, hid, icon, lastChange, moreMenu, panel, revisionInput, sheet, sheetCancel, sheetFrame, sheetTriggerAttrs, ssoRoleMappingNotice, statusBadge, tabsNav, tbl, textInput, timeEl, trackedForm, type Status, type TabLink } from './ui.js'

export interface ProviderFieldsProps { kind: 'entra' | 'oidc', name: string, identifier: string }
export function renderProviderFields({ kind, name, identifier }: ProviderFieldsProps): RawHtml {
  return html`<div class="stack gap-3">${kind === 'oidc' ? hid('kind', 'oidc') : ''}
    ${textInput({ label: 'Provider name', id: 'provider-name', name: 'name', value: name, description: 'Shown on the sign-in button.', required: true, maxLength: 256 })}
    ${kind === 'entra'
      ? textInput({ label: 'Directory (tenant) ID', id: 'provider-tenantId', name: 'tenantId', value: identifier, description: 'The directory tenant UUID of a single-tenant app. Changing it removes the stored credential and requires a new one.', controlClassName: 'mono', required: true })
      : textInput({ label: 'Issuer URL', id: 'provider-issuer', name: 'issuer', type: 'url', value: identifier, description: 'The exact HTTPS issuer, for example https://identity.example. Discovery reads its OpenID configuration over verified TLS at sign-in and does not follow redirects. Changing it removes the stored credential and requires a new one.', controlClassName: 'mono', required: true })}
  </div>`
}

export const addProviderOpenerId = 'add-provider-opener'
const emptyStateOpenerId = 'add-provider-empty-state', addProviderQuery = ['add', 'addFrom'] as const
export interface SignInProps {
  summaries: { label: string, value: string, detail: string, warning: boolean, action: { href: string, label: string } | null }[]
  providers: { href: string, name: string, initials: string, kind: string, issuer: string, configured: boolean, enabled: boolean }[]
  addHref: string, add: { open: 'choose' | 'entra' | 'oidc' | null, fromEmptyState?: boolean, closeHref: string, csrf: string }
}

export function renderSignIn({ summaries, providers, addHref, add }: SignInProps): RawHtml {
  const returnFocusId = add.fromEmptyState ? emptyStateOpenerId : addProviderOpenerId
  const kinds = [
    { value: 'entra', name: 'Microsoft Entra ID', detail: 'Single-tenant app registration. Uses the directory tenant ID. Role rules match app roles.' },
    { value: 'oidc', name: 'OpenID Connect', detail: 'Any standards-compliant provider, using its exact HTTPS issuer. Role rules match any claim.' },
  ]
  const addSheet = !add.open ? '' : add.open === 'choose' ? sheetFrame({
    name: 'add-provider', open: true, query: addProviderQuery, returnFocusId, closeHref: add.closeHref,
    title: 'Add a sign-in provider', description: 'Pick the kind of identity provider. You configure its credential and rules next.',
    children: html`<form action="${add.closeHref}" method="get">${add.fromEmptyState ? hid('addFrom', 'empty') : ''}<fieldset data-hydration-gate="" disabled><div class="sheet-body"><fieldset class="options"><legend class="sr-only">Kind of identity provider</legend>${kinds.map(k => html`<label class="option"><input type="radio" name="add" value="${k.value}"${k.value === 'entra' ? raw(' checked') : ''} /><div><strong>${k.name}</strong><span>${k.detail}</span></div></label>`)}</fieldset></div><div class="sheet-foot">${sheetCancel(add.closeHref)}${btn({ type: 'submit', label: 'Continue', variant: 'primary' })}</div></fieldset></form>`,
  }) : sheet({
    name: `add-${add.open}`, open: true, query: addProviderQuery, returnFocusId, closeHref: add.closeHref,
    title: add.open === 'entra' ? 'Add an Entra ID provider' : 'Add an OpenID Connect provider',
    description: 'The provider starts disabled. Save its credential and test break-glass access before enabling it.',
    submit: 'Add provider', action: '/v1/admin/sso/providers', csrf: add.csrf,
    confirmation: { title: 'Add this provider?', action: 'Add provider', consequence: 'It starts disabled.' }, successUrl: add.closeHref, children: renderProviderFields({ kind: add.open, name: '', identifier: '' }),
  })
  return html`<div class="stack gap-4">${ssoRoleMappingNotice()}
    <section aria-labelledby="sign-in-summary"><h2 class="sr-only" id="sign-in-summary">Summary</h2><div class="stat-grid">
      ${summaries.map(s => html`<div class="card" role="region" aria-label="${s.label}"><div class="card-body stack gap-1"><span class="label-text">${s.label}</span><p class="large-text">${s.warning ? badge(s.value, 'warning') : html`<strong>${s.value}</strong>`}</p><p class="supporting">${s.detail}</p>${s.action ? html`<div class="row">${btn({ href: s.action.href, label: s.action.label, variant: 'secondary', size: 'sm' })}</div>` : ''}</div></div>`)}
    </div></section>
    ${panel({ title: 'Providers', description: 'New providers start disabled.',
      children: providers.length ? tbl('Providers', ['Provider', 'Status', { label: 'Open', srOnly: true }], providers.map(p => html`<tr data-provider="${p.href}">
        <td><div class="row center gap-2"><span class="tool-ico" aria-hidden="true">${p.initials}</span><div class="stack gap-0"><a href="${p.href}"><strong>${p.name}</strong></a><span class="supporting">${p.kind} · <code>${p.issuer}</code></span></div></div></td>
        <td data-label="Status"><div class="row wrap gap-1">${!p.configured ? badge('Needs credential', 'warning') : ''}${badge(p.enabled ? 'Enabled' : 'Disabled', p.enabled ? 'success' : 'neutral')}</div></td>
        <td>${btn({ href: p.href, label: `${p.enabled ? 'Open' : 'Continue setup of'} ${p.name}`, children: p.enabled ? 'Open' : 'Continue setup', variant: 'secondary', size: 'sm' })}</td>
      </tr>`), 'providers-list') : emptyState({ title: 'No providers yet', headingLevel: 3, description: 'Add one, then save its credential.', actions: btn({ id: emptyStateOpenerId, href: `${addHref}&addFrom=empty`, label: 'Add provider', variant: 'secondary', size: 'sm', icon: 'plus' }) }) })}
    ${addSheet}
  </div>`
}

export interface SignInMatchesProps { people: { href: string, name: string, initials: string, claimsAt: string }[], note: string }
export function renderSignInMatches({ people, note }: SignInMatchesProps): RawHtml {
  return html`<div class="stack gap-4">${ssoRoleMappingNotice()}
    <div class="card${people.length ? ' card-flush' : ''}" role="region" aria-label="Matching people"><h2 class="sr-only">Matching people</h2>
      ${people.length ? tbl(`${people.length} matching ${people.length === 1 ? 'person' : 'people'}`, ['Person', 'Claims recorded'], people.map(p => html`<tr><th scope="row"><div class="row center gap-2"><span class="avatar" aria-hidden="true">${p.initials}</span><a href="${p.href}">${p.name}</a></div></th><td><span class="supporting">${timeEl(p.claimsAt)}</span></td></tr>`)) : html`<div class="card-body"><p>No one matches this rule in the saved sign-in claims.</p></div>`}
    </div>${banner({ status: 'info', role: 'status', title: 'Where matches come from', description: note })}
  </div>`
}

export interface RuleSheet { id: string | null, claim: string, value: string, roleId: string, revision: number, changed: { actor: string | null, at: string | null, revision: number } | null }
export interface RoleRulesProps {
  providerId: string, kind: 'entra' | 'oidc', roles: { id: string, name: string }[]
  rules: { id: string, claim: string, value: string, roleId: string, roleName: string, tools: string[], matches: number, revision: number }[], addOpen: boolean, edit: RuleSheet | null
}
const rulesPath = '/v1/admin/sso/role-rules', ruleQuery = ['rule'] as const

export function renderRoleRules({ csrf, page, rules: { providerId, kind, roles, rules, addOpen, edit } }: { csrf: string, page: string, rules: RoleRulesProps }): RawHtml {
  const back = `${page}?tab=rules`
  const ruleForm = (rule: RuleSheet, p: string) => html`<div class="stack gap-3">
    ${rule.id ? revisionInput(rule.revision) : ''}${hid('providerId', providerId)}${rule.changed ? lastChange(rule.changed.actor, rule.changed.at) : ''}
    ${kind === 'entra' ? html`${hid('claim', 'roles')}<p class="supporting">Claim: <code>roles</code> (Entra app roles)</p>`
      : textInput({ label: 'Claim name', id: `${p}-claim`, name: 'claim', value: rule.claim, controlClassName: 'mono', autoComplete: 'off', spellCheck: false, description: 'An exact top-level claim name, for example groups. Dots are literal, not nested paths. String values and strings in arrays match exactly; other values are ignored.', required: true, maxLength: 256 })}
    ${textInput({ label: 'Claim value', id: `${p}-value`, name: 'value', value: rule.value, controlClassName: 'mono', autoComplete: 'off', spellCheck: false, description: kind === 'entra' ? 'The app role value, for example Artium.Readers, rather than its display name.' : 'The exact, case-sensitive value, for example Readers.', required: true, maxLength: 256 })}
    ${fieldWrap({ label: 'Artium role', inputId: `${p}-role`, descriptionId: `${p}-role-hint`, description: 'The rule is saved with this role and gives nothing yet. A rule never makes anyone an administrator.', children: html`<select id="${p}-role" name="roleId" class="select" aria-describedby="${p}-role-hint" required><option value="">Choose a role</option>${roles.map(r => html`<option value="${r.id}"${r.id === rule.roleId ? raw(' selected') : ''}>${r.name}</option>`)}</select>` })}
  </div>`
  return html`<div class="stack gap-4">
    ${panel({ title: 'Role rules', description: `Save an Artium role for an exact, case-sensitive value in ${kind === 'entra' ? 'the Entra roles claim' : 'any named claim'}. Rules are saved for later and give nothing yet.`,
      actions: roles.length ? btn({ href: `${back}&rule=new`, label: 'Add rule', variant: 'secondary', size: 'sm', icon: 'plus', attrs: sheetTriggerAttrs('sheet-add-rule') }) : undefined,
      children: html`<div class="stack gap-3">${rules.length ? tbl('Role rules', ['Rule', 'Saved role', 'People', { label: 'Actions', srOnly: true }], rules.map(r => html`<tr data-rule="${r.id}">
        <th scope="row"><code>${r.claim}</code> contains <code>${r.value}</code></th>
        <td class="rule-grants"><div class="stack gap-0"><a href="/admin/roles/${r.roleId}">${r.roleName}</a><span class="supporting">${r.tools.join(', ') || 'No tools granted'} · gives nothing yet</span></div></td>
        <td><a class="link" href="${page}/matches/${encodeURIComponent(r.id)}" data-who-matches="">${r.matches} ${r.matches === 1 ? 'match' : 'matches'}</a></td>
        <td class="actions-cell"><div class="row end">${moreMenu('Rule actions', html`${btn({ href: `${page}?tab=rules&rule=${encodeURIComponent(r.id)}`, label: 'Edit rule', variant: 'ghost', icon: 'pen' })}<hr />${actionForm({ action: `${rulesPath}/${r.id}`, method: 'DELETE', csrf, confirmation: { title: 'Remove this rule?', action: 'Remove rule', typedName: r.value, consequence: 'Anyone whose role this rule set earlier loses that role immediately. Roles set by hand stay. This cannot be undone.' }, children: html`${revisionInput(r.revision)}${btn({ type: 'submit', label: 'Remove rule', variant: 'ghost', className: 'danger', icon: 'trash' })}` })}`, { id: `rule-actions-${r.id}`, sm: true })}</div></td>
      </tr>`), 'rules-list') : emptyState({ title: 'No role rules yet', headingLevel: 3, description: roles.length ? 'A rule is saved for later and gives nothing yet.' : 'Create an Artium role on the Roles page before adding rules.', actions: roles.length ? undefined : btn({ href: '/admin/roles', label: 'Create an Artium role', variant: 'secondary', size: 'sm' }) })}
      <p class="supporting">Rules are saved for later. Signing in gives nobody a role yet, so give each person a role on their person page. Changing or removing a rule immediately removes a role it set earlier, and roles set by hand stay. Match counts use enabled people’s last successful sign-in claims, not a live directory.</p></div>` })}
    ${roles.length ? sheet({ name: 'add-rule', open: addOpen, query: ruleQuery, closeHref: back, title: 'Add rule', description: 'The rule is saved for later. It gives nobody the role yet.', submit: 'Add rule', action: rulesPath, csrf, confirmation: { title: 'Add this rule?', action: 'Add rule', consequence: 'The rule is saved for later and gives nothing yet. Matching people still need a role from an administrator.' }, successUrl: back, children: ruleForm({ id: null, claim: 'groups', value: '', roleId: '', revision: 0, changed: null }, 'add-rule') }) : ''}
    ${edit ? sheet({ name: 'edit-rule', open: true, query: ruleQuery, returnFocusId: `rule-actions-${edit.id}`, closeHref: back, title: 'Edit rule', description: 'The rule is saved for later. It gives nobody the role yet.', submit: 'Save rule', action: `${rulesPath}/${edit.id}`, method: 'PATCH', csrf, successUrl: back, trackChanges: true, confirmation: { title: 'Save this rule?', action: 'Save rule', consequence: 'Changing its claim name, value or role immediately removes the role from anyone whose role this rule set earlier. Roles set by hand stay. The changed rule gives nothing yet.' }, children: ruleForm(edit, 'edit-rule') }) : ''}
  </div>`
}

export interface ProviderCredentialProps { configured: boolean, revision: number, changed: { actor: string | null, at: string | null, revision: number } | null, editor: CredentialEditorProps }
export interface ProviderProps {
  csrf: string, page: string, api: string, tab: 'setup' | 'settings' | 'rules' | 'credential', tabs: TabLink[], rules: RoleRulesProps | null, credential: ProviderCredentialProps | null
  initials: string, kind: 'entra' | 'oidc', kindLabel: string, name: string, issuer: string, tenantId: string | null, enabled: boolean, revision: number
  changed: { actor: string | null, at: string | null, revision: number }, credentialConfigured: boolean, breakGlass: boolean, problems: string[], activationConsequence: string, redirectUri: string, logoutUri: string
}

export function renderProvider({ csrf, page, api, tab, tabs, rules, credential, initials, kind, kindLabel, name, issuer, tenantId, enabled, revision, changed, credentialConfigured, breakGlass, problems, activationConsequence, redirectUri, logoutUri }: ProviderProps): RawHtml {
  const activation = !enabled && problems.length
    ? btn({ type: 'button', label: 'Enable sign-in', variant: 'primary', disabled: true })
    : actionForm({ action: `${api}/activation`, method: 'PATCH', csrf, confirmation: { title: `${enabled ? 'Disable' : 'Enable'} sign-in with ${name}?`, action: enabled ? 'Disable sign-in' : 'Enable sign-in', consequence: activationConsequence }, children: html`${revisionInput(revision)}${hid('enabled', String(!enabled), 'boolean')}${btn({ type: 'submit', label: enabled ? 'Disable sign-in' : 'Enable sign-in', variant: enabled ? 'secondary' : 'primary' })}` })
  let body: RawHtml
  if (rules) body = renderRoleRules({ csrf, page, rules })
  else if (credential) body = trackedForm({ action: `${api}/credential`, method: 'PATCH', csrf, confirmation: { title: `Save the credential for ${name}?`, action: 'Save credential', consequence: 'The credential is encrypted and this provider is disabled. Omitted secrets are kept only for the same identity.' },
    children: panel({ title: 'App credential', description: credential.configured ? 'Saved. Secrets are never displayed.' : 'Not saved yet. Secrets are never displayed.', actions: badge(credential.configured ? 'Saved' : 'Needs credential', credential.configured ? 'success' : 'warning'),
      children: html`<div class="stack gap-3">${credential.changed ? lastChange(credential.changed.actor, credential.changed.at) : ''}<p class="supporting">Certificate authentication is preferred. Upload one PEM containing the certificate and matching unencrypted private key; the SHA-256 fingerprint is calculated automatically. Client secrets are accepted but are less secure than certificates.</p>${revisionInput(credential.revision)}${hid('expectedProviderRevision', revision, 'number')}${renderCredentialEditor(credential.editor)}<p class="supporting">Saving disables this provider. Review its configuration, then enable it again.</p></div>` }) })
  else if (tab === 'setup') {
    const credHref = `${page}?tab=credential`, rulesHref = `${page}?tab=rules`, redirect = copyField('Redirect URI', redirectUri)
    const bg = (extra: string) => ({ done: breakGlass, title: 'Have a break-glass admin ready', detail: html`<p>A separate enabled local administrator with a permanent password, tested in another browser.${extra} <a class="link" href="/admin/users?source=local">Open People</a></p>` })
    const steps: { done: boolean, title: string, detail: HtmlPart }[] = kind === 'oidc' ? [
      { done: true, title: 'Save the issuer', detail: html`<p><span class="mono">${issuer}</span>. Discovery runs at sign-in, not while saving.</p>` },
      { done: false, title: 'Register Artium as a confidential web app', detail: html`<p>Authorization code with PKCE S256, RS256 ID tokens and scopes openid and profile. Register this exact redirect URI:</p>${redirect}` },
      { done: credentialConfigured, title: 'Save the app credential', detail: html`<p>private_key_jwt with an RSA certificate (preferred), or a client secret for client_secret_post or client_secret_basic, preferring client_secret_post when discovered. The client ID is the provider’s application identifier. <a class="link" href="${credHref}">Open Credential</a></p>` },
      { done: false, title: 'Include the claims Artium needs', detail: html`<p><code>preferred_username</code> in ID tokens for invitations, compared exactly, and <code>auth_time</code> for fresh CLI sign-in and identity confirmation. Account identity uses the immutable issuer and sub claims.</p>` },
      bg(''),
      { done: false, title: 'Prepare access', detail: html`<p>Create <a class="link" href="/admin/invitations">invitations</a>. A person who claims one needs a role from an administrator. <a class="link" href="${rulesHref}">Role rules</a> are saved for later and give nothing yet.</p>` },
      { done: enabled, title: 'Enable, then test in a separate browser', detail: html`<p>Claim an invitation, sign in and approve a CLI sign-in while the break-glass session stays open.</p>` },
    ] : [
      { done: true, title: 'Save the directory tenant', detail: html`<p>Tenant <span class="mono">${tenantId}</span>. Register the app in Microsoft Entra ID for accounts in this organizational directory only.</p>` },
      { done: false, title: 'Add a Web platform redirect URI', detail: html`<p>Use the public HTTPS address people use for Artium; check it before copying.</p>${redirect}` },
      { done: credentialConfigured, title: 'Save the app credential', detail: html`<p>Upload the public certificate under Certificates &amp; secrets, then save its RSA private key and certificate as one PEM. A client secret is also accepted. <a class="link" href="${credHref}">Open Credential</a></p>` },
      { done: false, title: 'Define app roles', detail: html`<p>Allowed member types Users/Groups, with exact values such as <code>Artium.Readers</code>. You can save Artium roles for them in <a class="link" href="${rulesHref}">Role rules</a>, which give nothing yet.</p>` },
      { done: false, title: 'Require assignment', detail: html`<p>In the enterprise application, set Assignment required to Yes and assign people or groups to app roles. Group assignment needs Entra ID P1 or P2; otherwise assign people directly. Scopes openid and profile are enough; no Graph permission is needed.</p>` },
      bg(' Keep offline recover-admin access available.'),
      { done: false, title: 'Prepare invitations', detail: html`<p>Create <a class="link" href="/admin/invitations">invitations</a>, including a link invitation for an existing administrator who will use SSO. A person who claims one needs a role from an administrator. No account is created automatically from a matching role or email.</p>` },
      { done: enabled, title: 'Enable, then test in a separate browser', detail: html`<p>Test one invitation claim and one Microsoft sign-in while the break-glass browser stays open. Give the test person a role and confirm the expected tools. Disabling every provider restores ordinary local password sign-in.</p>` },
    ]
    const cur = steps.findIndex(s => !s.done)
    const readiness = enabled ? banner({ status: 'success', role: 'status', title: 'Sign-in is enabled', description: 'Saving provider settings or the credential disables this provider until you enable it again.' })
      : !problems.length ? banner({ status: 'info', role: 'status', title: 'Ready to enable', description: 'Credential configuration and a usable break-glass administrator are present.' })
      : banner({ status: 'warning', role: 'status', title: 'Not ready to enable', description: problems.join(' ') })
    body = html`<div class="split has-aside">
      ${panel({ title: 'Set up this provider', description: 'Work top to bottom. Artium ticks the steps it can check.', children: html`<ol class="vsteps">${steps.map((s, i) => html`<li class="vstep${s.done ? ' done' : i === cur ? ' current' : ''}"><span class="mark">${s.done ? html`${icon('check')}<span class="sr-only">Done:</span>` : i + 1}</span><div><strong>${s.title}</strong>${s.detail}</div></li>`)}</ol>` })}
      <div class="stack gap-4">${readiness}<p class="supporting">These checks validate local configuration only. They cannot verify the provider’s app registration, credential acceptance or access policies.</p>${panel({ title: 'What enabling does', description: 'People sign in with this provider. Local passwords then work only for designated break-glass administrators, and every such use is flagged in the audit log. Disabling every provider restores passwords for every local account.' })}${panel({ title: 'Optional sign-out', description: 'If the provider supports end-session, register this post-logout URI. Artium sign-out always ends its own session first.', children: copyField('Post-logout URI', logoutUri) })}</div>
    </div>`
  } else body = trackedForm({ action: api, method: 'PATCH', csrf, confirmation: { title: `Save the settings for ${name}?`, action: 'Save provider settings', consequence: 'This provider is disabled. A changed tenant or issuer removes the stored credential.' },
    children: panel({ title: 'Provider settings', description: 'Saving disables this provider. Review its configuration, then enable it again.', children: html`<div class="stack gap-3">${lastChange(changed.actor, changed.at)}${revisionInput(revision)}${renderProviderFields({ kind, name, identifier: kind === 'entra' ? tenantId ?? '' : issuer })}</div>` }) })
  return html`<div class="stack gap-4">
    <div class="row between center wrap gap-3"><div class="row center gap-3"><span class="tool-ico lg" aria-hidden="true">${initials}</span><div class="row center wrap gap-2 provider-identity"><span>${kindLabel} · <code>${issuer}</code></span>${badge(enabled ? 'Enabled' : 'Disabled', enabled ? 'success' : 'neutral')}</div></div>${activation}</div>
    ${tabsNav('Sections', tabs)}${ssoRoleMappingNotice()}${body}
  </div>`
}

type TokenScope = { tool: string, instances?: string[], commands?: string[], apiWrites?: true }[]
type TokenRow = { id: string, label: string, creator?: string, writable: boolean, singleUse: boolean, expiresAt: string, status: Status, revocable: boolean, scope: TokenScope }
export interface TokensProps { csrf: string, settings: { mintingEnabled: boolean, maxLifetimeHours: number, ssoWindowDays: number }, tokens: (TokenRow & { creator: string })[] }

const tokenTable = (ariaLabel: string, tokens: TokenRow[], revokeBase: string, csrf: string, withCreator: boolean) =>
  tbl(ariaLabel, withCreator ? ['Label', 'Creator', 'Access', 'Expires', 'Status', { label: 'Actions', srOnly: true }] : ['Label', 'Access', 'Expires', 'Status', { label: 'Actions', srOnly: true }],
    tokens.map(t => html`<tr data-token="${t.id}">
      <th scope="row"><div class="stack gap-0"><span class="label-text">${t.label}</span><span class="supporting"><code>${t.id}</code></span></div></th>
      ${withCreator ? html`<td data-label="Creator">${t.creator}</td>` : ''}
      <td class="token-access"><div class="stack gap-1"><span>${t.writable ? 'Writes allowed' : 'Read-only'} · ${t.singleUse ? 'Single use' : 'Reusable'}</span><ul class="token-scope">${t.scope.map(i => html`<li>${i.tool}${i.instances ? ` (instances: ${i.instances.join(', ')})` : ''}: ${i.commands ? i.commands.join(', ') : 'Tool-wide'}${i.apiWrites ? ' (API write grant)' : ''}</li>`)}</ul></div></td>
      <td data-label="Expires">${timeEl(t.expiresAt)}</td><td>${statusBadge(t.status)}</td>
      <td class="actions-cell">${t.revocable ? actionForm({ action: `${revokeBase}/${encodeURIComponent(t.id)}/revoke`, method: 'POST', csrf, confirmation: { title: 'Revoke this token?', action: 'Revoke', consequence: 'Its sessions end now.' }, children: btn({ type: 'submit', label: 'Revoke', variant: 'secondary', size: 'sm', className: 'revoke' }) }) : ''}</td>
    </tr>`), 'tokens-list')

export function renderTokens({ csrf, settings, tokens }: TokensProps): RawHtml {
  return html`<div class="stack gap-4">
    ${panel({ title: 'Settings', description: 'Control new token creation.', children: trackedForm({ action: '/v1/admin/token-settings', method: 'PATCH', csrf, bodyMode: 'token-settings', confirmation: { title: 'Save these token settings?', action: 'Save settings', consequence: 'The lifetime cap applies to tokens created from now on. The SSO sign-in window applies to existing tokens too, so a shorter window can pause them at once.' },
      children: html`<div class="stack gap-3">
        <label class="check"><input type="checkbox" name="mintingEnabled" data-type="boolean"${settings.mintingEnabled ? raw(' checked') : ''} /> Allow token creation</label>
        ${fieldWrap({ label: 'Maximum lifetime in hours', inputId: 'token-max-lifetime', children: html`<input id="token-max-lifetime" class="input" type="number" name="maxLifetimeHours" min="0.01" step="any" value="${settings.maxLifetimeHours}" required />` })}
        ${fieldWrap({ label: 'SSO sign-in window in days', inputId: 'token-sso-window', children: html`<input id="token-sso-window" class="input" type="number" name="ssoWindowDays" min="1" max="30" step="any" value="${settings.ssoWindowDays}" required />` })}
        <div class="stack gap-1"><p class="supporting">Tokens from SSO accounts pause after this long without an SSO sign-in and resume when the creator signs in again.</p><p class="supporting">Disabling creation does not revoke existing tokens. The lifetime cap applies to new tokens.</p></div>
      </div>` }) })}
    ${panel({ title: 'All tokens', description: 'Tokens created by all users.', children: tokens.length ? tokenTable('All tokens', tokens, '/v1/admin/tokens', csrf, true) : emptyState({ title: 'No tokens', headingLevel: 3, description: 'Tokens that people create on their Account page appear here.' }) })}
    ${panel({ title: 'Revoke all', description: 'End access for all tokens.', children: actionForm({ action: '/v1/admin/tokens/revoke-all', method: 'POST', csrf, confirmation: { title: 'Revoke all tokens?', action: 'Revoke all tokens', consequence: 'Every token and its sessions end now.' }, children: btn({ type: 'submit', label: 'Revoke all tokens', variant: 'secondary', className: 'revoke' }) }) })}
  </div>`
}

type Rich = (string | { code: string })[]
export interface AccountGuideProps {
  cli: { download: string, signIn: string, signInHelp: string, hosts: { id: string, label: string, command: string }[] }
  saving: null | { tools: string, paragraphs: Rich[], sections: { title: string, before: Rich[], command: string | null, after: Rich[] }[], transfers: { tool: string, type: string, selector: string, bytes: string, sha256: string, native: string, delivered: string, outcome: string, receipt: string }[] }
}
export interface AccountTokensProps { mintingEnabled: boolean, maxLifetimeHours: number, choices: { tool: string, instances: string[], commands: string[], instanceCommands: Record<string, string[]> }[], tokens: TokenRow[] }
export interface AccountProps { csrf: string, guide: AccountGuideProps, access: YourAccessProps, tokens: AccountTokensProps, sessions: SessionsProps }
const rich = (parts: Rich) => html`${parts.map(p => typeof p === 'string' ? p : html`<code>${p.code}</code>`)}`

// A command some instances do not offer, because the creator has Read only there, names the instances that do.
const onlyOn = (instances: string[], instanceCommands: Record<string, string[]>, command: string) => {
  const offered = instances.filter(i => instanceCommands[i]?.includes(command) ?? true)
  return offered.length < instances.length ? offered.join(', ') : null
}

export function renderAccountTokens({ csrf, mintingEnabled, maxLifetimeHours, choices, tokens }: AccountTokensProps & { csrf: string }): RawHtml {
  return panel({
    title: 'Temporary access tokens', description: 'Grant a subset of your access to another user or agent.',
    children: html`<div class="stack gap-4">
      ${mintingEnabled ? html`${actionForm({ action: '/v1/account/tokens', method: 'POST', csrf, bodyMode: 'create-token', createdToken: true, attributes: { 'data-token-tools': choices.map(c => c.tool).join(',') },
        children: html`<div class="stack gap-3">${textInput({ label: 'Label', name: 'label', required: true, maxLength: 100 })}
          <label class="field"><span>Expiry type</span><select class="select" name="expiryType"><option value="duration">Duration</option><option value="date">Date and time</option></select></label>
          <label class="field"><span>Duration in hours</span><input class="input" name="duration" type="number" min="0.01" step="any" value="1" /></label>
          <label class="field"><span>Expiry date and time</span><input class="input" name="expiryDate" type="datetime-local" /></label>
          <p class="supporting">Maximum lifetime: ${maxLifetimeHours} hours. The server refuses longer lifetimes.</p>
          <label class="check"><input name="readOnly" type="checkbox" data-type="boolean" checked /> Read-only</label>
          <label class="check"><input name="reusable" type="checkbox" data-type="boolean" /> Reusable token</label>
          <p class="supporting">Read-only follows tool inventory labels; some reads send data to external services. Writable SSH access reaches every granted host, including sudo. Credential-issuing commands require an exact selection and can create credentials that token revocation does not end.</p>
          <p class="supporting">API, raw, native and passthrough picks here receive read grants. Use <code>artium-axi token create --api-write</code> with <code>--write</code> to create API write grants.</p>
          <fieldset class="options"><legend>Tool and exact command access</legend>${choices.length ? choices.map(({ tool, instances, commands, instanceCommands }) => html`<details class="ops-group"><summary>${tool}</summary><div class="ops-body">${instances.length ? html`<fieldset><legend>Instances (none selected allows every instance you can use)</legend>${instances.map(i => html`<label class="check"><input type="checkbox" name="instance:${tool}" value="${i}" /> <code>${i}</code></label>`)}</fieldset>` : ''}<label class="check"><input type="checkbox" name="tool:${tool}" /> All permitted commands</label>${commands.map(c => { const only = onlyOn(instances, instanceCommands, c); return html`<label class="check"><input type="checkbox" name="command:${tool}" value="${c}" /> <span><code>${c}</code>${only ? html`<span>Only on ${only}, where you can make changes</span>` : ''}</span></label>` })}</div></details>`) : html`<p>No enabled tools granted.</p>`}</fieldset>
          <div class="row">${btn({ type: 'submit', label: 'Create token', variant: 'primary' })}</div>
        </div>` })}${createdTokenDialog()}` : html`<p>Token creation is disabled by an administrator. Existing tokens continue to work.</p>`}
      ${tokens.length ? tokenTable('Your tokens', tokens, '/v1/account/tokens', csrf, false) : html`<p class="supporting">No tokens.</p>`}
    </div>`,
  })
}

export function renderAccount({ csrf, guide: { cli, saving }, access, tokens, sessions }: AccountProps): RawHtml {
  return html`<div class="stack gap-4">
    ${renderYourAccess(access)}
    ${panel({ title: 'Set up the CLI', description: 'Linux with Node 24.11 or later, curl and sha256sum.', children: html`<ol class="vsteps">
      <li class="vstep current"><span class="mark">1</span><div><strong>Download and verify</strong><p>From this trusted server. Stop if download or verification fails; the checksum detects corruption, so trust the server URL first.</p>${copyBlock('Download and verify commands', cli.download)}<p class="hint">Private CA? Add <code>--cacert</code> with your CA file to both curl commands and set <code>ARTIUM_AXI_CA_FILE</code> for the CLI. Keep certificate verification enabled. Or download the <a href="/cli/artium-axi.mjs">CLI</a> and its <a href="/cli/artium-axi.mjs.sha256">SHA-256 checksum</a> directly.</p></div></li>
      <li class="vstep"><span class="mark">2</span><div><strong>Sign in</strong>${copyBlock('Sign-in commands', cli.signIn)}<p class="hint">${cli.signInHelp}</p></div></li>
      <li class="vstep"><span class="mark">3</span><div><strong>Connect your agent</strong><div class="hosts" data-host-tabs=""><div class="seg" role="radiogroup" aria-label="Agent host">${cli.hosts.map(({ id, label }, i) => html`<input type="radio" name="host" id="host-${id}" value="${id}"${i === 0 ? raw(' checked') : ''} /><label for="host-${id}">${label}</label>`)}</div>${cli.hosts.map(({ id, label, command }, i) => html`<div class="host-command ${id}" data-host-panel="${id}"${i === 0 ? '' : raw(' hidden')}>${copyBlock(`Set up ${label}`, command)}</div>`)}</div><p class="hint">Setup installs skills for your granted tools. Run it again after you get new tools.</p></div></li>
    </ol>` })}
    ${saving ? html`<div class="card card-flush"><details class="disclosure"><summary class="list-row">${icon('download')}<div class="grow"><strong>Saving files from tools</strong><p>${saving.tools}. Saves happen only through the CLI on a controlled Linux host; the browser never handles the files.</p></div>${icon('chevd')}</summary><div class="card-body stack gap-3">
      ${saving.paragraphs.map(p => html`<p>${rich(p)}</p>`)}
      ${saving.sections.map(s => html`<div class="stack gap-2"><h3>${s.title}</h3>${s.before.map(p => html`<p>${rich(p)}</p>`)}${s.command ? html`<pre class="code">${s.command}</pre>` : ''}${s.after.map(p => html`<p>${rich(p)}</p>`)}</div>`)}
      <h3>Your latest 20 archive transfers</h3>
      ${saving.transfers.length ? tbl('Your latest 20 archive transfers', ['Tool', 'Type', 'Selector', 'Bytes', 'Archive SHA-256', 'Native outcome', 'Delivery', 'Service outcome', 'Client save receipt'], saving.transfers.map(r => html`<tr><td>${r.tool}</td><td>${r.type}</td><td><span class="mono">${r.selector}</span></td><td>${r.bytes}</td><td><span class="mono">${r.sha256}</span></td><td>${r.native}</td><td>${r.delivered}</td><td>${r.outcome}</td><td>${r.receipt}</td></tr>`)) : html`<p>No archive transfers recorded.</p>`}
    </div></details></div>` : ''}
    ${renderAccountTokens({ csrf, ...tokens })}${renderSessions(sessions)}
  </div>`
}
