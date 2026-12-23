import type { KeyVault } from '../shared/key-vault.js'
import { attrs, html, raw, type RawHtml } from './html.js'
import { actionForm, badge, breakable, btn, chk, emptyCard, emptyState, fieldWrap, filterForm, hid, icon, metaList, mono, pagerFooter, panel, revisionInput, sheet, sheetTriggerAttrs, statusBadge, tbl, textArea, textInput, timeEl, type Status } from './ui.js'

export interface AuditDetailProps {
  closeHref: string, id: string
  record: {
    heading: string, time: string, number: number
    facts: { actor: string, tool: string, instance: string | null, outcome: Status, requestId: string, clientAddress: string, signInMethod: string, action: string | null, errorCode: string | null }
    settingsChanges: { path: string, text: string }[], diagnostic: string | null, fields: { name: string, value: string | null, time: boolean }[]
  } | null
}
export interface AuditProps {
  filters: {
    requestId: string, delegationId: string, range: { label: string, href: string, current: boolean }[], failed: { on: boolean, href: string }
    chips: { name: string, label: string, value: string, clearHref: string | null, options: { value: string, text: string }[] }[]
    errorCode: { value: string, clearHref: string } | null, hidden: { name: string, value: string }[], custom: { from: string, to: string } | null, clear: boolean
  }
  exports: { csv: string, jsonl: string }
  rows: { href: string, current: boolean, time: string, event: string, breakGlass: boolean, actor: string | null, tool: string | null, instance: string | null, outcome: Status }[]
  pager: { summary: string, newest: string | null, older: string | null }, detail: AuditDetailProps | null
}

function renderAuditDetail({ closeHref, id, record: r }: AuditDetailProps): RawHtml {
  return html`<aside class="sheet docked" id="record" aria-labelledby="record-title">
    <div class="sheet-head"><div><h2 id="record-title">${r ? r.heading : 'Record not found'}</h2><p class="supporting">${r ? html`${timeEl(r.time)} · #${r.number}` : `Record #${id} is no longer retained or does not exist.`}</p></div>${btn({ href: closeHref, label: 'Close details', icon: 'x', iconOnly: true, variant: 'ghost', size: 'sm' })}</div>
    ${r ? html`<div class="sheet-body stack gap-4">
      ${metaList([
        ['Actor', r.facts.actor], ['Tool', r.facts.tool], ['Instance', r.facts.instance], ['Outcome', statusBadge(r.facts.outcome)],
        ['Request ID', html`<span class="copyfield" data-copy-scope=""><input class="input" data-copy-source="" readonly value="${r.facts.requestId}" aria-label="Request ID" />${btn({ type: 'button', label: 'Copy request ID', icon: 'copy', iconOnly: true, variant: 'ghost', size: 'sm', attrs: { 'data-copy': '' } })}<span class="sr-only" data-copy-status="" role="status"></span></span>`],
        ['Client address', r.facts.clientAddress], ['Sign-in method', r.facts.signInMethod],
        ['Action', r.facts.action && html`<span class="mono">${r.facts.action}</span>`],
        ['Error code', r.facts.errorCode && html`<span class="mono">${r.facts.errorCode}</span>`],
      ])}
      ${r.settingsChanges.length ? html`<div class="stack gap-2"><h3>Settings changes</h3>${metaList(r.settingsChanges.map(c => [c.path, html`<pre class="code">${c.text}</pre>`]), 'stacked')}</div>` : ''}
      ${r.diagnostic ? html`<div class="stack gap-2"><h3>Failure diagnostic</h3><pre class="code">${r.diagnostic}</pre></div>` : ''}
      <details class="all-fields"><summary class="btn btn-secondary btn-sm">Show all ${r.fields.length} stored fields</summary>${metaList(r.fields.map(f => [f.name, f.value === null ? 'Not recorded' : f.time ? timeEl(f.value) : f.value]), 'stacked')}</details>
    </div>` : ''}
  </aside>`
}

export function renderAuditLog({ filters: f, exports: exp, rows, pager, detail }: AuditProps): RawHtml {
  return html`<div class="split${detail ? ' has-aside' : ''}">
    <div class="split-main stack gap-4">
      <div class="audit-toolbar">
        ${filterForm({ action: '/admin/audit', apply: f.custom ? 'always' : 'until-hydrated', trailing: f.clear ? btn({ href: '/admin/audit', label: 'Clear filters', variant: 'ghost', size: 'sm' }) : undefined,
          children: html`${textInput({ label: 'Request ID', hideLabel: true, name: 'requestId', value: f.requestId, size: 'sm', startIcon: 'search', placeholder: 'Request ID', maxLength: 100 })}
            ${textInput({ label: 'Token ID', hideLabel: true, name: 'delegationId', value: f.delegationId, size: 'sm', placeholder: 'Token ID' })}
            <div class="row gap-1" role="group" aria-label="Time range">${f.range.map(l => btn({ href: l.href, label: l.label, variant: l.current ? 'secondary' : 'ghost', size: 'sm', attrs: { 'aria-current': l.current ? 'true' : undefined } }))}</div>
            ${f.failed.on ? html`<a class="filter set" href="${f.failed.href}" aria-label="Clear filter: Failed runs only"><strong>Failed runs only</strong>${icon('x')}</a>` : html`<a class="filter" href="${f.failed.href}">${icon('plus')}Failed runs only</a>`}
            ${f.chips.map(c => html`<span class="filter${c.value ? ' set' : ''}">${c.value ? html`<span>${c.label}</span>` : icon('plus')}<select name="${c.name}" aria-label="${c.label}"><option value="">${c.label}</option>${c.options.map(o => html`<option value="${o.value}"${o.value === c.value ? raw(' selected') : ''}>${o.text}</option>`)}</select>${c.clearHref ? html`<a href="${c.clearHref}" aria-label="Clear ${c.label.toLowerCase()} filter">${icon('x')}</a>` : ''}</span>`)}
            ${f.errorCode ? html`<span class="filter set"><span>Error code</span><strong>${f.errorCode.value}</strong>${hid('errorCode', f.errorCode.value)}<a href="${f.errorCode.clearHref}" aria-label="Clear error code filter">${icon('x')}</a></span>` : ''}
            ${f.hidden.map(h => hid(h.name, h.value))}
            ${f.custom ? html`<div class="row wrap gap-2">${textInput({ label: 'From (UTC)', id: 'audit-from', name: 'from', value: f.custom.from, size: 'sm', placeholder: '2026-01-01T00:00:00Z', controlClassName: 'mono' })}${textInput({ label: 'To (UTC)', id: 'audit-to', name: 'to', value: f.custom.to, size: 'sm', placeholder: '2026-01-31T23:59:59Z', controlClassName: 'mono' })}</div>` : ''}` })}
        <details class="menu"><summary class="btn btn-secondary">${icon('download')}Export${icon('chevd')}</summary><div class="popover"><p class="popover-note">Uses the current filters. Downloads include all retained records matching the applied filters, across every page.</p><a download href="${exp.csv}">${icon('download')}CSV</a><a download href="${exp.jsonl}">${icon('download')}JSON lines</a></div></details>
      </div>
      ${rows.length ? html`<div class="card card-flush">${tbl('Audit records', ['Time', 'Event', 'Actor', 'Tool', 'Instance', 'Outcome'], rows.map(r => html`<tr${r.current ? raw(' class="sel"') : ''}>
        <th scope="row"><a class="row-link" href="${r.href}"${attrs({ 'aria-current': r.current ? 'true' : undefined })}>${timeEl(r.time)}</a></th>
        <td data-label="Event"><span class="mono">${r.event}</span>${r.breakGlass ? html` ${badge('Break-glass', 'warning')}` : ''}</td>
        <td data-label="Actor">${r.actor ?? html`<span class="supporting">System</span>`}</td>
        <td data-label="Tool">${r.tool ?? html`<span class="supporting">-</span>`}</td>
        <td data-label="Instance">${r.instance ?? html`<span class="supporting">default/unknown</span>`}</td>
        <td data-label="Outcome">${statusBadge(r.outcome)}</td>
      </tr>`), 'link-rows audit-list')}${pagerFooter(pager.summary, { href: pager.newest, label: 'Newest' }, { href: pager.older, label: 'Older' })}</div>`
        : emptyCard({ title: 'No audit records match these filters.', headingLevel: 2, description: 'Widen the time range or clear a filter.', actions: f.clear ? btn({ href: '/admin/audit', label: 'Clear filters', variant: 'secondary' }) : undefined })}
    </div>${detail ? renderAuditDetail(detail) : ''}
  </div>`
}

export interface SshAuditStream { text: string | null, counts: string }
export interface SshAuditExecution {
  id: string, host: string, account: string, sudo: boolean, command: string, outcome: Status, startedAt: string, finishedAt: string | null
  remoteExit: string, termination: string, requestId: string, samples: string, stdout: SshAuditStream | null, stderr: SshAuditStream | null, diagnostic: string | null, record: string
}
export interface SshAuditProps {
  executions: SshAuditExecution[], older: string | null
  connections: { id: number, time: string, event: string, host: string, sudo: boolean, user: string, connection: string, family: string, binding: string }[]
  denials: { time: string, user: string | null, requestId: string | null, outcome: string }[]
}

export function renderSshAudit({ executions, older, connections, denials }: SshAuditProps): RawHtml {
  const stream = (name: string, s: SshAuditStream | null) => html`<div class="stack gap-1"><h4>${name}</h4>${s?.text ? html`<pre class="code">${s.text}</pre>` : html`<p class="supporting">${s ? 'No retained text.' : 'No retained output.'}</p>`}${s ? html`<p class="supporting">${s.counts}</p>` : ''}</div>`
  return html`<div class="stack gap-4">
    ${panel({ title: 'Retained executions', description: 'Output is untrusted text. Samples expire after 14 days; metadata expires after 90 days. Exports omit output.',
      children: html`<div class="stack gap-4">${executions.length ? html`<div class="executions stack gap-4">${executions.map(ex => html`<article class="execution" aria-labelledby="execution-${ex.id}"><div class="stack gap-3">
        <div class="row center wrap gap-2"><h3 id="execution-${ex.id}">${mono(ex.id)}</h3>${statusBadge(ex.outcome)}${ex.sudo ? badge('Sudo', 'warning') : ''}</div>
        ${metaList([['Host', ex.host], ['Account', ex.account], ['Started', timeEl(ex.startedAt)], ['Finished', timeEl(ex.finishedAt, 'Not finished')], ['Remote exit', ex.remoteExit], ['Termination', ex.termination], ['Request ID', mono(ex.requestId)], ['Output samples', ex.samples]], 'multi')}
        <div class="stack gap-1"><h4>Command</h4><pre class="code">${ex.command}</pre></div>
        ${ex.diagnostic ? html`<div class="stack gap-1"><h4>Diagnostic</h4><pre class="code">${ex.diagnostic}</pre></div>` : ''}
        ${stream('Standard output', ex.stdout)}${stream('Standard error', ex.stderr)}
        <details class="all-fields"><summary class="btn btn-secondary btn-sm">Show the full stored record</summary><pre class="code">${ex.record}</pre></details>
      </div></article>`)}</div>` : html`<p>No retained SSH executions.</p>`}${older ? html`<div class="row">${btn({ href: older, label: 'Older executions', variant: 'secondary', size: 'sm' })}</div>` : ''}</div>` })}
    ${panel({ title: 'Recent connections and denials', description: 'Latest 100 connection events and denials.', children: html`<div class="stack gap-4">
      <div class="stack gap-2"><h3>Connection events</h3>${connections.length ? tbl('Connection events', ['Time', 'Event', 'Host', 'User', 'Connection'], connections.map(ev => html`<tr><th scope="row">${timeEl(ev.time)}</th><td data-label="Event"><div class="row center wrap gap-2">${mono(ev.event)}${ev.sudo ? badge('Sudo', 'warning') : ''}</div></td><td data-label="Host">${ev.host}</td><td data-label="User">${mono(ev.user)}</td><td class="connection-cell"><div>${mono(ev.connection)}</div><div class="event-detail">Session family ${mono(ev.family)}</div><div class="event-detail">Binding ${mono(ev.binding)}</div></td></tr>`), 'ssh-events') : html`<p class="supporting">No retained connection events.</p>`}</div>
      <div class="stack gap-2"><h3>Denials</h3>${denials.length ? tbl('Denials', ['Time', 'User', 'Request ID', 'Outcome'], denials.map(d => html`<tr><th scope="row">${timeEl(d.time)}</th><td data-label="User">${d.user ? mono(d.user) : html`<span class="supporting">System</span>`}</td><td data-label="Request ID">${d.requestId ? mono(d.requestId) : html`<span class="supporting">-</span>`}</td><td data-label="Outcome">${breakable(d.outcome)}</td></tr>`), 'ssh-events') : html`<p class="supporting">No retained denials.</p>`}</div>
    </div>` })}
  </div>`
}

export interface SshHostRow { id: string, revision: number, address: string, port: number, approvedHostKeys: string, allowedAddresses: string, independentVerification: string, enabled: boolean, readOnly: boolean, commandSeconds: number, outputBytes: number, idleMinutes: number }
export interface SshHostsProps { csrf: string, intro: string, hosts: SshHostRow[], credentials: string[], users: { id: string, username: string }[], bindings: { host: string, sudo: boolean, username: string, credential: string, revision: number }[], grants: { host: string, user: string, username: string | null, shell: boolean, sudo: boolean }[] }
const sshProof = raw('<input type="hidden" name="confirm" data-type="boolean" value="true" />')

export function renderSshHosts({ csrf, intro, hosts, credentials, users, bindings, grants }: SshHostsProps): RawHtml {
  const hostForm = (h?: SshHostRow) => {
    const p = h ? `stored-host-${h.id}` : 'new-host'
    const num = (n: string, label: string, val: number) => fieldWrap({ label, inputId: `${p}-${n}`, children: html`<input class="input" id="${p}-${n}" name="${n}" type="number" data-type="number" value="${val}" required />` })
    return actionForm({ action: '/v1/admin/ssh/hosts', method: 'POST', csrf, confirmation: { title: 'Save this host trust and policy?', action: 'Save host', consequence: 'Existing drafts using its previous revision will become stale.' },
      children: html`${sshProof}<div class="stack gap-3">${revisionInput(h?.revision ?? 0)}${h ? hid('id', h.id) : textInput({ label: 'Host ID', id: `${p}-id`, name: 'id', required: true })}${textInput({ label: 'Approved hostname or address', id: `${p}-address`, name: 'address', value: h?.address ?? '', required: true })}${num('port', 'Port', h?.port ?? 22)}${textArea({ label: 'Independently verified server public keys (JSON array)', id: `${p}-approvedHostKeys`, name: 'approvedHostKeys', value: h?.approvedHostKeys ?? '[]', rows: 3, spellCheck: false, controlClassName: 'mono', required: true, attrs: { 'data-type': 'json' } })}${textArea({ label: 'Allowed literal IP addresses (JSON array)', id: `${p}-allowedAddresses`, name: 'allowedAddresses', value: h?.allowedAddresses ?? '[]', rows: 3, spellCheck: false, controlClassName: 'mono', required: true, attrs: { 'data-type': 'json' } })}${textInput({ label: 'Independent verification reference', id: `${p}-independentVerification`, name: 'independentVerification', value: h?.independentVerification ?? '', required: true })}${chk('enabled', 'Enable this host', { checked: h?.enabled ?? false, bool: true })}${chk('readOnly', 'Keep this host read only', { checked: h?.readOnly ?? true, bool: true })}<div class="ssh-limits">${num('commandSeconds', 'Maximum command seconds (1-600)', h?.commandSeconds ?? 600)}${num('outputBytes', 'Maximum output bytes (0-1048576)', h?.outputBytes ?? 65536)}${num('idleMinutes', 'Maximum connection idle minutes (1-60)', h?.idleMinutes ?? 60)}</div><div class="row">${btn({ type: 'submit', label: 'Save host', variant: 'primary' })}</div></div>` })
  }
  return html`<div class="stack gap-4"><p class="supporting">${intro}</p>
    ${hosts.map(h => panel({ title: h.id, description: `Revision ${h.revision}`, actions: html`<div class="row gap-2">${badge(h.enabled ? 'Enabled' : 'Disabled', h.enabled ? 'success' : 'neutral')}${badge(h.readOnly ? 'Read only' : 'Writable', h.readOnly ? 'neutral' : 'warning')}</div>`,
      children: html`<div class="stack gap-4">
        <details class="all-fields"><summary class="btn btn-secondary btn-sm">Edit trust and policy</summary>${hostForm(h)}</details>
        <div class="stack gap-2"><h3>Account binding</h3>${actionForm({ action: '/v1/admin/ssh/binding', method: 'POST', csrf, confirmation: { title: 'Replace this account binding?', action: 'Replace binding', consequence: 'Ordinary and sudo accounts and credentials must differ.' }, children: html`${sshProof}<div class="stack gap-3">${revisionInput(h.revision)}${hid('host', h.id)}${chk('sudo', 'Separate sudo binding', { bool: true })}${textInput({ label: 'Account username', id: `${h.id}-username`, name: 'username', required: true })}${fieldWrap({ label: 'Encrypted credential', inputId: `${h.id}-credential`, children: html`<select class="select" id="${h.id}-credential" name="credential" required><option value="">Select a credential</option>${credentials.map(id => html`<option value="${id}">${id}</option>`)}</select>` })}<div class="row">${btn({ type: 'submit', label: 'Save account binding', variant: 'primary' })}</div></div>` })}</div>
        <div class="stack gap-2"><h3>Caller grant</h3>${actionForm({ action: '/v1/admin/ssh/grant', method: 'POST', csrf, confirmation: { title: 'Replace this caller’s host grant?', action: 'Replace grant', consequence: 'Tool and role grants remain required. Clearing access revokes subsequent calls.' }, children: html`${sshProof}<div class="stack gap-3">${revisionInput(h.revision)}${hid('host', h.id)}${fieldWrap({ label: 'Person', inputId: `${h.id}-user`, children: html`<select class="select" id="${h.id}-user" name="user" required>${users.map(u => html`<option value="${u.id}">${u.username}</option>`)}</select>` })}${chk('shell', 'Allow this person to use the host', { bool: true })}${chk('sudo', 'Allow the separate sudo account', { bool: true })}<div class="row">${btn({ type: 'submit', label: 'Save caller grant', variant: 'primary' })}</div></div>` })}</div>
        <div class="row end">${actionForm({ action: '/v1/admin/ssh/host-delete', method: 'POST', csrf, confirmation: { title: `Delete ${h.id}?`, action: 'Delete host', consequence: 'Its bindings and caller grants are removed.', typedName: h.id }, children: html`${sshProof}${revisionInput(h.revision)}${hid('id', h.id)}${btn({ type: 'submit', label: 'Delete host', variant: 'ghost', className: 'danger', icon: 'trash' })}` })}</div>
      </div>` }))}
    ${panel({ title: 'Register host', description: 'New hosts start disabled and read only.', children: hostForm() })}
    ${panel({ title: 'Current bindings and grants', description: 'Reload after each save to use the current host revision.', children: html`<div class="stack gap-4">
      <div class="stack gap-2"><h3>Account bindings</h3>${bindings.length ? tbl('Account bindings', ['Host', 'Account type', 'Username', 'Credential', 'Revision'], bindings.map(b => html`<tr><th scope="row">${b.host}</th><td data-label="Account type">${b.sudo ? 'Sudo' : 'Ordinary'}</td><td data-label="Username">${mono(b.username)}</td><td data-label="Credential">${mono(b.credential)}</td><td data-label="Revision">${b.revision}</td></tr>`), 'ssh-events') : html`<p class="supporting">No account bindings.</p>`}</div>
      <div class="stack gap-2"><h3>Caller grants</h3>${grants.length ? tbl('Caller grants', ['Host', 'Person', 'Host use', 'Sudo account'], grants.map(g => html`<tr><th scope="row">${g.host}</th><td data-label="Person">${g.username ?? mono(g.user)}</td><td data-label="Host use">${g.shell ? 'Allowed' : 'Not allowed'}</td><td data-label="Sudo account">${g.sudo ? 'Allowed' : 'Not allowed'}</td></tr>`), 'ssh-events') : html`<p class="supporting">No caller grants.</p>`}</div>
    </div>` })}
  </div>`
}

export interface SshCredentialsProps { csrf: string, credentials: { id: string, revision: number }[] }
const passwordHint = 'A short password will also be withheld from command output and will refuse commands whose text contains it (SECRET_IN_COMMAND), so a longer password avoids unexpected refusals. No minimum length is enforced.'

export function renderSshCredentials({ csrf, credentials }: SshCredentialsProps): RawHtml {
  const form = (p: string, method: 'key' | 'password', c?: { id: string, revision: number }) => actionForm({
    action: '/v1/admin/ssh/credential', method: 'POST', csrf, confirmation: { title: 'Save a replacement SSH credential?', action: 'Save credential', consequence: 'Every secret field is replaced, and existing credential revisions become stale.' },
    children: html`${sshProof}<div class="stack gap-3">${revisionInput(c?.revision ?? 0)}${c ? hid('id', c.id) : textInput({ label: 'Credential ID', id: `${p}-${method}-id`, name: 'id', required: true })}
      ${method === 'key' ? html`${fieldWrap({ label: 'Private key', inputId: `${p}-privateKey`, children: html`<textarea id="${p}-privateKey" name="privateKey" rows="6" autocomplete="off" required class="input mono"></textarea>` })}${fieldWrap({ label: 'Passphrase (optional)', inputId: `${p}-passphrase`, children: html`<input id="${p}-passphrase" name="passphrase" type="password" autocomplete="new-password" class="input" />` })}`
        : fieldWrap({ label: 'Password', inputId: `${p}-password`, description: passwordHint, descriptionId: `${p}-password-hint`, children: html`<input id="${p}-password" name="password" type="password" autocomplete="off" required aria-describedby="${p}-password-hint" class="input" />` })}
      <div class="row">${btn({ type: 'submit', label: c ? 'Replace credential' : 'Save credential', variant: 'primary' })}</div></div>`,
  })
  const methods = (c?: { id: string, revision: number }) => { const p = c ? `stored-credential-${c.id}` : 'new-credential'; return html`<div class="stack gap-3"><p class="supporting">Choose one authentication method. Set the username on the host account binding.</p><details class="all-fields" name="${p}-auth" open><summary class="btn btn-secondary btn-sm">Use a private key</summary>${form(p, 'key', c)}</details><details class="all-fields" name="${p}-auth"><summary class="btn btn-secondary btn-sm">Use a password</summary>${form(p, 'password', c)}</details></div>` }
  return html`<div class="stack gap-4" data-ssh-credentials="">
    ${credentials.map(c => panel({ title: c.id, description: `Revision ${c.revision}`, children: html`<div class="stack gap-4">${methods(c)}<div class="row end">${actionForm({ action: '/v1/admin/ssh/credential-delete', method: 'POST', csrf, confirmation: { title: `Delete ${c.id}?`, action: 'Delete credential', consequence: 'All its host bindings are removed.', typedName: c.id }, children: html`${sshProof}${revisionInput(c.revision)}${hid('id', c.id)}${btn({ type: 'submit', label: 'Delete credential', variant: 'ghost', className: 'danger', icon: 'trash' })}` })}</div></div>` }))}
    ${panel({ title: 'New encrypted credential', description: 'Keys, passphrases and passwords are never displayed. Replacements require every secret again; blank fields do not retain stored values.', children: methods() })}
  </div>`
}

export interface KeyVaultsProps { vaults: KeyVault[], csrf: string }
export function renderKeyVaults({ vaults, csrf }: KeyVaultsProps): RawHtml {
  const page = '/admin/settings/key-vaults', api = '/v1/admin/key-vaults'
  const vaultSheet = (v?: KeyVault) => {
    const name = v ? `vault-${v.name}` : 'add-vault', fid = (k: string) => `${name}-${k}`
    const fld = (k: string, label: string, val: string) => html`<label class="field" for="${fid(k)}"><span>${label}</span><input id="${fid(k)}" name="${k}" class="input mono" value="${val}" required autocomplete="off" /></label>`
    return sheet({ name, open: false, closeHref: page, title: v ? `Edit ${v.name}` : 'Add a Key Vault', description: 'The app identity needs the Key Vault Secrets User role on the vault.', submit: v ? 'Save vault' : 'Add vault', action: api, method: 'PUT', csrf, confirmation: { title: 'Save this Key Vault?', action: v ? 'Save vault' : 'Add vault', consequence: 'Tool secrets can then reference it.' }, trackChanges: Boolean(v), successUrl: page,
      children: html`<div class="stack gap-3">${revisionInput(v?.revision ?? 0)}${v ? hid('name', v.name) : fld('name', 'Name', '')}${fld('url', 'Vault URL', v?.url ?? '')}${fld('tenantId', 'Directory (tenant) ID', v?.tenantId ?? '')}${fld('clientId', 'Application (client) ID', v?.clientId ?? '')}
        <label class="field" for="${fid('auth')}"><span>Authentication</span><select id="${fid('auth')}" name="auth" class="select"><option value="secret"${(v?.auth ?? 'secret') === 'secret' ? raw(' selected') : ''}>Client secret</option><option value="certificate"${v?.auth === 'certificate' ? raw(' selected') : ''}>Certificate</option></select></label>
        <label class="field" for="${fid('clientSecret')}"><span>Client secret</span><input id="${fid('clientSecret')}" name="clientSecret" type="password" class="input" autocomplete="new-password" /></label>
        <label class="field" for="${fid('certificatePem')}"><span>Certificate and private key (PEM)</span><textarea id="${fid('certificatePem')}" name="certificatePem" rows="6" class="input mono" autocomplete="off"></textarea></label>
        <label class="field" for="${fid('certificatePassword')}"><span>Private key password (optional)</span><input id="${fid('certificatePassword')}" name="certificatePassword" type="password" class="input" autocomplete="new-password" /></label>
        ${v ? html`<p class="supporting">Leave the secret or certificate blank to keep it for the same tenant, client and method.</p>` : ''}
        <label class="field" for="${fid('cacheSeconds')}"><span>Cache seconds (0 to 300, 0 disables)</span><input id="${fid('cacheSeconds')}" name="cacheSeconds" type="number" min="0" max="300" data-type="number" class="input" value="${v?.cacheSeconds ?? 300}" required /></label>
        <label class="check"><input type="checkbox" name="default" data-type="boolean"${v?.default ? raw(' checked') : ''} /> Default vault</label>
      </div>` })
  }
  return html`<div class="stack gap-4">
    ${panel({ title: 'Vaults', description: 'Set a tool secret to keyvault:[vault/]secret-name[#version] to read it from a vault.', actions: btn({ label: 'Add vault', variant: 'primary', size: 'sm', attrs: sheetTriggerAttrs('sheet-add-vault') }),
      children: vaults.length ? tbl('Key Vaults', ['Vault', 'Authentication', { label: 'Actions', srOnly: true }], vaults.map(v => html`<tr>
        <td><div class="stack gap-0"><div class="row center gap-1"><strong>${v.name}</strong>${v.default ? badge('Default', 'neutral') : ''}</div><span class="supporting"><code>${v.url}</code></span></div></td>
        <td data-label="Authentication">${v.auth === 'secret' ? 'Client secret' : 'Certificate'}, cache ${v.cacheSeconds}s</td>
        <td><div class="row wrap gap-2">${actionForm({ action: `${api}/${v.name}/check`, method: 'POST', csrf, successMessage: `Secret read access confirmed for ${v.name}.`, children: btn({ type: 'submit', label: `Check ${v.name}`, children: 'Check', variant: 'secondary', size: 'sm' }) })}${btn({ label: `Edit ${v.name}`, children: 'Edit', variant: 'secondary', size: 'sm', attrs: sheetTriggerAttrs(`sheet-vault-${v.name}`) })}${actionForm({ action: `${api}/${v.name}`, method: 'DELETE', csrf, successUrl: page, confirmation: { title: `Remove ${v.name}?`, consequence: 'Tool secrets that reference it will stop working.', action: 'Remove vault', typedName: v.name }, children: html`${revisionInput(v.revision)}${btn({ type: 'submit', label: `Remove ${v.name}`, children: 'Remove', variant: 'destructive', size: 'sm' })}` })}</div></td>
      </tr>`)) : emptyState({ title: 'No Key Vaults yet', headingLevel: 3, description: 'Add one, then check it.' }) })}
    ${vaultSheet()}${vaults.map(vaultSheet)}
  </div>`
}
