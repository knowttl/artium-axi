import { renderCertificateInspectionDialog, renderCredentialEditor, renderGithubConnection, type CredentialEditorProps, type GithubConnectionProps, type TrustOptions } from './credentials.js'
import { attrs, html, raw, type RawHtml } from './html.js'
import { takesInstanceFlag } from '../shared/instance-flag.js'
import { actionForm, asSwitch, badge, banner, btn, chk, emptyCard, emptyState, fieldWrap, filterRow, hid, icon, lastChange, metaList, moreMenu, panel, revisionInput, sheet, sheetCancel, sheetFrame, sheetTriggerAttrs, statusBadge, tabsNav, tbl, textArea, textInput, timeEl, trackedForm, type FilterSelect, type IconName, type Status, type TabLink } from './ui.js'

export interface ToolsProps {
  filters: { q: string, show: FilterSelect, count: string, filtered: boolean }
  tools: { href: string, name: string, product: string, mark: string, version: string, instances: string, failing: string | null, state: Status, enabled: boolean, writes: Status, rawApi: string, roles: number, checkedAt: string | null }[]
  certificates: { subject: string, issuer: string, expiresAt: string, fingerprint: string }[]
}

export function renderTools({ filters, tools, certificates }: ToolsProps): RawHtml {
  return html`<div class="stack gap-4">
    ${filterRow({ action: '/admin/tools', label: 'Filter tools', search: { name: 'q', label: 'Filter tools', value: filters.q, placeholder: 'Filter tools', maxLength: 100 }, selects: [filters.show], count: filters.count, clearHref: filters.filtered ? '/admin/tools' : null })}
    ${tools.length ? html`<div class="card card-flush"><h2 class="sr-only">Tools</h2>${tbl('Tools', ['Tool', 'Instances', 'State', 'Enabled', 'Writes', 'Raw API', 'Roles', 'Last checked'], tools.map(t => html`<tr>
      <th scope="row"><div class="row center gap-2"><span class="tool-ico" aria-hidden="true">${t.mark}</span><div class="stack gap-0"><a class="row-link" href="${t.href}"><strong>${t.product}</strong></a><span class="supporting">${t.name} · ${t.version}</span></div></div></th>
      <td data-label="Instances"><span class="supporting">${t.instances}</span></td>
      <td data-label="State">${statusBadge(t.state)}${t.failing ? html`<span class="supporting"> ${t.failing}</span>` : ''}</td>
      <td data-label="Enabled">${badge(t.enabled ? 'On' : 'Off', t.enabled ? 'success' : 'neutral')}</td>
      <td data-label="Writes">${t.writes.tone === 'warn' ? badge(t.writes.word, 'warning') : t.writes.word}</td>
      <td data-label="Raw API"><span class="supporting">${t.rawApi}</span></td><td data-label="Roles">${t.roles}</td>
      <td data-label="Last checked"><span class="supporting">${timeEl(t.checkedAt, 'Never')}</span></td>
    </tr>`), 'link-rows tools-list')}</div>` : emptyCard({ title: 'No tools match these filters', headingLevel: 2, description: 'Clear the search or choose another view to see more tools.', actions: btn({ href: '/admin/tools', label: 'Show all tools', variant: 'secondary' }) })}
    ${panel({ title: 'Server-wide trusted CA bundle', actions: badge('Read-only', 'neutral'),
      description: `${certificates.length ? `${certificates.length} certificate${certificates.length === 1 ? '' : 's'}.` : 'None configured.'} An operator sets ARTIUM_AXI_EXTRA_CA_FILE and restarts the server to change it. Per-instance trust is on each instance's page.`,
      children: certificates.length ? tbl('Server-wide trusted CA bundle', ['Subject', 'Issuer', 'Expires (UTC)', 'SHA-256 fingerprint'], certificates.map(c => html`<tr><td>${c.subject}</td><td>${c.issuer}</td><td>${c.expiresAt}</td><td><code>${c.fingerprint}</code></td></tr>`)) : undefined })}
  </div>`
}

const stepWords = { done: 'Done', fail: 'Failed', todo: 'To do' } as const
export function renderSetup(setup: ({ title: string, detail: string, at: string | null, state: 'done' | 'fail' | 'todo', test?: boolean })[]): RawHtml {
  const cur = setup.findIndex(s => s.state !== 'done')
  return html`<ol class="steps">${setup.map((s, i) => html`<li class="step ${s.state}${i === cur ? ' current' : ''}"${s.test ? raw(' data-test-checklist=""') : ''}><span class="mark" aria-hidden="true">${s.state === 'done' ? icon('check') : s.state === 'fail' ? icon('x') : i + 1}</span><div><b><span class="sr-only" data-step-state="">${stepWords[s.state]}: </span>${s.title}</b><span>${s.detail}${s.at ? timeEl(s.at) : ''}</span></div></li>`)}</ol>`
}

export interface NewInstanceRole { name: string, level: string }
interface InstanceRow { name: string, description: string, endpoint: string, href: string | null, status: Status, locked: boolean, roles: RoleReach, instance: { path: string, id: string, revision: number, enabled: boolean, readOnly: boolean, description: string, editOpen: boolean } | null }
export interface AddInstanceProps { tool: string, product: string, api: string, toolRevision: number, open: boolean, awx: boolean, hasInstances: boolean, editor: CredentialEditorProps | null, roles: NewInstanceRole[], shadow: boolean }
export interface InstancesProps { page: string, testGuide: string | null, rows: InstanceRow[], github: GithubConnectionProps | null, addInstance: AddInstanceProps | null }

/** Who gets a new instance or host when it is saved, listed in its Add sheet before saving (proposal section 2.5, Instance management). */
export const newInstanceRoleList = (roles: NewInstanceRole[], noun: 'instance' | 'host', shadow: boolean) => html`<div class="stack gap-1" data-new-instance-roles=""><p class="label-text">Roles that get this ${noun}</p>${roles.length
  ? html`<ul class="item-list">${roles.map(r => html`<li class="row between gap-2"><span>${r.name}</span><span class="supporting">${r.level}</span></li>`)}</ul>`
  : html`<p class="supporting">${shadow ? `No role has All instances, so nobody can use it until a role selects it.` : `No role gives ${noun}s added later, so nobody can use it until a role gives it a level.`}</p>`}</div>`

const lockBadge = (locked: boolean, ssh: boolean) => locked ? html`<span class="badge badge-warning">${icon('lock')}${ssh ? 'Locked: commands blocked' : 'Locked read only'}</span>` : html`<span class="supporting">Not locked</span>`

export function renderInstances({ csrf, name, product, panel: { page, testGuide, rows, github, addInstance } }: { csrf: string, name: string, product: string, panel: InstancesProps }): RawHtml {
  const testable = addInstance?.tool !== 'rest-axi'
  return html`<div class="stack gap-4">
    ${panel({
      title: 'Instances', description: `Each instance is a named connection to ${product} with its own credential, certificates and lock.`,
      actions: btn({ href: `${page}?sheet=add-instance`, label: 'Add instance', variant: 'primary', size: 'sm', icon: 'plus', attrs: sheetTriggerAttrs('sheet-add-instance') }),
      children: rows.length ? tbl(`${product} instances`, ['Instance', 'Status', 'Lock', { label: 'Roles with access', cls: 'num' }, { label: 'Actions', srOnly: true }], rows.map(row => {
        const inst = row.instance, sh = `edit-${row.name}`
        return html`<tr>
          <th scope="row"><div class="stack gap-0">${row.href ? html`<a class="row-link" href="${row.href}"><strong>${row.name}</strong></a>` : html`<strong>${row.name}</strong>`}<span class="supporting">${row.description || row.endpoint || 'No description'}</span></div></th>
          <td data-label="Status">${statusBadge(row.status)}</td><td data-label="Lock">${lockBadge(row.locked, false)}</td><td data-label="Roles with access" class="num">${reachCell(row.roles)}</td>
          <td class="actions-cell">${!inst ? '' : html`<div class="row end center gap-1">
            ${testable ? actionForm({ action: `${inst.path}/test`, method: 'POST', csrf, successMessage: 'Test passed.', children: btn({ type: 'submit', label: 'Test', variant: 'secondary', size: 'sm', icon: 'test' }) }) : ''}
            ${btn({ href: `${page}?sheet=${sh}`, label: 'Edit', variant: 'ghost', size: 'sm', icon: 'pen', attrs: sheetTriggerAttrs(`sheet-${sh}`) })}
            ${moreMenu(`More actions for ${row.name}`, html`
              ${actionForm({ action: inst.path, method: 'PATCH', csrf, confirmation: inst.readOnly ? { consequence: `Roles that give Read/write on ${row.name} can change things through it again.`, title: `Unlock ${row.name}?`, action: 'Unlock' } : { consequence: `Changes through ${row.name} are blocked for everyone, whatever their role gives. Reads still work.`, title: `Lock ${row.name} read only?`, action: 'Lock' }, children: html`${hid('expectedId', inst.id)}${revisionInput(inst.revision)}${hid('readOnly', String(!inst.readOnly), 'boolean')}${btn({ type: 'submit', label: inst.readOnly ? 'Unlock' : 'Lock read only', variant: 'ghost', icon: inst.readOnly ? 'unlock' : 'lock' })}` })}
              ${actionForm({ action: inst.path, method: 'PATCH', csrf, confirmation: inst.enabled ? { consequence: `Calls to it fail with INSTANCE_DISABLED until you enable it again. Its credential and certificates are kept.`, title: `Disable ${row.name}?`, action: 'Disable' } : { consequence: `Agents who can use it can call it again.`, title: `Enable ${row.name}?`, action: 'Enable' }, children: html`${hid('expectedId', inst.id)}${revisionInput(inst.revision)}${hid('enabled', String(!inst.enabled), 'boolean')}${btn({ type: 'submit', label: inst.enabled ? 'Disable' : 'Enable', variant: 'ghost' })}` })}
              <hr />
              ${actionForm({ action: inst.path, method: 'DELETE', csrf, confirmation: { consequence: `Its credential, certificate trust and health are removed. Calls that name it fail with INSTANCE_NOT_FOUND. Audit history is kept.`, title: `Delete ${row.name}?`, action: 'Delete', typedName: row.name }, children: html`${hid('expectedId', inst.id)}${revisionInput(inst.revision)}${btn({ type: 'submit', label: 'Delete…', variant: 'ghost', className: 'danger', icon: 'trash' })}` })}
            `, { sm: true })}
          </div>`}</td>
        </tr>`
      }), 'link-rows instances-list') : emptyState({ title: 'No instances yet', headingLevel: 3, description: `An instance connects ${product} under its own name. Add one to start.`, actions: btn({ href: `${page}?sheet=add-instance`, label: 'Add instance', variant: 'secondary', attrs: sheetTriggerAttrs('sheet-add-instance') }) }),
    })}
    ${github ? renderGithubConnection({ csrf, ...github }) : ''}
    ${name !== 'rest-axi' ? panel({ title: 'What the test does', children: html`<p>Runs one harmless read per instance: <code>${testGuide}</code>. It does not enable the tool or grant access.</p>` }) : ''}
    ${panel({ title: 'Choosing an instance', children: html`<p>Agents name an instance with <code>${!takesInstanceFlag(name) ? 'artium-axi rest-axi describe <name>' : `artium-axi --instance <name> ${name}`}</code>.${takesInstanceFlag(name) ? ' With one usable instance the flag is optional.' : ''}</p>` })}
    ${rows.filter(r => r.instance).map(r => { const i = r.instance!; return sheet({
      name: `edit-${r.name}`, open: i.editOpen, closeHref: page, title: `Edit ${r.name}`, description: 'The name never changes. To rename an instance, add a new one and delete this one.',
      submit: 'Save instance', action: i.path, method: 'PATCH', csrf, trackChanges: true, confirmation: { title: `Save ${r.name}?`, action: 'Save', consequence: `Save the description and lock of ${r.name}? Agents see the new description on their next listing.` },
      children: html`<div class="stack gap-3">${hid('expectedId', i.id)}${revisionInput(i.revision)}${textArea({ label: 'Description', name: 'description', value: i.description, rows: 3, maxLength: 500, description: 'Agents read this to choose between instances. Say what the instance is for.' })}${chk('readOnly', 'Instance locked read only', { desc: 'Blocks every change through this instance for everyone, even where a role gives Read/write.', checked: i.readOnly, bool: true })}${r.href ? html`<p class="supporting">Change the connection and certificates on <a href="${r.href}">the instance page</a>.</p>` : ''}</div>`,
    }) })}
    ${addInstance ? sheet({
      name: 'add-instance', open: addInstance.open, closeHref: page, title: 'Add instance', description: `Connect another ${addInstance.product} endpoint under its own name.`,
      submit: 'Add instance', action: addInstance.awx ? `${addInstance.api}/origin` : `${addInstance.api}/instances`,
      method: addInstance.awx ? 'PUT' : 'POST', csrf, confirmation: { title: `Add this ${addInstance.product} instance?`, action: 'Add instance', consequence: 'It starts locked read only.' }, saveTool: addInstance.awx ? undefined : addInstance.tool,
      footLead: addInstance.awx || addInstance.tool === 'rest-axi' ? undefined : html`<label class="check"><input type="checkbox" name="testAfterSave" data-save-and-test="" data-untracked="" checked /> Test after saving</label>`,
      children: html`<div class="stack gap-3">${hid('expectedToolRevision', addInstance.toolRevision, 'number')}${addInstance.awx ? revisionInput(0) : ''}
        ${textInput({ label: 'Name', id: 'instance-name', name: addInstance.awx ? 'instance' : 'name', autoComplete: 'off', spellCheck: false, controlClassName: 'mono', description: 'Lowercase letters, digits and hyphens. Agents type this name, and it never changes.', required: true, maxLength: 32, pattern: '[a-z0-9][a-z0-9\\-]*' })}
        ${addInstance.awx ? textInput({ label: 'Controller HTTPS origin', id: 'instance-origin', name: 'origin', type: 'url', description: 'Save the address first, then open the instance to inspect its certificate, save credentials and edit its description.', required: true }) : textArea({ label: 'Description', id: 'instance-description', name: 'description', rows: 3, maxLength: 500, description: 'Say what this instance is for, for example “Production cluster. Use for inventory only.”' })}
        ${addInstance.hasInstances && takesInstanceFlag(addInstance.tool) ? banner({ status: 'warning', title: 'Scripts may need to name an instance', description: 'Calls that omit --instance fail with INSTANCE_REQUIRED when more than one enabled, configured instance is granted to the caller.' }) : ''}
        ${newInstanceRoleList(addInstance.roles, 'instance', addInstance.shadow)}
        ${addInstance.editor ? html`<details class="all-fields connection-details"><summary class="btn btn-secondary btn-sm">Connection details</summary><div class="stack gap-3">${renderCredentialEditor(addInstance.editor)}</div></details>` : ''}
        <p class="supporting">New instances start locked read only.${addInstance.tool !== 'rest-axi' ? ' Unlock it after it passes its test.' : ''}</p>
      </div>`,
    }) : ''}
  </div>`
}

export interface SshHostFields { id: string, revision: number, address: string, port: number, approvedHostKeys: string[], allowedAddresses: string[], independentVerification: string, enabled: boolean, readOnly: boolean, commandSeconds: number, outputBytes: number, idleMinutes: number }
/** How many roles reach a target by the deciding model, and in a paused trial how many the role model gives. */
export interface RoleReach { enforced: number, roleGives: number | null }
const reachCell = (r: RoleReach) => r.roleGives === null ? String(r.enforced) : html`<div class="stack gap-0"><span>${r.enforced}</span><span class="supporting">Roles give ${r.roleGives}</span></div>`

/** One host account and the encrypted credential it signs in with. */
export interface SshAccount { username: string, credential: string, revision: number }

export interface SshToolHostsProps {
  page: string, credentials: string[], add: { open: boolean, roles: NewInstanceRole[], shadow: boolean }
  rows: { host: SshHostFields, status: Status, roles: RoleReach, accounts: { ordinary: SshAccount | null, sudo: SshAccount | null }, editOpen: boolean, accountsOpen: boolean }[]
}
const sshProof = raw('<input type="hidden" name="confirm" data-type="boolean" value="true" />')
const hostLines = (values: string[]) => values.join('\n')

/** Every field of a host as hidden inputs, so a More menu action saves the host as it is with one field changed. The host route replaces the whole host. */
const hostAs = (h: SshHostFields, change: Partial<Pick<SshHostFields, 'enabled' | 'readOnly'>>) => { const v = { ...h, ...change }; return html`${sshProof}${revisionInput(v.revision)}${hid('id', v.id)}${hid('address', v.address)}${hid('port', v.port, 'number')}${hid('approvedHostKeys', hostLines(v.approvedHostKeys), 'lines')}${hid('allowedAddresses', hostLines(v.allowedAddresses), 'lines')}${hid('independentVerification', v.independentVerification)}${hid('enabled', String(v.enabled), 'boolean')}${hid('readOnly', String(v.readOnly), 'boolean')}${hid('commandSeconds', v.commandSeconds, 'number')}${hid('outputBytes', v.outputBytes, 'number')}${hid('idleMinutes', v.idleMinutes, 'number')}` }

/** The host's connection fields, collapsed under Connection details, with one key or address per line in place of JSON. */
function hostFields(p: string, h: SshHostFields | null): RawHtml {
  const num = (n: 'port' | 'commandSeconds' | 'outputBytes' | 'idleMinutes', label: string, min: number, max: number, val: number) => fieldWrap({ label, inputId: `${p}-${n}`, children: html`<input class="input" id="${p}-${n}" name="${n}" type="number" inputmode="numeric" min="${min}" max="${max}" step="1" data-type="number" value="${val}" required />` })
  return html`<details class="all-fields connection-details"><summary class="btn btn-secondary btn-sm">Connection details</summary><div class="stack gap-3">
    ${textInput({ label: 'Approved hostname or address', id: `${p}-address`, name: 'address', value: h?.address ?? '', required: true, autoComplete: 'off', spellCheck: false })}${num('port', 'Port', 1, 65535, h?.port ?? 22)}
    ${textArea({ label: 'Server public keys', id: `${p}-approvedHostKeys`, name: 'approvedHostKeys', value: hostLines(h?.approvedHostKeys ?? []), rows: 3, spellCheck: false, controlClassName: 'mono', required: true, description: 'One or two keys, one per line, each verified through an independent trusted route, for example ssh-ed25519 AAAA…', attrs: { 'data-type': 'lines' } })}
    ${textArea({ label: 'Allowed IP addresses', id: `${p}-allowedAddresses`, name: 'allowedAddresses', value: hostLines(h?.allowedAddresses ?? []), rows: 3, spellCheck: false, controlClassName: 'mono', required: true, description: 'The literal addresses the hostname may resolve to, one per line.', attrs: { 'data-type': 'lines' } })}
    ${textInput({ label: 'Independent verification reference', id: `${p}-independentVerification`, name: 'independentVerification', value: h?.independentVerification ?? '', required: true, description: 'Where the keys were verified, for example a ticket or a console record.' })}
    <div class="ssh-limits">${num('commandSeconds', 'Maximum command seconds (1-600)', 1, 600, h?.commandSeconds ?? 600)}${num('outputBytes', 'Maximum output bytes (0-1048576)', 0, 1048576, h?.outputBytes ?? 65536)}${num('idleMinutes', 'Maximum connection idle minutes (1-60)', 1, 60, h?.idleMinutes ?? 60)}</div>
  </div></details>`
}
const hostLockBox = (p: string, checked: boolean) => chk('readOnly', 'Host locked: commands blocked', { id: `${p}-readOnly`, checked, bool: true, follow: { checked: 'No command runs on this host for anyone. Connections can still open.', unchecked: 'Roles that give this host can run commands on it.' } })

const describeAccount = (a: SshAccount | null) => a ? `${a.username} with credential ${a.credential}, revision ${a.revision}` : 'None'

export function renderSshToolHosts({ csrf, panel: { page, credentials, add, rows } }: { csrf: string, panel: SshToolHostsProps }): RawHtml {
  return html`<div class="stack gap-4">
    ${panel({
      title: 'Hosts', description: 'Each host is one named SSH server with its own verified keys, accounts and lock.',
      actions: btn({ href: `${page}?sheet=add-host`, label: 'Add host', variant: 'primary', size: 'sm', icon: 'plus', attrs: sheetTriggerAttrs('sheet-add-host') }),
      children: rows.length ? tbl('SSH hosts', ['Host', 'Status', 'Lock', { label: 'Roles with access', cls: 'num' }, { label: 'Actions', srOnly: true }], rows.map(({ host: h, status, roles, accounts }) => html`<tr>
        <th scope="row"><div class="stack gap-0"><strong class="mono">${h.id}</strong><span class="supporting">${h.address}:${h.port} · ${accounts.ordinary ? `Account ${accounts.ordinary.username} (${accounts.ordinary.credential})` : 'No ordinary account'}${accounts.sudo ? ` · Sudo ${accounts.sudo.username} (${accounts.sudo.credential})` : ''}</span></div></th>
        <td data-label="Status">${statusBadge(status)}</td><td data-label="Lock">${lockBadge(h.readOnly, true)}</td><td data-label="Roles with access" class="num">${reachCell(roles)}</td>
        <td class="actions-cell"><div class="row end center gap-1">
          ${btn({ href: `${page}?sheet=edit-${h.id}`, label: 'Edit', variant: 'ghost', size: 'sm', icon: 'pen', attrs: sheetTriggerAttrs(`sheet-edit-${h.id}`) })}
          ${moreMenu(`More actions for ${h.id}`, html`
            ${btn({ href: `${page}?sheet=accounts-${h.id}`, label: 'Accounts', variant: 'ghost', icon: 'key', attrs: sheetTriggerAttrs(`sheet-accounts-${h.id}`) })}
            ${actionForm({ action: '/v1/admin/ssh/hosts', method: 'POST', csrf, confirmation: h.readOnly ? { title: `Unlock ${h.id}?`, action: 'Unlock', consequence: `Roles that give ${h.id} can run commands on it again.` } : { title: `Lock ${h.id}?`, action: 'Lock', consequence: `No command runs on ${h.id} for anyone, whatever their role gives. Connections can still open.` }, children: html`${hostAs(h, { readOnly: !h.readOnly })}${btn({ type: 'submit', label: h.readOnly ? 'Unlock' : 'Lock: block commands', variant: 'ghost', icon: h.readOnly ? 'unlock' : 'lock' })}` })}
            ${actionForm({ action: '/v1/admin/ssh/hosts', method: 'POST', csrf, confirmation: h.enabled ? { title: `Turn off ${h.id}?`, action: 'Turn off', consequence: `${h.id} is hidden from everyone and its connections close.` } : { title: `Turn on ${h.id}?`, action: 'Turn on', consequence: `Roles that give ${h.id} can list and use it again.` }, children: html`${hostAs(h, { enabled: !h.enabled })}${btn({ type: 'submit', label: h.enabled ? 'Turn off' : 'Turn on', variant: 'ghost' })}` })}
            <hr />
            ${actionForm({ action: '/v1/admin/ssh/host-delete', method: 'POST', csrf, confirmation: { title: `Delete ${h.id}?`, action: 'Delete host', consequence: 'Its accounts and every level a role gives it are removed.', typedName: h.id }, children: html`${sshProof}${revisionInput(h.revision)}${hid('id', h.id)}${btn({ type: 'submit', label: 'Delete…', variant: 'ghost', className: 'danger', icon: 'trash' })}` })}
          `, { sm: true })}
        </div></td>
      </tr>`), 'instances-list') : emptyState({ title: 'No hosts yet', headingLevel: 3, description: 'A host is one SSH server with verified keys and its own accounts. Add one to start.', actions: btn({ href: `${page}?sheet=add-host`, label: 'Add host', variant: 'secondary', attrs: sheetTriggerAttrs('sheet-add-host') }) }),
    })}
    ${panel({ title: 'Checking a host', children: html`<p>There is no shared connection test. A person whose role gives the host runs <code>artium-axi ssh-axi doctor &lt;host&gt;</code>, which checks authentication only.</p>` })}
    ${panel({ title: 'Accounts and credentials', children: html`<p>Each host runs commands as its ordinary account, and with sudo as a separate sudo account. Both use an encrypted SSH credential. Set a host’s accounts under More, Accounts.</p><p><a href="/admin/ssh/credentials">Manage encrypted SSH credentials</a> · <a href="/admin/ssh/audit">Execution audit</a></p>` })}
    ${rows.map(({ host: h, editOpen }) => sheet({
      name: `edit-${h.id}`, open: editOpen, closeHref: page, title: `Edit ${h.id}`, description: 'The name never changes. To rename a host, add a new one and delete this one.',
      submit: 'Save host', action: '/v1/admin/ssh/hosts', method: 'POST', csrf, trackChanges: true, confirmation: { title: `Save ${h.id}?`, action: 'Save host', consequence: 'Drafts using its previous revision become stale.' },
      children: html`<div class="stack gap-3">${sshProof}${revisionInput(h.revision)}${hid('id', h.id)}${chk('enabled', 'Host turned on', { checked: h.enabled, bool: true })}${hostLockBox(`edit-${h.id}`, h.readOnly)}${hostFields(`edit-${h.id}`, h)}</div>`,
    }))}
    ${rows.map(({ host: h, accounts, accountsOpen }) => sheet({
      name: `accounts-${h.id}`, open: accountsOpen, closeHref: page, title: `Accounts for ${h.id}`, description: 'Ordinary and sudo accounts must use different usernames and credentials.',
      submit: 'Save account', action: '/v1/admin/ssh/binding', method: 'POST', csrf, confirmation: { title: `Save this account on ${h.id}?`, action: 'Save account', consequence: 'Ordinary and sudo accounts and credentials must differ.' },
      children: html`<div class="stack gap-3">${sshProof}${revisionInput(h.revision)}${hid('host', h.id)}
        ${metaList([['Ordinary account', describeAccount(accounts.ordinary)], ['Sudo account', describeAccount(accounts.sudo)]])}
        ${chk('sudo', 'Sudo account', { bool: true, desc: 'Save the separate sudo account instead of the ordinary one.' })}
        ${textInput({ label: 'Account username', id: `accounts-${h.id}-username`, name: 'username', required: true, autoComplete: 'off', spellCheck: false })}
        ${fieldWrap({ label: 'Encrypted credential', inputId: `accounts-${h.id}-credential`, children: html`<select class="select" id="accounts-${h.id}-credential" name="credential" required><option value="">Select a credential</option>${credentials.map(id => html`<option value="${id}">${id}</option>`)}</select>` })}
      </div>`,
    }))}
    ${sheet({
      name: 'add-host', open: add.open, closeHref: page, title: 'Add host', description: 'Register an SSH server under its own name, with keys you verified independently.',
      submit: 'Add host', action: '/v1/admin/ssh/hosts', method: 'POST', csrf, confirmation: { title: 'Add this SSH host?', action: 'Add host', consequence: 'Add its accounts next, under More, Accounts.' },
      children: html`<div class="stack gap-3">${sshProof}${revisionInput(0)}
        ${textInput({ label: 'Name', id: 'new-host-id', name: 'id', required: true, autoComplete: 'off', spellCheck: false, controlClassName: 'mono', description: 'Agents type this name, and it never changes.' })}
        ${chk('enabled', 'Host turned on', { bool: true, desc: 'Leave off until its accounts are set.' })}${hostLockBox('new-host', true)}
        ${newInstanceRoleList(add.roles, 'host', add.shadow)}
        ${hostFields('new-host', null)}
      </div>`,
    })}
  </div>`
}

type Show = 'all' | 'selected' | 'deletes'
interface Operation { name: string, label: string, search: string, delete: boolean, bulk: boolean, checked: boolean }
interface OperationGroup { title: string, family: string | null, deletes: number, notUsed: boolean, operations: Operation[] }
export interface WritesProps {
  capable: boolean, readOnlyReason: string, blockedTitle: string, blocked: string, unlocks: string, grant: string, unsupported: boolean, confirmation: string
  switches: { name: string, label: string, on: boolean, text: string }[], minimum: string | null
  operations: { supported: number, familyNote: string, q: string, show: Show, deleteCount: number, groups: OperationGroup[] } | null
}
const SAVED = 'Saving keeps the credential and other settings. Audited.'

/** With `stillApply`, the panel sits under "Limits that still apply", where it decides only the commands and operations listed there. */
export function renderWrites({ csrf, name, api, product, revision, panel: given, stillApply = false }: { csrf: string, name: string, api: string, product: string, revision: number, panel: WritesProps, stillApply?: boolean }): RawHtml {
  const p = stillApply ? { ...given, switches: given.switches.map(s => s.name === 'enabled' ? { ...s, text: 'Decides only the commands and operations listed above. Everything else follows the role\'s level and the vendor\'s permissions.' } : s) } : given
  const opsPanel = () => {
    if (!p.operations) return raw('')
    const { supported, familyNote, q, show, deleteCount, groups } = p.operations
    const text = q.trim().toLowerCase(), filtering = text !== '' || show !== 'all'
    const total = groups.reduce((n, g) => n + g.operations.filter(o => o.checked).length, 0)
    const labels: Record<Show, string> = { all: 'All', selected: 'Selected', deletes: `Deletes ${deleteCount}` }
    const selCtrl = (scope: string) => html`<div class="ops-actions" hidden>${btn({ type: 'button', label: 'Select all', variant: 'ghost', size: 'sm', attrs: { 'data-ops-select': 'all', 'aria-label': `Select all ${scope}` } })}${btn({ type: 'button', label: 'Clear all', variant: 'ghost', size: 'sm', attrs: { 'data-ops-select': 'none', 'aria-label': `Clear all ${scope}` } })}</div>`
    let any = false
    const list = groups.map((g, idx) => {
      const m = g.operations.filter(o => o.search.includes(text) && (show === 'all' || (show === 'selected' ? o.checked : o.delete)))
      if (m.length) any = true
      const picked = g.operations.filter(o => o.checked).length
      const open = filtering ? m.length > 0 : (idx === 0 || picked > 0)
      return html`<details class="ops-group" data-ops-group=""${open ? raw(' open') : ''}${filtering && !m.length ? raw(' hidden') : ''}>
        <summary>${icon('chev')}<b>${g.title}</b><span class="muted">${g.family ? `${g.family} · ` : ''}${g.operations.length} operation${g.operations.length === 1 ? '' : 's'}<span data-ops-picked="">${picked ? ` · ${picked} selected` : ''}</span>${g.notUsed ? ' · not used by this deployment' : ''}</span>${g.deletes ? html`<span class="end">${badge(`${g.deletes} delete${g.deletes === 1 ? '' : 's'}`, 'error')}</span>` : ''}</summary>
        <div class="ops-body">${selCtrl(`operations in ${g.title}`)}${g.operations.map(o => {
          const vis = o.search.includes(text) && (show === 'all' || (show === 'selected' ? o.checked : o.delete))
          return html`<label class="op" data-op="" data-op-search="${o.search}" data-op-delete="${o.delete ? '1' : ''}"${vis ? '' : raw(' hidden')}><input type="checkbox" name="operations" data-type="array" value="${o.name}"${o.checked ? raw(' checked') : ''} /><span>${o.label}</span>${o.label !== o.name ? html`<code>${o.name}</code>` : ''}${o.delete ? badge('Delete', 'error') : ''}${o.bulk ? badge('Bulk', 'warning') : ''}</label>`
        })}</div>
      </details>`
    })
    return panel({ title: 'Allowed operations', description: html`<span data-ops-selected="">${total}</span> of ${supported} selected. ${stillApply ? 'For the commands and operations listed above, unselected operations stay blocked.' : 'Unselected operations stay blocked.'} At least one is required to turn writes on.${familyNote}`,
      children: html`<div class="stack gap-3"${attrs({ 'data-require-checked': p.minimum ? 'operations' : undefined, 'data-require-when': p.minimum ? 'enabled' : undefined, 'data-require-message': p.minimum ?? undefined })}><p class="field-error" data-field-error="" role="alert" hidden></p><div class="filters row center wrap gap-2">${textInput({ label: 'Filter operations', hideLabel: true, type: 'search', name: 'q', value: q, startIcon: 'search', size: 'sm', placeholder: 'Filter operations, for example note or close', form: 'ops-filter' })}<div class="seg" role="radiogroup" aria-label="Show">${(['all', 'selected', 'deletes'] as const).map(v => html`<label><input class="sr-only" type="radio" name="show" value="${v}" form="ops-filter"${show === v ? raw(' checked') : ''} />${labels[v]}</label>`)}</div>${btn({ type: 'submit', label: 'Apply', variant: 'secondary', size: 'sm', attrs: { form: 'ops-filter', 'data-hide-on-hydrate': '' } })}</div>${selCtrl('shown operations')}<div class="ops">${list}</div><p class="supporting" data-ops-empty=""${any ? raw(' hidden') : ''}>No operations match this filter.</p></div>` })
  }
  return html`<div class="split has-aside" data-write-access="">
    <div class="stack gap-4">${!p.capable ? panel({ title: 'Always read-only', description: `${product} cannot change data through Artium.`, children: html`<p>${p.readOnlyReason}</p><p>No write actions are currently granted.</p>` }) : html`
      ${p.unsupported ? banner({ status: 'error', role: 'alert', title: 'Unsupported operations saved', description: 'The saved allow-list contains operations outside the pinned catalogue. Save write permissions to remove them.' }) : ''}
      ${trackedForm({ action: `${api}/write-access`, method: 'PATCH', csrf, attributes: p.unsupported ? { 'data-saved-differs': '' } : undefined, confirmation: { title: `Save write permissions for ${product}?`, action: 'Save write permissions', consequence: p.confirmation }, children: html`<div class="stack gap-4">${revisionInput(revision)}${panel({ title: 'Write access', children: html`<div class="stack gap-2">${p.switches.map(i => chk(i.name, i.label, { id: `write-${i.name}`, checked: i.on, bool: true, follow: { checked: `On. ${i.text}`, unchecked: `Off. ${i.text}` } }))}</div>` })}${opsPanel()}<span class="supporting">${SAVED}</span></div>` })}
      <p class="supporting">${p.grant}</p>${p.operations ? html`<form id="ops-filter" method="get" action="/admin/tools/${name}" hidden>${hid('tab', 'limits')}</form>` : ''}`}
    </div>
    <div class="stack gap-4">${panel({ title: p.blockedTitle, children: html`<p class="supporting">${p.blocked}</p>` })}${p.capable ? banner({ status: 'warning', title: 'Read before enabling', description: p.unlocks }) : ''}</div>
  </div>`
}

export interface AccessProps {
  page: string, sheet: string | null, people: { id: string, username: string, displayName: string }[]
  /** False for SSH, whose old model gives hosts per person, so a role has no instances to choose. */
  perInstance: boolean
  roles: { id: string, name: string, members: number, all: boolean, revision: number, instances: { name: string, description: string, checked: boolean }[] }[]
  policies: { key: string, title: string, description: string, creatable: boolean, operations: { id: string, label: string }[], grants: { id: string, summary: string, operations: { id: string, label: string, checked: boolean }[] }[] }[]
}

export function renderAccess({ csrf, api, name, product, revision, panel: a }: { csrf: string, api: string, name: string, product: string, revision: number, panel: AccessProps }): RawHtml {
  const opens = (sh: string) => ({ href: `${a.page}&sheet=${encodeURIComponent(sh)}`, attrs: sheetTriggerAttrs(`sheet-${sh}`) })
  return html`<div class="stack gap-4">
    ${panel({ title: `Roles that grant ${product}`, description: 'Enabling alone gives nobody access. Assign these roles to people on People.', actions: btn({ href: '/admin/roles', label: 'Manage roles', variant: 'secondary', size: 'sm' }),
      children: a.roles.length ? html`<ul class="item-list divided">${a.roles.map(r => html`<li class="list-row">${icon('shield')}<div class="grow"><a href="/admin/roles/${r.id}">${r.name}</a><p class="supporting">${r.members} ${r.members === 1 ? 'person' : 'people'}${a.perInstance ? ` · ${r.all ? 'All instances' : `Selected instances: ${r.instances.filter(i => i.checked).map(i => i.name).join(', ') || 'None'}`}` : ''}</p></div>${a.perInstance ? btn({ label: 'Instances', variant: 'ghost', size: 'sm', ...opens(`instances-${r.id}`) }) : ''}</li>`)}</ul>` : html`<p class="supporting">No roles grant this tool. Open a role and select this tool to give its members access.</p>` })}
    ${a.perInstance ? a.roles.map(r => sheet({
      name: `instances-${r.id}`, open: a.sheet === `instances-${r.id}`, closeHref: a.page, title: `Instance access for ${r.name}`, description: `Choose which ${product} instances members of this role can use.`,
      submit: 'Save access', action: `/v1/admin/roles/${encodeURIComponent(r.id)}/tools/${name}/instances`, method: 'PUT', csrf, trackChanges: true,
      confirmation: { title: `Save ${r.name}’s ${product} instance access?`, action: 'Save access', consequence: `Replace ${r.name}’s ${product} instance access? Changes apply to every member on the next call.` },
      children: html`<div class="stack gap-3"><fieldset class="options"><legend class="sr-only">Instance access</legend><label class="option"><input type="radio" name="scope" value="all"${r.all ? raw(' checked') : ''} /><div><strong>All instances</strong><span>Includes instances added later.</span></div></label><label class="option"><input type="radio" name="scope" value="selected"${!r.all ? raw(' checked') : ''} /><div><strong>Selected instances</strong><span>Only the instances checked below. Any other instance reports that it does not exist.</span></div></label></fieldset><fieldset class="options"><legend>Instances</legend><input type="hidden" name="instances" disabled data-type="array" />${r.instances.map(i => chk('instances', i.name, { desc: i.description, value: i.name, checked: i.checked }))}</fieldset>${revisionInput(r.revision)}</div>`,
    })) : ''}
    ${a.policies.map(pol => {
      const granted = new Set(pol.grants.map(g => g.id)), canAdd = pol.creatable && a.people.some(p => !granted.has(p.id))
      const grantSheet = (suf: string, title: string, userId: string | null, ops: { id: string, label: string, checked: boolean }[]) => {
        const sh = `grants-${pol.key}-${suf}`
        return sheet({ name: sh, open: a.sheet === sh, closeHref: a.page, title, description: pol.description, submit: 'Save grants', action: `${api}/user-grants`, method: 'PUT', csrf, trackChanges: true,
          confirmation: { title: `Save ${pol.title.toLowerCase()} grants for ${product}?`, action: 'Save grants', consequence: `Replace this person’s ${pol.title.toLowerCase()} grants for ${product}? Clearing every operation removes the person. The change applies on their next call and is audited.` },
          children: html`<div class="stack gap-3">${userId === null ? fieldWrap({ label: 'Person', inputId: `${sh}-user`, children: html`<select class="select" id="${sh}-user" name="userId" required>${a.people.filter(c => !granted.has(c.id)).map(c => html`<option value="${c.id}">${c.username}${c.displayName === c.username ? '' : ` (${c.displayName})`}</option>`)}</select>` }) : hid('userId', userId)}<fieldset class="options"><legend>Operations</legend><input type="hidden" name="operations" disabled data-type="array" />${ops.map(o => chk('operations', o.label, { desc: o.id, value: o.id, checked: o.checked }))}</fieldset>${hid('policy', pol.key)}${revisionInput(revision)}</div>` })
      }
      return html`${panel({ title: `${pol.title} by person`, description: pol.description, actions: canAdd ? btn({ label: 'Grant a person', variant: 'secondary', size: 'sm', ...opens(`grants-${pol.key}-add`) }) : undefined,
        children: html`${pol.grants.length ? html`<ul class="item-list divided">${pol.grants.map(g => { const p = a.people.find(c => c.id === g.id); return html`<li class="list-row">${icon('users')}<div class="grow"><strong>${p?.username ?? g.id}</strong>${!p ? html` ${badge('Not an active person', 'warning')}` : ''}<p class="supporting">${g.summary}</p></div>${btn({ label: 'Edit', variant: 'ghost', size: 'sm', ...opens(`grants-${pol.key}-${g.id}`) })}</li>` })}</ul>` : html`<p class="supporting">No one is granted. Nobody can use this until you grant a person.</p>`}${!pol.creatable ? html`<p class="supporting">Set the ceilings for this policy in Advanced native settings before granting people here.</p>` : ''}` })}
        ${pol.grants.map(g => grantSheet(g.id, `${pol.title} for ${a.people.find(p => p.id === g.id)?.username ?? g.id}`, g.id, g.operations))}
        ${canAdd ? grantSheet('add', `Grant ${pol.title.toLowerCase()}`, null, pol.operations.map(o => ({ ...o, checked: false }))) : ''}`
    })}
  </div>`
}

export interface AccessGridRole { id: string, name: string, href: string, people: number, members: { id: string, name: string, username: string }[], targets: { value: string, label: string }[], cells: { level: Status, sudo: string | null, limit: string | null }[] }
/**
 * `live`: the role model decides. `paused`: a paused trial, where the old model decides from its copy. `preview`: the shadow "After the move" preview.
 * `shadow`: the old model decides and its access is still edited here, with a link to the preview.
 */
/** The old model's per-person SSH host grants, edited here in shadow only. */
export interface SshGrantsProps { hosts: { id: string, revision: number }[], users: { id: string, username: string }[], grants: { host: string, user: string, username: string | null, shell: boolean, sudo: boolean }[] }
export interface ToolAccessProps { mode: 'live' | 'paused' | 'preview' | 'shadow', noun: 'instance' | 'host', targets: string[], roles: AccessGridRole[], previewHref: string, currentHref: string, toolPath: string, sheet: string | null, legacy: AccessProps | null, sshGrants: SshGrantsProps | null }

function renderSshGrants({ csrf, panel: g }: { csrf: string, panel: SshGrantsProps }): RawHtml {
  return panel({ title: 'SSH hosts by person', description: 'Who may use each host and its sudo account. A role that gives the SSH tool is required too.', children: html`<div class="stack gap-4">
    ${g.grants.length ? tbl('SSH hosts by person', ['Host', 'Person', 'Host use', 'Sudo account'], g.grants.map(x => html`<tr><th scope="row" class="mono">${x.host}</th><td data-label="Person">${x.username ?? x.user}</td><td data-label="Host use">${x.shell ? 'Allowed' : 'Not allowed'}</td><td data-label="Sudo account">${x.sudo ? 'Allowed' : 'Not allowed'}</td></tr>`)) : html`<p class="supporting">No one is granted a host.</p>`}
    ${g.hosts.map(h => html`<details class="all-fields"><summary class="btn btn-secondary btn-sm">Grant ${h.id} to a person</summary>${actionForm({ action: '/v1/admin/ssh/grant', method: 'POST', csrf, confirmation: { title: `Replace this person’s grant on ${h.id}?`, action: 'Replace grant', consequence: 'Tool and role grants remain required. Clearing access revokes subsequent calls.' }, children: html`${sshProof}<div class="stack gap-3">${revisionInput(h.revision)}${hid('host', h.id)}${fieldWrap({ label: 'Person', inputId: `${h.id}-user`, children: html`<select class="select" id="${h.id}-user" name="user" required>${g.users.map(u => html`<option value="${u.id}">${u.username}</option>`)}</select>` })}${chk('shell', 'Allow this person to use the host', { bool: true })}${chk('sudo', 'Allow the separate sudo account', { bool: true })}<div class="row">${btn({ type: 'submit', label: 'Save grant', variant: 'primary' })}</div></div>` })}</details>`)}
  </div>` })
}

const gridLimit = 6

export function renderToolAccess({ csrf, api, name, product, revision, panel: a }: { csrf: string, api: string, name: string, product: string, revision: number, panel: ToolAccessProps }): RawHtml {
  if (a.mode === 'shadow') return html`<div class="stack gap-4">
    ${banner({ status: 'info', role: 'status', title: 'The current access model decides until the trial starts', description: 'Edit access here as before. The new access model shows each role’s level per instance, read only, and edits it on the role page.', endContent: btn({ href: a.previewHref, label: 'After the move', variant: 'secondary', size: 'sm' }) })}
    ${a.legacy ? renderAccess({ csrf, api, name, product, revision, panel: a.legacy }) : ''}
    ${a.sshGrants ? renderSshGrants({ csrf, panel: a.sshGrants }) : ''}
  </div>`
  const nouns = a.noun === 'host' ? 'hosts' : 'instances', here = a.mode === 'preview' ? a.previewHref : a.currentHref
  // A plain GET form, so the person can be picked before scripts load. The tool page answers it with a redirect to that person's Check a call.
  const checkSheet = (r: AccessGridRole) => sheetFrame({ name: `check-${r.id}`, open: a.sheet === `check-${r.id}`, closeHref: here, title: `Check a call for ${r.name}`, description: 'Pick a person with this role and the instance. Nothing is run.',
    children: html`<form method="get" action="${a.toolPath}" data-check-picker=""><input type="hidden" name="tab" value="access" /><div class="sheet-body stack gap-3">
      ${fieldWrap({ label: 'Person', inputId: `check-${r.id}-person`, children: html`<select class="select" id="check-${r.id}-person" name="checkPerson" required>${r.members.map(m => html`<option value="${m.id}">${m.name} (${m.username})</option>`)}</select>` })}
      ${fieldWrap({ label: a.noun === 'host' ? 'Host' : 'Instance', inputId: `check-${r.id}-target`, children: html`<select class="select" id="check-${r.id}-target" name="check" required>${r.targets.map(t => html`<option value="${t.value}">${t.label}</option>`)}</select>` })}
    </div><div class="sheet-foot">${sheetCancel(here)}${btn({ type: 'submit', label: 'Open Check a call', variant: 'primary' })}</div></form>` })
  const cellBody = (c: AccessGridRole['cells'][number]) => html`<div class="stack gap-1"><span>${statusBadge(c.level)}</span>${c.sudo ? html`<span class="supporting">${c.sudo}</span>` : ''}${c.limit ? html`<span class="supporting">${icon('lock')} ${c.limit}</span>` : ''}</div>`
  const checkButton = (r: AccessGridRole) => r.members.length ? btn({ href: `${here}&sheet=${encodeURIComponent(`check-${r.id}`)}`, label: 'Check a call', variant: 'ghost', size: 'sm', attrs: { ...sheetTriggerAttrs(`sheet-check-${r.id}`), 'aria-label': `Check a call for ${r.name}` } }) : ''
  // Beyond six columns a grid is one nobody verifies (proposal section 2.6), so each role lists only the instances it reaches.
  const roleList = html`<ul class="item-list access-list" aria-label="Who can use ${product}">${a.roles.map(r => {
    const reached = new Set(r.targets.map(t => t.label)), shown = r.cells.flatMap((c, i) => reached.has(a.targets[i]!) ? [[a.targets[i]!, c] as const] : []), others = a.targets.length - shown.length
    return html`<li class="access-list-role"><div class="row center gap-2"><div class="grow stack gap-0"><a class="row-link" href="${r.href}"><strong>${r.name}</strong></a><span class="supporting">${r.people} ${r.people === 1 ? 'person' : 'people'}</span></div>${checkButton(r)}</div>
      <dl class="meta-list multi">${shown.map(([t, c]) => html`<div class="meta-item"><dt class="mono">${t}</dt><dd>${cellBody(c)}</dd></div>`)}</dl>${others ? html`<p class="supporting">${others === 1 ? `No access to the other ${a.noun}.` : `No access to the other ${others} ${nouns}.`}</p>` : ''}</li>`
  })}</ul>`
  return html`<div class="stack gap-4">
    ${a.mode === 'preview' ? banner({ status: 'info', role: 'status', title: 'After the move', description: 'A preview of the new access model. The current access model still decides, so nothing here is enforced yet.', endContent: btn({ href: a.currentHref, label: 'Back to current access', variant: 'secondary', size: 'sm' }) }) : ''}
    ${a.mode === 'paused' ? banner({ status: 'warning', role: 'status', title: 'The trial is paused', description: 'The old access model decides from its copy, so some people have less than their role gives. Each person’s page shows what is enforced now.' }) : ''}
    <section class="card card-flush" aria-labelledby="tool-access-title"><div class="card-head"><div class="grow"><h2 id="tool-access-title">Who can use ${product}</h2><p class="supporting">What each role really gets on each of the ${nouns}, after locks and limits. To change a level, open the role.</p></div></div>
    ${a.roles.length && a.targets.length > gridLimit ? roleList : a.roles.length && a.targets.length ? tbl(`Who can use ${product}`, ['Role', { label: 'People', cls: 'num' }, ...a.targets.map(t => ({ label: t, cls: 'mono' })), { label: 'Actions', srOnly: true }], a.roles.map(r => html`<tr>
      <th scope="row"><a class="row-link" href="${r.href}"><strong>${r.name}</strong></a></th><td data-label="People" class="num">${r.people}</td>
      ${r.cells.map((c, i) => html`<td data-label="${a.targets[i]!}">${cellBody(c)}</td>`)}
      <td class="actions-cell">${checkButton(r)}</td>
    </tr>`), 'link-rows access-grid') : html`<div class="card-body">${emptyState({ title: a.targets.length ? 'No role gives access yet' : `No ${nouns} yet`, headingLevel: 3, description: a.targets.length ? `Open a role and choose a level for ${product}.` : `Add one on the ${a.noun === 'host' ? 'Hosts' : 'Instances'} tab, then give it a level on a role.`, actions: btn({ href: '/admin/roles', label: 'Open roles', variant: 'secondary' }) })}</div>`}
    <div class="card-foot"><span class="supporting">Access is edited only on the role page. Check a call asks the server for one person with the role.</span></div></section>
    ${a.roles.filter(r => r.members.length).map(r => checkSheet(r))}
  </div>`
}

export interface RawApiProps { mode: string, options: { mode: string, label: string, detail: string }[], writeRoutes: boolean, openWrites: boolean, write: string, get: string }
/** The tool-wide lists that decide which Kubernetes sessions or Shodan operations anyone may start, read only here and set in Advanced. */
export interface SessionListProps { title: string, description: string, items: { label: string, allowed: string }[] }
/**
 * The "Restrict commands" switch. `kept` names why a tool keeps its limits whatever the switch says, and then no switch is shown.
 * `waiting` says why the switch has no effect yet: the old access model decides in shadow and in a paused trial.
 */
export interface PreviewEntryProps { command: string, note?: string }
/** What still decides something with the switch off and in effect, set only then. `unavailable` says why the commands could not be worked out. */
export interface StillApplyProps { unavailable?: string, keptCommands: string[], stillRefused: PreviewEntryProps[], depends: PreviewEntryProps[], storedSettings: PreviewEntryProps[] }
export interface RestrictProps { on: boolean, kept: string | null, waiting: 'shadow' | 'paused' | null, stillApply: StillApplyProps | null }
/**
 * The "Show secrets" switch, for a tool where turning it on can open something. `restrictOn` and `waiting` say why it has no effect now.
 * `opens` names what opens with it on while "Restrict commands" is off, and `toolKnows` says whether the installed tool version has its own setting,
 * so the page never promises to show a value the tool hides.
 */
export interface ShowSecretsProps { on: boolean, restrictOn: boolean, waiting: 'shadow' | 'paused' | null, opens: string[], version: string, toolKnows: boolean }
export interface LimitsProps { restrict: RestrictProps | null, showSecrets: ShowSecretsProps | null, writes: WritesProps, rawApi: RawApiProps | null, lists: SessionListProps | null }

function renderRawApi({ csrf, api, product, revision, raw: r }: { csrf: string, api: string, product: string, revision: number, raw: RawApiProps }): RawHtml {
  return html`<div class="split has-aside"><div class="stack gap-4">
    ${trackedForm({ action: `${api}/raw-api`, method: 'PATCH', csrf, confirmation: { title: `Change the Raw API mode for ${product}?`, action: 'Change mode', consequence: 'It applies to every caller on the next call. This change is audited.' },
      children: panel({ title: 'Raw API mode', description: `The most ${product} raw API calls may do for any caller.`, children: html`<div class="stack gap-3"><fieldset class="options"><legend class="sr-only">Raw API mode</legend>${r.options.map(o => html`<label class="option"><input type="radio" name="mode" value="${o.mode}"${o.mode === r.mode ? raw(' checked') : ''} /><div><strong>${o.label}</strong><span>${o.detail}</span></div></label>`)}</fieldset>${revisionInput(revision)}<span class="supporting">${SAVED}</span></div>` }) })}
    ${trackedForm({ action: `${api}/raw-api/routes`, method: 'PUT', csrf, confirmation: { title: `Change the raw route patterns for ${product}?`, action: 'Change patterns', consequence: 'They apply to every caller on the next call. This change is audited.' },
      children: panel({ title: 'Route patterns', description: `Which paths ${product} raw calls may use. One pattern per line.`, children: html`<div class="stack gap-3">${r.writeRoutes ? html`${textArea({ label: 'Write routes', name: 'write', value: r.write, rows: 4, spellCheck: false, attrs: { 'data-type': 'lines' } })}<p class="supporting">${r.openWrites ? 'Optional. Leave empty to allow any path for raw writes.' : 'Required for any raw write.'} Each line is a method and a relative path, such as <code>PATCH _apis/wit/workitems/*</code>. Methods: POST, PATCH, PUT or DELETE.</p>` : hid('write', r.write, 'lines')}${textArea({ label: 'GET routes (optional)', name: 'get', value: r.get, rows: 4, spellCheck: false, attrs: { 'data-type': 'lines' } })}<p class="supporting">Leave empty to allow any path for raw reads. A <code>*</code> segment matches exactly one segment and a final <code>**</code> matches any deeper path.</p>${revisionInput(revision)}<span class="supporting">${SAVED}</span></div>` }) })}
  </div>${panel({ title: 'Two settings are required', description: `A raw call needs this mode and Allow raw API calls on the role of the caller. Set it on the role’s Access tab.` })}</div>`
}

const restrictWaiting = { shadow: 'It has no effect yet: the old access model decides until the access trial starts, so the limits below apply.', paused: 'It has no effect while the access trial is paused: the old access model decides, so the limits below apply.' } as const
const setOnlySentence = 'A command that only sets a password or key, such as creating a user with a password, is allowed for Read/write and follows the vendor\'s permissions.'

function renderShowSecrets({ csrf, api, product, revision, show: s }: { csrf: string, api: string, product: string, revision: number, show: ShowSecretsProps }): RawHtml {
  const toggle = asSwitch(html`${hid('show', String(!s.on), 'boolean')}<button type="submit" class="toggle" role="switch" aria-checked="${String(s.on)}"><span class="switch${s.on ? ' on' : ''}" aria-hidden="true"></span>Show secrets</button>`)
  const confirmation = s.on
    ? { title: `Turn off Show secrets for ${product}?` as const, action: 'Turn off', consequence: 'The commands that return a password, key or token keep the stored limits again. This change is audited.' }
    : { title: `Turn on Show secrets for ${product}?` as const, action: 'Turn on', consequence: 'With Restrict commands off, agents of people with access can see the passwords, keys and tokens these commands return. The preview names what opens and who holds the level it needs. This change is audited.' }
  const why = s.waiting ? restrictWaiting[s.waiting] : s.restrictOn ? 'It has no effect while Restrict commands is on, because the stored limits decide these commands and the tool is not told to show secrets.' : ''
  const tool = s.toolKnows
    ? `The installed ${product} ${s.version} hides the secret values it returns unless this is on and Restrict commands is off.`
    : `The installed ${product} ${s.version} has no setting for this, so a value it hides stays hidden. The switch decides only which commands may run.`
  return panel({ title: 'Show secrets', description: s.on ? 'On. With Restrict commands off, the items below follow the vendor\'s permissions for the level that may run them, and they can return passwords, keys and tokens.' : 'Off. The items below keep the stored limits, because they can return a password, key or token.',
    actions: actionForm({ action: `${api}/show-secrets`, method: 'PATCH', csrf, confirmation, children: html`${revisionInput(revision)}${toggle}` }),
    children: html`<div class="stack gap-2" data-show-secrets="">${why ? html`<p class="supporting" data-show-secrets-waiting="">${why}</p>` : ''}<p class="supporting">${tool}</p>
      <p class="supporting">A delegated token gets one of these commands only when it was made with an exact pick of it. Commands on the account Artium signs in with stay blocked, and the credential Artium stores, its sessions and its tokens are never shown.</p>
      ${namesList('Opens with Restrict commands off', s.opens)}</div>` })
}

function renderRestrict({ csrf, api, product, revision, restrict: r }: { csrf: string, api: string, product: string, revision: number, restrict: RestrictProps }): RawHtml {
  if (r.kept) return panel({ title: 'Restrict commands', description: r.kept })
  const toggle = asSwitch(html`${hid('restrict', String(!r.on), 'boolean')}<button type="submit" class="toggle" role="switch" aria-checked="${String(r.on)}"><span class="switch${r.on ? ' on' : ''}" aria-hidden="true"></span>Restrict commands</button>`)
  const confirmation = r.on
    ? { title: `Turn off Restrict commands for ${product}?` as const, action: 'Turn off', consequence: `${product}'s own permissions decide what each role's Read only or Read/write gives, beyond the limits stored below. ${setOnlySentence} Commands that return a secret or touch the credential Artium uses stay limited. This change is audited.` }
    : { title: `Turn on Restrict commands for ${product}?` as const, action: 'Turn on', consequence: 'The stored limits below apply again to every caller. This change is audited.' }
  return panel({ title: 'Restrict commands', description: r.on ? 'On. The limits below narrow what each role can do. Read only and Read/write on the role are the recommended way to control access, and these limits are an optional extra.' : `Off. ${product}'s own permissions decide, and commands that handle credentials stay limited. ${setOnlySentence}`,
    actions: actionForm({ action: `${api}/restrict-commands`, method: 'PATCH', csrf, confirmation, children: html`${revisionInput(revision)}${toggle}` }),
    children: r.waiting ? html`<p class="supporting" data-restrict-waiting="">${restrictWaiting[r.waiting]}</p>` : '' })
}

const namesList = (title: string, entries: readonly (string | PreviewEntryProps)[]) => entries.length ? html`<details${entries.length <= 8 ? raw(' open') : ''}><summary>${title} (${entries.length})</summary><ul class="item-list">${entries.map(e => typeof e === 'string' ? html`<li><code>${e}</code></li>` : html`<li><code>${e.command}</code>${e.note ? html` <span class="supporting">${e.note}</span>` : ''}</li>`)}</ul></details>` : ''

export function renderLimits({ csrf, name, api, product, revision, panel: l }: { csrf: string, name: string, api: string, product: string, revision: number, panel: LimitsProps }): RawHtml {
  const secrets = l.showSecrets ? renderShowSecrets({ csrf, api, product, revision, show: l.showSecrets }) : ''
  const r = l.restrict, raw_ = l.rawApi ? renderRawApi({ csrf, api, product, revision, raw: l.rawApi }) : ''
  // With the switch off and in effect, a stored limit that no longer decides anything is hidden. The ones that still decide something stay, editable as before.
  if (r && !r.on && !r.kept && !r.waiting && r.stillApply) {
    const { unavailable, keptCommands, stillRefused, depends, storedSettings } = r.stillApply, writes = l.writes.capable && (keptCommands.length > 0 || storedSettings.length > 0)
    return html`<div class="stack gap-4">
    ${renderRestrict({ csrf, api, product, revision, restrict: r })}
    ${secrets}
    <section class="stack gap-4" aria-labelledby="limits-still-apply" data-limits-still-apply=""><h2 id="limits-still-apply">Limits that still apply</h2>
      ${unavailable ? html`<p class="supporting" data-preview-unavailable="">${unavailable} The stored write settings are shown below as they are kept.</p>` : ''}
      <p class="supporting">${writes ? 'The write settings below still decide the commands that handle credentials and the commands that read a stored setting. ' : storedSettings.length ? 'The commands that read a stored setting keep it, set in Advanced. ' : ''}${l.rawApi ? 'Raw API calls still follow the Raw API settings below. ' : ''}Budgets and scopes set in Advanced still apply.</p>
      ${namesList('Commands that handle credentials or confidential data', keptCommands)}${namesList('Commands that read a stored setting', storedSettings)}${namesList('Commands still refused', stillRefused)}${namesList('Commands whose answer depends on the request', depends)}
      ${writes || unavailable ? renderWrites({ csrf, name, api, product, revision, panel: l.writes, stillApply: !unavailable }) : ''}
      ${raw_}
    </section>
  </div>`
  }
  return html`<div class="stack gap-4">
    ${r ? renderRestrict({ csrf, api, product, revision, restrict: r }) : ''}
    ${secrets}
    <p class="supporting">Limits apply to everyone, whatever their role. A role can never go above them.</p>
    ${renderWrites({ csrf, name, api, product, revision, panel: l.writes })}
    ${l.lists ? panel({ title: l.lists.title, description: l.lists.description, children: tbl(l.lists.title, ['Kind', 'Allowed for everyone'], l.lists.items.map(i => html`<tr><th scope="row">${i.label}</th><td data-label="Allowed for everyone">${i.allowed}</td></tr>`)) }) : ''}
    ${raw_}
  </div>`
}

export interface ToolProps {
  csrf: string, name: string, api: string, product: string, mark: string, version: string, revision: number, enabled: boolean, state: Status, writes: Status, checkedAt: string | null
  setup: { title: string, detail: string, at: string | null, state: 'done' | 'fail' | 'todo' }[], tabs: (TabLink & { icon: IconName })[]
  panel: { tab: 'instances', instances: InstancesProps } | { tab: 'hosts', hosts: SshToolHostsProps } | { tab: 'access', access: ToolAccessProps } | { tab: 'limits', limits: LimitsProps }
    | { tab: 'advanced', writeState: string, guide: string, grantNote: boolean, settings: string }
}

function describeJson(text: string) {
  try { const v: unknown = JSON.parse(text); return v !== null && typeof v === 'object' && !Array.isArray(v) ? { valid: true, message: 'Valid JSON object.' } : { valid: false, message: 'Enter a JSON object, such as {}.' } }
  catch (e) { return { valid: false, message: `Not valid JSON: ${(e as Error).message}` } }
}

const enableToggle = (enabled: boolean) => asSwitch(html`${hid('enabled', String(!enabled), 'boolean')}<button type="submit" class="toggle" role="switch" aria-checked="${String(enabled)}"><span class="switch${enabled ? ' on' : ''}" aria-hidden="true"></span>Enabled</button>`)
const turn = (enabled: boolean, subject: string, consequence: string) => ({ title: `${enabled ? 'Turn off' : 'Turn on'} ${subject}?` as const, action: enabled ? 'Turn off' : 'Turn on', consequence })

export function renderTool({ csrf, name, api, product, mark, version, revision, enabled, state, writes, checkedAt, setup, tabs, panel: p }: ToolProps): RawHtml {
  let body: RawHtml
  if (p.tab === 'instances') body = renderInstances({ csrf, name, product, panel: p.instances })
  else if (p.tab === 'hosts') body = renderSshToolHosts({ csrf, panel: p.hosts })
  else if (p.tab === 'limits') body = renderLimits({ csrf, name, api, product, revision, panel: p.limits })
  else if (p.tab === 'access') body = renderToolAccess({ csrf, api, name, product, revision, panel: p.access })
  else {
    const js = describeJson(p.settings)
    body = html`<div class="stack gap-4">
      ${banner({ status: 'warning', title: 'This replaces all native settings', description: `Saving keeps the credential and clears cached health. Omitting write settings disables the permissions those settings control. Use Safety limits for everyday changes.${p.grantNote ? ' Per-person grants are managed with the picker on the Access tab. Omitting a policy turns it off and removes its grants.' : ''}` })}
      ${trackedForm({ action: api, method: 'PATCH', csrf, confirmation: { title: `Replace the native settings for ${product}?`, action: 'Replace settings', consequence: 'The credential is kept.' },
        children: panel({ title: 'Native settings (JSON)', description: `Current: ${p.writeState}.`, children: html`<div class="stack gap-3">${revisionInput(revision)}<p>${p.guide}</p>${p.grantNote ? html`<p class="supporting">Per-person grants are managed with the picker on the Access tab.</p>` : ''}${textArea({ label: 'Native settings (JSON object)', name: 'nativeSettings', value: p.settings, rows: 10, spellCheck: false, required: true, attrs: { 'data-type': 'json', 'data-json-check': '' } })}<p class="note" data-json-status="" data-valid="${String(js.valid)}" aria-live="polite">${js.message}</p><span class="supporting">{} clears settings.</span></div>` }) })}
    </div>`
  }
  return html`<div class="stack gap-4">
    <div class="row between center wrap gap-3"><div class="row center gap-3"><span class="tool-ico lg" aria-hidden="true">${mark}</span><div class="row center wrap gap-2"><code>${name} · ${version}</code>${statusBadge(state)}${badge(writes.word, writes.tone === 'warn' ? 'warning' : 'neutral')}<span class="supporting">Checked ${timeEl(checkedAt, 'never')}</span></div></div>
      ${actionForm({ action: api, method: 'PATCH', csrf, confirmation: turn(enabled, product, enabled ? 'New calls are blocked. People keep their roles.' : 'People whose roles grant it can call it.'), children: html`${revisionInput(revision)}${enableToggle(enabled)}` })}
    </div>${renderSetup(setup)}<p class="note" data-test-result="" role="status"></p>${tabsNav('Tool sections', tabs)}${body}
  </div>`
}

interface Pin { id: string, endpoint: string, trust: string, fingerprint: string, endpointFingerprint: string | null, note: string | null, subject: string, expires: string, endpointExpires: string | null }
export interface InstanceProps {
  csrf: string, tool: string, product: string, mark: string, api: string, path: string, toolRevision: number, id: string, name: string, revision: number, enabled: boolean
  state: Status, outcomes: { ok: Status, error: Status }, writes: Status, checkedAt: string | null, setup: (ToolProps['setup'][number] & { test?: boolean })[]
  failure: { shown: boolean, summary: string, code: string, certificateHint: boolean, diagnostic: string }, github: GithubConnectionProps | null, controllerOrigin: string | null
  connection: CredentialEditorProps, certificates: { saved: boolean, intro: string, expiring: boolean, pins: Pin[], alwaysOfferInspection: boolean, endpoints: string[], trust: TrustOptions }
  testGuide: string, change: { actor: string | null, at: string | null, revision: number } | null
}

export function renderInstance({ csrf, tool, product, mark, api, path, toolRevision, id, name, revision, enabled, state, outcomes, writes, checkedAt, setup, failure, github, controllerOrigin, connection, certificates: c, testGuide, change }: InstanceProps): RawHtml {
  const versions = html`${hid('expectedId', id)}${revisionInput(revision)}`, inspectable = c.endpoints.length > 0 && (c.alwaysOfferInspection || failure.certificateHint)
  return html`<div class="stack gap-4" data-instance-outcomes="${JSON.stringify(outcomes)}">
    <div class="row between center wrap gap-3">
      <div class="row center gap-3"><span class="tool-ico lg" aria-hidden="true">${mark}</span><div class="row center wrap gap-2"><code>${tool}</code><span data-tool-state="">${statusBadge(state)}</span>${badge(writes.word, writes.tone === 'warn' ? 'warning' : 'neutral')}<span class="supporting">Checked <span data-check-time="">${timeEl(checkedAt, 'never')}</span></span></div></div>
      <div class="row center gap-2">
        ${tool !== 'rest-axi' ? actionForm({ action: `${path}/test`, method: 'POST', csrf, attributes: { 'data-test-tool': tool }, children: btn({ type: 'submit', label: 'Test connection', variant: 'secondary', icon: 'test' }) }) : ''}
        ${actionForm({ action: path, method: 'PATCH', csrf, confirmation: turn(enabled, name, enabled ? 'Calls to it fail with INSTANCE_DISABLED until you turn it on again.' : 'Agents who can use it can call it again.'), children: html`${versions}${enableToggle(enabled)}` })}
      </div>
    </div>
    <div data-check-failure=""${failure.shown ? '' : raw(' hidden')}>${banner({ status: 'error', title: 'Last test failed', description: html`<span data-check-summary="">${failure.summary}</span>`, children: html`<div class="stack gap-2"><p>Agents calling this instance get <code data-check-error="">${failure.code}</code><span data-check-cert-hint="">${failure.certificateHint ? '. Review the endpoint under Certificates below.' : '.'}</span></p><details><summary>Show diagnostic</summary><pre data-check-diagnostic="">${failure.diagnostic}</pre></details></div>` })}</div>
    ${renderSetup(setup)}<p class="note" data-test-result="" role="status"></p>${github ? renderGithubConnection({ csrf, ...github }) : ''}
    ${controllerOrigin !== null ? trackedForm({ action: `${api}/origin`, method: 'PUT', csrf, confirmation: { title: 'Save this controller address?', action: 'Save address', consequence: 'No credentials are sent. A changed address removes the previous token and certificate trust.' },
      children: panel({ title: 'Controller address', description: 'For password sign-in, save the address first, then check its certificate and sign in below.', children: html`<div class="stack gap-3">${versions}${hid('expectedToolRevision', toolRevision, 'number')}${hid('instance', name)}${textInput({ label: 'Controller HTTPS origin', name: 'origin', type: 'url', value: controllerOrigin, required: true })}<p class="supporting">Changing the saved address removes the previous token and certificate trust. Saving sends no credentials.</p></div>` }) }) : ''}
    ${trackedForm({ action: `${path}/credential`, method: 'PATCH', csrf, saveTool: tool, attributes: { 'data-save-instance': name }, confirmation: { title: `Save the connection for ${name}?`, action: 'Save connection', consequence: 'Unchanged stored secrets are kept for the same identity, and native settings are kept.' },
      children: panel({ title: 'Connection', description: `How Artium signs in to ${product} for ${name}. Secrets are encrypted and never shown again.`, children: html`<div class="stack gap-3">${versions}${hid('expectedToolRevision', toolRevision, 'number')}${renderCredentialEditor(connection)}${tool !== 'rest-axi' ? html`<label class="check"><input type="checkbox" name="testAfterSave" data-save-and-test="" data-untracked="" checked /> Test after saving</label>` : ''}</div>` }) })}
    ${!c.saved ? panel({ title: 'Trusted certificates', description: 'Trust applies only to this instance’s saved endpoints.', children: html`<p class="supporting">Save a connection first. Certificates are inspected at the saved endpoints.</p>` }) : html`
      ${panel({ title: 'Trusted certificates', description: c.intro, children: html`<div class="stack gap-3">
        ${c.expiring ? banner({ status: 'warning', role: 'alert', title: 'A trusted certificate expires soon', description: 'A trusted certificate has expired or expires within 30 days. Re-inspect this endpoint for rotation.' }) : ''}
        ${c.pins.length ? tbl('Trusted certificates', ['Endpoint', 'Trust', 'Fingerprint (SHA-256)', 'Expires', { label: 'Actions', srOnly: true }], c.pins.map(p => html`<tr>
          <td data-label="Endpoint"><code>${p.endpoint}</code></td><td data-label="Trust">${badge(p.trust, 'neutral')}</td>
          <td data-label="SHA-256"><div class="stack gap-0"><code>${p.fingerprint}</code>${p.endpointFingerprint ? html`<span class="supporting">Endpoint: <code>${p.endpointFingerprint}</code></span>` : ''}${p.note ? html`<span class="supporting">${p.note}</span>` : ''}<span class="supporting">${p.subject}</span></div></td>
          <td data-label="Expires"><div class="stack gap-0"><span>${p.expires}</span>${p.endpointExpires ? html`<span class="supporting">Endpoint: ${p.endpointExpires}</span>` : ''}</div></td>
          <td>${actionForm({ action: `${path}/certificates`, method: 'DELETE', csrf, confirmation: { title: 'Remove this endpoint trust?', action: 'Remove trust', consequence: 'Separately saved Certificate verification fields remain.' }, children: html`${hid('id', p.id)}${btn({ type: 'submit', label: 'Remove endpoint trust', variant: 'secondary', size: 'sm' })}` })}</td>
        </tr>`), 'instances-list') : html`<p class="supporting">No certificates trusted for this instance. Hostname and expiry checks always apply.</p>`}
        <div class="row between center wrap gap-3"><span class="supporting" data-inspect-hint="">${inspectable ? 'Compare the fingerprint with the one the appliance shows before trusting.' : 'Inspection is offered after a connection test fails with a certificate error.'}</span>
          ${c.endpoints.length ? actionForm({ action: `${path}/certificates/inspect`, method: 'POST', csrf, attributes: { 'data-inspect-certificate': '', 'data-always-inspect': c.alwaysOfferInspection ? '1' : undefined, hidden: !inspectable || undefined },
            children: html`<div class="row center gap-2">${c.endpoints.length > 1 ? html`<label class="sr-only" for="endpoint-index">Saved TLS endpoint</label><select id="endpoint-index" name="endpointIndex" data-type="number" class="select">${c.endpoints.map((ep, i) => html`<option value="${i}">${ep}</option>`)}</select>` : html`${hid('endpointIndex', 0, 'number')}<code>${c.endpoints[0]}</code>`}${btn({ type: 'submit', label: 'Inspect certificate', variant: 'secondary', size: 'sm', icon: 'cert' })}</div>` }) : ''}
        </div>
      </div>` })}${renderCertificateInspectionDialog({ csrf, path, name, trust: c.trust })}`}
    ${panel({ title: 'Danger zone', children: html`<div class="row between center wrap gap-3"><div class="stack gap-0"><p><strong>Delete instance</strong></p><span class="supporting">Permanent. Removes its credential, certificate trust and health. Calls that name it fail with INSTANCE_NOT_FOUND. Audit history is kept.</span></div>${actionForm({ action: path, method: 'DELETE', csrf, successUrl: `/admin/tools/${tool}`, confirmation: { consequence: `Its credential, certificate trust and health are removed. This cannot be undone.`, title: `Delete ${name}?`, action: 'Delete', typedName: name }, children: html`${versions}${btn({ type: 'submit', label: 'Delete…', variant: 'ghost', size: 'sm', className: 'danger', icon: 'trash' })}` })}</div>` })}
    ${tool !== 'rest-axi' ? panel({ title: 'What the test does', children: html`<p>Runs one harmless read: <code>${testGuide}</code>. It does not enable the tool or grant access.</p>` }) : ''}
    ${panel({ title: 'Keeping secrets', children: html`<p>Leave a stored secret blank to keep it. Changing authentication, mode, kind, tenant, client or URL needs new secrets.</p>${change ? lastChange(change.actor, change.at) : ''}` })}
  </div>`
}
