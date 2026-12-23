import { renderCertificateInspectionDialog, renderCredentialEditor, renderGithubConnection, type CredentialEditorProps, type GithubConnectionProps, type TrustOptions } from './credentials.js'
import { attrs, html, raw, type RawHtml } from './html.js'
import { takesInstanceFlag } from '../shared/instance-flag.js'
import { actionForm, asSwitch, badge, banner, btn, chk, emptyCard, fieldWrap, filterForm, hid, icon, lastChange, moreMenu, panel, revisionInput, sheet, sheetTriggerAttrs, statusBadge, tabsNav, tbl, textArea, textInput, timeEl, trackedForm, type IconName, type Status, type TabLink } from './ui.js'

export interface ToolsProps {
  filters: { show: 'all' | 'enabled' | 'attention', q: string, links: { label: string, count: number, href: string, current: boolean }[] }
  tools: { href: string, name: string, product: string, mark: string, version: string, instances: string, failing: string | null, state: Status, enabled: boolean, writes: Status, rawApi: string, roles: number, checkedAt: string | null }[]
  certificates: { subject: string, issuer: string, expiresAt: string, fingerprint: string }[]
}

export function renderTools({ filters, tools, certificates }: ToolsProps): RawHtml {
  return html`<div class="stack gap-4">
    ${filterForm({ action: '/admin/tools', children: html`<div class="row gap-1" role="group" aria-label="Show">${filters.links.map(l => btn({ href: l.href, label: `${l.label} ${l.count}`, variant: l.current ? 'secondary' : 'ghost', size: 'sm', attrs: { 'aria-current': l.current ? 'page' : undefined } }))}</div>${filters.show !== 'all' ? hid('show', filters.show) : ''}${textInput({ label: 'Filter tools', hideLabel: true, type: 'search', name: 'q', value: filters.q, size: 'sm', startIcon: 'search', placeholder: 'Filter tools' })}` })}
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

interface InstanceRow { name: string, description: string, endpoint: string, href: string, status: Status, writes: Status, checkedAt: string | null, instance: { path: string, id: string, revision: number, enabled: boolean, readOnly: boolean, description: string, editOpen: boolean } | null }
export interface AddInstanceProps { tool: string, product: string, api: string, toolRevision: number, open: boolean, awx: boolean, hasInstances: boolean, editor: CredentialEditorProps | null }
export interface InstancesProps { page: string, ssh: boolean, testGuide: string | null, rows: InstanceRow[], github: GithubConnectionProps | null, addInstance: AddInstanceProps | null }

export function renderInstances({ csrf, name, product, panel: { page, ssh, testGuide, rows, github, addInstance } }: { csrf: string, name: string, product: string, panel: InstancesProps }): RawHtml {
  const testable = addInstance?.tool !== 'rest-axi'
  return html`<div class="stack gap-4">
    ${panel({
      title: 'Instances', description: ssh ? 'SSH hosts are reported as instances. Hosts, bindings and grants stay on their own pages.' : `Each instance is a named connection to ${product} with its own credential, certificates and read-only setting.`,
      actions: ssh ? btn({ href: '/admin/ssh', label: 'Manage hosts', variant: 'secondary', size: 'sm' }) : btn({ href: `${page}?sheet=add-instance`, label: 'Add instance', variant: 'primary', size: 'sm', icon: 'plus', attrs: sheetTriggerAttrs('sheet-add-instance') }),
      children: rows.length ? tbl(`${product} instances`, ['Instance', 'Endpoint', 'Status', 'Writes', 'Last checked', { label: 'Actions', srOnly: true }], rows.map(row => {
        const inst = row.instance, sh = `edit-${row.name}`
        return html`<tr>
          <th scope="row"><div class="stack gap-0"><a href="${row.href}">${row.name}</a><span class="supporting">${row.description || (ssh ? 'SSH host' : 'No description')}</span></div></th>
          <td data-label="Endpoint"><code>${row.endpoint}</code></td><td data-label="Status">${statusBadge(row.status)}</td>
          <td data-label="Writes">${row.writes.tone === 'warn' ? badge(row.writes.word, 'warning') : row.writes.word}</td>
          <td data-label="Last checked"><span class="supporting">${timeEl(row.checkedAt, 'Never')}</span></td>
          <td class="actions-cell">${!inst ? btn({ href: row.href, label: ssh ? 'Manage' : 'Open', variant: 'ghost', size: 'sm' }) : html`<div class="row end center gap-1">
            ${testable ? actionForm({ action: `${inst.path}/test`, method: 'POST', csrf, successMessage: 'Test passed.', children: btn({ type: 'submit', label: 'Test', variant: 'secondary', size: 'sm', icon: 'test' }) }) : ''}
            ${btn({ href: `${page}?sheet=${sh}`, label: 'Edit', variant: 'ghost', size: 'sm', icon: 'pen', attrs: sheetTriggerAttrs(`sheet-${sh}`) })}
            ${moreMenu(`More actions for ${row.name}`, html`
              ${actionForm({ action: inst.path, method: 'PATCH', csrf, confirmation: inst.enabled ? { consequence: `Disable ${row.name}? Calls to it fail with INSTANCE_DISABLED until you enable it again. Its credential and certificates are kept.`, title: `Disable ${row.name}?`, action: 'Disable' } : { consequence: `Enable ${row.name}? Agents who can use it can call it again.`, title: `Enable ${row.name}?`, action: 'Enable' }, children: html`${hid('expectedId', inst.id)}${revisionInput(inst.revision)}${hid('enabled', String(!inst.enabled), 'boolean')}${btn({ type: 'submit', label: inst.enabled ? 'Disable' : 'Enable', variant: 'ghost' })}` })}
              <hr />
              ${actionForm({ action: inst.path, method: 'DELETE', csrf, confirmation: { consequence: `Delete ${row.name}? Its credential, certificate trust and health are removed. Calls that name it fail with INSTANCE_NOT_FOUND. Audit history is kept.`, title: `Delete ${row.name}?`, action: 'Delete', typedName: row.name }, children: html`${hid('expectedId', inst.id)}${revisionInput(inst.revision)}${btn({ type: 'submit', label: 'Delete…', variant: 'ghost', className: 'danger', icon: 'trash' })}` })}
            `, { sm: true })}
          </div>`}</td>
        </tr>`
      }), 'instances-list') : html`<p class="supporting">${ssh ? 'No hosts are registered yet.' : `No instances yet. Add one to connect ${product}.`}</p>`,
    })}
    ${github ? renderGithubConnection({ csrf, ...github }) : ''}
    ${ssh ? html`${panel({ title: 'Dedicated SSH identity', children: html`<p>SSH requires separately managed host trust, caller grants and encrypted ordinary account bindings. Generic tenant credentials cannot configure SSH.</p><p><a href="/admin/ssh">Manage hosts, account bindings and grants</a> · <a href="/admin/ssh/credentials">Manage encrypted SSH credentials</a></p>` })}
      ${panel({ title: 'Check authentication per host', children: html`<p>As a caller with a shell grant, run <code>artium-axi ssh-axi host list</code>, then <code>artium-axi ssh-axi doctor &lt;host&gt;</code>. This checks authentication only. There is no shared connection test or cached health result.</p>` })}`
      : html`${name !== 'rest-axi' ? panel({ title: 'What the test does', children: html`<p>Runs one harmless read per instance: <code>${testGuide}</code>. It does not enable the tool or grant access.</p>` }) : ''}
      ${panel({ title: 'Choosing an instance', children: html`<p>Agents name an instance with <code>${!takesInstanceFlag(name) ? 'artium-axi rest-axi describe <name>' : `artium-axi --instance <name> ${name}`}</code>.${takesInstanceFlag(name) ? ' With one usable instance the flag is optional.' : ''}</p>` })}`}
    ${rows.filter(r => r.instance).map(r => { const i = r.instance!; return sheet({
      name: `edit-${r.name}`, open: i.editOpen, closeHref: page, title: `Edit ${r.name}`, description: 'The name never changes. To rename an instance, add a new one and delete this one.',
      submit: 'Save instance', action: i.path, method: 'PATCH', csrf, trackChanges: true, confirmation: { title: `Save ${r.name}?`, action: 'Save', consequence: `Save the description and read-only setting of ${r.name}? Agents see the new description on their next listing.` },
      children: html`<div class="stack gap-3">${hid('expectedId', i.id)}${revisionInput(i.revision)}${textArea({ label: 'Description', name: 'description', value: i.description, rows: 3, maxLength: 500, description: 'Agents read this to choose between instances. Say what the instance is for.' })}${chk('readOnly', 'Read-only', { desc: 'Blocks every write through this instance, even when the tool allows writes.', checked: i.readOnly, bool: true })}<p class="supporting">Change the connection and certificates on <a href="${r.href}">the instance page</a>.</p></div>`,
    }) })}
    ${addInstance ? sheet({
      name: 'add-instance', open: addInstance.open, closeHref: page, title: 'Add instance', description: `Connect another ${addInstance.product} endpoint under its own name.`,
      submit: 'Add instance', action: addInstance.awx ? `${addInstance.api}/origin` : `${addInstance.api}/instances`,
      method: addInstance.awx ? 'PUT' : 'POST', csrf, confirmation: { title: `Add this ${addInstance.product} instance?`, action: 'Add instance', consequence: 'It starts read-only.' }, saveTool: addInstance.awx ? undefined : addInstance.tool,
      footLead: addInstance.awx || addInstance.tool === 'rest-axi' ? undefined : html`<label class="check"><input type="checkbox" name="testAfterSave" data-save-and-test="" data-untracked="" checked /> Test after saving</label>`,
      children: html`<div class="stack gap-3">${hid('expectedToolRevision', addInstance.toolRevision, 'number')}${addInstance.awx ? revisionInput(0) : ''}
        ${textInput({ label: 'Name', id: 'instance-name', name: addInstance.awx ? 'instance' : 'name', autoComplete: 'off', spellCheck: false, controlClassName: 'mono', description: 'Lowercase letters, digits and hyphens. Agents type this name, and it never changes.', required: true, maxLength: 32, pattern: '[a-z0-9][a-z0-9\\-]*' })}
        ${addInstance.awx ? textInput({ label: 'Controller HTTPS origin', id: 'instance-origin', name: 'origin', type: 'url', description: 'Save the address first, then open the instance to inspect its certificate, save credentials and edit its description.', required: true }) : textArea({ label: 'Description', id: 'instance-description', name: 'description', rows: 3, maxLength: 500, description: 'Say what this instance is for, for example “Production cluster. Use for inventory only.”' })}
        ${addInstance.hasInstances && takesInstanceFlag(addInstance.tool) ? banner({ status: 'warning', title: 'Scripts may need to name an instance', description: 'Calls that omit --instance fail with INSTANCE_REQUIRED when more than one enabled, configured instance is granted to the caller.' }) : ''}
        ${addInstance.editor ? renderCredentialEditor(addInstance.editor) : ''}
        <p class="supporting">New instances start read-only.${addInstance.tool !== 'rest-axi' ? ' Change this on the instance after it passes its test.' : ''}</p>
      </div>`,
    }) : ''}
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

export function renderWrites({ csrf, name, api, product, revision, panel: p }: { csrf: string, name: string, api: string, product: string, revision: number, panel: WritesProps }): RawHtml {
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
    return panel({ title: 'Allowed operations', description: html`<span data-ops-selected="">${total}</span> of ${supported} selected. Unselected operations stay blocked. At least one is required to turn writes on.${familyNote}`,
      children: html`<div class="stack gap-3"${attrs({ 'data-require-checked': p.minimum ? 'operations' : undefined, 'data-require-when': p.minimum ? 'enabled' : undefined, 'data-require-message': p.minimum ?? undefined })}><p class="field-error" data-field-error="" role="alert" hidden></p><div class="filters row center wrap gap-2">${textInput({ label: 'Filter operations', hideLabel: true, type: 'search', name: 'q', value: q, startIcon: 'search', size: 'sm', placeholder: 'Filter operations, for example note or close', form: 'ops-filter' })}<div class="seg" role="radiogroup" aria-label="Show">${(['all', 'selected', 'deletes'] as const).map(v => html`<label><input class="sr-only" type="radio" name="show" value="${v}" form="ops-filter"${show === v ? raw(' checked') : ''} />${labels[v]}</label>`)}</div>${btn({ type: 'submit', label: 'Apply', variant: 'secondary', size: 'sm', attrs: { form: 'ops-filter', 'data-hide-on-hydrate': '' } })}</div>${selCtrl('shown operations')}<div class="ops">${list}</div><p class="supporting" data-ops-empty=""${any ? raw(' hidden') : ''}>No operations match this filter.</p></div>` })
  }
  return html`<div class="split has-aside" data-write-access="">
    <div class="stack gap-4">${!p.capable ? panel({ title: 'Always read-only', description: `${product} cannot change data through Artium.`, children: html`<p>${p.readOnlyReason}</p><p>No write actions are currently granted.</p>` }) : html`
      ${p.unsupported ? banner({ status: 'error', role: 'alert', title: 'Unsupported operations saved', description: 'The saved allow-list contains operations outside the pinned catalogue. Save write permissions to remove them.' }) : ''}
      ${trackedForm({ action: `${api}/write-access`, method: 'PATCH', csrf, attributes: p.unsupported ? { 'data-saved-differs': '' } : undefined, confirmation: { title: `Save write permissions for ${product}?`, action: 'Save write permissions', consequence: p.confirmation }, children: html`<div class="stack gap-4">${revisionInput(revision)}${panel({ title: 'Write access', children: html`<div class="stack gap-2">${p.switches.map(i => chk(i.name, i.label, { id: `write-${i.name}`, checked: i.on, bool: true, follow: { checked: `On. ${i.text}`, unchecked: `Off. ${i.text}` } }))}</div>` })}${opsPanel()}<span class="supporting">${SAVED}</span></div>` })}
      <p class="supporting">${p.grant}</p>${p.operations ? html`<form id="ops-filter" method="get" action="/admin/tools/${name}" hidden>${hid('tab', 'writes')}</form>` : ''}`}
    </div>
    <div class="stack gap-4">${panel({ title: p.blockedTitle, children: html`<p class="supporting">${p.blocked}</p>` })}${p.capable ? banner({ status: 'warning', title: 'Read before enabling', description: p.unlocks }) : ''}</div>
  </div>`
}

export interface AccessProps {
  page: string, sheet: string | null, people: { id: string, username: string, displayName: string }[]
  roles: { id: string, name: string, members: number, all: boolean, revision: number, instances: { name: string, description: string, checked: boolean }[] }[]
  policies: { key: string, title: string, description: string, creatable: boolean, operations: { id: string, label: string }[], grants: { id: string, summary: string, operations: { id: string, label: string, checked: boolean }[] }[] }[]
}

export function renderAccess({ csrf, api, name, product, revision, panel: a }: { csrf: string, api: string, name: string, product: string, revision: number, panel: AccessProps }): RawHtml {
  const opens = (sh: string) => ({ href: `${a.page}&sheet=${encodeURIComponent(sh)}`, attrs: sheetTriggerAttrs(`sheet-${sh}`) })
  return html`<div class="stack gap-4">
    ${panel({ title: `Roles that grant ${product}`, description: 'Enabling alone gives nobody access. Assign these roles to people on People.', actions: btn({ href: '/admin/roles', label: 'Manage roles', variant: 'secondary', size: 'sm' }),
      children: a.roles.length ? html`<ul class="item-list divided">${a.roles.map(r => html`<li class="list-row">${icon('shield')}<div class="grow"><a href="/admin/roles/${r.id}">${r.name}</a><p class="supporting">${r.members} ${r.members === 1 ? 'person' : 'people'} · ${r.all ? 'All instances' : `Selected instances: ${r.instances.filter(i => i.checked).map(i => i.name).join(', ') || 'None'}`}</p></div>${btn({ label: 'Instances', variant: 'ghost', size: 'sm', ...opens(`instances-${r.id}`) })}</li>`)}</ul>` : html`<p class="supporting">No roles grant this tool. Open a role and select this tool to give its members access.</p>` })}
    ${a.roles.map(r => sheet({
      name: `instances-${r.id}`, open: a.sheet === `instances-${r.id}`, closeHref: a.page, title: `Instance access for ${r.name}`, description: `Choose which ${product} instances members of this role can use.`,
      submit: 'Save access', action: `/v1/admin/roles/${encodeURIComponent(r.id)}/tools/${name}/instances`, method: 'PUT', csrf, trackChanges: true,
      confirmation: { title: `Save ${r.name}’s ${product} instance access?`, action: 'Save access', consequence: `Replace ${r.name}’s ${product} instance access? Changes apply to every member on the next call.` },
      children: html`<div class="stack gap-3"><fieldset class="options"><legend class="sr-only">Instance access</legend><label class="option"><input type="radio" name="scope" value="all"${r.all ? raw(' checked') : ''} /><div><strong>All instances</strong><span>Includes instances added later.</span></div></label><label class="option"><input type="radio" name="scope" value="selected"${!r.all ? raw(' checked') : ''} /><div><strong>Selected instances</strong><span>Only the instances checked below. Any other instance reports that it does not exist.</span></div></label></fieldset><fieldset class="options"><legend>Instances</legend><input type="hidden" name="instances" disabled data-type="array" />${r.instances.map(i => chk('instances', i.name, { desc: i.description, value: i.name, checked: i.checked }))}</fieldset>${revisionInput(r.revision)}</div>`,
    }))}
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

export interface ToolProps {
  csrf: string, name: string, api: string, product: string, mark: string, version: string, revision: number, enabled: boolean, state: Status, writes: Status, checkedAt: string | null
  setup: { title: string, detail: string, at: string | null, state: 'done' | 'fail' | 'todo' }[], tabs: (TabLink & { icon: IconName })[]
  panel: { tab: 'instances', instances: InstancesProps } | { tab: 'access', access: AccessProps } | { tab: 'writes', writes: WritesProps }
    | { tab: 'raw-api', mode: string, options: { mode: string, label: string, detail: string }[], writeRoutes: boolean, openWrites: boolean, write: string, get: string }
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
  else if (p.tab === 'writes') body = renderWrites({ csrf, name, api, product, revision, panel: p.writes })
  else if (p.tab === 'access') body = renderAccess({ csrf, api, name, product, revision, panel: p.access })
  else if (p.tab === 'raw-api') body = html`<div class="split has-aside"><div class="stack gap-4">
    ${trackedForm({ action: `${api}/raw-api`, method: 'PATCH', csrf, confirmation: { title: `Change the Raw API mode for ${product}?`, action: 'Change mode', consequence: 'It applies to every caller on the next call. This change is audited.' },
      children: panel({ title: 'Raw API mode', description: `The most ${product} raw API calls may do for any caller.`, children: html`<div class="stack gap-3"><fieldset class="options"><legend class="sr-only">Raw API mode</legend>${p.options.map(o => html`<label class="option"><input type="radio" name="mode" value="${o.mode}"${o.mode === p.mode ? raw(' checked') : ''} /><div><strong>${o.label}</strong><span>${o.detail}</span></div></label>`)}</fieldset>${revisionInput(revision)}<span class="supporting">${SAVED}</span></div>` }) })}
    ${trackedForm({ action: `${api}/raw-api/routes`, method: 'PUT', csrf, confirmation: { title: `Change the raw route patterns for ${product}?`, action: 'Change patterns', consequence: 'They apply to every caller on the next call. This change is audited.' },
      children: panel({ title: 'Route patterns', description: `Which paths ${product} raw calls may use. One pattern per line.`, children: html`<div class="stack gap-3">${p.writeRoutes ? html`${textArea({ label: 'Write routes', name: 'write', value: p.write, rows: 4, spellCheck: false, attrs: { 'data-type': 'lines' } })}<p class="supporting">${p.openWrites ? 'Optional. Leave empty to allow any path for raw writes.' : 'Required for any raw write.'} Each line is a method and a relative path, such as <code>PATCH _apis/wit/workitems/*</code>. Methods: POST, PATCH, PUT or DELETE.</p>` : hid('write', p.write, 'lines')}${textArea({ label: 'GET routes (optional)', name: 'get', value: p.get, rows: 4, spellCheck: false, attrs: { 'data-type': 'lines' } })}<p class="supporting">Leave empty to allow any path for raw reads. A <code>*</code> segment matches exactly one segment and a final <code>**</code> matches any deeper path.</p>${revisionInput(revision)}<span class="supporting">${SAVED}</span></div>` }) })}
  </div>${panel({ title: 'Two settings are required', description: `A raw call needs this mode and Allow Raw API on a role that grants ${product} to the caller. Set it on the role’s page.` })}</div>`
  else {
    const js = describeJson(p.settings)
    body = html`<div class="stack gap-4">
      ${banner({ status: 'warning', title: 'This replaces all native settings', description: `Saving keeps the credential and clears cached health. Omitting write settings disables the permissions those settings control. Use Write permissions for everyday changes.${p.grantNote ? ' Per-person grants are managed with the picker on the Access tab. Omitting a policy turns it off and removes its grants.' : ''}` })}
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
    ${panel({ title: 'Danger zone', children: html`<div class="row between center wrap gap-3"><div class="stack gap-0"><p><strong>Delete instance</strong></p><span class="supporting">Permanent. Removes its credential, certificate trust and health. Calls that name it fail with INSTANCE_NOT_FOUND. Audit history is kept.</span></div>${actionForm({ action: path, method: 'DELETE', csrf, successUrl: `/admin/tools/${tool}`, confirmation: { consequence: `Delete ${name}? Its credential, certificate trust and health are removed. This cannot be undone.`, title: `Delete ${name}?`, action: 'Delete', typedName: name }, children: html`${versions}${btn({ type: 'submit', label: 'Delete…', variant: 'ghost', size: 'sm', className: 'danger', icon: 'trash' })}` })}</div>` })}
    ${tool !== 'rest-axi' ? panel({ title: 'What the test does', children: html`<p>Runs one harmless read: <code>${testGuide}</code>. It does not enable the tool or grant access.</p>` }) : ''}
    ${panel({ title: 'Keeping secrets', children: html`<p>Leave a stored secret blank to keep it. Changing authentication, mode, kind, tenant, client or URL needs new secrets.</p>${change ? lastChange(change.actor, change.at) : ''}` })}
  </div>`
}
