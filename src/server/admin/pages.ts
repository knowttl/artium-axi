import type Database from 'better-sqlite3'
import type { BrowserShell } from '../shell.js'
import { toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import operationCatalogue from '../../../tools/inventories/write-operations.json' with { type: 'json' }
import { getAdminReaders, iso, parseParam, plural, stmt } from './forms.js'
import { editorProfile } from './credential-form.js'
import { instancesPanel, readInstanceRows, registerInstancePages, sshHostsPanel } from './instances.js'
import { describeToolWrites, rawApiModeWords, setupStatus, toolProducts, toolSetupState } from './design/status.js'
import { renderPage } from './render-page.js'
import { accessGrid, limitLists, newInstanceRoles, rolesWithAccess, toolRoleCounts, toolTargets } from './tool-page.js'
import type { ToolProps } from '../../views/tool.js'
import type { WritesProps } from '../../views/tool-writes.js'
import type { CredentialProfile } from '../adapters/credential-profile.js'
import type { Adapter } from '../adapters/types.js'
import type { ToolName } from '../store/credential-store.js'
import type { TrustedCertificate } from '../trusted-ca.js'
import { hasSshConfiguration } from '../store/ssh-hosts.js'
import { awxWriteGrants, writeGrantsApply } from '../../shared/write-grants.js'
import { settingsKeptTools } from '../policy/credential-commands.js'
import { limitsThatStillApply, restrictMatters, showSecretsMatters, showSecretsPreview, toolKnowsShowSecrets } from './restrict-commands.js'

const settingsGuide: Record<ToolName, string> = {
  'ssh-axi': 'Execution is an open passthrough: it needs a host that is not locked and access to that host, but not Allow writes, which only gates delegated connection close; sudo needs its distinct approved account and credential. Receipts prevent replay and execution show recovers a result. Reusable connections belong to one user and session. Audit reads and metadata exports are available at /admin/ssh/audit.',
  'technitium-axi': 'Host Write permission for the exact operation, native writes.allowWrites: true and the exact operation in native writes.operations are required. The host and native gates are independent. Native previews require both grants. Use private input files and exact confirmation. Protected results expire after five minutes and require the same user, current tool grant and credential revision.',
  'shodan-axi': 'Optional sessions, scans, writes and exports each have independent ceilings and are off until their object is saved, whatever Restrict commands says. While Restrict commands is on, the allowedOperations lists name the streams, scans, writes and exports anyone may use. While it is off, each saved object opens every operation of its kind, except the notifier writes that set a provider secret, which still need their entry in the list. In both cases the level a role gives on an instance decides who. Scans need OP-009 and collection also needs the banner stream OP-046. Writes use confirmed-write operation IDs; exports use CLI-005 and CLI-020. Scans, writes and exports require an owner session, a writable instance and a preview with single-use confirmation. Use {} to clear settings.',
  'gitea-axi': 'Named writes use Allow writes and exact native operation IDs, and require caller preview and confirmation. API writes follow Raw API access instead. Secret values use protected --input; opaque attachments use --file or --attach and managed download grants. Local workflows remain unavailable.',
  'kubernetes-axi': 'Native passthrough writes (native -- patch, delete --raw and other cluster writes) need no write setting; they require Raw API read-writes mode, a role raw grant, a match to any configured write route and writable access. Guarded writes default off. Use {"allowWrites": true} for native prepare, offline preview, exact-digest confirmation and explicit server-dry-run. Bulk deletion additionally requires {"collectionDelete": true}. Saving write settings invalidates earlier prepared requests. Caller-owned workspaces support file inputs. Bounded watch, logs, exec, attach, apply, create, cp and port-forward sessions need their kind in allowedSessionKinds, and the level a role gives on the instance decides who; no session kind is allowed by default. Mutating sessions additionally require Allow writes and native exact-digest confirmation; watch and logs remain reads. Port forwarding uses authenticated tunnels with loopback-only client listeners. Service-account token issuance additionally requires {"acquireCredential": true}; tokens are delivered once through credential --credential-fd to a private pipe. Interactive/editor/helper execution remains unavailable.',
  'unifi-axi': 'Set writes.allowWrites and select exact vendor operation IDs in writes.operations, including the required management/action variant grants. Writes preview first; execution requires --execute, the matching --confirm and a stable --request-id. Use write show/reconcile after uncertainty; never resend a claimed request.',
  'proxmox-axi': 'Set exact native grants in writes.operations. Write permissions controls the independent hostWrites gate. Both must permit every operation and batch child. Preview first, then exact --confirm. Protected results, memory authentication and streams remain pending in separate capability slices.',
  'gh-axi': 'Select exact collaboration or repository operations with writes: { allowWrites: true, operations: ["issue comment"] }. Preview each write, then repeat with the returned --confirm. Deletes, secret set, merge --admin and API non-GET stay blocked.',
  'hybrid-axi': 'Optional writes: {"allowWrites": true, "operations": ["submitUrl"]}. Submissions, YARA mutations, consuming matches and four reviewed archive downloads are selected independently. Native preview, execute, exact confirmation and journal gates remain required. Use artium-axi download for CLI verified saving after artifact-mount and operator prerequisites pass. Use {} to clear settings.',
  'tenable-axi': 'Optional writes: {"allowWrites": true, "operations": ["tags-create-tag-category"]}. Writes and export jobs require native preview, execute and exact confirmation. Use {} to clear settings.',
  'beyondtrust-axi': 'Writes require selected exact operations, native preview, execute and exact confirmation. Deletes additionally require Allow deletes and exact confirm-delete. Downloads use artium-axi download.',
  'checkpoint-axi': 'Optional writes: {"allowWrites": true, "operations": ["email.quarantine"]}. Exact event.action.<name> entries can be added here using an available event action name. An event action always needs its entry, and while Restrict commands is off the entry is enough. Writes require native preview, execute and exact confirmation. Downloads require separately selected operations and artium-axi download with host-owned confirmation. Ambiguous deletes remain blocked. Use {} to clear settings.',
  'awx-axi': 'Optional booleans. ' + awxWriteGrants + ' Preview with --dry-run, then repeat with --confirm; AWX resource permission is required. File flags upload local bytes privately; structured flags accept inline text or @local-file. Credential inputs-file and password-file accept stdin (-). Legacy allowConfigurationWrites is ignored. Use {} to clear settings.',
  'ado-axi': 'Optional allowWrites (boolean) permits reviewed work-item delete/destroy, link removal, pipeline, repository, policy, PR and ref writes. Release creation may deploy. Raw api writes follow Raw API access instead of this switch. Artium classifies and journals every command. Use {} to clear settings.',
  'ldap-axi': 'LDAP is read-only and has no editable native settings. Use {}.',
  'ha-axi': 'Select exact dedicated write grant IDs in writes.operations with writes.allowWrites: true (states, actions, events, automations, scripts, scenes, registries, helpers and dashboards). Dedicated writes preview without --execute and require --execute --confirm <digest> with the native intent journal. Raw api and ws writes are open passthroughs governed by Raw API read-writes mode, a role raw grant and any configured write route. Artium refuses writes on a read-only instance or token, or under a read grant. Reads and previews run with HA_AXI_READ_ONLY=true. Configured route lists match API paths only, so they refuse ws commands for the corresponding effect. Use {} to clear settings.',
  'rest-axi': 'REST API instances are configured per instance with baseUrl, auth, optional regex allow/deny patterns, docs and inline Markdown skill. Use {}.',
  'mg-axi': 'Optional enabledPacks: ["entra", "security"] enables read-only hunting. The default is ["entra"], and every pack is on while Restrict commands is off. Optional preview (boolean) and writes: {"allowWrites": true, "operations": ["mg.entra.group.member.add"]}. Use {} to clear settings.',
  'falcon-axi': 'Select exact search start/stop, host usb, identity activity, identity rule create or delete, identity traffic-exclusion remove, malquery search or rtr run operations in the audited write switch. Search and MalQuery dispatch immediately. RTR also requires rtr: {"enabled": true, "commands": ["ps"]}, native preview, --execute and exact --confirm. History reads remain available while execution is off.',
  'vectra-axi': 'Optional writes: {"allowWrites": true, "operations": ["notes.set"]}. Use {} to clear settings.',
  'az-axi': 'Optional subscriptions (array of IDs, which also limits named writes whatever Restrict commands says. With no list, named writes are refused while Restrict commands is on, and Azure decides which scopes they may change while it is off), managementGroup (ID, for reads), workspaces (name-to-UUID object), description (text), allowWrites (boolean), tlsDestinations: {"storageAccounts": ["synthetic"], "keyVaults": ["synthetic"], "registries": ["synthetic"]} (service names for certificate inspection, without domains). Use {} to clear settings.',
}
// These guides say themselves when each of their settings decides.
const guidesWithScope: readonly ToolName[] = ['awx-axi', 'shodan-axi']
type Risk = 'delete' | 'bulk'; type OpGroup = { title: string, family?: string, operations: { name: string, label: string, risk: readonly Risk[] }[] }
const catalogue: Partial<Record<ToolName, { groups: { title: string, family?: string, operations: Record<string, { label: string, risk?: Risk[] }> }[] }>> = operationCatalogue as never, tabNames = ['instances', 'access', 'limits', 'advanced'] as const
// Earlier addresses of the tabs that moved under Safety limits keep working.
const tabAliases: Record<string, typeof tabNames[number]> = { writes: 'limits', 'raw-api': 'limits' }

function operationGroups(tool: ToolName, supported: readonly string[], family: unknown): OpGroup[] {
  const listed = new Set<string>(), groups: OpGroup[] = (catalogue[tool]?.groups ?? []).map(g => ({ title: g.title, family: g.family, operations: Object.entries(g.operations).filter(([n]) => supported.includes(n)).map(([n, op]) => { listed.add(n); return { name: n, label: op.label, risk: op.risk ?? [] } }) })).filter(g => g.operations.length)
  const other = supported.filter(n => !listed.has(n)); if (other.length) groups.push({ title: 'Other operations', operations: other.map(n => ({ name: n, label: n, risk: [] })) })
  const match = (g: OpGroup) => !g.family || g.family === family; return [...groups.filter(match), ...groups.filter(g => !match(g))]
}

export function registerAdminPages(shell: BrowserShell, db: Database.Database, credentialProfiles: Partial<Record<ToolName, CredentialProfile>>, trustedCertificates: readonly TrustedCertificate[], adapters: readonly Adapter<unknown>[]): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell, adapterMap = new Map(adapters.map(a => [a.name, a]))
  app.get('/admin/credentials', async (req, reply) => { requireBrowserAdmin(req, false); return reply.redirect('/admin/tools') })
  app.get('/admin/tools', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), summaries = getAdminReaders(app).listToolsWithSummary()
    const roles = toolRoleCounts(db)
    const q = req.query as { show?: string, q?: string }, show = q.show === 'enabled' || q.show === 'attention' ? q.show : 'all', search = typeof q.q === 'string' ? q.q.trim() : ''
    const rows = summaries.map(({ tool, count, configured, failing }) => ({ tool, count, failing, state: tool.name === 'ssh-axi' && configured ? 'hostChecks' as const : toolSetupState({ enabled: tool.enabled, configured, health: tool.health }) }))
    const attention = (r: typeof rows[number]) => r.state === 'failing' || r.state === 'needsCredential', counts = { all: rows.length, enabled: rows.filter(r => r.tool.enabled).length, attention: rows.filter(attention).length }
    const visible = rows.filter(r => (show === 'all' || (show === 'enabled' ? r.tool.enabled : attention(r))) && (!search || `${toolProducts[r.tool.name].name} ${r.tool.name}`.toLowerCase().includes(search.toLowerCase())))
    return renderPage(reply, 'Tools', 'tools', {
      filters: { q: search, show: { name: 'show', label: 'Show', any: `All tools ${counts.all}`, value: show === 'all' ? '' : show, options: [['enabled', `Enabled ${counts.enabled}`], ['attention', `Needs attention ${counts.attention}`]] }, count: `${visible.length} of ${plural(rows.length, 'tool')}`, filtered: show !== 'all' || search !== '' },
      tools: visible.map(({ tool, state, count, failing }) => ({ href: `/admin/tools/${tool.name}`, name: tool.name, product: toolProducts[tool.name].name, mark: toolProducts[tool.name].mark, version: tool.version, instances: plural(count, tool.name === 'ssh-axi' ? 'host' : 'instance'), failing: failing && count > 1 ? `${failing} of ${count} failing` : null, state: setupStatus(state), enabled: tool.enabled, writes: describeToolWrites(tool.name, tool.readOnly, tool.writeAccess.capable, tool.writeAccess.enabled && tool.writeAccess.supportedOperations ? tool.writeAccess.allowedOperations.length : null, tool.commandsUnrestricted), rawApi: tool.rawApi.modes.length ? rawApiModeWords[tool.rawApi.mode].label : 'None', roles: roles.get(tool.name) ?? 0, checkedAt: iso(tool.health.checkedAt) })),
      certificates: trustedCertificates.map(({ subject, issuer, expiresAt, fingerprint }) => ({ subject, issuer, expiresAt, fingerprint })),
    }, current, 'Each tool starts off. Connect it, test it, enable it, then grant it to a role.')
  })

  app.get('/admin/tools/:tool', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), toolId = parseParam(toolSchema, (req.params as { tool: string }).tool), query = req.query as { tab?: string, q?: unknown, show?: string, sheet?: string, view?: string, checkPerson?: unknown, check?: unknown }
    if (query.checkPerson !== undefined) {
      const person = typeof query.checkPerson === 'string' && stmt(db, 'SELECT id FROM users WHERE id = ? AND archived_at IS NULL').get(query.checkPerson) as { id: string } | undefined
      if (!person || typeof query.check !== 'string' || !toolTargets(db, toolId).some(t => query.check === `${toolId}:${t.id}`)) throw new ArtiumError('INVALID_INPUT')
      return reply.redirect(`/admin/users/${encodeURIComponent(person.id)}?check=${encodeURIComponent(query.check)}#check-a-call`)
    }
    const api = '/v1/admin/tools/' + toolId, tool = getAdminReaders(app).readTool(toolId), passthrough = Boolean(adapterMap.get(tool.name)?.openPassthroughs?.length), rawCapable = tool.rawApi.modes.length > 0
    const tab = tabNames.find(n => n === query.tab) ?? tabAliases[query.tab ?? ''] ?? 'instances', instanceRows = readInstanceRows(app, db, tool), ssh = tool.name === 'ssh-axi'
    const configured = ssh ? hasSshConfiguration(db) : instanceRows.some(r => r.instance!.configured), product = toolProducts[tool.name].name, writes = tool.writeAccess, awx = tool.name === 'awx-axi'
    const targets = toolTargets(db, tool.name), grid = accessGrid(db, tool.name, targets, id => `/admin/roles/${encodeURIComponent(id)}`, process.env)
    const granted = grid.map(r => r.name)
    const state = ssh && configured ? 'hostChecks' : toolSetupState({ enabled: tool.enabled, configured, health: tool.health }), tested = state === 'healthy', failing = state === 'failing', configuredAt = Math.max(0, ...instanceRows.map(r => r.instance?.updatedAt ?? 0))
    const setup: ToolProps['setup'] = [
      { title: ssh ? 'Host account set' : 'Credential saved', state: configured ? 'done' : 'todo', ...(ssh ? { detail: configured ? 'An enabled host has an ordinary account' : 'No enabled host has an ordinary account', at: null } : configured ? { detail: `${plural(instanceRows.length, 'instance')}, last saved `, at: new Date(configuredAt).toISOString() } : { detail: 'Not saved yet', at: null }) },
      ...(ssh ? [] : [{ title: 'Test passes', detail: tested ? 'Passed' : failing ? `Failing: ${tool.health.errorCode ?? 'error'}` : 'Not run', at: null, state: tested ? 'done' as const : failing ? 'fail' as const : 'todo' as const }]),
      { title: 'Enabled', detail: tool.enabled ? 'On' : 'Off', at: null, state: tool.enabled ? 'done' : 'todo' },
      { title: 'Granted to a role', detail: granted.length ? granted.join(', ') : 'No roles yet', at: null, state: granted.length ? 'done' : 'todo' },
    ]
    const tabs: ToolProps['tabs'] = [{ id: 'instances', label: ssh ? 'Hosts' : 'Instances', icon: 'globe' as const, note: String(instanceRows.length) }, { id: 'access', label: 'Access', icon: 'users' as const, note: String(granted.length) }, { id: 'limits', label: 'Safety limits', icon: 'zap' as const, note: null }, { id: 'advanced', label: 'Advanced', icon: 'sliders' as const, note: null }]
      .map(({ id, ...item }) => ({ ...item, href: `/admin/tools/${tool.name}?tab=${id}`, current: id === tab }))

    // While the vendor decides, the stored write settings limit only the commands listed under "Limits that still apply".
    const adapter = adapterMap.get(tool.name), restrictShown = restrictMatters(adapter, tool.name, tool.showSecrets), vendorDecides = restrictShown && !tool.restrictCommands
    let panel: ToolProps['panel']
    if (tab === 'instances') {
      const roleCounts = rolesWithAccess(db, tool.name), newRoles = newInstanceRoles(db, tool.name)
      panel = ssh ? { tab: 'hosts', hosts: sshHostsPanel(db, roleCounts, newRoles, query.sheet) } : { tab, instances: instancesPanel({ tool, rows: instanceRows, profile: editorProfile(tool.name, credentialProfiles[tool.name]), sheet: query.sheet, roles: roleCounts, newRoles }) }
    } else if (tab === 'limits') {
      const deletes = (awx ? tool.nativeSettings.allowDeletes : (tool.nativeSettings.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes) === true, secAdmin = tool.nativeSettings.allowSecurityAdministration === true
      const switches: WritesProps['switches'] = [{ name: 'enabled', label: 'Allow writes', on: writes.enabled, text: awx ? 'Named writes and previews for this tenant. Deletes and bulk host operations also require Allow destructive deletes. Raw api writes need no setting here, except to send launch credential passwords. Reads and help remain available while off.' : passthrough ? 'This setting controls the operations selected below. Passthrough writes follow their own access rules.' : `Agents can only read from ${product} while this is off.${writes.supportedOperations ? ' Turning it on allows only the operations you select below.' : ''}` }]
      if (awx) switches.push({ name: 'allowDeletes', label: 'Allow destructive deletes', on: deletes, text: 'Named deletes and bulk host operations also need Allow writes. Preview with --dry-run, then repeat with --confirm.' }, { name: 'allowSecurityAdministration', label: 'Allow security administration', on: secAdmin, text: 'Organization, user, team, role and token administration also need Allow writes. Resource deletes additionally need Allow destructive deletes. Preview with --dry-run, then repeat with --confirm.' })
      if (tool.name === 'beyondtrust-axi') switches.push({ name: 'allowDeletes', label: 'Allow deletes', on: deletes, text: 'Deletes also need their exact operation selected below and both native confirmations.' })
      let operations: WritesProps['operations'] = null
      if (writes.capable && writes.supportedOperations) {
        const selected = new Set(writes.allowedOperations), kind = instanceRows[0]?.instance?.metadata.kind, groups = operationGroups(tool.name, writes.supportedOperations, kind), family = typeof kind === 'string' && new Set(groups.map(g => g.family).filter(Boolean)).has(kind) ? kind : undefined
        operations = { supported: writes.supportedOperations.length, q: typeof query.q === 'string' ? query.q : '', show: query.show === 'selected' || query.show === 'deletes' ? query.show : 'all', familyNote: family ? ` Operations for your ${family.toUpperCase()} deployment are listed first.` : '', deleteCount: groups.reduce((t, g) => t + g.operations.filter(o => o.risk.includes('delete')).length, 0), groups: groups.map(g => ({ title: g.title, family: g.family?.toUpperCase() ?? null, deletes: g.operations.filter(o => o.risk.includes('delete')).length, notUsed: Boolean(g.family && g.family !== family && family), operations: g.operations.map(o => ({ name: o.name, label: o.label, search: `${o.label} ${o.name}`.toLowerCase(), delete: o.risk.includes('delete'), bulk: o.risk.includes('bulk'), checked: selected.has(o.name) })) })) }
      }
      const writesPanel: WritesProps = { capable: writes.capable, readOnlyReason: writes.reason ?? 'No write actions.', blockedTitle: awx ? 'Capability boundary' : 'Always blocked', blocked: writes.blocked, unlocks: writes.unlocks, grant: writes.enabled ? `Current grant: ${writes.unlocks}` : passthrough ? 'No operations are enabled by this setting.' : 'No write actions are currently granted.', unsupported: Boolean(writes.supportedOperations && writes.allowedOperations.some(o => !writes.supportedOperations!.includes(o))), minimum: writes.supportedOperations ? 'Select at least one operation below to turn writes on.' : null, confirmation: passthrough ? 'This setting controls the selected operations. Passthrough writes follow their own access rules. This change is audited.' : 'Turning writes on allows the actions described on this page. Turning writes off blocks them. Other native settings stay unchanged. This change is audited.', switches, operations }
      const restrict = !restrictShown && !settingsKeptTools[tool.name] ? null : { on: tool.restrictCommands, kept: settingsKeptTools[tool.name] ? `${product} keeps these limits whatever Restrict commands says, because its manifest writes can create a Secret that a command name cannot show.` : null, stillApply: tool.restrictCommands || settingsKeptTools[tool.name] ? null : limitsThatStillApply(adapter, tool.name, tool.nativeSettings, tool.showSecrets) }
      const secretsMatter = showSecretsMatters(adapter, tool.name), secrets = secretsMatter || tool.showSecrets ? showSecretsPreview(adapter, tool.name, tool.nativeSettings, true).lists : null
      const showSecrets = secrets && { on: tool.showSecrets, matters: secretsMatter, restrictOn: tool.restrictCommands, restrictShown, opens: [...secrets.opens, ...secrets.depends].map(e => e.command), version: tool.version, toolKnows: toolKnowsShowSecrets(adapter) }
      panel = { tab, limits: { restrict, showSecrets, writes: writesPanel, lists: limitLists(tool.name, tool.nativeSettings), rawApi: rawCapable ? { mode: tool.rawApi.mode, options: tool.rawApi.modes.map(mode => ({ mode, ...rawApiModeWords[mode] })), writeRoutes: tool.rawApi.writes, openWrites: tool.rawApi.openWrites, write: tool.rawApi.routes.write.join('\n'), get: tool.rawApi.routes.get.join('\n') } : null } }
    } else if (tab === 'access') {
      panel = { tab, access: { noun: ssh ? 'host' : 'instance', targets: targets.map(t => t.name), roles: grid, currentHref: `/admin/tools/${tool.name}?tab=access`, toolPath: `/admin/tools/${tool.name}`, sheet: query.sheet ?? null } }
    } else {
      panel = { tab: 'advanced', writeState: vendorDecides ? 'Restrict commands off' : `${passthrough ? 'named write permissions' : 'writes'} ${writes.enabled ? 'on' : 'off'}`, vendorDecides, guide: `${restrictShown && !guidesWithScope.includes(tool.name) ? `The write settings decide ${writeGrantsApply}. ` : ''}${settingsGuide[tool.name]}`, settings: JSON.stringify(tool.nativeSettings, null, 2) }
    }
    return renderPage(reply, 'Tools', 'tool', { csrf: reply.generateCsrf(), name: tool.name, api, product, mark: toolProducts[tool.name].mark, version: tool.version, revision: tool.revision, enabled: tool.enabled, state: setupStatus(state), writes: describeToolWrites(tool.name, tool.readOnly, writes.capable, writes.enabled && writes.supportedOperations ? writes.allowedOperations.length : null, tool.commandsUnrestricted), checkedAt: iso(tool.health.checkedAt), setup, tabs, panel }, current, undefined, undefined, product)
  })
  registerInstancePages(shell, db, credentialProfiles)
}
