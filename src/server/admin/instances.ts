import type Database from 'better-sqlite3'
import type { BrowserShell, PluginApp } from '../shell.js'
import type { z } from 'zod'
import { adminInstanceParamsSchema, adminInstanceSchema, adminToolSchema, githubDeviceRoutes } from '../../shared/api.js'
import { errors } from '../../shared/errors.js'
import { diagnosticText } from '../../shared/diagnostic.js'
import type { CredentialProfile } from '../adapters/credential-profile.js'
import { credentialCertificates } from '../store/trusted-certificates.js'
import { certificateEndpoint } from '../certificate-endpoint.js'
import type { ToolName } from '../store/credential-store.js'
import { toolEndpoints } from '../tool-endpoints.js'
import type { GithubConnectionProps } from '../../views/github-connection.js'
import type { InstancesProps } from '../../views/tool-instances.js'
import type { NewInstanceRole, RoleReach, SshToolHostsProps } from '../../views/pages-tools.js'
import { credentialTlsSettings } from '../credential-tls-settings.js'
import { credentialEditor, editorProfile } from './credential-form.js'
import { describe, describeWrites, setupStatus, toolProducts, toolSetupState, type Tone } from './design/status.js'
import { getAdminReaders, iso, lastChange, parseParam, stmt } from './forms.js'
import { renderPage } from './render-page.js'

const testGuide: Record<ToolName, string> = { 'ssh-axi': 'doctor <granted-host> through the signed-in CLI; no shared tenant credential test is available', 'technitium-axi': 'Technitium user session get (authenticated read)', 'ha-axi': 'Home Assistant doctor (authenticated GET /api/config)', 'rest-axi': 'Per-instance REST API configuration', 'shodan-axi': 'Shodan API information (authenticated read)', 'gitea-axi': 'Gitea doctor', 'kubernetes-axi': 'Kubernetes pod read', 'unifi-axi': 'UniFi info', 'proxmox-axi': 'Proxmox get /version', 'gh-axi': 'GitHub api /rate_limit', 'hybrid-axi': 'Hybrid Analysis quota', 'tenable-axi': 'Tenable tag category list --limit 1', 'beyondtrust-axi': 'BeyondTrust doctor (authentication and bounded About read)', 'checkpoint-axi': 'Check Point doctor (authentication and bounded email search)', 'awx-axi': 'AWX job list --limit 1', 'ado-axi': 'Azure DevOps project list --limit 1', 'falcon-axi': 'Falcon auth status', 'vectra-axi': 'Vectra health list', 'az-axi': 'Azure account list', 'mg-axi': 'Graph entra user list --limit 1', 'ldap-axi': 'LDAP auth status' }
const endpointFields = ['origin', 'baseUrl', 'url', 'host', 'org', 'tenantId', 'region']
type Tool = z.infer<typeof adminToolSchema>; type Instance = z.infer<typeof adminInstanceSchema>
export interface InstanceRow { name: string; description: string; endpoint: string; href: string | null; readOnly: boolean; status: { word: string, tone: Tone }; checkedAt: number | null; instance?: Instance }

export function readInstanceRows(app: PluginApp, db: Database.Database, tool: Tool): InstanceRow[] {
  if (tool.name === 'ssh-axi') return (stmt(db, 'SELECT id, address, port, enabled, read_only AS readOnly FROM ssh_hosts ORDER BY id').all() as { id: string, address: string, port: number, enabled: number, readOnly: number }[]).map(h => ({ name: h.id, description: '', endpoint: `${h.address}:${h.port}`, href: null, readOnly: Boolean(h.readOnly), status: h.enabled ? setupStatus('hostChecks') : describe('health', 'disabled'), checkedAt: null }))
  return getAdminReaders(app).listInstances(tool.name).map(inst => {
    const id = endpointFields.map(n => inst.metadata[n]).find(v => typeof v === 'string' && v)
    return { name: inst.name, description: inst.description, endpoint: typeof id === 'string' ? id.replace(/^\w+:\/\//, '').replace(/\/.*$/, '') : '', href: `/admin/tools/${tool.name}/instances/${inst.name}`, readOnly: inst.health.readOnly, status: inst.enabled ? setupStatus(toolSetupState({ enabled: true, configured: inst.configured, health: inst.health })) : describe('health', 'disabled'), checkedAt: inst.health.checkedAt, instance: inst }
  })
}
const githubConnection = (tool: Tool, inst?: Instance): GithubConnectionProps => ({ action: githubDeviceRoutes.start.path, toolRevision: tool.revision, origin: String(inst?.metadata.origin ?? 'https://github.com'), instance: inst ? { id: inst.id, name: inst.name, revision: inst.revision } : null, connected: inst?.metadata.auth === 'device' ? { login: String(inst.metadata.login), expiresAt: iso(inst.metadata.accessTokenExpiresAt ? Number(inst.metadata.accessTokenExpiresAt) : null) } : null, expired: inst?.health.errorCode === 'CREDENTIAL_EXPIRED' })

export function instancesPanel(options: { tool: Tool, rows: InstanceRow[], profile: CredentialProfile, sheet?: string, roles: (target: string) => RoleReach, newRoles: NewInstanceRole[], shadow: boolean }): InstancesProps {
  const { tool, rows, profile } = options, product = toolProducts[tool.name].name, api = `/v1/admin/tools/${tool.name}`, page = `/admin/tools/${tool.name}`, awx = tool.name === 'awx-axi'
  return {
    page, testGuide: testGuide[tool.name], github: tool.name === 'gh-axi' ? githubConnection(tool) : null,
    rows: rows.map(r => ({ name: r.name, description: r.description, endpoint: r.endpoint, href: r.href, status: r.status, locked: r.readOnly, roles: r.instance ? options.roles(r.instance.id) : { enforced: 0, roleGives: null }, instance: r.instance ? { path: `${api}/instances/${r.instance.name}`, id: r.instance.id, revision: r.instance.revision, enabled: r.instance.enabled, readOnly: r.instance.readOnly, description: r.instance.description, editOpen: options.sheet === `edit-${r.instance.name}` } : null })),
    addInstance: { tool: tool.name, product, api, toolRevision: tool.revision, open: options.sheet === 'add-instance', awx, hasInstances: rows.length > 0, editor: awx ? null : credentialEditor(tool.name, profile, {}, false), roles: options.newRoles, shadow: options.shadow },
  }
}

/** The SSH tool's Hosts tab: the same table and sheets as every tool's instances (proposal section 2.5, Instance management). */
export function sshHostsPanel(db: Database.Database, roles: (target: string) => RoleReach, newRoles: NewInstanceRole[], shadow: boolean, sheet: string | undefined): SshToolHostsProps {
  const hosts = stmt(db, 'SELECT id, address, port, approved_host_keys AS keys, allowed_addresses AS addresses, enabled, read_only AS readOnly, command_seconds AS commandSeconds, output_bytes AS outputBytes, idle_minutes AS idleMinutes, trust_verification AS verification, revision FROM ssh_hosts ORDER BY id').all() as
    { id: string, address: string, port: number, keys: string, addresses: string, enabled: number, readOnly: number, commandSeconds: number, outputBytes: number, idleMinutes: number, verification: string | null, revision: number }[]
  const bindings = stmt(db, 'SELECT host_id AS host, sudo, username, credential_id AS credential, revision FROM ssh_bindings').all() as { host: string, sudo: number, username: string, credential: string, revision: number }[]
  const account = (host: string, sudo: number) => { const b = bindings.find(b => b.host === host && b.sudo === sudo); return b ? { username: b.username, credential: b.credential, revision: b.revision } : null }
  return {
    page: '/admin/tools/ssh-axi', credentials: (stmt(db, 'SELECT id FROM ssh_credentials ORDER BY id').all() as { id: string }[]).map(c => c.id), add: { open: sheet === 'add-host', roles: newRoles, shadow },
    rows: hosts.map(h => ({
      host: { id: h.id, revision: h.revision, address: h.address, port: h.port, approvedHostKeys: JSON.parse(h.keys) as string[], allowedAddresses: JSON.parse(h.addresses) as string[], independentVerification: h.verification ?? '', enabled: Boolean(h.enabled), readOnly: Boolean(h.readOnly), commandSeconds: h.commandSeconds, outputBytes: h.outputBytes, idleMinutes: h.idleMinutes },
      status: h.enabled ? setupStatus('hostChecks') : describe('health', 'disabled'), roles: roles(h.id), accounts: { ordinary: account(h.id, 0), sudo: account(h.id, 1) }, editOpen: sheet === `edit-${h.id}`, accountsOpen: sheet === `accounts-${h.id}`,
    })),
  }
}

export function registerInstancePages(shell: BrowserShell, db: Database.Database, credentialProfiles: Partial<Record<ToolName, CredentialProfile>>): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  app.get('/admin/tools/:tool/instances/:name', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { tool: toolId, name: instName } = parseParam(adminInstanceParamsSchema, req.params), readers = getAdminReaders(app)
    const tool = readers.readTool(toolId), inst = readers.readInstance(toolId, instName), api = `/v1/admin/tools/${tool.name}`, path = `${api}/instances/${inst.name}`, product = toolProducts[tool.name].name
    const awx = tool.name === 'awx-axi', unifi = tool.name === 'unifi-axi', proxmox = tool.name === 'proxmox-axi', state = toolSetupState({ enabled: tool.enabled && inst.enabled, configured: inst.configured, health: inst.health }), failing = state === 'failing'
    const def = inst.health.errorCode && inst.health.errorCode in errors ? errors[inst.health.errorCode as keyof typeof errors] : undefined, pins = credentialCertificates(db, inst.id), soon = Date.now() + 30 * 86400000
    let endpoints: URL[] = []; try { endpoints = toolEndpoints(tool.name, { ...inst.metadata, ...tool.nativeSettings }) } catch {}
    const leafRecovery = unifi ? 'the trusted certificate PEM and SHA-256 fingerprint together' : 'a SHA-256 fingerprint'
    return renderPage(reply, 'Tools', 'instance', {
      csrf: reply.generateCsrf(), tool: tool.name, product, mark: toolProducts[tool.name].mark, api, path, toolRevision: tool.revision, id: inst.id, name: inst.name, revision: inst.revision, enabled: inst.enabled, state: setupStatus(state),
      outcomes: { ok: setupStatus('healthy'), error: setupStatus('failing') }, writes: describeWrites(inst.health.readOnly, tool.writeAccess.capable, null), checkedAt: iso(inst.health.checkedAt),
      setup: [{ title: 'Credential saved', detail: inst.configured ? '' : 'Not saved yet', at: inst.configured ? iso(inst.updatedAt) : null, state: inst.configured ? 'done' as const : 'todo' as const }, { title: 'Test passes', detail: state === 'healthy' ? 'Passed' : failing ? `Failing: ${inst.health.errorCode ?? 'error'}` : 'Not run', at: null, test: true, state: state === 'healthy' ? 'done' as const : failing ? 'fail' as const : 'todo' as const }, { title: 'Instance enabled', detail: inst.enabled ? 'On' : 'Off', at: null, state: inst.enabled ? 'done' as const : 'todo' as const }],
      failure: { shown: failing, summary: [def?.message, def?.next].filter(Boolean).join(' '), code: inst.health.errorCode ?? '', certificateHint: inst.health.errorCode === 'UPSTREAM_TLS_FAILED', diagnostic: diagnosticText(inst.health.diagnostic) },
      github: tool.name === 'gh-axi' ? githubConnection(tool, inst) : null, controllerOrigin: awx ? String(inst.metadata.origin ?? '') : null,
      connection: credentialEditor(tool.name, editorProfile(tool.name, credentialProfiles[tool.name]), inst.metadata, inst.configured),
      certificates: { saved: inst.configured || Boolean(awx && inst.metadata.origin), intro: `Trust applies only to this instance’s saved credential. ${unifi ? 'UniFi also checks the saved leaf fingerprint. Inspect the certificate to confirm its replacement after renewal.' : proxmox ? 'CA trust allows leaf renewal unless a separately saved fingerprint rejects it; strict pinning needs re-trust after rotation.' : 'CA trust allows leaf renewal; strict pinning needs re-trust after rotation.'}`, expiring: pins.some(p => (p.leaf !== null && Date.parse(p.leaf.expiresAt) <= soon) || Date.parse(p.certificate.expiresAt) <= soon), pins: pins.map(p => ({ id: p.id, endpoint: p.endpoint, trust: p.mode === 'pin' ? 'Pinned certificate' : 'Issuing CA', fingerprint: p.certificate.fingerprint, endpointFingerprint: p.leafFingerprint && p.leafFingerprint !== p.certificate.fingerprint ? p.leafFingerprint : null, note: p.leaf ? null : p.leafFingerprint ? 'Inspect the certificate to show details for the saved fingerprint.' : (unifi || proxmox) && endpoints.some(ep => certificateEndpoint(ep).href === p.endpoint) ? `No confirmed leaf. Save ${leafRecovery} in Certificate verification, then inspect the certificate.` : 'No confirmed leaf.', subject: p.certificate.subject, expires: p.certificate.expiresAt, endpointExpires: p.leaf && p.leaf.expiresAt !== p.certificate.expiresAt ? p.leaf.expiresAt : null })), alwaysOfferInspection: awx || tool.name === 'rest-axi' || (tool.name === 'kubernetes-axi' && Boolean(inst.metadata.tlsServerName)) || pins.length > 0, endpoints: endpoints.map(ep => ep.host), trust: { fills: Boolean(credentialTlsSettings[tool.name].certificate), caOption: `Trust the issuing CA${unifi ? ' (confirm a new leaf fingerprint after renewal)' : proxmox ? ' (a separately saved fingerprint still applies)' : ' (recommended, renewed certificates keep working)'}` } },
      testGuide: testGuide[tool.name], change: inst.configured ? lastChange(db, inst) : null,
    }, current, inst.description || undefined, undefined, inst.name, { href: `/admin/tools/${tool.name}`, label: product })
  })
}
