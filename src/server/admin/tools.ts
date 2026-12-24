import type Database from 'better-sqlite3'
import type { FastifyRequest, FastifyReply } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { z } from 'zod'
import { adminCredentialSchema, adminInstanceRoutes, adminInstanceSchema, adminToolParamsSchema, adminToolRoutes, adminToolSchema, healthSchema, instanceNameSchema, nativeSettingsSchemas, toolSchema, githubDeviceRoutes } from '../../shared/api.js'
import { ArtiumError, errorResponse, errors } from '../../shared/errors.js'
import { safeDiagnostic } from '../health/diagnostic.js'
import { falconCredentialSchema, falconWritePolicy } from '../adapters/falcon.js'
import { vectraCredentialSchema, vectraWritePolicy } from '../adapters/vectra.js'
import { azCredentialSchema, azWritePolicy } from '../adapters/az.js'
import { mgCredentialSchema, mgWritePolicy } from '../adapters/mg.js'
import { ldapCredentialSchema, ldapWritePolicy } from '../adapters/ldap.js'
import { adoCredentialSchema, adoWritePolicy } from '../adapters/ado.js'
import { ghCredentialSchema, ghWritePolicy } from '../adapters/gh.js'
import { GithubDeviceFlow } from '../adapters/github-device.js'
import { awxCredentialSchema, awxWritePolicy } from '../adapters/awx.js'
import { tenableCredentialSchema, tenableWritePolicy } from '../adapters/tenable.js'
import { hybridCredentialSchema, hybridWritePolicy } from '../adapters/hybrid.js'
import { beyondtrustCredentialSchema, beyondtrustWritePolicy } from '../adapters/beyondtrust.js'
import { checkpointCredentialSchema, checkpointWritePolicy } from '../adapters/checkpoint.js'
import { proxmoxProfile, proxmoxWritePolicy } from '../adapters/proxmox.js'
import { unifiProfile, unifiWritePolicy } from '../adapters/unifi.js'
import { technitiumProfile, technitiumWritePolicy } from '../adapters/technitium.js'
import { shodanProfile, shodanWritePolicy } from '../adapters/shodan.js'
import { giteaProfile, giteaWritePolicy } from '../adapters/gitea.js'
import { kubernetesProfile, kubernetesWritePolicy } from '../adapters/kubernetes.js'
import { sshWritePolicy } from '../adapters/ssh.js'
import { haProfile, haWritePolicy } from '../adapters/ha.js'
import { restWritePolicy } from '../adapters/rest.js'
import { createRestAuthSchema, createRestInstanceConfigSchema, isInsecureHttpAllowed, restInstanceConfigSchema, sanitizeAuthForDescribe } from '../../shared/rest-axi.js'
import { exchangeAwxPassword, awxPasswordRequested } from '../adapters/awx-login.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { userGrantPolicies } from '../../shared/user-grants.js'
import { parseRawApiRoutes, rawApiModes, toolReadOnly } from '../policy/policy.js'
import { validateRawApiRoutes } from '../policy/raw-api.js'
import { settingsKeptTools } from '../policy/credential-commands.js'
import { parsed, storedShowSecrets, toolProcessSettings, toolUnrestricted } from '../policy/call-settings.js'
import { toolSettings } from '../policy/tool-settings.js'
import { commandDecisions, readOnlyAfter, restrictMatters, restrictPreview, showSecretsMatters } from './restrict-commands.js'
import type { Adapter } from '../adapters/types.js'
import type { CredentialProfile } from '../adapters/credential-profile.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { diffSettings } from '../audit/settings-diff.js'
import type { Runner } from '../runner/runner.js'
import type { ToolHealth } from '../health/health.js'
import { isAwxOriginOnly, type CredentialInstance, type CredentialReference, type MutableCredentialStore, type ToolName } from '../store/credential-store.js'
import { readCredentialTrust, syncConfirmedLeaf } from '../store/trusted-certificates.js'
import { credentialTlsSettings, retainCredentialTls, savedCertificateTrust, tlsCredentialRoots } from '../credential-tls-settings.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { certificateEndpoint } from '../certificate-endpoint.js'
import { isCanonicalHttpsOrigin } from '../adapters/credential-input.js'
import { hasSshConfiguration, type SshHosts } from '../store/ssh-hosts.js'
import type { KeyVaultSecrets } from '../key-vault.js'
import { certificateFields } from './certificate.js'
import { registerCertificateAdmin } from './certificates.js'
import { groupBy, parseBody, parseParam, registerAdminReaders, requireExpectedRevision, stmt, type ToolSummary } from './forms.js'
import { accessRouteContext, applyAccessChange, onAccessChange, refuseReplacedAccessRoute, type AccessChangeKind, type AccessReach, type AccessSave, type FingerprintRule } from './access-changes.js'

export interface ToolAdminOptions { adapters: readonly Adapter<unknown>[]; runner: Runner; store?: MutableCredentialStore; health: ToolHealth; credentialProfiles: Partial<Record<ToolName, CredentialProfile>>; sshHosts?: SshHosts; keyVaults?: KeyVaultSecrets; environment: NodeJS.ProcessEnv }

const credentialSchemas = { 'shodan-axi': shodanProfile.credentialSchema, 'ssh-axi': z.never(), 'kubernetes-axi': kubernetesProfile.credentialSchema, 'gitea-axi': giteaProfile.credentialSchema, 'technitium-axi': technitiumProfile.credentialSchema, 'unifi-axi': unifiProfile.credentialSchema, 'proxmox-axi': proxmoxProfile.credentialSchema, 'beyondtrust-axi': beyondtrustCredentialSchema, 'gh-axi': ghCredentialSchema, 'checkpoint-axi': checkpointCredentialSchema, 'hybrid-axi': hybridCredentialSchema, 'falcon-axi': falconCredentialSchema, 'vectra-axi': vectraCredentialSchema, 'az-axi': azCredentialSchema, 'mg-axi': mgCredentialSchema, 'ldap-axi': ldapCredentialSchema, 'ado-axi': adoCredentialSchema, 'awx-axi': awxCredentialSchema, 'tenable-axi': tenableCredentialSchema, 'ha-axi': haProfile.credentialSchema, 'rest-axi': restInstanceConfigSchema }
export const writePolicies = { 'ssh-axi': sshWritePolicy, 'kubernetes-axi': kubernetesWritePolicy, 'gitea-axi': giteaWritePolicy, 'unifi-axi': unifiWritePolicy, 'proxmox-axi': proxmoxWritePolicy, 'beyondtrust-axi': beyondtrustWritePolicy, 'gh-axi': ghWritePolicy, 'checkpoint-axi': checkpointWritePolicy, 'falcon-axi': falconWritePolicy, 'vectra-axi': vectraWritePolicy, 'az-axi': azWritePolicy, 'mg-axi': mgWritePolicy, 'ldap-axi': ldapWritePolicy, 'ado-axi': adoWritePolicy, 'awx-axi': awxWritePolicy, 'tenable-axi': tenableWritePolicy, 'hybrid-axi': hybridWritePolicy, 'technitium-axi': technitiumWritePolicy, 'shodan-axi': shodanWritePolicy, 'ha-axi': haWritePolicy, 'rest-axi': restWritePolicy }
const publicFields: Record<ToolName, readonly string[]> = { 'ssh-axi': [], 'kubernetes-axi': ['origin', 'auth', 'namespace', 'certificateAuthority', 'clientCertificate', 'tlsServerName'], 'technitium-axi': ['origin', 'auth', 'tokenKind', 'username', 'tlsServerName'], 'shodan-axi': ['origin', 'auth'], 'gitea-axi': ['origin', 'tokenOrigin'], 'unifi-axi': ['origin', 'siteId', 'apiContract'], 'proxmox-axi': ['origin', 'auth', 'tokenId', 'userId'], 'gh-axi': ['origin', 'auth', 'appId', 'installationId', 'repositories', 'permissions', 'login', 'accessTokenExpiresAt'], 'beyondtrust-axi': ['host', 'clientId'], 'checkpoint-axi': ['region', 'clientId', 'saas', 'scope'], 'hybrid-axi': ['origin'], 'tenable-axi': ['origin'], 'awx-axi': ['origin'], 'ado-axi': ['org', 'project', 'auth', 'tenantId', 'clientId'], 'ldap-axi': ['url', 'auth', 'bindDn', 'base', 'pageSize', 'startTls', 'tlsMaxVersion', 'caFile'], 'falcon-axi': ['clientId', 'region', 'memberCid'], 'vectra-axi': ['kind', 'apiVersion', 'origin', 'auth', 'clientId', 'applianceRelease', 'caBundle'], 'az-axi': ['tenantId', 'clientId', 'auth', 'thumbprintSha256'], 'mg-axi': ['tenantId', 'clientId', 'auth', 'thumbprint'], 'ha-axi': ['origin'], 'rest-axi': ['baseUrl', 'defaultHeaders', 'allowPatterns', 'denyPatterns', 'docsUrls', 'openApiUrl', 'skill', 'timeoutMs', 'maxResponseBytes'] }
const legacySecretFields: Record<ToolName, readonly string[]> = { 'ssh-axi': [], 'kubernetes-axi': ['token', 'privateKey'], 'technitium-axi': ['token'], 'shodan-axi': ['apiKey'], 'gitea-axi': ['token'], 'unifi-axi': ['apiKey'], 'proxmox-axi': ['token', 'password'], 'gh-axi': ['token', 'privateKey', 'accessToken'], 'checkpoint-axi': ['clientSecret'], 'beyondtrust-axi': ['clientSecret'], 'hybrid-axi': ['apiKey'], 'tenable-axi': ['accessKey', 'secretKey'], 'awx-axi': ['token'], 'ado-axi': ['token', 'clientSecret'], 'ldap-axi': ['bindPassword'], 'falcon-axi': ['clientSecret'], 'vectra-axi': ['token', 'clientSecret'], 'az-axi': ['clientSecret', 'privateKey'], 'mg-axi': ['clientSecret', 'privateKey'], 'ha-axi': ['token'], 'rest-axi': ['auth'] }
const IDENTITY_KEYS = ['mode', 'kind', 'auth', 'tenantId', 'clientId', 'origin', 'org', 'appId', 'installationId', 'tokenId', 'userId', 'tokenKind', 'clientCertificate'], REST_CLEARABLE = ['defaultHeaders', 'allowPatterns', 'denyPatterns', 'docsUrls', 'openApiUrl', 'skill', 'timeoutMs', 'maxResponseBytes']
const TOOL_COLS = 'name, enabled, native_settings AS nativeSettings, raw_api_mode AS rawApiMode, raw_api_routes AS rawApiRoutes, restrict_commands AS restrictCommands, revision, updated_at AS updatedAt, updated_by AS updatedBy'
const CRED_HEALTH_SQL = 'SELECT c.id, c.tool, c.name, c.enabled, c.revision, h.status, h.checked_at AS checkedAt, h.credential_revision AS credentialRevision, h.error_code AS errorCode FROM credentials c LEFT JOIN tool_health h ON h.credential_id = c.id AND h.credential_revision = c.revision'
const INST_META_SQL = 'SELECT c.id, c.updated_at AS updatedAt, c.updated_by AS updatedBy, h.status, h.checked_at AS checkedAt, h.credential_revision AS credentialRevision, h.error_code AS errorCode FROM credentials c LEFT JOIN tool_health h ON h.credential_id = c.id AND h.credential_revision = c.revision'
type RawToolRow = { name: ToolName, enabled: number, nativeSettings: string, rawApiMode: z.infer<typeof adminToolSchema>['rawApi']['mode'], rawApiRoutes: string | null, restrictCommands: number, revision: number, updatedAt: number | null, updatedBy: string | null }
type CredHealthRow = { id: string, tool: ToolName, name: string, enabled: number, revision: number, status: string | null, checkedAt: number | null, credentialRevision: number | null, errorCode: string | null }
type InstanceMetaRow = { id: string, updatedAt: number | null, updatedBy: string | null, status: string | null, checkedAt: number | null, credentialRevision: number | null, errorCode: string | null }

export function registerToolAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string, options: ToolAdminOptions): void {
  const { app } = shell, { adapters, store, health, credentialProfiles } = options, adapterMap = new Map(adapters.map(a => [a.name, a]))
  registerCertificateAdmin(shell, db, audit, authorize, store, health)
  const on = <R extends { method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string }>(r: R, handler: (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>) => app.route({ method: r.method, url: r.path, handler })
  const access = accessRouteContext(shell, db, audit, authorize), toolReach = (tool: ToolName): AccessReach => ({ people: 'everyone', tools: [tool] })
  const onAccess = <R extends { method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string }>(r: R, kind: AccessChangeKind, handler: (req: FastifyRequest, reply: FastifyReply, save: AccessSave) => Promise<unknown>, rule?: FingerprintRule) => onAccessChange(access, r, kind, handler, rule)
  const schemaFor = (tool: ToolName) => tool === 'rest-axi' ? (adapterMap.get(tool)?.credentialSchema ?? createRestInstanceConfigSchema({ allowInsecureHttp: isInsecureHttpAllowed() })) : credentialProfiles[tool]?.credentialSchema ?? credentialSchemas[tool]
  const parse = <S extends z.ZodType>(schema: S, value: unknown, rest = false): z.output<S> => parseBody(schema, value, err => rest ? err.issues.map(i => `${(i.path[0] === 'defaultHeaders' ? 'defaultHeaders' : i.path.join('.')) || 'REST configuration'}: ${i.code === 'unrecognized_keys' ? 'Unknown field.' : i.message}`).join(' ') : (c => c.length ? c.map(i => i.message).join(' ') : undefined)(err.issues.filter(i => i.code === 'custom')))
  const toolName = (req: FastifyRequest): ToolName => parseParam(adminToolParamsSchema, { tool: (req.params as { tool?: unknown }).tool }).tool
  const credentialStore = (): MutableCredentialStore => { if (!store) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED'); return store }
  const instanceName = (req: FastifyRequest): string | undefined => { const { name } = req.params as { name?: string }; if (name !== undefined) parseParam(instanceNameSchema, name); return name }
  const find = (tool: ToolName, name: string | undefined): CredentialReference | undefined => name === undefined ? store?.findCredential(tool) : store?.findInstance(tool, name)
  const requireInstance = (tool: ToolName, name: string) => { const inst = store?.findInstance(tool, name); if (!inst) throw new ArtiumError('NOT_FOUND'); return inst }
  const writeCredential = (tool: ToolName, name: string | undefined, value: unknown, expectedId: string | undefined, expectedRevision: number, actor: string, now: number, description = ''): CredentialReference =>
    name === undefined ? credentialStore().replaceCredential(tool, value, expectedRevision, actor, now, expectedId) : expectedRevision === 0 ? credentialStore().createInstance(tool, { name, description }, value, actor, now) : expectedId === undefined ? (() => { throw new ArtiumError('INVALID_INPUT') })() : credentialStore().replaceInstance(tool, name, value, expectedId, expectedRevision, actor, now)
  const expectIdentity = (name: string | undefined, ref: CredentialReference | undefined, expectedId: string | undefined) => { if (name !== undefined && ref?.id !== expectedId) throw new ArtiumError('REVISION_CONFLICT') }
  const isConfiguredRow = (tool: ToolName, id: string, revision: number) => tool !== 'awx-axi' || !isAwxOriginOnly(tool, store!.readCredential({ id, tool, revision }))

  function buildTool(row: RawToolRow, allCreds: CredHealthRow[], hasSsh?: boolean) {
    const tool = row.name, configuredCreds = store && tool !== 'ssh-axi' ? (tool === 'awx-axi' ? allCreds.filter(c => isConfiguredRow(tool, c.id, c.revision)) : allCreds) : [], enabledRes = configuredCreds.filter(c => c.enabled)
    const sel = (enabledRes.length && enabledRes.every(r => r.status !== null)) || enabledRes[0]?.status === 'error' ? enabledRes[0] : undefined
    const stored = healthSchema.safeParse(sel ? { status: sel.status, checkedAt: sel.checkedAt, credentialRevision: sel.credentialRevision, errorCode: sel.errorCode } : undefined), cached = tool !== 'ssh-axi' && stored.success ? stored.data : undefined
    const configured = tool === 'ssh-axi' ? (hasSsh ?? hasSshConfiguration(db)) : configuredCreds.length > 0, adapter = adapterMap.get(tool)
    const status = !row.enabled || !adapter ? 'disabled' : !configured ? 'unconfigured' : health.checking(tool) ? 'checking' : 'unknown'
    const h = { checkedAt: null, credentialRevision: null, errorCode: null, ...cached, ...(status === 'disabled' || status === 'unconfigured' || !cached ? { status } : {}) }
    const nativeSettings = parsed(row.nativeSettings), showSecrets = storedShowSecrets(row.nativeSettings) === true, writeAccess = writePolicies[tool].read(nativeSettings)
    const unrestricted = toolUnrestricted(db, tool) ? restrictPreview(adapter, tool, nativeSettings, showSecrets) : undefined
    const commandsUnrestricted = !!unrestricted?.changes, readOnly = unrestricted ? readOnlyAfter(adapter, unrestricted) : toolReadOnly(adapter, writeAccess.enabled)
    const diagnostic = cached && sel?.id ? health.diagnostic(tool, h.credentialRevision, h.checkedAt, sel.id) : undefined, { rawApiMode, rawApiRoutes, restrictCommands, ...fields } = row
    return { configured, configuredCreds, tool: adminToolSchema.parse({ ...fields, version: toolManifests[tool].version, enabled: Boolean(row.enabled), nativeSettings, readOnly, restrictCommands: restrictCommands !== 0, showSecrets, commandsUnrestricted, writeAccess, rawApi: { mode: rawApiMode, modes: rawApiModes(adapter), writes: adapter?.rawApi?.writes ?? false, openWrites: Boolean(adapter?.rawApi?.writes && adapter.openPassthroughs?.length), routes: parseRawApiRoutes(rawApiRoutes) }, health: { ...h, readOnly, ...(diagnostic ? { diagnostic } : {}) } }) }
  }
  function loadAllTools(withSummary: boolean): ToolSummary[] {
    const rowMap = new Map((stmt(db, `SELECT ${TOOL_COLS} FROM tools`).all() as RawToolRow[]).map(r => [r.name, r])), credsByTool = store ? groupBy(stmt(db, `${CRED_HEALTH_SQL} ORDER BY h.status = 'error' DESC, c.name`).all() as CredHealthRow[], c => c.tool) : new Map<ToolName, CredHealthRow[]>(), hasSsh = hasSshConfiguration(db), sshCount = withSummary ? (stmt(db, 'SELECT COUNT(*) AS count FROM ssh_hosts').get() as { count: number }).count : 0
    return toolSchema.options.map(name => {
      const row = rowMap.get(name); if (!row) throw new ArtiumError('NOT_FOUND')
      const allCreds = credsByTool.get(name) ?? [], built = buildTool(row, allCreds, hasSsh); let failing = 0
      if (withSummary && name !== 'ssh-axi') for (const c of built.configuredCreds) if (c.enabled && healthSchema.safeParse({ status: c.status, checkedAt: c.checkedAt, credentialRevision: c.credentialRevision, errorCode: c.errorCode }).data?.errorCode) failing++
      return { tool: built.tool, configured: built.configured, count: name === 'ssh-axi' ? sshCount : allCreds.length, failing }
    })
  }
  const readTool = (tool: ToolName) => { const row = stmt(db, `SELECT ${TOOL_COLS} FROM tools WHERE name = ?`).get(tool) as RawToolRow | undefined; if (!row) throw new ArtiumError('NOT_FOUND'); return buildTool(row, store && tool !== 'ssh-axi' ? stmt(db, `${CRED_HEALTH_SQL} WHERE c.tool = ? ORDER BY h.status = 'error' DESC, c.name`).all(tool) as CredHealthRow[] : []).tool }
  function credentialMetadata(tool: ToolName, value: Record<string, unknown>, stored: boolean) {
    const metadata = stored && credentialProfiles[tool] && (tool !== 'awx-axi' || !isAwxOriginOnly(tool, value)) ? credentialProfiles[tool].metadata(value) : Object.fromEntries(publicFields[tool].filter(f => value[f] !== undefined).map(f => [f, value[f]]))
    const restAuth = tool === 'rest-axi' ? createRestAuthSchema(true).safeParse(value.auth) : undefined
    return { ...metadata, ...(restAuth?.success && restAuth.data.type === 'oauth2-client-credentials' ? { auth: sanitizeAuthForDescribe(restAuth.data) } : {}), ...Object.fromEntries(tlsCredentialRoots(tool).filter(k => Object.hasOwn(value, k)).map(k => [k, value[k]])) }
  }
  function readCredential(tool: ToolName) {
    readTool(tool); if (tool === 'ssh-axi') return adminCredentialSchema.parse({ tool, configured: hasSshConfiguration(db), revision: 0, updatedAt: null, updatedBy: null, metadata: {} })
    const ref = store?.findCredential(tool), row = ref ? stmt(db, 'SELECT revision, updated_at AS updatedAt, updated_by AS updatedBy FROM credentials WHERE id = ?').get(ref.id) as { revision: number, updatedAt: number | null, updatedBy: string | null } | undefined : undefined, value = ref ? credentialStore().readCredential(ref) as Record<string, unknown> : {}
    return adminCredentialSchema.parse({ tool, configured: Boolean(row) && (tool !== 'awx-axi' || !isAwxOriginOnly(tool, value)), revision: 0, updatedAt: null, updatedBy: null, ...row, metadata: credentialMetadata(tool, value, Boolean(ref)) })
  }
  function buildInstance(parent: z.infer<typeof adminToolSchema>, inst: CredentialInstance, meta: InstanceMetaRow) {
    const tool = parent.name, value = credentialStore().readCredential(inst) as Record<string, unknown>, configured = tool !== 'awx-axi' || !isAwxOriginOnly(tool, value), cached = healthSchema.safeParse({ status: meta.status, checkedAt: meta.checkedAt, credentialRevision: meta.credentialRevision, errorCode: meta.errorCode }).data
    const status = !parent.enabled || !inst.enabled || !adapterMap.has(tool) ? 'disabled' : !configured ? 'unconfigured' : health.checking(tool) ? 'checking' : 'unknown', diagnostic = health.diagnostic(tool, cached?.credentialRevision ?? null, cached?.checkedAt ?? null, inst.id)
    return adminInstanceSchema.parse({ ...inst, updatedAt: meta.updatedAt, updatedBy: meta.updatedBy, tool, configured, metadata: credentialMetadata(tool, value, true), health: { checkedAt: null, credentialRevision: null, errorCode: null, ...cached, ...(status === 'disabled' || status === 'unconfigured' || !cached ? { status } : {}), readOnly: parent.readOnly || inst.readOnly, ...(diagnostic ? { diagnostic } : {}) } })
  }
  const listInstances = (tool: ToolName) => { const parent = readTool(tool), instances = credentialStore().listInstances(tool); if (!instances.length) return []; const metaById = new Map((stmt(db, `${INST_META_SQL} WHERE c.tool = ?`).all(tool) as InstanceMetaRow[]).map(r => [r.id, r])); return instances.map(i => buildInstance(parent, i, metaById.get(i.id) ?? { id: i.id, updatedAt: null, updatedBy: null, status: null, checkedAt: null, credentialRevision: null, errorCode: null })) }
  const readInstance = (tool: ToolName, name: string) => { const inst = requireInstance(tool, name); return buildInstance(readTool(tool), inst, stmt(db, `${INST_META_SQL} WHERE c.id = ?`).get(inst.id) as InstanceMetaRow) }
  const readCredentialView = (tool: ToolName, name: string | undefined) => name === undefined ? readCredential(tool) : readInstance(tool, name)
  registerAdminReaders(app, { listTools: () => loadAllTools(false).map(s => s.tool), listToolsWithSummary: () => loadAllTools(true), readTool, listInstances, readInstance })

  // "Show secrets" is stored with the native settings but changed only by its own audited switch, so every other writer keeps the stored value.
  const storedSettingsText = (tool: ToolName, settings: Record<string, unknown>) => {
    const shown = storedShowSecrets((stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings)
    return JSON.stringify({ ...settings, ...shown === undefined ? {} : { showSecrets: shown } })
  }
  const refuseShowSecrets = (value: Record<string, unknown>) => { if (Object.hasOwn(value, 'showSecrets')) throw new ArtiumError('INVALID_INPUT', '"Show secrets" is changed only with its switch.', 'Use the Show secrets switch on the Safety limits tab.') }
  const splitSettings = (tool: ToolName, value: Record<string, unknown>) => { const keys = new Set(Object.keys(nativeSettingsSchemas[tool].shape)), credential: Record<string, unknown> = {}, settings: Record<string, unknown> = {}; for (const [k, v] of Object.entries(value)) (keys.has(k) ? settings : credential)[k] = v; return { credential, settings } }
  const preserveUserGrants = (tool: ToolName, submitted: Record<string, unknown>, current: Record<string, unknown>) => { const res = { ...submitted }; for (const k of Object.keys(userGrantPolicies[tool] ?? {})) { const p = res[k]; if (p !== null && typeof p === 'object' && !Array.isArray(p)) res[k] = { ...p, grants: (current[k] as { grants: unknown } | undefined)?.grants ?? {} } }; return res }
  const invalidate = (ref: CredentialReference | undefined) => { options.keyVaults?.clear(); if (ref) adapterMap.get(ref.tool)?.invalidateCredential?.(ref) }
  const bumpInstances = (tool: ToolName, actor: string, now: number, settings?: Record<string, unknown>): CredentialReference[] => (store?.listInstances(tool) ?? []).map(i => { const cred = splitSettings(tool, credentialStore().readCredential(i) as Record<string, unknown>).credential; if (settings !== undefined && (tool !== 'awx-axi' || !isAwxOriginOnly(tool, cred))) parse(schemaFor(tool), { ...cred, ...settings }); return credentialStore().replaceInstance(tool, i.name, cred, i.id, i.revision, actor, now) })
  function writeChange(req: FastifyRequest, actor: string, tool: ToolName, before: Record<string, unknown>, after: Record<string, unknown>): AuditEvent[] {
    const prev = writePolicies[tool].read(before), next = writePolicies[tool].read(after), del = (s: Record<string, unknown>) => (tool === 'awx-axi' ? s.allowDeletes : (s.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes) === true
    const retired = ({ 'falcon-axi': 'raw write', 'tenable-axi': 'raw-write' } as Partial<Record<ToolName, string>>)[tool], hasRet = (s: Record<string, unknown>) => (s.writes as { operations?: string[] } | undefined)?.operations?.includes(retired!) === true
    if (!(retired && hasRet(before) && !hasRet(after)) && (tool !== 'awx-axi' || (before.allowSecurityAdministration === true) === (after.allowSecurityAdministration === true)) && del(before) === del(after) && prev.enabled === next.enabled && JSON.stringify([...prev.allowedOperations].sort()) === JSON.stringify([...next.allowedOperations].sort())) return []
    const ops = next.allowedOperations.filter(op => next.supportedOperations?.includes(op))
    return [{ event: 'tool-write-access', userId: actor, tool, outcome: 'success', enabled: next.enabled, operations: ops, ...(tool === 'awx-axi' ? { allowSecurityAdministration: after.allowSecurityAdministration === true } : {}), ...(tool === 'beyondtrust-axi' || tool === 'awx-axi' ? { allowDeletes: del(after) } : {}), unsupportedOperationCount: next.allowedOperations.length - ops.length, requestId: req.id, clientAddress: req.ip }]
  }
  const settingsChanges = (tool: ToolName, before: Record<string, unknown>, after: Record<string, unknown>) => Object.keys(userGrantPolicies[tool] ?? {}).flatMap(k => diffSettings((before[k] as { grants?: unknown } | undefined)?.grants, (after[k] as { grants?: unknown } | undefined)?.grants, [k, 'grants']))
  const finishReplacements = async (tool: ToolName, replacements: CredentialReference[], fallback: z.infer<typeof adminToolSchema>) => { replacements.forEach(invalidate); if (!replacements.length) return fallback; await health.refresh(tool, true); return readTool(tool) }

  const githubDevice = new GithubDeviceFlow(), githubRevisions = (expRev: number, expToolRev: number, expCredId: string | undefined, inst: string | undefined) => { const cur = find('gh-axi', inst); if (readTool('gh-axi').revision !== expToolRev || (cur?.revision ?? 0) !== expRev || cur?.id !== expCredId) throw new ArtiumError('REVISION_CONFLICT') }
  // The credential is written when a later poll connects, so the start checks the effect of creating the instance and the poll saves with the same fingerprint.
  onAccess(githubDeviceRoutes.start, 'instance-save', async (req, reply, save) => {
    const actor = authorize(req), input = parse(githubDeviceRoutes.start.input, req.body); if (!isCanonicalHttpsOrigin(input.origin)) throw new ArtiumError('INVALID_INPUT')
    const ref = find('gh-axi', input.instance), expCredId = input.instance === undefined ? ref?.id : input.expectedId; githubRevisions(input.expectedRevision, input.expectedToolRevision, expCredId, input.instance)
    const accessFingerprint = save.deferred(toolReach('gh-axi'), () => { githubRevisions(input.expectedRevision, input.expectedToolRevision, expCredId, input.instance); if (!find('gh-axi', input.instance)) writeCredential('gh-axi', input.instance, {}, expCredId, input.expectedRevision, actor, Date.now()) })
    const stored = ref ? credentialStore().readCredential(ref) as Record<string, unknown> : undefined, res = await githubDevice.start(actor, { ...input, expectedCredentialId: expCredId, accessFingerprint }, ref && stored?.origin === input.origin ? readCredentialTrust(db, ref) : [])
    authorize(req); githubRevisions(input.expectedRevision, input.expectedToolRevision, expCredId, input.instance); return reply.header('Cache-Control', 'no-store').send(githubDeviceRoutes.start.response.parse(res))
  }, 'when-access-reads-change')
  on(githubDeviceRoutes.cancel, async req => { githubDevice.cancel(authorize(req), parse(githubDeviceRoutes.cancel.input, req.body).connectionId); return githubDeviceRoutes.cancel.response.parse({ status: 'cancelled' }) })
  on(githubDeviceRoutes.poll, async (req, reply) => {
    const actor = authorize(req), { connectionId } = parse(githubDeviceRoutes.poll.input, req.body), conn = githubDevice.current(actor, connectionId); githubRevisions(conn.expectedRevision, conn.expectedToolRevision, conn.expectedCredentialId, conn.instance)
    const res = await githubDevice.poll(actor, connectionId); authorize(req); if (res.status === 'pending') return reply.header('Cache-Control', 'no-store').send(githubDeviceRoutes.poll.response.parse(res))
    let replacement: CredentialReference | undefined; const ev: AuditEvent = { event: 'admin-change', action: 'connect-github-device', targetId: 'gh-axi', userId: actor, tool: 'gh-axi', instance: conn.instance, outcome: 'success', requestId: req.id, clientAddress: req.ip }
    const credential = audit.change(ev, () => applyAccessChange(db, { kind: 'instance-save', ...toolReach('gh-axi') }, conn.accessFingerprint, access.environment, () => {
      authorize(req); githubRevisions(conn.expectedRevision, conn.expectedToolRevision, conn.expectedCredentialId, conn.instance)
      const val = parse(ghCredentialSchema, res.value), old = find('gh-axi', conn.instance), stored = old ? credentialStore().readCredential(old) as Record<string, unknown> : undefined, now = Date.now()
      replacement = writeCredential('gh-axi', conn.instance, val, conn.expectedCredentialId, conn.expectedRevision, actor, now); ev.credentialId = replacement.id; ev.instance = credentialStore().listInstances('gh-axi').find(i => i.id === replacement!.id)!.name
      if (stored?.origin !== conn.origin) stmt(db, 'DELETE FROM trusted_certificates WHERE credential_id = ?').run(replacement.id)
      stmt(db, 'DELETE FROM tool_health WHERE credential_id = ?').run(replacement.id); stmt(db, 'UPDATE tools SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(now, actor, 'gh-axi'); return readCredentialView('gh-axi', conn.instance)
    }, 'when-access-reads-change')).value
    invalidate(replacement); try { await health.checkReplacement('gh-axi', actor, req.id, req.ip, () => { authorize(req) }, replacement!.id) } catch (e) { authorize(req); if (!(e instanceof ArtiumError)) throw e }
    return reply.header('Cache-Control', 'no-store').send(githubDeviceRoutes.poll.response.parse({ status: 'connected', credential }))
  })

  on(adminToolRoutes.list, async req => { authorize(req); parse(adminToolRoutes.list.input, req.query); return adminToolRoutes.list.response.parse({ tools: loadAllTools(false).map(s => s.tool) }) })
  on(adminToolRoutes.credential, async req => { authorize(req); parse(adminToolRoutes.credential.input, req.query); return readCredential(toolName(req)) })
  on(adminToolRoutes.get, async req => { authorize(req); parse(adminToolRoutes.get.input, req.query); return readTool(toolName(req)) })
  onAccess(adminToolRoutes.writeAccess, 'safety-limits', async (req, _reply, save) => {
    const actor = authorize(req), tool = toolName(req), input = parse(adminToolRoutes.writeAccess.input, req.body), current = readTool(tool); requireExpectedRevision(current.revision, input.expectedRevision)
    const settings = writePolicies[tool].update(current.nativeSettings, input), events = writeChange(req, actor, tool, current.nativeSettings, settings); let replacements: CredentialReference[] = []
    const result = save.change(toolReach(tool), events, () => { authorize(req); const now = Date.now(); replacements = bumpInstances(tool, actor, now); if (events.length) stmt(db, 'UPDATE tools SET native_settings = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(storedSettingsText(tool, settings), now, actor, tool); if (events.length || replacements.length) stmt(db, 'DELETE FROM tool_health WHERE tool = ?').run(tool); return readTool(tool) })
    return finishReplacements(tool, replacements, result)
  })
  on(adminToolRoutes.userGrants, async req => {
    authorize(req); refuseReplacedAccessRoute(db); const actor = authorize(req), tool = toolName(req), input = parse(adminToolRoutes.userGrants.input, req.body), policy = userGrantPolicies[tool]?.[input.policy]; if (!policy) throw new ArtiumError('INVALID_INPUT', `${tool} has no per-person ${input.policy} grants.`)
    const catalogue = policy.operations.map(o => o.id), ev: Extract<AuditEvent, { event: 'admin-change' }> = { event: 'admin-change', action: adminToolRoutes.userGrants.auditEvent, targetId: tool, userId: actor, tool, outcome: 'success', requestId: req.id, clientAddress: req.ip }, events: AuditEvent[] = []; let replacements: CredentialReference[] = []
    const result = audit.change(events, () => {
      authorize(req); const current = readTool(tool); requireExpectedRevision(current.revision, input.expectedRevision)
      const saved = current.nativeSettings[input.policy] as { grants: Record<string, string[]> } | undefined ?? { grants: {} }, prev = [...new Set(saved.grants[input.userId] ?? [])], added = input.operations.filter(o => !prev.includes(o))
      if (added.some(o => !catalogue.includes(o))) throw new ArtiumError('INVALID_INPUT', `Unknown ${input.policy} operation for ${tool}.`, `Choose from: ${catalogue.join(', ')}.`)
      const ops = [...new Set([...prev.filter(o => input.operations.includes(o)), ...catalogue.filter(o => added.includes(o))])]
      if (added.length && !stmt(db, 'SELECT 1 FROM users WHERE id = ? AND archived_at IS NULL AND disabled = 0').get(input.userId)) throw new ArtiumError('INVALID_INPUT', 'Choose an active person.')
      if (!added.length && ops.length === prev.length && ops.every(o => prev.includes(o)) && (ops.length > 0 || !Object.hasOwn(saved.grants, input.userId))) return current
      const { [input.userId]: _, ...others } = saved.grants, changed = nativeSettingsSchemas[tool].safeParse({ ...current.nativeSettings, [input.policy]: { ...saved, grants: { ...others, ...(ops.length ? { [input.userId]: ops } : {}) } } })
      if (!changed.success) throw new ArtiumError('INVALID_INPUT', `Set the ${input.policy} ceilings before granting people.`, 'Save the ceilings in Advanced native settings, then grant people here.')
      const settings = changed.data as Record<string, unknown>, now = Date.now(); ev.settingsChanges = settingsChanges(tool, current.nativeSettings, settings); events.push(ev); replacements = bumpInstances(tool, actor, now, settings)
      stmt(db, 'UPDATE tools SET native_settings = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(storedSettingsText(tool, settings), now, actor, tool); stmt(db, 'DELETE FROM tool_health WHERE tool = ?').run(tool); return readTool(tool)
    }).value
    return finishReplacements(tool, replacements, result)
  })
  onAccess(adminToolRoutes.rawApi, 'raw-api-mode', async (req, _reply, save) => {
    authorize(req); const tool = toolName(req), input = parse(adminToolRoutes.rawApi.input, req.body), current = readTool(tool)
    if (!current.rawApi.modes.includes(input.mode)) throw new ArtiumError('INVALID_INPUT', `${tool} does not support Raw API mode ${input.mode}.`, `Choose one of: ${current.rawApi.modes.join(', ') || 'none'}.`)
    // The revision is checked again inside the save transaction, so a save in between is refused rather than overwritten. The same revision means the no-op still holds.
    const saved = () => { const t = readTool(tool); requireExpectedRevision(t.revision, input.expectedRevision); return t }
    requireExpectedRevision(current.revision, input.expectedRevision); if (current.rawApi.mode === input.mode) return save.change(toolReach(tool), [], saved)
    return save.adminChange(toolReach(tool), `set-tool-raw-api-${input.mode}`, tool, (actor, now) => { saved(); stmt(db, 'UPDATE tools SET raw_api_mode = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(input.mode, now, actor, tool); return readTool(tool) }, { tool })
  })
  onAccess(adminToolRoutes.rawApiRoutes, 'raw-api-routes', async (req, _reply, save) => {
    authorize(req); const tool = toolName(req), { expectedRevision, ...routes } = parse(adminToolRoutes.rawApiRoutes.input, req.body), current = readTool(tool); if (!current.rawApi.modes.length) throw new ArtiumError('INVALID_INPUT', `${tool} has no raw API routes.`)
    validateRawApiRoutes(routes); requireExpectedRevision(current.revision, expectedRevision); const changes = diffSettings(current.rawApi.routes, routes, ['rawApiRoutes'])
    const saved = () => { const t = readTool(tool); requireExpectedRevision(t.revision, expectedRevision); return t }
    if (!changes.length && (stmt(db, 'SELECT raw_api_routes FROM tools WHERE name = ?').get(tool) as { raw_api_routes: string | null }).raw_api_routes !== null) return save.change(toolReach(tool), [], saved)
    return save.adminChange(toolReach(tool), adminToolRoutes.rawApiRoutes.auditEvent, tool, (actor, now) => { saved(); stmt(db, 'UPDATE tools SET raw_api_routes = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(JSON.stringify(routes), now, actor, tool); return readTool(tool) }, { tool, settingsChanges: changes })
  })
  // The run's answer for each command, with the settings the tool process would get, so both switches preview and measure the same way.
  const decisions = (d: Database.Database, t: ToolName) => commandDecisions(adapterMap.get(t), t, commands => toolProcessSettings(t, toolSettings(d, t, commands)))
  onAccess(adminToolRoutes.restrictCommands, 'restrict-commands', async (req, _reply, save) => {
    authorize(req); const tool = toolName(req), input = parse(adminToolRoutes.restrictCommands.input, req.body), current = readTool(tool)
    if (settingsKeptTools[tool]) throw new ArtiumError('INVALID_INPUT', `${tool} keeps its safety limits whatever "Restrict commands" says.`, settingsKeptTools[tool])
    if (!restrictMatters(adapterMap.get(tool), tool)) throw new ArtiumError('INVALID_INPUT', `"Restrict commands" changes nothing for ${tool}.`, 'Its safety limits apply whatever the switch says.')
    const saved = () => { const t = readTool(tool); requireExpectedRevision(t.revision, input.expectedRevision); return t }
    requireExpectedRevision(current.revision, input.expectedRevision); if (current.restrictCommands === input.restrict) return save.change({ ...toolReach(tool), decisions }, [], saved)
    return save.adminChange({ ...toolReach(tool), decisions }, `set-tool-restrict-commands-${input.restrict ? 'on' : 'off'}`, tool, (actor, now) => { saved(); stmt(db, 'UPDATE tools SET restrict_commands = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(Number(input.restrict), now, actor, tool); return readTool(tool) }, { tool })
  })
  onAccess(adminToolRoutes.showSecrets, 'show-secrets', async (req, _reply, save) => {
    authorize(req); const tool = toolName(req), input = parse(adminToolRoutes.showSecrets.input, req.body), current = readTool(tool)
    if (!showSecretsMatters(adapterMap.get(tool), tool)) throw new ArtiumError('INVALID_INPUT', `"Show secrets" changes nothing for ${tool}.`, settingsKeptTools[tool] ?? 'None of its commands returns or shows a secret that the switch could open.')
    const saved = () => { const t = readTool(tool); requireExpectedRevision(t.revision, input.expectedRevision); return t }
    requireExpectedRevision(current.revision, input.expectedRevision); if (current.showSecrets === input.show) return save.change({ ...toolReach(tool), decisions, changedOnly: true }, [], saved)
    return save.adminChange({ ...toolReach(tool), decisions, changedOnly: true }, `set-tool-show-secrets-${input.show ? 'on' : 'off'}`, tool, (actor, now) => {
      saved(); const settings = JSON.parse((stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings) as Record<string, unknown>
      stmt(db, 'UPDATE tools SET native_settings = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(JSON.stringify({ ...settings, showSecrets: input.show }), now, actor, tool); return readTool(tool)
    }, { tool })
  })
  onAccess(adminToolRoutes.saveOrigin, 'instance-save', async (req, _reply, save) => {
    const actor = authorize(req), input = parse(adminToolRoutes.saveOrigin.input, req.body); if (!isCanonicalHttpsOrigin(input.origin)) throw new ArtiumError('INVALID_INPUT', 'origin must be an HTTPS origin without a path, query, fragment or embedded credentials.')
    const tool = 'awx-axi', ev: AuditEvent = { event: 'admin-change', action: adminToolRoutes.saveOrigin.auditEvent, targetId: tool, userId: actor, tool, instance: input.instance, outcome: 'success', requestId: req.id, clientAddress: req.ip }; let replacement: CredentialReference | undefined
    const result = save.change(toolReach(tool), ev, () => {
      authorize(req); requireExpectedRevision(readTool(tool).revision, input.expectedToolRevision); const ref = find(tool, input.instance); expectIdentity(input.instance, ref, input.expectedId)
      const stored = ref ? credentialStore().readCredential(ref) as Record<string, unknown> : {}, same = stored.origin === input.origin, now = Date.now()
      replacement = writeCredential(tool, input.instance, same ? splitSettings(tool, stored).credential : { origin: input.origin }, input.expectedId, input.expectedRevision, actor, now); ev.credentialId = replacement.id; ev.instance = credentialStore().listInstances(tool).find(i => i.id === replacement!.id)!.name
      if (!same) stmt(db, 'DELETE FROM trusted_certificates WHERE credential_id = ?').run(replacement.id); stmt(db, 'DELETE FROM tool_health WHERE credential_id = ?').run(replacement.id); stmt(db, 'UPDATE tools SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(now, actor, tool); return readCredentialView(tool, input.instance)
    })
    invalidate(replacement); await health.refresh(tool, true, replacement!.id); return result
  }, 'when-access-reads-change')
  onAccess(adminToolRoutes.patch, 'tool-settings', async (req, _reply, save) => {
    const actor = authorize(req), tool = toolName(req), input = parse(adminToolRoutes.patch.input, req.body); if (input.enabled && !adapterMap.has(tool)) throw new ArtiumError('TOOL_DISABLED')
    const ev: Extract<AuditEvent, { event: 'admin-change' }> = { event: 'admin-change', action: adminToolRoutes.patch.auditEvent, targetId: tool, userId: actor, tool, outcome: 'success', requestId: req.id, clientAddress: req.ip }, events: AuditEvent[] = [ev]; let replacements: CredentialReference[] = []
    const result = save.change(toolReach(tool), events, () => {
      authorize(req); const current = readTool(tool); requireExpectedRevision(current.revision, input.expectedRevision); const sub = input.nativeSettings
      if (sub) refuseShowSecrets(sub)
      if (sub) for (const k of Object.keys(userGrantPolicies[tool] ?? {})) { const p = sub[k]; if (p !== null && typeof p === 'object' && !Array.isArray(p) && Object.hasOwn(p, 'grants')) throw new ArtiumError('INVALID_INPUT', 'Per-person grants cannot be edited here.', 'Use the Access tab to manage per-person grants.') }
      const settings = sub === undefined ? undefined : parse(nativeSettingsSchemas[tool], preserveUserGrants(tool, sub, current.nativeSettings)), now = Date.now()
      if (settings !== undefined) { ev.settingsChanges = settingsChanges(tool, current.nativeSettings, settings); events.push(...writeChange(req, actor, tool, current.nativeSettings, settings)); replacements = bumpInstances(tool, actor, now, settings); stmt(db, 'DELETE FROM tool_health WHERE tool = ?').run(tool) }
      stmt(db, 'UPDATE tools SET enabled = ?, native_settings = ?, pinned_version = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(Number(input.enabled ?? current.enabled), storedSettingsText(tool, settings ?? current.nativeSettings), toolManifests[tool].version, now, actor, tool); return readTool(tool)
    })
    return finishReplacements(tool, replacements, result)
  })

  for (const route of [adminToolRoutes.replace, adminToolRoutes.save, adminInstanceRoutes.create, adminInstanceRoutes.replace, adminInstanceRoutes.save]) onAccess(route, 'instance-save', async (req, _reply, save) => {
    const actor = authorize(req), tool = toolName(req), input = parse(route.input, req.body) as { value: unknown, expectedToolRevision: number, expectedRevision?: number, expectedId?: string, name?: string, description?: string }
    if (tool === 'ssh-axi') throw new ArtiumError('INVALID_INPUT', 'SSH uses dedicated host bindings and credentials.')
    const saving = route === adminToolRoutes.save || route === adminInstanceRoutes.save || route === adminInstanceRoutes.create, name = route === adminInstanceRoutes.create ? input.name : instanceName(req), expectedRevision = input.expectedRevision ?? 0, profile = credentialProfiles[tool]
    let value = parse(z.record(z.string(), z.unknown()), input.value)
    refuseShowSecrets(value)
    if (tool === 'gh-axi' && (value.auth === 'device' || ['accessToken', 'accessTokenExpiresAt', 'login'].some(k => Object.hasOwn(value, k)))) throw new ArtiumError('INVALID_INPUT', 'Device credentials are managed by Connect with GitHub.', 'Use Connect with GitHub to connect or rotate this credential.')
    if (saving && Object.hasOwn(value, 'certificatePem')) {
      try { if (value.auth !== 'certificate' || (tool !== 'az-axi' && tool !== 'mg-axi') || typeof value.certificatePem !== 'string') throw new Error(); const { certificatePem: _, ...fields } = value; value = { ...fields, ...certificateFields(value.certificatePem, tool === 'az-axi' || Boolean(profile?.fields().some(f => f.name === 'thumbprintSha256'))) } }
      catch { throw new ArtiumError('INVALID_INPUT', 'The PEM must contain one certificate and its matching unencrypted private key.', 'Choose a matching certificate and key, then save again.') }
    }
    if (saving && Object.keys(splitSettings(tool, value).settings).length) throw new ArtiumError('INVALID_INPUT')
    if (name === undefined && Object.keys(userGrantPolicies[tool] ?? {}).length) { const cur = readTool(tool); requireExpectedRevision(cur.revision, input.expectedToolRevision); value = preserveUserGrants(tool, value, cur.nativeSettings) }
    await options.keyVaults?.assertReferences(value)
    const awx = tool === 'awx-axi', norm = profile ? (saving || awx ? profile.normalizeInput(value) : profile.parseInput(value)) : undefined, normalizations = [...(norm?.normalizations ?? [])]
    if (norm) value = norm.value; else if (!saving) value = parse(schemaFor(tool), value, tool === 'rest-axi') as Record<string, unknown>
    // Only creating the instance and the tool-level settings can change access, so the preview writes those without contacting the controller.
    if (save.previewing) return save.change(toolReach(tool), [], () => {
      const actor = authorize(req), current = readTool(tool); requireExpectedRevision(current.revision, input.expectedToolRevision); const ref = find(tool, name); if (saving) requireExpectedRevision(ref?.revision ?? 0, expectedRevision); expectIdentity(name, ref, input.expectedId)
      if (!ref) writeCredential(tool, name, {}, input.expectedId, expectedRevision, actor, Date.now(), input.description)
      if (name === undefined && !saving) stmt(db, 'UPDATE tools SET native_settings = ? WHERE name = ?').run(storedSettingsText(tool, splitSettings(tool, value).settings), tool)
    })
    if (awx) {
      const ref = find(tool, name)
      if (awxPasswordRequested(value)) { requireExpectedRevision(readTool(tool).revision, input.expectedToolRevision); requireExpectedRevision(ref?.revision ?? 0, expectedRevision); expectIdentity(name, ref, input.expectedId); if (options.keyVaults) value = await options.keyVaults.resolve(value) as Record<string, unknown> }
      value = await exchangeAwxPassword(value, ref ? readCredentialTrust(db, ref) : [], () => { const stored = ref ? credentialStore().readCredential(ref) as Record<string, unknown> : undefined; if (stored?.origin !== value.origin) throw new ArtiumError('INVALID_INPUT', 'Save the controller address before signing in with a username and password.'); parse(schemaFor(tool), { ...value, signIn: value.signIn === undefined ? 'password' : value.signIn, ...(saving ? readTool(tool).nativeSettings : {}) }) })
      if (!saving && profile) { const p = profile.parseInput(value); value = p.value; normalizations.push(...p.normalizations) }
    }
    let replacement: CredentialReference | undefined; const ev: Extract<AuditEvent, { event: 'admin-change' }> = { event: 'admin-change', action: route.auditEvent, targetId: tool, userId: actor, tool, instance: name, outcome: 'success', requestId: req.id, clientAddress: req.ip }, events: AuditEvent[] = [ev]
    const result = save.change(toolReach(tool), events, () => {
      authorize(req); const current = readTool(tool); requireExpectedRevision(current.revision, input.expectedToolRevision); const ref = find(tool, name); if (saving) requireExpectedRevision(ref?.revision ?? 0, expectedRevision); expectIdentity(name, ref, input.expectedId)
      let next = value; const stored = ref ? credentialStore().readCredential(ref) as Record<string, unknown> : {}
      if (saving) {
        const sameId = tool === 'rest-axi' ? stored.baseUrl === value.baseUrl : IDENTITY_KEYS.every(k => stored[k] === value[k]), secrets = profile?.fields().filter(f => f.schema['x-secret'] && f.schema['x-ephemeral'] !== true).map(f => f.name) ?? legacySecretFields[tool]
        const retained = sameId ? Object.fromEntries(secrets.filter(k => Object.hasOwn(stored, k)).map(k => [k, stored[k]])) : {}, preserved = tool === 'rest-axi' ? Object.fromEntries(Object.entries(stored).filter(([k]) => k !== 'baseUrl' && k !== 'auth')) : {}
        const merged = { ...preserved, ...retained, ...retainCredentialTls(tool, stored, value), ...current.nativeSettings }; if (tool === 'rest-axi') for (const k of REST_CLEARABLE) if (merged[k] === null) delete merged[k]
        next = parse(schemaFor(tool), merged, tool === 'rest-axi') as Record<string, unknown>
      }
      const { credential, settings: suppliedSettings } = splitSettings(tool, next), settings = name === undefined ? suppliedSettings : current.nativeSettings, now = Date.now()
      if (name === undefined) parse(nativeSettingsSchemas[tool], settings)
      ev.settingsChanges = settingsChanges(tool, current.nativeSettings, settings); events.push(...writeChange(req, actor, tool, current.nativeSettings, settings)); replacement = writeCredential(tool, name, credential, input.expectedId, expectedRevision, actor, now, input.description)
      if (ref && credentialTlsSettings[tool].fingerprint) {
        const ep = certificateEndpoint(toolEndpoints(tool, credential)[0]!).href; let prevEp: string | undefined; try { prevEp = certificateEndpoint(toolEndpoints(tool, stored)[0]!).href } catch (e) { if (!(e instanceof TypeError)) throw e }
        const fp = savedCertificateTrust(tool, credential).fingerprint, prevFp = ep === prevEp ? savedCertificateTrust(tool, stored).fingerprint : undefined
        if (ep !== prevEp || fp?.replaceAll(':', '').toLowerCase() !== prevFp?.replaceAll(':', '').toLowerCase()) syncConfirmedLeaf(db, replacement.id, ep, fp ?? null)
      }
      ev.credentialId = replacement.id; ev.instance = credentialStore().listInstances(tool).find(i => i.id === replacement!.id)!.name
      if (name === undefined) stmt(db, 'UPDATE tools SET native_settings = ?, pinned_version = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(storedSettingsText(tool, settings), toolManifests[tool].version, now, actor, tool)
      stmt(db, 'DELETE FROM tool_health WHERE credential_id = ?').run(replacement.id); return { ...readCredentialView(tool, name), ...(normalizations.length ? { normalizations } : {}) }
    })
    invalidate(replacement); await health.refresh(tool, true, replacement!.id); return result
  }, 'when-access-reads-change')

  for (const route of [adminToolRoutes.test, adminInstanceRoutes.test]) on(route, async (req, reply) => {
    const actor = authorize(req), tool = toolName(req), name = instanceName(req), cid = name === undefined ? undefined : requireInstance(tool, name).id; parse(route.input, req.body ?? {})
    try { return await health.check(tool, actor, req.id, req.ip, () => { authorize(req) }, cid, req.headers['x-artium-retest'] === '1') }
    catch (e) { authorize(req); if (!(e instanceof ArtiumError)) throw e; const res = errorResponse(e, req.id), diag = safeDiagnostic(e.diagnostic, []); return reply.code(errors[e.code].status).send({ error: { ...res.error, ...(diag ? { diagnostic: diag } : {}) } }) }
  })
  on(adminInstanceRoutes.list, async req => { authorize(req); parse(adminInstanceRoutes.list.input, req.query); return adminInstanceRoutes.list.response.parse({ instances: listInstances(toolName(req)) }) })
  on(adminInstanceRoutes.get, async req => { authorize(req); parse(adminInstanceRoutes.get.input, req.query); return readInstance(toolName(req), instanceName(req)!) })
  onAccess(adminInstanceRoutes.update, 'instance-flags', async (req, _reply, save) => {
    const actor = authorize(req), tool = toolName(req), name = instanceName(req)!, input = parse(adminInstanceRoutes.update.input, req.body); requireInstance(tool, name)
    const base = { event: 'admin-change' as const, targetId: tool, userId: actor, tool, instance: name, credentialId: input.expectedId, outcome: 'success' as const, requestId: req.id, clientAddress: req.ip }
    const events: AuditEvent[] = [...(input.enabled === undefined ? [] : [{ ...base, action: input.enabled ? 'enable-instance' : 'disable-instance' }]), ...(input.readOnly === undefined ? [] : [{ ...base, action: input.readOnly ? 'set-instance-read-only' : 'set-instance-writable' }]), ...(input.description === undefined ? [] : [{ ...base, action: 'edit-instance-description' }])]
    const result = save.change(toolReach(tool), events, () => { authorize(req); credentialStore().setInstanceFlags(tool, name, { enabled: input.enabled, readOnly: input.readOnly, description: input.description }, input.expectedId, input.expectedRevision, actor, Date.now()); return readInstance(tool, name) })
    if (result.enabled) await health.refresh(tool, true, result.id); return result
  })
  onAccess(adminInstanceRoutes.remove, 'instance-delete', async (req, _reply, save) => {
    authorize(req); const tool = toolName(req), name = instanceName(req)!, input = parse(adminInstanceRoutes.remove.input, req.body); requireInstance(tool, name)
    save.adminChange(toolReach(tool), adminInstanceRoutes.remove.auditEvent, tool, () => { credentialStore().deleteInstance(tool, name, input.expectedId, input.expectedRevision) }, { tool, instance: name, credentialId: input.expectedId })
    invalidate({ id: input.expectedId, tool, revision: input.expectedRevision }); return { removed: true as const }
  })
}
