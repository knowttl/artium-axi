import { randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import { z } from 'zod'
import { commandEffectsResponseSchema, createDelegationSchema, delegatedExchangeSchema, healthSchema, loginSchema, passwordChangeSchema, reauthSchema, refreshSchema, toolAllowsWrites, toolSchema, toolsResponseSchema, transferSelectionSchema, transferTool } from '../shared/api.js'
import { ArtiumError, errorResponse, errors } from '../shared/errors.js'
import { ensureShadowRebuild, scheduleShadowRebuild } from './access-migration/rebuild.js'
import { registerAccessCheck, type AccessCheckContext } from './admin/access-check.js'
import { registerAdminParityApi } from './admin/parity-api.js'
import { registerSecretIntake } from './admin/secret-intake.js'
import { toolManifests } from '../shared/tool-manifests.js'
import { loadCredentialProfile, type CredentialProfile } from './adapters/credential-profile.js'
import type { ProxmoxAdapter } from './adapters/proxmox.js'
import type { Adapter } from './adapters/types.js'
import { registerAdmin } from './admin/api.js'
import { registerAuditPage } from './admin/audit.js'
import { registerConfirmationGate } from './admin/confirmation.js'
import { registerTokenPage } from './admin/delegated-tokens.js'
import { registerOverviewPage } from './admin/overview.js'
import { registerAdminPages } from './admin/pages.js'
import { renderAuthPage } from './admin/render-page.js'
import { registerRolesPages } from './admin/roles.js'
import { registerUsersPage } from './admin/users.js'
import type { AccessBackupDependencies } from './access-migration/trial.js'
import type { ArtifactStore } from './artifacts.js'
import type { Audit } from './audit/audit.js'
import { browserCookie, registerBrowser } from './auth/browser.js'
import { allCommands, commandEffects, createDelegation, delegatedDiscovery, delegatedInstanceIds, delegationScopeWithInstanceNames, parseDelegationScope, resolveDelegatedCommand, revokeDelegation } from './auth/delegations.js'
import { registerDevice } from './auth/device.js'
import { LocalAuthProvider, localAuthenticationMethod } from './auth/local.js'
import { recentBrowserAuth, type BrowserSession } from './auth/sessions.js'
import { registerSso, type SsoFetch } from './auth/sso.js'
import { exchangeDelegation, hashToken, issueLoginTokens, issueRecentAuthTicket, logout, refreshTokens, requireRecentAuth, verifyPasswordToken } from './auth/tokens.js'
import { registerCliDownload } from './cli-download.js'
import { ToolHealth } from './health/health.js'
import type { KeyVaultSecrets } from './key-vault.js'
import { registerKubernetesSessions, registerKubernetesWorkspaces } from './kubernetes-sessions.js'
import type { IdentityResolver } from './policy/identity-resolver.js'
import { decideAccessList, instanceChangeable, onStaleShadowRebuild, rawApiModeAllows, roleModelDecides, roleModelTools, toolReadOnly } from './policy/policy.js'
import { auditShodanDenials } from './policy/shodan-stream.js'
import { ProtectedResults } from './protected-results.js'
import { registerProxmoxStreams } from './proxmox-streams.js'
import { createToolRunHooks, toolRunPlugin } from './routes/tool-run.js'
import { ProxmoxAccess } from './runner/proxmox.js'
import type { Runner } from './runner/runner.js'
import { createServerShell, parseInput, registerReconciler, stmt, verifiedAccessToken, verifiedPrincipal, type BrowserServerShell } from './shell.js'
import { registerShodanCollections, registerShodanExports, registerShodanSessions, registerShodanWrites } from './shodan-sessions.js'
import { registerSshExecutions, type SshExecutionOptions } from './ssh-executions.js'
import { isAwxOriginOnly, type MutableCredentialStore, type ToolName } from './store/credential-store.js'
import type { ProviderCredentials } from './store/provider-credentials.js'
import { hasSshConfiguration, type SshHosts } from './store/ssh-hosts.js'
import { loadToolSkill, withInstanceGuidance } from './tool-skills.js'
import { registerTransfers } from './transfer-routes.js'

const tokenSettingsPatchSchema = z.strictObject({ mintingEnabled: z.boolean(), maxLifetimeMs: z.number().int().positive().max(Number.MAX_SAFE_INTEGER), ssoWindowMs: z.number().int().min(86400000).max(2592000000).optional() })

export interface AppOptions {
  db: Database.Database; audit: Audit; runner: Runner; resolver: IdentityResolver; adapters: readonly Adapter<unknown>[]
  environment?: NodeJS.ProcessEnv; credentialStore?: MutableCredentialStore; providerCredentials?: ProviderCredentials
  sshHosts?: SshHosts; sshExecution?: SshExecutionOptions; keyVaults?: KeyVaultSecrets; ssoFetch?: SsoFetch
  artifactStore?: ArtifactStore; onRoute?: (method: string | string[], url: string) => void
  /** The store file and master key the access trial and finish steps back up. Without it those steps are refused. */
  accessBackup?: AccessBackupDependencies; accessHoldLimitMs?: number
}
export const productionPluginNames = [toolRunPlugin.name] as const
export const productionRoutePrefixes = [
  ...toolRunPlugin.prefixes, '/health/', '/cli/', '/v1/tools', '/v1/skills', '/v1/me', '/v1/auth/', '/v1/account/',
  '/v1/admin/', '/v1/ssh/', '/v1/transfers/', '/auth/sso/', '/admin', '/', '/login', '/logout', '/account', '/password', '/reauth', '/theme', '/device',
] as const

export function createAppShell(options: AppOptions): BrowserServerShell {
  const { db, audit, runner, resolver, adapters, environment = process.env } = options
  const credentialProfiles: Partial<Record<ToolName, CredentialProfile>> = Object.fromEntries(toolSchema.options.flatMap(tool => {
    const adapter = adapters.find(a => a.name === tool), profile = adapter ? adapter.credentialProfile : tool === 'az-axi' ? undefined : loadCredentialProfile(tool)
    return profile ? [[tool, profile]] : []
  }))
  const shell = createServerShell({ db, audit, environment, onRoute: options.onRoute, allowRootRoutes: true })
  const { proxies, authAttempts, delegatedAttempts, bearer, authenticate } = shell.services
  const protectedResults = new ProtectedResults(), proxmox = new ProxmoxAccess(db, resolver, runner, protectedResults), localAuth = new LocalAuthProvider(db)
  let sso: ReturnType<typeof registerSso>
  const browserShell = shell.installBrowserSecurity({
    renderError(failure, request, reply) {
      if (failure.code === 'REAUTH_REQUIRED' && !(request.url.startsWith('/v1/') && request.headers.accept === 'application/json')) return reply.redirect('/reauth', 303)
      if (failure.code === 'PASSWORD_CHANGE_REQUIRED') return reply.redirect('/password', 303)
      if (['TOKEN_INVALID', 'TOKEN_EXPIRED', 'USER_DISABLED'].includes(failure.code) && !request.url.startsWith('/auth/sso/')) return reply.clearCookie(browserCookie, { path: '/' }).redirect('/login', 303)
      reply.code(errors[failure.code].status)
      if (request.url.startsWith('/v1/')) return reply.send(errorResponse(failure, request.id))
      let current: BrowserSession | undefined
      if (request.cookies[browserCookie]) { try { current = browserShell.services.readBrowserSession(request) } catch (e) { if (!(e instanceof ArtiumError)) throw e } }
      const [href, label] = !current ? ['/login', 'Sign in'] : current.must_change ? ['/password', 'Change password'] : current.administrator ? ['/admin', 'Overview'] : ['/account', 'Your account']
      return renderAuthPage(reply, { title: 'Request failed', mark: { icon: 'alert', tone: 'warn' }, blocks: [
        { kind: 'text', parts: [`${errors[failure.code].message} ${errors[failure.code].next}`] },
        { kind: 'details', rows: [{ label: 'Code', value: failure.code, mono: true }, { label: 'Request ID', value: request.id, mono: true, copyLabel: 'request ID' }] },
        { kind: 'buttons', row: true, buttons: [{ label: 'Go back', tone: 'secondary', back: true }, { label, tone: 'primary', href }] }] }, current)
    },
  })
  const { app } = browserShell
  const accessCheck: AccessCheckContext = { db, adapters, resolver, ...(options.sshHosts ? { sshHosts: options.sshHosts } : {}), environment }
  const browser = registerBrowser(browserShell, db, audit, authAttempts, (session, origin) => sso.endSession(session, origin), accessCheck)
  registerConfirmationGate(browserShell, db)
  const device = registerDevice(browserShell, db, audit)
  sso = registerSso(browserShell, db, audit, options.providerCredentials, options.ssoFetch, device)
  const health = new ToolHealth(db, audit, runner, adapters, options.credentialStore, proxmox)
  const pInt = proxmox as unknown as { sessions?: Map<unknown, unknown>, pending?: Map<unknown, unknown>, active?: Set<unknown> }, rInt = protectedResults as unknown as { entries?: Map<unknown, unknown> }
  registerReconciler(app, { hasActive: () => (pInt.sessions?.size ?? 1) > 0 || (pInt.pending?.size ?? 0) > 0 || (pInt.active?.size ?? 0) > 0 || (rInt.entries?.size ?? 0) > 0, reconcile: () => proxmox.reconcile() })
  const toolRunHooks = createToolRunHooks(db, audit)
  const toolRunReconciler = registerReconciler(app, { hasActive: () => toolRunHooks.delegatedReads.size > 0, reconcile: toolRunHooks.onSend })
  browserShell.mount(toolRunPlugin, { runner, resolver, adapters, protectedResults, proxmox, shutdownRunner: false, hooks: toolRunHooks, reconciler: toolRunReconciler })

  const proxmoxAdapter = adapters.find(a => a.name === 'proxmox-axi')
  if (proxmoxAdapter && 'prepareStream' in proxmoxAdapter && 'inspectStream' in proxmoxAdapter) {
    registerProxmoxStreams(app, db, resolver, proxmoxAdapter as ProxmoxAdapter, runner, proxmox, protectedResults, audit, environment, [...proxies])
    browserShell.registerUpgradePrefix('/v1/tools/proxmox-axi/streams/')
  }
  const shodan = adapters.find(a => a.name === 'shodan-axi')
  if (shodan) {
    const denials = auditShodanDenials(app, db, audit), sessions = registerShodanSessions(app, db, resolver, shodan, runner, audit, denials)
    registerShodanCollections(app, db, resolver, shodan, runner, audit, sessions, denials); registerShodanWrites(app, db, resolver, shodan, runner, audit, sessions); registerShodanExports(app, db, resolver, shodan, runner, audit, sessions, denials)
  }
  const kubernetes = adapters.find(a => a.name === 'kubernetes-axi')
  if (kubernetes) {
    registerKubernetesSessions(app, db, resolver, kubernetes, runner, audit, registerKubernetesWorkspaces(app, db, resolver, kubernetes, audit), [...proxies])
    browserShell.registerUpgradePrefix('/v1/tools/kubernetes-axi/sessions/')
  }

  // The shadow comparison skips calls while the rebuild is stale, so catch up once at start rather than on the first report or effective-access read.
  app.addHook('onReady', async () => { ensureShadowRebuild(db); onStaleShadowRebuild(db, scheduleShadowRebuild); health.start() })
  app.get('/health/live', async () => ({ status: 'ok' }))
  registerCliDownload(app)
  app.get('/health/ready', async (_req, reply) => { try { stmt(db, 'SELECT version FROM migrations').all(); return { status: 'ok' } } catch { return reply.code(503).send({ status: 'unavailable' }) } })

  app.get('/v1/tools', async request => {
    const { userId, delegation } = verifiedPrincipal(db, request)
    const toolRows = new Map((stmt(db, 'SELECT name, enabled, native_settings AS nativeSettings, raw_api_mode AS rawApiMode FROM tools').all() as { name: string, enabled: number, nativeSettings: string, rawApiMode: string }[]).map(r => [r.name, r]))
    const configuredTools = new Set((stmt(db, 'SELECT DISTINCT tool FROM credentials').all() as { tool: string }[]).map(r => r.tool))
    const healthByCredential = new Map((stmt(db, 'SELECT credential_id AS credentialId, status, checked_at AS checkedAt, credential_revision AS credentialRevision, error_code AS errorCode FROM tool_health').all() as { credentialId: string, status: string, checkedAt: number, credentialRevision: number, errorCode: string | null }[]).map(r => [r.credentialId, r]))
    const roleGrants = new Map<string, { rawAll: boolean, rawIds: Set<string>, writeAll: boolean, writeIds: Set<string> }>()
    let discovery: { adapter: Adapter<unknown>, commands?: string[], readOnly?: boolean, instanceReadOnly?: (id: string) => boolean, visibleInstances?: ReadonlySet<string | undefined> }[]
    const roleModel = roleModelDecides(db)
    if (delegation) discovery = delegatedDiscovery(db, userId, delegation, adapters, resolver)
    else if (roleModel) {
      const user = stmt(db, 'SELECT disabled FROM users WHERE id = ?').get(userId) as { disabled: number } | undefined
      if (!user || user.disabled) throw new ArtiumError('USER_DISABLED')
      const granted = new Set(roleModelTools(db, userId))
      discovery = adapters.filter(a => toolRows.get(a.name)?.enabled && granted.has(a.name)).map(adapter => ({ adapter, instanceReadOnly: (id: string) => !instanceChangeable(db, userId, adapter.name, id) }))
    } else {
      const user = stmt(db, 'SELECT disabled FROM users WHERE id = ?').get(userId) as { disabled: number } | undefined
      if (!user || user.disabled) throw new ArtiumError('USER_DISABLED')
      const roleFlags = new Map<string, { raw: boolean, writes: boolean }>()
      for (const r of stmt(db, 'SELECT rt.role_id, rt.tool, rt.all_instances, rt.raw_api, rt.writes FROM user_roles ur JOIN role_tools rt ON rt.role_id = ur.role_id WHERE ur.user_id = ?').all(userId) as { role_id: string, tool: string, all_instances: number, raw_api: number, writes: number }[]) {
        let e = roleGrants.get(r.tool); if (!e) roleGrants.set(r.tool, e = { rawAll: false, rawIds: new Set(), writeAll: false, writeIds: new Set() })
        if (r.raw_api && r.all_instances) e.rawAll = true; if (r.writes && r.all_instances) e.writeAll = true
        const key = `${r.role_id}\0${r.tool}`, prev = roleFlags.get(key)
        roleFlags.set(key, { raw: (prev?.raw ?? false) || !!r.raw_api, writes: (prev?.writes ?? false) || !!r.writes })
      }
      for (const r of stmt(db, 'SELECT rti.role_id, rti.tool, rti.credential_id FROM user_roles ur JOIN role_tool_instances rti ON rti.role_id = ur.role_id WHERE ur.user_id = ?').all(userId) as { role_id: string, tool: string, credential_id: string }[]) {
        const e = roleGrants.get(r.tool), fl = roleFlags.get(`${r.role_id}\0${r.tool}`)
        if (e && fl) { if (fl.raw) e.rawIds.add(r.credential_id); if (fl.writes) e.writeIds.add(r.credential_id) }
      }
      discovery = adapters.filter(a => toolRows.get(a.name)?.enabled && roleGrants.has(a.name)).map(adapter => ({ adapter }))
    }
    const tools = discovery.map(({ adapter, commands, readOnly, instanceReadOnly, visibleInstances }) => {
      const row = toolRows.get(adapter.name)!, configured = adapter.name === 'ssh-axi' ? hasSshConfiguration(db, userId)
        : adapter.name === 'awx-axi' && options.credentialStore ? options.credentialStore.listInstances(adapter.name).some(i => !isAwxOriginOnly(adapter.name, options.credentialStore!.readCredential(i))) : configuredTools.has(adapter.name)
      const dedicatedWrites = toolAllowsWrites(adapter.name, JSON.parse(row.nativeSettings)), rawWrites = rawApiModeAllows(adapter, row.rawApiMode, 'write')
      const roleScoped = !delegation && !roleModel && Boolean(adapter.requiresRoleWriteGrant), grant = roleGrants.get(adapter.name)
      const effRo = roleScoped ? (id: string) => !(dedicatedWrites && (grant?.writeAll || grant?.writeIds.has(id)) || rawWrites && (grant?.rawAll || grant?.rawIds.has(id))) : instanceReadOnly
      const usable = adapter.name === 'ssh-axi' || !configured ? [] : resolver.usableInstances(userId, adapter.name, delegation).filter(i => !visibleInstances || visibleInstances.has(i.id))
      const roPolicy = readOnly ?? (roleScoped || (roleModel && !delegation && usable.length) ? usable.every(i => i.readOnly || effRo!(i.id)) : toolReadOnly(adapter, dedicatedWrites))
      const instances = usable.map(i => {
        const h = healthByCredential.get(i.id), st = h && h.credentialRevision === i.revision ? healthSchema.safeParse({ status: h.status, checkedAt: h.checkedAt, credentialRevision: h.credentialRevision, errorCode: h.errorCode }) : undefined, data = st?.success ? st.data : undefined
        return { name: i.name, description: i.description, readOnly: (effRo?.(i.id) ?? roPolicy) || i.readOnly, status: data?.status ?? (health.checking(adapter.name) ? 'checking' : 'unknown'), ...(data?.status === 'error' && data.errorCode ? { errorCode: data.errorCode } : {}) }
      })
      const failed = instances.find(i => i.status === 'error')
      const status = !configured ? 'unconfigured' : failed ? 'error' : instances.length && instances.every(i => i.status === 'ok') ? 'ok' : adapter.name !== 'ssh-axi' && health.checking(adapter.name) ? 'checking' : 'unknown'
      return { name: adapter.name, version: toolManifests[adapter.name].version, ...(commands ? { commands } : {}), readOnly: roPolicy, status, ...(failed?.errorCode ? { errorCode: failed.errorCode } : {}), instances }
    })
    return toolsResponseSchema.parse({ tools })
  })

  app.get('/v1/tools/:tool/commands', async request => {
    const { userId, delegation } = verifiedPrincipal(db, request), name = (request.params as { tool: string }).tool, adapter = adapters.find(a => a.name === name)
    if (!adapter) throw new ArtiumError('TOOL_NOT_GRANTED')
    let commands: readonly string[] | undefined
    if (delegation) commands = delegatedDiscovery(db, userId, delegation, adapters, resolver).find(d => d.adapter.name === name)?.commands
    else {
      const user = stmt(db, 'SELECT disabled FROM users WHERE id = ?').get(userId) as { disabled: number } | undefined
      if (!user || user.disabled) throw new ArtiumError('USER_DISABLED')
      if (stmt(db, 'SELECT 1 FROM tools t JOIN role_tools rt ON rt.tool = t.name JOIN user_roles ur ON ur.role_id = rt.role_id WHERE t.name = ? AND t.enabled = 1 AND ur.user_id = ? LIMIT 1').get(name, userId)) commands = allCommands(adapter)
    }
    if (!commands) throw new ArtiumError('TOOL_NOT_GRANTED')
    return commandEffectsResponseSchema.parse({ tool: name, commands: commandEffects(adapter, commands) })
  })

  app.get('/v1/skills', async (request, reply) => {
    const { userId, delegation } = verifiedPrincipal(db, request); reply.header('cache-control', 'no-store')
    if (!delegation) {
      const granted = decideAccessList(db, { userId, kind: 'skills' }, () => stmt(db, 'SELECT DISTINCT role_tools.tool AS name FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id WHERE user_roles.user_id = ? ORDER BY role_tools.tool').all(userId) as { name: ToolName }[],
        () => roleModelTools(db, userId).map(name => ({ name })), s => s.name)
      return { skills: granted.map(({ name }) => { const c = loadToolSkill(name); return { name, content: resolver.usableInstances(userId, name, delegation).length > 1 ? withInstanceGuidance(c, name) : c } }) }
    }
    return { skills: delegatedDiscovery(db, userId, delegation, adapters, resolver).map(({ adapter, commands, visibleInstances }) => {
      const invs = commands.map(c => transferSelectionSchema.options.some(o => o.shape.operation.value === c && transferTool(o.shape.operation.value) === adapter.name) ? `artium-axi download --operation ${c}` : `artium-axi ${adapter.name} ${c}`)
      const content = `---\nname: ${adapter.name}\ndescription: Use permitted ${adapter.name} commands through Artium.\n---\n\n# ${adapter.name}\n\nRun each command with --help for required arguments.\n\nPermitted commands:\n${invs.map(c => `- \`${c}\``).join('\n')}\n`
      return { name: adapter.name, content: visibleInstances.size > 1 ? withInstanceGuidance(content, adapter.name) : content }
    }) }
  })

  app.get('/v1/me', async request => {
    const token = bearer(request.headers.authorization), { userId, delegation } = verifiedPrincipal(db, request, token)
    const user = stmt(db, 'SELECT username, display_name, administrator FROM users WHERE id = ?').get(userId) as { username: string, display_name: string, administrator: number }
    const roles = (roleModelDecides(db) ? stmt(db, 'SELECT roles.name FROM roles JOIN users ON users.role_id = roles.id WHERE users.id = ?') : stmt(db, 'SELECT DISTINCT name FROM roles JOIN user_roles ON roles.id = user_roles.role_id WHERE user_roles.user_id = ? ORDER BY name')).all(userId) as { name: string }[]
    const expiry = stmt(db, 'SELECT tokens.expires_at, session_families.expires_at AS session_expires_at FROM tokens JOIN session_families ON session_families.id = tokens.family_id WHERE hash = ?').get(hashToken(token)) as { expires_at: number, session_expires_at: number }
    if (!delegation) return { username: user.username, displayName: user.display_name, administrator: Boolean(user.administrator), roles: roles.map(r => r.name), accessExpiresAt: expiry.expires_at, sessionExpiresAt: expiry.session_expires_at }
    const row = stmt(db, 'SELECT label FROM delegations WHERE id = ?').get(delegation.id) as { label: string }, writeGrants = parseDelegationScope(delegation.scopeJson).tools.filter(i => i.apiWrites)
    return { username: user.username, displayName: user.display_name, delegation: { label: row.label, expiresAt: delegation.expiresAt,
      scope: { tools: delegatedDiscovery(db, userId, delegation, adapters, resolver).flatMap(({ adapter, commands, apiInstances }) => {
        const groups = new Map<string, { tool: ToolName, commands: string[], instances?: string[], apiWrites?: true }>(), usable = resolver.usableInstances(userId, adapter.name, delegation)
        const canon = (c: string) => { try { return resolveDelegatedCommand(c, adapter) } catch { return c } }
        const cmdIds = (c: string, can = canon(c)) => apiInstances.get(c)?.visible ?? delegatedInstanceIds(delegation, adapter.name, can)
        const prepIds = commands.filter(c => c.startsWith('prepare -- ')).map(c => cmdIds(c))
        const add = (c: string, instances?: string[], apiWrites?: true) => { const k = JSON.stringify([instances, apiWrites]), g = groups.get(k) ?? { tool: adapter.name, commands: [], ...(instances ? { instances } : {}), ...(apiWrites ? { apiWrites } : {}) }; g.commands.push(c); groups.set(k, g) }
        for (const c of commands) {
          if (adapter.name === 'ssh-axi') { add(c, undefined, apiInstances.get(c)?.writes.has(undefined) ? true : undefined); continue }
          const can = canon(c), ids = adapter.name === 'kubernetes-axi' && ['preview', 'confirm'].includes(c) ? (prepIds.some(i => i === undefined) ? undefined : new Set(prepIds.flatMap(i => [...i!]))) : cmdIds(c, can)
          const writable = apiInstances.get(c)?.writes, grants = writeGrants.filter(i => i.tool === adapter.name && i.commands?.includes(can)), reads: string[] = [], writes: string[] = []
          for (const i of usable) { if (!ids || ids.has(i.id)) (writable?.has(i.id) ?? grants.some(g => !g.instances || g.instances.includes(i.id)) ? writes : reads).push(i.name) }
          if (reads.length || !writes.length) add(c, reads); if (writes.length) add(c, writes, true)
        }
        return [...groups.values()]
      }) } }, accessExpiresAt: expiry.expires_at, sessionExpiresAt: expiry.session_expires_at }
  })

  app.post('/v1/auth/login', async request => {
    const input = parseInput(loginSchema, request.body); let identity: Awaited<ReturnType<LocalAuthProvider['signIn']>>
    try { identity = await authAttempts.signIn(input.username, input.password, { requestId: request.id, clientAddress: request.ip }) }
    catch (e) { if (e instanceof ArtiumError && e.code === 'SIGN_IN_FAILED') audit.record({ event: 'sign-in', userId: null, tool: null, outcome: 'SIGN_IN_FAILED', requestId: request.id, clientAddress: request.ip }); throw e }
    return audit.change({ event: 'sign-in', userId: identity.userId, tool: null, outcome: 'success', authenticationMethod: localAuthenticationMethod(db, identity.userId), requestId: request.id, clientAddress: request.ip }, () => issueLoginTokens(db, identity.userId)).value
  })
  app.post('/v1/auth/delegated', async (request, reply) => {
    let row: { id: string, creator_id: string } | undefined
    try {
      delegatedAttempts.admitAddress(request.ip); const body = parseInput(delegatedExchangeSchema, request.body)
      row = stmt(db, 'SELECT id, creator_id FROM delegations WHERE token_hash = ?').get(hashToken(body.token)) as typeof row
      return reply.header('cache-control', 'no-store').send(audit.change({ event: 'token-exchange', userId: row?.creator_id ?? null, delegationId: row?.id ?? null, tool: null, requestId: request.id, clientAddress: request.ip, outcome: 'success' }, () => exchangeDelegation(db, body.token)).value)
    } catch (e) { audit.record({ event: 'token-exchange', userId: row?.creator_id ?? null, delegationId: row?.id ?? null, tool: null, requestId: request.id, clientAddress: request.ip, outcome: e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR' }); throw e }
  })
  const accountTokenUser = (req: import('fastify').FastifyRequest) => {
    if (req.headers.authorization || !req.cookies[browserCookie]) return verifiedAccessToken(db, req)
    const cur = browserShell.services.readBrowserSession(req); if (cur.must_change) throw new ArtiumError('PASSWORD_CHANGE_REQUIRED'); return cur.user_id
  }
  app.post('/v1/account/tokens', async (request, reply) => {
    const token = bearer(request.headers.authorization); let userId: string | null = null
    try {
      if (!request.headers.authorization && request.cookies[browserCookie]) {
        const cur = browserShell.services.readBrowserSession(request)
        if (cur.must_change) throw new ArtiumError('PASSWORD_CHANGE_REQUIRED')
        if (!recentBrowserAuth(cur)) throw new ArtiumError('REAUTH_REQUIRED')
        userId = cur.user_id
      } else { userId = authenticate(db, token); const ticket = request.headers['x-artium-reauth-ticket']; requireRecentAuth(db, token, typeof ticket === 'string' ? ticket : '') }
      const input = parseInput(createDelegationSchema, request.body), id = randomUUID(), creator = userId
      return reply.header('cache-control', 'no-store').send(audit.change({ event: 'token-create', userId, delegationId: id, tool: null, targetId: id, requestId: request.id, clientAddress: request.ip, outcome: 'success' }, () => createDelegation(db, creator, input, adapters, id)).value)
    } catch (e) { audit.record({ event: 'token-create', userId, tool: null, requestId: request.id, clientAddress: request.ip, outcome: e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR' }); throw e }
  })
  const namedScope = (row: unknown) => { const t = row as { scopeJson: string }; return { ...t, scopeJson: JSON.stringify(delegationScopeWithInstanceNames(db, t.scopeJson)) } }
  app.get('/v1/account/tokens', async req => ({ tokens: stmt(db, 'SELECT id, label, scope_json AS scopeJson, read_only AS readOnly, single_use AS singleUse, created_at AS createdAt, expires_at AS expiresAt, revoked_at AS revokedAt, consumed_at AS consumedAt FROM delegations WHERE creator_id = ? ORDER BY created_at DESC, id').all(accountTokenUser(req)).map(namedScope) }))
  app.post<{ Params: { id: string } }>('/v1/account/tokens/:id/revoke', async (req, reply) => { const u = accountTokenUser(req); audit.change({ event: 'token-revoke', userId: u, delegationId: req.params.id, tool: null, targetId: req.params.id, requestId: req.id, clientAddress: req.ip, outcome: 'success' }, () => revokeDelegation(db, req.params.id, u, false)); return reply.code(204).send() })
  app.post('/v1/auth/reauth', async (req, reply) => {
    if (!req.headers.authorization && req.cookies[browserCookie]) { const until = await browser.reauthenticate(req); return reply.header('x-artium-reauth-until', until).header('x-artium-reauth-remaining-ms', Math.max(0, until - Date.now())).code(204).send() }
    const token = bearer(req.headers.authorization), userId = authenticate(db, token), user = stmt(db, 'SELECT username, source FROM users WHERE id = ?').get(userId) as { username: string, source: string }
    if (user.source === 'sso') { reply.header('cache-control', 'no-store'); return device.reauthenticate(req, token, userId) }
    await authAttempts.signIn(user.username, parseInput(reauthSchema, req.body).password, { requestId: req.id, clientAddress: req.ip })
    return audit.change({ event: 'reauth', userId, tool: null, outcome: 'success', authenticationMethod: localAuthenticationMethod(db, userId), requestId: req.id, clientAddress: req.ip }, () => issueRecentAuthTicket(db, token)).value
  })
  app.post('/v1/auth/refresh', async req => refreshTokens(db, parseInput(refreshSchema, req.body).refreshToken, audit, { requestId: req.id, clientAddress: req.ip }))
  app.post('/v1/auth/logout', async (req, reply) => { logout(db, bearer(req.headers.authorization), audit, { requestId: req.id, clientAddress: req.ip }); return reply.code(204).send() })
  app.post('/v1/auth/password', async (req, reply) => {
    const token = bearer(req.headers.authorization), { user_id: userId } = verifyPasswordToken(db, token), input = parseInput(passwordChangeSchema, req.body)
    await localAuth.changePassword(userId, input.currentPassword, input.newPassword, audit, { requestId: req.id, clientAddress: req.ip }, Date.now(), token); return reply.code(204).send()
  })

  const authorizeAdmin = registerAdmin(browserShell, db, audit, authAttempts, { adapters, runner, store: options.credentialStore, health, credentialProfiles, sshHosts: options.sshHosts, keyVaults: options.keyVaults, environment }, options.providerCredentials, { ...(options.accessBackup ? { backup: options.accessBackup } : {}), ...(options.accessHoldLimitMs ? { holdLimitMs: options.accessHoldLimitMs } : {}) })
  registerAdminParityApi(browserShell, db, authorizeAdmin, credentialProfiles)
  registerAccessCheck(browserShell, authorizeAdmin, accessCheck)
  registerSecretIntake(browserShell, db, audit, authorizeAdmin, { credentialProfiles, providerCredentials: options.providerCredentials })
  app.patch('/v1/admin/token-settings', async req => {
    const userId = authorizeAdmin(req), input = parseInput(tokenSettingsPatchSchema, req.body)
    audit.change({ event: 'admin-change', action: 'token-settings', targetId: 'delegation-settings', userId, tool: null, requestId: req.id, clientAddress: req.ip, outcome: 'success' }, () => { stmt(db, 'UPDATE delegation_settings SET minting_enabled = ?, max_lifetime_ms = ?, sso_window_ms = coalesce(?, sso_window_ms) WHERE id = 1').run(Number(input.mintingEnabled), input.maxLifetimeMs, input.ssoWindowMs ?? null) })
    return { saved: true }
  })
  app.get('/v1/admin/tokens', async req => { authorizeAdmin(req); return { tokens: stmt(db, 'SELECT id, creator_id AS creatorId, label, scope_json AS scopeJson, read_only AS readOnly, single_use AS singleUse, created_at AS createdAt, expires_at AS expiresAt, revoked_at AS revokedAt, consumed_at AS consumedAt FROM delegations ORDER BY created_at DESC, id').all().map(namedScope) } })
  app.post<{ Params: { id: string } }>('/v1/admin/tokens/:id/revoke', async (req, reply) => { const u = authorizeAdmin(req); audit.change({ event: 'token-revoke', userId: u, delegationId: req.params.id, tool: null, targetId: req.params.id, requestId: req.id, clientAddress: req.ip, outcome: 'success' }, () => revokeDelegation(db, req.params.id, u, true)); return reply.code(204).send() })
  app.post('/v1/admin/tokens/revoke-all', async (req, reply) => {
    const u = authorizeAdmin(req), rows = stmt(db, 'SELECT id FROM delegations WHERE revoked_at IS NULL').all() as { id: string }[]
    if (rows.length) audit.change(rows.map(({ id }) => ({ event: 'token-revoke' as const, userId: u, delegationId: id, tool: null, targetId: id, requestId: req.id, clientAddress: req.ip, outcome: 'success' as const })), () => { for (const r of rows) revokeDelegation(db, r.id, u, true) })
    return reply.code(204).send()
  })

  if (options.sshHosts && options.sshExecution) registerSshExecutions(browserShell, { ...options.sshExecution, db, hosts: options.sshHosts, runner, audit, environment })
  registerOverviewPage(browserShell, db); registerUsersPage(browserShell, db, accessCheck); registerRolesPages(browserShell, db, adapters)
  registerAdminPages(browserShell, db, credentialProfiles, runner.trustedCertificates, adapters); registerAuditPage(browserShell, db, audit); registerTokenPage(browserShell, db)
  registerTransfers(app, db, audit, runner, resolver, adapters, options.artifactStore)
  app.addHook('onError', toolRunHooks.onError)
  app.addHook('preClose', async () => { await proxmox.close(); await runner.shutdown(); await health.stop(); protectedResults.clear() })
  return browserShell
}
export const createApp = (options: AppOptions) => createAppShell(options).app
