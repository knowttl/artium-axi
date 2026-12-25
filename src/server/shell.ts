import { randomBytes, randomUUID } from 'node:crypto'
import type { EventEmitter } from 'node:events'
import { mkdir, readdir, rm } from 'node:fs/promises'
import { isIP } from 'node:net'
import { join } from 'node:path'
import cookie from '@fastify/cookie'
import csrf from '@fastify/csrf-protection'
import formbody from '@fastify/formbody'
import type Database from 'better-sqlite3'
import Fastify, { type FastifyError, type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify'
import { ZodError } from 'zod'
import { certificateDetailsSchema, certificateInspectionSchema, inputLimits } from '../shared/api.js'
import { ArtiumError, cliOutdatedUpdateNext, errorResponse, errors, type ErrorCode } from '../shared/errors.js'
import { acceptsCliVersion, cliVersion, hasCliUpdateCommand } from '../shared/version.js'
import { needsReviewPendingSql, restoreReviewOpenSql } from './access-migration/needs-review.js'
import type { Audit } from './audit/audit.js'
import { AuthAttempts, AuthRateLimits } from './auth/attempts.js'
import { createAuthorizeAdmin, type AuthorizeAdmin } from './auth/authorize-admin.js'
import { browserCookie, recentBrowserAuth, type BrowserSession } from './auth/sessions.js'
import { checkAuthSettings } from './auth/settings.js'
import { hashToken, verifyAccessToken, verifyPrincipal } from './auth/tokens.js'
import { browserDefaults } from './config.js'
import { errorDiagnostic } from './error-diagnostic.js'
import { log } from './log.js'
import { RunnerError } from './runner/runner.js'
import { stmt } from './store/db.js'
import { refuseDuringRestoreReview } from './store/restore-gate.js'

export { stmt }
const SHELL_BRAND: unique symbol = Symbol('ServerShell'), BROWSER_SHELL_BRAND: unique symbol = Symbol('BrowserShell'), BROWSER_SESSION_PROOF_BRAND: unique symbol = Symbol('BrowserSessionProof')
const verifiedSessionProofs = new WeakMap<BrowserSessionProof, { readonly db: Database.Database, readonly token: string, readonly mutation: boolean }>()
const browserCookieOptions = { path: '/', secure: true, httpOnly: true, sameSite: 'strict' } as const
const browserPages = ['/login', '/logout', '/password', '/reauth', '/device', '/admin', '/account', '/theme']

export const bearerToken = (authorization: string | undefined): string => /^Bearer ([^\s]+)$/.exec(authorization ?? '')?.[1] ?? ''
export type RequestPrincipal = ReturnType<typeof verifyPrincipal>
const requestPrincipals = new WeakMap<object, { readonly db: Database.Database, readonly token: string, readonly principal?: RequestPrincipal, readonly error?: unknown }>()

export function verifiedPrincipal(db: Database.Database, request: Pick<FastifyRequest, 'headers'>, token = bearerToken(request.headers.authorization)): RequestPrincipal {
  const cached = requestPrincipals.get(request)
  if (cached && cached.db === db && cached.token === token) { if ('error' in cached) throw cached.error; return cached.principal! }
  try { const principal = verifyPrincipal(db, token); requestPrincipals.set(request, { db, token, principal }); return principal }
  catch (error) { requestPrincipals.set(request, { db, token, error }); throw error }
}
export function verifiedAccessToken(db: Database.Database, request: Pick<FastifyRequest, 'headers'>): string {
  const p = verifiedPrincipal(db, request); if (p.delegation) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); return p.userId
}

export interface ReconcileEntry { readonly hasActive: () => boolean; readonly reconcile: () => Promise<void> | void; readonly skipOnSend?: (request: FastifyRequest) => boolean }
export interface ReconcileHandle { touch(): void; unregister(): void }
class ReconcileBus {
  private readonly entries = new Set<ReconcileEntry>(); private timer?: NodeJS.Timeout; private closed = false
  constructor(app: PluginApp) {
    app.addHook('onSend', async (req, reply, payload) => {
      const active = this.active(); if (!active.length) return payload; this.arm()
      if (req.url.startsWith('/health/') || req.url.startsWith('/cli/')) return payload
      const path = req.url.split('?')[0]!
      if ((req.method === 'GET' || req.method === 'HEAD') && reply.statusCode < 400 && ['/v1/tools', '/v1/skills', '/v1/me'].includes(path)) return payload
      const toRun = active.filter(e => !e.skipOnSend?.(req)); if (toRun.length) await Promise.all(toRun.map(e => e.reconcile()))
      return payload
    })
    app.addHook('preClose', async () => { this.closed = true; this.stop() })
  }
  private active = () => [...this.entries].filter(e => e.hasActive())
  private stop = () => { if (this.timer) { clearInterval(this.timer); this.timer = undefined } }
  arm() { if (!this.closed && !this.timer && this.active().length) this.timer = setInterval(() => { void this.tick() }, 1000).unref() }
  private async tick() {
    const active = this.active(); if (!active.length) return this.stop()
    await Promise.all(active.map(e => Promise.resolve().then(() => e.reconcile()).catch(() => {})))
    if (!this.active().length) this.stop()
  }
  register(entry: ReconcileEntry): ReconcileHandle { this.entries.add(entry); return { touch: () => this.arm(), unregister: () => { this.entries.delete(entry); if (!this.active().length) this.stop() } } }
}
const reconcileBuses = new WeakMap<object, ReconcileBus>(), rootApps = new WeakMap<object, PluginApp>()
export function registerReconciler(app: PluginApp, entry: ReconcileEntry): ReconcileHandle {
  let bus = reconcileBuses.get(app.server); if (!bus) reconcileBuses.set(app.server, bus = new ReconcileBus(rootApps.get(app.server) ?? app)); return bus.register(entry)
}
export function parseInput<T>(schema: { safeParse(v: unknown): { success: true, data: T } | { success: false } }, value: unknown): T {
  const r = schema.safeParse(value); if (!r.success) throw new ArtiumError('INVALID_INPUT'); return r.data
}
export function initScratchDir(app: PluginApp, root: string, prefix?: string): Promise<string> {
  const ready = (async () => { await mkdir(root, { recursive: true, mode: 0o700 }); for (const n of await readdir(root)) if (!prefix || n.startsWith(prefix)) await rm(join(root, n), { recursive: true, force: true }); return root })()
  app.addHook('onReady', async () => { await ready }); return ready
}
export const waitEvent = (emitter: EventEmitter, event: string, ms: number): Promise<void> => new Promise(res => {
  const done = () => { clearTimeout(t); emitter.removeListener(event, done); res() }, t = setTimeout(done, ms); emitter.once(event, done)
})

declare module 'fastify' { interface FastifyReply { styleNonce: string } }
export interface ShellOptions { readonly db: Database.Database; readonly audit: Audit; readonly environment?: NodeJS.ProcessEnv; readonly onRoute?: (method: string | string[], url: string) => void; readonly allowRootRoutes?: boolean }
export interface ShellServices { readonly db: Database.Database; readonly audit: Audit; readonly environment: NodeJS.ProcessEnv; readonly proxies: readonly string[]; readonly authAttempts: AuthAttempts; readonly delegatedAttempts: AuthRateLimits; readonly bearer: (authorization: string | undefined) => string; readonly verifyPrincipal: typeof verifyPrincipal; readonly authenticate: typeof verifyAccessToken }
export type PluginApp = Omit<FastifyInstance, 'setErrorHandler' | 'setNotFoundHandler' | 'listen' | 'close' | 'ready'>
export type ServerApp = Omit<FastifyInstance, 'setErrorHandler' | 'setNotFoundHandler'>
export interface BrowserSessionProof { readonly [BROWSER_SESSION_PROOF_BRAND]: true; readonly read: () => BrowserSession }
export interface BrowserShellServices extends ShellServices { readonly authorizeAdmin: AuthorizeAdmin; readonly isBrowser: (request: FastifyRequest) => boolean; readonly hasBrowserSession: (request: FastifyRequest) => boolean; readonly readBrowserSession: (request: FastifyRequest, now?: number) => BrowserSession; readonly requireBrowserAdmin: (request: FastifyRequest, mutation: boolean) => string; readonly captureBrowserSession: (request: FastifyRequest) => BrowserSessionProof }
export interface MountedShell { readonly [SHELL_BRAND]: true; readonly app: PluginApp; readonly services: ShellServices; registerUpgradePrefix(prefix: string): void }
export interface BrowserShell extends MountedShell { readonly [BROWSER_SHELL_BRAND]: true; readonly services: BrowserShellServices }
export interface RoutePlugin<TDeps = void, TShell extends MountedShell = MountedShell> { readonly name: string; readonly prefixes: readonly string[]; readonly register: (shell: TShell, deps: TDeps) => void | Promise<void> }
export interface BrowserSecurityOptions { readonly renderError?: (failure: ArtiumError, request: FastifyRequest, reply: FastifyReply) => unknown }
export interface ServerShell { readonly app: ServerApp; readonly services: ShellServices; readonly mountedPlugins: ReadonlySet<string>; readonly declaredPrefixes: readonly string[]; readonly onCloseHooks: readonly ((...args: unknown[]) => unknown)[]; mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps: TDeps): void; mount(plugin: RoutePlugin<void, MountedShell>): void; registerUpgradePrefix(prefix: string): void; installBrowserSecurity(options?: BrowserSecurityOptions): BrowserServerShell }
export interface BrowserServerShell extends BrowserShell, Pick<ServerShell, 'mountedPlugins' | 'declaredPrefixes' | 'onCloseHooks'> { readonly app: ServerApp; mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps: TDeps): void; mount(plugin: RoutePlugin<void, BrowserShell>): void }

function readBrowserSession(db: Database.Database, id: string, now = Date.now()): BrowserSession {
  const s = stmt(db, `SELECT sessions.*, users.username, users.display_name, users.administrator, users.break_glass, users.must_change, users.source, session_families.delegation_id, ${needsReviewPendingSql} AS needs_review_pending, ${restoreReviewOpenSql} AS restore_review_open FROM sessions JOIN users ON users.id = sessions.user_id JOIN session_families ON session_families.id = sessions.family_id WHERE sessions.id = ? AND sessions.revoked_at IS NULL AND session_families.revoked_at IS NULL AND users.disabled = 0 AND session_families.expires_at > ?`).get(hashToken(id), now) as (BrowserSession & { delegation_id: string | null }) | undefined
  if (!s) throw new ArtiumError('TOKEN_INVALID')
  if (s.expires_at <= now || s.last_seen_at + browserDefaults.idleMs <= now) throw new ArtiumError('TOKEN_EXPIRED')
  if (s.delegation_id !== null) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
  refuseDuringRestoreReview(db, s.user_id)
  return s
}
function requireBrowserAdmin(db: Database.Database, id: string, mutation: boolean): string {
  const s = readBrowserSession(db, id); if (s.must_change) throw new ArtiumError('PASSWORD_CHANGE_REQUIRED')
  if (!s.administrator) throw new ArtiumError('ADMIN_REQUIRED'); if (mutation && !recentBrowserAuth(s)) throw new ArtiumError('REAUTH_REQUIRED'); return s.user_id
}
export function readBrowserMutationProof(db: Database.Database, proof: BrowserSessionProof): BrowserSession {
  const e = verifiedSessionProofs.get(proof); if (!e || e.db !== db || !e.mutation) throw new ArtiumError('CSRF_INVALID'); return readBrowserSession(db, e.token)
}
export const matchesRoutePrefix = (url: string, prefix: string) => prefix === '/' ? url === '/' : prefix.endsWith('/') ? url.startsWith(prefix) : url === prefix || url.startsWith(`${prefix}/`)

export function createServerShell(options: ShellOptions): ServerShell {
  const { db, audit, environment = process.env } = options; checkAuthSettings(environment)
  const proxies = (environment.ARTIUM_AXI_TRUSTED_PROXIES ?? '').split(',').map(v => v.trim()).filter(Boolean)
  if (proxies.some(a => !isIP(a))) throw new Error('Trusted proxies must be explicit IP addresses')
  db.function('unicode_lower', { deterministic: true }, (v: string | null) => v === null ? null : v.toLowerCase())
  const authAttempts = new AuthAttempts(db, audit), delegatedAttempts = new AuthRateLimits(); audit.recoverInterrupted()
  const app = Fastify({ bodyLimit: inputLimits.requestBytes, logger: false, genReqId: () => randomUUID(), requestIdHeader: false, trustProxy: a => proxies.includes(a) })
  rootApps.set(app.server, app)
  const mountedPlugins = new Set<string>(), declaredPrefixes: string[] = [], upgradePrefixes: string[] = [], onCloseHooks: ((...args: unknown[]) => unknown)[] = [], unownedRoutes = new Set<{ method: string | string[], url: string }>()
  ;(app as unknown as Record<symbol, unknown>)[Symbol.for('artium.onCloseHooks')] = onCloseHooks
  let upgradeListenerInstalled = false, requestGuardInstalled = false, browserInstalled = false, browserIsBrowser: ((req: FastifyRequest) => boolean) | null = null, browserRenderError: BrowserSecurityOptions['renderError']
  const rawAddHook = app.addHook
  app.addHook = function patchedAddHook(this: FastifyInstance, name: string, fn: (...args: unknown[]) => unknown) {
    if (name === 'onClose') onCloseHooks.push(fn); return rawAddHook.call(this, name as Parameters<FastifyInstance['addHook']>[0], fn as Parameters<FastifyInstance['addHook']>[1])
  } as FastifyInstance['addHook']
  if (options.onRoute) app.addHook('onRoute', r => { options.onRoute!(r.method, r.url) })
  if (!options.allowRootRoutes) {
    app.addHook('onRoute', r => { unownedRoutes.add(r) })
    app.addHook('onReady', async () => { const f = unownedRoutes.values().next().value; if (f) throw new Error(`Route "${Array.isArray(f.method) ? f.method.join(',') : f.method} ${f.url}" was registered on the root app outside a plugin`) })
  }
  const services: ShellServices = { db, audit, environment, proxies, authAttempts, delegatedAttempts, bearer: bearerToken, verifyPrincipal, authenticate: verifyAccessToken }
  app.addHook('onRequest', async function delegationAccessAudit(req) {
    const token = bearerToken(req.headers.authorization); if (!token) return
    let outcome: 'success' | ErrorCode = 'success', delegation: { id: string, creator_id: string } | undefined
    try { const p = verifyPrincipal(db, token); requestPrincipals.set(req, { db, token, principal: p }); if (p.delegation) delegation = { id: p.delegation.id, creator_id: p.userId } }
    catch (error) {
      requestPrincipals.set(req, { db, token, error }); outcome = error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR'
      delegation = stmt(db, `SELECT delegations.id, delegations.creator_id FROM tokens JOIN session_families ON session_families.id = tokens.family_id JOIN delegations ON delegations.id = session_families.delegation_id WHERE tokens.hash = ? AND tokens.type = 'access'`).get(hashToken(token)) as typeof delegation
    }
    if (delegation) audit.record({ event: 'delegation-access', userId: delegation.creator_id, delegationId: delegation.id, tool: null, requestId: req.id, clientAddress: req.ip, outcome })
  })
  async function shellRequestGuard(req: FastifyRequest, reply: FastifyReply) {
    reply.header('x-artium-request-id', req.id)
    const path = req.url.split('?')[0]!, login = ['/v1/auth/login', '/v1/auth/delegated', '/v1/auth/device', '/v1/auth/device/poll'].includes(path)
    if (login) reply.header('X-Artium-Cli-Version', cliVersion)
    const ver = req.headers['x-artium-cli-version']
    if (path.startsWith('/v1/') && !login && ver !== undefined && !(browserIsBrowser?.(req) ?? false) && (typeof ver !== 'string' || !acceptsCliVersion(ver))) throw hasCliUpdateCommand(ver) ? new ArtiumError('CLI_OUTDATED', undefined, cliOutdatedUpdateNext) : new ArtiumError('CLI_OUTDATED')
    if (!proxies.includes(req.socket.remoteAddress ?? '') && Object.keys(req.headers).some(n => n === 'forwarded' || n.startsWith('x-forwarded-'))) throw new ArtiumError('PROXY_HEADERS_UNTRUSTED')
  }
  const ensureRequestGuard = () => { if (!requestGuardInstalled) { requestGuardInstalled = true; app.addHook('onRequest', shellRequestGuard) } }
  app.setErrorHandler<FastifyError>((error, req, reply) => {
    const failure = error instanceof ArtiumError ? error : error.code?.startsWith('FST_CSRF_') ? new ArtiumError('CSRF_INVALID') : new ArtiumError(error.statusCode && error.statusCode >= 400 && error.statusCode < 500 ? 'INVALID_INPUT' : 'INTERNAL_ERROR')
    if (failure.code === 'INTERNAL_ERROR' || failure.code === 'SPAWN_FAILED') {
      const errorClass = error instanceof ZodError ? 'ZodError' : error instanceof ArtiumError ? 'ArtiumError' : [TypeError, RangeError, SyntaxError, ReferenceError, URIError, EvalError, AggregateError].find(t => error instanceof t)?.name ?? 'Error'
      const fields = new Set([...Object.keys(certificateDetailsSchema.shape), ...Object.keys(certificateInspectionSchema.shape)])
      const validationFields = error instanceof ZodError ? [...new Set(error.issues.flatMap(i => typeof i.path.at(-1) === 'string' && fields.has(i.path.at(-1) as string) ? [i.path.at(-1) as string] : []))] : undefined
      log('error', 'error', { requestId: req.id, code: failure.code, errorClass, route: req.routeOptions.url ?? '(unmatched)', ...(validationFields ? { validationFields } : {}), ...errorDiagnostic(error instanceof RunnerError && error.spawnError ? error.spawnError : error) })
    }
    if (browserIsBrowser?.(req) && browserRenderError) return browserRenderError(failure, req, reply)
    reply.code(errors[failure.code].status).send(errorResponse(failure, req.id))
  })
  app.setNotFoundHandler(() => { throw new ArtiumError('NOT_FOUND', 'The endpoint does not exist.', 'Use a supported API endpoint and tool name.') })
  function registerUpgradePrefix(prefix: string) {
    if (!upgradePrefixes.includes(prefix)) upgradePrefixes.push(prefix)
    if (upgradeListenerInstalled) return; upgradeListenerInstalled = true
    app.server.on('upgrade', (req, sock) => { if (!upgradePrefixes.some(p => (req.url ?? '').startsWith(p))) sock.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n') })
  }
  function mountWithHandle<TDeps, TShell extends MountedShell>(build: (s: FastifyInstance) => TShell, plugin: RoutePlugin<TDeps, TShell>, deps: TDeps) {
    if (mountedPlugins.has(plugin.name)) throw new Error(`Plugin "${plugin.name}" is already mounted`)
    mountedPlugins.add(plugin.name); declaredPrefixes.push(...plugin.prefixes)
    app.register(async scoped => {
      let violation: Error | undefined
      scoped.addHook('onRoute', r => {
        unownedRoutes.delete(r)
        if (!plugin.prefixes.some(p => matchesRoutePrefix(r.url, p))) violation ??= new Error(`Plugin "${plugin.name}" registered route "${Array.isArray(r.method) ? r.method.join(',') : r.method} ${r.url}" outside declared prefixes: ${plugin.prefixes.join(', ')}`)
      })
      scoped.addHook('onReady', async () => { if (violation) throw violation }); await plugin.register(build(scoped), deps)
    })
  }
  return {
    app, services, mountedPlugins, declaredPrefixes, onCloseHooks, registerUpgradePrefix,
    mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps?: TDeps) { ensureRequestGuard(); mountWithHandle(s => ({ [SHELL_BRAND]: true as const, app: s, services, registerUpgradePrefix }), plugin, deps as TDeps) },
    installBrowserSecurity(browserOptions: BrowserSecurityOptions = {}) {
      if (browserInstalled) throw new Error('Browser security is already installed')
      if (requestGuardInstalled) throw new Error('installBrowserSecurity() must be called before mounting plugins')
      browserInstalled = true; browserRenderError = browserOptions.renderError
      const isBrowser = (req: FastifyRequest) => req.url.startsWith('/auth/sso/') || req.url.startsWith('/admin/') ||
        req.url.startsWith('/v1/account/') && !(/^\/v1\/account\/(?:tokens(?:\/[^/]+\/revoke)?|sessions(?:\/(?:revoke|[^/]+\/revoke))?)$/.test(req.url.split('?')[0]!) && req.headers.authorization) ||
        browserPages.includes(req.url.split('?')[0]!) || Boolean(req.cookies?.[browserCookie] && !req.headers.authorization && req.url.startsWith('/v1/'))
      browserIsBrowser = isBrowser
      const verifiedReqs = new WeakMap<FastifyRequest, string>(), verifiedMuts = new WeakMap<FastifyRequest, string>()
      const capturedToken = (req: FastifyRequest, mut = false) => (mut || !['GET', 'HEAD'].includes(req.method) ? verifiedMuts : verifiedReqs).get(req)
      const assertBrowser = (req: FastifyRequest, mut: boolean) => { const t = capturedToken(req, mut); if (t === undefined) throw new ArtiumError('CSRF_INVALID'); return t }
      app.decorateReply('styleNonce', ''); app.register(cookie); app.register(formbody); app.register(csrf, { cookieOpts: browserCookieOptions })
      app.addHook('onRequest', async function browserCspHeaders(req, reply) {
        if (!isBrowser(req)) return
        if (['GET', 'HEAD'].includes(req.method)) verifiedReqs.set(req, req.cookies?.[browserCookie] ?? '')
        reply.styleNonce = randomBytes(16).toString('base64')
        reply.header('cache-control', 'no-store').header('content-security-policy', `default-src 'none'; script-src 'self'; style-src 'self' 'nonce-${reply.styleNonce}'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`)
      })
      app.addHook('preValidation', function browserOriginCsrf(req, reply, done) {
        if (!isBrowser(req) || ['GET', 'HEAD'].includes(req.method)) return done()
        if (req.headers.origin !== `${req.protocol}://${req.host}`) return done(new ArtiumError('CSRF_INVALID'))
        if (req.url.split('?')[0] === '/theme') return done()
        const token = req.cookies?.[browserCookie] ?? ''
        if (token) { try { if (readBrowserSession(db, token).csrf_token !== req.cookies._csrf) return done(new ArtiumError('CSRF_INVALID')) } catch (e) { return done(e as Error) } }
        app.csrfProtection(req, reply, () => {
          if (req.body && typeof req.body === 'object') { const { _csrf: _t, ...input } = req.body as Record<string, unknown>; req.body = input }
          verifiedReqs.set(req, token); verifiedMuts.set(req, token); done()
        })
      })
      app.addHook('onResponse', async function browserLastSeen(req, reply) {
        const token = capturedToken(req); if (!token || reply.statusCode >= 400) return
        try { const now = Date.now(), s = readBrowserSession(db, token, now); if (now - s.last_seen_at >= 60_000) stmt(db, 'UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(now, s.id) }
        catch (e) { if (!(e instanceof ArtiumError)) throw e }
      })
      ensureRequestGuard()
      const browserServices = {
        ...services, isBrowser, hasBrowserSession: (req: FastifyRequest) => Boolean(capturedToken(req)),
        readBrowserSession: (req: FastifyRequest, now?: number) => readBrowserSession(db, assertBrowser(req, false), now),
        requireBrowserAdmin: (req: FastifyRequest, mut: boolean) => requireBrowserAdmin(db, assertBrowser(req, mut), mut),
        captureBrowserSession: (req: FastifyRequest): BrowserSessionProof => {
          const token = assertBrowser(req, false); readBrowserSession(db, token)
          const proof: BrowserSessionProof = Object.freeze({ [BROWSER_SESSION_PROOF_BRAND]: true as const, read: () => readBrowserSession(db, token) })
          verifiedSessionProofs.set(proof, { db, token, mutation: verifiedMuts.has(req) }); return proof
        },
      } as BrowserShellServices
      const browserShell: BrowserServerShell = {
        [SHELL_BRAND]: true as const, [BROWSER_SHELL_BRAND]: true as const, app, services: browserServices, mountedPlugins, declaredPrefixes, onCloseHooks, registerUpgradePrefix,
        mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps?: TDeps) { mountWithHandle(s => ({ [SHELL_BRAND]: true as const, [BROWSER_SHELL_BRAND]: true as const, app: s, services: browserServices, registerUpgradePrefix }), plugin, deps as TDeps) },
      }
      ;(browserServices as { authorizeAdmin: AuthorizeAdmin }).authorizeAdmin = createAuthorizeAdmin(browserShell)
      return browserShell
    },
  }
}
