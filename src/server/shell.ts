import { randomBytes, randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import cookie from '@fastify/cookie'
import csrf from '@fastify/csrf-protection'
import formbody from '@fastify/formbody'
import Fastify, { type ContextConfigDefault, type FastifyError, type FastifyInstance, type FastifyPluginOptions, type FastifyReply, type FastifyRequest, type FastifySchema, type FastifyTypeProviderDefault, type HookHandlerDoneFunction, type HTTPMethods, type RawReplyDefaultExpression, type RawRequestDefaultExpression, type RawServerDefault, type RegisterOptions, type RouteGenericInterface, type RouteHandlerMethod, type RouteShorthandOptions, type SafePromiseLike, type onErrorAsyncHookHandler, type onErrorHookHandler, type onListenAsyncHookHandler, type onListenHookHandler, type onReadyAsyncHookHandler, type onReadyHookHandler, type onRequestAbortAsyncHookHandler, type onRequestAbortHookHandler, type onRequestAsyncHookHandler, type onRequestHookHandler, type onResponseAsyncHookHandler, type onResponseHookHandler, type onSendAsyncHookHandler, type onSendHookHandler, type onTimeoutAsyncHookHandler, type onTimeoutHookHandler, type preCloseAsyncHookHandler, type preCloseHookHandler, type preHandlerAsyncHookHandler, type preHandlerHookHandler, type preParsingAsyncHookHandler, type preParsingHookHandler, type preSerializationAsyncHookHandler, type preSerializationHookHandler, type preValidationAsyncHookHandler, type preValidationHookHandler } from 'fastify'
import { ZodError } from 'zod'
import type Database from 'better-sqlite3'
import { certificateDetailsSchema, certificateInspectionSchema, inputLimits } from '../shared/api.js'
import { ArtiumError, cliOutdatedUpdateNext, errorResponse, errors, type ErrorCode } from '../shared/errors.js'
import { acceptsCliVersion, cliVersion, hasCliUpdateCommand } from '../shared/version.js'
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

const SHELL_BRAND: unique symbol = Symbol('ServerShell')
const BROWSER_SHELL_BRAND: unique symbol = Symbol('BrowserShell')
const BROWSER_SESSION_PROOF_BRAND: unique symbol = Symbol('BrowserSessionProof')
const verifiedSessionProofs = new WeakMap<BrowserSessionProof, { readonly db: Database.Database, readonly token: string, readonly mutation: boolean }>()
const browserCookieOptions = { path: '/', secure: true, httpOnly: true, sameSite: 'strict' } as const
const browserPages = ['/login', '/logout', '/password', '/reauth', '/device', '/admin', '/account', '/theme']

declare module 'fastify' { interface FastifyReply { styleNonce: string } }
export interface ShellOptions {
  readonly db: Database.Database; readonly audit: Audit; readonly environment?: NodeJS.ProcessEnv
  readonly onRoute?: (method: string | string[], url: string) => void; readonly allowRootRoutes?: boolean
}
export interface ShellServices {
  readonly db: Database.Database; readonly audit: Audit; readonly environment: NodeJS.ProcessEnv
  readonly proxies: readonly string[]; readonly authAttempts: AuthAttempts; readonly delegatedAttempts: AuthRateLimits
  readonly bearer: (authorization: string | undefined) => string
  readonly verifyPrincipal: typeof verifyPrincipal; readonly authenticate: typeof verifyAccessToken
}
type HookFn<T> = T extends (...args: infer A) => infer R ? (this: PluginApp, ...args: A) => R : never
type OnRegisterHook = (this: PluginApp, instance: PluginApp, opts: RegisterOptions & FastifyPluginOptions) => Promise<unknown> | void
interface PluginHookAsync {
  onRequest: HookFn<onRequestAsyncHookHandler>; preParsing: HookFn<preParsingAsyncHookHandler>; preValidation: HookFn<preValidationAsyncHookHandler>; preHandler: HookFn<preHandlerAsyncHookHandler>
  preSerialization: HookFn<preSerializationAsyncHookHandler>; onSend: HookFn<onSendAsyncHookHandler>; onResponse: HookFn<onResponseAsyncHookHandler>; onTimeout: HookFn<onTimeoutAsyncHookHandler>
  onRequestAbort: HookFn<onRequestAbortAsyncHookHandler>; onError: HookFn<onErrorAsyncHookHandler>; onRegister: OnRegisterHook; onReady: HookFn<onReadyAsyncHookHandler>
  onListen: HookFn<onListenAsyncHookHandler>; onClose: (this: PluginApp, instance: PluginApp) => Promise<unknown>; preClose: HookFn<preCloseAsyncHookHandler>
}
interface PluginHookSync {
  onRequest: HookFn<onRequestHookHandler>; preParsing: HookFn<preParsingHookHandler>; preValidation: HookFn<preValidationHookHandler>; preHandler: HookFn<preHandlerHookHandler>
  preSerialization: HookFn<preSerializationHookHandler>; onSend: HookFn<onSendHookHandler>; onResponse: HookFn<onResponseHookHandler>; onTimeout: HookFn<onTimeoutHookHandler>
  onRequestAbort: HookFn<onRequestAbortHookHandler>; onError: HookFn<onErrorHookHandler>; onRegister: OnRegisterHook; onReady: HookFn<onReadyHookHandler>
  onListen: HookFn<onListenHookHandler>; onClose: (this: PluginApp, instance: PluginApp, done: HookHandlerDoneFunction) => void; preClose: HookFn<preCloseHookHandler>
}
export type PluginHookName = keyof PluginHookAsync
export type PluginRouteHandler<RG extends RouteGenericInterface = RouteGenericInterface, CC = ContextConfigDefault, SC extends FastifySchema = FastifySchema> = (this: PluginApp, request: FastifyRequest<RG, RawServerDefault, RawRequestDefaultExpression, SC, FastifyTypeProviderDefault, CC>, reply: FastifyReply<RG, RawServerDefault, RawRequestDefaultExpression, RawReplyDefaultExpression, CC, SC>) => ReturnType<RouteHandlerMethod<RawServerDefault, RawRequestDefaultExpression, RawReplyDefaultExpression, RG, CC, SC>>
type RouteHookKey = 'onRequest' | 'preParsing' | 'preValidation' | 'preHandler' | 'preSerialization' | 'onSend' | 'onResponse' | 'onTimeout' | 'onError' | 'onRequestAbort'
type RouteHook<H> = H extends (...args: infer A) => infer R ? (this: PluginApp, ...args: A) => R : H
type PluginRouteHooks<O extends Partial<Record<RouteHookKey, unknown>>> = { [K in RouteHookKey]?: O[K] extends infer V ? V extends readonly (infer E)[] ? RouteHook<E>[] : RouteHook<V> : never }
export type PluginRouteOptions<RG extends RouteGenericInterface = RouteGenericInterface, CC = ContextConfigDefault, SC extends FastifySchema = FastifySchema> = Omit<RouteShorthandOptions<RawServerDefault, RawRequestDefaultExpression, RawReplyDefaultExpression, RG, CC, SC>, 'errorHandler' | RouteHookKey> & PluginRouteHooks<RouteShorthandOptions<RawServerDefault, RawRequestDefaultExpression, RawReplyDefaultExpression, RG, CC, SC>> & { readonly errorHandler?: never }
export interface PluginRouteShorthandMethod {
  <RG extends RouteGenericInterface = RouteGenericInterface, CC = ContextConfigDefault, const SC extends FastifySchema = FastifySchema>(path: string, opts: PluginRouteOptions<RG, CC, SC>, handler: PluginRouteHandler<RG, CC, SC>): PluginApp
  <RG extends RouteGenericInterface = RouteGenericInterface, CC = ContextConfigDefault, const SC extends FastifySchema = FastifySchema>(path: string, handler: PluginRouteHandler<RG, CC, SC>): PluginApp
  <RG extends RouteGenericInterface = RouteGenericInterface, CC = ContextConfigDefault, const SC extends FastifySchema = FastifySchema>(path: string, opts: PluginRouteOptions<RG, CC, SC> & { handler: PluginRouteHandler<RG, CC, SC> }): PluginApp
}
export type PluginRegisterAsync<O extends FastifyPluginOptions = FastifyPluginOptions> = (instance: PluginApp, opts: O) => Promise<void>
export type PluginRegisterCallback<O extends FastifyPluginOptions = FastifyPluginOptions> = (instance: PluginApp, opts: O, done: (err?: Error) => void) => void
export type PluginRegisterOptions<O> = (RegisterOptions & O) | ((instance: PluginApp) => RegisterOptions & O)
export interface PluginApp extends Pick<FastifyInstance, 'server' | 'pluginName' | 'prefix' | 'version' | 'log' | 'inject' | 'hasRoute' | 'findRoute' | 'addContentTypeParser' | 'hasContentTypeParser' | 'removeContentTypeParser' | 'removeAllContentTypeParsers' | 'getDecorator' | 'hasDecorator' | 'hasRequestDecorator' | 'hasReplyDecorator' | 'hasPlugin' | 'getSchema' | 'getSchemas' | 'printRoutes' | 'printPlugins' | 'initialConfig'> {
  get: PluginRouteShorthandMethod; post: PluginRouteShorthandMethod; put: PluginRouteShorthandMethod; patch: PluginRouteShorthandMethod; delete: PluginRouteShorthandMethod
  head: PluginRouteShorthandMethod; options: PluginRouteShorthandMethod; trace: PluginRouteShorthandMethod; query: PluginRouteShorthandMethod; all: PluginRouteShorthandMethod
  route<RG extends RouteGenericInterface = RouteGenericInterface, CC = ContextConfigDefault, const SC extends FastifySchema = FastifySchema>(opts: PluginRouteOptions<RG, CC, SC> & { method: HTTPMethods | HTTPMethods[]; url: string; handler: PluginRouteHandler<RG, CC, SC> }): PluginApp
  addHook<K extends PluginHookName, Fn extends PluginHookSync[K] | PluginHookAsync[K] = PluginHookSync[K]>(name: K, hook: Fn extends unknown ? Fn extends (...args: never[]) => Promise<unknown> ? PluginHookAsync[K] : PluginHookSync[K] : Fn): PluginApp
  register<O extends FastifyPluginOptions = FastifyPluginOptions>(plugin: PluginRegisterAsync<O>, opts?: PluginRegisterOptions<O>): PluginApp & SafePromiseLike<undefined>
  register<O extends FastifyPluginOptions = FastifyPluginOptions>(plugin: PluginRegisterCallback<O>, opts?: PluginRegisterOptions<O>): PluginApp & SafePromiseLike<undefined>
  register<O extends FastifyPluginOptions = FastifyPluginOptions>(plugin: Promise<{ default: PluginRegisterAsync<O> | PluginRegisterCallback<O> }>, opts?: PluginRegisterOptions<O>): PluginApp & SafePromiseLike<undefined>
  after(): PluginApp & SafePromiseLike<undefined>
  after(afterListener: (err: Error | null) => void): PluginApp
}

export interface BrowserSessionProof {
  readonly [BROWSER_SESSION_PROOF_BRAND]: true
  readonly read: () => BrowserSession
}
export interface BrowserShellServices extends ShellServices {
  readonly authorizeAdmin: AuthorizeAdmin
  readonly isBrowser: (request: FastifyRequest) => boolean
  readonly hasBrowserSession: (request: FastifyRequest) => boolean
  readonly readBrowserSession: (request: FastifyRequest, now?: number) => BrowserSession
  readonly requireBrowserAdmin: (request: FastifyRequest, mutation: boolean) => string
  readonly captureBrowserSession: (request: FastifyRequest) => BrowserSessionProof
}
export interface MountedShell { readonly [SHELL_BRAND]: true; readonly app: PluginApp; readonly services: ShellServices; registerUpgradePrefix(prefix: string): void }
export interface BrowserShell extends MountedShell { readonly [BROWSER_SHELL_BRAND]: true; readonly services: BrowserShellServices }
export interface RoutePlugin<TDeps = void, TShell extends MountedShell = MountedShell> {
  readonly name: string; readonly prefixes: readonly string[]; readonly register: (shell: TShell, deps: TDeps) => void | Promise<void>
}
export interface BrowserSecurityOptions { readonly renderError?: (failure: ArtiumError, request: FastifyRequest, reply: FastifyReply) => unknown }
export interface ServerApp extends PluginApp, Pick<FastifyInstance, 'listen' | 'close'> {
  ready(): ServerApp & SafePromiseLike<undefined>
  ready(readyListener: (err: Error | null) => void | Promise<void>): ServerApp
}
export interface ServerShell {
  readonly app: ServerApp; readonly services: ShellServices
  readonly mountedPlugins: ReadonlySet<string>; readonly declaredPrefixes: readonly string[]; readonly onCloseHooks: readonly ((...args: unknown[]) => unknown)[]
  mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, MountedShell>): void
  registerUpgradePrefix(prefix: string): void
  installBrowserSecurity(options?: BrowserSecurityOptions): BrowserServerShell
}
export interface BrowserServerShell extends BrowserShell, Pick<ServerShell, 'mountedPlugins' | 'declaredPrefixes' | 'onCloseHooks'> {
  readonly app: ServerApp
  mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, BrowserShell>): void
}

function readBrowserSession(db: Database.Database, id: string, now = Date.now()): BrowserSession {
  const session = db.prepare(`SELECT sessions.*, users.username, users.display_name, users.administrator, users.break_glass, users.must_change, users.source,
    session_families.delegation_id
    FROM sessions JOIN users ON users.id = sessions.user_id JOIN session_families ON session_families.id = sessions.family_id
    WHERE sessions.id = ? AND sessions.revoked_at IS NULL AND session_families.revoked_at IS NULL AND users.disabled = 0
      AND session_families.expires_at > ?`).get(hashToken(id), now) as (BrowserSession & { delegation_id: string | null }) | undefined
  if (!session) throw new ArtiumError('TOKEN_INVALID')
  if (session.expires_at <= now || session.last_seen_at + browserDefaults.idleMs <= now) throw new ArtiumError('TOKEN_EXPIRED')
  if (session.delegation_id !== null) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
  return session
}

function requireBrowserAdmin(db: Database.Database, id: string, mutation: boolean): string {
  const session = readBrowserSession(db, id)
  if (session.must_change) throw new ArtiumError('PASSWORD_CHANGE_REQUIRED')
  if (!session.administrator) throw new ArtiumError('ADMIN_REQUIRED')
  if (mutation && !recentBrowserAuth(session)) throw new ArtiumError('REAUTH_REQUIRED')
  return session.user_id
}

export function readBrowserMutationProof(db: Database.Database, proof: BrowserSessionProof): BrowserSession {
  const entry = verifiedSessionProofs.get(proof)
  if (!entry || entry.db !== db || !entry.mutation) throw new ArtiumError('CSRF_INVALID')
  return readBrowserSession(db, entry.token)
}

export function matchesRoutePrefix(url: string, prefix: string): boolean {
  return prefix === '/' ? url === '/' : prefix.endsWith('/') ? url.startsWith(prefix) : url === prefix || url.startsWith(`${prefix}/`)
}

function pluginRouteError(plugin: { name: string, prefixes: readonly string[] }, method: string | string[], url: string): Error | undefined {
  if (plugin.prefixes.some(prefix => matchesRoutePrefix(url, prefix))) return undefined
  return new Error(`Plugin "${plugin.name}" registered route "${Array.isArray(method) ? method.join(',') : method} ${url}" outside declared prefixes: ${plugin.prefixes.join(', ')}`)
}

export function createServerShell(options: ShellOptions): ServerShell {
  const { db, audit, environment = process.env } = options
  checkAuthSettings(environment)
  const proxies = (environment.ARTIUM_AXI_TRUSTED_PROXIES ?? '').split(',').map(v => v.trim()).filter(Boolean)
  if (proxies.some(address => !isIP(address))) throw new Error('Trusted proxies must be explicit IP addresses')
  db.function('unicode_lower', { deterministic: true }, (v: string | null) => v === null ? null : v.toLowerCase())
  const authAttempts = new AuthAttempts(db, audit), delegatedAttempts = new AuthRateLimits()
  audit.recoverInterrupted()
  const app = Fastify({ bodyLimit: inputLimits.requestBytes, logger: false, genReqId: () => randomUUID(), requestIdHeader: false, trustProxy: address => proxies.includes(address) })
  const mountedPlugins = new Set<string>(), declaredPrefixes: string[] = [], upgradePrefixes: string[] = []
  const onCloseHooks: ((...args: unknown[]) => unknown)[] = []; (app as unknown as Record<symbol, unknown>)[Symbol.for('artium.onCloseHooks')] = onCloseHooks
  const unownedRoutes = new Set<{ method: string | string[], url: string }>()
  let upgradeListenerInstalled = false, requestGuardInstalled = false, browserInstalled = false
  let browserIsBrowser: ((request: FastifyRequest) => boolean) | null = null
  let browserRenderError: BrowserSecurityOptions['renderError']

  const rawAddHook = app.addHook
  app.addHook = function patchedAddHook(this: FastifyInstance, name: string, fn: (...args: unknown[]) => unknown) {
    if (name === 'onClose') onCloseHooks.push(fn)
    return rawAddHook.call(this, name as Parameters<FastifyInstance['addHook']>[0], fn as Parameters<FastifyInstance['addHook']>[1])
  } as FastifyInstance['addHook']

  if (options.onRoute) app.addHook('onRoute', route => { options.onRoute!(route.method, route.url) })
  if (!options.allowRootRoutes) {
    app.addHook('onRoute', route => { unownedRoutes.add(route) })
    app.addHook('onReady', async () => {
      const first = unownedRoutes.values().next().value
      if (first) throw new Error(`Route "${Array.isArray(first.method) ? first.method.join(',') : first.method} ${first.url}" was registered on the root app outside a plugin`)
    })
  }
  const bearer = (authorization: string | undefined) => /^Bearer ([^\s]+)$/.exec(authorization ?? '')?.[1] ?? ''
  const services: ShellServices = { db, audit, environment, proxies, authAttempts, delegatedAttempts, bearer, verifyPrincipal, authenticate: verifyAccessToken }
  app.addHook('onRequest', async function delegationAccessAudit(request) {
    const token = bearer(request.headers.authorization)
    if (!token) return
    let outcome: 'success' | ErrorCode = 'success'
    try { verifyPrincipal(db, token) } catch (error) { outcome = error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR' }
    const delegation = db.prepare(`SELECT delegations.id, delegations.creator_id FROM tokens JOIN session_families ON session_families.id = tokens.family_id JOIN delegations ON delegations.id = session_families.delegation_id WHERE tokens.hash = ? AND tokens.type = 'access'`).get(hashToken(token)) as { id: string, creator_id: string } | undefined
    if (delegation) audit.record({ event: 'delegation-access', userId: delegation.creator_id, delegationId: delegation.id, tool: null, requestId: request.id, clientAddress: request.ip, outcome })
  })
  async function shellRequestGuard(request: FastifyRequest, reply: FastifyReply) {
    reply.header('x-artium-request-id', request.id)
    const path = request.url.split('?')[0]!, login = path === '/v1/auth/login' || path === '/v1/auth/delegated' || path === '/v1/auth/device' || path === '/v1/auth/device/poll'
    if (login) reply.header('X-Artium-Cli-Version', cliVersion)
    const version = request.headers['x-artium-cli-version']
    if (path.startsWith('/v1/') && !login && version !== undefined && !(browserIsBrowser?.(request) ?? false) && (typeof version !== 'string' || !acceptsCliVersion(version))) {
      throw hasCliUpdateCommand(version) ? new ArtiumError('CLI_OUTDATED', undefined, cliOutdatedUpdateNext) : new ArtiumError('CLI_OUTDATED')
    }
    if (!proxies.includes(request.socket.remoteAddress ?? '') && Object.keys(request.headers).some(name => name === 'forwarded' || name.startsWith('x-forwarded-'))) {
      throw new ArtiumError('PROXY_HEADERS_UNTRUSTED')
    }
  }
  const ensureRequestGuard = () => { if (!requestGuardInstalled) { requestGuardInstalled = true; app.addHook('onRequest', shellRequestGuard) } }

  app.setErrorHandler<FastifyError>((error, request, reply) => {
    const failure = error instanceof ArtiumError ? error
      : error.code?.startsWith('FST_CSRF_') ? new ArtiumError('CSRF_INVALID')
      : new ArtiumError(error.statusCode && error.statusCode >= 400 && error.statusCode < 500 ? 'INVALID_INPUT' : 'INTERNAL_ERROR')
    if (failure.code === 'INTERNAL_ERROR' || failure.code === 'SPAWN_FAILED') {
      const errorClass = error instanceof ZodError ? 'ZodError' : error instanceof ArtiumError ? 'ArtiumError'
        : [TypeError, RangeError, SyntaxError, ReferenceError, URIError, EvalError, AggregateError].find(t => error instanceof t)?.name ?? 'Error'
      const fields = new Set([...Object.keys(certificateDetailsSchema.shape), ...Object.keys(certificateInspectionSchema.shape)])
      const validationFields = error instanceof ZodError
        ? [...new Set(error.issues.flatMap(i => typeof i.path.at(-1) === 'string' && fields.has(i.path.at(-1) as string) ? [i.path.at(-1) as string] : []))] : undefined
      log('error', 'error', { requestId: request.id, code: failure.code, errorClass, route: request.routeOptions.url ?? '(unmatched)', ...(validationFields ? { validationFields } : {}), ...errorDiagnostic(error instanceof RunnerError && error.spawnError ? error.spawnError : error) })
    }
    if (browserIsBrowser?.(request) && browserRenderError) return browserRenderError(failure, request, reply)
    reply.code(errors[failure.code].status).send(errorResponse(failure, request.id))
  })

  app.setNotFoundHandler(() => { throw new ArtiumError('NOT_FOUND') })
  function registerUpgradePrefix(prefix: string) {
    if (!upgradePrefixes.includes(prefix)) upgradePrefixes.push(prefix)
    if (upgradeListenerInstalled) return
    upgradeListenerInstalled = true
    app.server.on('upgrade', (request, socket) => {
      if (!upgradePrefixes.some(allowed => (request.url ?? '').startsWith(allowed))) socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
    })
  }
  function mountWithHandle<TDeps, TShell extends MountedShell>(buildHandle: (scopedApp: FastifyInstance) => TShell, plugin: RoutePlugin<TDeps, TShell>, deps: TDeps) {
    if (mountedPlugins.has(plugin.name)) throw new Error(`Plugin "${plugin.name}" is already mounted`)
    mountedPlugins.add(plugin.name); declaredPrefixes.push(...plugin.prefixes)
    app.register(async scoped => {
      let violation: Error | undefined
      scoped.addHook('onRoute', route => { unownedRoutes.delete(route); violation ??= pluginRouteError(plugin, route.method, route.url) })
      scoped.addHook('onReady', async () => { if (violation) throw violation })
      await plugin.register(buildHandle(scoped), deps)
    })
  }
  return {
    app, services, mountedPlugins, declaredPrefixes, onCloseHooks,
    mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps?: TDeps) { ensureRequestGuard(); mountWithHandle(scopedApp => ({ [SHELL_BRAND]: true as const, app: scopedApp, services, registerUpgradePrefix }), plugin, deps as TDeps) },
    registerUpgradePrefix,
    installBrowserSecurity(browserOptions: BrowserSecurityOptions = {}) {
      if (browserInstalled) throw new Error('Browser security is already installed')
      if (requestGuardInstalled) throw new Error('installBrowserSecurity() must be called before mounting plugins')
      browserInstalled = true; browserRenderError = browserOptions.renderError
      const isBrowser = (request: FastifyRequest) => request.url.startsWith('/auth/sso/') || request.url.startsWith('/admin/') ||
        request.url.startsWith('/v1/account/') && !(/^\/v1\/account\/(?:tokens(?:\/[^/]+\/revoke)?|sessions(?:\/(?:revoke|[^/]+\/revoke))?)$/.test(request.url.split('?')[0]!) && request.headers.authorization) ||
        browserPages.includes(request.url.split('?')[0]!) ||
        Boolean(request.cookies?.[browserCookie] && !request.headers.authorization && request.url.startsWith('/v1/'))
      browserIsBrowser = isBrowser
      const verifiedBrowserRequests = new WeakMap<FastifyRequest, string>(), verifiedBrowserMutations = new WeakMap<FastifyRequest, string>()
      const capturedToken = (request: FastifyRequest, mutation = false) => (mutation || !['GET', 'HEAD'].includes(request.method) ? verifiedBrowserMutations : verifiedBrowserRequests).get(request)
      const assertBrowserRequest = (request: FastifyRequest, mutation: boolean): string => {
        const token = capturedToken(request, mutation)
        if (token === undefined) throw new ArtiumError('CSRF_INVALID')
        return token
      }
      app.decorateReply('styleNonce', ''); app.register(cookie); app.register(formbody); app.register(csrf, { cookieOpts: browserCookieOptions })
      app.addHook('onRequest', async function browserCspHeaders(request, reply) {
        if (!isBrowser(request)) return
        if (['GET', 'HEAD'].includes(request.method)) verifiedBrowserRequests.set(request, request.cookies?.[browserCookie] ?? '')
        reply.styleNonce = randomBytes(16).toString('base64')
        reply.header('cache-control', 'no-store').header('content-security-policy', `default-src 'none'; script-src 'self'; style-src 'self' 'nonce-${reply.styleNonce}'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`)
      })
      app.addHook('preValidation', function browserOriginCsrf(request, reply, done) {
        if (!isBrowser(request) || ['GET', 'HEAD'].includes(request.method)) return done()
        if (request.headers.origin !== `${request.protocol}://${request.host}`) return done(new ArtiumError('CSRF_INVALID'))
        if (request.url.split('?')[0] === '/theme') return done()
        const token = request.cookies?.[browserCookie] ?? ''
        if (token) { try { if (readBrowserSession(db, token).csrf_token !== request.cookies._csrf) return done(new ArtiumError('CSRF_INVALID')) } catch (error) { return done(error as Error) } }
        app.csrfProtection(request, reply, () => {
          if (request.body && typeof request.body === 'object') { const { _csrf: _token, ...input } = request.body as Record<string, unknown>; request.body = input }
          verifiedBrowserRequests.set(request, token); verifiedBrowserMutations.set(request, token); done()
        })
      })
      app.addHook('onResponse', async function browserLastSeen(request, reply) {
        const token = capturedToken(request)
        if (!token || reply.statusCode >= 400) return
        try { db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(Date.now(), readBrowserSession(db, token).id) } catch (error) { if (!(error instanceof ArtiumError)) throw error }
      })
      ensureRequestGuard()
      const browserServices = {
        ...services,
        isBrowser,
        hasBrowserSession: (request: FastifyRequest) => Boolean(capturedToken(request)),
        readBrowserSession: (request: FastifyRequest, now?: number) => readBrowserSession(db, assertBrowserRequest(request, false), now),
        requireBrowserAdmin: (request: FastifyRequest, mutation: boolean) => requireBrowserAdmin(db, assertBrowserRequest(request, mutation), mutation),
        captureBrowserSession: (request: FastifyRequest): BrowserSessionProof => {
          const token = assertBrowserRequest(request, false)
          readBrowserSession(db, token)
          const proof: BrowserSessionProof = Object.freeze({ [BROWSER_SESSION_PROOF_BRAND]: true as const, read: () => readBrowserSession(db, token) })
          verifiedSessionProofs.set(proof, { db, token, mutation: verifiedBrowserMutations.has(request) })
          return proof
        },
      } as BrowserShellServices
      const browserShell: BrowserServerShell = {
        [SHELL_BRAND]: true as const, [BROWSER_SHELL_BRAND]: true as const, app, services: browserServices, mountedPlugins, declaredPrefixes, onCloseHooks,
        mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps?: TDeps) { mountWithHandle(scopedApp => ({ [SHELL_BRAND]: true as const, [BROWSER_SHELL_BRAND]: true as const, app: scopedApp, services: browserServices, registerUpgradePrefix }), plugin, deps as TDeps) },
        registerUpgradePrefix,
      }
      ;(browserServices as { authorizeAdmin: AuthorizeAdmin }).authorizeAdmin = createAuthorizeAdmin(browserShell)
      return browserShell
    },
  }
}
