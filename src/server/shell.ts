import { randomBytes, randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import cookie from '@fastify/cookie'
import csrf from '@fastify/csrf-protection'
import formbody from '@fastify/formbody'
import Fastify from 'fastify'
import { ZodError } from 'zod'
import type Database from 'better-sqlite3'
import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import { certificateDetailsSchema, certificateInspectionSchema, inputLimits } from '../shared/api.js'
import { ArtiumError, cliOutdatedUpdateNext, errorResponse, errors, type ErrorCode } from '../shared/errors.js'
import { acceptsCliVersion, cliVersion, hasCliUpdateCommand } from '../shared/version.js'
import type { Audit } from './audit/audit.js'
import { AuthAttempts, AuthRateLimits } from './auth/attempts.js'
import { createAuthorizeAdmin, type AuthorizeAdmin } from './auth/authorize-admin.js'
import { browserCookie, readBrowserSession } from './auth/sessions.js'
import { checkAuthSettings } from './auth/settings.js'
import { hashToken, verifyAccessToken, verifyPrincipal } from './auth/tokens.js'
import { errorDiagnostic } from './error-diagnostic.js'
import { log } from './log.js'
import { RunnerError } from './runner/runner.js'

declare module 'fastify' {
  interface FastifyReply { styleNonce: string }
}

const SHELL_BRAND: unique symbol = Symbol('ServerShell')
const BROWSER_SHELL_BRAND: unique symbol = Symbol('BrowserShell')
const browserPages = ['/login', '/logout', '/password', '/reauth', '/device', '/admin', '/account', '/theme']
export const browserCookieOptions = { path: '/', secure: true, httpOnly: true, sameSite: 'strict' } as const

export type { AuthorizeAdmin }

export interface ShellServices {
  readonly db: Database.Database
  readonly audit: Audit
  readonly environment: NodeJS.ProcessEnv
  readonly proxies: readonly string[]
  readonly authAttempts: AuthAttempts
  readonly delegatedAttempts: AuthRateLimits
  bearer(authorization: string | undefined): string
  authenticate(token: string): string
  verifyPrincipal(token: string): ReturnType<typeof verifyPrincipal>
}

export interface BrowserShellServices extends ShellServices {
  readonly authorizeAdmin: AuthorizeAdmin
  readonly isBrowser: (request: FastifyRequest) => boolean
}

export interface MountedShell {
  readonly [SHELL_BRAND]: true
  readonly app: FastifyInstance
  readonly services: ShellServices
  registerUpgradePrefix(prefix: string): void
}

export interface BrowserShell extends MountedShell {
  readonly [BROWSER_SHELL_BRAND]: true
  readonly services: BrowserShellServices
  mount<TDeps = void>(plugin: RoutePlugin<TDeps, MountedShell> | RoutePlugin<TDeps, BrowserShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, MountedShell> | RoutePlugin<void, BrowserShell>): void
}

export interface RoutePlugin<TDeps = void, TShell extends MountedShell = MountedShell> {
  readonly name: string
  readonly prefixes: readonly string[]
  readonly register: (shell: TShell, deps: TDeps) => void
}

export interface BrowserSecurityOptions {
  handleError?: (failure: ArtiumError, request: FastifyRequest, reply: FastifyReply) => unknown
}

export interface ServerShellOptions {
  db: Database.Database
  audit: Audit
  environment?: NodeJS.ProcessEnv
  onRoute?: (method: string | string[], url: string) => void
  onMount?: (name: string, prefixes: readonly string[]) => void
}

export interface ServerShell {
  readonly app: FastifyInstance
  readonly services: ShellServices
  readonly mountedPlugins: ReadonlySet<string>
  readonly declaredPrefixes: readonly string[]
  mount<TDeps = void>(plugin: RoutePlugin<TDeps, MountedShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, MountedShell>): void
  registerUpgradePrefix(prefix: string): void
  installBrowserSecurity(options?: BrowserSecurityOptions): BrowserShell
}

export function matchesRoutePrefix(url: string, prefix: string): boolean {
  if (url === prefix) return true
  if (prefix === '/') return false
  return prefix.endsWith('/') ? url.startsWith(prefix) : url.startsWith(`${prefix}/`)
}

export function createServerShell(options: ServerShellOptions): ServerShell {
  const { db, audit, environment = process.env } = options
  checkAuthSettings(environment)
  const proxies = (environment.ARTIUM_AXI_TRUSTED_PROXIES ?? '').split(',').map(value => value.trim()).filter(Boolean)
  if (proxies.some(address => !isIP(address))) throw new Error('Trusted proxies must be explicit IP addresses')
  db.function('unicode_lower', { deterministic: true }, (value: string | null) => value === null ? null : value.toLowerCase())
  const authAttempts = new AuthAttempts(db, audit)
  const delegatedAttempts = new AuthRateLimits()
  audit.recoverInterrupted()
  const app = Fastify({ bodyLimit: inputLimits.requestBytes, logger: false,
    genReqId: () => randomUUID(), requestIdHeader: false, trustProxy: address => proxies.includes(address) })
  const bearer = (authorization: string | undefined) => /^Bearer ([^\s]+)$/.exec(authorization ?? '')?.[1] ?? ''
  const services: ShellServices = {
    db, audit, environment, proxies, authAttempts, delegatedAttempts, bearer,
    authenticate: token => verifyAccessToken(db, token),
    verifyPrincipal: token => verifyPrincipal(db, token),
  }
  const mountedPlugins = new Set<string>()
  const declaredPrefixes: string[] = []
  const upgradePrefixes: string[] = []
  let upgradeListenerAttached = false
  let activePlugin: { name: string, prefixes: readonly string[] } | undefined
  let browserSecurity: {
    readonly isBrowser: (request: FastifyRequest) => boolean
    readonly onRequest: (request: FastifyRequest, reply: FastifyReply) => Promise<void>
    readonly handleError?: (failure: ArtiumError, request: FastifyRequest, reply: FastifyReply) => unknown
  } | undefined

  const assertRoutePrefix = (plugin: { name: string, prefixes: readonly string[] }, url: string) => {
    if (!plugin.prefixes.some(prefix => matchesRoutePrefix(url, prefix))) {
      throw new Error(`Plugin "${plugin.name}" registered route "${url}" outside declared prefixes: ${plugin.prefixes.join(', ')}`)
    }
  }

  app.addHook('onRoute', route => {
    if (activePlugin) assertRoutePrefix(activePlugin, route.url)
    options.onRoute?.(route.method, route.url)
  })
  app.addHook('onRequest', async request => {
    const token = bearer(request.headers.authorization)
    if (!token) return
    let outcome: 'success' | ErrorCode = 'success'
    try { verifyPrincipal(db, token) } catch (error) { outcome = error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR' }
    const delegation = db.prepare(`SELECT delegations.id, delegations.creator_id FROM tokens
      JOIN session_families ON session_families.id = tokens.family_id
      JOIN delegations ON delegations.id = session_families.delegation_id
      WHERE tokens.hash = ? AND tokens.type = 'access'`).get(hashToken(token)) as { id: string, creator_id: string } | undefined
    if (delegation) audit.record({ event: 'delegation-access', userId: delegation.creator_id,
      delegationId: delegation.id, tool: null, requestId: request.id, clientAddress: request.ip, outcome })
  })
  app.addHook('onRequest', async (request, reply) => { await browserSecurity?.onRequest(request, reply) })
  app.addHook('onRequest', async (request, reply) => {
    reply.header('x-artium-request-id', request.id)
    const path = request.url.split('?')[0]
    const login = path === '/v1/auth/login' || path === '/v1/auth/delegated' || path === '/v1/auth/device' || path === '/v1/auth/device/poll'
    if (login) reply.header('X-Artium-Cli-Version', cliVersion)
    const version = request.headers['x-artium-cli-version']
    if (path.startsWith('/v1/') && !login && version !== undefined &&
      !(browserSecurity?.isBrowser(request) ?? false) && (typeof version !== 'string' || !acceptsCliVersion(version))) {
      throw hasCliUpdateCommand(version)
        ? new ArtiumError('CLI_OUTDATED', undefined, cliOutdatedUpdateNext)
        : new ArtiumError('CLI_OUTDATED')
    }
    if (!proxies.includes(request.socket.remoteAddress ?? '') &&
      Object.keys(request.headers).some(name => name === 'forwarded' || name.startsWith('x-forwarded-'))) {
      throw new ArtiumError('PROXY_HEADERS_UNTRUSTED')
    }
  })
  app.setErrorHandler<FastifyError>((error, request, reply) => {
    const failure = error instanceof ArtiumError ? error
      : error.code?.startsWith('FST_CSRF_') ? new ArtiumError('CSRF_INVALID')
      : new ArtiumError(error.statusCode && error.statusCode >= 400 && error.statusCode < 500 ? 'INVALID_INPUT' : 'INTERNAL_ERROR')
    if (failure.code === 'INTERNAL_ERROR' || failure.code === 'SPAWN_FAILED') {
      const errorClass = error instanceof ZodError ? 'ZodError' : error instanceof ArtiumError ? 'ArtiumError'
        : [TypeError, RangeError, SyntaxError, ReferenceError, URIError, EvalError, AggregateError]
          .find(type => error instanceof type)?.name ?? 'Error'
      const fields = new Set([...Object.keys(certificateDetailsSchema.shape), ...Object.keys(certificateInspectionSchema.shape)])
      const validationFields = error instanceof ZodError
        ? [...new Set(error.issues.flatMap(issue => {
          const field = issue.path.at(-1)
          return typeof field === 'string' && fields.has(field) ? [field] : []
        }))] : undefined
      log('error', 'error', { requestId: request.id, code: failure.code, errorClass,
        route: request.routeOptions.url ?? '(unmatched)', ...(validationFields ? { validationFields } : {}),
        ...errorDiagnostic(error instanceof RunnerError && error.spawnError ? error.spawnError : error) })
    }
    if (browserSecurity?.handleError && browserSecurity.isBrowser(request)) {
      return browserSecurity.handleError(failure, request, reply)
    }
    reply.code(errors[failure.code].status).send(errorResponse(failure, request.id))
  })
  app.setNotFoundHandler(() => { throw new ArtiumError('NOT_FOUND') })

  const registerUpgradePrefix = (prefix: string) => {
    if (!upgradePrefixes.includes(prefix)) upgradePrefixes.push(prefix)
    if (!upgradeListenerAttached) {
      upgradeListenerAttached = true
      app.server.on('upgrade', (request, socket) => {
        const path = request.url ?? ''
        if (upgradePrefixes.some(allowed => path.startsWith(allowed))) return
        socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
      })
    }
  }

  function scopedAppFor(plugin: { name: string, prefixes: readonly string[] }): FastifyInstance {
    return new Proxy(app, {
      get(target, property, receiver) {
        if (property === 'register') {
          return (child: unknown, childOptions?: unknown) => {
            return target.register(async instance => {
              instance.addHook('onRoute', route => assertRoutePrefix(plugin, route.url))
              const register = instance.register as (nested: unknown, opts?: unknown) => FastifyInstance
              await register.call(instance, child, childOptions)
            })
          }
        }
        const value = Reflect.get(target, property, receiver)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
  }

  function mountPlugin<TDeps, TShell extends MountedShell>(
    createHandle: (scopedApp: FastifyInstance) => TShell,
    plugin: RoutePlugin<TDeps, TShell>,
    deps: TDeps,
  ): void {
    if (mountedPlugins.has(plugin.name)) throw new Error(`Plugin "${plugin.name}" is already mounted`)
    if (plugin.prefixes.length === 0) throw new Error(`Plugin "${plugin.name}" must declare at least one prefix`)
    const owner = { name: plugin.name, prefixes: plugin.prefixes }
    activePlugin = owner
    try { plugin.register(createHandle(scopedAppFor(owner)), deps) } finally { activePlugin = undefined }
    mountedPlugins.add(plugin.name)
    declaredPrefixes.push(...plugin.prefixes)
    options.onMount?.(plugin.name, plugin.prefixes)
  }

  const createMountedHandle = (scopedApp: FastifyInstance): MountedShell => ({
    [SHELL_BRAND]: true,
    app: scopedApp,
    services,
    registerUpgradePrefix,
  })

  function mount<TDeps = void>(plugin: RoutePlugin<TDeps, MountedShell>, deps?: TDeps): void {
    mountPlugin(createMountedHandle, plugin, deps as TDeps)
  }

  function installBrowserSecurity(browserOptions: BrowserSecurityOptions = {}): BrowserShell {
    if (browserSecurity) throw new Error('Browser security is already installed')
    app.decorateReply('styleNonce', '')
    app.register(cookie)
    app.register(formbody)
    app.register(csrf, { cookieOpts: browserCookieOptions })
    const session = (request: FastifyRequest) => readBrowserSession(db, request.cookies[browserCookie] ?? '')
    const isBrowser = (request: FastifyRequest) => request.url.startsWith('/auth/sso/') || request.url.startsWith('/admin/') ||
      request.url.startsWith('/v1/account/') && !(/^\/v1\/account\/tokens(?:\/[^/]+\/revoke)?$/.test(request.url.split('?')[0]!) && request.headers.authorization) || browserPages.includes(request.url.split('?')[0]!) ||
      Boolean(request.cookies?.[browserCookie] && !request.headers.authorization && request.url.startsWith('/v1/'))
    const onRequest = async (request: FastifyRequest, reply: FastifyReply) => {
      if (isBrowser(request)) {
        reply.styleNonce = randomBytes(16).toString('base64')
        reply.header('cache-control', 'no-store')
        reply.header('content-security-policy', `default-src 'none'; script-src 'self'; style-src 'self' 'nonce-${reply.styleNonce}'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`)
      }
    }
    app.addHook('preValidation', (request, reply, done) => {
      if (!isBrowser(request) || ['GET', 'HEAD'].includes(request.method)) return done()
      if (request.headers.origin !== `${request.protocol}://${request.host}`) return done(new ArtiumError('CSRF_INVALID'))
      if (request.url.split('?')[0] === '/theme') return done()
      if (request.cookies[browserCookie]) {
        try {
          if (session(request).csrf_token !== request.cookies._csrf) return done(new ArtiumError('CSRF_INVALID'))
        } catch (error) { return done(error as Error) }
      }
      app.csrfProtection(request, reply, () => {
        if (request.body && typeof request.body === 'object') {
          const { _csrf: _token, ...input } = request.body as Record<string, unknown>
          request.body = input
        }
        done()
      })
    })
    app.addHook('onResponse', async (request, reply) => {
      if (!isBrowser(request) || !request.cookies[browserCookie] || reply.statusCode >= 400) return
      try {
        const current = session(request)
        db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(Date.now(), current.id)
      } catch (error) {
        if (!(error instanceof ArtiumError)) throw error
      }
    })
    browserSecurity = { isBrowser, onRequest, handleError: browserOptions.handleError }
    const browserServices: BrowserShellServices = {
      ...services,
      authorizeAdmin: createAuthorizeAdmin(db, audit),
      isBrowser,
    }
    const createBrowserHandle = (scopedApp: FastifyInstance): BrowserShell => ({
      [SHELL_BRAND]: true,
      [BROWSER_SHELL_BRAND]: true,
      app: scopedApp,
      services: browserServices,
      registerUpgradePrefix,
      mount<TDeps = void>(plugin: RoutePlugin<TDeps, MountedShell> | RoutePlugin<TDeps, BrowserShell>, deps?: TDeps) {
        mountPlugin(createBrowserHandle, plugin as RoutePlugin<TDeps, BrowserShell>, deps as TDeps)
      },
    })
    return createBrowserHandle(app)
  }

  return { app, services, mountedPlugins, declaredPrefixes, mount, registerUpgradePrefix, installBrowserSecurity }
}
