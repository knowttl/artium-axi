import { randomBytes, randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import cookie from '@fastify/cookie'
import csrf from '@fastify/csrf-protection'
import formbody from '@fastify/formbody'
import Fastify from 'fastify'
import type { FastifyError, FastifyInstance, FastifyPluginCallback, FastifyReply, FastifyRequest } from 'fastify'
import { ZodError } from 'zod'
import type Database from 'better-sqlite3'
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

const SHELL_BRAND: unique symbol = Symbol('ServerShell')
const BROWSER_SHELL_BRAND: unique symbol = Symbol('BrowserShell')
const browserCookieOptions = { path: '/', secure: true, httpOnly: true, sameSite: 'strict' } as const
const browserPages = ['/login', '/logout', '/password', '/reauth', '/device', '/admin', '/account', '/theme']

declare module 'fastify' {
  interface FastifyReply { styleNonce: string }
}

export interface ShellOptions {
  readonly db: Database.Database
  readonly audit: Audit
  readonly environment?: NodeJS.ProcessEnv
  readonly onRoute?: (method: string | string[], url: string) => void
}

export interface ShellServices {
  readonly db: Database.Database
  readonly audit: Audit
  readonly environment: NodeJS.ProcessEnv
  readonly proxies: readonly string[]
  readonly authAttempts: AuthAttempts
  readonly delegatedAttempts: AuthRateLimits
  readonly bearer: (authorization: string | undefined) => string
  readonly verifyPrincipal: typeof verifyPrincipal
  readonly authenticate: typeof verifyAccessToken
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
}

export interface RoutePlugin<TDeps = void, TShell extends MountedShell = MountedShell> {
  readonly name: string
  readonly prefixes: readonly string[]
  readonly register: (shell: TShell, deps: TDeps) => void
}

export interface BrowserSecurityOptions {
  readonly renderError?: (failure: ArtiumError, request: FastifyRequest, reply: FastifyReply) => unknown
}

export interface ServerShell {
  readonly app: FastifyInstance
  readonly services: ShellServices
  readonly mountedPlugins: ReadonlySet<string>
  readonly declaredPrefixes: readonly string[]
  readonly registeredHooks: Readonly<Record<string, readonly string[]>>
  readonly onCloseHooks: readonly ((...args: unknown[]) => unknown)[]
  mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, MountedShell>): void
  registerUpgradePrefix(prefix: string): void
  installBrowserSecurity(options?: BrowserSecurityOptions): BrowserServerShell
}

export interface BrowserServerShell extends BrowserShell {
  readonly mountedPlugins: ReadonlySet<string>
  readonly declaredPrefixes: readonly string[]
  readonly registeredHooks: Readonly<Record<string, readonly string[]>>
  readonly onCloseHooks: readonly ((...args: unknown[]) => unknown)[]
  mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, BrowserShell>): void
}

export function matchesRoutePrefix(url: string, prefix: string): boolean {
  if (prefix === '/') return url === '/'
  if (prefix.endsWith('/')) return url.startsWith(prefix)
  return url === prefix || url.startsWith(`${prefix}/`)
}

function assertPluginRoute(plugin: { name: string, prefixes: readonly string[] }, url: string) {
  if (!plugin.prefixes.some(prefix => matchesRoutePrefix(url, prefix))) {
    throw new Error(`Plugin "${plugin.name}" registered route "${url}" outside declared prefixes: ${plugin.prefixes.join(', ')}`)
  }
}

export function createServerShell(options: ShellOptions): ServerShell {
  const { db, audit, environment = process.env } = options
  checkAuthSettings(environment)
  const proxies = (environment.ARTIUM_AXI_TRUSTED_PROXIES ?? '').split(',').map(value => value.trim()).filter(Boolean)
  if (proxies.some(address => !isIP(address))) throw new Error('Trusted proxies must be explicit IP addresses')
  db.function('unicode_lower', { deterministic: true }, (value: string | null) => value === null ? null : value.toLowerCase())
  const authAttempts = new AuthAttempts(db, audit)
  const delegatedAttempts = new AuthRateLimits()
  audit.recoverInterrupted()
  const app = Fastify({
    bodyLimit: inputLimits.requestBytes,
    logger: false,
    genReqId: () => randomUUID(),
    requestIdHeader: false,
    trustProxy: address => proxies.includes(address),
  })
  const mountedPlugins = new Set<string>()
  const declaredPrefixes: string[] = []
  const upgradePrefixes: string[] = []
  const hooksByPhase: Record<string, string[]> = {}
  const onCloseHooks: ((...args: unknown[]) => unknown)[] = []
  let upgradeListenerInstalled = false
  let requestGuardInstalled = false
  let browserInstalled = false
  let browserIsBrowser: ((request: FastifyRequest) => boolean) | null = null
  let browserRenderError: BrowserSecurityOptions['renderError']

  const rawAddHook = app.addHook
  app.addHook = function patchedAddHook(this: FastifyInstance, name: string, fn: (...args: unknown[]) => unknown) {
    if (fn.name) (hooksByPhase[name] ??= []).push(fn.name)
    if (name === 'onClose') onCloseHooks.push(fn)
    return rawAddHook.call(this, name as Parameters<FastifyInstance['addHook']>[0], fn as Parameters<FastifyInstance['addHook']>[1])
  } as FastifyInstance['addHook']

  if (options.onRoute) {
    app.addHook('onRoute', route => {
      options.onRoute!(route.method, route.url)
    })
  }

  const bearer = (authorization: string | undefined) => /^Bearer ([^\s]+)$/.exec(authorization ?? '')?.[1] ?? ''
  const services: ShellServices = {
    db, audit, environment, proxies, authAttempts, delegatedAttempts,
    bearer, verifyPrincipal, authenticate: verifyAccessToken,
  }

  app.addHook('onRequest', async function delegationAccessAudit(request) {
    const token = bearer(request.headers.authorization)
    if (!token) return
    let outcome: 'success' | ErrorCode = 'success'
    try { verifyPrincipal(db, token) } catch (error) { outcome = error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR' }
    const delegation = db.prepare(`SELECT delegations.id, delegations.creator_id FROM tokens
      JOIN session_families ON session_families.id = tokens.family_id
      JOIN delegations ON delegations.id = session_families.delegation_id
      WHERE tokens.hash = ? AND tokens.type = 'access'`).get(hashToken(token)) as { id: string, creator_id: string } | undefined
    if (delegation) {
      audit.record({
        event: 'delegation-access', userId: delegation.creator_id, delegationId: delegation.id,
        tool: null, requestId: request.id, clientAddress: request.ip, outcome,
      })
    }
  })

  async function shellRequestGuard(request: FastifyRequest, reply: FastifyReply) {
    reply.header('x-artium-request-id', request.id)
    const path = request.url.split('?')[0]!
    const login = path === '/v1/auth/login' || path === '/v1/auth/delegated' || path === '/v1/auth/device' || path === '/v1/auth/device/poll'
    if (login) reply.header('X-Artium-Cli-Version', cliVersion)
    const version = request.headers['x-artium-cli-version']
    const isBrowserRequest = browserIsBrowser?.(request) ?? false
    if (path.startsWith('/v1/') && !login && version !== undefined &&
      !isBrowserRequest && (typeof version !== 'string' || !acceptsCliVersion(version))) {
      throw hasCliUpdateCommand(version)
        ? new ArtiumError('CLI_OUTDATED', undefined, cliOutdatedUpdateNext)
        : new ArtiumError('CLI_OUTDATED')
    }
    if (!proxies.includes(request.socket.remoteAddress ?? '') &&
      Object.keys(request.headers).some(name => name === 'forwarded' || name.startsWith('x-forwarded-'))) {
      throw new ArtiumError('PROXY_HEADERS_UNTRUSTED')
    }
  }

  function ensureRequestGuard() {
    if (requestGuardInstalled) return
    requestGuardInstalled = true
    app.addHook('onRequest', shellRequestGuard)
  }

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
      log('error', 'error', {
        requestId: request.id, code: failure.code, errorClass,
        route: request.routeOptions.url ?? '(unmatched)',
        ...(validationFields ? { validationFields } : {}),
        ...errorDiagnostic(error instanceof RunnerError && error.spawnError ? error.spawnError : error),
      })
    }
    if (browserIsBrowser?.(request) && browserRenderError) {
      return browserRenderError(failure, request, reply)
    }
    reply.code(errors[failure.code].status).send(errorResponse(failure, request.id))
  })

  app.setNotFoundHandler(() => { throw new ArtiumError('NOT_FOUND') })

  function registerUpgradePrefix(prefix: string) {
    if (!upgradePrefixes.includes(prefix)) upgradePrefixes.push(prefix)
    if (!upgradeListenerInstalled) {
      upgradeListenerInstalled = true
      app.server.on('upgrade', (request, socket) => {
        const path = request.url ?? ''
        if (upgradePrefixes.some(allowed => path.startsWith(allowed))) return
        socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
      })
    }
  }

  const routeShorthands = new Set<string | symbol>(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'all'])

  function scopedAppForPlugin(target: FastifyInstance, plugin: { name: string, prefixes: readonly string[] }, hasScopedOnRoute = false): FastifyInstance {
    const proxy: FastifyInstance = new Proxy(target, {
      get(obj, prop, receiver) {
        if (prop === 'register') {
          return (pluginFn: FastifyPluginCallback<Record<string, unknown>>, opts?: Record<string, unknown>) => {
            const wrapper = async (scoped: FastifyInstance, pluginOpts: Record<string, unknown>) => {
              scoped.addHook('onRoute', route => { assertPluginRoute(plugin, route.url) })
              const wrappedScoped = scopedAppForPlugin(scoped, plugin, true)
              if (pluginFn.length >= 3) {
                await new Promise<void>((resolvePromise, rejectPromise) => {
                  pluginFn(wrappedScoped, pluginOpts, err => err ? rejectPromise(err) : resolvePromise())
                })
              } else {
                await (pluginFn as unknown as (instance: FastifyInstance, o: Record<string, unknown>) => unknown)(wrappedScoped, pluginOpts)
              }
            }
            const result = opts === undefined ? obj.register(wrapper) : obj.register(wrapper, opts)
            return result === obj ? proxy : result
          }
        }
        if (prop === 'after') {
          return (...args: unknown[]) => {
            const wrappedArgs = typeof args[0] === 'function'
              ? [function wrappedAfter(this: unknown, ...cbArgs: unknown[]) {
                return (args[0] as (...a: unknown[]) => unknown).apply(this === obj ? proxy : this, cbArgs.map(arg => arg === obj ? proxy : arg))
              }, ...args.slice(1)]
              : args
            const result = (obj.after as unknown as (...a: unknown[]) => unknown).apply(obj, wrappedArgs)
            return result === obj ? proxy : result
          }
        }
        const value = Reflect.get(obj, prop, receiver)
        if (typeof value !== 'function') return value
        return function (this: unknown, ...args: unknown[]) {
          if (!hasScopedOnRoute) {
            if (prop === 'route') {
              const opts = args[0] as { url?: unknown } | undefined
              if (typeof opts?.url === 'string') assertPluginRoute(plugin, opts.url)
            } else if (routeShorthands.has(prop) && typeof args[0] === 'string') {
              assertPluginRoute(plugin, args[0])
            }
          }
          const result = (value as (...a: unknown[]) => unknown).apply(obj, args)
          return result === obj ? proxy : result
        }
      },
    })
    return proxy
  }

  function mountWithHandle<TDeps, TShell extends MountedShell>(
    buildHandle: (scopedApp: FastifyInstance) => TShell,
    plugin: RoutePlugin<TDeps, TShell>,
    deps: TDeps,
  ) {
    if (mountedPlugins.has(plugin.name)) {
      throw new Error(`Plugin "${plugin.name}" is already mounted`)
    }
    plugin.register(buildHandle(scopedAppForPlugin(app, plugin)), deps)
    mountedPlugins.add(plugin.name)
    for (const prefix of plugin.prefixes) declaredPrefixes.push(prefix)
  }

  const shell: ServerShell = {
    app,
    services,
    mountedPlugins,
    declaredPrefixes,
    registeredHooks: hooksByPhase,
    onCloseHooks,
    mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps?: TDeps) {
      ensureRequestGuard()
      mountWithHandle(scopedApp => ({ [SHELL_BRAND]: true as const, app: scopedApp, services, registerUpgradePrefix }), plugin, deps as TDeps)
    },
    registerUpgradePrefix,
    installBrowserSecurity(browserOptions: BrowserSecurityOptions = {}) {
      if (browserInstalled) throw new Error('Browser security is already installed')
      if (requestGuardInstalled) throw new Error('installBrowserSecurity() must be called before mounting plugins')
      browserInstalled = true
      browserRenderError = browserOptions.renderError
      const isBrowser = (request: FastifyRequest) => request.url.startsWith('/auth/sso/') || request.url.startsWith('/admin/') ||
        request.url.startsWith('/v1/account/') && !(/^\/v1\/account\/tokens(?:\/[^/]+\/revoke)?$/.test(request.url.split('?')[0]!) && request.headers.authorization) ||
        browserPages.includes(request.url.split('?')[0]!) ||
        Boolean(request.cookies?.[browserCookie] && !request.headers.authorization && request.url.startsWith('/v1/'))
      browserIsBrowser = isBrowser
      const readSession = (request: FastifyRequest) => readBrowserSession(db, request.cookies[browserCookie] ?? '')

      app.decorateReply('styleNonce', '')
      app.register(cookie)
      app.register(formbody)
      app.register(csrf, { cookieOpts: browserCookieOptions })
      app.addHook('onRequest', async function browserCspHeaders(request, reply) {
        if (isBrowser(request)) {
          reply.styleNonce = randomBytes(16).toString('base64')
          reply.header('cache-control', 'no-store')
          reply.header('content-security-policy', `default-src 'none'; script-src 'self'; style-src 'self' 'nonce-${reply.styleNonce}'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`)
        }
      })
      app.addHook('preValidation', function browserOriginCsrf(request, reply, done) {
        if (!isBrowser(request) || ['GET', 'HEAD'].includes(request.method)) return done()
        if (request.headers.origin !== `${request.protocol}://${request.host}`) return done(new ArtiumError('CSRF_INVALID'))
        if (request.url.split('?')[0] === '/theme') return done()
        if (request.cookies[browserCookie]) {
          try {
            if (readSession(request).csrf_token !== request.cookies._csrf) return done(new ArtiumError('CSRF_INVALID'))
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
      app.addHook('onResponse', async function browserLastSeen(request, reply) {
        if (!isBrowser(request) || !request.cookies[browserCookie] || reply.statusCode >= 400) return
        try {
          const current = readSession(request)
          db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(Date.now(), current.id)
        } catch (error) {
          if (!(error instanceof ArtiumError)) throw error
        }
      })
      ensureRequestGuard()

      const browserServices: BrowserShellServices = {
        ...services,
        authorizeAdmin: createAuthorizeAdmin(db, audit),
        isBrowser,
      }
      return {
        [SHELL_BRAND]: true as const,
        [BROWSER_SHELL_BRAND]: true as const,
        app,
        services: browserServices,
        mountedPlugins,
        declaredPrefixes,
        registeredHooks: hooksByPhase,
        onCloseHooks,
        mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps?: TDeps) {
          mountWithHandle(scopedApp => ({
            [SHELL_BRAND]: true as const,
            [BROWSER_SHELL_BRAND]: true as const,
            app: scopedApp,
            services: browserServices,
            registerUpgradePrefix,
          }), plugin, deps as TDeps)
        },
        registerUpgradePrefix,
      }
    },
  }

  return shell
}
