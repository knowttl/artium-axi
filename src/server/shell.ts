import { randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import Fastify from 'fastify'
import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import { ZodError } from 'zod'
import type Database from 'better-sqlite3'
import { certificateDetailsSchema, certificateInspectionSchema, inputLimits } from '../shared/api.js'
import { ArtiumError, cliOutdatedUpdateNext, errorResponse, errors, type ErrorCode } from '../shared/errors.js'
import { acceptsCliVersion, cliVersion, hasCliUpdateCommand } from '../shared/version.js'
import type { Audit } from './audit/audit.js'
import { AuthAttempts, AuthRateLimits } from './auth/attempts.js'
import { createAuthorizeAdmin, type AuthorizeAdmin } from './auth/authorize-admin.js'
import { checkAuthSettings } from './auth/settings.js'
import { hashToken, verifyAccessToken, verifyPrincipal } from './auth/tokens.js'
import { errorDiagnostic } from './error-diagnostic.js'
import { log } from './log.js'
import { RunnerError } from './runner/runner.js'

const SHELL_BRAND: unique symbol = Symbol('ServerShell')
const BROWSER_SHELL_BRAND: unique symbol = Symbol('BrowserShell')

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

export interface BrowserSecurityConfig {
  readonly isBrowser: (request: FastifyRequest) => boolean
  readonly renderError?: (failure: ArtiumError, request: FastifyRequest, reply: FastifyReply) => unknown
}

export interface ServerShell {
  readonly app: FastifyInstance
  readonly services: ShellServices
  readonly mountedPlugins: ReadonlySet<string>
  readonly declaredPrefixes: readonly string[]
  mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, MountedShell>): void
  registerUpgradePrefix(prefix: string): void
  installBrowserSecurity(setup: (app: FastifyInstance, services: ShellServices) => BrowserSecurityConfig): BrowserServerShell
}

export interface BrowserServerShell {
  readonly app: FastifyInstance
  readonly services: BrowserShellServices
  readonly mountedPlugins: ReadonlySet<string>
  readonly declaredPrefixes: readonly string[]
  mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps: TDeps): void
  mount(plugin: RoutePlugin<void, BrowserShell>): void
  registerUpgradePrefix(prefix: string): void
}

export function matchesRoutePrefix(url: string, prefix: string): boolean {
  if (prefix === '/') return url === '/'
  if (prefix.endsWith('/')) return url.startsWith(prefix)
  return url === prefix || url.startsWith(`${prefix}/`)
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
  let activePlugin: { name: string, prefixes: readonly string[] } | null = null
  let browserConfig: BrowserSecurityConfig | null = null
  let guardBeforeBrowser = true

  app.addHook('onRoute', route => {
    if (activePlugin && !activePlugin.prefixes.some(prefix => matchesRoutePrefix(route.url, prefix))) {
      throw new Error(`Plugin "${activePlugin.name}" registered route "${route.url}" outside declared prefixes: ${activePlugin.prefixes.join(', ')}`)
    }
    options.onRoute?.(route.method, route.url)
  })

  const bearer = (authorization: string | undefined) => /^Bearer ([^\s]+)$/.exec(authorization ?? '')?.[1] ?? ''
  const services: ShellServices = {
    db,
    audit,
    environment,
    proxies,
    authAttempts,
    delegatedAttempts,
    bearer,
    verifyPrincipal,
    authenticate: verifyAccessToken,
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
        event: 'delegation-access',
        userId: delegation.creator_id,
        delegationId: delegation.id,
        tool: null,
        requestId: request.id,
        clientAddress: request.ip,
        outcome,
      })
    }
  })

  async function requestGuard(request: FastifyRequest, reply: FastifyReply) {
    reply.header('x-artium-request-id', request.id)
    const path = request.url.split('?')[0]!
    const login = path === '/v1/auth/login' || path === '/v1/auth/delegated' || path === '/v1/auth/device' || path === '/v1/auth/device/poll'
    if (login) reply.header('X-Artium-Cli-Version', cliVersion)
    const version = request.headers['x-artium-cli-version']
    const isBrowserRequest = browserConfig?.isBrowser(request) ?? false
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

  app.addHook('onRequest', async function preBrowserRequestGuard(request, reply) {
    if (guardBeforeBrowser) await requestGuard(request, reply)
  })

  app.server.on('upgrade', (request, socket) => {
    const path = request.url ?? ''
    if (upgradePrefixes.some(prefix => path.startsWith(prefix))) return
    socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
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
      log('error', 'error', {
        requestId: request.id,
        code: failure.code,
        errorClass,
        route: request.routeOptions.url ?? '(unmatched)',
        ...(validationFields ? { validationFields } : {}),
        ...errorDiagnostic(error instanceof RunnerError && error.spawnError ? error.spawnError : error),
      })
    }
    if (browserConfig?.isBrowser(request) && browserConfig.renderError) {
      return browserConfig.renderError(failure, request, reply)
    }
    reply.code(errors[failure.code].status).send(errorResponse(failure, request.id))
  })

  app.setNotFoundHandler(() => { throw new ArtiumError('NOT_FOUND') })

  function registerUpgradePrefix(prefix: string) {
    if (!upgradePrefixes.includes(prefix)) upgradePrefixes.push(prefix)
  }

  function mountWithHandle<TDeps, TShell extends MountedShell>(handle: TShell, plugin: RoutePlugin<TDeps, TShell>, deps: TDeps) {
    if (mountedPlugins.has(plugin.name)) {
      throw new Error(`Plugin "${plugin.name}" is already mounted`)
    }
    activePlugin = plugin
    try {
      plugin.register(handle, deps)
    } finally {
      activePlugin = null
    }
    mountedPlugins.add(plugin.name)
    for (const prefix of plugin.prefixes) declaredPrefixes.push(prefix)
  }

  const mountedShell: MountedShell = {
    [SHELL_BRAND]: true,
    app,
    services,
    registerUpgradePrefix,
  }

  const shell: ServerShell = {
    app,
    services,
    mountedPlugins,
    declaredPrefixes,
    mount<TDeps>(plugin: RoutePlugin<TDeps, MountedShell>, deps?: TDeps) {
      mountWithHandle(mountedShell, plugin, deps as TDeps)
    },
    registerUpgradePrefix,
    installBrowserSecurity(setup) {
      if (browserConfig) throw new Error('Browser security is already installed')
      guardBeforeBrowser = false
      const config = setup(app, services)
      browserConfig = config
      app.addHook('onRequest', requestGuard)
      const browserServices: BrowserShellServices = {
        ...services,
        authorizeAdmin: createAuthorizeAdmin(db, audit),
        isBrowser: config.isBrowser,
      }
      const browserMountedShell: BrowserShell = {
        [SHELL_BRAND]: true,
        [BROWSER_SHELL_BRAND]: true,
        app,
        services: browserServices,
        registerUpgradePrefix,
      }
      return {
        app,
        services: browserServices,
        mountedPlugins,
        declaredPrefixes,
        mount<TDeps>(plugin: RoutePlugin<TDeps, BrowserShell>, deps?: TDeps) {
          mountWithHandle(browserMountedShell, plugin, deps as TDeps)
        },
        registerUpgradePrefix,
      }
    },
  }

  return shell
}
