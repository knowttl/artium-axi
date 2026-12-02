import { randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import Fastify from 'fastify'
import { ZodError } from 'zod'
import type Database from 'better-sqlite3'
import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import { certificateDetailsSchema, certificateInspectionSchema, inputLimits } from '../shared/api.js'
import { ArtiumError, cliOutdatedUpdateNext, errorResponse, errors, type ErrorCode } from '../shared/errors.js'
import { acceptsCliVersion, cliVersion, hasCliUpdateCommand } from '../shared/version.js'
import type { Audit } from './audit/audit.js'
import { AuthAttempts, AuthRateLimits } from './auth/attempts.js'
import { checkAuthSettings } from './auth/settings.js'
import { hashToken, verifyAccessToken, verifyPrincipal } from './auth/tokens.js'
import { errorDiagnostic } from './error-diagnostic.js'
import { log } from './log.js'
import { RunnerError } from './runner/runner.js'

const SHELL_BRAND: unique symbol = Symbol('ServerShell')
const BROWSER_SHELL_BRAND: unique symbol = Symbol('BrowserShell')

export type AuthorizeAdmin = (request: FastifyRequest) => string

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

export interface BrowserSecurityHooks {
  readonly isBrowser: (request: FastifyRequest) => boolean
  readonly authorizeAdmin: AuthorizeAdmin
  handleError(failure: ArtiumError, request: FastifyRequest, reply: FastifyReply): unknown
}

export type BrowserSecurityInstaller = (context: {
  readonly app: FastifyInstance
  readonly services: ShellServices
  setOnRequest(hook: (request: FastifyRequest, reply: FastifyReply) => Promise<void>): void
}) => BrowserSecurityHooks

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
  installBrowserSecurity(installer: BrowserSecurityInstaller): BrowserShell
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
  let activePlugin: { name: string, prefixes: readonly string[] } | undefined
  let browserSecurity: (BrowserSecurityHooks & { onRequest?: (request: FastifyRequest, reply: FastifyReply) => Promise<void> }) | undefined

  app.addHook('onRoute', route => {
    if (activePlugin && !activePlugin.prefixes.some(prefix => matchesRoutePrefix(route.url, prefix))) {
      throw new Error(`Plugin "${activePlugin.name}" registered route "${route.url}" outside declared prefixes: ${activePlugin.prefixes.join(', ')}`)
    }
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
  app.addHook('onRequest', async (request, reply) => { await browserSecurity?.onRequest?.(request, reply) })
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
      log('error', 'error', { requestId: request.id, code: failure.code, errorClass,
        route: request.routeOptions.url ?? '(unmatched)', ...(validationFields ? { validationFields } : {}),
        ...errorDiagnostic(error instanceof RunnerError && error.spawnError ? error.spawnError : error) })
    }
    if (browserSecurity?.isBrowser(request)) return browserSecurity.handleError(failure, request, reply)
    reply.code(errors[failure.code].status).send(errorResponse(failure, request.id))
  })
  app.setNotFoundHandler(() => { throw new ArtiumError('NOT_FOUND') })

  const registerUpgradePrefix = (prefix: string) => { if (!upgradePrefixes.includes(prefix)) upgradePrefixes.push(prefix) }
  const mountedShell: MountedShell = { [SHELL_BRAND]: true, app, services, registerUpgradePrefix }

  function mountPlugin<TDeps, TShell extends MountedShell>(handle: TShell, plugin: RoutePlugin<TDeps, TShell>, deps: TDeps): void {
    if (mountedPlugins.has(plugin.name)) throw new Error(`Plugin "${plugin.name}" is already mounted`)
    if (plugin.prefixes.length === 0) throw new Error(`Plugin "${plugin.name}" must declare at least one prefix`)
    activePlugin = { name: plugin.name, prefixes: plugin.prefixes }
    try { plugin.register(handle, deps) } finally { activePlugin = undefined }
    mountedPlugins.add(plugin.name)
    declaredPrefixes.push(...plugin.prefixes)
    options.onMount?.(plugin.name, plugin.prefixes)
  }

  function mount<TDeps = void>(plugin: RoutePlugin<TDeps, MountedShell>, deps?: TDeps): void {
    mountPlugin(mountedShell, plugin, deps as TDeps)
  }

  function installBrowserSecurity(installer: BrowserSecurityInstaller): BrowserShell {
    if (browserSecurity) throw new Error('Browser security is already installed')
    let onRequest: ((request: FastifyRequest, reply: FastifyReply) => Promise<void>) | undefined
    const hooks = installer({ app, services, setOnRequest(hook) { onRequest = hook } })
    browserSecurity = { ...hooks, onRequest }
    const browserServices: BrowserShellServices = { ...services, authorizeAdmin: hooks.authorizeAdmin, isBrowser: hooks.isBrowser }
    const browserShell: BrowserShell = {
      [SHELL_BRAND]: true,
      [BROWSER_SHELL_BRAND]: true,
      app,
      services: browserServices,
      registerUpgradePrefix,
      mount<TDeps = void>(plugin: RoutePlugin<TDeps, MountedShell> | RoutePlugin<TDeps, BrowserShell>, deps?: TDeps) {
        mountPlugin(browserShell, plugin as RoutePlugin<TDeps, BrowserShell>, deps as TDeps)
      },
    }
    return browserShell
  }

  return { app, services, mountedPlugins, declaredPrefixes, mount, registerUpgradePrefix, installBrowserSecurity }
}
