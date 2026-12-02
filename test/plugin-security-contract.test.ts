import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import ts from 'typescript'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Adapter } from '../src/server/adapters/types.js'
import { createApp, productionPlugins, productionRoutePrefixes } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { browserCookie, createBrowserSession, readBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { toolRunPlugin } from '../src/server/routes/tool-run.js'
import { ProxmoxAccess } from '../src/server/runner/proxmox.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, matchesRoutePrefix, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'
import { openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'
import { createRunnerTestAdapter } from './fake-tool/tool.js'
import { createPluginApp } from './fixtures/plugin-app.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: ReturnType<typeof openStore>
let runner: Runner
let resolver: SharedIdentityResolver
const keyProvider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-plugin-contract-'))
  db = openStore(join(directory, 'artium.db'), keyProvider)
  await seedToolUser(db)
  db.prepare('UPDATE users SET administrator = 1').run()
  runner = await Runner.create(join(directory, 'calls'))
  resolver = new SharedIdentityResolver(new FakeCredentialStore([]), db)
})

afterEach(async () => {
  vi.restoreAllMocks()
  await runner.shutdown()
  if (db.open) db.close()
  rmSync(directory, { recursive: true, force: true })
})

function syntheticAdapter(name: Adapter<unknown>['name'], extra: Record<string, unknown> = {}): Adapter<unknown> {
  return {
    name,
    classify: () => ({ command: 'read', effect: 'read' as const }),
    prepare: async () => ({ executable: process.execPath, args: ['-e', ''], environment: {}, files: [], secrets: [], limits: { timeoutMs: 5000 } }),
    redact: (value: string) => value,
    ...extra,
  } as unknown as Adapter<unknown>
}

function createFullProductionApp(hooks: {
  onRoute?: (method: string | string[], url: string) => void
  onMount?: (name: string, prefixes: readonly string[]) => void
} = {}) {
  const adapters = [
    syntheticAdapter('proxmox-axi', { prepareStream: async () => { throw new Error('unused') }, inspectStream: async () => { throw new Error('unused') } }),
    syntheticAdapter('kubernetes-axi'),
    syntheticAdapter('shodan-axi'),
  ]
  return createApp({
    db, audit: new Audit(db, Date.now, () => {}), runner, resolver, adapters, environment: {},
    sshHosts: new SshHosts(db, keyProvider),
    sshExecution: { provider: keyProvider, writeLog: join(directory, 'ssh-writes.log') },
    ...hooks,
  })
}

function materializeUrl(url: string): string {
  return url.replaceAll(':tool', 'awx-axi').replaceAll(':operation', 'token-create')
    .replaceAll(':provider', 'synthetic-provider').replaceAll(':id', 'synthetic-id')
    .replaceAll(':name', 'synthetic-name').replaceAll(':sessionId', 'synthetic-session')
    .replaceAll(':workspace', 'synthetic-workspace').replaceAll('*', 'synthetic')
}

function collectServerSourceFiles(root: string): string[] {
  const results: string[] = []
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const full = join(root, entry.name)
    if (entry.isDirectory()) results.push(...collectServerSourceFiles(full))
    else if (/\.(?:ts|tsx)$/.test(entry.name) && !entry.name.endsWith('.test.ts')) results.push(full)
  }
  return results.sort()
}

function findDirectFastifyCalls(filePath: string): number[] {
  const sourceFile = ts.createSourceFile(filePath, readFileSync(filePath, 'utf8'), ts.ScriptTarget.Latest, true)
  const fastifyIdentifiers = new Set<string>(['Fastify'])
  for (const statement of sourceFile.statements) {
    if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier) && statement.moduleSpecifier.text === 'fastify' && statement.importClause?.name) {
      fastifyIdentifiers.add(statement.importClause.name.text)
    }
  }
  const lines: number[] = []
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && fastifyIdentifiers.has(node.expression.text)) {
      lines.push(sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1)
    }
    ts.forEachChild(node, visit)
  }
  visit(sourceFile)
  return lines
}

function typecheckSnippet(code: string): string[] {
  const root = process.cwd()
  const virtualFile = resolve(root, 'src/server/__browser-shell-typecheck.ts')
  const parsed = ts.parseJsonConfigFileContent(ts.readConfigFile(resolve(root, 'tsconfig.json'), ts.sys.readFile).config, ts.sys, root)
  const host = ts.createCompilerHost(parsed.options)
  const origGet = host.getSourceFile.bind(host), origExists = host.fileExists.bind(host), origRead = host.readFile.bind(host)
  host.getSourceFile = (f, v, e, c) => resolve(f) === virtualFile ? ts.createSourceFile(f, code, v, true) : origGet(f, v, e, c)
  host.fileExists = f => resolve(f) === virtualFile || origExists(f)
  host.readFile = f => resolve(f) === virtualFile ? code : origRead(f)
  const program = ts.createProgram([virtualFile], { ...parsed.options, noEmit: true }, host)
  return ts.getPreEmitDiagnostics(program, program.getSourceFile(virtualFile)).map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
}

test('compile-time BrowserShell brand rejects unguarded plugins and installBrowserSecurity installs real hooks', async () => {
  expect(typecheckSnippet(`
    import { createServerShell, type BrowserShell, type RoutePlugin } from './shell.js'
    declare const shell: ReturnType<typeof createServerShell>
    const browserPlugin: RoutePlugin<void, BrowserShell> = {
      name: 'browser-test', prefixes: ['/v1/admin/test'],
      register(s) { s.app.get('/v1/admin/test', async req => ({ userId: s.services.authorizeAdmin(req) })) },
    }
    shell.mount(browserPlugin)
  `).length).toBeGreaterThan(0)

  expect(typecheckSnippet(`
    import Fastify from 'fastify'
    import { toolRunPlugin, type ToolRunPluginDeps } from './routes/tool-run.js'
    declare const deps: ToolRunPluginDeps
    toolRunPlugin.register(Fastify(), deps)
  `).length).toBeGreaterThan(0)

  expect(typecheckSnippet(`
    import { createServerShell, type BrowserShell, type RoutePlugin } from './shell.js'
    import { toolRunPlugin, type ToolRunPluginDeps } from './routes/tool-run.js'
    declare const shell: ReturnType<typeof createServerShell>
    declare const deps: ToolRunPluginDeps
    const browserShell = shell.installBrowserSecurity()
    const browserPlugin: RoutePlugin<void, BrowserShell> = {
      name: 'browser-test', prefixes: ['/v1/admin/test'],
      register(s) { s.app.get('/v1/admin/test', async req => ({ userId: s.services.authorizeAdmin(req) })) },
    }
    shell.mount(toolRunPlugin, deps)
    browserShell.mount(toolRunPlugin, deps)
    browserShell.mount(browserPlugin)
  `)).toEqual([])

  const shell = createServerShell({ db, audit: new Audit(db, Date.now, () => {}), environment: {} })
  const browserShell = shell.installBrowserSecurity()
  const probePlugin: RoutePlugin<void, BrowserShell> = {
    name: 'browser-probe',
    prefixes: ['/admin/probe', '/v1/admin/probe'],
    register(s) {
      s.app.get('/admin/probe', async () => ({ ok: true }))
      s.app.post('/v1/admin/probe', async req => ({ userId: s.services.authorizeAdmin(req) }))
    },
  }
  browserShell.mount(probePlugin)
  await shell.app.ready()
  const session = createBrowserSession(db, 'synthetic-development-user', 'synthetic-csrf-secret')
  const sessionRowId = readBrowserSession(db, session.id).id
  db.prepare('UPDATE sessions SET reauthenticated_at = ? WHERE id = ?').run(Date.now(), sessionRowId)
  const cookie = `${browserCookie}=${session.id}`
  try {
    const getProbe = await shell.app.inject({ method: 'GET', url: '/admin/probe', headers: { host: 'localhost', cookie } })
    expect(getProbe.headers['content-security-policy']).toMatch(/nonce-/)
    expect(getProbe.headers['cache-control']).toBe('no-store')
    const noOrigin = await shell.app.inject({ method: 'POST', url: '/v1/admin/probe', headers: { host: 'localhost', cookie } })
    expect(noOrigin.statusCode).toBe(403)
    expect(noOrigin.json().error.code).toBe('CSRF_INVALID')
    const noCsrf = await shell.app.inject({ method: 'POST', url: '/v1/admin/probe', headers: { host: 'localhost', origin: 'http://localhost', cookie } })
    expect(noCsrf.statusCode).toBe(403)
    expect(noCsrf.json().error.code).toBe('CSRF_INVALID')
  } finally { await shell.app.close() }
})

test('every booted route from createApp reachable with the browser cookie runs browser and CSRF hooks', async () => {
  const routes: { method: string, url: string }[] = []
  const app = createFullProductionApp({
    onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) routes.push({ method: m, url }) },
  })
  await app.ready()
  const session = createBrowserSession(db, 'synthetic-development-user', 'synthetic-csrf-secret')
  const sessionRowId = readBrowserSession(db, session.id).id
  db.prepare('UPDATE sessions SET reauthenticated_at = ? WHERE id = ?').run(Date.now(), sessionRowId)
  const cookie = `${browserCookie}=${session.id}`
  try {
    const mutating = routes.filter(route => !['GET', 'HEAD', 'OPTIONS'].includes(route.method))
    expect(mutating.length).toBeGreaterThan(20)
    for (const route of mutating) {
      const url = materializeUrl(route.url)
      const missingOrigin = await app.inject({ method: route.method as 'POST' | 'PUT' | 'PATCH' | 'DELETE', url, headers: { host: 'localhost', cookie } })
      expect(missingOrigin.statusCode, `${route.method} ${route.url} missing origin`).toBe(403)
      expect(missingOrigin.body, `${route.method} ${route.url} missing origin body`).toContain('CSRF_INVALID')
      if (route.url !== '/theme') {
        const missingCsrf = await app.inject({ method: route.method as 'POST' | 'PUT' | 'PATCH' | 'DELETE', url, headers: { host: 'localhost', origin: 'http://localhost', cookie } })
        expect(missingCsrf.statusCode, `${route.method} ${route.url} missing csrf`).toBe(403)
        expect(missingCsrf.body, `${route.method} ${route.url} missing csrf body`).toContain('CSRF_INVALID')
      }
    }

    const getRoutes = routes.filter(route => route.method === 'GET')
    let htmlChecked = 0
    let adminApiChecked = 0
    for (const route of getRoutes) {
      const url = materializeUrl(route.url)
      const priorSeen = Date.now() - 10_000
      db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(priorSeen, sessionRowId)
      const response = await app.inject({ method: 'GET', url, headers: { host: 'localhost', cookie } })
      if (String(response.headers['content-type'] ?? '').includes('text/html')) {
        htmlChecked++
        expect(response.headers['content-security-policy'], `GET ${route.url} CSP`).toMatch(/nonce-/)
        expect(response.headers['cache-control'], `GET ${route.url} cache-control`).toBe('no-store')
      }
      if (response.statusCode >= 200 && response.statusCode < 300) {
        const unauth = await app.inject({ method: 'GET', url, headers: { host: 'localhost' } })
        if (unauth.statusCode >= 300) {
          const seen = (db.prepare('SELECT last_seen_at FROM sessions WHERE id = ?').get(sessionRowId) as { last_seen_at: number }).last_seen_at
          expect(seen, `GET ${route.url} browser session tracking`).toBeGreaterThan(priorSeen)
          if (route.url.startsWith('/v1/admin/')) adminApiChecked++
        }
      }
    }
    expect(htmlChecked).toBeGreaterThan(5)
    expect(adminApiChecked).toBeGreaterThan(3)
  } finally { await app.close() }
})

test('Fastify hook order for onRequest, preValidation and onSend on mounted routes matches main', async () => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'")
  const store = new FakeCredentialStore([{ reference: { id: 'synthetic-falcon', tool: 'falcon-axi' }, value: {} }]).seed(db)
  const order: string[] = []
  let releaseRun!: () => void
  let runStarted!: () => void
  const started = new Promise<void>(resolvePromise => { runStarted = resolvePromise })
  const gate = new Promise<void>(resolvePromise => { releaseRun = resolvePromise })
  const falcon = createRunnerTestAdapter({ getCredential: async () => ({ clientId: 'CANARY-id', clientSecret: 'CANARY-secret', region: 'us-2' }) })
  vi.spyOn(runner, 'run').mockImplementation(async (_user, _exec, _args, _env, _secrets, limits) => {
    limits?.signal?.addEventListener('abort', () => order.push('delegated-read-abort'), { once: true })
    runStarted()
    await gate
    return { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
  })
  const app = createApp({
    db, audit: new Audit(db, Date.now, () => {}), runner,
    resolver: new SharedIdentityResolver(store, db), adapters: [falcon], environment: {},
  })
  await app.ready()
  const session = createBrowserSession(db, 'synthetic-development-user', 'synthetic-csrf-secret')
  const grant = createDelegation(db, 'synthetic-development-user', {
    label: 'Synthetic', scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600_000,
  }, [])
  const delegatedToken = exchangeDelegation(db, grant.token).accessToken
  try {
    const proxyOnBrowser = await app.inject({ method: 'GET', url: '/admin',
      headers: { host: 'localhost', cookie: `${browserCookie}=${session.id}`, 'x-forwarded-for': '203.0.113.1' } })
    expect(proxyOnBrowser.statusCode).toBe(400)
    expect(proxyOnBrowser.body).toContain('PROXY_HEADERS_UNTRUSTED')
    expect(proxyOnBrowser.headers['x-artium-request-id']).toMatch(/^[0-9a-f-]{36}$/)
    expect(proxyOnBrowser.headers['content-security-policy']).toMatch(/nonce-/)
    expect(proxyOnBrowser.headers['cache-control']).toBe('no-store')

    const proxyOnDelegated = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run',
      headers: { authorization: `Bearer ${delegatedToken}`, 'x-forwarded-for': '203.0.113.1' }, payload: { args: ['--help'] } })
    expect(proxyOnDelegated.statusCode).toBe(400)
    expect(proxyOnDelegated.json().error.code).toBe('PROXY_HEADERS_UNTRUSTED')
    expect(db.prepare("SELECT event, outcome FROM audit WHERE event = 'delegation-access'").all()).toEqual([{ event: 'delegation-access', outcome: 'success' }])

    const csrfBeforeConfirm = await app.inject({ method: 'POST', url: '/v1/admin/tokens/revoke-all',
      headers: { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${session.id}` } })
    expect(csrfBeforeConfirm.statusCode).toBe(403)
    expect(csrfBeforeConfirm.json().error.code).toBe('CSRF_INVALID')

    const inFlight = app.inject({
      method: 'POST', url: '/v1/tools/falcon-axi/run',
      headers: { authorization: `Bearer ${delegatedToken}` }, payload: { args: ['host', 'list'] },
    })
    await started
    vi.spyOn(ProxmoxAccess.prototype, 'reconcile').mockImplementation(async () => { order.push('proxmox-reconcile') })
    db.prepare('UPDATE delegations SET revoked_at = ? WHERE id = ?').run(Date.now(), grant.id)
    await app.inject({ method: 'GET', url: '/health/live' })
    releaseRun()
    await inFlight
    expect(order.slice(0, 2)).toEqual(['proxmox-reconcile', 'delegated-read-abort'])
  } finally { await app.close() }
})

test('a plugin registering a route outside its declared prefixes throws synchronously and on deferred register', async () => {
  const shell = createServerShell({ db, audit: new Audit(db, Date.now, () => {}), environment: {} })
  const rogue: RoutePlugin = { name: 'rogue', prefixes: ['/v1/allowed'], register(s) { s.app.get('/v1/forbidden', async () => ({ ok: true })) } }
  const boundary: RoutePlugin = { name: 'boundary', prefixes: ['/v1/allowed'], register(s) { s.app.get('/v1/allowed-extra', async () => ({ ok: true })) } }
  const rootBypass: RoutePlugin = { name: 'root-bypass', prefixes: ['/'], register(s) { s.app.get('/other', async () => ({ ok: true })) } }
  const valid: RoutePlugin = { name: 'valid', prefixes: ['/v1/allowed'], register(s) { s.app.get('/v1/allowed', async () => ({ ok: true })) } }
  expect(() => shell.mount(rogue)).toThrow(/outside declared prefixes/)
  expect(() => shell.mount(boundary)).toThrow(/outside declared prefixes/)
  expect(() => shell.mount(rootBypass)).toThrow(/outside declared prefixes/)
  shell.mount(valid)
  expect(() => shell.mount(valid)).toThrow(/already mounted/)
  expect(shell.app.server.listenerCount('upgrade')).toBe(0)
  shell.registerUpgradePrefix('/v1/tools/kubernetes-axi/sessions/')
  expect(shell.app.server.listenerCount('upgrade')).toBe(1)
  await shell.app.close()

  const deferredShell = createServerShell({ db, audit: new Audit(db, Date.now, () => {}), environment: {} })
  const deferredRogue: RoutePlugin = {
    name: 'deferred-rogue',
    prefixes: ['/v1/allowed'],
    register(s) {
      s.app.register(async instance => { instance.get('/v1/deferred-forbidden', async () => ({ ok: true })) })
    },
  }
  deferredShell.mount(deferredRogue)
  await expect(deferredShell.app.ready()).rejects.toThrow(/outside declared prefixes/)
  await deferredShell.app.close()
})

test('createApp mounts the full production plugin set and registers no route outside declared prefixes', async () => {
  const routes: { method: string, url: string }[] = []
  const mounted: string[] = []
  const app = createFullProductionApp({
    onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) routes.push({ method: m, url }) },
    onMount(name) { mounted.push(name) },
  })
  await app.ready()
  try {
    expect(mounted).toEqual([...productionPlugins])
    expect(routes.some(route => route.method === 'POST' && route.url === '/v1/tools/:tool/run')).toBe(true)
    expect(routes.some(route => route.method === 'GET' && route.url === '/v1/results/awx-axi/:operation/:id')).toBe(true)
    expect(routes.some(route => route.url.startsWith('/v1/tools/proxmox-axi/streams'))).toBe(true)
    expect(routes.some(route => route.url.startsWith('/v1/tools/kubernetes-axi/'))).toBe(true)
    expect(routes.some(route => route.url.startsWith('/v1/tools/shodan-axi/'))).toBe(true)
    expect(routes.some(route => route.url.startsWith('/v1/ssh/'))).toBe(true)
    expect(routes.filter(route => !productionRoutePrefixes.some(prefix => matchesRoutePrefix(route.url, prefix)))).toEqual([])
  } finally { await app.close() }
})

test('no file under src/server other than shell.ts calls Fastify( directly', () => {
  const callers = collectServerSourceFiles(resolve('src/server'))
    .filter(file => findDirectFastifyCalls(file).length > 0)
    .map(file => relative(process.cwd(), file))
  expect(callers).toEqual(['src/server/shell.ts'])
})

test('plugin harness with toolRunPlugin enforces shell security invariants', async () => {
  const app = createPluginApp({ db, audit: new Audit(db, Date.now, () => {}), environment: {},
    mount: shell => shell.mount(toolRunPlugin, { runner, resolver, adapters: [] }) })
  await app.ready()
  try {
    expect(app.server.listenerCount('upgrade')).toBe(0)
    const notFound = await app.inject({ method: 'GET', url: '/v1/missing' })
    expect(notFound.statusCode).toBe(404)
    expect(notFound.headers['x-artium-request-id']).toMatch(/^[0-9a-f-]{36}$/)
    expect(notFound.json().error.code).toBe('NOT_FOUND')
    const outdated = await app.inject({ method: 'POST', url: '/v1/tools/awx-axi/run', headers: { 'x-artium-cli-version': '0.0.1' }, payload: { args: ['--help'] } })
    expect(outdated.statusCode).toBe(426)
    expect(outdated.json().error.code).toBe('CLI_OUTDATED')
    const untrustedProxy = await app.inject({ method: 'POST', url: '/v1/tools/awx-axi/run', headers: { 'x-forwarded-for': '203.0.113.1' }, payload: { args: ['--help'] } })
    expect(untrustedProxy.statusCode).toBe(400)
    expect(untrustedProxy.json().error.code).toBe('PROXY_HEADERS_UNTRUSTED')
  } finally { await app.close() }
})
