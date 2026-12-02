import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import ts from 'typescript'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { createApp, productionPlugins, productionRoutePrefixes } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { browserCookie, createBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { toolRunPlugin } from '../src/server/routes/tool-run.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, matchesRoutePrefix, type RoutePlugin } from '../src/server/shell.js'
import { openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'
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
  await runner.shutdown()
  if (db.open) db.close()
  rmSync(directory, { recursive: true, force: true })
})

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

test('compile-time BrowserShell brand rejects mounting browser plugins on a plain shell or raw Fastify', () => {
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
    declare const browserShell: BrowserShell
    declare const deps: ToolRunPluginDeps
    const browserPlugin: RoutePlugin<void, BrowserShell> = {
      name: 'browser-test', prefixes: ['/v1/admin/test'],
      register(s) { s.app.get('/v1/admin/test', async req => ({ userId: s.services.authorizeAdmin(req) })) },
    }
    shell.mount(toolRunPlugin, deps)
    browserShell.mount(toolRunPlugin, deps)
    browserShell.mount(browserPlugin)
  `)).toEqual([])
})

test('every route enumerated from createApp reachable with the browser cookie runs browser and CSRF hooks', async () => {
  const routes: { method: string, url: string }[] = []
  const app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner, resolver, adapters: [], environment: {},
    onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) routes.push({ method: m, url }) } })
  const session = createBrowserSession(db, 'synthetic-development-user', 'synthetic-csrf-secret')
  const cookie = `${browserCookie}=${session.id}`
  try {
    const mutating = routes.filter(route => !['GET', 'HEAD', 'OPTIONS'].includes(route.method))
    expect(mutating.length).toBeGreaterThan(10)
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
    const browserPagePrefixes = ['/admin', '/account', '/login', '/logout', '/password', '/reauth', '/device', '/theme', '/auth/sso/', '/v1/account/']
    const browserGetRoutes = routes.filter(route => route.method === 'GET' && browserPagePrefixes.some(prefix => matchesRoutePrefix(route.url, prefix)))
    expect(browserGetRoutes.length).toBeGreaterThan(10)
    for (const route of browserGetRoutes) {
      const response = await app.inject({ method: 'GET', url: materializeUrl(route.url), headers: { host: 'localhost', cookie } })
      expect(response.headers['content-security-policy'], `GET ${route.url} CSP`).toMatch(/nonce-/)
      expect(response.headers['cache-control'], `GET ${route.url} cache-control`).toBe('no-store')
    }
  } finally { await app.close() }
})

test('Fastify hook order for onRequest, preValidation and onSend on mounted routes matches main', async () => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'awx-axi'")
  const app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner, resolver, adapters: [], environment: {} })
  const session = createBrowserSession(db, 'synthetic-development-user', 'synthetic-csrf-secret')
  const grant = createDelegation(db, 'synthetic-development-user', {
    label: 'Synthetic', scope: { tools: [{ tool: 'awx-axi' }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600_000,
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

    const proxyOnDelegated = await app.inject({ method: 'POST', url: '/v1/tools/awx-axi/run',
      headers: { authorization: `Bearer ${delegatedToken}`, 'x-forwarded-for': '203.0.113.1' }, payload: { args: ['--help'] } })
    expect(proxyOnDelegated.statusCode).toBe(400)
    expect(proxyOnDelegated.json().error.code).toBe('PROXY_HEADERS_UNTRUSTED')
    expect(db.prepare("SELECT event, outcome FROM audit WHERE event = 'delegation-access'").all()).toEqual([{ event: 'delegation-access', outcome: 'success' }])

    const csrfBeforeConfirm = await app.inject({ method: 'POST', url: '/v1/admin/tokens/revoke-all',
      headers: { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${session.id}` } })
    expect(csrfBeforeConfirm.statusCode).toBe(403)
    expect(csrfBeforeConfirm.json().error.code).toBe('CSRF_INVALID')
  } finally { await app.close() }
})

test('a plugin registering a route outside its declared prefixes throws synchronously', () => {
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
})

test('createApp mounts the full production plugin set and registers no route outside declared prefixes', async () => {
  const routes: { method: string, url: string }[] = []
  const mounted: string[] = []
  const app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner, resolver, adapters: [], environment: {},
    onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) routes.push({ method: m, url }) },
    onMount(name) { mounted.push(name) } })
  try {
    expect(mounted).toEqual([...productionPlugins])
    expect(routes.some(route => route.method === 'POST' && route.url === '/v1/tools/:tool/run')).toBe(true)
    expect(routes.some(route => route.method === 'GET' && route.url === '/v1/results/awx-axi/:operation/:id')).toBe(true)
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
  try {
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
