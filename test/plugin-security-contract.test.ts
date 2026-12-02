import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import net from 'node:net'
import ts from 'typescript'
import { afterEach, describe, expect, test } from 'vitest'
import { createApp, createAppShell, productionPluginNames, productionRoutePrefixes } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { browserCookie, createBrowserSession, readBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation, issueLoginTokens } from '../src/server/auth/tokens.js'
import { mintConfirmation } from '../src/server/admin/confirmation-token.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { toolRunPlugin } from '../src/server/routes/tool-run.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, matchesRoutePrefix, type RoutePlugin } from '../src/server/shell.js'
import { openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'
import { createPluginApp } from './fixtures/plugin-app.js'
import { createRunnerTestAdapter } from './fake-tool/tool.js'

const tempDirs: string[] = []

afterEach(() => { while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true }) })

async function setupDb() {
  const dir = mkdtempSync(join(tmpdir(), 'artium-contract-'))
  tempDirs.push(dir)
  const keys = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
  const db = openStore(join(dir, 'artium.sqlite'), keys)
  db.prepare(`INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('admin-1', 'admin', 'Admin', 'hash', 1, 0), ('user-1', 'operator', 'Operator', 'hash', 0, 0)`).run()
  db.prepare(`INSERT INTO roles (id, name) VALUES ('role-1', 'ops')`).run()
  db.prepare(`INSERT INTO role_tools (role_id, tool) VALUES ('role-1', 'falcon-axi'), ('role-1', 'awx-axi')`).run()
  db.prepare(`UPDATE tools SET enabled = 1 WHERE name IN ('falcon-axi', 'awx-axi')`).run()
  db.prepare(`INSERT INTO user_roles (user_id, role_id) VALUES ('admin-1', 'role-1'), ('user-1', 'role-1')`).run()
  const store = new FakeCredentialStore([]).seed(db)
  const resolver = new SharedIdentityResolver(store, db)
  const audit = new Audit(db, Date.now, () => {})
  const runner = await Runner.create(join(dir, 'calls'))
  const adapter = createRunnerTestAdapter({ getCredential: async () => ({ clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }) })
  return { dir, db, store, resolver, audit, runner, adapter }
}

function typecheckVirtual(source: string) {
  const root = resolve('.')
  const virtualFile = join(root, 'test/__virtual_contract_check__.ts')
  const parsed = ts.parseJsonConfigFileContent(ts.readConfigFile(join(root, 'tsconfig.json'), ts.sys.readFile).config, ts.sys, root)
  const host = ts.createCompilerHost(parsed.options)
  const origGet = host.getSourceFile.bind(host)
  const origExists = host.fileExists.bind(host)
  host.getSourceFile = (fileName, lang, onError, create) => resolve(fileName) === virtualFile ? ts.createSourceFile(fileName, source, lang) : origGet(fileName, lang, onError, create)
  host.fileExists = fileName => resolve(fileName) === virtualFile || origExists(fileName)
  const program = ts.createProgram([virtualFile], parsed.options, host)
  return ts.getPreEmitDiagnostics(program, program.getSourceFile(virtualFile)).map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
}

function walkServerFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) return walkServerFiles(full)
    return /\.(?:ts|tsx)$/.test(entry.name) && !entry.name.endsWith('.test.ts') ? [full] : []
  })
}

function findDirectFastifyUsage(filePath: string): string[] {
  const source = ts.createSourceFile(filePath, readFileSync(filePath, 'utf8'), ts.ScriptTarget.Latest, true)
  const findings: string[] = []
  function visit(node: ts.Node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === 'fastify' && node.importClause?.name) {
      findings.push(`default import "${node.importClause.name.text}" from "fastify"`)
    }
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'Fastify') findings.push('direct Fastify() call')
    ts.forEachChild(node, visit)
  }
  visit(source)
  return findings
}

function materializeUrl(url: string): string {
  return url.replaceAll(':tool', 'awx-axi').replaceAll(':operation', 'token-create').replaceAll(':provider', 'provider-1')
    .replaceAll(':id', 'item-1').replaceAll(':sessionId', 'session-1').replaceAll(':name', 'instance-1').replaceAll(':jobId', 'job-1').replace(/:[a-zA-Z0-9_]+/g, 'param-1')
}

describe('plugin security contract', () => {
  test('compile-time shell brands reject unguarded browser plugins, raw Fastify registration, and authorizeAdmin on bearer-only shells', () => {
    expect(typecheckVirtual(`
      import { createServerShell, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'
      import { toolRunPlugin, type ToolRunDeps } from '../src/server/routes/tool-run.js'
      declare const shell: ReturnType<typeof createServerShell>
      declare const deps: ToolRunDeps
      const browserPlugin: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(s) { s.app.get('/v1/admin/x', async r => ({ u: s.services.authorizeAdmin(r) })) } }
      shell.mount(toolRunPlugin, deps)
      const browserShell = shell.installBrowserSecurity(() => ({ isBrowser: () => false }))
      browserShell.mount(browserPlugin)
      browserShell.mount(toolRunPlugin, deps)
    `)).toEqual([])
    expect(typecheckVirtual(`
      import { createServerShell, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'
      declare const shell: ReturnType<typeof createServerShell>
      const browserPlugin: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(s) { s.app.get('/v1/admin/x', async r => ({ u: s.services.authorizeAdmin(r) })) } }
      shell.mount(browserPlugin)
    `).length).toBeGreaterThan(0)
    expect(typecheckVirtual(`
      import type { FastifyInstance } from 'fastify'
      import { toolRunPlugin, type ToolRunDeps } from '../src/server/routes/tool-run.js'
      declare const rawApp: FastifyInstance
      declare const deps: ToolRunDeps
      toolRunPlugin.register(rawApp, deps)
    `).length).toBeGreaterThan(0)
    expect(typecheckVirtual(`
      import type { MountedShell, RoutePlugin } from '../src/server/shell.js'
      export const bad: RoutePlugin<void, MountedShell> = { name: 'bad', prefixes: ['/v1/bad'], register(s) { s.app.get('/v1/bad', async r => s.services.authorizeAdmin(r)) } }
    `).length).toBeGreaterThan(0)
  }, 30000)

  test('no file under src/server other than shell.ts calls Fastify() directly', () => {
    const violations: string[] = []
    let shellHasFastify = false
    for (const file of walkServerFiles(resolve('src/server'))) {
      const rel = relative(resolve('.'), file)
      const findings = findDirectFastifyUsage(file)
      if (rel === 'src/server/shell.ts') shellHasFastify = findings.length > 0
      else if (findings.length > 0) violations.push(`${rel}: ${findings.join(', ')}`)
    }
    expect(shellHasFastify).toBe(true)
    expect(violations).toEqual([])
  })

  test('shell.mount throws when a plugin registers a route outside its declared prefixes or duplicates a name', async () => {
    const { db, audit } = await setupDb()
    const shell = createServerShell({ db, audit, environment: {} })
    const badPrefix: RoutePlugin = { name: 'outside', prefixes: ['/v1/allowed'], register(m) { m.app.get('/v1/forbidden', async () => ({ ok: true })) } }
    expect(() => shell.mount(badPrefix)).toThrow(/outside declared prefixes/)
    const boundary: RoutePlugin = { name: 'boundary', prefixes: ['/v1/admin'], register(m) { m.app.get('/v1/admin-other', async () => ({ ok: true })) } }
    expect(() => shell.mount(boundary)).toThrow(/outside declared prefixes/)
    const valid: RoutePlugin = { name: 'unique', prefixes: ['/v1/unique'], register(m) { m.app.get('/v1/unique', async () => ({ ok: true })) } }
    shell.mount(valid)
    expect(() => shell.mount(valid)).toThrow(/already mounted/)
    db.close()
  })

  test('createApp mounts the full production plugin set and registers no route outside declared prefixes', async () => {
    const { db, resolver, audit, runner, adapter } = await setupDb()
    const routes: { method: string, url: string }[] = []
    const shell = createAppShell({
      db, audit, runner, resolver, adapters: [adapter], environment: {},
      onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) routes.push({ method: m, url }) },
    })
    try {
      for (const name of productionPluginNames) expect(shell.mountedPlugins.has(name)).toBe(true)
      expect(routes.length).toBeGreaterThan(20)
      expect(routes.filter(r => !productionRoutePrefixes.some(p => matchesRoutePrefix(r.url, p)))).toEqual([])
      expect(routes.some(r => r.method === 'POST' && r.url === '/v1/tools/:tool/run')).toBe(true)
      expect(routes.some(r => r.method === 'GET' && r.url === '/v1/results/awx-axi/:operation/:id')).toBe(true)
    } finally { await shell.app.close(); db.close() }
  })

  test('every route reachable with the browser cookie runs the browser CSP and CSRF hooks', async () => {
    const { db, resolver, audit, runner, adapter } = await setupDb()
    const routes: { method: string, url: string }[] = []
    const app = createApp({
      db, audit, runner, resolver, adapters: [adapter], environment: {},
      onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) if (m !== 'HEAD') routes.push({ method: m, url }) },
    })
    try {
      const session = createBrowserSession(db, 'admin-1', 'csrf-secret-value')
      const cookieHeader = `${browserCookie}=${session.id}`
      const mutating = routes.filter(r => r.method !== 'GET')
      expect(mutating.length).toBeGreaterThan(10)
      for (const route of mutating) {
        const res = await app.inject({ method: route.method as 'POST' | 'PUT' | 'PATCH' | 'DELETE', url: materializeUrl(route.url), headers: { cookie: cookieHeader }, payload: {} })
        expect(res.statusCode, `${route.method} ${route.url} must reject missing Origin/CSRF`).toBe(403)
        expect(res.body, `${route.method} ${route.url} must report CSRF_INVALID`).toContain('CSRF_INVALID')
      }
      const gets = routes.filter(r => r.method === 'GET')
      expect(gets.length).toBeGreaterThan(10)
      for (const route of gets) {
        if (route.url === '/' || route.url.startsWith('/health/') || route.url.startsWith('/cli/')) continue
        const res = await app.inject({ method: 'GET', url: materializeUrl(route.url), headers: { cookie: cookieHeader } })
        expect(res.headers['content-security-policy'], `GET ${route.url} must set CSP nonce`).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
        expect(res.headers['cache-control'], `GET ${route.url} must set cache-control: no-store`).toBe('no-store')
      }
    } finally { await app.close(); db.close() }
  })

  test('Fastify hook order for onRequest, preValidation, and onSend on mounted routes matches main', async () => {
    const { db, resolver, audit, runner, adapter } = await setupDb()
    const app = createApp({ db, audit, runner, resolver, adapters: [adapter], environment: {} })
    try {
      const session = createBrowserSession(db, 'admin-1', 'csrf-secret-value')
      const cookieHeader = `${browserCookie}=${session.id}`
      const proxyBrowser = await app.inject({ method: 'GET', url: '/v1/tools', headers: { cookie: cookieHeader, 'x-forwarded-for': '203.0.113.9' } })
      expect(proxyBrowser.statusCode).toBe(400)
      expect(proxyBrowser.json().error.code).toBe('PROXY_HEADERS_UNTRUSTED')
      expect(proxyBrowser.headers['x-artium-request-id']).toBeTruthy()
      expect(proxyBrowser.headers['content-security-policy']).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
      expect(proxyBrowser.headers['cache-control']).toBe('no-store')

      const delegationId = randomUUID()
      const delegated = createDelegation(db, 'user-1', { label: 'contract-delegation', scope: { tools: [{ tool: 'falcon-axi', commands: ['detection list'] }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 60_000 }, [adapter], delegationId)
      const exchanged = exchangeDelegation(db, delegated.token)
      const proxyDelegated = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers: { authorization: `Bearer ${exchanged.accessToken}`, 'x-forwarded-for': '203.0.113.9' }, payload: { args: ['detection', 'list'] } })
      expect(proxyDelegated.statusCode).toBe(400)
      expect(proxyDelegated.json().error.code).toBe('PROXY_HEADERS_UNTRUSTED')
      expect(audit.query({ event: 'delegation-access', delegationId, limit: 10 }).records.some(r => r.outcome === 'success')).toBe(true)

      const preValidationOrder = await app.inject({ method: 'POST', url: '/v1/account/sessions/revoke', headers: { cookie: cookieHeader }, payload: {} })
      expect(preValidationOrder.statusCode).toBe(403)
      expect(preValidationOrder.json().error.code).toBe('CSRF_INVALID')

      const loginPage = await app.inject({ method: 'GET', url: '/login' })
      const csrfCookie = loginPage.cookies.find(c => c.name === '_csrf')!
      const csrfMatch = /name="_csrf"[^>]*value="([^"]+)"|value="([^"]+)"[^>]*name="_csrf"/.exec(loginPage.body)
      const tokenValue = csrfMatch?.[1] ?? csrfMatch?.[2]
      expect(tokenValue).toBeTruthy()
      const formSession = createBrowserSession(db, 'admin-1', csrfCookie.value)
      const confirmToken = mintConfirmation(readBrowserSession(db, formSession.id).id, 'POST', '/v1/account/sessions/revoke', '')
      const nativeConfirm = await app.inject({
        method: 'POST', url: '/v1/account/sessions/revoke',
        headers: { cookie: `${browserCookie}=${formSession.id}; _csrf=${csrfCookie.value}`, origin: 'http://localhost:80', 'content-type': 'application/x-www-form-urlencoded' },
        payload: `_csrf=${encodeURIComponent(tokenValue!)}&_confirm=${encodeURIComponent(confirmToken)}`,
      })
      expect(nativeConfirm.statusCode).toBe(303)
      expect(nativeConfirm.headers.location).toBe('/account')
    } finally { await app.close(); db.close() }
  })

  test('createPluginApp enforces global shell security invariants on bearer-only toolRunPlugin', async () => {
    const { db, resolver, audit, runner, adapter } = await setupDb()
    const app = createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(toolRunPlugin, { runner, resolver, adapters: [adapter] }) } })
    try {
      const notFound = await app.inject({ method: 'GET', url: '/v1/does-not-exist' })
      expect(notFound.statusCode).toBe(404)
      expect(notFound.headers['x-artium-request-id']).toBeTruthy()
      expect(notFound.json().error.code).toBe('NOT_FOUND')

      const untrustedProxy = await app.inject({ method: 'POST', url: '/v1/tools/awx-axi/run', headers: { 'x-forwarded-for': '203.0.113.5' }, payload: { args: ['--help'] } })
      expect(untrustedProxy.statusCode).toBe(400)
      expect(untrustedProxy.json().error.code).toBe('PROXY_HEADERS_UNTRUSTED')

      const outdatedCli = await app.inject({ method: 'POST', url: '/v1/tools/awx-axi/run', headers: { 'x-artium-cli-version': '0.0.1' }, payload: { args: ['--help'] } })
      expect(outdatedCli.statusCode).toBe(426)
      expect(outdatedCli.json().error.code).toBe('CLI_OUTDATED')

      const login = issueLoginTokens(db, 'user-1')
      if (login.status !== 'authenticated') throw new Error('expected authenticated login')
      const missingResult = await app.inject({ method: 'GET', url: '/v1/results/awx-axi/token-create/missing-id', headers: { authorization: `Bearer ${login.accessToken}` } })
      expect(missingResult.statusCode).toBe(404)

      await app.listen({ port: 0, host: '127.0.0.1' })
      const address = app.server.address() as net.AddressInfo
      const upgradeResponse = await new Promise<string>((res, rej) => {
        const socket = net.connect(address.port, '127.0.0.1', () => socket.write('GET /v1/tools/proxmox-axi/streams/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'))
        let data = ''
        socket.on('data', chunk => { data += chunk.toString() })
        socket.on('end', () => res(data))
        socket.on('error', rej)
      })
      expect(upgradeResponse).toContain('403 Forbidden')
    } finally { await app.close(); db.close() }
  })
})
