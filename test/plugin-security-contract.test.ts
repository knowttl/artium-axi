import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import inspector from 'node:inspector'
import { tmpdir } from 'node:os'
import { basename, join, relative, resolve } from 'node:path'
import net from 'node:net'
import type { FastifyInstance } from 'fastify'
import ts from 'typescript'
import { afterEach, describe, expect, test } from 'vitest'
import { createApp } from '../src/server/app.js'
import { createKubernetesAdapter } from '../src/server/adapters/kubernetes.js'
import { createProxmoxAdapter } from '../src/server/adapters/proxmox.js'
import { createShodanAdapter } from '../src/server/adapters/shodan.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { browserCookie, createBrowserSession, readBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation, issueLoginTokens } from '../src/server/auth/tokens.js'
import { mintConfirmation } from '../src/server/admin/confirmation-token.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, type BrowserShell, type MountedShell, type RoutePlugin } from '../src/server/shell.js'
import { openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'
import { createPluginApp } from './fixtures/plugin-app.js'
import { createRunnerTestAdapter } from './fake-tool/tool.js'

const tempDirs: string[] = []
afterEach(() => { while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true }) })
async function setupDb() {
  const dir = mkdtempSync(join(tmpdir(), 'artium-contract-')), keys = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') }), db = openStore(join(dir, 'artium.sqlite'), keys)
  tempDirs.push(dir)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('admin-1', 'admin', 'Admin', 'hash', 1, 0), ('user-1', 'operator', 'Operator', 'hash', 0, 0);
    INSERT INTO roles (id, name) VALUES ('role-1', 'ops'); INSERT INTO user_roles (user_id, role_id) VALUES ('admin-1', 'role-1'), ('user-1', 'role-1');
    INSERT INTO role_tools (role_id, tool) VALUES ('role-1', 'falcon-axi'), ('role-1', 'awx-axi'), ('role-1', 'proxmox-axi'), ('role-1', 'kubernetes-axi'), ('role-1', 'shodan-axi');
    UPDATE tools SET enabled = 1 WHERE name IN ('falcon-axi', 'awx-axi', 'proxmox-axi', 'kubernetes-axi', 'shodan-axi')`)
  const store = new FakeCredentialStore([]).seed(db), source = { getCredential: async () => ({ clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }) }, adapter = createRunnerTestAdapter(source)
  return { db, resolver: new SharedIdentityResolver(store, db), audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(dir, 'calls')), adapter, fullAdapters: [adapter, createProxmoxAdapter(source), await createKubernetesAdapter(source), createShodanAdapter(source)], sshHosts: new SshHosts(db, keys), sshExecution: { provider: keys, writeLog: join(dir, 'ssh.log') } }
}
function typecheckVirtual(source: string) {
  const root = resolve('.'), virtualFile = join(root, 'test/__virtual_contract_check__.ts'), parsed = ts.parseJsonConfigFileContent(ts.readConfigFile(join(root, 'tsconfig.json'), ts.sys.readFile).config, ts.sys, root)
  const host = ts.createCompilerHost(parsed.options), origGet = host.getSourceFile.bind(host), origExists = host.fileExists.bind(host)
  host.getSourceFile = (f, l, e, c) => resolve(f) === virtualFile ? ts.createSourceFile(f, source, l) : origGet(f, l, e, c); host.fileExists = f => resolve(f) === virtualFile || origExists(f)
  const program = ts.createProgram([virtualFile], parsed.options, host)
  return ts.getPreEmitDiagnostics(program, program.getSourceFile(virtualFile)).map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
}

const walkServerFiles = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walkServerFiles(join(dir, e.name)) : /\.(?:[cm]?[jt]sx?)$/.test(e.name) ? [join(dir, e.name)] : [])

function findRestrictedImports(filePath: string, text = readFileSync(filePath, 'utf8')) {
  const source = ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true), fastify: string[] = [], authorizeAdmin: string[] = []
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const mod = node.moduleSpecifier.text, ic = node.importClause, b = ic?.namedBindings
      if (mod === 'fastify' && !ic) fastify.push('side-effect import "fastify"')
      else if (mod === 'fastify' && ic && !ic.isTypeOnly) {
        if (ic.name) fastify.push(`default import "${ic.name.text}" from "fastify"`)
        if (b && ts.isNamespaceImport(b)) fastify.push(`namespace import "* as ${b.name.text}" from "fastify"`)
        else if (b && ts.isNamedImports(b)) { if (!b.elements.length) fastify.push('empty import from "fastify"'); else for (const el of b.elements) if (!el.isTypeOnly) fastify.push(`named import "${el.propertyName?.text ?? el.name.text}" from "fastify"`) }
      } else if (mod.endsWith('authorize-admin.js') && ic && !ic.isTypeOnly && b) {
        if (ts.isNamespaceImport(b)) authorizeAdmin.push(`namespace import "* as ${b.name.text}" from "${mod}"`)
        else for (const el of b.elements) if (!el.isTypeOnly && (el.propertyName?.text ?? el.name.text) === 'createAuthorizeAdmin') authorizeAdmin.push(`value import "createAuthorizeAdmin" from "${mod}"`)
      }
    } else if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === 'fastify') {
      const ec = node.exportClause
      if (!ec || ts.isNamespaceExport(ec)) fastify.push(ec ? `namespace re-export "* as ${ec.name.text}" from "fastify"` : 'star re-export from "fastify"')
      else { if (!ec.elements.length) fastify.push('empty re-export from "fastify"'); else for (const el of ec.elements) if (!el.isTypeOnly) fastify.push(`re-export "${el.propertyName?.text ?? el.name.text}" from "fastify"`) }
    } else if (ts.isCallExpression(node) && node.arguments[0]) {
      const unwrap = (n: ts.Expression): ts.Expression => ts.isParenthesizedExpression(n) ? unwrap(n.expression) : n, arg = unwrap(node.arguments[0]), callee = unwrap(node.expression), inner = ts.isCallExpression(callee) ? unwrap(callee.expression) : undefined
      const spec = ts.isStringLiteralLike(arg) ? arg.text : undefined, isReq = (ts.isIdentifier(callee) && callee.text === 'require') || (inner !== undefined && ((ts.isIdentifier(inner) && inner.text === 'createRequire') || (ts.isPropertyAccessExpression(inner) && inner.name.text === 'createRequire')))
      if (callee.kind === ts.SyntaxKind.ImportKeyword) { if (spec === 'fastify') fastify.push('dynamic import("fastify")'); else if (spec?.endsWith('authorize-admin.js')) authorizeAdmin.push(`dynamic import("${spec}")`) }
      else if (spec === 'fastify' && isReq) fastify.push('require("fastify")')
    }
    ts.forEachChild(node, visit)
  }
  visit(source); return { fastify, authorizeAdmin }
}

void function _pluginAppTypeContract(shell: MountedShell, browserShell: BrowserShell) {
  const { app } = shell, sharedOpts = { schema: {}, errorHandler() {} }
  // @ts-expect-error
  app.addHook('onRoute', () => {})
  // @ts-expect-error
  app.setNotFoundHandler(() => {})
  // @ts-expect-error
  browserShell.app.addHook('onRoute', () => {})
  // @ts-expect-error
  browserShell.app.setNotFoundHandler(() => {})
  // @ts-expect-error
  const raw: FastifyInstance = app; void raw
  // @ts-expect-error
  app.get('/a', async () => ({})).addHook('onRoute', () => {})
  // @ts-expect-error
  app.addHook('onSend', async (_req, _rep, payload) => payload).setNotFoundHandler(() => {})
  // @ts-expect-error
  app.register(async scoped => { scoped.addHook('onRoute', () => {}) })
  // @ts-expect-error
  app.register(async scoped => { scoped.setNotFoundHandler(() => {}) })
  // @ts-expect-error
  app.register(async () => {}, scoped => { scoped.setNotFoundHandler(() => {}); return {} })
  // @ts-expect-error
  app.register(async () => {}).after(() => {}).addHook('onRoute', () => {})
  // @ts-expect-error
  app.addHook('onRegister', scoped => { scoped.addHook('onRoute', () => {}) })
  // @ts-expect-error
  app.addHook('onClose', async scoped => { scoped.setNotFoundHandler(() => {}) })
  // @ts-expect-error
  app.get('/b', function () { this.setNotFoundHandler(() => {}) })
  // @ts-expect-error
  app.addHook('onRequest', function () { this.addHook('onRoute', () => {}) })
  // @ts-expect-error
  app.get('/h', { onRequest() { this.addHook('onRoute', () => {}) } }, async () => ({}))
  // @ts-expect-error
  app.get('/m', sharedOpts, async () => ({}))
  app.addHook('onRequest', async (request, reply) => { void request.id; void reply.statusCode }); app.addHook('preParsing', async (_req, _rep, payload) => payload)
  app.addHook('preValidation', (req, _rep, done) => { void req.url; done() }); app.addHook('preHandler', async () => {})
  app.addHook('preSerialization', async (_req, _rep, payload) => payload); app.addHook('onSend', async (_req, _rep, payload) => payload)
  app.addHook('onResponse', async (_req, reply) => { void reply.statusCode }); app.addHook('onError', async (_req, _rep, error) => { void error.message })
  app.addHook('onTimeout', async () => {}); app.addHook('onRequestAbort', async () => {}); app.addHook('onRegister', scoped => { scoped.get('/sub', async () => ({ ok: true })) })
  app.addHook('onReady', async () => {}); app.addHook('onListen', async () => {}); app.addHook('onClose', async () => {}); app.addHook('preClose', async () => {})
}

const allHookTypes = ['onRequest', 'preParsing', 'preValidation', 'preHandler', 'preSerialization', 'onSend', 'onResponse', 'onError', 'onTimeout', 'onRequestAbort', 'onClose', 'preClose', 'onReady', 'onListen', 'onRoute', 'onRegister'] as const
const hookClassifiers: Record<string, readonly [string, (s: string) => boolean][]> = {
  onRequest: [['delegationAccessAudit', s => s.includes('delegation-access')], ['browserCspHeaders', s => s.includes('styleNonce')], ['shellRequestGuard', s => s.includes('x-artium-request-id')]],
  preValidation: [['browserOriginCsrf', s => s.includes('csrfProtection')], ['confirmationGatePreValidation', s => s.includes('confirmation')]],
  onSend: [['confirmationGateOnSend', s => s.includes('nativeConfirmations')], ['reconcileProxmox', s => s.includes('proxmox.reconcile')], ['abortRevokedDelegatedReads', s => s.includes('delegatedReads')], ['proxmoxStreamsReconcile', s => s.includes('leases.values')], ['shodanSessionsReconcile', s => s.includes('pending.values') && s.includes('sessions.values')], ['shodanExportsReconcile', s => s.includes('pending.values') && s.includes('jobs.values')], ['shodanCollectionsReconcile', s => s.includes('plans.values') && s.includes('clearTimeout')], ['shodanWritesReconcile', s => s.includes('plans.values') && s.includes('discard')], ['kubernetesWorkspacesReconcile', s => s.includes('await reconcile()') && s.includes('return payload')], ['kubernetesSessionsReconcile', s => s.includes('sessions.values') && s.includes('access(session)')], ['sshExecutionsReconcile', s => s.includes('connections.reconcile')], ['transferRoutesOnSend', s => s.includes('active.get(request)') || s.includes('claimed')]],
  onResponse: [['browserLastSeen', s => s.includes('last_seen_at')]],
  onError: [['proxmoxStreamsOnError', s => s.includes('startsWith(prefix)')], ['shodanDenialsOnError', s => s.includes('prefixes.some')], ['kubernetesSessionsOnError', s => s.includes('/v1/tools/kubernetes-axi')], ['sshExecutionsOnError', s => s.includes('/v1/ssh/')], ['protectedResultTakeAudit', s => s.includes('protected-result-take')]],
  preClose: [['proxmoxStreamsPreClose', s => s.includes('leases.values')], ['shodanSessionsPreClose', s => s.includes('shutdown.map')], ['kubernetesWorkspacesPreClose', s => s.includes('workspaces.values')], ['kubernetesSessionsPreClose', s => s.includes('sessions.values') && s.includes('session.timer')], ['sshExecutionsPreClose', s => s.includes('connections.shutdown')], ['transferRoutesPreClose', s => s.includes('entries.values')], ['appPreClose', s => s.includes('proxmoxMonitor')]],
  onClose: [['deviceOnClose', s => s.includes('requests.clear')], ['ssoOnClose', s => s.includes('pending.clear')]],
}
function hookSourceNames(fns: readonly ((...args: unknown[]) => unknown)[]) {
  const session = new inspector.Session(), scripts = new Map<string, string>(), g = globalThis as Record<string, unknown>, key = '__artiumHookInspect'
  session.connect(); session.on('Debugger.scriptParsed', m => scripts.set(m.params.scriptId, m.params.url)); session.post('Debugger.enable'); g[key] = fns
  try {
    let arrId: string | undefined; const itemIds = new Map<string, string>()
    session.post('Runtime.evaluate', { expression: `globalThis.${key}` }, (_e, r) => { arrId = r?.result.objectId })
    if (arrId) session.post('Runtime.getProperties', { objectId: arrId, ownProperties: true }, (_e, r) => { for (const p of r?.result ?? []) if (/^\d+$/.test(p.name) && p.value?.objectId) itemIds.set(p.name, p.value.objectId) })
    return fns.map((_, i) => { let scriptId: string | undefined; const id = itemIds.get(String(i)); if (id) session.post('Runtime.getProperties', { objectId: id, internalProperties: true } as inspector.Runtime.GetPropertiesParameterType, (_e, r) => { scriptId = (r?.internalProperties?.find(p => p.name === '[[FunctionLocation]]')?.value?.value as { scriptId?: string } | undefined)?.scriptId }); return basename((scriptId ? scripts.get(scriptId) ?? '' : '').split('?')[0] ?? '').replace(/\.(?:ts|js)$/, '') })
  } finally { delete g[key]; session.disconnect() }
}
const classifyHook = (phase: string, fn: (...args: unknown[]) => unknown) => fn.name === 'fastifyCookieHandler' || fn.name === 'fastifyCookieOnSendHandler' ? fn.name : hookClassifiers[phase]?.find(([, m]) => m(fn.toString()))?.[0] ?? (fn.name || `anon:${fn.toString().slice(0, 40).replace(/\s+/g, ' ')}`)
const expectedMainHooks: Record<(typeof allHookTypes)[number], readonly string[]> = {
  onRequest: ['delegationAccessAudit', 'fastifyCookieHandler', 'browserCspHeaders', 'shellRequestGuard'], preParsing: [], preValidation: ['browserOriginCsrf', 'confirmationGatePreValidation'], preHandler: [], preSerialization: [],
  onSend: ['fastifyCookieOnSendHandler', 'confirmationGateOnSend', 'reconcileProxmox', 'abortRevokedDelegatedReads', 'proxmoxStreamsReconcile', 'shodanSessionsReconcile', 'shodanCollectionsReconcile', 'shodanWritesReconcile', 'shodanExportsReconcile', 'kubernetesWorkspacesReconcile', 'kubernetesSessionsReconcile', 'sshExecutionsReconcile', 'transferRoutesOnSend'],
  onResponse: ['browserLastSeen'], onError: ['proxmoxStreamsOnError', 'shodanDenialsOnError', 'kubernetesSessionsOnError', 'sshExecutionsOnError', 'protectedResultTakeAudit'], onTimeout: [], onRequestAbort: [], onClose: ['deviceOnClose', 'ssoOnClose'],
  preClose: ['proxmoxStreamsPreClose', 'shodanSessionsPreClose', 'kubernetesWorkspacesPreClose', 'kubernetesSessionsPreClose', 'sshExecutionsPreClose', 'transferRoutesPreClose', 'appPreClose'],
  onReady: ['proxmox-streams', 'shodan-sessions', 'shodan-collections', 'shodan-writes', 'shodan-exports', 'kubernetes-workspaces', 'kubernetes-sessions', 'app', 'transfer-routes'], onListen: [], onRoute: [], onRegister: [],
}

describe('plugin security contract', () => {
  test('compile-time shell brands reject unguarded browser plugins, raw Fastify registration, and authorizeAdmin on bearer-only shells', async () => {
    const bDecl = `import type Database from 'better-sqlite3'; import type { Audit } from '../src/server/audit/audit.js'; import type { AuthAttempts } from '../src/server/auth/attempts.js'; import { registerBrowser } from '../src/server/auth/browser.js'; declare const db: Database.Database, audit: Audit, attempts: AuthAttempts;`
    for (const [name, valid, code] of [
      ['valid-shell-and-browser-mount', true, `import { createServerShell, type BrowserShell, type MountedShell, type RoutePlugin } from '../src/server/shell.js'; type Deps = { readonly tag: string }; declare const s: ReturnType<typeof createServerShell>, deps: Deps; const p: RoutePlugin<Deps, MountedShell> = { name: 'p', prefixes: ['/v1/p'], register(m, d) { m.app.get('/v1/p', async () => ({ t: d.tag })) } }; const bp: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(b) { b.app.get('/v1/admin/x', async r => ({ u: b.services.authorizeAdmin(r) })) } }; s.mount(p, deps); const bs = s.installBrowserSecurity(); bs.mount(bp); bs.mount(p, deps)`],
      ['browser-plugin-on-bearer-shell', false, `import { createServerShell, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'; declare const s: ReturnType<typeof createServerShell>; const bp: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(b) { b.app.get('/v1/admin/x', async r => ({ u: b.services.authorizeAdmin(r) })) } }; s.mount(bp)`],
      ['raw-fastify-plugin-register', false, `import type { FastifyInstance } from 'fastify'; import type { MountedShell, RoutePlugin } from '../src/server/shell.js'; type Deps = { readonly tag: string }; declare const raw: FastifyInstance, p: RoutePlugin<Deps, MountedShell>, deps: Deps; p.register(raw, deps)`],
      ['authorizeAdmin-on-mounted-shell', false, `import type { MountedShell, RoutePlugin } from '../src/server/shell.js'; export const bad: RoutePlugin<void, MountedShell> = { name: 'bad', prefixes: ['/v1/bad'], register(s) { s.app.get('/v1/bad', async r => s.services.authorizeAdmin(r)) } }`],
      ['registerBrowser-raw-fastify', false, `${bDecl} import type { FastifyInstance } from 'fastify'; declare const raw: FastifyInstance; registerBrowser(raw, db, audit, attempts, async () => undefined, [])`],
      ['registerBrowser-mounted-shell', false, `${bDecl} import type { MountedShell } from '../src/server/shell.js'; declare const s: MountedShell; registerBrowser(s, db, audit, attempts, async () => undefined, [])`],
      ['registerBrowser-browser-shell', true, `${bDecl} import type { BrowserShell } from '../src/server/shell.js'; declare const bs: BrowserShell; registerBrowser(bs, db, audit, attempts, async () => undefined, [])`],
      ['createAuthorizeAdmin-raw-deps', false, `import type Database from 'better-sqlite3'; import type { Audit } from '../src/server/audit/audit.js'; import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'; declare const db: Database.Database, audit: Audit; createAuthorizeAdmin(db, audit)`],
      ['createAuthorizeAdmin-mounted-shell', false, `import type { MountedShell } from '../src/server/shell.js'; import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'; declare const s: MountedShell; createAuthorizeAdmin(s)`],
      ['createAuthorizeAdmin-browser-shell', true, `import type { BrowserShell } from '../src/server/shell.js'; import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'; declare const bs: BrowserShell; createAuthorizeAdmin(bs)`],
    ] as const) { const d = typecheckVirtual(code); if (valid) expect(d, name).toEqual([]); else expect(d.length, name).toBeGreaterThan(0) }
    const { db, audit } = await setupDb(), browserShell = createServerShell({ db, audit, environment: {} }).installBrowserSecurity()
    browserShell.mount({ name: 'admin-probe', prefixes: ['/v1/admin/probe'], register(s) { s.app.post('/v1/admin/probe', async r => ({ actor: s.services.authorizeAdmin(r) })) } } satisfies RoutePlugin<void, BrowserShell>)
    await browserShell.app.ready()
    try {
      const res = await browserShell.app.inject({ method: 'POST', url: '/v1/admin/probe', headers: { cookie: `${browserCookie}=${createBrowserSession(db, 'admin-1', 'csrf-secret').id}` }, payload: {} })
      expect(res.statusCode).toBe(403); expect(res.json().error.code).toBe('CSRF_INVALID'); expect(res.headers['content-security-policy']).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
    } finally { await browserShell.app.close(); db.close() }
  }, 30000)

  test('import check restricts Fastify factory and createAuthorizeAdmin value imports to shell.ts', () => {
    const checks = (['fastify', 'authorizeAdmin'] as const).map(key => ({ key, violations: [] as string[], shellFound: false }))
    for (const file of walkServerFiles(resolve('src/server'))) {
      const rel = relative(resolve('.'), file), result = findRestrictedImports(file)
      for (const c of checks) { if (rel === 'src/server/shell.ts') c.shellFound = result[c.key].length > 0; else if (result[c.key].length > 0) c.violations.push(`${rel}: ${result[c.key].join(', ')}`) }
    }
    for (const c of checks) { expect(c.shellFound, `shell.ts must contain ${c.key}`).toBe(true); expect(c.violations, `forbidden ${c.key} outside shell.ts`).toEqual([]) }
    for (const [name, bad, src] of [['barrel', true, `export { default as Fastify } from 'fastify'`], ['star', true, `export * from 'fastify'`], ['ns', true, `export * as f from 'fastify'`], ['dyn-opts', true, `import('fastify', { with: {} })`], ['paren-dyn', true, `import(('fastify'))`], ['paren-req', true, `require(('fastify'))`], ['create-require', true, `createRequire(import.meta.url)('fastify')`], ['empty-import', true, `import {} from 'fastify'`], ['empty-export', true, `export {} from 'fastify'`], ['type-only', false, `import type {} from 'fastify'\nimport { type FastifyRequest } from 'fastify'\nexport type { FastifyInstance } from 'fastify'\nexport { type FastifyReply } from 'fastify'`]] as const) expect(findRestrictedImports('src/server/seeded.ts', src).fastify.length > 0, name).toBe(bad)
  })

  test('shell.mount rejects routes outside declared prefixes, refuses root-app routes outside plugins, and preserves native after and register overloads', async () => {
    const { db, audit } = await setupDb()
    try {
      const ok = async () => ({ ok: true }), valid: RoutePlugin = { name: 'unique', prefixes: ['/v1/unique'], register(m) { m.app.get('/v1/unique', ok) } }, dupShell = createServerShell({ db, audit, environment: {} })
      dupShell.mount(valid); expect(() => dupShell.mount(valid)).toThrow(/already mounted/); await dupShell.app.close()
      for (const [name, method, url, register] of [
        ['direct-get', /GET/, '/v1/forbidden', m => { m.app.get('/v1/forbidden', ok) }], ['boundary', /GET/, '/allowed-other', m => { m.app.get('/allowed-other', ok) }],
        ['trace-shorthand', /TRACE/, '/outside', m => { m.app.trace('/outside', ok) }], ['query-shorthand', /QUERY/, '/outside', m => { m.app.query('/outside', ok) }],
        ['route-method-array', /GET/, '/outside', m => { m.app.route({ method: ['GET', 'POST'], url: '/outside', handler: ok }) }],
        ['register-options-callback', /GET/, '/outside', m => { m.app.register(async () => {}, p => { p.get('/outside', ok); return {} }) }],
        ['onRegister-hook', /GET/, '/outside', m => { m.app.addHook('onRegister', i => { i.get('/outside', ok) }); m.app.register(async () => {}) }],
        ['deferred-register', /GET/, '/outside', m => { m.app.register(async s => { s.get('/outside', ok) }) }],
        ['chained-register', /GET/, '/outside', m => { m.app.register(async s => { s.get('/allowed/one', ok) }).register(async s => { s.get('/outside', ok) }) }],
        ['after-chained-register', /GET/, '/outside', m => { m.app.register(async s => { s.get('/allowed/two', ok) }).after(() => {}).register(async s => { s.get('/outside', ok) }) }],
        ['nested-chained-register', /GET/, '/outside', m => { m.app.register(async o => { o.register(async i => { i.get('/allowed/nested', ok) }).register(async i => { i.get('/outside', ok) }) }) }],
        ['promise-plugin-outside', /GET/, '/outside', m => { m.app.register(Promise.resolve({ default: async (s: typeof m.app) => { s.get('/outside', ok) } })) }],
      ] as readonly [string, RegExp, string, RoutePlugin['register']][]) {
        const s = createServerShell({ db, audit, environment: {} }); let caught: unknown
        try { s.mount({ name, prefixes: ['/allowed'], register }); await s.app.ready() } catch (err) { caught = err } finally { await s.app.close().catch(() => {}) }
        expect(caught, `${name} must fail boot`).toBeInstanceOf(Error); const msg = (caught as Error).message
        expect(msg, name).toContain(name); expect(msg, name).toMatch(method); expect(msg, name).toContain(url); expect(msg, name).toMatch(/outside declared prefixes/)
      }
      for (const [name, pattern, setup] of [
        ['root-bare', /GET \/v1\/rogue.*outside a plugin/, s => { s.app.get('/v1/rogue', ok) }], ['root-after-mount', /POST \/v1\/rogue.*outside a plugin/, s => { s.mount(valid); s.app.post('/v1/rogue', ok) }],
        ['root-after-browser', /GET \/v1\/rogue.*outside a plugin/, s => { s.installBrowserSecurity().app.get('/v1/rogue', ok) }], ['root-register', /GET \/v1\/rogue.*outside a plugin/, s => { s.app.register(async scoped => { scoped.get('/v1/rogue', ok) }) }],
      ] as readonly [string, RegExp, (s: ReturnType<typeof createServerShell>) => void][]) {
        const s = createServerShell({ db, audit, environment: {} }); let caught: unknown
        try { setup(s); await s.app.ready() } catch (err) { caught = err } finally { await s.app.close().catch(() => {}) }
        expect(caught, `${name} must fail boot`).toBeInstanceOf(Error); expect((caught as Error).message, name).toMatch(pattern)
      }
      const afterShell = createServerShell({ db, audit, environment: {} }); let seenAfterError: string | undefined
      afterShell.mount({ name: 'after-arity', prefixes: ['/allowed'], register(m) { m.app.register(async () => { throw new Error('plugin-boom') }).after(err => { seenAfterError = err?.message }) } })
      await afterShell.app.ready(); expect(seenAfterError).toBe('plugin-boom'); await afterShell.app.close()
      const promiseShell = createServerShell({ db, audit, environment: {} })
      promiseShell.mount({ name: 'promise-plugin-valid', prefixes: ['/allowed'], register(m) { m.app.register(Promise.resolve({ default: async (s: typeof m.app) => { s.get('/allowed/async', ok) } })) } })
      const promiseRes = await promiseShell.app.inject({ method: 'GET', url: '/allowed/async' }); expect(promiseRes.statusCode).toBe(200); expect(promiseRes.json()).toEqual({ ok: true }); await promiseShell.app.close()
    } finally { db.close() }
  })

  test('Fastify hook lists across all hook types on booted createApp with all conditional adapters match main exactly', async () => {
    const { db, resolver, audit, runner, adapter, fullAdapters, sshHosts, sshExecution } = await setupDb()
    const app = createApp({ db, audit, runner, resolver, adapters: fullAdapters, sshHosts, sshExecution, environment: {} })
    try {
      await app.ready()
      const hooksObj = (app as unknown as Record<symbol, Record<string, ((...args: unknown[]) => unknown)[]>>)[Object.getOwnPropertySymbols(app).find(s => s.description === 'fastify.hooks')!]!
      const onCloseHooks = (app as unknown as Record<symbol, ((...args: unknown[]) => unknown)[]>)[Symbol.for('artium.onCloseHooks')] ?? []
      expect(Object.fromEntries(allHookTypes.map(p => [p, p === 'onReady' ? hookSourceNames(hooksObj.onReady ?? []) : (p === 'onClose' ? onCloseHooks : hooksObj[p] ?? []).map(fn => classifyHook(p, fn))]))).toEqual(expectedMainHooks)
      const cookieHeader = `${browserCookie}=${createBrowserSession(db, 'admin-1', 'csrf-secret-value').id}`, delegationId = randomUUID(), exchanged = exchangeDelegation(db, createDelegation(db, 'user-1', { label: 'contract-delegation', scope: { tools: [{ tool: 'falcon-axi', commands: ['detection list'] }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 60_000 }, [adapter], delegationId).token)
      for (const row of [
        { name: 'proxy-browser', req: async () => ({ method: 'POST' as const, url: '/v1/tools/falcon-axi/run', headers: { cookie: cookieHeader, 'x-forwarded-for': '203.0.113.9' }, payload: { args: ['--help'] } }), status: 400, code: 'PROXY_HEADERS_UNTRUSTED', check: (res: Awaited<ReturnType<typeof app.inject>>) => { expect(res.headers['x-artium-request-id']).toBeTruthy(); expect(res.headers['content-security-policy']).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/); expect(res.headers['cache-control']).toBe('no-store') } },
        { name: 'proxy-delegated', req: async () => ({ method: 'POST' as const, url: '/v1/tools/falcon-axi/run', headers: { authorization: `Bearer ${exchanged.accessToken}`, 'x-forwarded-for': '203.0.113.9' }, payload: { args: ['detection', 'list'] } }), status: 400, code: 'PROXY_HEADERS_UNTRUSTED', check: () => { expect(audit.query({ event: 'delegation-access', delegationId, limit: 10 }).records.some(r => r.outcome === 'success')).toBe(true) } },
        { name: 'pre-validation-csrf', req: async () => ({ method: 'POST' as const, url: '/v1/account/sessions/revoke', headers: { cookie: cookieHeader }, payload: {} }), status: 403, code: 'CSRF_INVALID' },
        { name: 'native-confirmation', req: async () => {
          const loginPage = await app.inject({ method: 'GET', url: '/login' }), csrfCookie = loginPage.cookies.find(c => c.name === '_csrf')!, csrfMatch = /name="_csrf"[^>]*value="([^"]+)"|value="([^"]+)"[^>]*name="_csrf"/.exec(loginPage.body), tokenValue = csrfMatch?.[1] ?? csrfMatch?.[2]
          expect(tokenValue).toBeTruthy(); const formSession = createBrowserSession(db, 'admin-1', csrfCookie.value), confirmToken = mintConfirmation(readBrowserSession(db, formSession.id).id, 'POST', '/v1/account/sessions/revoke', '')
          return { method: 'POST' as const, url: '/v1/account/sessions/revoke', headers: { cookie: `${browserCookie}=${formSession.id}; _csrf=${csrfCookie.value}`, origin: 'http://localhost:80', 'content-type': 'application/x-www-form-urlencoded' }, payload: `_csrf=${encodeURIComponent(tokenValue!)}&_confirm=${encodeURIComponent(confirmToken)}` }
        }, status: 303, check: (res: Awaited<ReturnType<typeof app.inject>>) => { expect(res.headers.location).toBe('/account') } },
      ]) { const res = await app.inject(await row.req()); expect(res.statusCode, row.name).toBe(row.status); if (row.code) expect(res.json().error.code, row.name).toBe(row.code); row.check?.(res) }
    } finally { await app.close(); db.close() }
  })

  test('createPluginApp enforces global shell security invariants and installs upgrade listener only when an upgrade prefix is registered', async () => {
    const { db, resolver, audit, runner, adapter } = await setupDb(), probePlugin: RoutePlugin = { name: 'probe', prefixes: ['/v1/probe'], register(s) { s.app.post('/v1/probe', async () => ({ ok: true })) } }
    const app = createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(probePlugin) } })
    try {
      expect(app.server.listenerCount('upgrade')).toBe(0)
      for (const [name, req, status, code, checkRequestId] of [
        ['not-found', { method: 'GET', url: '/v1/does-not-exist' }, 404, 'NOT_FOUND', true], ['untrusted-proxy', { method: 'POST', url: '/v1/probe', headers: { 'x-forwarded-for': '203.0.113.5' }, payload: {} }, 400, 'PROXY_HEADERS_UNTRUSTED', false], ['outdated-cli', { method: 'POST', url: '/v1/probe', headers: { 'x-artium-cli-version': '0.0.1' }, payload: {} }, 426, 'CLI_OUTDATED', false],
      ] as const) { const res = await app.inject(req); expect(res.statusCode, name).toBe(status); if (checkRequestId) expect(res.headers['x-artium-request-id'], name).toBeTruthy(); if (code) expect(res.json().error.code, name).toBe(code) }
    } finally { await app.close() }
    const fullApp = createApp({ db, audit, runner, resolver, adapters: [adapter], environment: {} }), login = issueLoginTokens(db, 'user-1')
    if (login.status !== 'authenticated') throw new Error('expected authenticated login')
    try { const missing = await fullApp.inject({ method: 'GET', url: '/v1/results/awx-axi/token-create/missing-id', headers: { authorization: `Bearer ${login.accessToken}` } }); expect(missing.statusCode).toBe(404); expect(audit.query({ event: 'protected-result-take', limit: 10 }).records.some(r => r.target_id === 'missing-id' && r.outcome === 'NOT_FOUND')).toBe(true) } finally { await fullApp.close() }
    const upgradeApp = createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(probePlugin); shell.registerUpgradePrefix('/v1/tools/kubernetes-axi/sessions/') } })
    try { expect(upgradeApp.server.listenerCount('upgrade')).toBe(1); await upgradeApp.listen({ port: 0, host: '127.0.0.1' }); expect(await new Promise<string>((res, rej) => { const socket = net.connect((upgradeApp.server.address() as net.AddressInfo).port, '127.0.0.1', () => socket.write('GET /v1/tools/proxmox-axi/streams/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')); let data = ''; socket.on('data', c => { data += c.toString() }); socket.on('end', () => res(data)); socket.on('error', rej) })).toContain('403 Forbidden') } finally { await upgradeApp.close(); db.close() }
  })
})
