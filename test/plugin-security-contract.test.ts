import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import inspector from 'node:inspector'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'
import net from 'node:net'
import ts from 'typescript'
import { afterEach, describe, expect, test } from 'vitest'
import { createApp } from '../src/server/app.js'
import { createKubernetesAdapter } from '../src/server/adapters/kubernetes.js'
import { createProxmoxAdapter } from '../src/server/adapters/proxmox.js'
import { createShodanAdapter } from '../src/server/adapters/shodan.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { browserCookie, createBrowserSession, readBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation } from '../src/server/auth/tokens.js'
import { mintConfirmation } from '../src/server/admin/confirmation-token.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'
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

function scanServerFile(filePath: string, content = readFileSync(filePath, 'utf8'), files: Record<string, string> = {}) {
  const source = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true)
  const hits = { fastify: [] as string[], authorizeAdmin: [] as string[], onRoute: [] as string[], onRouteMutation: [] as string[], notFound: [] as string[] }
  const factoryIds = new Set<string>(), namespaceIds = new Set<string>(), moduleCache = new Map<string, Scope>()
  type Binding = { node?: ts.Node; scope: Scope }; type Scope = { file: string; parent?: Scope; bindings: Map<string, Binding> }
  const lineOf = (n: ts.Node) => { const sf = n.getSourceFile(); return sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1 }
  const unwrap = (e: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isTypeAssertionExpression(e) || ts.isNonNullExpression(e)) ? unwrap(e.expression) : e
  const lookup = (s: Scope | undefined, k: string): Binding | undefined => !s ? undefined : s.bindings.has(k) ? s.bindings.get(k) : lookup(s.parent, k)
  const propKey = (name: ts.PropertyName, s: Scope) => ts.isComputedPropertyName(name) ? resolveStr(name.expression, s) : name.getText(name.getSourceFile()).replace(/^['"]|['"]$/g, '')
  const loadModule = (fromFile: string, spec: string): Scope | undefined => {
    if (!spec.startsWith('.')) return undefined
    const base = resolve(dirname(fromFile), spec.replace(/\.(?:[cm]?js)$/, ''))
    for (const cand of [resolve(dirname(fromFile), spec), `${base}.ts`, `${base}.tsx`, `${base}.js`, `${base}/index.ts`]) {
      const txt = files[cand] ?? files[relative(resolve('.'), cand)] ?? (existsSync(cand) ? readFileSync(cand, 'utf8') : undefined)
      if (txt === undefined) continue
      return moduleCache.get(cand) ?? (moduleCache.set(cand, childScope(ts.createSourceFile(cand, txt, ts.ScriptTarget.Latest, true), undefined, cand)), moduleCache.get(cand)!)
    }
  }
  const resolveKey = (k: string, s: Scope, seen: Set<string>): Binding => {
    const key = `${s.file}:${k}`, b = !seen.has(key) ? lookup(s, k) : undefined
    if (!b?.node) return { node: undefined, scope: b?.scope ?? s }
    seen.add(key)
    if (ts.isImportSpecifier(b.node) || ts.isExportSpecifier(b.node)) {
      const mod = (ts.isImportSpecifier(b.node) ? b.node.parent.parent.parent.moduleSpecifier : b.node.parent.parent.moduleSpecifier) as ts.StringLiteral | undefined
      const ms = mod ? loadModule(b.scope.file, mod.text) : undefined; return ms ? resolveKey((b.node.propertyName ?? b.node.name).text, ms, seen) : { node: undefined, scope: b.scope }
    }
    if (ts.isImportClause(b.node)) { const ms = loadModule(b.scope.file, (b.node.parent.moduleSpecifier as ts.StringLiteral).text); return ms ? resolveKey('default', ms, seen) : { node: undefined, scope: b.scope } }
    return ts.isExpression(b.node) ? resolveNode(b.node, b.scope, seen) : b
  }
  const resolveNode = (e: ts.Expression, s: Scope, seen = new Set<string>()): Binding => {
    const u = unwrap(e)
    if (ts.isPropertyAccessExpression(u) || ts.isElementAccessExpression(u)) {
      const obj = resolveNode(u.expression, s, seen), key = propOf(u, s)
      if (obj.node && ts.isNamespaceImport(obj.node) && key) { const ms = loadModule(obj.scope.file, (obj.node.parent.parent.moduleSpecifier as ts.StringLiteral).text); return ms ? resolveKey(key, ms, seen) : { node: undefined, scope: obj.scope } }
      const p = obj.node && ts.isObjectLiteralExpression(obj.node) && key ? obj.node.properties.find(x => x.name && propKey(x.name, obj.scope) === key) : undefined
      if (p) return ts.isMethodDeclaration(p) ? { node: p, scope: obj.scope } : ts.isPropertyAssignment(p) ? resolveNode(p.initializer, obj.scope, seen) : ts.isShorthandPropertyAssignment(p) ? resolveNode(p.name, obj.scope, seen) : { node: undefined, scope: obj.scope }
    }
    return ts.isIdentifier(u) && lookup(s, u.text) ? resolveKey(u.text, s, seen) : { node: u, scope: s }
  }
  const resolveStr = (e: ts.Expression, s: Scope) => { const n = resolveNode(e, s).node; return n && ts.isStringLiteralLike(n) ? n.text : undefined }
  const propOf = (e: ts.Expression, s: Scope) => { const u = unwrap(e); return ts.isPropertyAccessExpression(u) ? u.name.text : ts.isElementAccessExpression(u) ? resolveStr(u.argumentExpression, s) : ts.isIdentifier(u) ? u.text : undefined }
  const bindName = (scope: Scope, name: ts.BindingName, init?: ts.Expression) => { if (ts.isIdentifier(name)) scope.bindings.set(name.text, { node: init ? unwrap(init) : undefined, scope }); else for (const el of name.elements) if (!ts.isOmittedExpression(el)) bindName(scope, el.name, el.initializer) }
  const childScope = (node: ts.Node, parent?: Scope, file = parent?.file ?? filePath): Scope => {
    const scope: Scope = { file, parent, bindings: new Map() }
    if (ts.isFunctionLike(node)) { if (ts.isFunctionExpression(node) && node.name) scope.bindings.set(node.name.text, { node, scope }); for (const p of node.parameters) bindName(scope, p.name, p.initializer) }
    if (ts.isCatchClause(node) && node.variableDeclaration) bindName(scope, node.variableDeclaration.name)
    if ((ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node)) && node.initializer && ts.isVariableDeclarationList(node.initializer)) for (const d of node.initializer.declarations) bindName(scope, d.name, d.initializer)
    for (const st of ts.isSourceFile(node) || ts.isBlock(node) || ts.isModuleBlock(node) || ts.isCaseClause(node) || ts.isDefaultClause(node) ? node.statements : []) {
      if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name) scope.bindings.set(st.name.text, { node: st, scope })
      if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.modifiers?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)) scope.bindings.set('default', { node: st, scope })
      if (ts.isExportAssignment(st)) scope.bindings.set('default', { node: unwrap(st.expression), scope })
      if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) bindName(scope, d.name, d.initializer)
      if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && st.importClause && !st.importClause.isTypeOnly) {
        if (st.importClause.name) scope.bindings.set(st.importClause.name.text, { node: st.importClause, scope })
        const b = st.importClause.namedBindings; if (b && ts.isNamespaceImport(b)) scope.bindings.set(b.name.text, { node: b, scope })
        else if (b && ts.isNamedImports(b)) for (const el of b.elements) if (!el.isTypeOnly) scope.bindings.set(el.name.text, { node: el, scope })
      }
      if (ts.isExportDeclaration(st) && st.exportClause && ts.isNamedExports(st.exportClause)) for (const el of st.exportClause.elements) if (!el.isTypeOnly) scope.bindings.set(el.name.text, { node: st.moduleSpecifier ? el : (el.propertyName ?? el.name), scope })
    }
    return scope
  }
  const nextOf = (n: ts.Node, s: Scope) => (ts.isBlock(n) || ts.isModuleBlock(n) || ts.isFunctionLike(n) || ts.isCaseClause(n) || ts.isDefaultClause(n) || ts.isCatchClause(n) || ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n)) ? childScope(n, s) : s
  const scanOnRouteCb = (n: ts.Node, s: Scope) => {
    const next = nextOf(n, s)
    if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      const left = unwrap(n.left), prop = (ts.isPropertyAccessExpression(left) || ts.isElementAccessExpression(left)) ? propOf(left, next) : undefined
      if (prop === 'url' || prop === 'prefix') hits.onRouteMutation.push(`line ${lineOf(n)}: assigns route.${prop} inside onRoute hook`)
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression) && n.expression.expression.text === 'Object' && n.expression.name.text === 'assign') {
      for (const arg of n.arguments.slice(1)) if (ts.isObjectLiteralExpression(arg) && arg.properties.some(p => ['url', 'prefix'].includes((p.name && propKey(p.name, next)) ?? ''))) hits.onRouteMutation.push(`line ${lineOf(n)}: Object.assign mutates route url/prefix inside onRoute hook`)
    }
    ts.forEachChild(n, c => scanOnRouteCb(c, next))
  }
  const visit = (node: ts.Node, scope: Scope) => {
    const nextScope = nextOf(node, scope)
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.importClause && !node.importClause.isTypeOnly) {
      const mod = node.moduleSpecifier.text, b = node.importClause.namedBindings
      if (mod === 'fastify') {
        if (node.importClause.name) { factoryIds.add(node.importClause.name.text); hits.fastify.push(`default import "${node.importClause.name.text}" from "fastify"`) }
        if (b && ts.isNamespaceImport(b)) { namespaceIds.add(b.name.text); hits.fastify.push(`namespace import "* as ${b.name.text}" from "fastify"`) }
        else if (b && ts.isNamedImports(b)) for (const el of b.elements) if (!el.isTypeOnly && ['fastify', 'default'].includes(el.propertyName?.text ?? el.name.text)) { factoryIds.add(el.name.text); hits.fastify.push(`named factory import "${el.propertyName?.text ?? el.name.text}" from "fastify"`) }
      } else if (mod.endsWith('authorize-admin.js')) {
        if (b && ts.isNamespaceImport(b)) hits.authorizeAdmin.push(`namespace import "* as ${b.name.text}" from "${mod}"`)
        else if (b && ts.isNamedImports(b)) for (const el of b.elements) if (!el.isTypeOnly && (el.propertyName?.text ?? el.name.text) === 'createAuthorizeAdmin') hits.authorizeAdmin.push(`value import "createAuthorizeAdmin" from "${mod}"`)
      }
    }
    if (ts.isCallExpression(node)) {
      const expr = node.expression, name = propOf(expr, nextScope), arg0 = node.arguments[0]
      if (ts.isIdentifier(expr) && (expr.text === 'Fastify' || factoryIds.has(expr.text))) hits.fastify.push(`factory call "${expr.text}()"`)
      if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression) && namespaceIds.has(expr.expression.text)) hits.fastify.push(`namespace factory call "${expr.expression.text}.${expr.name.text}()"`)
      if (expr.kind === ts.SyntaxKind.ImportKeyword && node.arguments.length === 1 && arg0 && ts.isStringLiteral(arg0)) { if (arg0.text === 'fastify') hits.fastify.push('dynamic import("fastify")'); if (arg0.text.endsWith('authorize-admin.js')) hits.authorizeAdmin.push(`dynamic import("${arg0.text}")`) }
      if (ts.isIdentifier(expr) && expr.text === 'require' && node.arguments.length === 1 && arg0 && ts.isStringLiteral(arg0) && arg0.text === 'fastify') hits.fastify.push('require("fastify")')
      if (name === 'addHook' && arg0 && resolveStr(arg0, nextScope) === 'onRoute') {
        hits.onRoute.push(`line ${lineOf(node)}: addHook('onRoute', ...)`)
        const resolved = node.arguments[1] ? resolveNode(node.arguments[1], nextScope) : undefined; if (resolved?.node && ts.isFunctionLike(resolved.node)) scanOnRouteCb(resolved.node, resolved.scope)
      }
      if (name === 'setNotFoundHandler') hits.notFound.push(`line ${lineOf(node)}: setNotFoundHandler(...)`)
    }
    ts.forEachChild(node, child => visit(child, nextScope))
  }
  visit(source, childScope(source)); return hits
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

  test('architecture checks restrict Fastify factories, createAuthorizeAdmin, onRoute hooks, onRoute mutations, and setNotFoundHandler to shell.ts', () => {
    const checks = (['fastify', 'authorizeAdmin', 'onRoute', 'onRouteMutation', 'notFound'] as const).map(key => ({ key, requireInShell: key !== 'onRouteMutation', violations: [] as string[], shellFound: false }))
    for (const file of walkServerFiles(resolve('src/server'))) {
      const rel = relative(resolve('.'), file), result = scanServerFile(file)
      for (const c of checks) { if (rel === 'src/server/shell.ts' && c.requireInShell) c.shellFound = result[c.key].length > 0; else if (result[c.key].length > 0) c.violations.push(`${rel}: ${result[c.key].join(', ')}`) }
    }
    for (const c of checks) { if (c.requireInShell) expect(c.shellFound, `shell.ts must contain ${c.key}`).toBe(true); expect(c.violations, `forbidden ${c.key} outside shell.ts`).toEqual([]) }
    const synthetic = scanServerFile('virtual.ts', `const h = 'onRoute' as const, field = 'prefix' as const, nfKey = 'setNotFoundHandler' as const; function cb(r: { url: string; prefix: string }) { r.url = '/x'; r[field] = '/y' } function unrelated() { const h = 'onSend', cb = getExternal(); app.addHook('onRoute', cb); app.addHook(h, cb) } function withDefault(cb = (r: { url: string }) => { r.url = '/z' }) { app.addHook(h, cb) } app.addHook(h, cb); app[nfKey](() => {})`)
    expect(synthetic.onRoute.length).toBe(3); expect(synthetic.notFound).toEqual(['line 1: setNotFoundHandler(...)'])
    expect(synthetic.onRouteMutation).toEqual(['line 1: assigns route.url inside onRoute hook', 'line 1: assigns route.url inside onRoute hook', 'line 1: assigns route.prefix inside onRoute hook'])
    expect(scanServerFile('virtual.ts', `const handlers = { guard(r: { url: string; prefix: string }) { r.url = '/a'; r.prefix = '/b' } }; app.addHook('onRoute', handlers.guard)`).onRouteMutation).toEqual(['line 1: assigns route.url inside onRoute hook', 'line 1: assigns route.prefix inside onRoute hook'])
    expect(scanServerFile('virtual.ts', `import { mutate } from './helper.js'; app.addHook('onRoute', mutate)`, { 'helper.ts': `export function mutate(r: { url: string; prefix: string }) { r.url = '/a'; r.prefix = '/b' }` }).onRouteMutation).toEqual(['line 1: assigns route.url inside onRoute hook', 'line 1: assigns route.prefix inside onRoute hook'])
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
    const { db, audit } = await setupDb(), probePlugin: RoutePlugin = { name: 'probe', prefixes: ['/v1/probe'], register(s) { s.app.get('/v1/probe', async () => ({ ok: true })); s.app.post('/v1/probe', async () => ({ ok: true })) } }
    const app = createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(probePlugin) } })
    try {
      expect(app.server.listenerCount('upgrade')).toBe(0)
      for (const [name, req, status, code, checkRequestId] of [
        ['not-found', { method: 'GET', url: '/v1/does-not-exist' }, 404, 'NOT_FOUND', true], ['untrusted-proxy', { method: 'POST', url: '/v1/probe', headers: { 'x-forwarded-for': '203.0.113.5' }, payload: {} }, 400, 'PROXY_HEADERS_UNTRUSTED', false],
        ['outdated-cli', { method: 'POST', url: '/v1/probe', headers: { 'x-artium-cli-version': '0.0.1' }, payload: {} }, 426, 'CLI_OUTDATED', false], ['mounted-route', { method: 'GET', url: '/v1/probe' }, 200, null, false],
      ] as const) { const res = await app.inject(req); expect(res.statusCode, name).toBe(status); if (checkRequestId) expect(res.headers['x-artium-request-id'], name).toBeTruthy(); if (code) expect(res.json().error.code, name).toBe(code) }
    } finally { await app.close() }
    const upgradeApp = createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(probePlugin); shell.registerUpgradePrefix('/v1/tools/kubernetes-axi/sessions/') } })
    try {
      expect(upgradeApp.server.listenerCount('upgrade')).toBe(1); await upgradeApp.listen({ port: 0, host: '127.0.0.1' })
      const { port } = upgradeApp.server.address() as net.AddressInfo
      const upgradeResponse = await new Promise<string>((res, rej) => { const socket = net.connect(port, '127.0.0.1', () => socket.write('GET /v1/tools/proxmox-axi/streams/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')); let data = ''; socket.on('data', c => { data += c.toString() }); socket.on('end', () => res(data)); socket.on('error', rej) })
      expect(upgradeResponse).toContain('403 Forbidden')
    } finally { await upgradeApp.close(); db.close() }
  })
})
