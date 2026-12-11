import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import inspector from 'node:inspector'
import { tmpdir } from 'node:os'
import { basename, join, relative, resolve } from 'node:path'
import net from 'node:net'
import type { FastifyInstance, FastifyRequest } from 'fastify'
import ts from 'typescript'
import { afterEach, describe, expect, test } from 'vitest'
import { createApp, createAppShell, productionPluginNames, productionRoutePrefixes } from '../src/server/app.js'
import { createKubernetesAdapter } from '../src/server/adapters/kubernetes.js'
import { createProxmoxAdapter } from '../src/server/adapters/proxmox.js'
import { createShodanAdapter } from '../src/server/adapters/shodan.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { browserCookie, createBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation, hashToken, issueLoginTokens } from '../src/server/auth/tokens.js'
import { mintConfirmation } from '../src/server/admin/confirmation-token.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { toolRunPlugin } from '../src/server/routes/tool-run.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, matchesRoutePrefix, type BrowserServerShell, type BrowserShell, type MountedShell, type RoutePlugin, type ServerShell } from '../src/server/shell.js'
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
const virtualRoot = resolve('.'), virtualFile = join(virtualRoot, 'test/__virtual_contract_check__.ts')
const virtualConfig = ts.parseJsonConfigFileContent(ts.readConfigFile(join(virtualRoot, 'tsconfig.json'), ts.sys.readFile).config, ts.sys, virtualRoot)
const virtualHost = ts.createCompilerHost(virtualConfig.options), origVirtualGet = virtualHost.getSourceFile.bind(virtualHost), origVirtualExists = virtualHost.fileExists.bind(virtualHost)
const virtualCache = new Map<string, ts.SourceFile>()
let virtualSource = '', virtualProgram: ts.Program | undefined
virtualHost.getSourceFile = (f, l, e, c) => {
  const key = resolve(f)
  if (key === virtualFile) return ts.createSourceFile(f, virtualSource, l)
  const hit = virtualCache.get(key)
  if (hit) return hit
  const sf = origVirtualGet(f, l, e, c)
  if (sf) virtualCache.set(key, sf)
  return sf
}
virtualHost.fileExists = f => resolve(f) === virtualFile || origVirtualExists(f)
function typecheckVirtual(source: string) {
  virtualSource = source
  virtualProgram = ts.createProgram([virtualFile], virtualConfig.options, virtualHost, virtualProgram)
  return ts.getPreEmitDiagnostics(virtualProgram, virtualProgram.getSourceFile(virtualFile)).map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
}

const scriptExt = /\.(?:[cm]?[jt]sx?)$/
const walkServerFiles = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walkServerFiles(join(dir, e.name)) : scriptExt.test(e.name) ? [join(dir, e.name)] : [])

function findRestrictedImports(filePath: string, text = readFileSync(filePath, 'utf8')) {
  const source = ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true), fastify: string[] = [], authorizeAdmin: string[] = [], fastifyInstance: string[] = []
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const mod = node.moduleSpecifier.text, ic = node.importClause, b = ic?.namedBindings
      if (mod === 'fastify' && b) {
        if (ts.isNamespaceImport(b)) fastifyInstance.push(`namespace import "* as ${b.name.text}" from "fastify"`)
        else for (const el of b.elements) if ((el.propertyName?.text ?? el.name.text) === 'FastifyInstance') fastifyInstance.push('import "FastifyInstance" from "fastify"')
      }
      if (mod === 'fastify' && !ic) fastify.push('side-effect import "fastify"')
      else if (mod === 'fastify' && ic && !ic.isTypeOnly) {
        if (ic.name) fastify.push(`default import "${ic.name.text}" from "fastify"`)
        if (b && ts.isNamespaceImport(b)) fastify.push(`namespace import "* as ${b.name.text}" from "fastify"`)
        else if (b && ts.isNamedImports(b)) { if (!b.elements.length) fastify.push('empty import from "fastify"'); else for (const el of b.elements) if (!el.isTypeOnly) fastify.push(`named import "${el.propertyName?.text ?? el.name.text}" from "fastify"`) }
      } else if (mod.endsWith('authorize-admin.js') && ic && !ic.isTypeOnly && b) {
        if (ts.isNamespaceImport(b)) authorizeAdmin.push(`namespace import "* as ${b.name.text}" from "${mod}"`)
        else for (const el of b.elements) if (!el.isTypeOnly && (el.propertyName?.text ?? el.name.text) === 'createAuthorizeAdmin') authorizeAdmin.push(`value import "createAuthorizeAdmin" from "${mod}"`)
      }
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteralLike(node.moduleReference.expression)) {
      const mod = node.moduleReference.expression.text
      if (mod === 'fastify') { fastifyInstance.push(`import-equals "${node.name.text}" from "fastify"`); if (!node.isTypeOnly) fastify.push(`import-equals "${node.name.text}" from "fastify"`) }
      else if (!node.isTypeOnly && mod.endsWith('authorize-admin.js')) authorizeAdmin.push(`import-equals "${node.name.text}" from "${mod}"`)
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === 'fastify') {
      const ec = node.exportClause
      if (!ec || ts.isNamespaceExport(ec)) {
        fastifyInstance.push(ec ? `namespace re-export "* as ${ec.name.text}" from "fastify"` : 'star re-export from "fastify"')
        if (!node.isTypeOnly) fastify.push(ec ? `namespace re-export "* as ${ec.name.text}" from "fastify"` : 'star re-export from "fastify"')
      } else {
        for (const el of ec.elements) if ((el.propertyName?.text ?? el.name.text) === 'FastifyInstance') fastifyInstance.push('re-export "FastifyInstance" from "fastify"')
        if (!node.isTypeOnly) { if (!ec.elements.length) fastify.push('empty re-export from "fastify"'); else for (const el of ec.elements) if (!el.isTypeOnly) fastify.push(`re-export "${el.propertyName?.text ?? el.name.text}" from "fastify"`) }
      }
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteralLike(node.argument.literal) && node.argument.literal.text === 'fastify') {
      if (!node.qualifier || (ts.isIdentifier(node.qualifier) && node.qualifier.text === 'FastifyInstance')) fastifyInstance.push('import("fastify") type reference')
    } else if (ts.isCallExpression(node)) {
      const unwrap = (n: ts.Expression): ts.Expression => ts.isParenthesizedExpression(n) ? unwrap(n.expression) : n, callee = unwrap(node.expression)
      if (ts.isIdentifier(callee) && callee.text === 'Fastify') fastify.push('factory call "Fastify()"')
      if (node.arguments[0]) {
        const arg = unwrap(node.arguments[0]), inner = ts.isCallExpression(callee) ? unwrap(callee.expression) : undefined
        const spec = ts.isStringLiteralLike(arg) ? arg.text : undefined, isReq = (ts.isIdentifier(callee) && callee.text === 'require') || (inner !== undefined && ((ts.isIdentifier(inner) && inner.text === 'createRequire') || (ts.isPropertyAccessExpression(inner) && inner.name.text === 'createRequire')))
        if (callee.kind === ts.SyntaxKind.ImportKeyword) { if (spec === 'fastify') fastify.push('dynamic import("fastify")'); else if (spec?.endsWith('authorize-admin.js')) authorizeAdmin.push(`dynamic import("${spec}")`) }
        else if (spec === 'fastify' && isReq) fastify.push('require("fastify")')
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source); return { fastify, authorizeAdmin, fastifyInstance }
}

const browserSessionValidatorNames = new Set(['readBrowserSession', 'requireBrowserAdmin'])
const expectedShellExports = ['createServerShell', 'matchesRoutePrefix', 'readBrowserMutationProof'] as const
const allowedShellExports = new Set<string>(expectedShellExports)
const sessionSelectPattern = /\bSELECT\b[^'`";]*\bFROM\s+sessions\b/i
function findExportedSessionValidators(files: readonly string[], overrides?: ReadonlyMap<string, string>) {
  const host = ts.createCompilerHost(virtualConfig.options), origGet = host.getSourceFile.bind(host), origExists = host.fileExists.bind(host)
  const resolvedOverrides = new Map([...(overrides ?? [])].map(([k, v]) => [resolve(k), v]))
  host.getSourceFile = (f, l, e, c) => {
    const key = resolve(f), over = resolvedOverrides.get(key)
    if (over !== undefined) return ts.createSourceFile(f, over, l)
    return virtualCache.get(key) ?? origGet(f, l, e, c)
  }
  host.fileExists = f => resolvedOverrides.has(resolve(f)) || origExists(f)
  const program = ts.createProgram([...files], virtualConfig.options, host)
  const checker = program.getTypeChecker(), violations: string[] = []
  for (const file of files) {
    const sf = program.getSourceFile(file), rel = relative(virtualRoot, file).replaceAll('\\', '/')
    if (!sf) continue
    const modSym = checker.getSymbolAtLocation(sf)
    if (!modSym) continue
    for (const exp of checker.getExportsOfModule(modSym)) {
      const target = (exp.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(exp) : exp
      if ((target.flags & ts.SymbolFlags.Value) === 0) continue
      const origName = target.getName()
      const initSym = (target.declarations ?? []).map(d => ts.isVariableDeclaration(d) && d.initializer ? checker.getSymbolAtLocation(d.initializer) : undefined).find(Boolean)
      const initTarget = initSym && (initSym.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(initSym) : initSym
      if (browserSessionValidatorNames.has(exp.getName()) || browserSessionValidatorNames.has(origName) || (initTarget && browserSessionValidatorNames.has(initTarget.getName()))) {
        violations.push(`${rel}: exports ${exp.getName()}`)
      } else if (rel === 'src/server/shell.ts' && !allowedShellExports.has(exp.getName())) {
        violations.push(`${rel}: unexpected export ${exp.getName()}`)
      }
    }
    if (rel !== 'src/server/shell.ts' && sessionSelectPattern.test(sf.getText())) {
      violations.push(`${rel}: queries sessions table outside shell.ts`)
    }
  }
  return violations
}

void function _pluginAppTypeContract(shell: MountedShell, browserShell: BrowserShell, serverShell: ServerShell, browserServerShell: BrowserServerShell, request: FastifyRequest) {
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
  serverShell.app.addHook('onRoute', () => {})
  // @ts-expect-error
  serverShell.app.setNotFoundHandler(() => {})
  // @ts-expect-error
  browserServerShell.app.addHook('onRoute', () => {})
  // @ts-expect-error
  browserServerShell.app.setNotFoundHandler(() => {})
  // @ts-expect-error
  const raw: FastifyInstance = app; void raw
  // @ts-expect-error
  const rawServer: FastifyInstance = serverShell.app; void rawServer
  // @ts-expect-error
  const rawBrowserServer: FastifyInstance = browserServerShell.app; void rawBrowserServer
  // @ts-expect-error
  serverShell.app.ready().setNotFoundHandler(() => {})
  // @ts-expect-error
  browserServerShell.app.ready().setNotFoundHandler(() => {})
  // @ts-expect-error
  serverShell.app.ready(() => {}).addHook('onRoute', () => {})
  // @ts-expect-error
  browserServerShell.app.ready(() => {}).addHook('onRoute', () => {})
  void serverShell.app.ready(); serverShell.app.ready(err => { void err })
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
  // @ts-expect-error
  shell.services.readBrowserSession(request)
  // @ts-expect-error
  shell.services.requireBrowserAdmin(request, true)
  // @ts-expect-error
  shell.services.captureBrowserSession(request)
  // @ts-expect-error
  serverShell.services.readBrowserSession(request)
  // @ts-expect-error
  serverShell.services.requireBrowserAdmin(request, false)
  // @ts-expect-error
  serverShell.services.captureBrowserSession(request)
  // @ts-expect-error
  browserShell.services.readBrowserSession('s')
  // @ts-expect-error
  browserShell.services.requireBrowserAdmin('s', true)
  // @ts-expect-error
  browserShell.services.captureBrowserSession('s')
  void browserShell.services.readBrowserSession(request); void browserShell.services.requireBrowserAdmin(request, true); void browserShell.services.captureBrowserSession(request)
  void browserServerShell.services.readBrowserSession(request); void browserServerShell.services.requireBrowserAdmin(request, false); void browserServerShell.services.captureBrowserSession(request)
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
  preClose: [['proxmoxStreamsPreClose', s => s.includes('leases.values')], ['shodanSessionsPreClose', s => s.includes('shutdown.map')], ['kubernetesWorkspacesPreClose', s => s.includes('workspaces.values')], ['kubernetesSessionsPreClose', s => s.includes('sessions.values') && s.includes('session.timer')], ['sshExecutionsPreClose', s => s.includes('connections.shutdown')], ['transferRoutesPreClose', s => s.includes('entries.values')], ['appPreClose', s => s.includes('proxmoxMonitor')], ['toolRunPreClose', s => s.includes('ownsProtectedResults')]],
  onClose: [['deviceOnClose', s => s.includes('requests.clear')], ['ssoOnClose', s => s.includes('pending.clear')]],
  onReady: [['initializedOnReady', s => s.includes('initialized')], ['kubernetesWorkspacesOnReady', s => s.includes('await root')], ['appHealthOnReady', s => s.includes('health.start')], ['transferRoutesOnReady', s => s.includes('prepareArtifact')]],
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
  onReady: ['proxmox-streams:initializedOnReady', 'shodan-sessions:initializedOnReady', 'shodan-collections:initializedOnReady', 'shodan-writes:initializedOnReady', 'shodan-exports:initializedOnReady', 'kubernetes-workspaces:kubernetesWorkspacesOnReady', 'kubernetes-sessions:initializedOnReady', 'app:appHealthOnReady', 'transfer-routes:transferRoutesOnReady'], onListen: [], onRoute: [], onRegister: [],
}

const materializeUrl = (url: string) => url.replaceAll(':tool', 'awx-axi').replaceAll(':operation', 'token-create').replaceAll(':provider', 'provider-1').replaceAll(':id', 'item-1').replaceAll(':sessionId', 'session-1').replaceAll(':name', 'instance-1').replaceAll(':jobId', 'job-1').replace(/:[a-zA-Z0-9_]+/g, 'param-1')
const expectedProductionRoutes: readonly string[] = [
  'DELETE /v1/admin/key-vaults/:name', 'DELETE /v1/admin/roles/:id', 'DELETE /v1/admin/sso/role-rules/:id', 'DELETE /v1/admin/tools/:tool/certificates', 'DELETE /v1/admin/tools/:tool/instances/:name', 'DELETE /v1/admin/tools/:tool/instances/:name/certificates', 'DELETE /v1/tools/kubernetes-axi/sessions/:id',
  'DELETE /v1/tools/kubernetes-axi/workspaces/:id', 'DELETE /v1/tools/proxmox-axi/streams/:id', 'DELETE /v1/tools/shodan-axi/sessions/:id', 'GET /', 'GET /account', 'GET /admin',
  'GET /admin/assets/astryx.css', 'GET /admin/assets/fonts/figtree-400.woff2', 'GET /admin/assets/fonts/figtree-500.woff2', 'GET /admin/assets/fonts/figtree-600.woff2', 'GET /admin/assets/fonts/figtree-700.woff2', 'GET /admin/assets/fonts/figtree-OFL.txt',
  'GET /admin/assets/hydrate.js', 'GET /admin/assets/reauth-complete.js', 'GET /admin/audit', 'GET /admin/credentials', 'GET /admin/invitations', 'GET /admin/roles',
  'GET /admin/roles/:id', 'GET /admin/settings/key-vaults', 'GET /admin/settings/sign-in', 'GET /admin/settings/sign-in/:id', 'GET /admin/settings/sign-in/:id/matches/:ruleId', 'GET /admin/ssh', 'GET /admin/ssh/audit',
  'GET /admin/ssh/credentials', 'GET /admin/tokens', 'GET /admin/tools', 'GET /admin/tools/:tool', 'GET /admin/tools/:tool/instances/:name', 'GET /admin/users',
  'GET /admin/users/:id', 'GET /auth/sso/:provider/callback', 'GET /auth/sso/:provider/start', 'GET /cli/artium-axi.mjs', 'GET /cli/artium-axi.mjs.sha256', 'GET /device',
  'GET /health/live', 'GET /health/ready', 'GET /login', 'GET /password', 'GET /reauth', 'GET /v1/account/sessions',
  'GET /v1/account/tokens', 'GET /v1/admin/audit', 'GET /v1/admin/audit/export', 'GET /v1/admin/key-vaults', 'GET /v1/admin/overview', 'GET /v1/admin/roles', 'GET /v1/admin/roles/:id', 'GET /v1/admin/roles/:id/members',
  'GET /v1/admin/ssh/audit', 'GET /v1/admin/ssh/audit/export', 'GET /v1/admin/ssh/credentials', 'GET /v1/admin/ssh/hosts', 'GET /v1/admin/sso/invitations', 'GET /v1/admin/sso/providers',
  'GET /v1/admin/sso/providers/:id/credential', 'GET /v1/admin/sso/role-rules', 'GET /v1/admin/tokens', 'GET /v1/admin/tools', 'GET /v1/admin/tools/:tool', 'GET /v1/admin/tools/:tool/certificates',
  'GET /v1/admin/tools/:tool/credential', 'GET /v1/admin/tools/:tool/instances', 'GET /v1/admin/tools/:tool/instances/:name', 'GET /v1/admin/tools/:tool/instances/:name/certificates', 'GET /v1/admin/users', 'GET /v1/admin/users/:id',
  'GET /v1/admin/users/:id/sessions', 'GET /v1/me', 'GET /v1/results/ado-axi/:operation/:id', 'GET /v1/results/awx-axi/:operation/:id', 'GET /v1/results/kubernetes-axi/:operation/:id', 'GET /v1/results/proxmox-axi/:operation/:id',
  'GET /v1/results/technitium-axi/:operation/:id', 'GET /v1/skills', 'GET /v1/tools', 'GET /v1/tools/kubernetes-axi/sessions', 'GET /v1/tools/kubernetes-axi/sessions/:id', 'GET /v1/tools/kubernetes-axi/sessions/:id/artifacts/*',
  'GET /v1/tools/kubernetes-axi/sessions/:id/output', 'GET /v1/tools/kubernetes-axi/workspaces/:id', 'GET /v1/tools/kubernetes-axi/workspaces/:id/files/*', 'GET /v1/tools/proxmox-axi/streams/limits', 'GET /v1/tools/shodan-axi/exports/:id', 'GET /v1/tools/shodan-axi/scan-collections/:id',
  'GET /v1/tools/shodan-axi/sessions/:id', 'HEAD /', 'HEAD /account', 'HEAD /admin', 'HEAD /admin/assets/astryx.css', 'HEAD /admin/assets/fonts/figtree-400.woff2',
  'HEAD /admin/assets/fonts/figtree-500.woff2', 'HEAD /admin/assets/fonts/figtree-600.woff2', 'HEAD /admin/assets/fonts/figtree-700.woff2', 'HEAD /admin/assets/fonts/figtree-OFL.txt', 'HEAD /admin/assets/hydrate.js', 'HEAD /admin/assets/reauth-complete.js',
  'HEAD /admin/audit', 'HEAD /admin/credentials', 'HEAD /admin/invitations', 'HEAD /admin/roles', 'HEAD /admin/roles/:id', 'HEAD /admin/settings/key-vaults', 'HEAD /admin/settings/sign-in',
  'HEAD /admin/settings/sign-in/:id', 'HEAD /admin/settings/sign-in/:id/matches/:ruleId', 'HEAD /admin/ssh', 'HEAD /admin/ssh/audit', 'HEAD /admin/ssh/credentials', 'HEAD /admin/tokens',
  'HEAD /admin/tools', 'HEAD /admin/tools/:tool', 'HEAD /admin/tools/:tool/instances/:name', 'HEAD /admin/users', 'HEAD /admin/users/:id', 'HEAD /auth/sso/:provider/callback',
  'HEAD /auth/sso/:provider/start', 'HEAD /cli/artium-axi.mjs', 'HEAD /cli/artium-axi.mjs.sha256', 'HEAD /device', 'HEAD /health/live', 'HEAD /health/ready',
  'HEAD /login', 'HEAD /password', 'HEAD /reauth', 'HEAD /v1/account/sessions', 'HEAD /v1/account/tokens', 'HEAD /v1/admin/audit',
  'HEAD /v1/admin/audit/export', 'HEAD /v1/admin/key-vaults', 'HEAD /v1/admin/overview', 'HEAD /v1/admin/roles', 'HEAD /v1/admin/roles/:id', 'HEAD /v1/admin/roles/:id/members', 'HEAD /v1/admin/ssh/audit', 'HEAD /v1/admin/ssh/audit/export',
  'HEAD /v1/admin/ssh/credentials', 'HEAD /v1/admin/ssh/hosts', 'HEAD /v1/admin/sso/invitations', 'HEAD /v1/admin/sso/providers', 'HEAD /v1/admin/sso/providers/:id/credential', 'HEAD /v1/admin/sso/role-rules',
  'HEAD /v1/admin/tokens', 'HEAD /v1/admin/tools', 'HEAD /v1/admin/tools/:tool', 'HEAD /v1/admin/tools/:tool/certificates', 'HEAD /v1/admin/tools/:tool/credential', 'HEAD /v1/admin/tools/:tool/instances',
  'HEAD /v1/admin/tools/:tool/instances/:name', 'HEAD /v1/admin/tools/:tool/instances/:name/certificates', 'HEAD /v1/admin/users', 'HEAD /v1/admin/users/:id', 'HEAD /v1/admin/users/:id/sessions', 'HEAD /v1/me',
  'HEAD /v1/skills', 'HEAD /v1/tools', 'HEAD /v1/tools/kubernetes-axi/sessions', 'HEAD /v1/tools/kubernetes-axi/sessions/:id', 'HEAD /v1/tools/kubernetes-axi/sessions/:id/artifacts/*', 'HEAD /v1/tools/kubernetes-axi/sessions/:id/output',
  'HEAD /v1/tools/kubernetes-axi/workspaces/:id', 'HEAD /v1/tools/kubernetes-axi/workspaces/:id/files/*', 'HEAD /v1/tools/proxmox-axi/streams/limits', 'HEAD /v1/tools/shodan-axi/exports/:id', 'HEAD /v1/tools/shodan-axi/scan-collections/:id', 'HEAD /v1/tools/shodan-axi/sessions/:id',
  'PATCH /v1/admin/roles/:id', 'PATCH /v1/admin/sso/providers/:id', 'PATCH /v1/admin/sso/providers/:id/activation', 'PATCH /v1/admin/sso/providers/:id/credential', 'PATCH /v1/admin/sso/role-rules/:id', 'PATCH /v1/admin/token-settings',
  'PATCH /v1/admin/tools/:tool', 'PATCH /v1/admin/tools/:tool/credential', 'PATCH /v1/admin/tools/:tool/instances/:name', 'PATCH /v1/admin/tools/:tool/instances/:name/credential', 'PATCH /v1/admin/tools/:tool/raw-api', 'PATCH /v1/admin/tools/:tool/write-access',
  'PATCH /v1/admin/users/:id', 'POST /device', 'POST /login', 'POST /logout', 'POST /password', 'POST /reauth',
  'POST /theme', 'POST /v1/account/sessions/:sessionId/revoke', 'POST /v1/account/sessions/revoke', 'POST /v1/account/tokens', 'POST /v1/account/tokens/:id/revoke', 'POST /v1/admin/key-vaults/:name/check', 'POST /v1/admin/roles',
  'POST /v1/admin/ssh/binding', 'POST /v1/admin/ssh/credential', 'POST /v1/admin/ssh/credential-delete', 'POST /v1/admin/ssh/grant', 'POST /v1/admin/ssh/host-delete', 'POST /v1/admin/ssh/hosts',
  'POST /v1/admin/sso/invitations', 'POST /v1/admin/sso/invitations/:id/resend', 'POST /v1/admin/sso/invitations/:id/revoke', 'POST /v1/admin/sso/providers', 'POST /v1/admin/sso/role-rules', 'POST /v1/admin/tokens/:id/revoke',
  'POST /v1/admin/tokens/revoke-all', 'POST /v1/admin/tools/:tool/certificates/inspect', 'POST /v1/admin/tools/:tool/certificates/trust', 'POST /v1/admin/tools/:tool/certificates/use-name', 'POST /v1/admin/tools/:tool/instances', 'POST /v1/admin/tools/:tool/instances/:name/certificates/inspect',
  'POST /v1/admin/tools/:tool/instances/:name/certificates/trust', 'POST /v1/admin/tools/:tool/instances/:name/certificates/use-name', 'POST /v1/admin/tools/:tool/instances/:name/test', 'POST /v1/admin/tools/:tool/test', 'POST /v1/admin/tools/gh-axi/device', 'POST /v1/admin/tools/gh-axi/device/cancel',
  'POST /v1/admin/tools/gh-axi/device/poll', 'POST /v1/admin/users', 'POST /v1/admin/users/:id/archive', 'POST /v1/admin/users/:id/password-reset', 'POST /v1/admin/users/:id/sessions/:sessionId/revoke', 'POST /v1/admin/users/:id/sessions/revoke',
  'POST /v1/admin/users/:id/unlock', 'POST /v1/auth/delegated', 'POST /v1/auth/device', 'POST /v1/auth/device/poll', 'POST /v1/auth/login', 'POST /v1/auth/logout',
  'POST /v1/auth/password', 'POST /v1/auth/reauth', 'POST /v1/auth/refresh', 'POST /v1/ssh/cancel', 'POST /v1/ssh/connection/close', 'POST /v1/ssh/connection/list',
  'POST /v1/ssh/connection/open', 'POST /v1/ssh/connection/set', 'POST /v1/ssh/connection/show', 'POST /v1/ssh/list', 'POST /v1/ssh/prepare', 'POST /v1/ssh/show',
  'POST /v1/ssh/submit', 'POST /v1/tools/:tool/run', 'POST /v1/tools/kubernetes-axi/sessions', 'POST /v1/tools/kubernetes-axi/sessions/:id/confirm', 'POST /v1/tools/kubernetes-axi/workspaces', 'POST /v1/tools/proxmox-axi/streams',
  'POST /v1/tools/shodan-axi/exports/:id/retrieve', 'POST /v1/tools/shodan-axi/exports/preview', 'POST /v1/tools/shodan-axi/exports/start', 'POST /v1/tools/shodan-axi/scan-collections/preview', 'POST /v1/tools/shodan-axi/scan-collections/start', 'POST /v1/tools/shodan-axi/sessions/:id/extend',
  'POST /v1/tools/shodan-axi/sessions/:id/extend/preview', 'POST /v1/tools/shodan-axi/sessions/:id/read', 'POST /v1/tools/shodan-axi/sessions/preview', 'POST /v1/tools/shodan-axi/sessions/start', 'POST /v1/tools/shodan-axi/writes/execute', 'POST /v1/tools/shodan-axi/writes/preview',
  'POST /v1/transfers/beyondtrust/cancel', 'POST /v1/transfers/beyondtrust/execute', 'POST /v1/transfers/beyondtrust/prepare', 'POST /v1/transfers/beyondtrust/receipt', 'POST /v1/transfers/beyondtrust/retrieve', 'POST /v1/transfers/beyondtrust/status',
  'POST /v1/transfers/checkpoint/cancel', 'POST /v1/transfers/checkpoint/execute', 'POST /v1/transfers/checkpoint/prepare', 'POST /v1/transfers/checkpoint/receipt', 'POST /v1/transfers/checkpoint/retrieve', 'POST /v1/transfers/checkpoint/status',
  'POST /v1/transfers/gitea/cancel', 'POST /v1/transfers/gitea/execute', 'POST /v1/transfers/gitea/prepare', 'POST /v1/transfers/gitea/receipt', 'POST /v1/transfers/gitea/retrieve', 'POST /v1/transfers/gitea/status',
  'POST /v1/transfers/hybrid/cancel', 'POST /v1/transfers/hybrid/execute', 'POST /v1/transfers/hybrid/prepare', 'POST /v1/transfers/hybrid/receipt', 'POST /v1/transfers/hybrid/retrieve', 'POST /v1/transfers/hybrid/status',
  'POST /v1/transfers/mg/cancel', 'POST /v1/transfers/mg/execute', 'POST /v1/transfers/mg/prepare', 'POST /v1/transfers/mg/receipt', 'POST /v1/transfers/mg/retrieve', 'POST /v1/transfers/mg/status',
  'PUT /v1/admin/key-vaults', 'PUT /v1/admin/roles/:id/tools', 'PUT /v1/admin/roles/:id/tools/:tool/instances', 'PUT /v1/admin/roles/:id/tools/:tool/raw-api', 'PUT /v1/admin/roles/:id/tools/:tool/writes', 'PUT /v1/admin/tools/:tool/credential', 'PUT /v1/admin/tools/:tool/instances/:name/credential',
  'PUT /v1/admin/tools/:tool/raw-api/routes', 'PUT /v1/admin/tools/:tool/user-grants', 'PUT /v1/admin/tools/awx-axi/origin', 'PUT /v1/admin/users/:id/roles', 'PUT /v1/tools/kubernetes-axi/workspaces/:id/files/*',
]

describe('plugin security contract', () => {
  test('compile-time shell brands reject unguarded browser plugins, raw Fastify registration, and authorizeAdmin on bearer-only shells', async () => {
    const bDecl = `import type Database from 'better-sqlite3'; import type { Audit } from '../src/server/audit/audit.js'; import type { AuthAttempts } from '../src/server/auth/attempts.js'; import { registerBrowser } from '../src/server/auth/browser.js'; declare const db: Database.Database, audit: Audit, attempts: AuthAttempts;`
    const aDecl = `import type Database from 'better-sqlite3'; import type { Audit } from '../src/server/audit/audit.js'; import type { AuthAttempts } from '../src/server/auth/attempts.js'; import type { ToolAdminOptions } from '../src/server/admin/tools.js'; import { registerAdmin } from '../src/server/admin/api.js'; declare const db: Database.Database, audit: Audit, attempts: AuthAttempts, tools: ToolAdminOptions;`
    for (const [name, valid, code] of [
      ['valid-shell-and-browser-mount', true, `import { createServerShell, type BrowserShell, type MountedShell, type RoutePlugin } from '../src/server/shell.js'; type Deps = { readonly tag: string }; declare const s: ReturnType<typeof createServerShell>, deps: Deps; const p: RoutePlugin<Deps, MountedShell> = { name: 'p', prefixes: ['/v1/p'], register(m, d) { m.app.get('/v1/p', async () => ({ t: d.tag })) } }; const bp: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(b) { b.app.get('/v1/admin/x', async r => ({ u: b.services.authorizeAdmin(r) })) } }; s.mount(p, deps); const bs = s.installBrowserSecurity(); bs.mount(bp); bs.mount(p, deps)`],
      ['toolRunPlugin-shell-and-browser-mount', true, `import { createServerShell, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'; import { toolRunPlugin, type ToolRunDeps } from '../src/server/routes/tool-run.js'; declare const s: ReturnType<typeof createServerShell>, deps: ToolRunDeps; const bp: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(b) { b.app.get('/v1/admin/x', async r => ({ u: b.services.authorizeAdmin(r) })) } }; s.mount(toolRunPlugin, deps); const bs = s.installBrowserSecurity(); bs.mount(bp); bs.mount(toolRunPlugin, deps)`],
      ['browser-plugin-on-bearer-shell', false, `import { createServerShell, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'; declare const s: ReturnType<typeof createServerShell>; const bp: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(b) { b.app.get('/v1/admin/x', async r => ({ u: b.services.authorizeAdmin(r) })) } }; s.mount(bp)`],
      ['raw-fastify-plugin-register', false, `import type { FastifyInstance, FastifyRequest } from 'fastify'; import type { MountedShell, RoutePlugin } from '../src/server/shell.js'; type Deps = { readonly tag: string }; declare const raw: FastifyInstance, p: RoutePlugin<Deps, MountedShell>, deps: Deps; p.register(raw, deps)`],
      ['toolRunPlugin-raw-fastify-register', false, `import type { FastifyInstance } from 'fastify'; import { toolRunPlugin, type ToolRunDeps } from '../src/server/routes/tool-run.js'; declare const raw: FastifyInstance, deps: ToolRunDeps; toolRunPlugin.register(raw, deps)`],
      ['authorizeAdmin-on-mounted-shell', false, `import type { MountedShell, RoutePlugin } from '../src/server/shell.js'; export const bad: RoutePlugin<void, MountedShell> = { name: 'bad', prefixes: ['/v1/bad'], register(s) { s.app.get('/v1/bad', async r => s.services.authorizeAdmin(r)) } }`],
      ['registerBrowser-raw-fastify', false, `${bDecl} import type { FastifyInstance, FastifyRequest } from 'fastify'; declare const raw: FastifyInstance; registerBrowser(raw, db, audit, attempts, async () => undefined, [])`],
      ['registerBrowser-mounted-shell', false, `${bDecl} import type { MountedShell } from '../src/server/shell.js'; declare const s: MountedShell; registerBrowser(s, db, audit, attempts, async () => undefined, [])`],
      ['registerBrowser-browser-shell', true, `${bDecl} import type { BrowserShell } from '../src/server/shell.js'; declare const bs: BrowserShell; registerBrowser(bs, db, audit, attempts, async () => undefined, [])`],
      ['registerAdmin-raw-fastify', false, `${aDecl} import type { FastifyInstance, FastifyRequest } from 'fastify'; declare const raw: FastifyInstance; registerAdmin(raw, db, audit, attempts, tools)`],
      ['registerAdmin-mounted-shell', false, `${aDecl} import type { MountedShell } from '../src/server/shell.js'; declare const s: MountedShell; registerAdmin(s, db, audit, attempts, tools)`],
      ['registerAdmin-and-overview-browser-shell', true, `${aDecl} import type { BrowserShell } from '../src/server/shell.js'; import { registerOverviewPage } from '../src/server/admin/overview.js'; declare const bs: BrowserShell; registerAdmin(bs, db, audit, attempts, tools); registerOverviewPage(bs, db)`],
      ['registerOverviewPage-raw-fastify', false, `import type { FastifyInstance, FastifyRequest } from 'fastify'; import type Database from 'better-sqlite3'; import { registerOverviewPage } from '../src/server/admin/overview.js'; declare const raw: FastifyInstance, db: Database.Database; registerOverviewPage(raw, db)`],
      ['createAuthorizeAdmin-raw-deps', false, `import type Database from 'better-sqlite3'; import type { Audit } from '../src/server/audit/audit.js'; import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'; declare const db: Database.Database, audit: Audit; createAuthorizeAdmin(db, audit)`],
      ['createAuthorizeAdmin-mounted-shell', false, `import type { MountedShell } from '../src/server/shell.js'; import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'; declare const s: MountedShell; createAuthorizeAdmin(s)`],
      ['createAuthorizeAdmin-browser-shell', true, `import type { BrowserShell } from '../src/server/shell.js'; import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'; declare const bs: BrowserShell; createAuthorizeAdmin(bs)`],
      ['readBrowserSession-on-mounted-shell', false, `import type { MountedShell, RoutePlugin } from '../src/server/shell.js'; export const bad: RoutePlugin<void, MountedShell> = { name: 'bad', prefixes: ['/v1/bad'], register(s) { s.app.get('/v1/bad', async r => s.services.readBrowserSession(r)) } }`],
      ['requireBrowserAdmin-on-mounted-shell', false, `import type { MountedShell, RoutePlugin } from '../src/server/shell.js'; export const bad: RoutePlugin<void, MountedShell> = { name: 'bad', prefixes: ['/v1/bad'], register(s) { s.app.post('/v1/bad', async r => s.services.requireBrowserAdmin(r, true)) } }`],
      ['browser-session-auth-on-browser-shell', true, `import type { BrowserShell, RoutePlugin } from '../src/server/shell.js'; export const ok: RoutePlugin<void, BrowserShell> = { name: 'ok', prefixes: ['/v1/admin/ok'], register(s) { s.app.post('/v1/admin/ok', async r => ({ u: s.services.requireBrowserAdmin(r, true), id: s.services.readBrowserSession(r).id, cap: s.services.captureBrowserSession(r).read().id })) } }`],
      ['changePassword-cached-callback-rejected', false, `import type { Audit } from '../src/server/audit/audit.js'; import type { LocalAuthProvider } from '../src/server/auth/local.js'; import type { BrowserSession } from '../src/server/auth/sessions.js'; declare const p: LocalAuthProvider, a: Audit, s: BrowserSession; p.changePassword('u', undefined, 'pw', a, { requestId: 'r', clientAddress: null }, 0, { read: () => s })`],
      ['changePassword-mounted-shell-rejected', false, `import type { FastifyRequest } from 'fastify'; import type { Audit } from '../src/server/audit/audit.js'; import type { LocalAuthProvider } from '../src/server/auth/local.js'; import type { MountedShell } from '../src/server/shell.js'; declare const p: LocalAuthProvider, a: Audit, s: MountedShell, r: FastifyRequest; p.changePassword('u', undefined, 'pw', a, { requestId: 'r', clientAddress: null }, 0, { shell: s, request: r })`],
      ['changePassword-browser-proof-accepted', true, `import type { FastifyRequest } from 'fastify'; import type { Audit } from '../src/server/audit/audit.js'; import type { LocalAuthProvider } from '../src/server/auth/local.js'; import type { BrowserShell } from '../src/server/shell.js'; declare const p: LocalAuthProvider, a: Audit, s: BrowserShell, r: FastifyRequest; p.changePassword('u', undefined, 'pw', a, { requestId: 'r', clientAddress: null }, 0, s.services.captureBrowserSession(r))`],
    ] as const) { const d = typecheckVirtual(code); if (valid) expect(d, name).toEqual([]); else expect(d.length, name).toBeGreaterThan(0) }
    const { db, audit } = await setupDb(), browserShell = createServerShell({ db, audit, environment: {} }).installBrowserSecurity()
    let replacementAdminCookie = ''
    browserShell.mount({ name: 'admin-probe', prefixes: ['/admin/csrf', '/v1/admin/probe', '/v1/admin/session-probe', '/v1/admin/cookie-swap', '/custom'], register(s) {
      s.app.get('/admin/csrf', async (_r, rep) => ({ csrf: rep.generateCsrf() }))
      s.app.post('/v1/admin/probe', async r => ({ actor: s.services.authorizeAdmin(r) }))
      s.app.post('/v1/admin/session-probe', async r => ({ actor: s.services.requireBrowserAdmin(r, true), id: s.services.readBrowserSession(r).id, cap: s.services.captureBrowserSession(r).read().id }))
      s.app.post('/v1/admin/cookie-swap', { preHandler: async r => { r.cookies[browserCookie] = replacementAdminCookie } }, async r => ({ actor: s.services.requireBrowserAdmin(r, true) }))
      s.app.post('/v1/admin/cookie-swap/read', { preHandler: async r => { r.cookies[browserCookie] = replacementAdminCookie } }, async r => ({ userId: s.services.readBrowserSession(r).user_id, capturedUserId: s.services.captureBrowserSession(r).read().user_id }))
      s.app.post('/custom/read', async r => ({ id: s.services.readBrowserSession(r).id }))
      s.app.post('/custom/admin', async r => ({ actor: s.services.requireBrowserAdmin(r, true) }))
      s.app.post('/custom/capture', async r => ({ id: s.services.captureBrowserSession(r).read().id }))
    } } satisfies RoutePlugin<void, BrowserShell>)
    await browserShell.app.ready()
    try {
      const csrfRes = await browserShell.app.inject({ method: 'GET', url: '/admin/csrf' }), csrfCookie = csrfRes.cookies.find(c => c.name === '_csrf')!.value, csrfToken = csrfRes.json().csrf
      const validSession = createBrowserSession(db, 'admin-1', csrfCookie), fullCookie = `${browserCookie}=${validSession.id}; _csrf=${csrfCookie}`
      const operatorSession = createBrowserSession(db, 'user-1', csrfCookie), operatorCookie = `${browserCookie}=${operatorSession.id}; _csrf=${csrfCookie}`
      replacementAdminCookie = validSession.id
      for (const [name, url, headers, payload, status, code, checkCsp] of [
        ['admin-probe-csrf', '/v1/admin/probe', { cookie: `${browserCookie}=${validSession.id}` }, {}, 403, 'CSRF_INVALID', true],
        ['unclassified-read', '/custom/read', { cookie: fullCookie, origin: 'http://localhost:80' }, { _csrf: csrfToken }, 403, 'CSRF_INVALID', false],
        ['unclassified-admin', '/custom/admin', { cookie: fullCookie, origin: 'http://localhost:80' }, { _csrf: csrfToken }, 403, 'CSRF_INVALID', false],
        ['unclassified-capture', '/custom/capture', { cookie: fullCookie, origin: 'http://localhost:80' }, { _csrf: csrfToken }, 403, 'CSRF_INVALID', false],
        ['auth-header-bypass', '/v1/admin/session-probe', { cookie: fullCookie, authorization: 'Bearer synthetic-bypass' }, {}, 403, 'CSRF_INVALID', false],
        ['cookie-swap-admin', '/v1/admin/cookie-swap', { cookie: operatorCookie, origin: 'http://localhost:80' }, { _csrf: csrfToken }, 403, 'ADMIN_REQUIRED', false],
        ['guarded-browser-mutation', '/v1/admin/session-probe', { cookie: fullCookie, origin: 'http://localhost:80' }, { _csrf: csrfToken }, 200, undefined, false],
      ] as const) {
        const probe = await browserShell.app.inject({ method: 'POST', url, headers, payload })
        expect(probe.statusCode, name).toBe(status)
        if (code) expect(probe.json().error.code, name).toBe(code)
        if (checkCsp) expect(probe.headers['content-security-policy'], name).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
      }
      const staleSeenAt = Date.now() - 60_000
      db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id IN (?, ?)').run(staleSeenAt, hashToken(operatorSession.id), hashToken(validSession.id))
      const swapRead = await browserShell.app.inject({ method: 'POST', url: '/v1/admin/cookie-swap/read', headers: { cookie: operatorCookie, origin: 'http://localhost:80' }, payload: { _csrf: csrfToken } })
      expect(swapRead.statusCode).toBe(200); expect(swapRead.json()).toEqual({ userId: 'user-1', capturedUserId: 'user-1' })
      const seenAt = (token: string) => (db.prepare('SELECT last_seen_at FROM sessions WHERE id = ?').get(hashToken(token)) as { last_seen_at: number }).last_seen_at
      expect(seenAt(operatorSession.id)).toBeGreaterThan(staleSeenAt)
      expect(seenAt(validSession.id)).toBe(staleSeenAt)
    } finally { await browserShell.app.close(); db.close() }
  }, 30000)

  test('import and export checks restrict Fastify factory, FastifyInstance, createAuthorizeAdmin, and browser session validators to shell.ts', async () => {
    const checks = (['fastify', 'authorizeAdmin', 'fastifyInstance'] as const).map(key => ({ key, violations: [] as string[], shellFound: false }))
    const serverFiles = walkServerFiles(resolve('src/server'))
    for (const file of serverFiles) {
      const rel = relative(resolve('.'), file), result = findRestrictedImports(file)
      for (const c of checks) { if (rel === 'src/server/shell.ts') c.shellFound = result[c.key].length > 0; else if (result[c.key].length > 0) c.violations.push(`${rel}: ${result[c.key].join(', ')}`) }
    }
    for (const c of checks) { expect(c.shellFound, `shell.ts must contain ${c.key}`).toBe(true); expect(c.violations, `forbidden ${c.key} outside shell.ts`).toEqual([]) }
    const serverModules = serverFiles.filter(f => !/\.test\.[cm]?[jt]sx?$/.test(f))
    expect(findExportedSessionValidators(serverModules), 'no module under src/server/ may export browser session validators').toEqual([])
    const lazyLoadSessions = async () => {
      const load = () => import(sessionsUrl)
      const sessionsUrl = new URL('../src/server/auth/sessions.js', import.meta.url).href
      return load()
    }
    const sessionsMod = await lazyLoadSessions()
    expect(Object.keys(sessionsMod).sort()).toEqual(['browserCookie', 'browserIdentity', 'browserReauthRemainingMs', 'createBrowserSession', 'recentBrowserAuth'])
    expect('readBrowserSession' in sessionsMod).toBe(false)
    expect('requireBrowserAdmin' in sessionsMod).toBe(false)
    const shellMod = await import('../src/server/shell.js')
    expect(Object.keys(shellMod).sort()).toEqual([...expectedShellExports])
    const seededSessions = resolve('src/server/auth/sessions.ts'), seededShell = resolve('src/server/shell.ts'), seededExtra = resolve('src/server/auth/seeded-validator.ts')
    for (const [name, files, overrides, expected] of [
      ['seeded-reexport-read', [seededSessions], new Map([[seededSessions, 'export function readBrowserSession() { return null }\n']]), ['src/server/auth/sessions.ts: exports readBrowserSession']],
      ['seeded-reexport-admin', [seededSessions], new Map([[seededSessions, 'export function requireBrowserAdmin() { return "" }\n']]), ['src/server/auth/sessions.ts: exports requireBrowserAdmin']],
      ['seeded-alias-reexport', [seededSessions, seededExtra], new Map([[seededSessions, 'export function readBrowserSession() { return null }\n'], [seededExtra, "export { readBrowserSession as check } from './sessions.js'\n"]]), ['src/server/auth/sessions.ts: exports readBrowserSession', 'src/server/auth/seeded-validator.ts: exports check']],
      ['seeded-star-reexport', [seededSessions, seededExtra], new Map([[seededSessions, 'export function requireBrowserAdmin() { return "" }\n'], [seededExtra, "export * from './sessions.js'\n"]]), ['src/server/auth/sessions.ts: exports requireBrowserAdmin', 'src/server/auth/seeded-validator.ts: exports requireBrowserAdmin']],
      ['seeded-shell-alias-var', [seededShell], new Map([[seededShell, 'function readBrowserSession() { return null }\nexport const leak = readBrowserSession\n']]), ['src/server/shell.ts: exports leak']],
      ['seeded-shell-unexpected-export', [seededShell], new Map([[seededShell, 'export function unexpectedHelper() { return null }\n']]), ['src/server/shell.ts: unexpected export unexpectedHelper']],
      ['seeded-session-query-export', [seededExtra], new Map([[seededExtra, "function load(db: { prepare: (q: string) => { get: (id: string) => unknown } }, id: string) { return db.prepare('SELECT * FROM sessions WHERE id = ?').get(id) }\nexport const checkCookie = load\n"]]), ['src/server/auth/seeded-validator.ts: queries sessions table outside shell.ts']],
    ] as const) expect(findExportedSessionValidators(files, overrides), name).toEqual(expected)
    for (const [name, bad, src] of [['direct-factory-call', true, `Fastify()`], ['barrel', true, `export { default as Fastify } from 'fastify'`], ['star', true, `export * from 'fastify'`], ['ns', true, `export * as f from 'fastify'`], ['import-equals', true, `import f = require('fastify')`], ['dyn-opts', true, `import('fastify', { with: {} })`], ['paren-dyn', true, `import(('fastify'))`], ['paren-req', true, `require(('fastify'))`], ['create-require', true, `createRequire(import.meta.url)('fastify')`], ['empty-import', true, `import {} from 'fastify'`], ['empty-export', true, `export {} from 'fastify'`], ['type-only', false, `import type {} from 'fastify'\nimport { type FastifyRequest } from 'fastify'\nexport type { FastifyInstance } from 'fastify'\nexport { type FastifyReply } from 'fastify'`]] as const) expect(findRestrictedImports('src/server/seeded.ts', src).fastify.length > 0, name).toBe(bad)
    for (const [name, bad, src] of [['named-type', true, `import type { FastifyInstance, FastifyRequest } from 'fastify'`], ['named-alias', true, `import { type FastifyInstance as FI } from 'fastify'`], ['type-namespace', true, `import type * as F from 'fastify'`], ['import-equals-type', true, `import type f = require('fastify')`], ['import-type-ref', true, `type A = import('fastify').FastifyInstance`], ['import-type-template', true, 'type T = import(`fastify`).FastifyInstance'], ['import-type-module', true, `type M = import('fastify')`], ['type-reexport', true, `export type { FastifyInstance } from 'fastify'`], ['type-reexport-star', true, `export type * from 'fastify'`], ['type-reexport-ns', true, `export type * as F from 'fastify'`], ['allowed-req-rep', false, `import type { FastifyRequest, FastifyReply } from 'fastify'\ntype R = import('fastify').FastifyRequest\ntype P = import('fastify').FastifyReply\ntype RT = import(\`fastify\`).FastifyRequest\nexport type { FastifyReply } from 'fastify'`]] as const) expect(findRestrictedImports('src/server/seeded.ts', src).fastifyInstance.length > 0, name).toBe(bad)
  })

  test('shell.mount rejects routes outside declared prefixes, refuses root-app routes outside plugins, and preserves native after and register overloads', async () => {
    const { db, audit } = await setupDb()
    try {
      const ok = async () => ({ ok: true }), valid: RoutePlugin = { name: 'unique', prefixes: ['/v1/unique'], register(m) { m.app.get('/v1/unique', ok) } }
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
      for (const [name, run] of [
        ['duplicate-mount', async (s, label) => { s.mount(valid); expect(() => s.mount(valid), label).toThrow(/already mounted/) }],
        ['after-arity', async (s, label) => { let seenAfterError: string | undefined; s.mount({ name: label, prefixes: ['/allowed'], register(m) { m.app.register(async () => { throw new Error('plugin-boom') }).after(err => { seenAfterError = err?.message }) } }); await s.app.ready(); expect(seenAfterError, label).toBe('plugin-boom') }],
        ['promise-plugin-valid', async (s, label) => { s.mount({ name: label, prefixes: ['/allowed'], register(m) { m.app.register(Promise.resolve({ default: async (scoped: typeof m.app) => { scoped.get('/allowed/async', ok) } })) } }); const promiseRes = await s.app.inject({ method: 'GET', url: '/allowed/async' }); expect(promiseRes.statusCode, label).toBe(200); expect(promiseRes.json(), label).toEqual({ ok: true }) }],
      ] as readonly [string, (s: ReturnType<typeof createServerShell>, label: string) => Promise<void>][]) {
        const s = createServerShell({ db, audit, environment: {} })
        try { await run(s, name) } finally { await s.app.close() }
      }
    } finally { db.close() }
  })

  test('Fastify hook lists across all hook types on booted createApp with all conditional adapters match main exactly', async () => {
    const { db, resolver, audit, runner, adapter, fullAdapters, sshHosts, sshExecution } = await setupDb()
    const shell = createAppShell({ db, audit, runner, resolver, adapters: fullAdapters, sshHosts, sshExecution, environment: {} }), { app } = shell
    try {
      await app.ready()
      const cookieHeader = `${browserCookie}=${createBrowserSession(db, 'admin-1', 'csrf-secret-value').id}`, delegationId = randomUUID(), exchanged = exchangeDelegation(db, createDelegation(db, 'user-1', { label: 'contract-delegation', scope: { tools: [{ tool: 'falcon-axi', commands: ['detection list'] }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 60_000 }, [adapter], delegationId).token)
      for (const row of [
        { name: 'hook-snapshot', run: async () => {
          const hooksObj = (app as unknown as Record<symbol, Record<string, ((...args: unknown[]) => unknown)[]>>)[Object.getOwnPropertySymbols(app).find(s => s.description === 'fastify.hooks')!]!
          const onCloseHooks = (app as unknown as Record<symbol, ((...args: unknown[]) => unknown)[]>)[Symbol.for('artium.onCloseHooks')] ?? []
          const onReadyHooks = hooksObj.onReady ?? [], onReadySources = hookSourceNames(onReadyHooks)
          expect(Object.fromEntries(allHookTypes.map(p => [p, p === 'onReady' ? onReadyHooks.map((fn, i) => `${onReadySources[i]}:${classifyHook(p, fn)}`) : (p === 'onClose' ? onCloseHooks : hooksObj[p] ?? []).map(fn => classifyHook(p, fn))])), 'hook-snapshot').toEqual(expectedMainHooks)
        } },
        { name: 'proxy-browser', req: async () => ({ method: 'POST' as const, url: '/v1/tools/falcon-axi/run', headers: { cookie: cookieHeader, 'x-forwarded-for': '203.0.113.9' }, payload: { args: ['--help'] } }), status: 400, code: 'PROXY_HEADERS_UNTRUSTED', check: (res: Awaited<ReturnType<typeof app.inject>>) => { expect(res.headers['x-artium-request-id']).toBeTruthy(); expect(res.headers['content-security-policy']).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/); expect(res.headers['cache-control']).toBe('no-store') } },
        { name: 'proxy-delegated', req: async () => ({ method: 'POST' as const, url: '/v1/tools/falcon-axi/run', headers: { authorization: `Bearer ${exchanged.accessToken}`, 'x-forwarded-for': '203.0.113.9' }, payload: { args: ['detection', 'list'] } }), status: 400, code: 'PROXY_HEADERS_UNTRUSTED', check: () => { expect(audit.query({ event: 'delegation-access', delegationId, limit: 10 }).records.some(r => r.outcome === 'success')).toBe(true) } },
        { name: 'pre-validation-csrf', req: async () => ({ method: 'POST' as const, url: '/v1/account/sessions/revoke', headers: { cookie: cookieHeader }, payload: {} }), status: 403, code: 'CSRF_INVALID' },
        { name: 'native-confirmation', req: async () => {
          const loginPage = await app.inject({ method: 'GET', url: '/login' }), csrfCookie = loginPage.cookies.find(c => c.name === '_csrf')!, csrfMatch = /name="_csrf"[^>]*value="([^"]+)"|value="([^"]+)"[^>]*name="_csrf"/.exec(loginPage.body), tokenValue = csrfMatch?.[1] ?? csrfMatch?.[2]
          expect(tokenValue).toBeTruthy(); const formSession = createBrowserSession(db, 'admin-1', csrfCookie.value), sessionId = (await app.inject({ method: 'GET', url: '/reauth?status=1', headers: { cookie: `${browserCookie}=${formSession.id}` } })).json().sessionId, confirmToken = mintConfirmation(sessionId, 'POST', '/v1/account/sessions/revoke', '')
          return { method: 'POST' as const, url: '/v1/account/sessions/revoke', headers: { cookie: `${browserCookie}=${formSession.id}; _csrf=${csrfCookie.value}`, origin: 'http://localhost:80', 'content-type': 'application/x-www-form-urlencoded' }, payload: `_csrf=${encodeURIComponent(tokenValue!)}&_confirm=${encodeURIComponent(confirmToken)}` }
        }, status: 303, check: (res: Awaited<ReturnType<typeof app.inject>>) => { expect(res.headers.location).toBe('/account') } },
      ]) {
        if ('run' in row && row.run) { await row.run(); continue }
        const res = await app.inject(await row.req!()); expect(res.statusCode, row.name).toBe(row.status); if (row.code) expect(res.json().error.code, row.name).toBe(row.code); row.check?.(res)
      }
    } finally { await app.close(); db.close() }
  })

  test('createPluginApp enforces global shell security invariants and installs upgrade listener only when an upgrade prefix is registered', async () => {
    const { db, resolver, audit, runner, adapter } = await setupDb()
    const login = issueLoginTokens(db, 'user-1')
    if (login.status !== 'authenticated') throw new Error('expected authenticated login')
    const app = createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(toolRunPlugin, { runner, resolver, adapters: [adapter], shutdownRunner: false }) } })
    try {
      const upgradeCases = [
        { name: 'no-upgrade-listener', create: () => app, close: false, expectedListeners: 0, probePath: undefined as string | undefined },
        { name: 'registered-upgrade-prefix', create: () => createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(toolRunPlugin, { runner, resolver, adapters: [adapter], shutdownRunner: false }); shell.registerUpgradePrefix('/v1/tools/kubernetes-axi/sessions/') } }), close: true, expectedListeners: 1, probePath: '/v1/tools/proxmox-axi/streams/1' },
      ]
      for (const c of upgradeCases) {
        const target = c.create()
        try {
          expect(target.server.listenerCount('upgrade'), c.name).toBe(c.expectedListeners)
          if (c.probePath) {
            await target.listen({ port: 0, host: '127.0.0.1' })
            expect(await new Promise<string>((res, rej) => { const socket = net.connect((target.server.address() as net.AddressInfo).port, '127.0.0.1', () => socket.write(`GET ${c.probePath} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`)); let data = ''; socket.on('data', chunk => { data += chunk.toString() }); socket.on('end', () => res(data)); socket.on('error', rej) }), c.name).toContain('403 Forbidden')
          }
        } finally { if (c.close) await target.close() }
      }
      for (const [name, req, status, code, checkRequestId, checkProtectedResultAudit] of [
        ['not-found', { method: 'GET', url: '/v1/does-not-exist' }, 404, 'NOT_FOUND', true, false],
        ['untrusted-proxy', { method: 'POST', url: '/v1/tools/awx-axi/run', headers: { 'x-forwarded-for': '203.0.113.5' }, payload: { args: ['--help'] } }, 400, 'PROXY_HEADERS_UNTRUSTED', false, false],
        ['outdated-cli', { method: 'POST', url: '/v1/tools/awx-axi/run', headers: { 'x-artium-cli-version': '0.0.1' }, payload: { args: ['--help'] } }, 426, 'CLI_OUTDATED', false, false],
        ['missing-result', { method: 'GET', url: '/v1/results/awx-axi/token-create/missing-id', headers: { authorization: `Bearer ${login.accessToken}` } }, 404, 'NOT_FOUND', true, true],
      ] as const) {
        const res = await app.inject(req); const requestId = String(res.headers['x-artium-request-id'] ?? '')
        expect(res.statusCode, name).toBe(status)
        if (checkRequestId) expect(requestId, name).toBeTruthy()
        if (code) expect(res.json().error.code, name).toBe(code)
        if (checkProtectedResultAudit) expect(audit.query({ event: 'protected-result-take', requestId, limit: 10 }).records.some(r => r.target_id === 'missing-id' && r.outcome === 'NOT_FOUND'), name).toBe(true)
      }
    } finally { await app.close() }
    const fullApp = createApp({ db, audit, runner, resolver, adapters: [adapter], environment: {} })
    try { const missing = await fullApp.inject({ method: 'GET', url: '/v1/results/awx-axi/token-create/missing-id', headers: { authorization: `Bearer ${login.accessToken}` } }), requestId = String(missing.headers['x-artium-request-id'] ?? ''); expect(missing.statusCode).toBe(404); expect(requestId).toBeTruthy(); expect(audit.query({ event: 'protected-result-take', requestId, limit: 10 }).records.some(r => r.target_id === 'missing-id' && r.outcome === 'NOT_FOUND')).toBe(true) } finally { await fullApp.close(); db.close() }
  })

  test('createAppShell registers the exact production route inventory and every browser-reachable route runs CSP, Origin, session-cookie, and CSRF hooks', async () => {
    const { db, resolver, audit, runner, fullAdapters, sshHosts, sshExecution } = await setupDb(), routes: { method: string, url: string }[] = []
    const shell = createAppShell({ db, audit, runner, resolver, adapters: fullAdapters, sshHosts, sshExecution, environment: {}, onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) routes.push({ method: m, url }) } })
    try {
      await shell.app.ready()
      const loginPage = await shell.app.inject({ method: 'GET', url: '/login' }), csrfCookie = loginPage.cookies.find(c => c.name === '_csrf')!
      const csrfMatch = /name="_csrf"[^>]*value="([^"]+)"|value="([^"]+)"[^>]*name="_csrf"/.exec(loginPage.body), validCsrfToken = csrfMatch?.[1] ?? csrfMatch?.[2]
      const session = createBrowserSession(db, 'admin-1', csrfCookie.value), fullCookie = `${browserCookie}=${session.id}; _csrf=${csrfCookie.value}`
      const parsed = expectedProductionRoutes.map(e => ({ method: e.slice(0, e.indexOf(' ')), url: e.slice(e.indexOf(' ') + 1) }))
      const mutating = parsed.filter(r => r.method !== 'GET' && r.method !== 'HEAD'), readRoutes = parsed.filter(r => r.method === 'GET' || r.method === 'HEAD')
      for (const [name, run] of [
        ['production-route-inventory', (label: string) => {
          expect([...shell.mountedPlugins].sort(), `${label} mountedPlugins`).toEqual([...productionPluginNames].sort())
          expect(routes.filter(r => !productionRoutePrefixes.some(p => matchesRoutePrefix(r.url, p))), `${label} declaredPrefixes`).toEqual([])
          expect(routes.map(r => `${r.method} ${r.url}`).sort(), `${label} exactRoutes`).toEqual(expectedProductionRoutes)
        }],
        ['login-csrf-token', (label: string) => { expect(validCsrfToken, label).toBeTruthy() }],
        ['route-partition-minimums', (label: string) => { expect(mutating.length, `${label} mutating`).toBeGreaterThan(25); expect(readRoutes.length, `${label} read`).toBeGreaterThan(20) }],
      ] as const) run(name)
      const mutatingChecks = [
        { name: 'missing Origin', skipTheme: false, headers: { cookie: fullCookie }, payload: { _csrf: validCsrfToken } },
        { name: 'missing _csrf cookie', skipTheme: true, headers: { cookie: `${browserCookie}=${session.id}`, origin: 'http://localhost:80' }, payload: {} },
        { name: 'missing submitted CSRF token', skipTheme: true, headers: { cookie: fullCookie, origin: 'http://localhost:80' }, payload: {} },
      ] as const
      for (const route of mutating) {
        const url = materializeUrl(route.url)
        for (const check of mutatingChecks) {
          if (check.skipTheme && route.url === '/theme') continue
          const res = await shell.app.inject({ method: route.method as 'POST' | 'PUT' | 'PATCH' | 'DELETE', url, headers: check.headers, payload: check.payload })
          expect(res.statusCode, `${route.method} ${route.url} ${check.name}`).toBe(403)
          expect(res.body, `${route.method} ${route.url} ${check.name}`).toContain('CSRF_INVALID')
        }
      }
      for (const route of readRoutes) {
        if (route.url === '/' || route.url.startsWith('/health/') || route.url.startsWith('/cli/')) continue
        const res = await shell.app.inject({ method: route.method as 'GET' | 'HEAD', url: materializeUrl(route.url), headers: { cookie: fullCookie } })
        expect(res.headers['content-security-policy'], `${route.method} ${route.url} CSP`).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
        expect(res.headers['cache-control'], `${route.method} ${route.url} cache-control`).toBe('no-store')
      }
    } finally { await shell.app.close(); db.close() }
  })
})
