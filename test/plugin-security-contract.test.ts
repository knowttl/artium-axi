import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import net from 'node:net'
import ts from 'typescript'
import { afterEach, describe, expect, test } from 'vitest'
import { createApp, createAppShell, productionPluginNames, productionRoutePrefixes } from '../src/server/app.js'
import { createKubernetesAdapter } from '../src/server/adapters/kubernetes.js'
import { createProxmoxAdapter } from '../src/server/adapters/proxmox.js'
import { createShodanAdapter } from '../src/server/adapters/shodan.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { browserCookie, createBrowserSession, readBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation, issueLoginTokens } from '../src/server/auth/tokens.js'
import { mintConfirmation } from '../src/server/admin/confirmation-token.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { toolRunPlugin } from '../src/server/routes/tool-run.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, matchesRoutePrefix, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'
import { openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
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
  db.prepare(`INSERT INTO role_tools (role_id, tool) VALUES ('role-1', 'falcon-axi'), ('role-1', 'awx-axi'), ('role-1', 'proxmox-axi'), ('role-1', 'kubernetes-axi'), ('role-1', 'shodan-axi')`).run()
  db.prepare(`UPDATE tools SET enabled = 1 WHERE name IN ('falcon-axi', 'awx-axi', 'proxmox-axi', 'kubernetes-axi', 'shodan-axi')`).run()
  db.prepare(`INSERT INTO user_roles (user_id, role_id) VALUES ('admin-1', 'role-1'), ('user-1', 'role-1')`).run()
  const store = new FakeCredentialStore([]).seed(db)
  const resolver = new SharedIdentityResolver(store, db)
  const audit = new Audit(db, Date.now, () => {})
  const runner = await Runner.create(join(dir, 'calls'))
  const source = { getCredential: async () => ({ clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }) }
  const adapter = createRunnerTestAdapter(source)
  const fullAdapters = [adapter, createProxmoxAdapter(source), await createKubernetesAdapter(source), createShodanAdapter(source)]
  const sshHosts = new SshHosts(db, keys)
  const sshExecution = { provider: keys, writeLog: join(dir, 'ssh.log') }
  return { dir, db, keys, store, resolver, audit, runner, adapter, fullAdapters, sshHosts, sshExecution }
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
  const factoryIds = new Set<string>()
  const namespaceIds = new Set<string>()
  function visit(node: ts.Node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === 'fastify' && node.importClause && !node.importClause.isTypeOnly) {
      if (node.importClause.name) {
        factoryIds.add(node.importClause.name.text)
        findings.push(`default import "${node.importClause.name.text}" from "fastify"`)
      }
      const bindings = node.importClause.namedBindings
      if (bindings && ts.isNamespaceImport(bindings)) {
        namespaceIds.add(bindings.name.text)
        findings.push(`namespace import "* as ${bindings.name.text}" from "fastify"`)
      } else if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) {
          if (el.isTypeOnly) continue
          const imported = el.propertyName?.text ?? el.name.text
          if (imported === 'fastify' || imported === 'default') {
            factoryIds.add(el.name.text)
            findings.push(`named factory import "${imported}" from "fastify"`)
          }
        }
      }
    }
    if (ts.isCallExpression(node)) {
      const expr = node.expression
      if (ts.isIdentifier(expr) && (expr.text === 'Fastify' || factoryIds.has(expr.text))) findings.push(`factory call "${expr.text}()"`)
      if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression) && namespaceIds.has(expr.expression.text)) findings.push(`namespace factory call "${expr.expression.text}.${expr.name.text}()"`)
      if (expr.kind === ts.SyntaxKind.ImportKeyword && node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0]!) && node.arguments[0]!.text === 'fastify') findings.push('dynamic import("fastify")')
      if (ts.isIdentifier(expr) && expr.text === 'require' && node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0]!) && node.arguments[0]!.text === 'fastify') findings.push('require("fastify")')
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return findings
}

function findAuthorizeAdminFactoryImport(filePath: string): string[] {
  const source = ts.createSourceFile(filePath, readFileSync(filePath, 'utf8'), ts.ScriptTarget.Latest, true)
  const findings: string[] = []
  function visit(node: ts.Node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text.endsWith('authorize-admin.js') && node.importClause && !node.importClause.isTypeOnly) {
      const bindings = node.importClause.namedBindings
      if (bindings && ts.isNamespaceImport(bindings)) {
        findings.push(`namespace import "* as ${bindings.name.text}" from "${node.moduleSpecifier.text}"`)
      } else if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) {
          if (el.isTypeOnly) continue
          const imported = el.propertyName?.text ?? el.name.text
          if (imported === 'createAuthorizeAdmin') findings.push(`value import "createAuthorizeAdmin" from "${node.moduleSpecifier.text}"`)
        }
      }
    }
    if (ts.isCallExpression(node)) {
      const expr = node.expression
      if (expr.kind === ts.SyntaxKind.ImportKeyword && node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0]!) && node.arguments[0]!.text.endsWith('authorize-admin.js')) {
        findings.push(`dynamic import("${node.arguments[0]!.text}")`)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return findings
}

function materializeUrl(url: string): string {
  return url.replaceAll(':tool', 'awx-axi').replaceAll(':operation', 'token-create').replaceAll(':provider', 'provider-1')
    .replaceAll(':id', 'item-1').replaceAll(':sessionId', 'session-1').replaceAll(':name', 'instance-1').replaceAll(':jobId', 'job-1').replace(/:[a-zA-Z0-9_]+/g, 'param-1')
}

function classifyHook(phase: string, fn: (...args: unknown[]) => unknown): string {
  const src = fn.toString()
  if (fn.name === 'fastifyCookieHandler' || fn.name === 'fastifyCookieOnSendHandler') return fn.name
  if (phase === 'onRequest') {
    if (src.includes('delegation-access')) return 'delegationAccessAudit'
    if (src.includes('styleNonce')) return 'browserCspHeaders'
    if (src.includes('guardBeforeBrowser')) return 'preBrowserRequestGuard'
    if (src.includes('x-artium-request-id')) return 'shellRequestGuard'
  }
  if (phase === 'preValidation') {
    if (src.includes('csrfProtection')) return 'browserOriginCsrf'
    if (src.includes('confirmation')) return 'confirmationGatePreValidation'
  }
  if (phase === 'onSend') {
    if (src.includes('nativeConfirmations')) return 'confirmationGateOnSend'
    if (src.includes('proxmox.reconcile')) return 'reconcileProxmox'
    if (src.includes('delegatedReads')) return 'abortRevokedDelegatedReads'
    if (src.includes('leases.values')) return 'proxmoxStreamsReconcile'
    if (src.includes('pending.values') && src.includes('sessions.values')) return 'shodanSessionsReconcile'
    if (src.includes('pending.values') && src.includes('jobs.values')) return 'shodanExportsReconcile'
    if (src.includes('plans.values') && src.includes('clearTimeout')) return 'shodanCollectionsReconcile'
    if (src.includes('plans.values') && src.includes('discard')) return 'shodanWritesReconcile'
    if (src.includes('await reconcile()') && src.includes('return payload')) return 'kubernetesWorkspacesReconcile'
    if (src.includes('sessions.values') && src.includes('access(session)')) return 'kubernetesSessionsReconcile'
    if (src.includes('connections.reconcile')) return 'sshExecutionsReconcile'
    if (src.includes('active.get(request)') || src.includes('claimed')) return 'transferRoutesOnSend'
  }
  if (phase === 'onResponse') {
    if (src.includes('last_seen_at')) return 'browserLastSeen'
  }
  if (phase === 'onError') {
    if (src.includes('startsWith(prefix)')) return 'proxmoxStreamsOnError'
    if (src.includes('prefixes.some')) return 'shodanDenialsOnError'
    if (src.includes('/v1/tools/kubernetes-axi')) return 'kubernetesSessionsOnError'
    if (src.includes('/v1/ssh/')) return 'sshExecutionsOnError'
    if (src.includes('protected-result-take')) return 'protectedResultTakeAudit'
  }
  if (phase === 'preClose') {
    if (src.includes('leases.values')) return 'proxmoxStreamsPreClose'
    if (src.includes('shutdown.map')) return 'shodanSessionsPreClose'
    if (src.includes('workspaces.values')) return 'kubernetesWorkspacesPreClose'
    if (src.includes('sessions.values') && src.includes('session.timer')) return 'kubernetesSessionsPreClose'
    if (src.includes('connections.shutdown')) return 'sshExecutionsPreClose'
    if (src.includes('entries.values')) return 'transferRoutesPreClose'
    if (src.includes('proxmoxMonitor')) return 'appPreClose'
    if (src.includes('ownsProtectedResults')) return 'toolRunPreClose'
  }
  if (phase === 'onReady') {
    if (src.includes('initialized')) return 'initializedOnReady'
    if (src.includes('await root')) return 'kubernetesWorkspacesOnReady'
    if (src.includes('health.start')) return 'appHealthOnReady'
    if (src.includes('prepareArtifact')) return 'transferRoutesOnReady'
  }
  if (phase === 'onClose') {
    if (src.includes('requests.clear')) return 'deviceOnClose'
    if (src.includes('pending.clear')) return 'ssoOnClose'
  }
  if (phase === 'onRoute') {
    if (src.includes('activePlugin')) return 'shellOnRoute'
    if (src.includes('onRoute')) return 'optionsOnRoute'
  }
  return fn.name || `anon:${src.slice(0, 40).replace(/\s+/g, ' ')}`
}

const allHookTypes = [
  'onRequest', 'preParsing', 'preValidation', 'preHandler', 'preSerialization',
  'onSend', 'onResponse', 'onError', 'onTimeout', 'onRequestAbort',
  'onClose', 'preClose', 'onReady', 'onListen', 'onRoute',
] as const

const expectedMainHooksWithoutOnRoute: Record<(typeof allHookTypes)[number], readonly string[]> = {
  onRequest: ['delegationAccessAudit', 'fastifyCookieHandler', 'browserCspHeaders', 'shellRequestGuard'],
  preParsing: [],
  preValidation: ['browserOriginCsrf', 'confirmationGatePreValidation'],
  preHandler: [],
  preSerialization: [],
  onSend: [
    'fastifyCookieOnSendHandler',
    'confirmationGateOnSend',
    'reconcileProxmox',
    'abortRevokedDelegatedReads',
    'proxmoxStreamsReconcile',
    'shodanSessionsReconcile',
    'shodanCollectionsReconcile',
    'shodanWritesReconcile',
    'shodanExportsReconcile',
    'kubernetesWorkspacesReconcile',
    'kubernetesSessionsReconcile',
    'sshExecutionsReconcile',
    'transferRoutesOnSend',
  ],
  onResponse: ['browserLastSeen'],
  onError: [
    'proxmoxStreamsOnError',
    'shodanDenialsOnError',
    'kubernetesSessionsOnError',
    'sshExecutionsOnError',
    'protectedResultTakeAudit',
  ],
  onTimeout: [],
  onRequestAbort: [],
  onClose: ['deviceOnClose', 'ssoOnClose'],
  preClose: [
    'proxmoxStreamsPreClose',
    'shodanSessionsPreClose',
    'kubernetesWorkspacesPreClose',
    'kubernetesSessionsPreClose',
    'sshExecutionsPreClose',
    'transferRoutesPreClose',
    'appPreClose',
  ],
  onReady: [
    'initializedOnReady',
    'initializedOnReady',
    'initializedOnReady',
    'initializedOnReady',
    'initializedOnReady',
    'kubernetesWorkspacesOnReady',
    'initializedOnReady',
    'appHealthOnReady',
    'transferRoutesOnReady',
  ],
  onListen: [],
  onRoute: [],
}

const expectedProductionRoutes: readonly string[] = [
  'DELETE /v1/admin/roles/:id',
  'DELETE /v1/admin/sso/role-rules/:id',
  'DELETE /v1/admin/tools/:tool/certificates',
  'DELETE /v1/admin/tools/:tool/instances/:name',
  'DELETE /v1/admin/tools/:tool/instances/:name/certificates',
  'DELETE /v1/tools/kubernetes-axi/sessions/:id',
  'DELETE /v1/tools/kubernetes-axi/workspaces/:id',
  'DELETE /v1/tools/proxmox-axi/streams/:id',
  'DELETE /v1/tools/shodan-axi/sessions/:id',
  'GET /',
  'GET /account',
  'GET /admin',
  'GET /admin/assets/astryx.css',
  'GET /admin/assets/fonts/figtree-400.woff2',
  'GET /admin/assets/fonts/figtree-500.woff2',
  'GET /admin/assets/fonts/figtree-600.woff2',
  'GET /admin/assets/fonts/figtree-700.woff2',
  'GET /admin/assets/fonts/figtree-OFL.txt',
  'GET /admin/assets/hydrate.js',
  'GET /admin/assets/reauth-complete.js',
  'GET /admin/audit',
  'GET /admin/credentials',
  'GET /admin/invitations',
  'GET /admin/roles',
  'GET /admin/roles/:id',
  'GET /admin/settings/sign-in',
  'GET /admin/settings/sign-in/:id',
  'GET /admin/settings/sign-in/:id/matches/:ruleId',
  'GET /admin/ssh',
  'GET /admin/ssh/audit',
  'GET /admin/ssh/credentials',
  'GET /admin/tokens',
  'GET /admin/tools',
  'GET /admin/tools/:tool',
  'GET /admin/tools/:tool/instances/:name',
  'GET /admin/users',
  'GET /admin/users/:id',
  'GET /auth/sso/:provider/callback',
  'GET /auth/sso/:provider/start',
  'GET /cli/artium-axi.mjs',
  'GET /cli/artium-axi.mjs.sha256',
  'GET /device',
  'GET /health/live',
  'GET /health/ready',
  'GET /login',
  'GET /password',
  'GET /reauth',
  'GET /v1/account/sessions',
  'GET /v1/account/tokens',
  'GET /v1/admin/audit',
  'GET /v1/admin/audit/export',
  'GET /v1/admin/roles',
  'GET /v1/admin/roles/:id',
  'GET /v1/admin/roles/:id/members',
  'GET /v1/admin/ssh/audit',
  'GET /v1/admin/ssh/audit/export',
  'GET /v1/admin/ssh/credentials',
  'GET /v1/admin/ssh/hosts',
  'GET /v1/admin/sso/invitations',
  'GET /v1/admin/sso/providers',
  'GET /v1/admin/sso/providers/:id/credential',
  'GET /v1/admin/sso/role-rules',
  'GET /v1/admin/tokens',
  'GET /v1/admin/tools',
  'GET /v1/admin/tools/:tool',
  'GET /v1/admin/tools/:tool/certificates',
  'GET /v1/admin/tools/:tool/credential',
  'GET /v1/admin/tools/:tool/instances',
  'GET /v1/admin/tools/:tool/instances/:name',
  'GET /v1/admin/tools/:tool/instances/:name/certificates',
  'GET /v1/admin/users',
  'GET /v1/admin/users/:id',
  'GET /v1/admin/users/:id/sessions',
  'GET /v1/me',
  'GET /v1/results/ado-axi/:operation/:id',
  'GET /v1/results/awx-axi/:operation/:id',
  'GET /v1/results/kubernetes-axi/:operation/:id',
  'GET /v1/results/proxmox-axi/:operation/:id',
  'GET /v1/results/technitium-axi/:operation/:id',
  'GET /v1/skills',
  'GET /v1/tools',
  'GET /v1/tools/kubernetes-axi/sessions',
  'GET /v1/tools/kubernetes-axi/sessions/:id',
  'GET /v1/tools/kubernetes-axi/sessions/:id/artifacts/*',
  'GET /v1/tools/kubernetes-axi/sessions/:id/output',
  'GET /v1/tools/kubernetes-axi/workspaces/:id',
  'GET /v1/tools/kubernetes-axi/workspaces/:id/files/*',
  'GET /v1/tools/proxmox-axi/streams/limits',
  'GET /v1/tools/shodan-axi/exports/:id',
  'GET /v1/tools/shodan-axi/scan-collections/:id',
  'GET /v1/tools/shodan-axi/sessions/:id',
  'HEAD /',
  'HEAD /account',
  'HEAD /admin',
  'HEAD /admin/assets/astryx.css',
  'HEAD /admin/assets/fonts/figtree-400.woff2',
  'HEAD /admin/assets/fonts/figtree-500.woff2',
  'HEAD /admin/assets/fonts/figtree-600.woff2',
  'HEAD /admin/assets/fonts/figtree-700.woff2',
  'HEAD /admin/assets/fonts/figtree-OFL.txt',
  'HEAD /admin/assets/hydrate.js',
  'HEAD /admin/assets/reauth-complete.js',
  'HEAD /admin/audit',
  'HEAD /admin/credentials',
  'HEAD /admin/invitations',
  'HEAD /admin/roles',
  'HEAD /admin/roles/:id',
  'HEAD /admin/settings/sign-in',
  'HEAD /admin/settings/sign-in/:id',
  'HEAD /admin/settings/sign-in/:id/matches/:ruleId',
  'HEAD /admin/ssh',
  'HEAD /admin/ssh/audit',
  'HEAD /admin/ssh/credentials',
  'HEAD /admin/tokens',
  'HEAD /admin/tools',
  'HEAD /admin/tools/:tool',
  'HEAD /admin/tools/:tool/instances/:name',
  'HEAD /admin/users',
  'HEAD /admin/users/:id',
  'HEAD /auth/sso/:provider/callback',
  'HEAD /auth/sso/:provider/start',
  'HEAD /cli/artium-axi.mjs',
  'HEAD /cli/artium-axi.mjs.sha256',
  'HEAD /device',
  'HEAD /health/live',
  'HEAD /health/ready',
  'HEAD /login',
  'HEAD /password',
  'HEAD /reauth',
  'HEAD /v1/account/sessions',
  'HEAD /v1/account/tokens',
  'HEAD /v1/admin/audit',
  'HEAD /v1/admin/audit/export',
  'HEAD /v1/admin/roles',
  'HEAD /v1/admin/roles/:id',
  'HEAD /v1/admin/roles/:id/members',
  'HEAD /v1/admin/ssh/audit',
  'HEAD /v1/admin/ssh/audit/export',
  'HEAD /v1/admin/ssh/credentials',
  'HEAD /v1/admin/ssh/hosts',
  'HEAD /v1/admin/sso/invitations',
  'HEAD /v1/admin/sso/providers',
  'HEAD /v1/admin/sso/providers/:id/credential',
  'HEAD /v1/admin/sso/role-rules',
  'HEAD /v1/admin/tokens',
  'HEAD /v1/admin/tools',
  'HEAD /v1/admin/tools/:tool',
  'HEAD /v1/admin/tools/:tool/certificates',
  'HEAD /v1/admin/tools/:tool/credential',
  'HEAD /v1/admin/tools/:tool/instances',
  'HEAD /v1/admin/tools/:tool/instances/:name',
  'HEAD /v1/admin/tools/:tool/instances/:name/certificates',
  'HEAD /v1/admin/users',
  'HEAD /v1/admin/users/:id',
  'HEAD /v1/admin/users/:id/sessions',
  'HEAD /v1/me',
  'HEAD /v1/skills',
  'HEAD /v1/tools',
  'HEAD /v1/tools/kubernetes-axi/sessions',
  'HEAD /v1/tools/kubernetes-axi/sessions/:id',
  'HEAD /v1/tools/kubernetes-axi/sessions/:id/artifacts/*',
  'HEAD /v1/tools/kubernetes-axi/sessions/:id/output',
  'HEAD /v1/tools/kubernetes-axi/workspaces/:id',
  'HEAD /v1/tools/kubernetes-axi/workspaces/:id/files/*',
  'HEAD /v1/tools/proxmox-axi/streams/limits',
  'HEAD /v1/tools/shodan-axi/exports/:id',
  'HEAD /v1/tools/shodan-axi/scan-collections/:id',
  'HEAD /v1/tools/shodan-axi/sessions/:id',
  'PATCH /v1/admin/roles/:id',
  'PATCH /v1/admin/sso/providers/:id',
  'PATCH /v1/admin/sso/providers/:id/activation',
  'PATCH /v1/admin/sso/providers/:id/credential',
  'PATCH /v1/admin/sso/role-rules/:id',
  'PATCH /v1/admin/token-settings',
  'PATCH /v1/admin/tools/:tool',
  'PATCH /v1/admin/tools/:tool/credential',
  'PATCH /v1/admin/tools/:tool/instances/:name',
  'PATCH /v1/admin/tools/:tool/instances/:name/credential',
  'PATCH /v1/admin/tools/:tool/raw-api',
  'PATCH /v1/admin/tools/:tool/write-access',
  'PATCH /v1/admin/users/:id',
  'POST /device',
  'POST /login',
  'POST /logout',
  'POST /password',
  'POST /reauth',
  'POST /theme',
  'POST /v1/account/sessions/:sessionId/revoke',
  'POST /v1/account/sessions/revoke',
  'POST /v1/account/tokens',
  'POST /v1/account/tokens/:id/revoke',
  'POST /v1/admin/roles',
  'POST /v1/admin/ssh/binding',
  'POST /v1/admin/ssh/credential',
  'POST /v1/admin/ssh/credential-delete',
  'POST /v1/admin/ssh/grant',
  'POST /v1/admin/ssh/host-delete',
  'POST /v1/admin/ssh/hosts',
  'POST /v1/admin/sso/invitations',
  'POST /v1/admin/sso/invitations/:id/resend',
  'POST /v1/admin/sso/invitations/:id/revoke',
  'POST /v1/admin/sso/providers',
  'POST /v1/admin/sso/role-rules',
  'POST /v1/admin/tokens/:id/revoke',
  'POST /v1/admin/tokens/revoke-all',
  'POST /v1/admin/tools/:tool/certificates/inspect',
  'POST /v1/admin/tools/:tool/certificates/trust',
  'POST /v1/admin/tools/:tool/certificates/use-name',
  'POST /v1/admin/tools/:tool/instances',
  'POST /v1/admin/tools/:tool/instances/:name/certificates/inspect',
  'POST /v1/admin/tools/:tool/instances/:name/certificates/trust',
  'POST /v1/admin/tools/:tool/instances/:name/certificates/use-name',
  'POST /v1/admin/tools/:tool/instances/:name/test',
  'POST /v1/admin/tools/:tool/test',
  'POST /v1/admin/tools/gh-axi/device',
  'POST /v1/admin/tools/gh-axi/device/cancel',
  'POST /v1/admin/tools/gh-axi/device/poll',
  'POST /v1/admin/users',
  'POST /v1/admin/users/:id/archive',
  'POST /v1/admin/users/:id/password-reset',
  'POST /v1/admin/users/:id/sessions/:sessionId/revoke',
  'POST /v1/admin/users/:id/sessions/revoke',
  'POST /v1/admin/users/:id/unlock',
  'POST /v1/auth/delegated',
  'POST /v1/auth/device',
  'POST /v1/auth/device/poll',
  'POST /v1/auth/login',
  'POST /v1/auth/logout',
  'POST /v1/auth/password',
  'POST /v1/auth/reauth',
  'POST /v1/auth/refresh',
  'POST /v1/ssh/cancel',
  'POST /v1/ssh/connection/close',
  'POST /v1/ssh/connection/list',
  'POST /v1/ssh/connection/open',
  'POST /v1/ssh/connection/set',
  'POST /v1/ssh/connection/show',
  'POST /v1/ssh/list',
  'POST /v1/ssh/prepare',
  'POST /v1/ssh/show',
  'POST /v1/ssh/submit',
  'POST /v1/tools/:tool/run',
  'POST /v1/tools/kubernetes-axi/sessions',
  'POST /v1/tools/kubernetes-axi/sessions/:id/confirm',
  'POST /v1/tools/kubernetes-axi/workspaces',
  'POST /v1/tools/proxmox-axi/streams',
  'POST /v1/tools/shodan-axi/exports/:id/retrieve',
  'POST /v1/tools/shodan-axi/exports/preview',
  'POST /v1/tools/shodan-axi/exports/start',
  'POST /v1/tools/shodan-axi/scan-collections/preview',
  'POST /v1/tools/shodan-axi/scan-collections/start',
  'POST /v1/tools/shodan-axi/sessions/:id/extend',
  'POST /v1/tools/shodan-axi/sessions/:id/extend/preview',
  'POST /v1/tools/shodan-axi/sessions/:id/read',
  'POST /v1/tools/shodan-axi/sessions/preview',
  'POST /v1/tools/shodan-axi/sessions/start',
  'POST /v1/tools/shodan-axi/writes/execute',
  'POST /v1/tools/shodan-axi/writes/preview',
  'POST /v1/transfers/beyondtrust/cancel',
  'POST /v1/transfers/beyondtrust/execute',
  'POST /v1/transfers/beyondtrust/prepare',
  'POST /v1/transfers/beyondtrust/receipt',
  'POST /v1/transfers/beyondtrust/retrieve',
  'POST /v1/transfers/beyondtrust/status',
  'POST /v1/transfers/checkpoint/cancel',
  'POST /v1/transfers/checkpoint/execute',
  'POST /v1/transfers/checkpoint/prepare',
  'POST /v1/transfers/checkpoint/receipt',
  'POST /v1/transfers/checkpoint/retrieve',
  'POST /v1/transfers/checkpoint/status',
  'POST /v1/transfers/gitea/cancel',
  'POST /v1/transfers/gitea/execute',
  'POST /v1/transfers/gitea/prepare',
  'POST /v1/transfers/gitea/receipt',
  'POST /v1/transfers/gitea/retrieve',
  'POST /v1/transfers/gitea/status',
  'POST /v1/transfers/hybrid/cancel',
  'POST /v1/transfers/hybrid/execute',
  'POST /v1/transfers/hybrid/prepare',
  'POST /v1/transfers/hybrid/receipt',
  'POST /v1/transfers/hybrid/retrieve',
  'POST /v1/transfers/hybrid/status',
  'POST /v1/transfers/mg/cancel',
  'POST /v1/transfers/mg/execute',
  'POST /v1/transfers/mg/prepare',
  'POST /v1/transfers/mg/receipt',
  'POST /v1/transfers/mg/retrieve',
  'POST /v1/transfers/mg/status',
  'PUT /v1/admin/roles/:id/tools',
  'PUT /v1/admin/roles/:id/tools/:tool/instances',
  'PUT /v1/admin/roles/:id/tools/:tool/raw-api',
  'PUT /v1/admin/tools/:tool/credential',
  'PUT /v1/admin/tools/:tool/instances/:name/credential',
  'PUT /v1/admin/tools/:tool/raw-api/routes',
  'PUT /v1/admin/tools/:tool/user-grants',
  'PUT /v1/admin/tools/awx-axi/origin',
  'PUT /v1/admin/users/:id/roles',
  'PUT /v1/tools/kubernetes-axi/workspaces/:id/files/*',
]

function snapshotBootedHooks(app: ReturnType<typeof createApp>, onCloseFns: readonly ((...args: unknown[]) => unknown)[] = []): Record<(typeof allHookTypes)[number], string[]> {
  const hooksSym = Object.getOwnPropertySymbols(app).find(symbol => symbol.description === 'fastify.hooks')!
  const hooksObj = (app as unknown as Record<symbol, Record<string, ((...args: unknown[]) => unknown)[]>>)[hooksSym]!
  const result = {} as Record<(typeof allHookTypes)[number], string[]>
  for (const phase of allHookTypes) {
    if (phase === 'onClose') {
      result[phase] = onCloseFns.map(fn => classifyHook(phase, fn))
    } else {
      result[phase] = (hooksObj[phase] ?? []).map(fn => classifyHook(phase, fn))
    }
  }
  return result
}

describe('plugin security contract', () => {
  test('compile-time shell brands reject unguarded browser plugins, raw Fastify registration, and authorizeAdmin on bearer-only shells', async () => {
    expect(typecheckVirtual(`
      import { createServerShell, type BrowserShell, type RoutePlugin } from '../src/server/shell.js'
      import { toolRunPlugin, type ToolRunDeps } from '../src/server/routes/tool-run.js'
      declare const shell: ReturnType<typeof createServerShell>
      declare const deps: ToolRunDeps
      const browserPlugin: RoutePlugin<void, BrowserShell> = { name: 'b', prefixes: ['/v1/admin/x'], register(s) { s.app.get('/v1/admin/x', async r => ({ u: s.services.authorizeAdmin(r) })) } }
      shell.mount(toolRunPlugin, deps)
      const browserShell = shell.installBrowserSecurity()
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
    expect(typecheckVirtual(`
      import type { FastifyInstance } from 'fastify'
      import type Database from 'better-sqlite3'
      import type { Audit } from '../src/server/audit/audit.js'
      import type { AuthAttempts } from '../src/server/auth/attempts.js'
      import type { ToolAdminOptions } from '../src/server/admin/tools.js'
      import { registerAdmin } from '../src/server/admin/api.js'
      declare const rawApp: FastifyInstance
      declare const db: Database.Database
      declare const audit: Audit
      declare const attempts: AuthAttempts
      declare const tools: ToolAdminOptions
      registerAdmin(rawApp, db, audit, attempts, tools)
    `).length).toBeGreaterThan(0)
    expect(typecheckVirtual(`
      import type Database from 'better-sqlite3'
      import type { Audit } from '../src/server/audit/audit.js'
      import type { AuthAttempts } from '../src/server/auth/attempts.js'
      import type { ToolAdminOptions } from '../src/server/admin/tools.js'
      import type { MountedShell } from '../src/server/shell.js'
      import { registerAdmin } from '../src/server/admin/api.js'
      declare const shell: MountedShell
      declare const db: Database.Database
      declare const audit: Audit
      declare const attempts: AuthAttempts
      declare const tools: ToolAdminOptions
      registerAdmin(shell, db, audit, attempts, tools)
    `).length).toBeGreaterThan(0)
    expect(typecheckVirtual(`
      import type Database from 'better-sqlite3'
      import type { Audit } from '../src/server/audit/audit.js'
      import type { AuthAttempts } from '../src/server/auth/attempts.js'
      import type { ToolAdminOptions } from '../src/server/admin/tools.js'
      import type { BrowserShell } from '../src/server/shell.js'
      import { registerAdmin } from '../src/server/admin/api.js'
      import { registerOverviewPage } from '../src/server/admin/overview.js'
      declare const browserShell: BrowserShell
      declare const db: Database.Database
      declare const audit: Audit
      declare const attempts: AuthAttempts
      declare const tools: ToolAdminOptions
      registerAdmin(browserShell, db, audit, attempts, tools)
      registerOverviewPage(browserShell, db)
    `)).toEqual([])
    expect(typecheckVirtual(`
      import type { FastifyInstance } from 'fastify'
      import type Database from 'better-sqlite3'
      import { registerOverviewPage } from '../src/server/admin/overview.js'
      declare const rawApp: FastifyInstance
      declare const db: Database.Database
      registerOverviewPage(rawApp, db)
    `).length).toBeGreaterThan(0)
    expect(typecheckVirtual(`
      import type Database from 'better-sqlite3'
      import type { Audit } from '../src/server/audit/audit.js'
      import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'
      declare const db: Database.Database
      declare const audit: Audit
      createAuthorizeAdmin(db, audit)
    `).length).toBeGreaterThan(0)
    expect(typecheckVirtual(`
      import type { MountedShell } from '../src/server/shell.js'
      import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'
      declare const shell: MountedShell
      createAuthorizeAdmin(shell)
    `).length).toBeGreaterThan(0)
    expect(typecheckVirtual(`
      import type { BrowserShell } from '../src/server/shell.js'
      import { createAuthorizeAdmin } from '../src/server/auth/authorize-admin.js'
      declare const browserShell: BrowserShell
      createAuthorizeAdmin(browserShell)
    `)).toEqual([])

    const { db, audit } = await setupDb()
    const shell = createServerShell({ db, audit, environment: {} })
    const browserShell = shell.installBrowserSecurity()
    const adminPlugin: RoutePlugin<void, BrowserShell> = {
      name: 'admin-probe',
      prefixes: ['/v1/admin/probe'],
      register(s) { s.app.post('/v1/admin/probe', async r => ({ actor: s.services.authorizeAdmin(r) })) },
    }
    browserShell.mount(adminPlugin)
    await browserShell.app.ready()
    try {
      const session = createBrowserSession(db, 'admin-1', 'csrf-secret')
      const res = await browserShell.app.inject({ method: 'POST', url: '/v1/admin/probe', headers: { cookie: `${browserCookie}=${session.id}` }, payload: {} })
      expect(res.statusCode).toBe(403)
      expect(res.json().error.code).toBe('CSRF_INVALID')
      expect(res.headers['content-security-policy']).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
    } finally { await browserShell.app.close(); db.close() }
  }, 30000)

  test('no file under src/server other than shell.ts imports or calls Fastify factories or createAuthorizeAdmin directly', () => {
    const fastifyViolations: string[] = []
    const authorizeAdminViolations: string[] = []
    let shellHasFastify = false
    let shellHasAuthorizeAdmin = false
    for (const file of walkServerFiles(resolve('src/server'))) {
      const rel = relative(resolve('.'), file)
      const fastifyFindings = findDirectFastifyUsage(file)
      if (rel === 'src/server/shell.ts') shellHasFastify = fastifyFindings.length > 0
      else if (fastifyFindings.length > 0) fastifyViolations.push(`${rel}: ${fastifyFindings.join(', ')}`)
      const authorizeFindings = findAuthorizeAdminFactoryImport(file)
      if (rel === 'src/server/shell.ts') shellHasAuthorizeAdmin = authorizeFindings.length > 0
      else if (authorizeFindings.length > 0) authorizeAdminViolations.push(`${rel}: ${authorizeFindings.join(', ')}`)
    }
    expect(shellHasFastify).toBe(true)
    expect(fastifyViolations).toEqual([])
    expect(shellHasAuthorizeAdmin).toBe(true)
    expect(authorizeAdminViolations).toEqual([])
  })

  test('shell.mount rejects routes outside declared prefixes across all Fastify registration paths and preserves native after and register overloads', async () => {
    const { db, audit } = await setupDb()
    try {
      const valid: RoutePlugin = { name: 'unique', prefixes: ['/v1/unique'], register(m) { m.app.get('/v1/unique', async () => ({ ok: true })) } }
      const dupShell = createServerShell({ db, audit, environment: {} })
      dupShell.mount(valid)
      expect(() => dupShell.mount(valid)).toThrow(/already mounted/)
      await dupShell.app.close()

      const prefixCases: { name: string, expectedMethod: RegExp, expectedUrl: string, register: RoutePlugin['register'] }[] = [
        {
          name: 'direct-get',
          expectedMethod: /GET/,
          expectedUrl: '/v1/forbidden',
          register(m) { m.app.get('/v1/forbidden', async () => ({ ok: true })) },
        },
        {
          name: 'boundary',
          expectedMethod: /GET/,
          expectedUrl: '/allowed-other',
          register(m) { m.app.get('/allowed-other', async () => ({ ok: true })) },
        },
        {
          name: 'trace-shorthand',
          expectedMethod: /TRACE/,
          expectedUrl: '/outside',
          register(m) { m.app.trace('/outside', async () => ({ ok: true })) },
        },
        {
          name: 'query-shorthand',
          expectedMethod: /QUERY/,
          expectedUrl: '/outside',
          register(m) { m.app.query('/outside', async () => ({ ok: true })) },
        },
        {
          name: 'route-method-array',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) { m.app.route({ method: ['GET', 'POST'], url: '/outside', handler: async () => ({ ok: true }) }) },
        },
        {
          name: 'register-options-callback',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) { m.app.register(async () => {}, parent => { parent.get('/outside', async () => ({ ok: true })); return {} }) },
        },
        {
          name: 'onRegister-hook',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) {
            m.app.addHook('onRegister', instance => { instance.get('/outside', async () => ({ ok: true })) })
            m.app.register(async () => {})
          },
        },
        {
          name: 'deferred-register',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) { m.app.register(async scoped => { scoped.get('/outside', async () => ({ ok: true })) }) },
        },
        {
          name: 'chained-register',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) {
            m.app
              .register(async scoped => { scoped.get('/allowed/one', async () => ({ ok: true })) })
              .register(async scoped => { scoped.get('/outside', async () => ({ ok: true })) })
          },
        },
        {
          name: 'after-chained-register',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) {
            m.app
              .register(async scoped => { scoped.get('/allowed/two', async () => ({ ok: true })) })
              .after(() => {})
              .register(async scoped => { scoped.get('/outside', async () => ({ ok: true })) })
          },
        },
        {
          name: 'nested-chained-register',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) {
            m.app.register(async outer => {
              outer
                .register(async inner => { inner.get('/allowed/nested', async () => ({ ok: true })) })
                .register(async inner => { inner.get('/outside', async () => ({ ok: true })) })
            })
          },
        },
        {
          name: 'promise-plugin-outside',
          expectedMethod: /GET/,
          expectedUrl: '/outside',
          register(m) {
            m.app.register(Promise.resolve({ default: async (scoped: typeof m.app) => { scoped.get('/outside', async () => ({ ok: true })) } }))
          },
        },
      ]

      for (const c of prefixCases) {
        const s = createServerShell({ db, audit, environment: {} })
        const plugin: RoutePlugin = { name: c.name, prefixes: ['/allowed'], register: c.register }
        let caught: unknown
        try {
          s.mount(plugin)
          await s.app.ready()
        } catch (err) {
          caught = err
        } finally {
          await s.app.close().catch(() => {})
        }
        expect(caught, `${c.name} must fail boot`).toBeInstanceOf(Error)
        const message = (caught as Error).message
        expect(message, `${c.name} error must name plugin`).toContain(c.name)
        expect(message, `${c.name} error must name method`).toMatch(c.expectedMethod)
        expect(message, `${c.name} error must name URL`).toContain(c.expectedUrl)
        expect(message, `${c.name} error must mention declared prefixes`).toMatch(/outside declared prefixes/)
      }

      const afterShell = createServerShell({ db, audit, environment: {} })
      let seenAfterError: string | undefined
      afterShell.mount({
        name: 'after-arity',
        prefixes: ['/allowed'],
        register(m) {
          m.app
            .register(async () => { throw new Error('plugin-boom') })
            .after(err => {
              seenAfterError = err?.message
            })
        },
      })
      await afterShell.app.ready()
      expect(seenAfterError).toBe('plugin-boom')
      await afterShell.app.close()

      const promiseShell = createServerShell({ db, audit, environment: {} })
      promiseShell.mount({
        name: 'promise-plugin-valid',
        prefixes: ['/allowed'],
        register(m) {
          m.app.register(Promise.resolve({
            default: async (scoped: typeof m.app) => {
              scoped.get('/allowed/async', async () => ({ ok: true }))
            },
          }))
        },
      })
      const promiseRes = await promiseShell.app.inject({ method: 'GET', url: '/allowed/async' })
      expect(promiseRes.statusCode).toBe(200)
      expect(promiseRes.json()).toEqual({ ok: true })
      await promiseShell.app.close()
    } finally {
      db.close()
    }
  })

  test('createApp boots the full production plugin set and registers the exact production route inventory', async () => {
    const { db, resolver, audit, runner, fullAdapters, sshHosts, sshExecution } = await setupDb()
    const routes: { method: string, url: string }[] = []
    const shell = createAppShell({
      db, audit, runner, resolver, adapters: fullAdapters, sshHosts, sshExecution, environment: {},
      onRoute(method, url) { for (const m of Array.isArray(method) ? method : [method]) routes.push({ method: m, url }) },
    })
    try {
      await shell.app.ready()
      expect([...shell.mountedPlugins].sort()).toEqual([...productionPluginNames].sort())
      expect(routes.filter(r => !productionRoutePrefixes.some(p => matchesRoutePrefix(r.url, p)))).toEqual([])
      expect(routes.map(r => `${r.method} ${r.url}`).sort()).toEqual(expectedProductionRoutes)
    } finally { await shell.app.close(); db.close() }
  })

  test('every expected production route reachable with the browser cookie runs CSP, Origin, session-cookie, and CSRF validator hooks', async () => {
    const { db, resolver, audit, runner, fullAdapters, sshHosts, sshExecution } = await setupDb()
    const app = createApp({
      db, audit, runner, resolver, adapters: fullAdapters, sshHosts, sshExecution, environment: {},
    })
    try {
      await app.ready()
      const loginPage = await app.inject({ method: 'GET', url: '/login' })
      const csrfCookie = loginPage.cookies.find(c => c.name === '_csrf')!
      const csrfMatch = /name="_csrf"[^>]*value="([^"]+)"|value="([^"]+)"[^>]*name="_csrf"/.exec(loginPage.body)
      const validCsrfToken = csrfMatch?.[1] ?? csrfMatch?.[2]
      expect(validCsrfToken).toBeTruthy()
      const session = createBrowserSession(db, 'admin-1', csrfCookie.value)
      const fullCookie = `${browserCookie}=${session.id}; _csrf=${csrfCookie.value}`
      const expectedParsed = expectedProductionRoutes.map(entry => {
        const space = entry.indexOf(' ')
        return { method: entry.slice(0, space), url: entry.slice(space + 1) }
      })

      const mutating = expectedParsed.filter(r => r.method !== 'GET' && r.method !== 'HEAD')
      expect(mutating.length).toBeGreaterThan(25)
      for (const route of mutating) {
        const url = materializeUrl(route.url)
        const noOrigin = await app.inject({
          method: route.method as 'POST' | 'PUT' | 'PATCH' | 'DELETE',
          url,
          headers: { cookie: fullCookie },
          payload: { _csrf: validCsrfToken },
        })
        expect(noOrigin.statusCode, `${route.method} ${route.url} must reject missing Origin even with valid CSRF`).toBe(403)
        expect(noOrigin.body, `${route.method} ${route.url} missing Origin must report CSRF_INVALID`).toContain('CSRF_INVALID')

        if (route.url !== '/theme') {
          const missingCsrfCookie = await app.inject({
            method: route.method as 'POST' | 'PUT' | 'PATCH' | 'DELETE',
            url,
            headers: { cookie: `${browserCookie}=${session.id}`, origin: 'http://localhost:80' },
            payload: {},
          })
          expect(missingCsrfCookie.statusCode, `${route.method} ${route.url} must reject missing _csrf cookie`).toBe(403)
          expect(missingCsrfCookie.body, `${route.method} ${route.url} missing _csrf cookie must report CSRF_INVALID`).toContain('CSRF_INVALID')

          const missingCsrfToken = await app.inject({
            method: route.method as 'POST' | 'PUT' | 'PATCH' | 'DELETE',
            url,
            headers: { cookie: fullCookie, origin: 'http://localhost:80' },
            payload: {},
          })
          expect(missingCsrfToken.statusCode, `${route.method} ${route.url} must reject missing submitted CSRF token with valid session+_csrf cookies`).toBe(403)
          expect(missingCsrfToken.body, `${route.method} ${route.url} missing submitted CSRF token must report CSRF_INVALID`).toContain('CSRF_INVALID')
        }
      }

      const readRoutes = expectedParsed.filter(r => r.method === 'GET' || r.method === 'HEAD')
      expect(readRoutes.length).toBeGreaterThan(20)
      for (const route of readRoutes) {
        if (route.url === '/' || route.url.startsWith('/health/') || route.url.startsWith('/cli/')) continue
        const res = await app.inject({ method: route.method as 'GET' | 'HEAD', url: materializeUrl(route.url), headers: { cookie: fullCookie } })
        expect(res.headers['content-security-policy'], `${route.method} ${route.url} must set CSP nonce`).toMatch(/style-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
        expect(res.headers['cache-control'], `${route.method} ${route.url} must set cache-control: no-store`).toBe('no-store')
      }
    } finally { await app.close(); db.close() }
  })

  test('Fastify hook lists across all hook types on booted createApp with all conditional adapters match main exactly', async () => {
    const { db, resolver, audit, runner, adapter, fullAdapters, sshHosts, sshExecution } = await setupDb()
    const shell = createAppShell({ db, audit, runner, resolver, adapters: fullAdapters, sshHosts, sshExecution, environment: {} })
    const { app } = shell
    try {
      await app.ready()
      const actualHooks = snapshotBootedHooks(app, (shell as unknown as { onCloseHooks?: readonly ((...args: unknown[]) => unknown)[] }).onCloseHooks ?? [])
      expect(actualHooks).toEqual(expectedMainHooksWithoutOnRoute)

      const session = createBrowserSession(db, 'admin-1', 'csrf-secret-value')
      const cookieHeader = `${browserCookie}=${session.id}`
      const proxyBrowser = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers: { cookie: cookieHeader, 'x-forwarded-for': '203.0.113.9' }, payload: { args: ['--help'] } })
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

  test('createPluginApp enforces global shell security invariants and installs upgrade listener only when an upgrade prefix is registered', async () => {
    const { db, resolver, audit, runner, adapter } = await setupDb()
    const app = createPluginApp({ db, audit, environment: {}, mount(shell) { shell.mount(toolRunPlugin, { runner, resolver, adapters: [adapter] }) } })
    try {
      expect(app.server.listenerCount('upgrade')).toBe(0)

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
    } finally { await app.close() }

    const upgradeApp = createPluginApp({
      db, audit, environment: {},
      mount(shell) {
        shell.mount(toolRunPlugin, { runner, resolver, adapters: [adapter] })
        shell.registerUpgradePrefix('/v1/tools/kubernetes-axi/sessions/')
      },
    })
    try {
      expect(upgradeApp.server.listenerCount('upgrade')).toBe(1)
      await upgradeApp.listen({ port: 0, host: '127.0.0.1' })
      const address = upgradeApp.server.address() as net.AddressInfo
      const upgradeResponse = await new Promise<string>((res, rej) => {
        const socket = net.connect(address.port, '127.0.0.1', () => socket.write('GET /v1/tools/proxmox-axi/streams/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'))
        let data = ''
        socket.on('data', chunk => { data += chunk.toString() })
        socket.on('end', () => res(data))
        socket.on('error', rej)
      })
      expect(upgradeResponse).toContain('403 Forbidden')
    } finally { await upgradeApp.close(); db.close() }
  })
})
