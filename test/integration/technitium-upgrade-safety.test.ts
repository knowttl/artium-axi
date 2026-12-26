import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, expect, test, vi } from 'vitest'
import { accessExportSchema, buildAccessExport, openRestoreReview, restoreReview } from '../../src/server/access-migration/restore-review.js'
import { createGhAdapter } from '../../src/server/adapters/gh.js'
import { createAppShell } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { hashToken } from '../../src/server/auth/tokens.js'
import { ToolHealth } from '../../src/server/health/health.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import { createCredentialStore, encryptJson, openStore, rotateKey } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

const ADMIN_ID = 'synthetic-development-user'
const TECH_SECRET = 'CANARY-technitium-upgrade-secret-token'
const GH_SECRET = 'CANARY-gh-upgrade-secret-token'
const TECH_CRED_ID = '00000000-0000-4000-8000-000000000091'
const GH_CRED_ID = '00000000-0000-4000-8000-000000000092'
const MULTI_DELEGATION_TOKEN = 'artd_' + 'A'.repeat(43)
const TECH_ONLY_DELEGATION_TOKEN = 'artd_' + 'B'.repeat(43)

const masterKey = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 11).toString('base64') })
const rotatedKey = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 22).toString('base64') })
const okResult: RunnerResult = { stdout: '{"ok":true}\n', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 12, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }

function makeSelfSignedCert(dir: string): { pem: string; fingerprint: string } {
  const keyPath = join(dir, 'cert.key'), certPath = join(dir, 'cert.crt')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', keyPath, '-out', certPath, '-days', '10', '-nodes', '-subj', '/CN=dns.example.test'], { stdio: 'ignore' })
  const pem = readFileSync(certPath, 'utf8')
  const fp = execFileSync('openssl', ['x509', '-in', certPath, '-noout', '-fingerprint', '-sha256'], { encoding: 'utf8' })
    .replace(/^.*=/, '').trim()
  return { pem, fingerprint: fp }
}

const cleanups: (() => Promise<void> | void)[] = []
afterEach(async () => {
  vi.restoreAllMocks()
  while (cleanups.length) await cleanups.pop()!()
})

async function buildPreUpgradeDatabase(dir: string) {
  const dbPath = join(dir, 'artium.db')
  const db = openStore(dbPath, masterKey)
  await seedToolUser(db, { withRole: false })
  const now = Date.now(), key = masterKey.getKey()
  const cert = makeSelfSignedCert(dir)

  // Seed pre-upgrade 0.1.5 Technitium state alongside an active gh-axi tool.
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${ADMIN_ID}';
    UPDATE tools SET enabled = 1 WHERE name = 'gh-axi';
    INSERT INTO roles (id, name, description) VALUES ('ops-role', 'Operations', 'Manages DNS and GitHub');
    UPDATE users SET role_id = 'ops-role' WHERE id = '${ADMIN_ID}';`)

  const techSettings = JSON.stringify({
    writes: { allowWrites: true, operations: ['OP-057'] },
    hostWrites: { allowWrites: true, operations: ['OP-057'] },
    showSecrets: true,
  })
  db.prepare(`INSERT INTO tools (name, enabled, pinned_version, native_settings, revision, updated_at, updated_by, raw_api_mode, restrict_commands)
    VALUES ('technitium-axi', 1, '0.1.1', ?, 3, ?, ?, 'off', 0)`).run(techSettings, now, ADMIN_ID)

  const techEnc = encryptJson(TECH_CRED_ID, 'technitium-axi', {
    origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: TECH_SECRET, tlsServerName: 'dns-cert.example.test',
  }, key)
  db.prepare(`INSERT INTO credentials (id, tool, name, description, enabled, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag, revision, updated_at, updated_by)
    VALUES (@id, @tool, 'primary-dns', 'Legacy DNS instance', 1, 0, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, 2, @now, @actor)`)
    .run({ ...techEnc, now, actor: ADMIN_ID })

  const ghEnc = encryptJson(GH_CRED_ID, 'gh-axi', { origin: 'https://github.com', auth: 'token', token: GH_SECRET }, key)
  db.prepare(`INSERT INTO credentials (id, tool, name, description, enabled, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag, revision, updated_at, updated_by)
    VALUES (@id, @tool, 'primary-gh', 'GitHub instance', 1, 0, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, 1, @now, @actor)`)
    .run({ ...ghEnc, now, actor: ADMIN_ID })

  db.prepare(`INSERT INTO tool_health (credential_id, tool, credential_revision, checked_at, status, error_code)
    VALUES (?, 'technitium-axi', 2, ?, 'error', 'UPSTREAM_AUTH_FAILED')`).run(TECH_CRED_ID, now)

  db.prepare(`INSERT INTO trusted_certificates (id, credential_id, endpoint, fingerprint, leaf_fingerprint, pem, leaf_pem, mode, created_at, created_by)
    VALUES ('cert-tech-1', ?, 'https://dns.example.test:443/', ?, ?, ?, ?, 'pin', ?, ?)`).run(TECH_CRED_ID, cert.fingerprint, cert.fingerprint, cert.pem, cert.pem, now, ADMIN_ID)

  db.prepare(`INSERT INTO role_tool_access (role_id, tool, later_level, raw_api)
    VALUES ('ops-role', 'technitium-axi', 'write', 0), ('ops-role', 'gh-axi', 'read', 0)`).run()
  db.prepare(`INSERT INTO role_instance_levels (role_id, tool, credential_id, level)
    VALUES ('ops-role', 'technitium-axi', ?, 'write'), ('ops-role', 'gh-axi', ?, 'read')`).run(TECH_CRED_ID, GH_CRED_ID)
  const preUpgradeRoleAccess = {
    tools: {
      'technitium-axi': { laterLevel: 'write', rawApi: false, instances: { [TECH_CRED_ID]: 'write' } },
      'gh-axi': { laterLevel: 'read', rawApi: false, instances: { [GH_CRED_ID]: 'read' } },
    },
    sshHosts: {},
  }
  db.prepare(`INSERT INTO role_access_versions (role_id, revision, actor, saved_at, access)
    VALUES ('ops-role', 1, ?, ?, ?)`).run(ADMIN_ID, now, JSON.stringify(preUpgradeRoleAccess))

  db.prepare(`INSERT INTO delegations (id, creator_id, token_hash, label, scope_json, read_only, single_use, created_at, expires_at)
    VALUES ('del-multi', ?, ?, 'Multi tool token', ?, 1, 0, ?, ?)`).run(
    ADMIN_ID, hashToken(MULTI_DELEGATION_TOKEN),
    JSON.stringify({ tools: [{ tool: 'technitium-axi', instances: [TECH_CRED_ID] }, { tool: 'gh-axi', instances: [GH_CRED_ID] }] }),
    now, now + 3_600_000,
  )
  db.prepare(`INSERT INTO delegations (id, creator_id, token_hash, label, scope_json, read_only, single_use, created_at, expires_at)
    VALUES ('del-tech-only', ?, ?, 'Technitium only token', ?, 1, 0, ?, ?)`).run(
    ADMIN_ID, hashToken(TECH_ONLY_DELEGATION_TOKEN),
    JSON.stringify({ tools: [{ tool: 'technitium-axi', instances: [TECH_CRED_ID] }] }),
    now, now + 3_600_000,
  )

  db.prepare(`INSERT INTO audit (occurred_at, event, user_id, tool, arguments, request_id, exit_code, duration_ms, stdout_bytes, stderr_bytes, outcome, action, native_audit_id, native_journal_result, credential_id, instance)
    VALUES (?, 'run-terminal', ?, 'technitium-axi', '["zone","list"]', 'req-tech-1', 0, 42, 128, 0, 'completed', 'read', 'native-audit-1', '{"status":"ok"}', ?, 'primary-dns')`)
    .run(now - 5000, ADMIN_ID, TECH_CRED_ID)
  db.prepare(`INSERT INTO audit (occurred_at, event, user_id, tool, request_id, outcome, action, target_id, credential_id, instance)
    VALUES (?, 'admin-change', ?, 'technitium-axi', 'req-tech-2', 'success', 'set-tool-settings', 'technitium-axi', ?, 'primary-dns')`)
    .run(now - 4000, ADMIN_ID, TECH_CRED_ID)

  const storedBefore = {
    tool: db.prepare("SELECT * FROM tools WHERE name = 'technitium-axi'").get(),
    credential: db.prepare("SELECT * FROM credentials WHERE id = ?").get(TECH_CRED_ID),
    health: db.prepare("SELECT * FROM tool_health WHERE credential_id = ?").get(TECH_CRED_ID),
    cert: db.prepare("SELECT * FROM trusted_certificates WHERE id = 'cert-tech-1'").get(),
    roleTool: db.prepare("SELECT * FROM role_tool_access WHERE tool = 'technitium-axi'").get(),
    roleInst: db.prepare("SELECT * FROM role_instance_levels WHERE tool = 'technitium-axi'").get(),
    auditCount: (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE tool = 'technitium-axi'").get() as { n: number }).n,
  }
  db.pragma('wal_checkpoint(TRUNCATE)')
  db.close()

  const preUpgradeExport = {
    format: 'artium-access-export' as const,
    version: 1 as const,
    exportedAt: new Date(now).toISOString(),
    accessModel: 'final' as const,
    people: [{ id: ADMIN_ID, username: 'synthetic-user', state: 'enabled' as const, administrator: true }],
    invitations: [],
    targets: [
      { tool: 'technitium-axi', id: TECH_CRED_ID, name: 'primary-dns', enabled: true, locked: false },
      { tool: 'gh-axi', id: GH_CRED_ID, name: 'primary-gh', enabled: true, locked: false },
    ],
    tools: [
      { name: 'technitium-axi', enabled: true, limits: { nativeSettings: JSON.parse(techSettings), restrictCommands: false, rawApiMode: 'off' as const, rawApiRoutes: { get: [], write: [] } } },
      { name: 'gh-axi', enabled: true, limits: { nativeSettings: {}, restrictCommands: false, rawApiMode: 'off' as const, rawApiRoutes: { get: [], write: [] } } },
    ],
    access: [
      `${ADMIN_ID}\0technitium-axi\0\0has-tool\0`,
      `${ADMIN_ID}\0technitium-axi\0${TECH_CRED_ID}\0read\0`,
      `${ADMIN_ID}\0gh-axi\0\0has-tool\0`,
      `${ADMIN_ID}\0gh-axi\0${GH_CRED_ID}\0read\0`,
    ],
  }

  return { dbPath, storedBefore, preUpgradeExport }
}

test('upgrading an existing database with stored Technitium data does not crash, preserves stored data, refuses calls, keeps audit readable, and keeps other tools working', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'artium-tech-upgrade-'))
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }))
  const { dbPath, storedBefore, preUpgradeExport } = await buildPreUpgradeDatabase(dir)

  // Key rotation on a copy succeeds without crashing on the stored Technitium credential row.
  const rotatedCopy = join(dir, 'rotated.db')
  copyFileSync(dbPath, rotatedCopy)
  expect(() => rotateKey(rotatedCopy, masterKey, rotatedKey)).not.toThrow()
  const checkRotated = new Database(rotatedCopy, { readonly: true })
  try {
    expect(checkRotated.prepare('SELECT key_id FROM credentials WHERE id = ?').get(TECH_CRED_ID)).toEqual({ key_id: rotatedKey.getKey().id })
  } finally { checkRotated.close() }

  // Start the new code on the upgraded database.
  const db = openStore(dbPath, masterKey)
  cleanups.push(() => { db.close() })
  const store = createCredentialStore(db, masterKey)
  const sshHosts = new SshHosts(db, masterKey)
  const source = new EmbeddedSecretSource(store)
  const ghAdapter = createGhAdapter(source)
  const runner = await Runner.create(join(dir, 'calls'))
  cleanups.push(() => runner.shutdown())
  const audit = new Audit(db, Date.now, () => {})
  const health = new ToolHealth(db, audit, runner, [ghAdapter], store)
  const resolver = new SharedIdentityResolver(store, db)
  const { app } = createAppShell({
    db, runner, audit, adapters: [ghAdapter], credentialStore: store, resolver, environment: {}, sshHosts,
  })
  await app.ready()
  cleanups.push(() => app.close())

  const assertNoSecretLeak = (text: string, label: string) => {
    expect(text, label).not.toContain(TECH_SECRET)
    expect(text, label).not.toContain(GH_SECRET)
  }

  // 1. Stored Technitium data was neither destroyed nor rewritten on startup.
  expect(db.prepare("SELECT * FROM tools WHERE name = 'technitium-axi'").get()).toEqual(storedBefore.tool)
  expect(db.prepare('SELECT * FROM credentials WHERE id = ?').get(TECH_CRED_ID)).toEqual(storedBefore.credential)
  expect(db.prepare('SELECT * FROM tool_health WHERE credential_id = ?').get(TECH_CRED_ID)).toEqual(storedBefore.health)
  expect(db.prepare("SELECT * FROM trusted_certificates WHERE id = 'cert-tech-1'").get()).toEqual(storedBefore.cert)
  expect(db.prepare("SELECT * FROM role_tool_access WHERE tool = 'technitium-axi'").get()).toEqual(storedBefore.roleTool)
  expect(db.prepare("SELECT * FROM role_instance_levels WHERE tool = 'technitium-axi'").get()).toEqual(storedBefore.roleInst)
  expect((db.prepare("SELECT COUNT(*) AS n FROM audit WHERE tool = 'technitium-axi'").get() as { n: number }).n).toBe(storedBefore.auditCount)

  // 2. Admin pages and APIs render cleanly without crashing or leaking secrets.
  const browserHeaders = { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, ADMIN_ID, 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
  const accessToken = issueTestAccessToken(db, ADMIN_ID)
  const bearerHeaders = { authorization: `Bearer ${accessToken}` }

  for (const path of [
    '/admin',
    '/admin/tools',
    '/admin/tools/gh-axi',
    '/admin/roles',
    '/admin/roles/ops-role',
    '/admin/users',
    `/admin/users/${ADMIN_ID}`,
    '/admin/tokens',
    '/admin/audit',
    '/admin/audit?tool=technitium-axi',
    '/account',
  ]) {
    const res = await app.inject({ method: 'GET', url: path, headers: browserHeaders })
    expect(res.statusCode, `GET ${path}: ${res.body.slice(0, 300)}`).toBe(200)
    assertNoSecretLeak(res.body, `GET ${path}`)
  }

  // Admin API routes succeed and never include technitium-axi as an active tool.
  for (const path of [
    '/v1/admin/tools',
    '/v1/admin/roles',
    '/v1/admin/roles/ops-role',
    '/v1/admin/roles/ops-role/history',
    '/v1/admin/users',
    `/v1/admin/users/${ADMIN_ID}`,
    `/v1/admin/users/${ADMIN_ID}/effective-access`,
    '/v1/account/tokens',
    '/v1/admin/audit',
    '/v1/admin/audit?tool=technitium-axi',
    '/v1/admin/audit/export?format=jsonl&tool=technitium-axi',
    '/v1/admin/audit/export?format=csv&tool=technitium-axi',
  ]) {
    const res = await app.inject({ method: 'GET', url: path, headers: browserHeaders })
    expect(res.statusCode, `GET ${path}: ${res.body.slice(0, 300)}`).toBe(200)
    assertNoSecretLeak(res.body, `GET ${path}`)
  }

  const toolsApi = (await app.inject({ method: 'GET', url: '/v1/admin/tools', headers: browserHeaders })).json() as { tools: { name: string }[] }
  expect(toolsApi.tools.some(t => t.name === 'technitium-axi')).toBe(false)

  // Direct admin access to the removed tool is refused cleanly (404 NOT_FOUND, not 500).
  for (const path of ['/admin/tools/technitium-axi', '/v1/admin/tools/technitium-axi']) {
    const res = await app.inject({ method: 'GET', url: path, headers: browserHeaders })
    expect(res.statusCode, `GET ${path}`).toBe(404)
    assertNoSecretLeak(res.body, `GET ${path}`)
  }

  // 3. Historical Technitium audit records stay readable and exportable.
  const auditRes = await app.inject({ method: 'GET', url: '/v1/admin/audit?tool=technitium-axi', headers: browserHeaders })
  const auditBody = auditRes.json() as { records: { tool: string | null; request_id: string; native_audit_id: string | null }[] }
  expect(auditBody.records.map(r => r.request_id)).toEqual(['req-tech-2', 'req-tech-1'])
  expect(auditBody.records.every(r => r.tool === 'technitium-axi')).toBe(true)
  const auditPage = await app.inject({ method: 'GET', url: '/admin/audit?tool=technitium-axi', headers: browserHeaders })
  expect(auditPage.body).toContain('technitium-axi')
  const auditJsonl = await app.inject({ method: 'GET', url: '/v1/admin/audit/export?format=jsonl&tool=technitium-axi', headers: browserHeaders })
  expect(auditJsonl.body.trim().split('\n')).toHaveLength(2)

  // 4. Access export and restore review handle both the upgraded store and a pre-upgrade export containing Technitium.
  const exported = buildAccessExport(db, {})
  expect(() => accessExportSchema.parse(exported)).not.toThrow()
  expect(exported.tools.some(t => t.name === 'technitium-axi')).toBe(false)
  expect(exported.targets.some(t => t.tool === 'technitium-axi')).toBe(false)
  expect(exported.access.some(k => k.includes('technitium-axi'))).toBe(false)
  expect(exported.targets.some(t => t.tool === 'gh-axi' && t.id === GH_CRED_ID)).toBe(true)

  expect(() => accessExportSchema.parse(preUpgradeExport)).not.toThrow()
  openRestoreReview(db, preUpgradeExport)
  const review = restoreReview(db, {})
  expect(review).not.toBeNull()
  expect(review!.lines.some(l => (l.tool as string | null) === 'technitium-axi')).toBe(false)
  const restorePage = await app.inject({ method: 'GET', url: '/admin/access-restore', headers: browserHeaders })
  expect(restorePage.statusCode, restorePage.body.slice(0, 300)).toBe(200)
  assertNoSecretLeak(restorePage.body, 'GET /admin/access-restore')
  // Clear restore review so non-admin/delegated checks below run normally.
  for (const table of ['access_restore_accepted', 'access_restore_confirmed_roles', 'access_restore_review']) db.exec(`DELETE FROM ${table}`)

  // 5. Calls to the removed tool are refused clearly and reach no vendor.
  const runSpy = vi.spyOn(runner, 'run').mockResolvedValue(okResult)
  const removedCall = await app.inject({
    method: 'POST', url: '/v1/tools/technitium-axi/run', headers: bearerHeaders, payload: { args: ['status'] },
  })
  expect(removedCall.statusCode).toBe(400)
  expect(removedCall.json()).toMatchObject({ error: { code: 'INVALID_INPUT', source: 'artium-axi' } })
  expect(runSpy).not.toHaveBeenCalled()
  assertNoSecretLeak(removedCall.body, 'POST /v1/tools/technitium-axi/run')

  const removedResult = await app.inject({
    method: 'GET', url: '/v1/results/technitium-axi/OP-006/00000000-0000-4000-8000-000000000001', headers: bearerHeaders,
  })
  expect(removedResult.statusCode).toBe(404)

  // 6. Calls to other tools keep working (both regular session and pre-upgrade multi-tool delegation).
  const ghCall = await app.inject({
    method: 'POST', url: '/v1/tools/gh-axi/run', headers: bearerHeaders, payload: { args: ['issue', 'list', '-R', 'owner/repo'] },
  })
  expect(ghCall.statusCode, ghCall.body).toBe(200)
  expect(runSpy).toHaveBeenCalledTimes(1)

  const multiExchange = await app.inject({ method: 'POST', url: '/v1/auth/delegated', payload: { token: MULTI_DELEGATION_TOKEN } })
  expect(multiExchange.statusCode, multiExchange.body).toBe(200)
  const multiToken = (multiExchange.json() as { accessToken: string }).accessToken
  const multiMe = await app.inject({ method: 'GET', url: '/v1/me', headers: { authorization: `Bearer ${multiToken}` } })
  expect(multiMe.statusCode, multiMe.body).toBe(200)
  assertNoSecretLeak(multiMe.body, 'GET /v1/me (multi delegation)')
  const multiTools = await app.inject({ method: 'GET', url: '/v1/tools', headers: { authorization: `Bearer ${multiToken}` } })
  expect(multiTools.statusCode, multiTools.body).toBe(200)
  expect((multiTools.json() as { tools: { name: string }[] }).tools.map(t => t.name)).toEqual(['gh-axi'])
  const multiGhCall = await app.inject({
    method: 'POST', url: '/v1/tools/gh-axi/run', headers: { authorization: `Bearer ${multiToken}` }, payload: { args: ['issue', 'list', '-R', 'owner/repo'] },
  })
  expect(multiGhCall.statusCode, multiGhCall.body).toBe(200)

  const techOnlyExchange = await app.inject({ method: 'POST', url: '/v1/auth/delegated', payload: { token: TECH_ONLY_DELEGATION_TOKEN } })
  expect(techOnlyExchange.statusCode, techOnlyExchange.body).toBe(200)
  const techOnlyToken = (techOnlyExchange.json() as { accessToken: string }).accessToken
  const techOnlyMe = await app.inject({ method: 'GET', url: '/v1/me', headers: { authorization: `Bearer ${techOnlyToken}` } })
  expect(techOnlyMe.statusCode, techOnlyMe.body).toBe(200)
  expect((techOnlyMe.json() as { delegation: { scope: { tools: unknown[] } } }).delegation.scope.tools).toEqual([])
  const techOnlyTools = await app.inject({ method: 'GET', url: '/v1/tools', headers: { authorization: `Bearer ${techOnlyToken}` } })
  expect(techOnlyTools.statusCode, techOnlyTools.body).toBe(200)
  expect((techOnlyTools.json() as { tools: unknown[] }).tools).toEqual([])

  // 7. Health checks on active tools work cleanly without crashing on stored Technitium rows.
  health.start()
  const ghHealth = await health.check('gh-axi', ADMIN_ID, 'req-health-gh', '127.0.0.1')
  expect(ghHealth.status).toBe('ok')
  await health.stop()
})
