import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { createAppShell } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import { readAccessMismatches } from '../../src/server/store/access-mismatches.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { readPersonRole, replaceRoleAccess } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// Proposal section 7.2: the shadow comparison skips calls while the rebuild is stale. After an old-model edit at run time it must catch up by itself.
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
const person = 'synthetic-development-user', password = 'CANARY-local-password'
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
let directory: string, db: ReturnType<typeof openStore>, runner: Runner, audit: Audit, resolver: SharedIdentityResolver, hybrid: Adapter<unknown>
let app: ReturnType<typeof createAppShell>['app'], headers: Record<string, string>
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-shadow-runtime-'))
  db = openStore(join(directory, 'artium.db'), key); const store = createCredentialStore(db, key)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${person}'; UPDATE tools SET enabled = 1 WHERE name = 'hybrid-axi'`)
  store.createInstance('hybrid-axi', { name: 'lab', description: '' }, { apiKey: 'CANARY-hybrid-lab' }, person, 1000)
  hybrid = createHybridAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))
  resolver = new SharedIdentityResolver(store, db); audit = new Audit(db, Date.now, () => {}); runner = await Runner.create(join(directory, 'calls'))
  app = createAppShell({ db, runner, audit, adapters: [hybrid], credentialStore: store, resolver, environment: {} }).app
  await app.ready()
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  const authorization = `Bearer ${login.json().accessToken as string}`
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
  headers = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
})
afterAll(async () => { await app.close(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const current = () => (db.prepare('SELECT source_revision = rebuilt_revision AS current FROM access_migration_state WHERE id = 1').get() as { current: number }).current === 1
const settled = () => new Promise(resolve => setImmediate(resolve))
let requests = 0
async function realCall() {
  vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
  try { return (await runTool(db, audit, runner, issueTestAccessToken(db, person), { args: ['quota'], instance: 'lab' }, hybrid, resolver, { requestId: `runtime-${requests++}`, clientAddress: '192.0.2.1' })).exitCode } finally { vi.restoreAllMocks() }
}

test('after an old-model admin edit in shadow the next call starts a rebuild, and later calls are compared without anyone opening the report', async () => {
  expect(current()).toBe(true)
  const role = db.prepare("SELECT revision FROM roles WHERE id = 'synthetic-role'").get() as { revision: number }
  const tools = (db.prepare("SELECT tool FROM role_tools WHERE role_id = 'synthetic-role' ORDER BY tool").all() as { tool: string }[]).map(r => r.tool)
  const edit = await app.inject({ method: 'PUT', url: '/v1/admin/roles/synthetic-role/tools', headers, payload: { tools: tools.filter(t => t !== 'tenable-axi'), expectedRevision: role.revision } })
  expect(edit.statusCode, edit.body).toBe(200)
  expect(current()).toBe(false)

  expect(await realCall()).toBe(0)
  await settled()
  expect(current()).toBe(true)

  // A difference the rebuild does not cause: the person's rebuilt role stops giving the tool, while the old role still gives it.
  replaceRoleAccess(db, readPersonRole(db, person)!.roleId!, { tools: {}, sshHosts: {} }, null, 2000)
  expect(await realCall()).toBe(0)
  expect(readAccessMismatches(db).filter(m => m.tool === 'hybrid-axi').map(m => [m.oldAnswer.split(':')[0], m.newAnswer.split(':')[0]])).toContainEqual(['allowed', 'denied'])
})

test('a save under the access contract in shadow rebuilds once it has committed', async () => {
  db.exec("INSERT INTO roles (id, name) VALUES ('spare-role', 'Spare role'); INSERT INTO role_tools (role_id, tool) VALUES ('spare-role', 'hybrid-axi')")
  await realCall(); await settled()
  expect(current()).toBe(true)
  const revision = (db.prepare("SELECT revision FROM roles WHERE id = 'spare-role'").get() as { revision: number }).revision
  const removed = await app.inject({ method: 'DELETE', url: '/v1/admin/roles/spare-role', headers: { ...headers, 'x-artium-confirm-name': 'Spare role' }, payload: { expectedRevision: revision } })
  expect(removed.statusCode, removed.body).toBe(200)
  await settled()
  expect(current()).toBe(true)
})
