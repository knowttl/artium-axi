import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import type { AccessEffect, TargetAnswer } from '../src/server/admin/access-changes.js'
import { createAzAdapter } from '../src/server/adapters/az.js'
import { AzureTokenCache } from '../src/server/adapters/azure-token-cache.js'
import { loadCredentialProfile } from '../src/server/adapters/credential-profile.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { credentialFetch } from '../src/server/credential-tls.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { checkToolPolicy } from '../src/server/policy/policy.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore, type MutableCredentialStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { readPersonRole, readRoleAccess, replaceRoleAccess, type RoleAccess } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { accessChangeRoutes } from '../src/shared/access-change-routes.js'
import { falconOpenOperations, falconWriteOperations } from '../src/shared/api.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { seedToolUser } from './fixtures/tokens.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'

vi.mock('../src/server/credential-tls.js', async importOriginal => ({ ...await importOriginal<typeof import('../src/server/credential-tls.js')>(), credentialFetch: vi.fn() }))

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
const admin = 'synthetic-development-user', password = 'CANARY-local-password'
const falconValue = { clientId: 'synthetic-client', clientSecret: 'CANARY-secret', region: 'us-2' }
type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
let directory: string, db: Database.Database, store: MutableCredentialStore, app: ReturnType<typeof createAppShell>['app'], reset: () => void
let headers: Record<string, string>, ordinaryHeaders: Record<string, string>
const routes: string[] = []

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-contract-'))
  db = openStore(join(directory, 'artium.db'), key); restrictEveryTool(db)
  await seedToolUser(db, { withRole: false })
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; UPDATE tools SET enabled = 1 WHERE name IN ('falcon-axi', 'awx-axi', 'gh-axi')`)
  store = createCredentialStore(db, key)
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [createAzAdapter(new EmbeddedSecretSource(store), join(directory, 'az-writes.log'), new AzureTokenCache(), loadCredentialProfile('az-axi', join(process.cwd(), 'tools/node_modules/@knowttl/az-axi/axi-credential.schema.json')))] as unknown as Adapter<unknown>[], credentialStore: store,
    resolver: new SharedIdentityResolver(store, db), environment: {}, onRoute: (method, url) => { for (const m of [method].flat()) routes.push(`${m} ${url}`) } }).app
  await app.ready()
  db.exec("INSERT INTO users (id, username, display_name, password_hash, must_change) SELECT 'synthetic-ordinary', 'synthetic-ordinary', 'Ordinary', password_hash, 0 FROM users LIMIT 1")
  const confirmed = async (username: string) => {
    const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username, password } })
    const authorization = `Bearer ${login.json().accessToken as string}`
    const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
    return { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  }
  headers = await confirmed('synthetic-user'); ordinaryHeaders = await confirmed('synthetic-ordinary')
  reset = createStoreSnapshot(db)
})
beforeEach(() => { reset() })
afterEach(() => { vi.useRealTimers() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const call = (method: Method, url: string, payload?: unknown, extra: Record<string, string> = {}) => app.inject({ method, url, headers: { ...headers, ...extra }, payload: payload as Record<string, unknown> | undefined })
async function preview(method: Method, url: string, payload: unknown): Promise<AccessEffect> {
  const r = await call('POST', `${url}/preview/${method.toLowerCase()}`, payload); expect(r.statusCode, r.body).toBe(200); return r.json()
}
async function save(method: Method, url: string, payload: Record<string, unknown>, extra: Record<string, string> = {}) {
  const effect = await preview(method, url, payload), r = await call(method, url, { ...payload, accessFingerprint: effect.fingerprint }, extra)
  expect(r.statusCode, r.body).toBeLessThan(300); return { effect, body: r.json() }
}
/** The refusal of a preview and of the save itself, which must be the same. */
async function refusal(method: Method, url: string, payload: Record<string, unknown>, extra: Record<string, string> = {}) {
  const [previewed, saved] = [await call('POST', `${url}/preview/${method.toLowerCase()}`, payload, extra), await call(method, url, { ...payload, accessFingerprint: 'A'.repeat(43) }, extra)].map(r => ({ status: r.statusCode, ...r.json().error, requestId: undefined }) as { status: number, code: string, message: string })
  expect(saved).toEqual(previewed); return saved!
}
const failure = (r: { statusCode: number, json: () => { error: { code: string } } }) => [r.statusCode, r.json().error.code]
const revision = (table: 'users' | 'roles', id: string) => (db.prepare(`SELECT revision FROM ${table} WHERE id = ?`).get(id) as { revision: number }).revision
const toolRevision = (tool: string) => (db.prepare('SELECT revision FROM tools WHERE name = ?').get(tool) as { revision: number }).revision
const person = (id: string, roleId: string | null, flags = { disabled: false }) => db.prepare("INSERT INTO users (id, username, display_name, password_hash, role_id, disabled, must_change) VALUES (?, ?, ?, 'CANARY-hash', ?, ?, 0)").run(id, id, id, roleId, Number(flags.disabled))
const role = (id: string, name: string, access?: RoleAccess) => { db.prepare('INSERT INTO roles (id, name) VALUES (?, ?)').run(id, name); if (access) replaceRoleAccess(db, id, access, null, 0) }
const instance = (name: string) => store.createInstance('falcon-axi', { name, description: '' }, falconValue, admin, 0).id
const falconAccess = (instances: Record<string, 'read' | 'write'>, laterLevel: 'none' | 'read' | 'write' = 'none'): RoleAccess => ({ tools: { 'falcon-axi': { laterLevel, rawApi: false, instances } }, sshHosts: {} })
const auditCount = (action: string) => (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'admin-change' AND action = ?").get(action) as { n: number }).n
const answer = (a: TargetAnswer | null) => a && 'level' in a ? { level: a.level, roleLevel: a.roleLevel, decidedBy: a.decidedBy } : a
const levelsOn = (credentialId: string) => db.prepare('SELECT role_id AS roleId, level FROM role_instance_levels WHERE credential_id = ? ORDER BY role_id').all(credentialId)

test('a role saved through the contract decides real calls', async () => {
  const lab = instance('lab'); role('ops', 'Ops'); person('ana', 'ops')
  const body = { access: falconAccess({ [lab]: 'read' }), expectedRevision: revision('roles', 'ops') }
  expect(() => checkToolPolicy(db, 'ana', 'falcon-axi', lab)).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  await save('PUT', '/v1/admin/roles/ops/access', body)
  expect(readRoleAccess(db, 'ops')).toEqual(body.access)
  expect(() => checkToolPolicy(db, 'ana', 'falcon-axi', lab)).not.toThrow()
})

test('a role save is refused and saves nothing when someone joined the role after the preview', async () => {
  const lab = instance('lab'); role('ops', 'Ops'); role('other', 'Other'); person('ana', 'ops'); person('ben', 'other')
  const body = { access: falconAccess({ [lab]: 'read' }), expectedRevision: revision('roles', 'ops') }
  const seen = await preview('PUT', '/v1/admin/roles/ops/access', body)
  expect(seen.groups.map(g => [g.count, g.people.map(p => p.id)])).toEqual([[1, ['ana']]])
  expect(seen.groups[0]!.targets).toMatchObject([{ tool: 'falcon-axi', targetId: lab, targetName: 'lab', before: null, after: { level: 'read', roleLevel: 'read', decidedBy: 'role' } }])

  await save('PUT', '/v1/admin/users/ben/role', { roleId: 'ops', expectedRevision: revision('users', 'ben') })
  const refused = await call('PUT', '/v1/admin/roles/ops/access', { ...body, accessFingerprint: seen.fingerprint })
  expect(failure(refused)).toEqual([409, 'ACCESS_PREVIEW_STALE'])
  const fresh = refused.json().error.accessEffect as AccessEffect
  expect(fresh.groups.map(g => [g.count, g.people.map(p => p.id)])).toEqual([[2, ['ana', 'ben']]])
  expect([readRoleAccess(db, 'ops'), revision('roles', 'ops'), auditCount('replace-role-access')]).toEqual([{ tools: {}, sshHosts: {} }, body.expectedRevision, 0])
  expect(db.prepare("SELECT COUNT(*) AS n FROM role_access_versions WHERE role_id = 'ops'").get()).toEqual({ n: 0 })

  const saved = await call('PUT', '/v1/admin/roles/ops/access', { ...body, accessFingerprint: fresh.fingerprint })
  expect(saved.statusCode, saved.body).toBe(200)
  expect(saved.json()).toMatchObject({ roleId: 'ops', revision: body.expectedRevision + 1, version: 1, access: body.access })
  const record = db.prepare("SELECT arguments FROM audit WHERE action = 'replace-role-access'").all() as { arguments: string }[]
  const field = (...path: string[]) => ['access', 'tools', 'falcon-axi', ...path]
  expect(record.map(r => JSON.parse(r.arguments))).toEqual([{ settings: [{ path: field('instances', lab), before: null, after: 'read' }, { path: field('laterLevel'), before: null, after: 'none' }, { path: field('rawApi'), before: null, after: false }] }])
  expect((await call('GET', '/v1/admin/roles/ops/history')).json()).toMatchObject({ versions: [{ revision: 1, actor: admin, access: body.access }], nextBeforeRevision: null })
})

test('a person role save is refused and saves nothing when the instance was unlocked after the preview', async () => {
  const lab = instance('lab'); role('ops', 'Ops', falconAccess({ [lab]: 'write' })); person('ana', null)
  const body = { roleId: 'ops', expectedRevision: revision('users', 'ana') }
  const seen = await preview('PUT', '/v1/admin/users/ana/role', body)
  expect(seen.groups).toMatchObject([{ count: 1, role: { before: null, after: 'ops' }, targets: [{ targetId: lab, before: null, after: { level: 'read', roleLevel: 'write', decidedBy: 'instance-lock' } }] }])

  const current = store.findInstance('falcon-axi', 'lab')!
  await save('PATCH', '/v1/admin/tools/falcon-axi/instances/lab', { expectedId: current.id, expectedRevision: current.revision, readOnly: false })
  const refused = await call('PUT', '/v1/admin/users/ana/role', { ...body, accessFingerprint: seen.fingerprint })
  expect(failure(refused)).toEqual([409, 'ACCESS_PREVIEW_STALE'])
  expect((refused.json().error.accessEffect as AccessEffect).groups[0]!.targets[0]!.after).toMatchObject({ level: 'write', roleLevel: 'write', decidedBy: 'role' })
  expect([readPersonRole(db, 'ana'), revision('users', 'ana'), auditCount('set-user-role')]).toEqual([null, body.expectedRevision, 0])
})

// Proposal section 6.3, mapped to today's routes: every change that can alter what effectiveAccess reads.
const contractRoutes: [Method, string][] = [
  ['POST', '/v1/admin/users'], ['PATCH', '/v1/admin/users/:id'], ['POST', '/v1/admin/users/:id/archive'], ['PUT', '/v1/admin/users/:id/role'],
  ['DELETE', '/v1/admin/roles/:id'], ['PUT', '/v1/admin/roles/:id/access'], ['PUT', '/v1/admin/roles/:id/members'],
  ['POST', '/v1/admin/tools/:tool/instances'], ['PATCH', '/v1/admin/tools/:tool/instances/:name'], ['DELETE', '/v1/admin/tools/:tool/instances/:name'],
  ['PUT', '/v1/admin/tools/:tool/credential'], ['PATCH', '/v1/admin/tools/:tool/credential'], ['PUT', '/v1/admin/tools/:tool/instances/:name/credential'], ['PATCH', '/v1/admin/tools/:tool/instances/:name/credential'],
  ['PUT', '/v1/admin/tools/awx-axi/origin'], ['POST', '/v1/admin/tools/gh-axi/device'],
  ['POST', '/v1/admin/ssh/hosts'], ['POST', '/v1/admin/ssh/host-delete'], ['POST', '/v1/admin/ssh/binding'], ['POST', '/v1/admin/ssh/credential-delete'],
  ['PATCH', '/v1/admin/tools/:tool'], ['PATCH', '/v1/admin/tools/:tool/write-access'], ['PATCH', '/v1/admin/tools/:tool/raw-api'], ['PUT', '/v1/admin/tools/:tool/raw-api/routes'], ['PATCH', '/v1/admin/tools/:tool/restrict-commands'], ['PATCH', '/v1/admin/tools/:tool/show-secrets'],
  ['POST', '/v1/admin/sso/role-rules'], ['PATCH', '/v1/admin/sso/role-rules/:id'], ['DELETE', '/v1/admin/sso/role-rules/:id'],
  ['POST', '/v1/admin/sso/invitations'], ['POST', '/v1/admin/sso/invitations/:id/resend'],
]
function seedTargets() {
  instance('lab'); role('ops', 'Ops'); person('ana', 'ops')
  db.exec(`INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('rule-1', 'idp', 'groups', 'ops-group', 'ops');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses) VALUES ('host-1', 'host.example', 22, '[]', '[]');
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('cred-1', 'ssh-axi', 1, 'synthetic', zeroblob(12), zeroblob(1), zeroblob(16), 0);`)
}
// A credential save needs a fingerprint only when it creates the instance or changes what effectiveAccess reads, so these routes reach the handler without one.
const credentialSaves = new Set(['PUT /v1/admin/tools/:tool/credential', 'PATCH /v1/admin/tools/:tool/credential', 'POST /v1/admin/tools/:tool/instances', 'PUT /v1/admin/tools/:tool/instances/:name/credential',
  'PATCH /v1/admin/tools/:tool/instances/:name/credential', 'PUT /v1/admin/tools/awx-axi/origin', 'POST /v1/admin/tools/gh-axi/device'])
const concrete = (path: string) => path.replace(':tool', 'falcon-axi').replace(':name', 'lab').replace(':id', path.includes('/roles/') ? 'ops' : path.includes('/role-rules/') ? 'rule-1' : path.includes('/invitations/') ? 'inv-1' : 'ana')
const confirmNames: Record<string, string> = { '/v1/admin/users/:id/archive': 'ana', '/v1/admin/roles/:id': 'Ops', '/v1/admin/sso/role-rules/:id': 'ops-group', '/v1/admin/tools/:tool/instances/:name': 'lab', '/v1/admin/ssh/host-delete': 'host-1', '/v1/admin/ssh/credential-delete': 'cred-1' }

test('every route in the contract has a preview twin, and every route but the credential saves refuses a save without a fingerprint', async () => {
  // Closing the restore review has a preview twin of its own, outside the contract (proposal section 7.3).
  const twins = routes.filter(r => /^POST \/v1\/admin\/.*\/preview\/(post|put|patch|delete)$/.test(r) && !r.startsWith('POST /v1/admin/access-restore/')).sort()
  expect(twins).toEqual(contractRoutes.map(([m, p]) => `POST ${p}/preview/${m.toLowerCase()}`).sort())
  // The form helpers read this list to send each save through its preview, so it must name exactly the routes in the contract.
  expect([...accessChangeRoutes].sort()).toEqual(contractRoutes.map(([m, p]) => `${m} ${p}`).sort())
  seedTargets(); const before = db.prepare('SELECT COUNT(*) AS n FROM audit').get()
  for (const [method, path] of contractRoutes) {
    if (credentialSaves.has(`${method} ${path}`)) continue
    const r = await call(method, concrete(path), path.endsWith('-delete') ? { id: confirmNames[path], expectedRevision: 1 } : {}, { 'x-artium-confirm-name': confirmNames[path] ?? '' })
    expect(failure(r), `${method} ${path}`).toEqual([428, 'ACCESS_PREVIEW_REQUIRED'])
  }
  expect(db.prepare('SELECT COUNT(*) AS n FROM audit').get()).toEqual(before)
})

const lab = () => store.findInstance('falcon-axi', 'lab')!
const labRevisions = () => ({ expectedId: lab().id, expectedRevision: lab().revision })
const credentialSave = () => ({ value: { ...falconValue, region: 'us-1' }, expectedRevision: lab().revision, expectedToolRevision: toolRevision('falcon-axi') })
const hostRevision = () => ({ expectedRevision: (db.prepare("SELECT revision FROM ssh_hosts WHERE id = 'host-1'").get() as { revision: number }).revision, confirm: true })
type ContractRoute = typeof accessChangeRoutes[number]
/** For each route in the contract, the input of a save that changes something once `seedSaves` has run. A new route without one does not compile. */
const validSaves: Record<ContractRoute, () => Record<string, unknown>> = {
  'POST /v1/admin/users': () => createBody('carla', ['ops']),
  'PATCH /v1/admin/users/:id': () => ({ enabled: false, expectedRevision: revision('users', 'ana') }),
  'POST /v1/admin/users/:id/archive': () => ({ expectedRevision: revision('users', 'ana') }),
  'PUT /v1/admin/users/:id/role': () => ({ roleId: 'spare', expectedRevision: revision('users', 'ana') }),
  'DELETE /v1/admin/roles/:id': () => ({ expectedRevision: revision('roles', 'spare') }),
  'PUT /v1/admin/roles/:id/access': () => ({ access: falconAccess({ [lab().id]: 'write' }), expectedRevision: revision('roles', 'spare') }),
  'PUT /v1/admin/roles/:id/members': () => ({ add: ['ana'], remove: [], expectedRevision: revision('roles', 'spare') }),
  'POST /v1/admin/tools/:tool/instances': () => ({ name: 'second', value: falconValue, expectedToolRevision: toolRevision('falcon-axi') }),
  'PATCH /v1/admin/tools/:tool/instances/:name': () => ({ readOnly: false, ...labRevisions() }),
  'DELETE /v1/admin/tools/:tool/instances/:name': labRevisions,
  'PUT /v1/admin/tools/:tool/credential': credentialSave,
  'PATCH /v1/admin/tools/:tool/credential': credentialSave,
  'PUT /v1/admin/tools/:tool/instances/:name/credential': () => ({ ...credentialSave(), expectedId: lab().id }),
  'PATCH /v1/admin/tools/:tool/instances/:name/credential': () => ({ ...credentialSave(), expectedId: lab().id }),
  'PUT /v1/admin/tools/awx-axi/origin': () => ({ origin: 'https://controller.example', expectedRevision: 0, expectedToolRevision: toolRevision('awx-axi') }),
  'POST /v1/admin/tools/gh-axi/device': () => ({ origin: 'https://github.example', expectedRevision: 0, expectedToolRevision: toolRevision('gh-axi') }),
  'POST /v1/admin/ssh/hosts': () => ({ id: 'host-1', address: '192.0.2.1', port: 22, approvedHostKeys: ['ssh-ed25519 YWJj'], allowedAddresses: ['192.0.2.1'], independentVerification: 'Synthetic check',
    enabled: false, readOnly: true, commandSeconds: 60, outputBytes: 1024, idleMinutes: 5, ...hostRevision() }),
  'POST /v1/admin/ssh/host-delete': () => ({ id: 'host-1', ...hostRevision() }),
  'POST /v1/admin/ssh/binding': () => ({ host: 'host-1', sudo: false, username: 'ops-account', credential: 'cred-1', ...hostRevision() }),
  'POST /v1/admin/ssh/credential-delete': () => ({ id: 'cred-1', expectedRevision: 1, confirm: true }),
  'PATCH /v1/admin/tools/:tool': () => ({ enabled: false, expectedRevision: toolRevision('falcon-axi') }),
  'PATCH /v1/admin/tools/:tool/write-access': () => ({ enabled: true, operations: ['rtr run'], expectedRevision: toolRevision('falcon-axi') }),
  'PATCH /v1/admin/tools/:tool/raw-api': () => ({ mode: 'read', expectedRevision: toolRevision('az-axi') }),
  'PUT /v1/admin/tools/:tool/raw-api/routes': () => ({ get: ['subscriptions/**'], write: [], expectedRevision: toolRevision('az-axi') }),
  'PATCH /v1/admin/tools/:tool/restrict-commands': () => ({ restrict: false, expectedRevision: toolRevision('az-axi') }),
  'PATCH /v1/admin/tools/:tool/show-secrets': () => ({ show: true, expectedRevision: toolRevision('az-axi') }),
  'POST /v1/admin/sso/role-rules': () => ({ providerId: 'idp', claim: 'groups', value: 'second-group', roleId: 'ops' }),
  'PATCH /v1/admin/sso/role-rules/:id': () => ({ ...ruleBody('spare') }),
  'DELETE /v1/admin/sso/role-rules/:id': () => ({ expectedRevision: 1 }),
  'POST /v1/admin/sso/invitations': () => ({ providerId: 'idp', expectedUsername: 'invitee', displayName: 'Invitee', roleIds: ['ops'], expiresInDays: 7 }),
  'POST /v1/admin/sso/invitations/:id/resend': () => ({ expiresInDays: 7, expectedRevision: 1 }),
}
function seedSaves() {
  seedTargets(); role('spare', 'Spare')
  db.exec(`INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, created_at, created_by, expires_at) VALUES ('inv-1', 'CANARY-hash', 'idp', 'invited', 'Invited', 1, '${admin}', 2);
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('cred-2', 'ssh-axi', 1, 'synthetic', zeroblob(12), zeroblob(1), zeroblob(16), 0)`)
  vi.mocked(credentialFetch).mockImplementation(async () => new Response(JSON.stringify({ device_code: 'CANARY-device-code', user_code: 'ABCD-EFGH', verification_uri: 'https://github.example/login/device', expires_in: 900, interval: 5 })))
}
/** Every row of every table but the audit records of refusals, so a refused save that changed anything at all shows. */
const contents = () => Object.fromEntries((db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as { name: string }[])
  .map(({ name }) => [name, db.prepare(`SELECT * FROM "${name}"${name === 'audit' ? " WHERE event != 'denial'" : ''}`).all()]))
const stale = (body: Record<string, unknown>) => Object.keys(body).filter(k => k === 'expectedRevision' || k === 'expectedToolRevision').map(k => ({ ...body, [k]: (body[k] as number) + 1 }))

// The preview runs the same handler, so a test that stops at a refused preview says nothing about the save. These saves carry the fingerprint an administrator was given.
test.each(accessChangeRoutes)('%s refuses the save itself without an administrator, a recent confirmation, the current revision, valid input or the typed name', async route => {
  seedSaves()
  const [method, path] = route.split(' ') as [Method, string], url = concrete(/raw-api|restrict-commands|show-secrets/.test(path) ? path.replace(':tool', 'az-axi') : path.replace('/roles/:id', '/roles/spare')), body = validSaves[route]()
  const name = method === 'PATCH' ? undefined : path === '/v1/admin/roles/:id' ? 'Spare' : confirmNames[path], confirm: Record<string, string> = name ? { 'x-artium-confirm-name': name } : {}
  const { fingerprint: accessFingerprint } = await preview(method, url, body), before = contents(), { authorization } = headers
  const send = (sent: Record<string, unknown>, sender: Record<string, string>) => app.inject({ method, url, headers: sender, payload: { ...sent, accessFingerprint } })
  const refused = async (sent: Record<string, unknown>, sender: Record<string, string>, expected: [number, string]) => {
    expect(failure(await send(sent, sender)), JSON.stringify(sent)).toEqual(expected)
    expect(contents()).toEqual(before)
  }

  await refused(body, { ...ordinaryHeaders, ...confirm }, [403, 'ADMIN_REQUIRED'])
  await refused(body, { authorization: authorization!, ...confirm }, [401, 'REAUTH_REQUIRED'])
  for (const sent of stale(body)) await refused(sent, { ...headers, ...confirm }, [409, 'REVISION_CONFLICT'])
  await refused({ ...body, unknownField: true }, { ...headers, ...confirm }, [400, 'INVALID_INPUT'])
  if (name) await refused(body, headers, [428, 'CONFIRMATION_REQUIRED'])

  // The same save from an administrator goes through, so each refusal above came from what was wrong with it.
  const saved = await send(body, { ...headers, ...confirm })
  expect(saved.statusCode, saved.body).toBeLessThan(300)
  if (route !== 'POST /v1/admin/tools/gh-axi/device') expect(contents()).not.toEqual(before)
})

const removedRoutes: [Method, string][] = [
  ['PUT', '/v1/admin/roles/ops/tools'], ['PUT', '/v1/admin/roles/ops/tools/falcon-axi/instances'], ['PUT', '/v1/admin/roles/ops/tools/falcon-axi/raw-api'], ['PUT', '/v1/admin/roles/ops/tools/falcon-axi/writes'],
  ['PUT', '/v1/admin/users/ana/roles'], ['POST', '/v1/admin/ssh/grant'], ['PUT', '/v1/admin/tools/shodan-axi/user-grants'],
]
// Proposal section 8, phase 4: the old access routes are removed.
test('the old access routes are gone', async () => {
  seedTargets()
  for (const [method, url] of removedRoutes) expect((await call(method, url, {})).statusCode, `${method} ${url}`).toBe(404)
})

test('effective access answers with the role and what it gives on each target', async () => {
  const lab = instance('lab'); role('ops', 'Ops', falconAccess({ [lab]: 'write' })); person('ana', 'ops')
  const target = { tool: 'falcon-axi', targetId: lab, targetName: 'lab', access: { level: 'read', roleLevel: 'write', decidedBy: 'instance-lock' } }
  expect((await call('GET', '/v1/admin/users/ana/effective-access')).json()).toMatchObject({ role: { id: 'ops', name: 'Ops', roleRuleId: null }, targets: [target] })
})

test('role members are added and removed in one save, and people whose role an SSO rule set are refused', async () => {
  const lab = instance('lab'); role('ops', 'Ops', falconAccess({ [lab]: 'read' })); role('other', 'Other'); person('ana', 'ops'); person('ben', 'other')
  const { effect, body } = await save('PUT', '/v1/admin/roles/ops/members', { add: ['ben'], remove: ['ana'], expectedRevision: revision('roles', 'ops') })
  expect(effect.groups.map(g => [g.people.map(p => p.id), g.role]).sort()).toEqual([[['ana'], { before: 'ops', after: null }], [['ben'], { before: 'other', after: 'ops' }]])
  expect([body.memberCount, readPersonRole(db, 'ana'), readPersonRole(db, 'ben')]).toEqual([1, null, { roleId: 'ops', ruleId: null }])
  expect([body.revision, revision('roles', 'ops')]).toEqual([1, 1])
  db.exec(`INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('rule-1', 'idp', 'groups', 'other-group', 'other'); UPDATE users SET role_id = 'other', role_rule_id = 'rule-1' WHERE id = 'ana'`)
  expect(await refusal('PUT', '/v1/admin/roles/ops/members', { add: ['ana'], remove: [], expectedRevision: revision('roles', 'ops') })).toMatchObject({ status: 400, code: 'INVALID_INPUT' })
  expect(readPersonRole(db, 'ana')).toEqual({ roleId: 'other', ruleId: 'rule-1' })
})

const creationPaths: [string, () => [Method, string, Record<string, unknown>], string][] = [
  ['instance create', () => ['POST', '/v1/admin/tools/falcon-axi/instances', { name: 'lab', value: falconValue, expectedToolRevision: toolRevision('falcon-axi') }], 'falcon-axi'],
  ['single credential replace', () => ['PUT', '/v1/admin/tools/falcon-axi/credential', { value: falconValue, expectedRevision: 0, expectedToolRevision: toolRevision('falcon-axi') }], 'falcon-axi'],
  ['single credential save', () => ['PATCH', '/v1/admin/tools/falcon-axi/credential', { value: falconValue, expectedRevision: 0, expectedToolRevision: toolRevision('falcon-axi') }], 'falcon-axi'],
  ['AWX origin save', () => ['PUT', '/v1/admin/tools/awx-axi/origin', { origin: 'https://controller.example', expectedRevision: 0, expectedToolRevision: toolRevision('awx-axi') }], 'awx-axi'],
]
function laterRoles(tool: 'falcon-axi' | 'awx-axi' | 'gh-axi') {
  const later = (laterLevel: 'none' | 'read' | 'write'): RoleAccess => ({ tools: { [tool]: { laterLevel, rawApi: false, instances: {} } }, sshHosts: {} })
  role('reader', 'Reader', later('read')); role('writer', 'Writer', later('write')); role('nothing', 'Nothing', later('none')); role('unset', 'Unset'); person('rita', 'reader'); person('walt', 'writer')
}
const created = (tool: string) => db.prepare('SELECT id, read_only AS readOnly FROM credentials WHERE tool = ?').get(tool) as { id: string, readOnly: number }

test.each(creationPaths)('%s creates the instance locked with each role\'s added-later level', async (_name, request, tool) => {
  laterRoles(tool as 'falcon-axi' | 'awx-axi'); const [method, url, body] = request()
  const { effect } = await save(method, url, body)
  expect(effect.groups.map(g => [g.people.map(p => p.id), g.targets.map(t => answer(t.after))]).sort()).toEqual([[['rita'], [{ level: 'read', roleLevel: 'read', decidedBy: 'role' }]], [['walt'], [{ level: 'read', roleLevel: 'write', decidedBy: 'instance-lock' }]]])
  const row = created(tool)
  expect([row.readOnly, levelsOn(row.id)]).toEqual([1, [{ roleId: 'reader', level: 'read' }, { roleId: 'writer', level: 'write' }]])
})

test('the GitHub device flow creates the instance locked with each role\'s added-later level, checked at start and saved at connect', async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() })
  laterRoles('gh-axi')
  const origin = 'https://github.example', json = (body: unknown) => new Response(JSON.stringify(body))
  vi.mocked(credentialFetch).mockResolvedValueOnce(json({ device_code: 'CANARY-device-code', user_code: 'ABCD-EFGH', verification_uri: `${origin}/login/device`, expires_in: 900, interval: 5 }))
    .mockResolvedValueOnce(json({ access_token: 'gho_CANARY-device-token', token_type: 'bearer' })).mockResolvedValueOnce(json({ login: 'synthetic-machine' }))
  const { effect, body } = await save('POST', '/v1/admin/tools/gh-axi/device', { origin, expectedRevision: 0, expectedToolRevision: toolRevision('gh-axi') })
  expect(effect.peopleAffected).toBe(2)
  expect(created('gh-axi')).toBeUndefined()
  vi.setSystemTime(Date.now() + 6000)
  const connected = await call('POST', '/v1/admin/tools/gh-axi/device/poll', { connectionId: body.connectionId })
  expect([connected.statusCode, connected.json().status], connected.body).toEqual([200, 'connected'])
  const row = created('gh-axi')
  expect([row.readOnly, levelsOn(row.id)]).toEqual([1, [{ roleId: 'reader', level: 'read' }, { roleId: 'writer', level: 'write' }]])
})

test('the GitHub device flow is refused at connect and creates nothing when a role\'s added-later level changed after the preview', async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() })
  laterRoles('gh-axi')
  const origin = 'https://github.example', json = (body: unknown) => new Response(JSON.stringify(body))
  vi.mocked(credentialFetch).mockResolvedValueOnce(json({ device_code: 'CANARY-device-code', user_code: 'ABCD-EFGH', verification_uri: `${origin}/login/device`, expires_in: 900, interval: 5 }))
    .mockResolvedValueOnce(json({ access_token: 'gho_CANARY-device-token', token_type: 'bearer' })).mockResolvedValueOnce(json({ login: 'synthetic-machine' }))
  const { body } = await save('POST', '/v1/admin/tools/gh-axi/device', { origin, expectedRevision: 0, expectedToolRevision: toolRevision('gh-axi') })
  db.prepare("UPDATE role_tool_access SET later_level = 'write' WHERE role_id = 'reader' AND tool = 'gh-axi'").run()
  vi.setSystemTime(Date.now() + 6000)
  expect(failure(await call('POST', '/v1/admin/tools/gh-axi/device/poll', { connectionId: body.connectionId }))).toEqual([409, 'ACCESS_PREVIEW_STALE'])
  expect(created('gh-axi')).toBeUndefined()
})

const falconWrite = falconWriteOperations.find(o => !falconOpenOperations.includes(o))!
async function falconSingleCredential() {
  await save('PUT', '/v1/admin/tools/falcon-axi/credential', { value: falconValue, expectedRevision: 0, expectedToolRevision: toolRevision('falcon-axi') })
  return store.listInstances('falcon-axi')[0]!.revision
}
test('replacing the single credential needs a fingerprint when it changes the tool settings', async () => {
  const credentialRevision = await falconSingleCredential()
  const value = { ...falconValue, writes: { allowWrites: true, operations: [falconWrite] } }
  expect(failure(await call('PUT', '/v1/admin/tools/falcon-axi/credential', { value, expectedRevision: credentialRevision, expectedToolRevision: toolRevision('falcon-axi') }))).toEqual([428, 'ACCESS_PREVIEW_REQUIRED'])
  expect(JSON.parse((db.prepare("SELECT native_settings AS s FROM tools WHERE name = 'falcon-axi'").get() as { s: string }).s)).toEqual({})
})

test('replacing the single credential with the same tool settings in another key order needs no fingerprint', async () => {
  const credentialRevision = await falconSingleCredential()
  db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'falcon-axi'").run(JSON.stringify({ writes: { operations: [falconWrite], allowWrites: true } }))
  const r = await call('PUT', '/v1/admin/tools/falcon-axi/credential', { value: { ...falconValue, writes: { allowWrites: true, operations: [falconWrite] } }, expectedRevision: credentialRevision, expectedToolRevision: toolRevision('falcon-axi') })
  expect(r.statusCode, r.body).toBe(200)
})

test('the SSH host route gives a new host to no role and copies nothing on a later update', async () => {
  role('ops', 'Ops', { tools: {}, sshHosts: {} }); person('ana', 'ops')
  const host = { id: 'host-1', address: 'host.example', port: 22, approvedHostKeys: ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOfEcQXGDvnO6BmqIUJb7M8QfQKiPVs0n9fP3hUJYF1q'], allowedAddresses: ['192.0.2.10'], enabled: true, readOnly: false, commandSeconds: 60, outputBytes: 1_000_000, idleMinutes: 10, independentVerification: 'operator-confirmed', expectedRevision: 0, confirm: true }
  const first = await save('POST', '/v1/admin/ssh/hosts', host)
  expect([first.effect.peopleAffected, db.prepare('SELECT COUNT(*) AS n FROM role_ssh_hosts').get()]).toEqual([0, { n: 0 }])
})

test('a role with 500 people stays one group per identical effect', async () => {
  const lab = instance('lab'); role('big', 'Big')
  db.transaction(() => { for (let i = 0; i < 500; i++) person(`member-${String(i).padStart(3, '0')}`, 'big'); person('off-1', 'big', { disabled: true }); person('off-2', 'big', { disabled: true }) })()
  const effect = await preview('PUT', '/v1/admin/roles/big/access', { access: falconAccess({ [lab]: 'read' }), expectedRevision: revision('roles', 'big') })
  expect(effect.peopleAffected).toBe(502)
  expect(effect.groups.map(g => [g.count, g.targets.map(t => answer(t.after))]).sort(([a], [b]) => Number(a) - Number(b)))
    .toEqual([[2, [{ level: 'none', roleLevel: 'read', decidedBy: 'person-disabled' }]], [500, [{ level: 'read', roleLevel: 'read', decidedBy: 'role' }]]])
})

test('the last enabled administrator cannot be demoted, disabled or archived through the contract', async () => {
  const fingerprint = 'A'.repeat(43), self = (input: Record<string, unknown>) => ({ ...input, expectedRevision: revision('users', admin) })
  for (const [method, url, input, extra] of [['PATCH', `/v1/admin/users/${admin}`, { administrator: false }, {}], ['PATCH', `/v1/admin/users/${admin}`, { enabled: false }, {}],
    ['POST', `/v1/admin/users/${admin}/archive`, {}, { 'x-artium-confirm-name': 'synthetic-user' }]] as const) {
    expect(failure(await call('POST', `${url}/preview/${method.toLowerCase()}`, self(input))), `${url} preview`).toEqual([409, 'LAST_ADMINISTRATOR'])
    expect(failure(await call(method, url, { ...self(input), accessFingerprint: fingerprint }, extra)), url).toEqual([409, 'LAST_ADMINISTRATOR'])
  }
  expect(db.prepare('SELECT administrator, disabled, archived_at FROM users WHERE id = ?').get(admin)).toEqual({ administrator: 1, disabled: 0, archived_at: null })
  person('second', null); db.exec("UPDATE users SET administrator = 1 WHERE id = 'second'")
  await save('PATCH', '/v1/admin/users/second', { administrator: false, expectedRevision: revision('users', 'second') })
  expect(db.prepare("SELECT administrator FROM users WHERE id = 'second'").get()).toEqual({ administrator: 0 })
})

test('a role is deleted once no active person, SSO rule or open invitation uses it, and archived people lose it', async () => {
  seedTargets()
  const refusedBy = async () => (await refusal('DELETE', '/v1/admin/roles/ops', { expectedRevision: revision('roles', 'ops') }, { 'x-artium-confirm-name': 'Ops' })).message
  expect(await refusedBy()).toBe('This role still has people.')
  db.exec("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'ana'")
  expect(await refusedBy()).toBe('This role is used by an SSO rule.')
  db.exec(`DELETE FROM role_rules; INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, created_at, created_by, expires_at, role_id)
    VALUES ('inv-1', 'CANARY-hash', 'idp', 'invitee', 'Invitee', 1, '${admin}', ${Date.now() + 86_400_000}, 'ops')`)
  expect(await refusedBy()).toBe('An invitation that can still be claimed or resent names this role.')
  db.exec('UPDATE invitations SET expires_at = 2')
  expect(await refusedBy()).toBe('An invitation that can still be claimed or resent names this role.')
  db.exec('UPDATE invitations SET revoked_at = 3')
  await save('DELETE', '/v1/admin/roles/ops', { expectedRevision: revision('roles', 'ops') }, { 'x-artium-confirm-name': 'Ops' })
  expect([db.prepare("SELECT 1 FROM roles WHERE id = 'ops'").get(), readPersonRole(db, 'ana'), db.prepare("SELECT role_id, role_names FROM invitations WHERE id = 'inv-1'").get()]).toEqual([undefined, null, { role_id: null, role_names: '["Ops"]' }])
  const record = db.prepare("SELECT arguments FROM audit WHERE action = 'delete-role'").get() as { arguments: string }
  expect(JSON.parse(record.arguments)).toEqual({ settings: [{ path: ['name'], before: 'Ops', after: null }, { path: ['archivedPeople'], added: [], removed: ['ana'] }] })
})

const createBody = (username: string, roleIds: string[]) => ({ username, displayName: username, temporaryPassword: 'CANARY-temporary-password-1', administrator: false, roleIds })
const userNamed = (username: string) => db.prepare('SELECT id, role_id AS roleId FROM users WHERE username = ?').get(username) as { id: string, roleId: string | null } | undefined

test('a person created with a role is saved with the fingerprint its preview returned', async () => {
  const lab = instance('lab'); role('ops', 'Ops', falconAccess({ [lab]: 'read' }))
  const { effect, body } = await save('POST', '/v1/admin/users', createBody('carla', ['ops']))
  expect(effect.groups).toMatchObject([{ count: 1, people: [{ username: 'carla' }], role: { before: null, after: 'ops' }, targets: [{ targetId: lab, before: null, after: { level: 'read', decidedBy: 'role' } }] }])
  expect(userNamed('carla')).toEqual({ id: body.id, roleId: 'ops' })
})

test('a person or an invitation with two roles is refused', async () => {
  seedTargets(); role('other', 'Other')
  const invitation = { providerId: 'idp', expectedUsername: 'invitee', displayName: 'Invitee', roleIds: ['ops', 'other'], expiresInDays: 7 }
  for (const [url, body] of [['/v1/admin/users', createBody('carla', ['ops', 'other'])], ['/v1/admin/sso/invitations', invitation]] as const) for (const [path, input] of [[`${url}/preview/post`, body], [url, { ...body, accessFingerprint: 'A'.repeat(43) }]] as const) {
    expect(failure(await call('POST', path, input)), path).toEqual([400, 'INVALID_INPUT'])
  }
  expect([userNamed('carla'), db.prepare('SELECT count(*) AS n FROM invitations').get()]).toEqual([undefined, { n: 0 }])
})

test('a person create is refused and saves nothing when the role\'s access changed after the preview', async () => {
  const lab = instance('lab'); role('ops', 'Ops', falconAccess({ [lab]: 'read' }))
  const seen = await preview('POST', '/v1/admin/users', createBody('carla', ['ops']))
  replaceRoleAccess(db, 'ops', falconAccess({ [lab]: 'write' }), null, 0)
  const refused = await call('POST', '/v1/admin/users', { ...createBody('carla', ['ops']), accessFingerprint: seen.fingerprint })
  expect(failure(refused)).toEqual([409, 'ACCESS_PREVIEW_STALE'])
  expect([userNamed('carla'), auditCount('create-user')]).toEqual([undefined, 0])
})

test('enabling a disabled person, adding a sudo SSH binding and turning a tool off save with their previewed fingerprint', async () => {
  seedTargets(); const lab = store.findInstance('falcon-axi', 'lab')!.id
  replaceRoleAccess(db, 'ops', { ...falconAccess({ [lab]: 'read' }), sshHosts: { 'host-1': { sudo: true } } }, null, 0)
  db.exec("UPDATE users SET disabled = 1 WHERE id = 'ana'; UPDATE tools SET enabled = 1 WHERE name = 'ssh-axi'; UPDATE ssh_hosts SET enabled = 1, read_only = 0")
  const enabled = await save('PATCH', '/v1/admin/users/ana', { enabled: true, expectedRevision: revision('users', 'ana') })
  expect(enabled.effect.groups).toMatchObject([{ people: [{ id: 'ana' }], targets: [{ targetName: 'lab', before: { decidedBy: 'person-disabled' }, after: { decidedBy: 'role' } }, { targetName: 'host-1' }] }])
  expect(db.prepare("SELECT disabled FROM users WHERE id = 'ana'").get()).toEqual({ disabled: 0 })

  db.exec(`INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('cred-2', 'ssh-axi', 1, 'synthetic', zeroblob(12), zeroblob(1), zeroblob(16), 0);
    INSERT INTO ssh_bindings (host_id, sudo, username, credential_id) VALUES ('host-1', 0, 'ops-account', 'cred-2')`)
  const hostRevision = (db.prepare("SELECT revision FROM ssh_hosts WHERE id = 'host-1'").get() as { revision: number }).revision
  const sudo = await save('POST', '/v1/admin/ssh/binding', { host: 'host-1', sudo: true, username: 'root-account', credential: 'cred-1', expectedRevision: hostRevision, confirm: true })
  expect(sudo.effect.groups).toMatchObject([{ people: [{ id: 'ana' }], targets: [{ tool: 'ssh-axi', targetId: 'host-1' }] }])
  expect(db.prepare("SELECT sudo, username FROM ssh_bindings WHERE host_id = 'host-1' ORDER BY sudo").all()).toEqual([{ sudo: 0, username: 'ops-account' }, { sudo: 1, username: 'root-account' }])

  const off = await save('PATCH', '/v1/admin/tools/falcon-axi', { enabled: false, expectedRevision: toolRevision('falcon-axi') })
  expect(off.effect.groups).toMatchObject([{ people: [{ id: 'ana' }], targets: [{ targetId: lab, before: { level: 'read' }, after: { level: 'none' } }] }])
  expect(db.prepare("SELECT enabled FROM tools WHERE name = 'falcon-axi'").get()).toEqual({ enabled: 0 })
})

test('role members already on the role are not recorded as added', async () => {
  role('ops', 'Ops'); person('ana', 'ops'); person('ben', null)
  await save('PUT', '/v1/admin/roles/ops/members', { add: ['ana', 'ben'], remove: [], expectedRevision: revision('roles', 'ops') })
  const record = db.prepare("SELECT arguments FROM audit WHERE action = 'replace-role-members'").get() as { arguments: string }
  expect(JSON.parse(record.arguments)).toEqual({ settings: [{ path: ['members'], added: ['ben'], removed: [] }] })
  expect(revision('users', 'ana')).toBe(1)
})

const githubStart = (): [Method, string, Record<string, unknown>] => ['POST', '/v1/admin/tools/gh-axi/device', { origin: 'https://github.example', expectedRevision: 0, expectedToolRevision: toolRevision('gh-axi') }]
test.each([...creationPaths.map(([name, request, tool]) => [name, request, tool] as const), ['GitHub device start', githubStart, 'gh-axi'] as const])('%s is refused without a fingerprint because it creates the instance', async (_name, request, tool) => {
  const [method, url, body] = request()
  expect(failure(await call(method, url, body))).toEqual([428, 'ACCESS_PREVIEW_REQUIRED'])
  expect(created(tool)).toBeUndefined()
})

test('a secret-only credential rotation needs no fingerprint', async () => {
  const lab = instance('lab'); role('ops', 'Ops', falconAccess({ [lab]: 'write' })); person('ana', 'ops')
  const current = store.findInstance('falcon-axi', 'lab')!
  const r = await call('PATCH', '/v1/admin/tools/falcon-axi/instances/lab/credential', { value: { ...falconValue, clientSecret: 'CANARY-rotated-secret' }, expectedId: current.id, expectedRevision: current.revision, expectedToolRevision: toolRevision('falcon-axi') })
  expect(r.statusCode, r.body).toBe(200)
  expect(store.findInstance('falcon-axi', 'lab')!.revision).toBe(current.revision + 1)
})

const ruleBody = (roleId: string) => ({ providerId: 'idp', claim: 'groups', value: 'ops-group', roleId, expectedRevision: 1 })
test('a changed rule removes the role it set as a change to each person', async () => {
  seedTargets(); role('other', 'Other'); db.exec("UPDATE users SET role_rule_id = 'rule-1' WHERE id = 'ana'"); const before = revision('users', 'ana')
  const { effect } = await save('PATCH', '/v1/admin/sso/role-rules/rule-1', ruleBody('other'))
  expect(effect.groups).toMatchObject([{ people: [{ id: 'ana' }], role: { before: 'ops', after: null } }])
  expect(db.prepare("SELECT role_id, role_rule_id, revision, updated_by FROM users WHERE id = 'ana'").get()).toEqual({ role_id: null, role_rule_id: null, revision: before + 1, updated_by: admin })
})

// Falcon identity graphql writes make Read/write usable with named writes off, so turning those on must still show who gains them.
test('turning on Falcon named writes previews everyone with Read/write gaining named changes', async () => {
  const lab = instance('lab'); role('ops', 'Ops', falconAccess({ [lab]: 'write' })); person('ana', 'ops'); db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(lab)
  db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'falcon-axi'").run(JSON.stringify({ writes: { allowWrites: false, operations: ['raw write'] } }))
  const effect = await preview('PATCH', '/v1/admin/tools/falcon-axi/write-access', { enabled: true, operations: ['rtr run'], expectedRevision: toolRevision('falcon-axi') })
  expect(effect.peopleAffected).toBe(1)
  expect(effect.groups[0]!.targets).toMatchObject([{ tool: 'falcon-axi', before: { level: 'write', namedChanges: false }, after: { level: 'write', namedChanges: true } }])
})
