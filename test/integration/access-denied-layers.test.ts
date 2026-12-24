import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { encode } from '@toon-format/toon'
import type Database from 'better-sqlite3'
import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createCheckpointAdapter } from '../../src/server/adapters/checkpoint.js'
import { createKubernetesAdapter } from '../../src/server/adapters/kubernetes.js'
import { createShodanAdapter } from '../../src/server/adapters/shodan.js'
import { createApp } from '../../src/server/app.js'
import { ArtifactStore, artifactDefaults } from '../../src/server/artifacts.js'
import { Audit } from '../../src/server/audit/audit.js'
import { toolPaths } from '../../src/server/config.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import type { InstanceLevel, InstanceTool, RoleAccess } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { transferTargetDigest } from '../../src/server/transfer.js'
import { adminAccessMigrationRoutes, transferLimits, transferRoutesFor } from '../../src/shared/api.js'
import { seedToolUser } from '../fixtures/tokens.js'
import { restrictEveryTool } from '../fixtures/tool-settings.js'

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  const fakes = { '/shodan-axi.js': 'shodan-export.mjs', '/hosted-session.js': 'kubernetes-hosted-session.mjs' }
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) => {
    const fake = Object.entries(fakes).find(([path]) => args[0]?.endsWith(path))?.[1]
    return original.spawn(command, fake ? [fileURLToPath(new URL(`../fake-service/${fake}`, import.meta.url)), ...args.slice(1)] : args, options)
  } }
})

// The trial's denials at the layers of proposal section 8 that the other integration tests leave out: file transfers, protected result collection, and Shodan exports and scans.
// Roles and people change through the admin routes with their preview twins, and each call is made by a signed-in local user through the real HTTP routes.
// Only the remote side is replaced: the AWX and Check Point tool processes return synthetic results, and Shodan and Kubernetes run the synthetic processes in test/fake-service.
// Every denial has the same call allowed beside it, so a refusal cannot come from a broken request.

const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const actor = 'synthetic-development-user', adminPassword = 'CANARY-local-password', archive = 'synthetic message\n'
const tools = join(process.cwd(), 'tools/node_modules/@knowttl'), previousShodan = toolPaths['shodan-axi']
type Layer = 'checkpoint-axi' | 'awx-axi' | 'shodan-axi' | 'kubernetes-axi'
type Levels = Partial<Record<Layer, Partial<Record<'lab' | 'production', InstanceLevel>>>>
const credentials: Record<Layer, Record<string, unknown>> = {
  'checkpoint-axi': { region: 'us', clientId: 'synthetic-client', clientSecret: 'CANARY-checkpoint-secret' },
  'awx-axi': { origin: 'https://controller.example.test', token: 'CANARY-awx-token' },
  'shodan-axi': { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' },
  'kubernetes-axi': { origin: 'https://127.0.0.1:1', auth: 'token', namespace: 'synthetic', certificateAuthority: 'CANARY-CA-PEM', token: 'CANARY-kubernetes-token' },
}
const settings: Record<Layer, Record<string, unknown>> = {
  'checkpoint-axi': { writes: { allowWrites: true, operations: ['email.download'] } },
  'awx-axi': { allowWrites: true, allowSecurityAdministration: true },
  'shodan-axi': {
    scans: { grants: {}, maxScanCredits: 10, maxRequests: 10 }, exports: { grants: {}, maxQueryCredits: 10, maxRequests: 10, maxRecords: 100, maxBytes: 65536, retentionSeconds: 60 },
    allowedOperations: { scans: ['OP-009'], exports: ['CLI-005'] },
  },
  'kubernetes-axi': { allowWrites: true, allowedSessionKinds: ['logs', 'exec'], sessions: { grants: {} } },
}

let directory: string, db: Database.Database, app: ReturnType<typeof createApp>, admin: Record<string, string>
const instanceIds = {} as Record<Layer, Record<'lab' | 'production', string>>
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-denied-layers-'))
  db = openStore(join(directory, 'artium.db'), provider); restrictEveryTool(db)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; DELETE FROM user_roles; UPDATE access_settings SET access_model = 'trial'")
  const store = createCredentialStore(db, provider), source = new EmbeddedSecretSource(store)
  for (const tool of Object.keys(credentials) as Layer[]) {
    instanceIds[tool] = { lab: '', production: '' }
    for (const name of ['lab', 'production'] as const) instanceIds[tool][name] = store.createInstance(tool, { name, description: '' }, credentials[tool], actor, Date.now()).id
    db.prepare('UPDATE tools SET enabled = 1, native_settings = ? WHERE name = ?').run(JSON.stringify(settings[tool]), tool)
  }
  db.exec('UPDATE credentials SET read_only = 0')
  Object.assign(toolPaths, { 'shodan-axi': join(tools, 'shodan-axi/bin/shodan-axi.js') })
  const audit = new Audit(db, Date.now, () => {}), artifacts = join(directory, 'artifacts')
  mkdirSync(artifacts, { mode: 0o700 })
  const artifactStore = await ArtifactStore.create(audit, artifacts, { inspect: async root => ({
    mountinfo: `1 2 0:1 / ${root} rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=1048576k`,
    filesystemType: 0x01021994, capacityBytes: transferLimits.reservedBytes, freeBytes: transferLimits.reservedBytes,
    memoryMax: artifactDefaults.containerBytes, memoryCurrent: 0, swapMax: 0, swapCurrent: 0,
  }) })
  app = createApp({ db, audit, runner: await Runner.create(join(directory, 'calls')), credentialStore: store, resolver: new SharedIdentityResolver(store, db), artifactStore, environment: {},
    adapters: [createCheckpointAdapter(source, join(directory, 'writes.log')), createAwxAdapter(source), createShodanAdapter(source),
      await createKubernetesAdapter(source, join(tools, 'kubernetes-axi/bin/kubernetes-axi.js'), join(directory, 'requests'))] })
  await app.ready()
  const { authorization } = await signIn('synthetic-user', adminPassword)
  const reauth = await call('POST', '/v1/auth/reauth', { authorization }, { password: adminPassword })
  admin = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
})
let started: string[]
beforeEach(() => { started = syntheticTools() })
afterAll(async () => { vi.restoreAllMocks(); await app.close(); db.close(); Object.assign(toolPaths, { 'shodan-axi': previousShodan }); rmSync(directory, { recursive: true, force: true }) })

/** Replaces the AWX and Check Point tool processes after the server's last check before the start. It returns the commands that started. */
function syntheticTools() {
  vi.restoreAllMocks()
  const commands: string[] = []
  vi.spyOn(Runner.prototype, 'run').mockImplementation(async (...[, , executable, args, , , limits, , , beforeSpawn]) => {
    beforeSpawn?.()
    let result: Record<string, unknown> = { synthetic: true }
    // Only a download names an output file. Other Check Point commands, such as the connection check's doctor, write nothing.
    const out = args.indexOf('--out')
    if (executable === toolPaths['checkpoint-axi'] && out >= 0) {
      const path = args[out + 1]!
      writeFileSync(path, archive, { mode: 0o600 }); commands.push('email download')
      result = { path, size: archive.length, sha256: createHash('sha256').update(archive).digest('hex') }
    } else limits?.protectedResult?.receive(Buffer.from(`synthetic ${limits.protectedResult.name}`))
    const stdout = encode(result) + '\n'
    return { stdout, stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: stdout.length, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
  })
  return commands
}

type Headers = Record<string, string>
const call = (method: 'GET' | 'POST' | 'PUT', url: string, headers: Headers, payload?: unknown) => app.inject({ method, url, headers, payload: payload as Record<string, unknown> | undefined })
let signIns = 0
// Each sign-in comes from its own address, because the attempt limit counts by address.
async function signIn(username: string, password: string) {
  const r = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username, password }, remoteAddress: `192.0.2.${++signIns}` })
  expect(r.statusCode, r.body).toBe(200)
  const session = r.json() as { accessToken?: string, passwordChangeToken?: string }
  return { authorization: `Bearer ${session.accessToken ?? session.passwordChangeToken}` }
}
/** An administrator's change through its preview twin, saved with the preview's fingerprint as the admin screens do. */
async function adminChange(method: 'POST' | 'PUT', url: string, payload: Record<string, unknown>) {
  const preview = await call('POST', `${url}/preview/${method.toLowerCase()}`, admin, payload)
  expect(preview.statusCode, preview.body).toBe(200)
  const saved = await call(method, url, admin, { ...payload, accessFingerprint: preview.json().fingerprint })
  expect(saved.statusCode, saved.body).toBeLessThan(300)
  return saved.json()
}
const move = async (step: 'pause' | 'resume') => { const { path } = adminAccessMigrationRoutes[step]; return adminChange('POST', path, {}) }
const revision = (table: 'roles' | 'users', id: string) => (db.prepare(`SELECT revision FROM ${table} WHERE id = ?`).get(id) as { revision: number }).revision
const setLevels = (roleId: string, levels: Levels) => {
  const access: RoleAccess = { sshHosts: {}, tools: Object.fromEntries((Object.entries(levels) as [Layer, Levels[Layer]][]).map(([tool, instances]) =>
    [tool, { laterLevel: 'none', rawApi: false, instances: Object.fromEntries(Object.entries(instances!).map(([name, level]) => [instanceIds[tool][name as 'lab'], level])) }])) as Partial<Record<InstanceTool, never>> }
  return adminChange('PUT', `/v1/admin/roles/${roleId}/access`, { access, expectedRevision: revision('roles', roleId) })
}
const giveRole = (userId: string, roleId: string) => adminChange('PUT', `/v1/admin/users/${userId}/role`, { roleId, expectedRevision: revision('users', userId) })

let created = 0
async function newRole(levels: Levels) {
  const r = await call('POST', '/v1/admin/roles', admin, { name: `Role ${created++}` })
  expect(r.statusCode, r.body).toBeLessThan(300)
  await setLevels(r.json().id, levels)
  return r.json().id as string
}
/** An administrator creates a local user with one role. The user replaces the temporary password and signs in. */
async function newPerson(roleId: string) {
  const username = `person-${created++}`, temporary = 'CANARY-temporary-password', password = 'CANARY-replaced-password'
  const person = await adminChange('POST', '/v1/admin/users', { username, displayName: username, temporaryPassword: temporary, administrator: false, roleIds: [] })
  const changed = await call('POST', '/v1/auth/password', await signIn(username, temporary), { currentPassword: temporary, newPassword: password })
  expect(changed.statusCode, changed.body).toBe(204)
  await giveRole(person.id, roleId)
  return { id: person.id as string, headers: await signIn(username, password) }
}
async function personWith(levels: Levels) { const roleId = await newRole(levels); return { roleId, ...await newPerson(roleId) } }
type Reply = Awaited<ReturnType<typeof call>>
const answer = (r: Reply) => r.statusCode < 300 ? 'allowed' : r.json().error.code as string

describe('file transfers in the trial', () => {
  const routes = transferRoutesFor('checkpoint-axi'), selection = { operation: 'email.download', selector: 'synthetic-email', type: 'email' }, targetDigest = transferTargetDigest('/tmp/synthetic.eml')
  const prepare = (headers: Headers, instance = 'lab') => call('POST', routes.prepare.path, headers, { selection, targetDigest, instance })
  const execute = (headers: Headers, preview: Reply) => call('POST', routes.execute.path, headers, { transferId: preview.json().transferId, selection, targetDigest, execute: true, confirm: preview.json().confirm })
  const retrieve = (headers: Headers, preview: Reply) => call('POST', routes.retrieve.path, headers, { transferId: preview.json().transferId, selection, targetDigest })

  test('No access on the instance answers prepare as not found, beside an instance the role gives', async () => {
    const { headers } = await personWith({ 'checkpoint-axi': { lab: 'write' } })
    expect(answer(await prepare(headers, 'production'))).toBe('INSTANCE_NOT_FOUND')
    expect(answer(await prepare(headers, 'lab'))).toBe('allowed')
  })

  test('Read/write prepares, executes and retrieves the file', async () => {
    const { headers } = await personWith({ 'checkpoint-axi': { lab: 'write' } }), preview = await prepare(headers)
    expect((await execute(headers, preview)).json()).toMatchObject({ outcome: 'ready' })
    expect((await retrieve(headers, preview)).body).toBe(archive)
    expect(started).toEqual(['email download'])
  })

  test('Read only allows prepare and its preview and refuses execute before the tool starts', async () => {
    const { headers } = await personWith({ 'checkpoint-axi': { lab: 'read' } }), preview = await prepare(headers)
    expect(preview.json()).toMatchObject({ transferId: expect.any(String), confirm: expect.any(String) })
    expect(answer(await execute(headers, preview))).toBe('READ_ONLY_ACCESS')
    expect(started).toEqual([])
  })

  // The re-check after the role change already discards a transfer the person may no longer use, and a discarded transfer answers TOKEN_INVALID.
  // The first row makes the same calls after a role change that keeps Read/write, so the refusals in the other rows come from the lower level.
  test.each([
    { to: 'Read/write on one more instance', levels: { lab: 'write', production: 'read' }, executed: 'allowed', retrieved: 'allowed' },
    { to: 'Read only', levels: { lab: 'read' }, executed: 'READ_ONLY_ACCESS', retrieved: 'TOKEN_INVALID' },
    { to: 'No access', levels: { production: 'write' }, executed: 'TOKEN_INVALID', retrieved: 'TOKEN_INVALID' },
  ] as const)('after the role changes to $to, executing a prepared transfer answers $executed and retrieving a ready one $retrieved', async ({ levels, executed, retrieved }) => {
    const before = { 'checkpoint-axi': { lab: 'write' } } as const, one = await personWith(before), prepared = await prepare(one.headers), other = await personWith(before), ready = await prepare(other.headers)
    expect(answer(await execute(other.headers, ready))).toBe('allowed'); started.length = 0
    for (const { roleId } of [one, other]) await setLevels(roleId, { 'checkpoint-axi': levels })
    expect(answer(await execute(one.headers, prepared))).toBe(executed)
    expect(started).toEqual(executed === 'allowed' ? ['email download'] : [])
    const file = await retrieve(other.headers, ready)
    if (retrieved === 'allowed') expect(file.body).toBe(archive); else expect(answer(file)).toBe(retrieved)
  })
})

describe('protected result collection in the trial', () => {
  const run = (headers: Headers, args: string[]) => call('POST', '/v1/tools/awx-axi/run', headers, { args, instance: 'lab' })
  const resultPath = (r: Reply) => { expect(r.statusCode, r.body).toBe(200); return /\/v1\/results\/awx-axi\/[a-z-]+\/[a-f0-9-]+/.exec(r.json().stdout)![0] }
  const readResult = async (headers: Headers) => resultPath(await run(headers, ['job', 'stdout', '42', '--download', 'job.log']))
  const changeResult = async (headers: Headers) => {
    const token = ['user', 'token-create', '7', '--scope', 'read']
    expect(answer(await run(headers, [...token, '--dry-run']))).toBe('allowed')
    return resultPath(await run(headers, [...token, '--confirm']))
  }

  test('once the role loses the instance the collection is refused, and it works again when the instance is given back', async () => {
    const { headers, roleId } = await personWith({ 'awx-axi': { lab: 'read', production: 'read' } }), path = await readResult(headers)
    await setLevels(roleId, { 'awx-axi': { production: 'read' } })
    const refused = await call('GET', path, headers)
    expect(answer(refused)).toBe('INSTANCE_NOT_FOUND'); expect(refused.body).not.toContain('synthetic awx-stdout.log')
    await setLevels(roleId, { 'awx-axi': { lab: 'read', production: 'read' } })
    expect((await call('GET', path, headers)).body).toBe('synthetic awx-stdout.log')
  })

  test('once the role drops to Read only the result of a change is refused and the result of a read is not', async () => {
    const { headers, roleId } = await personWith({ 'awx-axi': { lab: 'write' } }), change = await changeResult(headers), read = await readResult(headers)
    await setLevels(roleId, { 'awx-axi': { lab: 'read' } })
    const refused = await call('GET', change, headers)
    expect(answer(refused)).toBe('READ_ONLY_ACCESS'); expect(refused.body).not.toContain('synthetic awx-token.txt')
    expect((await call('GET', read, headers)).body).toBe('synthetic awx-stdout.log')
    await setLevels(roleId, { 'awx-axi': { lab: 'write' } })
    expect((await call('GET', change, headers)).body).toBe('synthetic awx-token.txt')
  })
})

const exports = '/v1/tools/shodan-axi/exports', exportBounds = { limit: 10, maxBytes: 4096, queryCreditBudget: 1, maxRequests: 10 }
const download = { command: 'download', query: 'port:443', instance: 'lab', ...exportBounds }
const shodanExport = (headers: Headers, input: Record<string, unknown> = download) => call('POST', `${exports}/preview`, headers, input)
const shodanScan = (headers: Headers) => call('POST', '/v1/tools/shodan-axi/scan-collections/preview', headers,
  { scope: { kind: 'targets', targets: '192.0.2.1' }, waitSeconds: 0, limit: 10, maxBytes: 4096, idleTimeout: 1000, scanCreditBudget: 1, maxRequests: 10, instance: 'lab' })

describe('Shodan exports in the trial', () => {
  test('Read/write previews and starts an export on the tool\'s list and is refused one that is not on it', async () => {
    const { headers } = await personWith({ 'shodan-axi': { lab: 'write' } }), preview = await shodanExport(headers)
    expect(preview.json()).toMatchObject({ operation: 'CLI-005', instance: 'lab' })
    expect(answer(await call('POST', `${exports}/start`, headers, { ...download, confirm: preview.json().confirm }))).toBe('allowed')

    const { query: _, ...alert } = { ...download, command: 'alert download' }, refused = await shodanExport(headers, alert)
    expect(refused.json().error).toMatchObject({ code: 'FLAG_BLOCKED', message: "The tool's Safety limits do not allow this action." })
  })

  test('Read only refuses the export preview', async () => {
    const { headers } = await personWith({ 'shodan-axi': { lab: 'read' } })
    expect(answer(await shodanExport(headers))).toBe('READ_ONLY_ACCESS')
  })

  // The re-check after the role change discards the preview, so its start answers NOT_FOUND. The first row shows a role change that keeps Read/write does not.
  test.each([
    { to: 'Read/write on one more instance', levels: { lab: 'write', production: 'read' }, start: 'allowed', starts: 1 },
    { to: 'Read only', levels: { lab: 'read' }, start: 'NOT_FOUND', starts: 0 },
  ] as const)('after the role changes to $to, starting an export previewed before answers $start', async ({ levels, start, starts }) => {
    const { id, headers, roleId } = await personWith({ 'shodan-axi': { lab: 'write' } }), preview = await shodanExport(headers)
    expect(answer(preview)).toBe('allowed')
    await setLevels(roleId, { 'shodan-axi': levels })
    expect(answer(await call('POST', `${exports}/start`, headers, { ...download, confirm: preview.json().confirm }))).toBe(start)
    expect(db.prepare("SELECT COUNT(*) FROM audit WHERE event = 'run-start' AND tool = 'shodan-axi' AND user_id = ?").pluck().get(id)).toBe(starts)
  })
})

describe('going back', () => {
  const kubernetesExec = (headers: Headers) => call('POST', '/v1/tools/kubernetes-axi/sessions', headers, { kind: 'exec', instance: 'lab', argv: ['prepare', '--', 'exec', 'synthetic-pod', '--', 'sh'] })
  const answers = async (headers: Headers) => ({ export: answer(await shodanExport(headers)), scan: answer(await shodanScan(headers)), exec: answer(await kubernetesExec(headers)) })
  const all = (value: unknown) => ({ export: value, scan: value, exec: value })

  test.each([
    { to: 'Read only', levels: { 'shodan-axi': { lab: 'read' }, 'kubernetes-axi': { lab: 'read' } }, trial: 'READ_ONLY_ACCESS' },
    { to: 'No access', levels: {}, trial: 'TOOL_NOT_GRANTED' },
  ] as const)('a person with Shodan and Kubernetes access moved to a role with $to is denied each, and stays denied when the trial is paused', async ({ levels, trial }) => {
    const high = await newRole({ 'shodan-axi': { lab: 'write' }, 'kubernetes-axi': { lab: 'write' } }), low = await newRole(levels), moved = await newPerson(high), stays = await newPerson(high)
    expect(await answers(moved.headers)).toEqual(all('allowed'))
    await giveRole(moved.id, low)
    expect(await answers(moved.headers)).toEqual(all(trial))

    expect(await move('pause')).toMatchObject({ accessModel: 'trial-paused' })
    try {
      expect(await answers(moved.headers)).toEqual(all('TOOL_NOT_GRANTED'))
      // The old model decides now, and a person who kept the higher role is still allowed, so the denials above are about the moved person.
      expect(await answers(stays.headers)).toEqual(all('allowed'))
    } finally { await move('resume') }
    expect(await answers(moved.headers)).toEqual(all(trial))
  })
})
