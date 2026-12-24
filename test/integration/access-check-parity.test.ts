import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { createGhAdapter } from '../../src/server/adapters/gh.js'
import { createGiteaAdapter } from '../../src/server/adapters/gitea.js'
import { createHaAdapter } from '../../src/server/adapters/ha.js'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { createKubernetesAdapter } from '../../src/server/adapters/kubernetes.js'
import { createTechnitiumAdapter } from '../../src/server/adapters/technitium.js'
import { createTenableAdapter } from '../../src/server/adapters/tenable.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { createAppShell } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type AccessModel, type InstanceLevel } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { keepShadowRebuildCurrent } from '../fixtures/shadow-rebuild.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { allowRawApi, issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'
import { restrictEveryTool } from '../fixtures/tool-settings.js'

// Proposal section 6.4: for every cell of a grid, "Check a call" with a complete request must give the answer the real call gives.
// The oracle is the real call through runTool: allowed means the process was started, denied means the same error code.

const admin = 'synthetic-development-user', person = 'grid-person', password = 'CANARY-local-password'
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 5).toString('base64') })
type Request = { args: string[]; stdin?: string; files?: { name: string; contentBase64: string }[] }
const hybridRead: Request = { args: ['quota'] }
const hybridWrite: Request = { args: ['submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160', '--execute', '--confirm', 'synthetic'] }
const rawRead: Request = { args: ['raw', 'get', '--path', '/api/v1/t1/tags'] }
const rawWrite: Request = { args: ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags', '--body-file', '-'], stdin: '{}' }
const rawWriteQuery: Request = { args: ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags?scope=synthetic', '--body-file', '-'], stdin: '{}' }
const falconOpenWrite: Request = { args: ['identity', 'graphql', '--query', 'mutation { synthetic }'] }
// Unconfirmed changes: the request previews the change and makes none. Falcon prepares this preview with the write enabled, so its limits apply.
const hybridPreview: Request = { args: ['submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160'] }
const falconPreview: Request = { args: ['identity', 'rule', 'delete', 'synthetic-rule'] }
// Previews whose adapters check the Safety limits while preparing them, so a preview is refused where the limits refuse the change.
const ghPreview: Request = { args: ['issue', 'comment', '1', '-R', 'example/project', '--body', 'synthetic'] }
const giteaPreview: Request = { args: ['issue', 'edit', '42', '--repo', 'example/project', '--title', 'Synthetic', '--allow-write', 'issueEditIssue', '--preview'] }
const technitiumPreview: Request = { args: ['allowed', 'add', '--input-file', 'input.json'], files: [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({ parameters: {} })).toString('base64') }] }
// Changes whose own switches the adapters check while preparing, on a dry run as on a confirmed change.
// Each with the switches it needs.
const awxRequests: [Request, string[]][] = [[{ args: ['job', 'launch', '1', '--dry-run'] }, ['allowWrites']],
  ...['--dry-run', '--confirm'].flatMap(flag => [[{ args: ['template', 'delete', '1', flag] }, ['allowWrites', 'allowDeletes']], [{ args: ['organization', 'delete', '1', flag] }, ['allowWrites', 'allowDeletes', 'allowSecurityAdministration']]] as [Request, string[]][])]
const kubernetesConfirm: [Request, string[]] = [{ args: ['confirm', '11111111-1111-4111-8111-111111111111', '--digest', 'a'.repeat(64)] }, ['allowWrites']]
const vectraClose: Request = { args: ['detection', 'close', '--id', '1', '--execute'] }
const haDelete: Request = { args: ['automations', 'delete', '--execute', '--confirm', 'synthetic'] }, haPreview: Request = { args: ['automations', 'delete'] }

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, runner: Runner, audit: Audit, resolver: SharedIdentityResolver
let app: ReturnType<typeof createAppShell>['app'], headers: Record<string, string>, reset: () => void, hybrid: Adapter<unknown>, tenable: Adapter<unknown>, falcon: Adapter<unknown>, ha: Adapter<unknown>, gh: Adapter<unknown>, gitea: Adapter<unknown>, awx: Adapter<unknown>, vectra: Adapter<unknown>, kubernetes: Adapter<unknown>, technitium: Adapter<unknown>
let ids: { lab: string; production: string; scanner: string; other: string; sensor: string; spare: string; home: string; cabin: string; repo: string; fork: string; forge: string; mirror: string; dns: string; backup: string; tower: string; spare_tower: string; detect: string; spare_detect: string; cluster: string; spare_cluster: string }
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-check-'))
  db = openStore(join(directory, 'artium.db'), key); store = createCredentialStore(db, key); restrictEveryTool(db)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; INSERT INTO roles (id, name) VALUES ('grid-role', 'Grid role')`)
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, 'Grid person', 'CANARY-hash', 0)").run(person, person)
  ids = {
    lab: store.createInstance('hybrid-axi', { name: 'lab', description: '' }, { apiKey: 'CANARY-hybrid-lab' }, admin, 1000).id,
    production: store.createInstance('hybrid-axi', { name: 'production', description: '' }, { apiKey: 'CANARY-hybrid-production' }, admin, 1000).id,
    scanner: store.createInstance('tenable-axi', { name: 'scanner', description: '' }, { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, admin, 1000).id,
    other: store.createInstance('tenable-axi', { name: 'other', description: '' }, { accessKey: 'CANARY-tenable-other', secretKey: 'CANARY-tenable-other-secret' }, admin, 1000).id,
    sensor: store.createInstance('falcon-axi', { name: 'sensor', description: '' }, { clientId: 'CANARY-falcon-id', clientSecret: 'CANARY-falcon-secret', region: 'us-2', memberCid: 'synthetic-member' }, admin, 1000).id,
    repo: store.createInstance('gh-axi', { name: 'repo', description: '' }, { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-repo' }, admin, 1000).id,
    fork: store.createInstance('gh-axi', { name: 'fork', description: '' }, { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-fork' }, admin, 1000).id,
    forge: store.createInstance('gitea-axi', { name: 'forge', description: '' }, { origin: 'https://forge.example.test', tokenOrigin: 'https://forge.example.test', token: 'CANARY-gitea-forge' }, admin, 1000).id,
    mirror: store.createInstance('gitea-axi', { name: 'mirror', description: '' }, { origin: 'https://forge.example.test', tokenOrigin: 'https://forge.example.test', token: 'CANARY-gitea-mirror' }, admin, 1000).id,
    dns: store.createInstance('technitium-axi', { name: 'dns', description: '' }, { origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-dns' }, admin, 1000).id,
    backup: store.createInstance('technitium-axi', { name: 'backup', description: '' }, { origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-backup' }, admin, 1000).id,
    home: store.createInstance('ha-axi', { name: 'home', description: '' }, { origin: 'https://ha.example.test', token: 'CANARY-ha-home' }, admin, 1000).id,
    cabin: store.createInstance('ha-axi', { name: 'cabin', description: '' }, { origin: 'https://ha.example.test', token: 'CANARY-ha-cabin' }, admin, 1000).id,
    tower: store.createInstance('awx-axi', { name: 'tower', description: '' }, { origin: 'https://awx.example.test', token: 'CANARY-awx-tower' }, admin, 1000).id,
    spare_tower: store.createInstance('awx-axi', { name: 'tower-spare', description: '' }, { origin: 'https://awx.example.test', token: 'CANARY-awx-spare' }, admin, 1000).id,
    detect: store.createInstance('vectra-axi', { name: 'detect', description: '' }, { kind: 'rux', apiVersion: '3.4', origin: 'https://vectra.example.test', auth: 'oauth', clientId: 'synthetic-id', clientSecret: 'CANARY-vectra-detect' }, admin, 1000).id,
    spare_detect: store.createInstance('vectra-axi', { name: 'detect-spare', description: '' }, { kind: 'rux', apiVersion: '3.4', origin: 'https://vectra.example.test', auth: 'oauth', clientId: 'synthetic-id', clientSecret: 'CANARY-vectra-spare' }, admin, 1000).id,
    cluster: store.createInstance('kubernetes-axi', { name: 'cluster', description: '' }, { origin: 'https://cluster.example.test', auth: 'token', certificateAuthority: 'CANARY-CA-PEM', token: 'CANARY-kubernetes-cluster' }, admin, 1000).id,
    spare_cluster: store.createInstance('kubernetes-axi', { name: 'cluster-spare', description: '' }, { origin: 'https://cluster.example.test', auth: 'token', certificateAuthority: 'CANARY-CA-PEM', token: 'CANARY-kubernetes-spare' }, admin, 1000).id,
    spare: store.createInstance('falcon-axi', { name: 'spare', description: '' }, { clientId: 'CANARY-falcon-spare-id', clientSecret: 'CANARY-falcon-spare', region: 'us-2', memberCid: 'synthetic-member' }, admin, 1000).id,
  }
  keepShadowRebuildCurrent(db); setPersonRole(db, person, { roleId: 'grid-role', ruleId: null })
  const source = new EmbeddedSecretSource(store)
  hybrid = createHybridAdapter(source, join(directory, 'writes.log')); tenable = createTenableAdapter(source, join(directory, 'writes.log')); falcon = createFalconAdapter(source, join(directory, 'writes.log')); ha = createHaAdapter(source, join(directory, 'writes.log'))
  gh = createGhAdapter(source); gitea = createGiteaAdapter(source, join(directory, 'writes.log')); technitium = createTechnitiumAdapter(source, join(directory, 'writes.log'))
  awx = createAwxAdapter(source); vectra = createVectraAdapter(source, join(directory, 'writes.log')); mkdirSync(join(directory, 'workflows'))
  kubernetes = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'), join(directory, 'workflows'))
  resolver = new SharedIdentityResolver(store, db); audit = new Audit(db, Date.now, () => {}); runner = await Runner.create(join(directory, 'calls'))
  app = createAppShell({ db, runner, audit, adapters: [hybrid, tenable, falcon, ha, gh, gitea, technitium, awx, vectra, kubernetes], credentialStore: store, resolver, environment: {} }).app
  await app.ready()
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  const authorization = `Bearer ${login.json().accessToken as string}`
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
  headers = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  reset = createStoreSnapshot(db)
})
beforeEach(() => { reset(); vi.restoreAllMocks() })
afterAll(async () => { await app.close(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const model = (m: AccessModel) => db.prepare('UPDATE access_settings SET access_model = ?').run(m)
// Background tool health records runs with no person, so only records with a person count.
const counts = () => db.prepare("SELECT (SELECT COUNT(*) FROM audit WHERE user_id IS NOT NULL) AS audit, (SELECT COUNT(*) FROM access_mismatches) AS mismatches").get()
async function check(tool: string, target: string, call: unknown) {
  const r = await app.inject({ method: 'POST', url: '/v1/admin/access-check', headers, payload: { userId: person, tool, target, call } as Record<string, unknown> })
  expect(r.statusCode, r.body).toBe(200); return r.json()
}
let requests = 0
async function realCall(adapter: Adapter<unknown>, instance: string, request: Request): Promise<string> {
  const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult), started = () => native.mock.calls.filter(c => c[1] === person).length
  try {
    const result = await runTool(db, audit, runner, issueTestAccessToken(db, person), { ...request, instance }, adapter, resolver, { requestId: `grid-${requests++}`, clientAddress: '192.0.2.1' })
    // A preview the server answers itself starts no process.
    const previewed = result.stdout.includes('No operation was sent')
    return (started() === 1 || previewed) && result.exitCode === 0 ? 'allowed' : `not run: exit ${result.exitCode}`
  } catch (e) { return `denied:${(e as { code?: string }).code}` } finally { native.mockRestore() }
}
const roleRefusal = /^denied:(?:READ_ONLY_ACCESS|TOOL_NOT_GRANTED|TOOL_DISABLED|INSTANCE_DISABLED|INSTANCE_NOT_FOUND)$/
const outcome = (answer: { answer: string; reason?: { code: string } }) => answer.answer === 'denied' ? `denied:${answer.reason!.code}` : answer.answer

// `no tool` gives nothing on the tool. `none` gives only the tool's other instance, so the person has the tool but not this instance.
interface Cell { level: InstanceLevel | 'none' | 'no tool'; locked: boolean; toolOn: boolean; instanceOn: boolean }
const cells: Cell[] = (['no tool', 'none', 'read', 'write'] as const).flatMap(level => [false, true].flatMap(locked => [true, false].flatMap(toolOn => [true, false].map(instanceOn => ({ level, locked, toolOn, instanceOn })))))
function seed(tool: 'hybrid-axi' | 'tenable-axi' | 'falcon-axi' | 'ha-axi' | 'gh-axi' | 'gitea-axi' | 'technitium-axi' | 'awx-axi' | 'vectra-axi' | 'kubernetes-axi', target: string, other: string, { level, locked, toolOn, instanceOn }: Cell, rawApi = false) {
  const instances = level === 'no tool' ? {} : level === 'none' ? { [other]: 'read' as const } : { [target]: level, [other]: 'read' as const }
  replaceRoleAccess(db, 'grid-role', { tools: { [tool]: { laterLevel: 'none', rawApi, instances } }, sshHosts: {} }, null, 1000)
  db.prepare('UPDATE credentials SET read_only = ?, enabled = ? WHERE id = ?').run(Number(locked), Number(instanceOn), target)
  db.prepare('UPDATE tools SET enabled = ? WHERE name = ?').run(Number(toolOn), tool)
}
const limits = { listed: { writes: { allowWrites: true, operations: ['submitUrl'] } }, 'not listed': { writes: { allowWrites: true, operations: ['submitFile'] } }, 'writes off': { writes: { allowWrites: false, operations: ['submitUrl'] } } }
const rawModes = [['off', null], ['read', null], ['read-writes', 'POST api/v1/t1/tags'], ['read-writes', 'POST api/v1/t1/other']] as const

describe.each(['trial', 'final'] as const)('in %s', state => {
  test('every named-command cell answers as the real call does', async () => {
    const seen = new Set<string>()
    for (const cell of cells) for (const [limit, settings] of Object.entries(limits)) {
      model(state); seed('hybrid-axi', ids.lab, ids.production, cell)
      db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'hybrid-axi'").run(JSON.stringify(settings))
      for (const request of [hybridRead, hybridWrite, hybridPreview]) {
        const before = counts(), answer = await check('hybrid-axi', ids.lab, request)
        expect(counts(), 'the check records nothing').toEqual(before)
        expect(answer.answeredBy).toBe('role-model')
        const real = await realCall(hybrid, 'lab', request)
        expect(outcome(answer.result), `${JSON.stringify(cell)} ${limit} ${request.args.join(' ')}`).toBe(real)
        if (request === hybridPreview && real === 'allowed') expect(answer.result).toMatchObject({ effect: 'read', note: expect.stringContaining('previews the change') })
        seen.add(real)
      }
    }
    expect([...seen].sort()).toEqual(['allowed', 'denied:FLAG_BLOCKED', 'denied:INSTANCE_DISABLED', 'denied:INSTANCE_NOT_FOUND', 'denied:READ_ONLY_ACCESS', 'denied:TOOL_DISABLED', 'denied:TOOL_NOT_GRANTED'])
  })

  // An open write needs no tool write switch, so with every other change off it runs wherever the role gives Read/write on an unlocked instance.
  test('every open-write cell answers as the real call does, with the tool writes off', async () => {
    const seen = new Set<string>()
    for (const cell of cells) {
      model(state); seed('falcon-axi', ids.sensor, ids.spare, cell)
      db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'falcon-axi'").run(JSON.stringify({ writes: { allowWrites: false, operations: ['raw write'] } }))
      const before = counts(), answer = await check('falcon-axi', ids.sensor, falconOpenWrite)
      expect(counts(), 'the check records nothing').toEqual(before)
      const real = await realCall(falcon, 'sensor', falconOpenWrite)
      expect(outcome(answer.result), JSON.stringify(cell)).toBe(real)
      for (const operations of [['raw write'], ['identity rule delete']]) {
        db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'falcon-axi'").run(JSON.stringify({ writes: { allowWrites: operations[0] !== 'raw write', operations } }))
        const preview = await realCall(falcon, 'sensor', falconPreview)
        expect(outcome((await check('falcon-axi', ids.sensor, falconPreview)).result), `${JSON.stringify(cell)} preview ${operations}`).toBe(preview)
        seen.add(`preview ${preview}`)
      }
      db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'falcon-axi'").run(JSON.stringify({ writes: { allowWrites: false, operations: ['raw write'] } }))
      if (real === 'allowed') expect((await check('falcon-axi', ids.sensor, { kind: 'change' })).result).toMatchObject({ answer: 'depends-on-the-request', dependsOn: expect.stringContaining('identity graphql') })
      seen.add(real)
    }
    expect([...seen]).toEqual(expect.arrayContaining(['allowed', 'denied:FLAG_BLOCKED', 'denied:INSTANCE_DISABLED', 'denied:INSTANCE_NOT_FOUND', 'denied:READ_ONLY_ACCESS', 'denied:TOOL_DISABLED', 'denied:TOOL_NOT_GRANTED', 'preview allowed', 'preview denied:FLAG_BLOCKED']))
  })

  // Home Assistant writes need the role's own write grant as well as the Safety limits.
  test('every role-write-grant cell answers as the real call does, for a confirmed change and its preview', async () => {
    const seen = new Set<string>()
    for (const cell of cells) for (const operations of [['automations.delete'], ['events.fire']]) {
      model(state); seed('ha-axi', ids.home, ids.cabin, cell)
      db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'ha-axi'").run(JSON.stringify({ writes: { allowWrites: true, operations } }))
      for (const request of [haDelete, haPreview]) {
        const before = counts(), answer = await check('ha-axi', ids.home, request)
        expect(counts(), 'the check records nothing').toEqual(before)
        const real = await realCall(ha, 'home', request)
        expect(outcome(answer.result), `${JSON.stringify(cell)} ${operations} ${request.args.join(' ')}`).toBe(real)
        seen.add(real)
      }
    }
    expect([...seen].sort()).toEqual(['allowed', 'denied:FLAG_BLOCKED', 'denied:INSTANCE_DISABLED', 'denied:INSTANCE_NOT_FOUND', 'denied:READ_ONLY_ACCESS', 'denied:TOOL_DISABLED', 'denied:TOOL_NOT_GRANTED'])
  })

  test.each([
    ['gh-axi', 'repo', 'fork', () => gh, ghPreview, { writes: { allowWrites: true, operations: ['issue comment'] } }, { writes: { allowWrites: false, operations: ['issue comment'] } }],
    ['gitea-axi', 'forge', 'mirror', () => gitea, giteaPreview, { writes: { allowWrites: true, operations: ['issueEditIssue'] } }, { writes: { allowWrites: false, operations: ['issueEditIssue'] } }],
    ['technitium-axi', 'dns', 'backup', () => technitium, technitiumPreview, { writes: { allowWrites: true, operations: ['OP-057'] }, hostWrites: { allowWrites: true, operations: ['OP-057'] } },
      { writes: { allowWrites: true, operations: ['OP-057'] }, hostWrites: { allowWrites: true, operations: [] } }],
  ] as const)('every unconfirmed %s write preview answers as the real call does, where the Safety limits allow the change and where they refuse it', async (tool, target, other, adapter, request, allows, refuses) => {
    const seen = new Set<string>()
    for (const cell of cells) for (const settings of [allows, refuses]) {
      model(state); seed(tool, ids[target], ids[other], cell)
      db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(settings), tool)
      const before = counts(), answer = await check(tool, ids[target], request)
      expect(counts(), 'the check records nothing').toEqual(before)
      const real = await realCall(adapter(), target, request)
      expect(outcome(answer.result), `${JSON.stringify(cell)} ${JSON.stringify(settings)}`).toBe(real)
      seen.add(real)
    }
    // A preview is a read, so Read access is enough for it.
    expect([...seen].sort()).toEqual(['allowed', 'denied:FLAG_BLOCKED', 'denied:INSTANCE_DISABLED', 'denied:INSTANCE_NOT_FOUND', 'denied:TOOL_DISABLED', 'denied:TOOL_NOT_GRANTED'])
  })

  // Where a switch the change needs is off, the check refuses it as the real call does. With them on, the check may say the answer depends on what is decided when the call is prepared.
  test.each([
    ['awx-axi', 'tower', 'spare_tower', () => awx, awxRequests, { allowWrites: true, allowDeletes: true, allowSecurityAdministration: true }, [{ allowWrites: false, allowDeletes: true, allowSecurityAdministration: true }, { allowWrites: true, allowDeletes: false, allowSecurityAdministration: true }, { allowWrites: true, allowDeletes: true, allowSecurityAdministration: false }]],
    ['kubernetes-axi', 'cluster', 'spare_cluster', () => kubernetes, [kubernetesConfirm], { allowWrites: true }, [{ allowWrites: false }]],
  ] as const)('every %s change its prepare step refuses is refused by the check as the real call refuses it', async (tool, target, other, adapter, requests, allows, refusals) => {
    const seen = new Set<string>()
    for (const cell of cells) for (const settings of [allows, ...refusals]) for (const [request, needs] of requests) {
      model(state); seed(tool, ids[target], ids[other], cell)
      db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(settings), tool)
      const before = counts(), answer = await check(tool, ids[target], request)
      expect(counts(), 'the check records nothing').toEqual(before)
      const real = await realCall(adapter(), target, request), label = `${JSON.stringify(cell)} ${JSON.stringify(settings)} ${request.args.join(' ')}`
      const refused = needs.some(name => (settings as Record<string, boolean>)[name] === false)
      if (!refused && answer.result.answer === 'depends-on-the-request') expect(real, label).not.toMatch(roleRefusal)
      else expect(outcome(answer.result), label).toBe(real)
      seen.add(outcome(answer.result))
    }
    expect([...seen].sort()).toEqual(['denied:FLAG_BLOCKED', 'denied:INSTANCE_DISABLED', 'denied:INSTANCE_NOT_FOUND', 'denied:READ_ONLY_ACCESS', 'denied:TOOL_DISABLED', 'denied:TOOL_NOT_GRANTED', 'depends-on-the-request'])
  })

  // A Vectra allow-list entry counts only for the instance's own kind, which is in its credential, so the check cannot know it and says so.
  test('a confirmed vectra-axi change the allow-list gives only to the other kind depends on the instance kind', async () => {
    const seen = new Set<string>()
    for (const operation of ['rux.detection.close', 'qux.detection.close']) {
      model(state); seed('vectra-axi', ids.detect, ids.spare_detect, { level: 'write', locked: false, toolOn: true, instanceOn: true })
      db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'vectra-axi'").run(JSON.stringify({ writes: { allowWrites: true, operations: [operation] } }))
      const answer = await check('vectra-axi', ids.detect, vectraClose)
      expect(answer.result, operation).toMatchObject({ answer: 'depends-on-the-request', dependsOn: expect.stringContaining("instance's own kind") })
      seen.add(await realCall(vectra, 'detect', vectraClose))
    }
    expect([...seen].sort()).toEqual(['allowed', 'denied:FLAG_BLOCKED'])
  })

  test('a disabled person is denied as the real call denies them', async () => {
    model(state); seed('hybrid-axi', ids.lab, ids.production, { level: 'write', locked: false, toolOn: true, instanceOn: true })
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'hybrid-axi'").run(JSON.stringify(limits.listed))
    db.prepare('UPDATE users SET disabled = 1 WHERE id = ?').run(person)
    for (const request of [hybridRead, hybridWrite]) {
      const answer = await check('hybrid-axi', ids.lab, request), real = await realCall(hybrid, 'lab', request)
      expect(real).not.toBe('allowed')
      expect(outcome(answer.result)).toBe(real)
    }
  })

  test('every Raw API cell answers as the real call does, for the raw command and for its method and path', async () => {
    const seen = new Set<string>()
    for (const cell of cells) for (const rawApi of [true, false]) for (const [mode, route] of rawModes) {
      model(state); seed('tenable-axi', ids.scanner, ids.other, cell, rawApi)
      db.prepare("UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = 'tenable-axi'").run(mode, JSON.stringify({ get: [], write: route ? [route] : [] }))
      const label = `${JSON.stringify(cell)} rawApi=${rawApi} ${mode} ${route}`
      for (const [request, method] of [[rawRead, { method: 'GET', path: '/api/v1/t1/tags' }], [rawWrite, { method: 'POST', path: '/api/v1/t1/tags' }], [rawWriteQuery, { method: 'POST', path: '/api/v1/t1/tags?scope=synthetic' }]] as const) {
        const before = counts(), command = await check('tenable-axi', ids.scanner, request), raw = await check('tenable-axi', ids.scanner, method)
        expect(counts(), 'the check records nothing').toEqual(before)
        const real = await realCall(tenable, 'scanner', request)
        expect(outcome(command.result), `${label} ${request.args[1]}`).toBe(real)
        expect(outcome(raw.result), `${label} ${method.method} ${method.path}`).toBe(real)
        seen.add(real)
      }
    }
    expect([...seen].sort()).toEqual(['allowed', 'denied:FLAG_BLOCKED', 'denied:INSTANCE_DISABLED', 'denied:INSTANCE_NOT_FOUND', 'denied:RAW_API_DENIED', 'denied:READ_ONLY_ACCESS', 'denied:TOOL_DISABLED', 'denied:TOOL_NOT_GRANTED'])
  })
})

describe('outside the trial the old model answers', () => {
  // Today's grant on the old tables allows the call, while the role model gives this person nothing.
  const oldGrant = () => db.exec(`INSERT INTO user_roles (user_id, role_id) VALUES ('${person}', 'synthetic-role')`)
  beforeEach(() => {
    db.prepare("UPDATE tools SET enabled = 1, native_settings = ? WHERE name = 'hybrid-axi'").run(JSON.stringify(limits.listed))
    db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(ids.lab)
    replaceRoleAccess(db, 'grid-role', { tools: {}, sshHosts: {} }, null, 1000); oldGrant()
  })

  test('in shadow the check answers from the old model and says so, and records no mismatch while the real call does', async () => {
    model('shadow')
    const before = counts(), answer = await check('hybrid-axi', ids.lab, hybridWrite)
    expect(counts()).toEqual(before)
    expect(answer).toMatchObject({ accessModel: 'shadow', answeredBy: 'old-model', result: { answer: 'allowed', effect: 'write' } })
    expect(answer).not.toHaveProperty('roleGives')
    expect(await realCall(hybrid, 'lab', hybridWrite)).toBe('allowed')
    expect((counts() as { mismatches: number }).mismatches).toBeGreaterThan(0)
  })

  test('in shadow a raw change on a locked instance is refused by the old lock, for the raw command and for its method and path', async () => {
    model('shadow'); allowRawApi(db, 'tenable-axi', 'read-writes', ['POST api/v1/t1/tags'])
    db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'tenable-axi'").run()
    for (const locked of [false, true]) {
      db.prepare('UPDATE credentials SET read_only = ?, enabled = 1 WHERE id = ?').run(Number(locked), ids.scanner)
      const real = await realCall(tenable, 'scanner', rawWrite)
      expect(real).toBe(locked ? 'denied:FLAG_BLOCKED' : 'allowed')
      expect(outcome((await check('tenable-axi', ids.scanner, rawWrite)).result)).toBe(real)
      expect(outcome((await check('tenable-axi', ids.scanner, { method: 'POST', path: '/api/v1/t1/tags' })).result)).toBe(real)
    }
  })

  test('in a paused trial the old model answers what is enforced, with what the role gives beside it', async () => {
    model('trial-paused'); db.exec("DELETE FROM user_roles WHERE user_id = 'grid-person'")
    replaceRoleAccess(db, 'grid-role', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.lab]: 'write' } } }, sshHosts: {} }, null, 1000)
    const answer = await check('hybrid-axi', ids.lab, hybridWrite)
    expect(answer).toMatchObject({ accessModel: 'trial-paused', answeredBy: 'old-model', result: { answer: 'denied', decidedBy: 'trial-paused', reason: { code: 'TOOL_NOT_GRANTED', message: expect.stringContaining('trial of the role model is paused'), next: expect.stringContaining('Resume the trial') } }, roleGives: { answer: 'allowed' } })
    expect(await realCall(hybrid, 'lab', hybridWrite)).toBe('denied:TOOL_NOT_GRANTED')
  })
})
