import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { createTenableAdapter } from '../../src/server/adapters/tenable.js'
import type { Adapter } from '../../src/server/adapters/types.js'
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

// Proposal section 6.4: for every cell of a grid, "Check a call" with a complete request must give the answer the real call gives.
// The oracle is the real call through runTool: allowed means the process was started, denied means the same error code.

const admin = 'synthetic-development-user', person = 'grid-person', password = 'CANARY-local-password'
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 5).toString('base64') })
type Request = { args: string[]; stdin?: string }
const hybridRead: Request = { args: ['quota'] }
const hybridWrite: Request = { args: ['submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160', '--execute', '--confirm', 'synthetic'] }
const rawRead: Request = { args: ['raw', 'get', '--path', '/api/v1/t1/tags'] }
const rawWrite: Request = { args: ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags', '--body-file', '-'], stdin: '{}' }
const falconOpenWrite: Request = { args: ['identity', 'graphql', '--query', 'mutation { synthetic }'] }

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, runner: Runner, audit: Audit, resolver: SharedIdentityResolver
let app: ReturnType<typeof createAppShell>['app'], headers: Record<string, string>, reset: () => void, hybrid: Adapter<unknown>, tenable: Adapter<unknown>, falcon: Adapter<unknown>
let ids: { lab: string; production: string; scanner: string; other: string; sensor: string; spare: string }
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-check-'))
  db = openStore(join(directory, 'artium.db'), key); store = createCredentialStore(db, key)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; INSERT INTO roles (id, name) VALUES ('grid-role', 'Grid role')`)
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, 'Grid person', 'CANARY-hash', 0)").run(person, person)
  ids = {
    lab: store.createInstance('hybrid-axi', { name: 'lab', description: '' }, { apiKey: 'CANARY-hybrid-lab' }, admin, 1000).id,
    production: store.createInstance('hybrid-axi', { name: 'production', description: '' }, { apiKey: 'CANARY-hybrid-production' }, admin, 1000).id,
    scanner: store.createInstance('tenable-axi', { name: 'scanner', description: '' }, { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, admin, 1000).id,
    other: store.createInstance('tenable-axi', { name: 'other', description: '' }, { accessKey: 'CANARY-tenable-other', secretKey: 'CANARY-tenable-other-secret' }, admin, 1000).id,
    sensor: store.createInstance('falcon-axi', { name: 'sensor', description: '' }, { clientId: 'CANARY-falcon-id', clientSecret: 'CANARY-falcon-secret', region: 'us-2', memberCid: 'synthetic-member' }, admin, 1000).id,
    spare: store.createInstance('falcon-axi', { name: 'spare', description: '' }, { clientId: 'CANARY-falcon-spare-id', clientSecret: 'CANARY-falcon-spare', region: 'us-2', memberCid: 'synthetic-member' }, admin, 1000).id,
  }
  setPersonRole(db, person, { roleId: 'grid-role', ruleId: null })
  const source = new EmbeddedSecretSource(store)
  hybrid = createHybridAdapter(source, join(directory, 'writes.log')); tenable = createTenableAdapter(source, join(directory, 'writes.log')); falcon = createFalconAdapter(source, join(directory, 'writes.log'))
  resolver = new SharedIdentityResolver(store, db); audit = new Audit(db, Date.now, () => {}); runner = await Runner.create(join(directory, 'calls'))
  app = createAppShell({ db, runner, audit, adapters: [hybrid, tenable, falcon], credentialStore: store, resolver, environment: {} }).app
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
  const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult), started = () => native.mock.calls.filter(c => c[0] === person).length
  try {
    const result = await runTool(db, audit, runner, issueTestAccessToken(db, person), { ...request, instance }, adapter, resolver, { requestId: `grid-${requests++}`, clientAddress: '192.0.2.1' })
    return started() === 1 && result.exitCode === 0 ? 'allowed' : `not run: exit ${result.exitCode}`
  } catch (e) { return `denied:${(e as { code?: string }).code}` } finally { native.mockRestore() }
}
const outcome = (answer: { answer: string; reason?: { code: string } }) => answer.answer === 'denied' ? `denied:${answer.reason!.code}` : answer.answer

// `no tool` gives nothing on the tool. `none` gives only the tool's other instance, so the person has the tool but not this instance.
interface Cell { level: InstanceLevel | 'none' | 'no tool'; locked: boolean; toolOn: boolean; instanceOn: boolean }
const cells: Cell[] = (['no tool', 'none', 'read', 'write'] as const).flatMap(level => [false, true].flatMap(locked => [true, false].flatMap(toolOn => [true, false].map(instanceOn => ({ level, locked, toolOn, instanceOn })))))
function seed(tool: 'hybrid-axi' | 'tenable-axi' | 'falcon-axi', target: string, other: string, { level, locked, toolOn, instanceOn }: Cell, rawApi = false) {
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
      for (const request of [hybridRead, hybridWrite]) {
        const before = counts(), answer = await check('hybrid-axi', ids.lab, request)
        expect(counts(), 'the check records nothing').toEqual(before)
        expect(answer.answeredBy).toBe('role-model')
        const real = await realCall(hybrid, 'lab', request)
        expect(outcome(answer.result), `${JSON.stringify(cell)} ${limit} ${request.args[0]}`).toBe(real)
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
      if (real === 'allowed') expect((await check('falcon-axi', ids.sensor, { kind: 'change' })).result).toMatchObject({ answer: 'depends-on-the-request', dependsOn: expect.stringContaining('identity graphql') })
      seen.add(real)
    }
    expect([...seen].sort()).toEqual(['allowed', 'denied:FLAG_BLOCKED', 'denied:INSTANCE_DISABLED', 'denied:INSTANCE_NOT_FOUND', 'denied:READ_ONLY_ACCESS', 'denied:TOOL_DISABLED', 'denied:TOOL_NOT_GRANTED'])
  })

  test('every Raw API cell answers as the real call does, for the raw command and for its method and path', async () => {
    const seen = new Set<string>()
    for (const cell of cells) for (const rawApi of [true, false]) for (const [mode, route] of rawModes) {
      model(state); seed('tenable-axi', ids.scanner, ids.other, cell, rawApi)
      db.prepare("UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = 'tenable-axi'").run(mode, JSON.stringify({ get: [], write: route ? [route] : [] }))
      const label = `${JSON.stringify(cell)} rawApi=${rawApi} ${mode} ${route}`
      for (const [request, method] of [[rawRead, { method: 'GET', path: '/api/v1/t1/tags' }], [rawWrite, { method: 'POST', path: '/api/v1/t1/tags' }]] as const) {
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
    model('shadow'); keepShadowRebuildCurrent(db)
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
    expect(answer).toMatchObject({ accessModel: 'trial-paused', answeredBy: 'old-model', result: { answer: 'denied', decidedBy: 'trial-paused', reason: { code: 'TOOL_NOT_GRANTED' } }, roleGives: { answer: 'allowed' } })
    expect(await realCall(hybrid, 'lab', hybridWrite)).toBe('denied:TOOL_NOT_GRANTED')
  })
})
