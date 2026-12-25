import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createProxmoxAdapter } from '../../src/server/adapters/proxmox.js'
import { createHaAdapter, createUnifiAdapter } from '../../src/server/adapters/standard.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { authorizeDelegatedCall } from '../../src/server/auth/delegations.js'
import { checkAccess } from '../../src/server/admin/access-check.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { ProtectedResults } from '../../src/server/protected-results.js'
import { effectiveAccess, shodanBinding, shodanScanBinding, sshBinding } from '../../src/server/policy/policy.js'
import { callToolSettings } from '../../src/server/policy/tool-settings.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type InstanceLevel, type InstanceTool } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// With "Restrict commands" off, every path of a call reads the settings the access check used, not the stored ones.
// Each test drives the real call path with stored settings that would refuse the call, so a path that reads the stored settings fails it.

const user = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 3).toString('base64') })
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
const confirmation = `00000000-0000-4000-8000-000000000000.${'a'.repeat(64)}`

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, source: EmbeddedSecretSource, runner: Runner, audit: Audit, resolver: SharedIdentityResolver
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-unrestricted-'))
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider); source = new EmbeddedSecretSource(store)
  await seedToolUser(db)
  db.exec(`INSERT INTO roles (id, name) VALUES ('call-role', 'Call role');
    INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('family-call', '${user}', 0, 9999999999999)`)
  setPersonRole(db, user, { roleId: 'call-role', ruleId: null })
  audit = new Audit(db, Date.now, () => {}); resolver = new SharedIdentityResolver(store, db); runner = await Runner.create(join(directory, 'calls'))
})
afterEach(async () => { vi.restoreAllMocks(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const instanceId = (tool: InstanceTool) => store.findCredential(tool)!.id
const restrict = (tool: string, on: boolean) => db.prepare('UPDATE tools SET restrict_commands = ? WHERE name = ?').run(Number(on), tool)
/** The tool with "Restrict commands" off, the given stored settings and the person's role at `level` on its only instance. */
function configure(tool: InstanceTool, credential: Record<string, unknown>, settings: Record<string, unknown>, level: InstanceLevel = 'write') {
  store.replaceCredential(tool, credential, store.findCredential(tool)?.revision ?? 0, user, Date.now())
  db.prepare('UPDATE credentials SET read_only = 0 WHERE tool = ?').run(tool)
  db.prepare('UPDATE tools SET enabled = 1, restrict_commands = 0, native_settings = ? WHERE name = ?').run(JSON.stringify(settings), tool)
  replaceRoleAccess(db, 'call-role', { tools: { [tool]: { laterLevel: 'none', rawApi: false, instances: { [instanceId(tool)]: level } } }, sshHosts: {} }, null, 1000)
}
const denial = async (call: () => Promise<unknown> | unknown) => { try { await call(); return 'allowed' } catch (e) { return `denied:${(e as { code?: string }).code}` } }
let requests = 0
/** A call through `runTool`, with the native tool replaced by a runner that still runs the call's last check before it would start the process. */
async function realCall(adapter: Adapter<unknown>, args: string[], files?: { name: string; contentBase64: string }[], token = issueTestAccessToken(db, user), beforeStart = () => {}) {
  const started = vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { beforeStart(); a[9]?.(); return nativeResult })
  try {
    const result = await runTool(db, audit, runner, token, { args, ...(files ? { files } : {}) }, adapter, resolver, { requestId: `unrestricted-${requests++}`, clientAddress: '192.0.2.1', protectedResults: new ProtectedResults() })
    return started.mock.calls.length === 1 && result.exitCode === 0 ? 'allowed' : `not run: exit ${result.exitCode}`
  } catch (e) { return `denied:${(e as { code?: string }).code}` } finally { started.mockRestore() }
}

describe('UniFi', () => {
  const credential = { origin: 'https://unifi.example.test', apiKey: 'CANARY-unifi-key' }
  const input = [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({ count: 1, timeLimitMinutes: 60 })).toString('base64') }]
  const adapter = () => createUnifiAdapter(source, join(directory, 'writes.log'))
  const write = ['device', 'remove', '--site', '22222222-2222-4222-8222-222222222222', '--device-id', '11111111-1111-4111-8111-111111111111', '--execute', '--confirm', 'a'.repeat(64), '--request-id', '00000000-0000-4000-8000-000000000001']
  const createVouchers = ['hotspot', 'voucher', 'create', '--site', '22222222-2222-4222-8222-222222222222', '--body-file', 'input.json', '--execute', '--confirm', 'a'.repeat(64), '--request-id', '00000000-0000-4000-8000-000000000002']

  test('a read and a write run with the settings of the call, up to the last check before the process starts', async () => {
    configure('unifi-axi', credential, {})
    expect(await realCall(adapter(), ['info'])).toBe('allowed')
    expect(await realCall(adapter(), write)).toBe('allowed')
  })

  test('turning "Restrict commands" on after the call was prepared stops it before the process starts', async () => {
    configure('ha-axi', { origin: 'https://ha.example.test', token: 'CANARY-ha-token' }, {})
    const haWrite = ['automations', 'delete', 'auto_1', '--execute', '--confirm', 'a'.repeat(64), '--request-id', '00000000-0000-4000-8000-000000000001']
    expect(await realCall(createHaAdapter(source, join(directory, 'ha-writes.log')), haWrite, undefined, undefined, () => restrict('ha-axi', true))).toBe('denied:FLAG_BLOCKED')
  })

  test('a Read only role still gets no write, and a protected command keeps the stored settings', async () => {
    configure('unifi-axi', credential, {}, 'read')
    expect(await realCall(adapter(), write)).toBe('denied:READ_ONLY_ACCESS')
    replaceRoleAccess(db, 'call-role', { tools: { 'unifi-axi': { laterLevel: 'none', rawApi: false, instances: { [instanceId('unifi-axi')]: 'write' } } }, sshHosts: {} }, null, 1000)
    const off = await realCall(adapter(), createVouchers, input)
    restrict('unifi-axi', true)
    expect(off).toMatch(/^denied:/)
    expect(off).toBe(await realCall(adapter(), createVouchers, input))
  })
})

describe('Proxmox streams', () => {
  const prefix = '/v1/tools/proxmox-axi/streams'
  let app: ReturnType<typeof createApp> | undefined
  afterEach(async () => { await app?.close(); app = undefined })
  const open = async (settings: Record<string, unknown>, args: string[], payload: Record<string, unknown> = {}) => {
    configure('proxmox-axi', { origin: 'https://127.0.0.1:1', auth: 'api-token', tokenId: 'synthetic@pve!stream', token: 'CANARY-proxmox-token' }, settings)
    app = createApp({ db, audit, runner, resolver, credentialStore: store, environment: {}, adapters: [createProxmoxAdapter(source, join(directory, 'writes.log'))] }); await app.ready()
    const r = await app.inject({ method: 'POST', url: prefix, headers: { authorization: `Bearer ${issueTestAccessToken(db, user)}` }, payload: { args, ...payload } })
    return r.statusCode === 200 ? 'opened' : `${r.statusCode} ${r.json().error.code}`
  }

  test('a transfer write opens with the settings of the call', async () => {
    const upload = ['transfer', 'create', '/nodes/{node}/storage/{storage}/upload', '--api-node', 'synthetic', '--api-storage', 'local', '--api-content', 'iso', '--api-filename', 'synthetic.iso', '--confirm', confirmation]
    expect(await open({}, upload, { source: { bytes: 4, sha256: createHash('sha256').update('data').digest('hex') } })).toBe('opened')
  })
  // Every duplex write opens a shell or a tunnel, so it is a protected command and keeps the stored settings.
  test('a duplex write keeps the stored settings', async () => {
    const duplex = ['duplex', 'create', '/nodes/{node}/termproxy', '--api-node', 'synthetic', '--confirm', confirmation]
    expect(await open({}, duplex)).toBe('400 FLAG_BLOCKED')
    await app?.close()
    expect(await open({ hostWrites: { allowWrites: true, operations: ['OP-POST-04add518d5'] } }, duplex)).toBe('opened')
  })
})

describe('Shodan', () => {
  const owner = { user, family: 'family-call' }
  const credential = () => ({ id: instanceId('shodan-axi'), tool: 'shodan-axi' as const, revision: store.findCredential('shodan-axi')!.revision })
  const sessions = { perUser: 1, perCredential: 1, total: 1, sessionEvents: 10, totalEvents: 10, sessionBytes: 4096, totalBytes: 4096, retentionSeconds: 60, leaseSeconds: 30 }
  const scans = { maxScanCredits: 10, maxRequests: 10 }
  const answers = () => ({ listed: effectiveAccess(db, user, 'shodan-axi', instanceId('shodan-axi'))!.shodanOperations, stream: denial(() => shodanBinding(db, owner, credential(), 'OP-046')), scan: denial(() => shodanScanBinding(db, owner, credential(), ['OP-009'])) })

  test.each([
    ['without its stream and scan settings, nothing is listed and every binding refuses', {}, { streams: [], scans: [] }, 'denied:FLAG_BLOCKED'],
    ['with its stream and scan settings, the operations are listed and the bindings allow them', { sessions, scans }, { streams: expect.arrayContaining(['OP-046']), scans: expect.arrayContaining(['OP-009']) }, 'allowed'],
  ])('%s', async (_name, settings, listed, outcome) => {
    configure('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.example.test', apiKey: 'CANARY-shodan-key' }, settings)
    const a = answers()
    expect(a.listed).toMatchObject({ ...listed, writes: [], exports: [] })
    expect([await a.stream, await a.scan]).toEqual([outcome, outcome])
  })
})

test('a delegated call is checked with the settings of the whole call, so a nested protected command keeps the stored settings for all of it', async () => {
  const execute = ['create', '/nodes/{node}/execute', '--api-node', 'n1', '--api-commands', JSON.stringify([{ path: 'qemu/100/status/start', method: 'POST' }, { path: 'qemu/100/vncproxy', method: 'POST' }]), '--preview']
  configure('proxmox-axi', { origin: 'https://127.0.0.1:1', auth: 'api-token', tokenId: 'synthetic@pve!stream', token: 'CANARY-proxmox-token' }, { hostWrites: { allowWrites: true, operations: ['OP-POST-7b3d9d8def', 'OP-POST-f879c7c9f8'] } })
  const adapter = createProxmoxAdapter(source, join(directory, 'writes.log')), delegation = { scopeJson: JSON.stringify({ tools: [{ tool: 'proxmox-axi' }] }), readOnly: false }
  const delegated = () => denial(() => authorizeDelegatedCall(db, user, delegation, adapter, execute, undefined, undefined, instanceId('proxmox-axi')))
  expect(await delegated()).toBe('denied:FLAG_BLOCKED')
  expect(await realCall(adapter, execute)).toBe('denied:FLAG_BLOCKED')
  // Without the nested protected command the vendor decides, so the same stored settings no longer refuse it.
  const started = [...execute]; started[5] = JSON.stringify([{ path: 'qemu/100/status/start', method: 'POST' }])
  expect(await denial(() => authorizeDelegatedCall(db, user, delegation, adapter, started, undefined, undefined, instanceId('proxmox-axi')))).toBe('allowed')
})

test('reading an unrestricted tool\'s settings outside a call fails closed, and a restricted tool reads its stored settings as before', async () => {
  configure('proxmox-axi', { origin: 'https://pve.example.test:8006', auth: 'api-token', tokenId: 'reader@pve!artium', token: 'CANARY-proxmox-token' }, { hostWrites: { allowWrites: false, operations: [] } })
  expect(await denial(() => callToolSettings(db, 'proxmox-axi'))).toBe('denied:INTERNAL_ERROR')
  restrict('proxmox-axi', true)
  expect(callToolSettings(db, 'proxmox-axi')).toEqual({ hostWrites: { allowWrites: false, operations: [] } })
})

describe('hashes of a restricted tool use the stored text, as before', () => {
  const unusual = '{ "allowWrites" :true ,  "allowDeletes": true }'
  test('SSH', () => {
    db.prepare("UPDATE tools SET enabled = 1, restrict_commands = 1, native_settings = ? WHERE name = 'ssh-axi'").run(unusual)
    const hosts = new SshHosts(db, provider)
    db.prepare("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('h1', '192.0.2.20', 22, '[]', '[\"192.0.2.20\"]', 1, 0)").run()
    hosts.replaceCredential('h1-ordinary', { password: 'CANARY-h1' }, 0, user)
    db.prepare("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('h1', 'ordinary', 'h1-ordinary', 0)").run()
    replaceRoleAccess(db, 'call-role', { tools: {}, sshHosts: { h1: { sudo: false } } }, null, 1000)
    const binding = sshBinding(db, hosts, { user, family: 'family-call' }, 'h1', false), revision = db.prepare("SELECT revision FROM tools WHERE name = 'ssh-axi'").pluck().get()
    expect(binding.tool).toEqual({ revision, native_settings: unusual })
    expect(binding.hash).toBe(createHash('sha256').update(JSON.stringify({ selected: binding.selected, tool: { revision, native_settings: unusual } })).digest('hex'))
  })

  test('AWX: a dry run stays matched only while the stored text is the same', async () => {
    configure('awx-axi', { origin: 'https://awx.example.test', token: 'CANARY-awx-token' }, {}); restrict('awx-axi', true)
    const adapter = createAwxAdapter(source), token = issueTestAccessToken(db, user), del = (flag: string) => realCall(adapter, ['template', 'delete', '1', flag], undefined, token)
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'awx-axi'").run(unusual)
    expect(await del('--dry-run')).toBe('allowed')
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'awx-axi'").run(JSON.stringify(JSON.parse(unusual)))
    expect(await del('--confirm')).toBe('denied:FLAG_BLOCKED')
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'awx-axi'").run(unusual)
    expect(await del('--dry-run')).toBe('allowed')
    expect(await del('--confirm')).toBe('allowed')
  })
})

describe('Vectra', () => {
  const credential = { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example.test', auth: 'token', token: 'CANARY-vectra-token' }
  const adapter = () => createVectraAdapter(source, join(directory, 'writes.log'))
  const role = (level: InstanceLevel, rawApi: boolean) => replaceRoleAccess(db, 'call-role', { tools: { 'vectra-axi': { laterLevel: 'none', rawApi, instances: { [instanceId('vectra-axi')]: level } } }, sshHosts: {} }, null, 1000)
  const post = (path: string) => ['api', 'post', path, '--body', '{}']
  const check = async (args: string[]) => (await checkAccess({ db, adapters: [adapter()], resolver, environment: {} }, { userId: user, tool: 'vectra-axi', target: instanceId('vectra-axi'), call: { args } })).result
  beforeEach(() => {
    configure('vectra-axi', credential, {})
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'vectra-axi'").run(JSON.stringify({ get: [], write: ['POST api/v2.5/detections'] }))
    role('write', true)
  })

  test('a relative Raw API write reads its path prefix with the settings of the call', async () => {
    expect(await realCall(adapter(), post('detections'))).toBe('allowed')
    restrict('vectra-axi', true)
    expect(await realCall(adapter(), post('detections'))).toBe('allowed')
  })

  test('the admin access check answers a relative and an absolute path, and the role, the Raw API checkbox and the routes still decide', async () => {
    expect((await check(post('detections'))).answer).toBe('depends-on-the-request')
    expect(await realCall(adapter(), post('/api/v2.5/detections'))).toBe('allowed')
    expect((await check(post('/api/v2.5/detections'))).answer).toBe('depends-on-the-request')
    const unlisted = await realCall(adapter(), post('accounts'))
    expect(unlisted).toMatch(/^denied:/)
    expect(await check(post('accounts'))).toMatchObject({ answer: 'denied', reason: { code: unlisted.slice('denied:'.length) } })
    role('read', true)
    const readOnly = await realCall(adapter(), post('detections'))
    expect(readOnly).toMatch(/^denied:/)
    expect(await check(post('detections'))).toMatchObject({ answer: 'denied', reason: { code: readOnly.slice('denied:'.length) } })
    role('write', false)
    const noRawApi = await realCall(adapter(), post('detections'))
    expect(noRawApi).toMatch(/^denied:/)
    expect(await check(post('detections'))).toMatchObject({ answer: 'denied', reason: { code: noRawApi.slice('denied:'.length) } })
  })
})
