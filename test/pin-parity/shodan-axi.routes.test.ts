import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { createShodanAdapter } from '../../src/server/adapters/shodan.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { toolPaths } from '../../src/server/config.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { shodanWriteOutcome } from '../../src/shared/shodan-write.js'
import { createTestCertificates } from '../fake-service/certificates.js'
import { shodanWrites } from '../fake-service/shodan-writes.mjs'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'
import { restrictEveryTool } from '../fixtures/tool-settings.js'
import type { Access, Handover, Observation, VendorRequest } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields, type Chunk } from './hidden-fields.js'
import { apiKey, banner, failures, hidesEncodedKey, readAnswer, vendorText, wholeKeyText } from './shodan-vendor.js'

// Writes, exports, scans and streams start the tool from their own routes instead of runTool, so this test drives those routes with the real executable and stream worker.
// Record it like the other parity tests, with ARTIUM_PARITY_RECORD_PACKAGE set to the installed package of the earlier pin.

const user = 'synthetic-development-user', prefix = '/v1/tools/shodan-axi'
type Failure = { status: number, shape: string } | 'dropped' | 'unreachable' | 'unstarted'
type Json = Record<string, unknown>
type Step = { route: 'writes' | 'exports' | 'scan-collections' | 'sessions', input: Json, replay?: boolean, changed?: Json, failRead?: { status: number, shape: string }, failWrite?: { at: number, how: Failure }, alerts?: number, events?: string[], streamStatus?: number, says?: string }
type Answered = { step: string, status: number, body: unknown }
type Outcome = { answers: Answered[], requests: VendorRequest[], handed: Handover[], processes: number }
type RouteCase = { name: string, access: Access, steps: Step[] }

// Per harness, by its directory, what every tool process it starts gets in addition.
const children = vi.hoisted(() => new Map<string, { preload: string[], environment: Record<string, string>, started: number }>())
vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) => {
    if (!/\/shodan-(axi|stream-worker)\.js$/.test(args[0] ?? '')) return original.spawn(command, args, options)
    const child = [...children].find(([directory]) => options.env!.XDG_CONFIG_HOME!.startsWith(directory))![1]; child.started++
    return original.spawn(command, [...child.preload, ...args], { ...options, env: { ...options.env, ...child.environment, ARTIUM_PARITY_CONFIG: join(options.env!.XDG_CONFIG_HOME!, 'shodan-axi/config.json') } })
  } }
})

const fail = (res: ServerResponse, { status, shape }: { status: number, shape: string }) => { res.writeHead(status, status === 429 ? { 'retry-after': '7' } : {}); res.end(failures[shape]) }

const installed = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi'), previous = toolPaths['shodan-axi']
const recording = process.env.ARTIUM_PARITY_RECORD_PACKAGE !== undefined, version = (JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')) as { version: string }).version
const recordedPath = join(process.cwd(), 'test/pin-parity/shodan-axi.routes.recorded.json')

/** One Artium server with its own Shodan fake. Several run side by side to keep this test short. */
async function routesHarness() {
  const world: { step?: Step, writes: number, serve: ReturnType<typeof shodanWrites>, chunk?: Chunk, stream?: ServerResponse } = { writes: 0, serve: shodanWrites(() => {}, () => {}) }
  const requests: VendorRequest[] = []
  const sendEvents = () => { world.stream?.end((world.step!.events ?? []).map(e => e + '\n').join('')); world.stream = undefined }

  const vendor = (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url!, 'https://vendor.invalid'), [, host] = url.pathname.split('/'), path = url.pathname.slice(host!.length + 1), chunks: Buffer[] = []
    const request = { method: req.method!, path: req.url!, body: '' }; requests.push(request)
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => { request.body = Buffer.concat(chunks).toString() })
    res.setHeader('content-type', 'application/json; charset=utf-8')
    const step = world.step!
    if (host === 'stream.shodan.io') {
      if (step.streamStatus) { res.writeHead(step.streamStatus); res.end(failures.json); return }
      res.flushHeaders(); world.stream = res; if (step.route === 'sessions') sendEvents(); return
    }
    if (req.method !== 'GET') {
      const planned = step.failWrite
      if (planned && ++world.writes === planned.at) { if (planned.how === 'dropped') req.on('end', () => req.socket.destroy()); else req.on('end', () => fail(res, planned.how as Exclude<Failure, string>)); return }
      if (path === '/shodan/scan') { req.on('end', () => { res.end(JSON.stringify({ id: 'scan-a', count: 1, credits_left: 9, note: vendorText() })); sendEvents() }); return }
    } else if (step.failRead) { fail(res, step.failRead); return }
    const known = path === '/shodan/alert/info' || path.startsWith('/notifier') || path === '/org' ? undefined : readAnswer(url, world.chunk, step.says)
    if (known) { res.end(known.body); return }
    if (url.searchParams.get('key') === apiKey) url.searchParams.set('key', 'CANARY-shodan-key')
    url.pathname = path
    if (!world.serve(req, res, url)) { res.statusCode = 404; res.end('{}') }
  }
  const directory = mkdtempSync(join(tmpdir(), 'artium-pin-parity-routes-')), handover = join(directory, 'handover.jsonl')
  createTestCertificates(directory, ['localhost'])
  const server = createServer({ key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) }, vendor)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const child = { started: 0, preload: ['--import', join(process.cwd(), 'test/pin-parity/handover.mjs'), '--import', join(process.cwd(), 'test/fake-service/shodan-transport.mjs')],
    environment: { ARTIUM_TEST_SHODAN_ORIGIN: `https://localhost:${(server.address() as AddressInfo).port}`, ARTIUM_PARITY_HANDOVER: handover, ARTIUM_PARITY_PREFIX: 'SHODAN_AXI_', ARTIUM_PARITY_CONFIG_ENVIRONMENT: 'ARTIUM_PARITY_CONFIG' } as Record<string, string> }
  children.set(directory, child)
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(directory, 'artium.db'), provider), store = createCredentialStore(db, provider)
  // The recording was made with the stored Safety limits applying.
  restrictEveryTool(db)
  await seedToolUser(db)
  const base = { auth: 'api-key', origin: 'https://api.shodan.io', apiKey }
  store.replaceCredential('shodan-axi', base, 0, user, Date.now())
  const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
  const app = createApp({ db, runner, audit: new Audit(db, Date.now, () => {}), credentialStore: store, environment: {}, resolver: new SharedIdentityResolver(store, db), adapters: [createShodanAdapter(new EmbeddedSecretSource(store))] })
  const headers = { authorization: `Bearer ${issueTestAccessToken(db, user)}` }
  const stable = (text: string) => text.replaceAll(directory, '<dir>').replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g, '<uuid>').replace(/\b[0-9a-f]{64}\b/g, '<hex>').replace(/"(expiresAt|retainedUntil)":\d+/g, '"$1":0').replace(/"continuation":"[\w-]+"/g, '"continuation":""').replace(/"bytes":\d+,"sha256"/g, '"bytes":0,"sha256"')
  let stored = JSON.stringify(base)
  const configure = (access: Access) => {
    const credential = JSON.stringify({ ...base, ...access.credential })
    if (credential !== stored) { store.replaceCredential('shodan-axi', JSON.parse(credential) as Json, (db.prepare("SELECT revision FROM credentials WHERE tool = 'shodan-axi'").get() as { revision: number }).revision, user, Date.now()); stored = credential }
    db.prepare("UPDATE tools SET enabled = 1, native_settings = ? WHERE name = 'shodan-axi'").run(JSON.stringify(access.settings))
    db.prepare("UPDATE role_instance_levels SET level = ? WHERE tool = 'shodan-axi'").run(access.roleWrites === false ? 'read' : 'write')
    db.prepare("UPDATE credentials SET read_only = ? WHERE tool = 'shodan-axi'").run(access.readOnlyCredential ? 1 : 0)
  }
  const step = async (s: Step, chunk?: Chunk): Promise<Outcome> => {
    Object.assign(world, { step: s, chunk, writes: 0, stream: undefined, serve: shodanWrites(() => {}, () => {}) })
    if (s.alerts !== undefined) world.serve = manyAlerts(s.alerts)
    child.environment.ARTIUM_TEST_SHODAN_WRITES = typeof s.failWrite?.how === 'string' ? s.failWrite.how : ''
    requests.length = 0; child.started = 0; rmSync(handover, { force: true })
    const answers: Answered[] = []
    const call = async (name: string, method: 'GET' | 'POST', path: string, payload?: Json) => {
      const response = await app.inject({ method, url: `${prefix}/${s.route}${path}`, headers, ...payload ? { payload } : {} })
      if (name === 'retrieve') expect(response.rawPayload.length).toBe(Number(response.headers['content-length']))
      const body = response.headers['content-type'] === 'application/gzip' ? gunzipSync(response.rawPayload).toString() : JSON.parse(response.body) as Json
      answers.push({ step: name, status: response.statusCode, body: typeof body === 'string' ? body : JSON.parse(stable(response.body)) as unknown })
      return body as Json
    }
    const preview = await call('preview', 'POST', '/preview', s.input), confirmed = { ...s.input, ...s.changed, confirm: preview.confirm }
    if (preview.confirm) {
      const started = await call(s.route === 'writes' ? 'execute' : 'start', 'POST', s.route === 'writes' ? '/execute' : '/start', confirmed)
      if (s.replay) await call('replay', 'POST', s.route === 'writes' ? '/execute' : '/start', confirmed)
      if (started.id && s.route !== 'writes') {
        const id = String(started.id), ended = await call('end', 'GET', `/${id}?waitMs=30000`)
        if (s.route === 'sessions') await call('read', 'POST', `/${id}/read`, { limit: 1000 })
        if (s.route === 'exports' && ended.state !== 'failed') await call('retrieve', 'POST', `/${id}/retrieve`)
      }
    }
    const lines = existsSync(handover) ? readFileSync(handover, 'utf8').trim().split('\n').map(stable) : []
    return { answers, requests: ordered(requests), handed: [...new Set(lines)].map(line => JSON.parse(line) as Handover), processes: child.started }
  }
  return { configure, step, async close() { await app.close(); children.delete(directory); db.close(); await new Promise(resolve => { server.close(resolve); server.closeAllConnections() }); rmSync(directory, { recursive: true, force: true }) } }
}

/** Reads the tool sends at the same time arrive in any order, so neighbouring reads are sorted. */
function ordered(sent: VendorRequest[]): VendorRequest[] {
  const groups: VendorRequest[][] = []
  for (const r of sent) if (r.method === 'GET' && groups.at(-1)?.[0]?.method === 'GET') groups.at(-1)!.push(r); else groups.push([r])
  const sorted = groups.flatMap(g => [...g].sort((a, b) => a.path.localeCompare(b.path)).map(r => ({ ...r })))
  // The recording keeps a digest of very long lists of requests.
  return sorted.length > 100 ? [{ method: `${sorted.length} requests`, path: createHash('sha256').update(JSON.stringify(sorted)).digest('hex'), body: '' }] : sorted
}
/** A vendor account with exactly this many alerts. */
function manyAlerts(count: number): ReturnType<typeof shodanWrites> {
  const alerts = new Map(Array.from({ length: count }, (_, i) => [`alert-${i}`, { id: `alert-${i}`, name: 'Synthetic', filters: { ip: [`192.0.2.${i % 256}`] }, triggers: {}, expiration: null }]))
  return (req, res, url) => {
    const id = /^\/shodan\/alert\/([^/]+?)(\/info)?$/.exec(url.pathname)?.[1] ?? ''
    if (url.pathname === '/shodan/alert/info') res.end(JSON.stringify([...alerts.values()]))
    else if (req.method === 'DELETE' && alerts.delete(id)) req.on('end', () => res.end('{"success":true}'))
    else { res.statusCode = alerts.has(id) ? 200 : 404; res.end(JSON.stringify(alerts.get(id) ?? {})) }
    return true
  }
}

const writeOperations = ['OP-013', 'OP-015', 'OP-016', 'OP-019', 'OP-020', 'OP-021', 'OP-022', 'OP-023', 'OP-024', 'OP-027', 'OP-028', 'OP-030', 'OP-037', 'OP-038', 'OP-040', 'OP-070']
const settings = {
  writes: { maxQueryCredits: 1000, maxRequests: 1000 }, scans: { maxScanCredits: 1000000, maxRequests: 10 },
  exports: { maxQueryCredits: 10, maxRequests: 50, maxRecords: 1000, maxBytes: 1048576, retentionSeconds: 600 },
  sessions: { perUser: 10, perCredential: 10, total: 10, sessionEvents: 1000, totalEvents: 1000000, sessionBytes: 1048576, totalBytes: 1073741824, retentionSeconds: 60, leaseSeconds: 60 },
  allowedOperations: { streams: ['OP-046', 'OP-067'], scans: ['OP-009'], writes: writeOperations, exports: ['CLI-005', 'CLI-020'] },
}
const open: Access = { settings }
const write = (command: string, args: string[] = [], more: Json = {}, step: Partial<Step> = {}): Step => ({ route: 'writes', input: { command, arguments: args, queryCreditBudget: 20, maxRequests: 100, ...more }, ...step })
const addresses = (count: number) => Array.from({ length: count }, (_, i) => `10.0.${Math.floor(i / 250)}.${i % 250}`).join(',')
// Artium accepts at most 4096 characters per argument, which is the only limit on the targets of one write.
const most = (list: (count: number) => string) => { let n = 1; while (list(n + 1).length <= 4096) n++; return n }
const cves = (count: number) => Array.from({ length: count }, (_, i) => `CVE-2024-${10000 + i}`).join(','), mostAddresses = most(addresses), mostCves = most(cves)
const imported = (count: number, extra: Json = {}) => Buffer.from(JSON.stringify(Array.from({ length: count }, (_, i) => ({ name: `imported ${i}`, filters: { ip: [`192.0.2.${i}`] }, ...extra })))).toString('base64')
const importFull = { triggers: { new_service: { ignore: ['192.0.2.1:443', { ip: '192.0.2.2', port: 80 }] } }, notifiers: [{ id: 'default' }, { id: 'imported-notifier', provider: 'slack', description: 'Synthetic', args: { token: 'SENTTOKEN' } }] }
const importWrite = (body: string, more: Json = {}, step: Partial<Step> = {}) => write('alert import', [], { importBody: body, allowOperations: ['OP-013', 'OP-019', 'OP-021', 'OP-023', 'OP-027'], ...more }, step)
const notifierBody = { provider: 'slack', description: 'Synthetic', args: { token: 'SENTTOKEN', count: 5, enabled: true } }
const create = (step: Partial<Step> = {}, more: Json = {}) => write('alert create', ['synthetic', '192.0.2.0/24'], more, step)
const everyWrite: Step[] = [
  create({ replay: true }), write('alert update', ['synthetic-alert', '192.0.2.0/25,2001:db8::/32']), write('alert remove', ['synthetic-alert']), write('alert enable', ['synthetic-alert', 'malware']), write('alert disable', ['synthetic-alert', 'new_service']),
  write('alert ignore', ['synthetic-alert', 'new_service', '192.0.2.9:443']), write('alert ignore', ['synthetic-alert', 'vulnerable', '192.0.2.9:443'], { vulns: 'CVE-2024-1234,CVE-2024-5678' }), write('alert unignore', ['synthetic-alert', 'new_service', '192.0.2.1:443']),
  write('alert notifier add', ['synthetic-alert', 'other-notifier']), write('alert notifier remove', ['synthetic-alert', 'synthetic-notifier']), write('notifier create', [], { body: notifierBody }), write('notifier update', ['synthetic-notifier'], { body: { args: { url: 'https://hooks.example.test/SENTTOKEN' } } }),
  write('notifier remove', ['synthetic-notifier']), write('org add', ['new@example.test']), write('org add', ['new@example.test'], { silent: true }), write('org remove', ['reader@example.test']), write('alert clear'), write('alert domain', ['example.test']), write('alert domain', ['example.test'], { triggers: 'malware,iot' }), importWrite(imported(2, importFull)),
]
const scan = (more: Json = {}, step: Partial<Step> = {}): Step => ({ route: 'scan-collections', input: { scope: { kind: 'targets', targets: '192.0.2.0/30', force: false }, waitSeconds: 0, limit: 10, maxBytes: 65536, idleTimeout: 20000, scanCreditBudget: 4, maxRequests: 1, acceptUnknownCost: true, ...more }, ...step })
const scope = (targets: string, force = false) => ({ scope: { kind: 'targets', targets, force } })
const download = (more: Json = {}, step: Partial<Step> = {}): Step => ({ route: 'exports', input: { command: 'download', query: 'port:443', limit: 3, maxBytes: 1048576, queryCreditBudget: 1, maxRequests: 10, ...more }, ...step })
const events = [JSON.stringify(banner('192.0.2.1', vendorText(), { api_key: 'VENDORISSUED', next_token: 'VENDORISSUED', org: 'shown org' })), '{"event":"debug","discarded":3}', JSON.stringify(banner('192.0.2.2', `shown ${'x'.repeat(484)}${apiKey}`)), JSON.stringify(banner('192.0.2.2', 'shown again')), JSON.stringify(banner('198.51.100.1', 'shown elsewhere'))]
const session = (operation: string, more: Json = {}, step: Partial<Step> = {}): Step => ({ route: 'sessions', input: { operation, selector: {}, bounds: { limit: 1000, maxBytes: 1048576, timeout: 60000, idleTimeout: 30000 }, limits: {}, acceptUnknownCost: true, ...more }, events, ...step })
const one = [create(), scan(), download(), session('OP-046')]
const shapes = Object.keys(failures)
const cases: RouteCase[] = [
  { name: 'every write', access: open, steps: everyWrite },
  { name: 'writes with a changed or refused request', access: open, steps: [create({ changed: { arguments: ['synthetic', '0.0.0.0/0'] } }), create({}, { queryCreditBudget: 1001 }), create({}, { maxRequests: 1 }), create({}, { maxRequests: 3, queryCreditBudget: 1 }), write('alert create', ['synthetic', 'example.test']), write('alert create', ['--execute', '192.0.2.1']),
    write('alert remove', ['../x']), write('alert remove', ['a%2f..']), write('scan submit', ['192.0.2.1']), write('scan internet', ['443', 'https']), write('alert import', [], { importBody: imported(1) }), write('notifier create', [], { body: { args: { a: 'b' } } }), write('org add', ['x']), create({}, { expires: 3600 }), create({}, { triggers: 'malware' })] },
  { name: 'targets of an alert', access: open, steps: ['alert create', 'alert update'].flatMap(c => [1, 20, 21, mostAddresses, mostAddresses + 1].map(n => write(c, [c === 'alert create' ? 'synthetic' : 'synthetic-alert', addresses(n)]))) },
  { name: 'alerts of a clear', access: open, steps: [write('alert clear', [], {}, { alerts: 0 }), write('alert clear', [], {}, { alerts: 1 }), write('alert clear', [], { queryCreditBudget: 5, maxRequests: 15 }, { alerts: 5 }), write('alert clear', [], { queryCreditBudget: 5, maxRequests: 15 }, { alerts: 6 }), write('alert clear', [], { queryCreditBudget: 5, maxRequests: 100 }, { alerts: 6 }),
    write('alert clear', [], { queryCreditBudget: 21, maxRequests: 63 }, { alerts: 21 }), ...[333, 334].map(alerts => write('alert clear', [], { queryCreditBudget: 1000, maxRequests: 1000 }, { alerts })), write('alert clear', [], { queryCreditBudget: 1000, maxRequests: 1000 }, { alerts: 1001 })] },
  { name: 'alerts of an import', access: open, steps: [importWrite(imported(1)), importWrite(imported(21), { queryCreditBudget: 21 }), importWrite(imported(21), { queryCreditBudget: 20 }), importWrite(imported(100), { queryCreditBudget: 1000, maxRequests: 1000 }), importWrite(imported(101), { queryCreditBudget: 1000, maxRequests: 1000 }), importWrite(imported(1, importFull), { allowOperations: ['OP-013'] }), importWrite(Buffer.from('{"name":').toString('base64'))] },
  { name: 'triggers and CVEs of one write', access: open, steps: [write('alert domain', ['example.test'], { triggers: 'malware', queryCreditBudget: 4 }), write('alert domain', ['example.test'], { triggers: 'malware', queryCreditBudget: 3 }), write('alert domain', ['example.test'], { triggers: Array.from({ length: 21 }, (_, i) => `trigger-${i}`).join(','), queryCreditBudget: 24 }),
    ...[1, 20, 21, mostCves, mostCves + 1].map(n => write('alert ignore', ['synthetic-alert', 'vulnerable', '192.0.2.9:443'], { vulns: cves(n) }))] },
  { name: 'scan submissions', access: open, steps: [scan(), scan({ scanCreditBudget: 3 }), scan(scope('192.0.2.1', true)), scan({ ...scope(addresses(21)), scanCreditBudget: 21 }), scan({ ...scope(addresses(21)), scanCreditBudget: 20 }), ...[mostAddresses, mostAddresses + 1].map(n => scan({ ...scope(addresses(n)), scanCreditBudget: 1000 })), scan({ ...scope('10.0.0.0/8'), scanCreditBudget: 1000000 }), scan({ ...scope('0.0.0.0/0'), scanCreditBudget: 1000000 }), scan(scope('example.test')),
    scan({ maxRequests: 11 }), scan({}, { failWrite: { at: 1, how: { status: 403, shape: 'json' } } }), scan({}, { failWrite: { at: 1, how: 'dropped' } }), scan({}, { failWrite: { at: 1, how: 'unreachable' } }), scan({}, { failWrite: { at: 1, how: 'unstarted' } }), scan({ waitSeconds: 30 }, { events }), scan({ waitSeconds: 30, acceptUnknownCost: false }, { events })] },
  { name: 'exports', access: open, steps: [download(), download({ limit: 2, fields: ['ip_str', 'data', 'missing.x'] }), download({ limit: 250, queryCreditBudget: 3 }), download({ limit: 250, queryCreditBudget: 2 }), download({ limit: 250, queryCreditBudget: 3, maxRequests: 4 }), download({ queryCreditBudget: 11 }), download({ limit: 1001, queryCreditBudget: 10 }),
    download({ query: ' ' }), { ...download(), input: { command: 'alert download', limit: 3, maxBytes: 1048576, queryCreditBudget: 1, maxRequests: 10 } }, { ...download(), input: { command: 'alert download', alertId: 'missing', limit: 3, maxBytes: 1048576, queryCreditBudget: 1, maxRequests: 10 } }, ...[401, 403, 429, 503].map(status => download({}, { failRead: { status, shape: 'json' } })),
    // Last, because a failed export keeps one of the two places a person has.
    download({ maxBytes: 200 })] },
  { name: 'streams', access: open, steps: [session('OP-046'), session('OP-067'), session('OP-047', { selector: { flag: '--asn', value: 'AS64496' } }), session('OP-046', { bounds: { limit: 2, maxBytes: 1048576, timeout: 60000, idleTimeout: 30000 } }), session('OP-046', { selector: { flag: '--execute', value: 'x' } }), session('OP-046', {}, { streamStatus: 401 }), session('OP-046', {}, { streamStatus: 429 }),
    session('OP-046', {}, { events: ['not JSON'] }), session('OP-046', {}, { events: ['{"error":"shown text"}'] })] },
  { name: 'credential without settings', access: { settings: {} }, steps: one },
  { name: 'policies in the settings', access: open, steps: one },
  { name: 'policies without grants', access: open, steps: one },
  { name: 'policies without allowed operations', access: { settings: { ...settings, allowedOperations: { streams: [], scans: [], writes: [], exports: [] } } }, steps: one },
  { name: 'some allowed operations', access: { settings: { ...settings, allowedOperations: { writes: ['OP-013'] } } }, steps: [...one, write('alert remove', ['synthetic-alert'])] },
  { name: 'role without writes', access: { ...open, roleWrites: false }, steps: one },
  { name: 'read-only credential', access: { ...open, readOnlyCredential: true }, steps: one },
  ...[400, 401, 403, 404, 409, 422, 429, 500, 503].flatMap(status => (status === 401 || status === 403 || status === 503 ? shapes : ['json']).map((shape): RouteCase => ({ name: `first write answered ${status} as ${shape}`, access: open, steps: [create({ failWrite: { at: 1, how: { status, shape } } })] }))),
  { name: 'later write refused or lost', access: open, steps: [401, 403, 503].flatMap(status => [write('alert clear', [], {}, { alerts: 3, failWrite: { at: 2, how: { status, shape: 'json' } } }), importWrite(imported(2, importFull), {}, { failWrite: { at: 3, how: { status, shape: 'json' } } })]) },
  { name: 'write that sends secrets refused or lost', access: open, steps: [401, 422, 503].map(status => write('notifier create', [], { body: notifierBody }, { failWrite: { at: 1, how: { status, shape: 'json' } } })) },
  { name: 'write without an answer', access: open, steps: [create({ failWrite: { at: 1, how: 'dropped' } }), write('alert domain', ['example.test'], {}, { failWrite: { at: 2, how: 'dropped' } })] },
  { name: 'write that never left', access: open, steps: [create({ failWrite: { at: 1, how: 'unreachable' } }), write('alert clear', [], {}, { failWrite: { at: 1, how: 'unreachable' } })] },
  { name: 'write whose request never started', access: open, steps: [create({ failWrite: { at: 1, how: 'unstarted' } }), write('alert clear', [], {}, { alerts: 2, failWrite: { at: 1, how: 'unstarted' } })] },
  { name: 'whole key in base64', access: open, steps: [session('OP-046', {}, { events: [JSON.stringify(banner('192.0.2.1', wholeKeyText()))] }), session('OP-067', {}, { events: [JSON.stringify({ text: wholeKeyText() })] }),
    scan({ waitSeconds: 30 }, { events: [JSON.stringify(banner('192.0.2.1', wholeKeyText()))] }), download({ limit: 1 }, { says: wholeKeyText() })] },
  { name: 'preview whose read fails', access: open, steps: [401, 403, 500].map(status => create({ failRead: { status, shape: 'json' } })) },
]

const recordedCases = () => (JSON.parse(readFileSync(recordedPath, 'utf8')) as { cases: Record<string, Outcome[]> }).cases
const refused = (status: number, code: string, message: string, next: string): Outcome => ({ answers: [{ step: 'preview', status, body: { error: { code, source: 'artium-axi', message, next, requestId: '<uuid>' } } }], requests: [], handed: [], processes: 0 })
const readOnlyAccess = refused(403, 'READ_ONLY_ACCESS', 'Your role gives Read only on this instance.', 'Ask an administrator for Read/write on this instance through your role.')
const lockedInstance = refused(400, 'FLAG_BLOCKED', 'This instance is locked read only, so no change can be made on it.', 'Ask an administrator. A role change will not help.')
const outsideLimits = refused(400, 'FLAG_BLOCKED', "The tool's Safety limits do not allow this action.", 'Ask an administrator. The tool does not allow this action for anyone.')
/** Each place where the re-pinned answers may differ from the recorded ones. None changes a request to Shodan or what Artium hands the tool, except where the role model of #788 decides now. */
const expectedDifferences: Record<string, (recorded: Outcome[]) => Outcome[]> = {
  // Shodan's own JSON answer of 401 or 403 to the first write now says that nothing changed, where the outcome used to be unknown. The reason names only the HTTP status.
  'first write answered 401 as json': recorded => settled(recorded, 'REFUSED', { upstreamStatus: 401, reason: 'HTTP 401' }),
  'first write answered 403 as json': recorded => settled(recorded, 'REFUSED', { upstreamStatus: 403, reason: 'HTTP 403' }),
  'write that sends secrets refused or lost': ([first, ...rest]) => [...settled([first!], 'REFUSED', { upstreamStatus: 401, reason: 'HTTP 401' }), ...rest],
  // A write whose request could not even be created now says that nothing was sent. A refused or broken connection stays unknown.
  'write whose request never started': recorded => settled(recorded, 'NOT_SENT', { reason: 'Request could not be completed' }),
  // Artium used to end a stream whose event held the whole key in base64. The tool now hides the key first, so the stream and the scan collection reach their end and an export holds the marker.
  'whole key in base64': ([banners, events, scanned, exported]) => {
    const hidden = 'shown text [REDACTED] after', found = { ...banner('192.0.2.1', hidden) }, ended = (bytes: number) => ({ state: 'closed', summary: { stopReason: 'upstream-eof', count: 1, bytes, partialRecordCount: 0, debugDiscarded: 0 } })
    const changed = (o: Outcome, change: (body: Json, step: string) => unknown): Outcome => ({ ...o, answers: o.answers.map(a => ({ ...a, body: change(a.body as Json, a.step) })) })
    const streamed = (o: Outcome, value: Json, bytes: number) => changed(o, (body, step) => step === 'end' ? { ...body, ...ended(bytes) } : step === 'read' ? { ...body, state: 'closed', items: [{ sequence: 1, value }] } : body)
    return [streamed(banners!, found, 192), streamed(events!, { text: hidden }, 69),
      changed(scanned!, (body, step) => {
        if (step !== 'end') return body
        const { error: _, ...result } = body.result as Json
        return { ...body, state: 'completed', result: { ...result, status: 'completed', events: [found], stream: { ...result.stream as Json, ...ended(192) } } }
      }),
      changed(exported!, (body, step) => step === 'retrieve' ? String(body).replace(wholeKeyText(), hidden) : body)]
  },
  // #788 removed the grants per person, so a missing policy or an operation outside `allowedOperations` is now a limit of the tool and no longer a missing grant.
  streams: recorded => recorded.map((o, i) => i === 2 ? outsideLimits : o),
  'credential without settings': recorded => recorded.map(() => outsideLimits),
  // #788 removed the grants per person, so a role with Read/write decides alone and the calls run as with any other policies in the settings.
  'policies without grants': () => hidesEncodedKey(recordedCases()['policies in the settings']!, apiKey),
  // #788 made `allowedOperations` the only list that opens an operation. An empty or missing list used to leave the decision to the grants.
  'policies without allowed operations': recorded => recorded.map(() => outsideLimits),
  'some allowed operations': ([listed, ...others]) => [listed!, ...others.map(() => outsideLimits)],
  // #788 names the lock of the instance in the refusal. The code and the refusal are the same.
  'read-only credential': ([, , , stream]) => [...Array.from({ length: 3 }, () => lockedInstance), stream!],
  // The recording is from the old access model, where a role without writes still changed Shodan. In the role model Read refuses the write, the scan and the export before any request. A stream needs no Read/write.
  'role without writes': ([, , , stream]) => [...Array.from({ length: 3 }, () => readOnlyAccess), stream!],
}
function settled(recorded: Outcome[], status: 'REFUSED' | 'NOT_SENT', why: Json): Outcome[] {
  const [name, field] = status === 'REFUSED' ? ['refused', 'refused'] : ['not-sent', 'notSent']
  return recorded.map(o => ({ ...o, answers: o.answers.map(a => {
    if (a.step !== 'execute') return a
    const { uncertain, steps, ...body } = a.body as { uncertain: { operation: string, target: string }, steps: Json[] }, step = { operation: uncertain.operation, target: uncertain.target, status: name, changed: false, ...why }
    return { ...a, body: { ...body, status, [field!]: step, steps: [step, ...steps.slice(1)] } }
  }) }))
}

let harnesses: Awaited<ReturnType<typeof routesHarness>>[] = []
beforeAll(async () => { Object.assign(toolPaths, { 'shodan-axi': join(installed, 'bin/shodan-axi.js') }); harnesses = await Promise.all(Array.from({ length: 4 }, routesHarness)) }, 60_000)
afterAll(async () => { await Promise.all(harnesses.map(h => h.close())); Object.assign(toolPaths, { 'shodan-axi': previous }) })

test('re-pinned shodan-axi gives every write, scan, export and stream the access, requests and answers of the recorded earlier version', async () => {
  const observed: Record<string, Outcome[]> = Object.fromEntries(cases.map(c => [c.name, []])), waiting = [...cases]
  await Promise.all(harnesses.map(async harness => {
    for (let c = waiting.shift(); c; c = waiting.shift()) { harness.configure(c.access); for (const s of c.steps) observed[c.name]!.push(await harness.step(s)) }
  }))
  // Every executed write answers with an outcome the released client accepts.
  for (const [name, outcomes] of Object.entries(observed)) for (const o of outcomes) for (const a of o.answers)
    if (a.step === 'execute' && a.status === 200) expect(shodanWriteOutcome.safeParse(a.body).success, `${name}: ${JSON.stringify(a.body)}`).toBe(true)
  if (recording) { writeFileSync(recordedPath, JSON.stringify({ tool: 'shodan-axi', version, cases: observed }, null, 1) + '\n'); return }
  const earlier = JSON.parse(readFileSync(recordedPath, 'utf8')) as { version: string, cases: Record<string, Outcome[]> }
  expect(version).not.toBe(earlier.version)
  expect(observed).toEqual(Object.fromEntries(Object.keys(observed).map(name => [name, (expectedDifferences[name] ?? (r => r))(hidesEncodedKey(earlier.cases[name]!, apiKey))])))
}, 900_000)

test('re-pinned shodan-axi streams and exports no returned value the earlier version hid', async () => {
  const control = 'shown-control', chunks = hiddenFieldChunks('R', 1200).map(chunk => ({ ...chunk, body: { ...chunk.body, summary: `${control} ${String(chunk.body.summary)}` } }))
  const surfaces: Record<string, (chunk: Chunk) => Step> = {
    'banner stream': chunk => session('OP-046', {}, { events: [JSON.stringify(banner('192.0.2.1', String(chunk.body.summary), { ...chunk.body, org: control }))] }),
    'event stream': chunk => session('OP-067', {}, { events: [JSON.stringify(chunk.body)] }),
    'scan events': chunk => scan({ waitSeconds: 30, maxBytes: 1048576 }, { events: [JSON.stringify(banner('192.0.2.1', String(chunk.body.summary), chunk.body))] }),
    export: () => download({ limit: 1 }),
  }
  const observed: Record<string, Observation[]> = Object.fromEntries(await Promise.all(Object.entries(surfaces).map(async ([surface, step], i) => {
    const harness = harnesses[i]!, printed: Observation[] = []
    harness.configure(open)
    for (const chunk of chunks) { const { answers, requests, handed } = await harness.step(step(chunk), chunk); printed.push({ outcome: 'ran', exitCode: 0, stdout: JSON.stringify(answers), stderr: '', requests, handed }) }
    return [surface, printed]
  })))
  const counts = hiddenFieldCounts(observed, chunks), runs = hiddenFieldRuns(observed)
  expect(missingControls(observed, () => control)).toEqual([])
  if (recording) { recordHiddenFields('shodan-axi.routes', { version, runs, counts }); return }
  const before = earlierHiddenFields('shodan-axi.routes')
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, chunks)).toEqual([])
}, 600_000)
