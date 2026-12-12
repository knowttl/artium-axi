import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { decode } from '@toon-format/toon'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createHaAdapter, haProfile } from '../../src/server/adapters/ha.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { exchangeDelegation, issueRecentAuthTicket } from '../../src/server/auth/tokens.js'
import { toolPaths } from '../../src/server/config.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource, type SecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { SessionStore } from '../../src/cli/session.js'
import { copyClientInput } from '../fixtures/client-inputs.js'
import { execInProcessCli } from '../fixtures/in-process-cli.js'
import { allowRawApi, issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'
import { withFakeService } from '../fake-service/fixture.js'

const actor = 'synthetic-development-user'
const turnOn = { name: 'body.json', contentBase64: Buffer.from(JSON.stringify({ entity_id: 'light.synthetic' })).toString('base64') }
const turnOff = { name: 'payload.json', contentBase64: Buffer.from(JSON.stringify({ domain: 'light', service: 'turn_off',
  target: { entity_id: 'light.synthetic' } })).toString('base64') }
const restWrite = { args: ['api', 'POST', 'services/light/turn_on', '--body-file', 'body.json'], files: [turnOn] }
const wsWrite = { args: ['ws', 'call_service', '--payload-file', 'payload.json'], files: [turnOff] }
type Evidence = { requests: { method: string, path: string, body?: unknown, query?: [string, string][] }[] }

beforeEach(() => { vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] }) })
afterEach(() => { vi.useRealTimers() })

async function withHomeAssistant(check: (fixture: {
  app: ReturnType<typeof createApp>, db: ReturnType<typeof openStore>, headers: { authorization: string }, adapter: ReturnType<typeof createHaAdapter>,
  store: ReturnType<typeof createCredentialStore>,
  cli: (args: string[]) => Promise<{ stdout: string }>, evidence: () => Promise<Evidence>, directory: string,
  setRoleWrites: (roleId: string, enabled: boolean) => Promise<void>,
  rolePageHtml: (roleId: string) => Promise<string>,
  pauseNextCredentialRead: () => { entered: Promise<void>, release: () => void },
}) => Promise<void>) {
  await withFakeService(async ({ directory, port, send }) => {
    const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
    const db = openStore(join(directory, 'artium.db'), provider)
    await seedToolUser(db)
    db.prepare('UPDATE users SET administrator = 1 WHERE id = ?').run(actor)
    const store = createCredentialStore(db, provider)
    store.replaceCredential('ha-axi', { origin: `https://localhost:${port}`, token: 'CANARY-ha-token' }, 0, actor, Date.now())
    db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'ha-axi'").run()
    allowRawApi(db, 'ha-axi', 'read-writes', [])
    const previousPath = toolPaths['ha-axi']
    Object.assign(toolPaths, { 'ha-axi': join(process.cwd(), 'tools/node_modules/@knowttl/ha-axi/dist/cli.js') })
    const embedded = new EmbeddedSecretSource(store)
    let pendingGate: { entered: () => void, gate: Promise<void> } | undefined
    const source: SecretSource = {
      getSettings: reference => embedded.getSettings(reference),
      async getCredential(reference) {
        if (pendingGate) {
          const current = pendingGate
          pendingGate = undefined
          current.entered()
          await current.gate
        }
        return embedded.getCredential(reference)
      },
    }
    const adapter = createHaAdapter(source, join(directory, 'ha-writes.log'))
    const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
    const app = createApp({ db, runner, audit: new Audit(db), environment: {}, credentialStore: store,
      resolver: new SharedIdentityResolver(store, db), adapters: [adapter] })
    try {
      const url = await app.listen({ host: '127.0.0.1', port: 0 })
      const token = issueTestAccessToken(db, actor)
      const bundle = copyClientInput('bundle', join(directory, 'client.mjs'))
      new SessionStore(url, join(directory, 'artium-axi/session.json')).write({ status: 'authenticated',
        accessToken: token, refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 3_600_000,
        familyExpiresAt: Date.now() + 43_200_000 })
      const adminHeaders = () => ({ authorization: `Bearer ${token}`, 'x-artium-reauth-ticket': issueRecentAuthTicket(db, token).ticket })
      const setRoleWrites = async (roleId: string, enabled: boolean) => {
        const current = await app.inject({ method: 'GET', url: `/v1/admin/roles/${roleId}`, headers: adminHeaders() })
        expect(current.statusCode, current.body).toBe(200)
        const updated = await app.inject({ method: 'PUT', url: `/v1/admin/roles/${roleId}/tools/ha-axi/writes`,
          headers: adminHeaders(), payload: { enabled, expectedRevision: current.json().revision } })
        expect(updated.statusCode, updated.body).toBe(200)
        if (enabled) expect(updated.json().writeTools).toContain('ha-axi')
        else expect(updated.json().writeTools).not.toContain('ha-axi')
      }
      const rolePageHtml = async (roleId: string) => {
        const session = createBrowserSession(db, actor, 'synthetic-csrf')
        const page = await app.inject({ method: 'GET', url: `/admin/roles/${roleId}`,
          headers: { cookie: `${browserCookie}=${session.id}` } })
        expect(page.statusCode, page.body).toBe(200)
        return page.body
      }
      const pauseNextCredentialRead = () => {
        let entered!: () => void
        let release!: () => void
        const enteredPromise = new Promise<void>(resolve => { entered = resolve })
        const gate = new Promise<void>(resolve => { release = resolve })
        pendingGate = { entered, gate }
        return { entered: enteredPromise, release }
      }
      const env = { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
      const usesFileFlag = (args: string[]) => args.some(arg =>
        arg === '--body-file' || arg.startsWith('--body-file=') || arg === '--payload-file' || arg.startsWith('--payload-file='))
      await check({ app, db, adapter, store, directory, headers: { authorization: `Bearer ${token}` },
        cli: args => usesFileFlag(args)
          ? promisify(execFile)(process.execPath, [bundle, ...args], { timeout: 15_000, env })
          : execInProcessCli(args, { env }),
        evidence: async () => JSON.parse(await send('/__evidence')) as Evidence,
        setRoleWrites, rolePageHtml, pauseNextCredentialRead })
    } finally {
      await app.close()
      await runner.shutdown()
      db.close()
      Object.assign(toolPaths, { 'ha-axi': previousPath })
    }
  })
}

const homeAssistantRequests = (evidence: Evidence) => evidence.requests

test('managed reads and open passthrough writes reach Home Assistant through the artium-axi client', async () => {
  await withHomeAssistant(async ({ cli, db, directory, evidence }) => {
    const status = decode((await cli(['ha-axi', 'status'])).stdout) as Record<string, unknown>
    expect(status).toMatchObject({ version: '2026.11.0', state: 'RUNNING' })
    const states = decode((await cli(['ha-axi', 'ws', 'get_states'])).stdout) as { success: boolean, result: { state: string }[] }
    expect(states).toMatchObject({ success: true, result: expect.arrayContaining([expect.objectContaining({ entity_id: 'light.synthetic', state: 'off' })]) })

    const upload = join(directory, '-')
    const body = Buffer.from(turnOn.contentBase64, 'base64')
    writeFileSync(upload, body)
    const write = decode((await cli(['ha-axi', 'api', 'POST', 'services/light/turn_on', '--body-file', upload])).stdout)
    expect(write).toMatchObject({ request: 'POST /api/services/light/turn_on', status: 200, body: [{ entity_id: 'light.synthetic', state: 'on' }] })
    const payload = Buffer.from(turnOff.contentBase64, 'base64')
    writeFileSync(upload, payload)
    const wsReply = decode((await cli(['ha-axi', 'ws', 'call_service', '--payload-file', upload])).stdout)
    expect(wsReply).toMatchObject({ command: 'call_service', success: true })

    expect(homeAssistantRequests(await evidence()).map(request => [request.method, request.path, request.body ?? null])).toEqual([
      ['GET', '/api/config', null],
      ['WS', 'get_states', {}],
      ['POST', '/api/services/light/turn_on', { entity_id: 'light.synthetic' }],
      ['WS', 'call_service', { domain: 'light', service: 'turn_off', target: { entity_id: 'light.synthetic' } }],
    ])
    const audits = db.prepare("SELECT arguments FROM audit WHERE event = 'raw-api' AND json_extract(arguments, '$.method') = 'POST' ORDER BY id")
      .all() as { arguments: string }[]
    expect(audits.map(row => JSON.parse(row.arguments))).toMatchObject([body, payload].map(bytes => ({
      decision: 'allowed', bodyBytes: bytes.length, bodySha256: createHash('sha256').update(bytes).digest('hex'),
    })))
  })
})

test('read-only tokens, read grants and read-only instances refuse passthrough writes before Home Assistant receives them', async () => {
  await withHomeAssistant(async ({ app, db, adapter, evidence }) => {
    const delegated = (readOnly: boolean, apiWrites: boolean) => {
      const minted = createDelegation(db, actor, { label: 'Synthetic', readOnly, reusable: true, expiresAt: Date.now() + 600_000,
        scope: { tools: [{ tool: 'ha-axi', commands: ['api', 'ws'], ...(apiWrites ? { apiWrites: true as const } : {}) }] } }, [adapter])
      return { authorization: `Bearer ${exchangeDelegation(db, minted.token).accessToken}` }
    }
    const run = (headers: { authorization: string }, payload: { args: string[], files?: typeof turnOn[] }) =>
      app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload })

    for (const headers of [delegated(true, false), delegated(false, false)]) {
      for (const payload of [restWrite, wsWrite]) {
        const refused = await run(headers, payload)
        expect(refused.json().error?.code, refused.body).toBe('DELEGATED_SCOPE_DENIED')
      }
      const read = await run(headers, { args: ['api', 'GET', 'states'] })
      expect(decode(read.json().stdout)).toMatchObject({ status: 200, body: expect.arrayContaining([expect.objectContaining({ entity_id: 'light.synthetic', state: 'off' })]) })
    }

    db.prepare("UPDATE credentials SET read_only = 1 WHERE tool = 'ha-axi'").run()
    for (const payload of [restWrite, wsWrite]) {
      const refused = await run(delegated(false, true), payload)
      expect(refused.json().error?.code, refused.body).toBe('FLAG_BLOCKED')
    }
    db.prepare("UPDATE credentials SET read_only = 0 WHERE tool = 'ha-axi'").run()

    const granted = delegated(false, true)
    expect(decode((await run(granted, restWrite)).json().stdout)).toMatchObject({ status: 200, body: [{ state: 'on' }] })
    expect(decode((await run(granted, wsWrite)).json().stdout)).toMatchObject({ command: 'call_service', success: true })

    expect(homeAssistantRequests(await evidence()).map(request => [request.method, request.path])).toEqual([
      ['GET', '/api/states'], ['GET', '/api/states'],
      ['POST', '/api/services/light/turn_on'], ['WS', 'call_service'],
    ])
  })
})

test('a request Artium admits as a read runs with HA_AXI_READ_ONLY so the tool refuses a native write', async () => {
  await withHomeAssistant(async ({ app, headers, evidence }) => {
    const response = await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers,
      payload: { args: ['api', 'GET', 'error_log'] } })
    expect(decode(response.json().stdout)).toMatchObject({ error: { code: 'WRITE_DISABLED' } })
    expect(homeAssistantRequests(await evidence())).toEqual([])
  })
})

test('local profile changes, journal inspection and configuration overrides are refused before the tool starts', async () => {
  await withHomeAssistant(async ({ app, headers, evidence }) => {
    for (const args of [['profile', 'set', 'synthetic', '--origin', 'https://localhost'], ['profile', 'remove', 'synthetic'],
      ['status', '--config', '/tmp/synthetic.json'], ['status', '--profile=synthetic'],
      ['config', 'path'], ['writes', 'status'], ['writes', 'pending']]) {
      const response = await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload: { args } })
      expect(response.json().error?.code, args.join(' ')).toBe('FLAG_BLOCKED')
    }
    expect(homeAssistantRequests(await evidence())).toEqual([])
  })
})

test('native argument values reach the service intact and audit keeps only query names and hashes', async () => {
  await withHomeAssistant(async ({ app, cli, db, headers, evidence, directory }) => {
    expect(decode((await cli(['ha-axi', 'template', 'render', '--', '--help'])).stdout)).toEqual({ result: '--help' })
    const value = 'alpha&private-text=%2B+'
    expect(decode((await cli(['ha-axi', 'api', 'GET', 'states', '--query', ` search =${value}`,
      '--query=-name=value', '--query=search='])).stdout)).toMatchObject({ status: 200 })
    writeFileSync(join(directory, 'body.json'), JSON.stringify({ entity_id: 'light.synthetic' }))
    expect(decode((await cli(['ha-axi', 'api', `--body-file=${join(directory, 'body.json')}`,
      '--', 'POST', 'services/light/turn_on'])).stdout)).toMatchObject({ status: 200, body: [{ state: 'on' }] })
    db.prepare("UPDATE tools SET raw_api_mode = 'off' WHERE name = 'ha-axi'").run()
    const refused = await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers,
      payload: { args: ['api', 'GET', 'states', '--query', `search=${value}`] } })
    expect(refused.json().error?.code).toBe('RAW_API_DENIED')
    expect(await evidence()).toMatchObject({ requests: [
      { method: 'POST', path: '/api/template', body: { template: '--help' } },
      { method: 'GET', path: '/api/states', query: [['search', value], ['-name', 'value'], ['search', '']] },
      { method: 'POST', path: '/api/services/light/turn_on', body: { entity_id: 'light.synthetic' } },
    ] })
    const digest = (text: string) => createHash('sha256').update(text).digest('hex')
    const search = { name: 'search', sha256: digest(value) }
    const rows = db.prepare("SELECT arguments FROM audit WHERE event = 'raw-api' AND json_extract(arguments, '$.method') = 'GET' ORDER BY id").all() as
      { arguments: string }[]
    expect(rows.map(row => JSON.parse(row.arguments))).toMatchObject([
      { decision: 'allowed', query: [search, { name: '-name', sha256: digest('value') }, { name: 'search', sha256: digest('') }] },
      { decision: 'refused', query: [search] },
    ])
  })
})

test('delegated discovery and native help respect effective Home Assistant access', async () => {
  await withHomeAssistant(async ({ app, db, adapter, headers }) => {
    const auth = (command: string, readOnly: boolean) => {
      const minted = createDelegation(db, actor, { label: 'Synthetic', readOnly, reusable: true, expiresAt: Date.now() + 600_000,
        scope: { tools: [{ tool: 'ha-axi', commands: [command], ...(!readOnly ? { apiWrites: true as const } : {}) }] } }, [adapter])
      return { authorization: `Bearer ${exchangeDelegation(db, minted.token).accessToken}` }
    }
    const read = auth('ws', true)
    const write = auth('ws', false)
    const status = auth('status', true)
    const get = async (url: string, headers: { authorization: string }) => (await app.inject({ url, headers })).json()
    const run = async (args: string[], headers: { authorization: string }) =>
      (await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload: { args } })).json()
    expect((await get('/v1/tools', read)).tools).toMatchObject([{ name: 'ha-axi', commands: ['ws'], readOnly: true }])
    expect((await get('/v1/skills', read)).skills).toMatchObject([{ name: 'ha-axi', content: expect.stringContaining('`artium-axi ha-axi ws`') }])
    expect(decode((await run(['ws', 'get_states'], read)).stdout)).toMatchObject({ success: true })
    expect((await get('/v1/tools', write)).tools).toMatchObject([{ readOnly: false, instances: [{ readOnly: false }] }])
    expect(decode((await run(['status', '--help'], status)).stdout)).toMatchObject({ commands: [{ name: 'status', effect: 'read' }] })
    const help = decode((await run(['status', '--help'], headers)).stdout) as { commands: { name: string }[] }
    expect(help.commands.map(command => command.name)).toContain('ws')
    expect(help.commands.map(command => command.name)).toEqual(expect.arrayContaining(['auth status', 'profile list']))
    for (const blocked of ['profile set', 'profile remove', 'config path', 'writes status', 'writes pending']) {
      expect(help.commands.map(command => command.name)).not.toContain(blocked)
    }
    allowRawApi(db, 'ha-axi', 'read-writes', ['POST api/services/**'])
    expect((await get('/v1/tools', write)).tools).toMatchObject([{ commands: ['ws'], readOnly: true, instances: [{ readOnly: true }] }])
    expect((await get('/v1/me', write)).delegation.scope.tools).toEqual([{ tool: 'ha-axi', commands: ['ws'], instances: ['default'] }])
    expect((await run(['ws', 'synthetic_disconnect'], write)).error?.code).toBe('RAW_API_DENIED')
    db.prepare("UPDATE tools SET raw_api_routes = ? WHERE name = 'ha-axi'").run(JSON.stringify({ get: ['api/states'], write: [] }))
    expect((await get('/v1/tools', read)).tools).toEqual([])
    expect((await get('/v1/tools', write)).tools).toMatchObject([{ commands: ['ws'], readOnly: false }])
    expect((await run(['ws', 'get_states'], read)).error?.code).toBe('RAW_API_DENIED')
  })
})

test('delegated global and leaf help list only the selected instance commands', async () => {
  await withHomeAssistant(async ({ app, db, adapter, store }) => {
    const credential = store.readCredential(store.findInstance('ha-axi', 'default')!)
    store.createInstance('ha-axi', { name: 'secondary', description: '' }, credential, actor, Date.now())
    const minted = createDelegation(db, actor, { label: 'Synthetic', readOnly: true, reusable: true, expiresAt: Date.now() + 600_000,
      scope: { tools: [
        { tool: 'ha-axi', commands: ['status', 'api'], instances: ['default'] },
        { tool: 'ha-axi', commands: ['doctor', 'ws'], instances: ['secondary'] },
      ] } }, [adapter])
    const headers = { authorization: `Bearer ${exchangeDelegation(db, minted.token).accessToken}` }
    for (const [instance, command, raw] of [['default', 'status', 'api'], ['secondary', 'doctor', 'ws']]) {
      for (const args of [['--help'], [command, '--help']]) {
        const response = await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload: { args, instance } })
        expect(response.statusCode, response.body).toBe(200)
        const output = decode(response.json().stdout) as { commands: (string | { name: string })[] }
        expect(output.commands.map(row => typeof row === 'string' ? row : row.name).sort()).toEqual([command, raw].sort())
      }
    }
  })
})

test('raw audit records HTTP status and marks dispatched writes with no reply uncertain', async () => {
  await withHomeAssistant(async ({ app, db, headers, evidence }) => {
    for (const args of [['api', 'GET', 'states'], ['api', 'POST', 'events/synthetic_disconnect'], ['ws', 'synthetic_disconnect']]) {
      await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload: { args } })
    }
    const rejected = await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers,
      payload: { args: ['api', 'POST', 'events/synthetic_disconnect', '--timeout=0'] } })
    expect(decode(rejected.json().stdout)).toMatchObject({ error: { code: 'INVALID_ARGUMENT' } })
    const first = db.prepare("SELECT arguments FROM audit WHERE event = 'raw-api-result' ORDER BY id LIMIT 1").get() as { arguments: string }
    expect(JSON.parse(first.arguments)).toEqual({ upstreamStatus: 200, exitCode: 0 })
    expect(db.prepare("SELECT outcome, error_code FROM audit WHERE event = 'run-terminal' ORDER BY id").all()).toEqual([
      { outcome: 'completed', error_code: null },
      { outcome: 'UNKNOWN_OUTCOME', error_code: 'UPSTREAM_UNREACHABLE' },
      { outcome: 'UNKNOWN_OUTCOME', error_code: 'UPSTREAM_UNREACHABLE' },
      { outcome: 'completed', error_code: null },
    ])
    expect(homeAssistantRequests(await evidence()).map(request => request.path)).toEqual([
      '/api/states', '/api/events/synthetic_disconnect', 'synthetic_disconnect',
    ])
  })
})

test('hosted credential input retains the native origin and token constraints', () => {
  expect(() => haProfile.parseInput({ origin: 'https://ha_service.example', token: 'CANARY-token' })).toThrow(/origin/)
  expect(() => haProfile.parseInput({ origin: 'https://home.example', token: 'CANARY token' })).toThrow(/token/)
  expect(haProfile.parseInput({ origin: 'https://HOME.example/', token: 'CANARY-token\n' }).value)
    .toEqual({ origin: 'https://home.example', token: 'CANARY-token' })
})

const jsonUpload = (value: unknown, name = 'payload.json') => ({ name, contentBase64: Buffer.from(JSON.stringify(value)).toString('base64') })

test('managed reads cover diagnostics, states, actions, automations, scripts, scenes, registries, helpers and dashboards, and write-only events fire previews without dispatch', async () => {
  await withHomeAssistant(async ({ app, db, headers, evidence }) => {
    db.prepare("UPDATE tools SET raw_api_mode = 'off' WHERE name = 'ha-axi'").run()
    const run = async (args: string[], files?: { name: string, contentBase64: string }[]) => {
      const response = await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload: { args, ...(files ? { files } : {}) } })
      expect(response.statusCode, `${args.join(' ')}: ${response.body}`).toBe(200)
      expect(response.json().exitCode, `${args.join(' ')}: ${response.json().stdout}`).toBe(0)
      return decode(response.json().stdout) as Record<string, unknown>
    }
    expect(await run(['logs', 'list', '--level', 'warning'])).toMatchObject({ count: 1 })
    expect(await run(['logbook', 'list', '--since', '1h'])).toMatchObject({ count: 1, entries: [{ entityId: 'light.synthetic', event: 'synthetic_event' }] })
    expect(await run(['states', 'list', '--domain', 'light'])).toMatchObject({ count: 1 })
    expect(await run(['actions', 'list', '--domain', 'light'])).toMatchObject({ count: 1 })
    expect(await run(['events', 'fire', 'synthetic_event', '--payload-file', 'payload.json'], [jsonUpload({ source: 'synthetic' })])).toMatchObject({ outcome: 'preview' })
    expect(await run(['automations', 'list'])).toMatchObject({ count: 1 })
    expect(await run(['automations', 'get', 'existing_auto'])).toMatchObject({ id: 'existing_auto', config: { alias: 'Existing Automation' } })
    expect(await run(['scripts', 'list'])).toMatchObject({ count: 1 })
    expect(await run(['scripts', 'get', 'existing_script'])).toMatchObject({ id: 'existing_script', config: { alias: 'Existing Script' } })
    expect(await run(['scenes', 'list'])).toMatchObject({ count: 1 })
    expect(await run(['scenes', 'get', 'existing_scene'])).toMatchObject({ id: 'existing_scene', config: { name: 'Existing Scene' } })
    expect(await run(['registries', 'areas', 'list'])).toMatchObject({ count: 1 })
    expect(await run(['helpers', 'list', '--type', 'input_boolean'])).toMatchObject({ count: 1 })
    expect(await run(['dashboards', 'list'])).toMatchObject({ count: 1 })
    expect(await run(['dashboards', 'get', '--url-path', 'synthetic-dash'])).toMatchObject({ kind: 'views' })
    const requests = homeAssistantRequests(await evidence())
    expect(requests.some(request => request.method === 'GET' && request.path.startsWith('/api/logbook/'))).toBe(true)
    expect(requests.filter(request => request.method === 'POST')).toEqual([])
  })
})

test('dedicated writes keep preview, execute, intent journal and refuse read-only instances, read-only tokens and read grants', async () => {
  await withHomeAssistant(async ({ app, db, adapter, headers, directory, evidence, setRoleWrites }) => {
    const run = (auth: { authorization: string }, payload: { args: string[], files?: { name: string, contentBase64: string }[] }) =>
      app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers: auth, payload })
    const allGrants = [
      'states.set', 'actions.call', 'events.fire',
      'automations.write', 'scripts.write', 'scenes.write',
      'registries.write', 'helpers.create', 'helpers.update', 'dashboards.write',
    ]
    const samples: { args: string[], files?: { name: string, contentBase64: string }[], outcome: string }[] = [
      { args: ['states', 'set', 'light.synthetic', 'on', '--payload-file', 'payload.json'], files: [jsonUpload({ brightness: 120 })], outcome: 'executed_verified' },
      { args: ['actions', 'call', 'light.turn_off', '--payload-file', 'payload.json'], files: [jsonUpload({ target: { entity_id: 'light.synthetic' } })], outcome: 'executed_verified' },
      { args: ['events', 'fire', 'synthetic_event', '--payload-file', 'payload.json'], files: [jsonUpload({ source: 'synthetic' })], outcome: 'executed_unverified' },
      { args: ['automations', 'create', 'new_auto', '--payload-file', 'payload.json'], files: [jsonUpload({ alias: 'New Auto', triggers: [], conditions: [], actions: [] })], outcome: 'executed_verified' },
      { args: ['scripts', 'create', 'new_script', '--payload-file', 'payload.json'], files: [jsonUpload({ alias: 'New Script', sequence: [] })], outcome: 'executed_verified' },
      { args: ['scenes', 'create', 'new_scene', '--payload-file', 'payload.json'], files: [jsonUpload({ name: 'New Scene', entities: {} })], outcome: 'executed_verified' },
      { args: ['registries', 'areas', 'create', '--payload-file', 'payload.json'], files: [jsonUpload({ name: 'New Area' })], outcome: 'executed_verified' },
      { args: ['helpers', 'create', 'input_boolean', '--payload-file', 'payload.json'], files: [jsonUpload({ name: 'New Flag' })], outcome: 'executed_verified' },
      { args: ['helpers', 'update', 'input_boolean', 'synthetic_flag', '--clear-icon'], outcome: 'executed_verified' },
      { args: ['dashboards', 'create', '--payload-file', 'payload.json'], files: [jsonUpload({ url_path: 'new-dash', title: 'New Dashboard' })], outcome: 'executed_verified' },
    ]
    const refusedNoGrant = await run(headers, { args: [...samples[0].args, '--execute', '--confirm', '1.0'], files: samples[0].files })
    expect(refusedNoGrant.json().error?.code, refusedNoGrant.body).toBe('FLAG_BLOCKED')

    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'ha-axi'")
      .run(JSON.stringify({ writes: { allowWrites: true, operations: allGrants } }))
    for (const sample of samples) {
      const refusedNoRoleWrite = await run(headers, { args: [...sample.args, '--execute', '--confirm', '1.0'], files: sample.files })
      expect(refusedNoRoleWrite.json().error?.code, `no-role-write ${sample.args.join(' ')}`).toBe('FLAG_BLOCKED')
    }
    expect(homeAssistantRequests(await evidence())).toEqual([])
    await setRoleWrites('synthetic-role', true)
    const delegated = (readOnly: boolean, commands: string[]) => {
      const minted = createDelegation(db, actor, { label: 'Synthetic', readOnly, reusable: true, expiresAt: Date.now() + 600_000,
        scope: { tools: [{ tool: 'ha-axi', commands }] } }, [adapter])
      return { authorization: `Bearer ${exchangeDelegation(db, minted.token).accessToken}` }
    }
    const readOnlyToken = delegated(true, samples.map(sample => sample.args.slice(0, sample.args[0] === 'registries' ? 3 : 2).join(' ')))
    const readGrant = delegated(false, ['states list', 'actions list', 'automations list', 'scripts list', 'scenes list', 'registries areas list', 'helpers list', 'dashboards list'])

    db.prepare("UPDATE credentials SET read_only = 1 WHERE tool = 'ha-axi'").run()
    for (const sample of samples) {
      const roInstance = await run(headers, { args: [...sample.args, '--execute', '--confirm', '1.0'], files: sample.files })
      expect(roInstance.json().error?.code, `ro-instance ${sample.args.join(' ')}`).toBe('FLAG_BLOCKED')
      const roToken = await run(readOnlyToken, { args: [...sample.args, '--execute', '--confirm', '1.0'], files: sample.files })
      expect(roToken.json().error?.code, `ro-token ${sample.args.join(' ')}`).toBe('DELEGATED_SCOPE_DENIED')
      const rg = await run(readGrant, { args: [...sample.args, '--execute', '--confirm', '1.0'], files: sample.files })
      expect(rg.json().error?.code, `read-grant ${sample.args.join(' ')}`).toBe('DELEGATED_SCOPE_DENIED')
    }
    expect(homeAssistantRequests(await evidence())).toEqual([])
    db.prepare("UPDATE credentials SET read_only = 0 WHERE tool = 'ha-axi'").run()

    for (const sample of samples) {
      const preview = await run(headers, { args: sample.args, files: sample.files })
      expect(preview.statusCode, `preview ${sample.args.join(' ')}: ${preview.body}`).toBe(200)
      expect(preview.json().exitCode, `preview ${sample.args.join(' ')}: ${preview.json().stdout}`).toBe(0)
      const previewOut = preview.json().stdout as string
      expect(previewOut, `preview ${sample.args.join(' ')}`).toContain('outcome: preview\n')
      const confirm = /^confirm: (\S+)$/m.exec(previewOut)?.[1]
      expect(confirm, `preview confirm ${sample.args.join(' ')}: ${previewOut}`).toBeTruthy()
      const execute = await run(headers, { args: [...sample.args, '--execute', '--confirm', confirm!], files: sample.files })
      expect(execute.statusCode, `execute ${sample.args.join(' ')}: ${execute.body}`).toBe(200)
      expect(execute.json().exitCode, `execute ${sample.args.join(' ')}: ${execute.json().stdout}`).toBe(0)
      expect(decode(execute.json().stdout)).toMatchObject({ outcome: sample.outcome })
    }
    const journalLines = readFileSync(join(directory, 'ha-writes.log'), 'utf8').trim().split('\n').map(line => JSON.parse(line) as { kind: string })
    expect(journalLines.filter(entry => entry.kind === 'intent')).toHaveLength(samples.length)
    expect(journalLines.filter(entry => entry.kind === 'outcome')).toHaveLength(samples.length)
  })
})

test('a read-granted role can list states but cannot execute an administrator-enabled states.set on a writable instance', async () => {
  await withHomeAssistant(async ({ app, db, adapter, headers, store, evidence, setRoleWrites, rolePageHtml, pauseNextCredentialRead }) => {
    const run = (payload: { args: string[], files?: { name: string, contentBase64: string }[], instance?: string }) =>
      app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload })
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'ha-axi'")
      .run(JSON.stringify({ writes: { allowWrites: true, operations: ['states.set'] } }))
    const beforeHtml = await rolePageHtml('synthetic-role')
    expect(beforeHtml).toContain('/v1/admin/roles/synthetic-role/tools/ha-axi/writes')
    expect(beforeHtml).toContain('Tool writes: On (1 operation).')

    const listed = await run({ args: ['states', 'list', '--domain', 'light'] })
    expect(listed.statusCode, listed.body).toBe(200)
    expect(listed.json().exitCode, listed.json().stdout).toBe(0)
    expect(decode(listed.json().stdout)).toMatchObject({ count: 1 })

    const setArgs = ['states', 'set', 'light.synthetic', 'on', '--payload-file', 'payload.json']
    const files = [jsonUpload({ brightness: 120 })]
    const preview = await run({ args: setArgs, files })
    expect(preview.statusCode, preview.body).toBe(200)
    const confirm = /^confirm: (\S+)$/m.exec(preview.json().stdout as string)?.[1]
    expect(confirm).toBeTruthy()

    const refused = await run({ args: [...setArgs, '--execute', '--confirm', confirm!], files })
    expect(refused.json().error?.code, refused.body).toBe('FLAG_BLOCKED')
    expect(homeAssistantRequests(await evidence()).filter(request => request.method === 'POST')).toEqual([])

    await setRoleWrites('synthetic-role', true)
    const pause = pauseNextCredentialRead()
    const waitingWrite = run({ args: [...setArgs, '--execute', '--confirm', confirm!], files })
    await pause.entered
    await setRoleWrites('synthetic-role', false)
    pause.release()
    const revokedWhileWaiting = await waitingWrite
    expect(revokedWhileWaiting.json().error?.code, revokedWhileWaiting.body).toBe('FLAG_BLOCKED')
    expect(homeAssistantRequests(await evidence()).filter(request => request.method === 'POST')).toEqual([])

    const credential = store.readCredential(store.findInstance('ha-axi', 'default')!)
    const secondary = store.createInstance('ha-axi', { name: 'secondary', description: '' }, credential, actor, Date.now())
    db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(secondary.id)
    db.exec(`INSERT INTO roles (id, name) VALUES ('secondary-writer', 'Secondary Writer');
      INSERT INTO user_roles (user_id, role_id) VALUES ('${actor}', 'secondary-writer');
      INSERT INTO role_tools (role_id, tool, all_instances) VALUES ('secondary-writer', 'ha-axi', 0)`)
    db.prepare("INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES ('secondary-writer', 'ha-axi', ?)").run(secondary.id)
    await setRoleWrites('secondary-writer', true)

    const missingInstance = await run({ args: [...setArgs, '--execute', '--confirm', confirm!], files })
    expect(missingInstance.json().error?.code, missingInstance.body).toBe('INSTANCE_REQUIRED')
    expect(missingInstance.body).toContain('default')
    expect(missingInstance.body).toContain('secondary')

    const missingInstanceDisabledOp = await run({
      args: ['events', 'fire', 'synthetic_event', '--payload-file', 'payload.json', '--execute', '--confirm', '0000000000000000'],
      files: [jsonUpload({ source: 'synthetic' })],
    })
    expect(missingInstanceDisabledOp.json().error?.code, missingInstanceDisabledOp.body).toBe('INSTANCE_REQUIRED')
    expect(missingInstanceDisabledOp.body).toContain('default')
    expect(missingInstanceDisabledOp.body).toContain('secondary')

    db.prepare("UPDATE tools SET native_settings = '{}' WHERE name = 'ha-axi'").run()
    const missingInstanceDefaultPolicy = await run({ args: [...setArgs, '--execute', '--confirm', confirm!], files })
    expect(missingInstanceDefaultPolicy.json().error?.code, missingInstanceDefaultPolicy.body).toBe('INSTANCE_REQUIRED')
    expect(missingInstanceDefaultPolicy.body).toContain('default')
    expect(missingInstanceDefaultPolicy.body).toContain('secondary')
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'ha-axi'")
      .run(JSON.stringify({ writes: { allowWrites: true, operations: ['states.set'] } }))

    const refusedDefault = await run({ args: [...setArgs, '--execute', '--confirm', confirm!], files, instance: 'default' })
    expect(refusedDefault.json().error?.code, refusedDefault.body).toBe('FLAG_BLOCKED')
    expect(homeAssistantRequests(await evidence()).filter(request => request.method === 'POST')).toEqual([])

    const allowedSecondary = await run({ args: [...setArgs, '--execute', '--confirm', confirm!], files, instance: 'secondary' })
    expect(allowedSecondary.statusCode, allowedSecondary.body).toBe(200)
    expect(allowedSecondary.json().exitCode, allowedSecondary.json().stdout).toBe(0)
    expect(decode(allowedSecondary.json().stdout)).toMatchObject({ outcome: 'executed_verified' })

    const delegated = (commands: string[]) => {
      const minted = createDelegation(db, actor, { label: 'Synthetic', readOnly: false, reusable: true, expiresAt: Date.now() + 600_000,
        scope: { tools: [{ tool: 'ha-axi', commands }] } }, [adapter])
      return { authorization: `Bearer ${exchangeDelegation(db, minted.token).accessToken}` }
    }
    const readOnlyList = await app.inject({ url: '/v1/tools', headers: delegated(['states list']) })
    expect(readOnlyList.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: true,
      instances: [{ name: 'default', readOnly: true }, { name: 'secondary', readOnly: true }] }])
    const disabledWrite = await app.inject({ url: '/v1/tools', headers: delegated(['states list', 'events fire']) })
    expect(disabledWrite.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: true,
      instances: [{ name: 'default', readOnly: true }, { name: 'secondary', readOnly: true }] }])
    const enabledWrite = await app.inject({ url: '/v1/tools', headers: delegated(['states set']) })
    expect(enabledWrite.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: false,
      instances: [{ name: 'default', readOnly: true }, { name: 'secondary', readOnly: false }] }])

    db.prepare("UPDATE tools SET raw_api_mode = 'off' WHERE name = 'ha-axi'").run()
    const fullSessionOneInstance = await app.inject({ url: '/v1/tools', headers })
    expect(fullSessionOneInstance.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: false,
      instances: [{ name: 'default', readOnly: true }, { name: 'secondary', readOnly: false }] }])

    db.prepare("UPDATE tools SET native_settings = '{}' WHERE name = 'ha-axi'").run()
    const fullSessionNoToolWrites = await app.inject({ url: '/v1/tools', headers })
    expect(fullSessionNoToolWrites.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: true,
      instances: [{ name: 'default', readOnly: true }, { name: 'secondary', readOnly: true }] }])

    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'ha-axi'")
      .run(JSON.stringify({ writes: { allowWrites: true, operations: ['states.set'] } }))
    await setRoleWrites('secondary-writer', false)
    const fullSessionNoRoleWrite = await app.inject({ url: '/v1/tools', headers })
    expect(fullSessionNoRoleWrite.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: true,
      instances: [{ name: 'default', readOnly: true }, { name: 'secondary', readOnly: true }] }])

    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes' WHERE name = 'ha-axi'").run()
    const fullSessionRawWrites = await app.inject({ url: '/v1/tools', headers })
    expect(fullSessionRawWrites.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: false,
      instances: [{ name: 'default', readOnly: false }, { name: 'secondary', readOnly: false }] }])

    db.prepare("UPDATE tools SET raw_api_mode = 'off' WHERE name = 'ha-axi'").run()
    await setRoleWrites('secondary-writer', true)
    db.prepare("UPDATE credentials SET enabled = 0 WHERE tool = 'ha-axi'").run()
    const fullSessionDisabled = await app.inject({ url: '/v1/tools', headers })
    expect(fullSessionDisabled.json().tools).toMatchObject([{ name: 'ha-axi', readOnly: true, instances: [] }])
    const disabledRun = await run({ args: [...setArgs, '--execute', '--confirm', confirm!], files, instance: 'secondary' })
    expect(disabledRun.json().error?.code, disabledRun.body).toBe('INSTANCE_DISABLED')
  })
})

test('delegated tokens can preview dedicated writes without execute while refusing unauthorized or disabled execution', async () => {
  await withHomeAssistant(async ({ app, db, adapter, evidence, setRoleWrites }) => {
    db.prepare("UPDATE tools SET raw_api_mode = 'off', native_settings = ? WHERE name = 'ha-axi'")
      .run(JSON.stringify({ writes: { allowWrites: true, operations: ['states.set'] } }))
    await setRoleWrites('synthetic-role', true)
    const delegated = (readOnly: boolean, commands: string[]) => {
      const minted = createDelegation(db, actor, { label: 'Synthetic', readOnly, reusable: true, expiresAt: Date.now() + 600_000,
        scope: { tools: [{ tool: 'ha-axi', commands }] } }, [adapter])
      return { authorization: `Bearer ${exchangeDelegation(db, minted.token).accessToken}` }
    }
    const run = (auth: { authorization: string }, payload: { args: string[], files?: { name: string, contentBase64: string }[] }) =>
      app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers: auth, payload })

    const readOnlyStatesSet = delegated(true, ['states set'])
    const setArgs = ['states', 'set', 'light.synthetic', 'on', '--payload-file', 'payload.json']
    const setFiles = [jsonUpload({ brightness: 120 })]
    const roPreview = await run(readOnlyStatesSet, { args: setArgs, files: setFiles })
    expect(roPreview.statusCode, roPreview.body).toBe(200)
    expect(roPreview.json().exitCode, roPreview.json().stdout).toBe(0)
    expect(roPreview.json().stdout).toContain('outcome: preview\n')
    const roConfirm = /^confirm: (\S+)$/m.exec(roPreview.json().stdout as string)?.[1]
    expect(roConfirm).toBeTruthy()
    const roExecute = await run(readOnlyStatesSet, { args: [...setArgs, '--execute', '--confirm', roConfirm!], files: setFiles })
    expect(roExecute.json().error?.code, roExecute.body).toBe('DELEGATED_SCOPE_DENIED')
    const readOnlyDiscovery = await app.inject({ url: '/v1/tools', headers: readOnlyStatesSet })
    expect(readOnlyDiscovery.json().tools).toMatchObject([{ name: 'ha-axi', commands: ['states set'], readOnly: true,
      instances: [{ name: 'default', readOnly: true }] }])

    const writableDisabledOp = delegated(false, ['events fire'])
    const disabledDiscovery = await app.inject({ url: '/v1/tools', headers: writableDisabledOp })
    expect(disabledDiscovery.json().tools).toMatchObject([{ name: 'ha-axi', commands: ['events fire'], readOnly: true,
      instances: [{ name: 'default', readOnly: true }] }])
    const fireArgs = ['events', 'fire', 'synthetic_event', '--payload-file', 'payload.json']
    const fireFiles = [jsonUpload({ source: 'synthetic' })]
    const disabledPreview = await run(writableDisabledOp, { args: fireArgs, files: fireFiles })
    expect(disabledPreview.statusCode, disabledPreview.body).toBe(200)
    expect(disabledPreview.json().exitCode, disabledPreview.json().stdout).toBe(0)
    expect(disabledPreview.json().stdout).toContain('outcome: preview\n')
    const disabledConfirm = /^confirm: (\S+)$/m.exec(disabledPreview.json().stdout as string)?.[1]
    expect(disabledConfirm).toBeTruthy()
    const disabledExecute = await run(writableDisabledOp, { args: [...fireArgs, '--execute', '--confirm', disabledConfirm!], files: fireFiles })
    expect(disabledExecute.json().error?.code, disabledExecute.body).toBe('FLAG_BLOCKED')

    expect(homeAssistantRequests(await evidence()).filter(request => request.method === 'POST')).toEqual([])
  })
})
