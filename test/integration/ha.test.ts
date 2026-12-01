import { execFile } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { decode } from '@toon-format/toon'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createHaAdapter } from '../../src/server/adapters/ha.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { toolPaths } from '../../src/server/config.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { SessionStore } from '../../src/cli/session.js'
import { copyClientInput } from '../fixtures/client-inputs.js'
import { allowRawApi, issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'
import { withFakeService } from '../fake-service/fixture.js'

const actor = 'synthetic-development-user'
const turnOn = { name: 'body.json', contentBase64: Buffer.from(JSON.stringify({ entity_id: 'light.synthetic' })).toString('base64') }
const turnOff = { name: 'payload.json', contentBase64: Buffer.from(JSON.stringify({ domain: 'light', service: 'turn_off',
  target: { entity_id: 'light.synthetic' } })).toString('base64') }
const restWrite = { args: ['api', 'POST', 'services/light/turn_on', '--body-file', 'body.json'], files: [turnOn] }
const wsWrite = { args: ['ws', 'call_service', '--payload-file', 'payload.json'], files: [turnOff] }
type Evidence = { requests: { method: string, path: string, body?: unknown }[] }

beforeEach(() => { vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] }) })
afterEach(() => { vi.useRealTimers() })

async function withHomeAssistant(check: (fixture: {
  app: ReturnType<typeof createApp>, db: ReturnType<typeof openStore>, headers: { authorization: string }, adapter: ReturnType<typeof createHaAdapter>,
  cli: (args: string[]) => Promise<{ stdout: string }>, evidence: () => Promise<Evidence>, directory: string,
}) => Promise<void>) {
  await withFakeService(async ({ directory, port, send }) => {
    const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
    const db = openStore(join(directory, 'artium.db'), provider)
    await seedToolUser(db)
    const store = createCredentialStore(db, provider)
    store.replaceCredential('ha-axi', { origin: `https://localhost:${port}`, token: 'CANARY-ha-token' }, 0, actor, Date.now())
    db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'ha-axi'").run()
    allowRawApi(db, 'ha-axi', 'read-writes', [])
    const previousPath = toolPaths['ha-axi']
    Object.assign(toolPaths, { 'ha-axi': join(process.cwd(), 'tools/node_modules/@knowttl/ha-axi/dist/cli.js') })
    const adapter = createHaAdapter(new EmbeddedSecretSource(store), join(directory, 'tool-logs', 'writes.log'))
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
      await check({ app, db, adapter, directory, headers: { authorization: `Bearer ${token}` },
        cli: args => promisify(execFile)(process.execPath, [bundle, ...args], { timeout: 15_000,
          env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' } }),
        evidence: async () => JSON.parse(await send('/__evidence')) as Evidence })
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
  await withHomeAssistant(async ({ cli, directory, evidence }) => {
    const status = decode((await cli(['ha-axi', 'status'])).stdout) as Record<string, unknown>
    expect(status).toMatchObject({ version: '2026.11.0', state: 'RUNNING' })
    const states = decode((await cli(['ha-axi', 'ws', 'get_states'])).stdout) as { success: boolean, result: { state: string }[] }
    expect(states).toMatchObject({ success: true, result: [{ entity_id: 'light.synthetic', state: 'off' }] })

    writeFileSync(join(directory, 'body.json'), JSON.stringify({ entity_id: 'light.synthetic' }))
    const write = decode((await cli(['ha-axi', 'api', 'POST', 'services/light/turn_on', '--body-file', join(directory, 'body.json')])).stdout)
    expect(write).toMatchObject({ request: 'POST /api/services/light/turn_on', status: 200, body: [{ entity_id: 'light.synthetic', state: 'on' }] })
    writeFileSync(join(directory, 'payload.json'), JSON.stringify({ domain: 'light', service: 'turn_off', target: { entity_id: 'light.synthetic' } }))
    const wsReply = decode((await cli(['ha-axi', 'ws', 'call_service', '--payload-file', join(directory, 'payload.json')])).stdout)
    expect(wsReply).toMatchObject({ command: 'call_service', success: true })

    expect(homeAssistantRequests(await evidence()).map(request => [request.method, request.path, request.body ?? null])).toEqual([
      ['GET', '/api/config', null],
      ['WS', 'get_states', {}],
      ['POST', '/api/services/light/turn_on', { entity_id: 'light.synthetic' }],
      ['WS', 'call_service', { domain: 'light', service: 'turn_off', target: { entity_id: 'light.synthetic' } }],
    ])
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
      expect(decode(read.json().stdout)).toMatchObject({ status: 200, body: [{ entity_id: 'light.synthetic', state: 'off' }] })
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

test('local profile changes and configuration overrides are refused before the tool starts', async () => {
  await withHomeAssistant(async ({ app, headers, evidence }) => {
    for (const args of [['profile', 'set', 'synthetic', '--origin', 'https://localhost'], ['profile', 'remove', 'synthetic'],
      ['status', '--config', '/tmp/synthetic.json'], ['status', '--profile=synthetic']]) {
      const response = await app.inject({ method: 'POST', url: '/v1/tools/ha-axi/run', headers, payload: { args } })
      expect(response.json().error?.code, args.join(' ')).toBe('FLAG_BLOCKED')
    }
    expect(homeAssistantRequests(await evidence())).toEqual([])
  })
})
