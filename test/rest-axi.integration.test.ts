import { execFile } from 'node:child_process'
import { X509Certificate, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import type { InjectOptions } from 'fastify'
import { decode } from '@toon-format/toon'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../src/server/app.js'
import { createRestAdapter, executeRestRequest, validateAndBuildRestTarget } from '../src/server/adapters/rest.js'
import { credentialEditor, editorProfile } from '../src/server/admin/credential-form.js'
import { evaluateCredentialSchema } from '../src/views/credential-schema.js'
import { browserCookie } from '../src/server/auth/browser.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { createRestInstanceConfigSchema, type RestAuth, type RestInstanceConfig, type ValidatedRestTarget } from '../src/shared/rest-axi.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { createTestCertificates } from './fake-service/certificates.js'
import { copyClientInput } from './fixtures/client-inputs.js'
import oauthTokenFixture from './fixtures/oauth2-token-200.json' with { type: 'json' }
import { runInProcessCli } from './fixtures/in-process-cli.js'
import { seedToolUser } from './fixtures/tokens.js'

const acType01Config: RestInstanceConfig = createRestInstanceConfigSchema().parse({
  baseUrl: 'https://api.example.test/v1',
  auth: { type: 'oauth2-client-credentials', tokenUrl: 'https://auth.example.test/oauth/token', clientId: 'synthetic-id', clientSecret: 'CANARY-secret', scope: 'items.read' },
})
const acType01Target: ValidatedRestTarget = validateAndBuildRestTarget(acType01Config, { method: 'GET', rawPath: '/items', query: [['limit', '5']] })
export const acType01Witness = () => executeRestRequest(acType01Target, { config: acType01Config, callerHeaders: [] })
export const acType02RejectRawPath = () =>
  // @ts-expect-error AC-TYPE-02: raw path string cannot be passed to executeRestRequest
  executeRestRequest('/items', { config: acType01Config, callerHeaders: [] })
// @ts-expect-error AC-TYPE-02: api-key auth requires header/query placement (in)
export const acType02RejectMissingApiKeyIn: RestAuth = { type: 'api-key', name: 'X-Api-Key', value: 'CANARY-api-key' }

interface UpstreamRecord { method: string; url: string; authorization: string | undefined; key: string | undefined; body: string }
interface CliOutput { exitCode: number; stdout: string; stderr: string }

const apiKey = 'CANARY-static-key /+=~'
const basicPassword = 'CANARY-basic-password /+='
const basicPair = Buffer.from(`synthetic-user:${basicPassword}`).toString('base64')
const staticAuth = {
  'header-key': { type: 'api-key', in: 'header', name: 'X-Service-Key', prefix: 'ApiKey ', value: apiKey },
  'query-key': { type: 'api-key', in: 'query', name: 'access_key', value: apiKey },
  'basic-api': { type: 'basic', username: 'synthetic-user', password: basicPassword },
} satisfies Record<string, RestAuth>
const bearerSecret = 'CANARY-rest-bearer-token-98765/+=special'
const longBearerSecret = `CANARY-long-bearer-${'a'.repeat(5000)}`
const overlapBearerSecret = '%CANARY-overlap-secret%'
let directory: string
let bundle: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let runner: Awaited<ReturnType<typeof Runner.create>>
let httpsServer: ReturnType<typeof createHttpsServer>
let upstreamServer: ReturnType<typeof createHttpServer>
let upstreamOrigin: string
let artiumUrl: string
let caFile: string
let cliEnv: NodeJS.ProcessEnv
let adapterInstance: ReturnType<typeof createRestAdapter>
let upstreamHits: UpstreamRecord[] = []
let createdItems = new Map<string, { id: string, name: string }>()
let nextItemId = 1
let slowWriteCount = 0
let holdArrived: ServerResponse[] = []
let holdClosed = 0
let onHoldArrived: (() => void) | undefined
let onHoldClosed: (() => void) | undefined

async function runArtiumCli(args: string[], stdinText?: string, envOverride: NodeJS.ProcessEnv = cliEnv): Promise<CliOutput> {
  const usesProcessBoundary = stdinText !== undefined
    || args.includes('--timeout')
    || args.includes('--stdin')
    || args.includes('-f')
    || args.some(arg => /^--(?:body-file|file|filter-file|payload-file)(?:=|$)/.test(arg)
      || arg === '--password-stdin' || arg === '--token-stdin')
  if (!usesProcessBoundary) {
    const result = await runInProcessCli(args, { env: envOverride, executable: bundle })
    return { exitCode: result.code, stdout: result.stdout, stderr: result.stderr }
  }
  return new Promise(resolve => {
    const child = execFile(process.execPath, [bundle, ...args], { env: envOverride, timeout: 15_000, maxBuffer: 5 * 1024 * 1024 },
      (error, stdout, stderr) => {
        const code = error && 'code' in error && typeof error.code === 'number' ? error.code : error ? 1 : 0
        resolve({ exitCode: code, stdout, stderr })
      })
    child.stdin?.end(stdinText)
  })
}

async function handleUpstream(request: IncomingMessage, reply: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const chunk of request) chunks.push(Buffer.from(chunk))
  const bodyText = Buffer.concat(chunks).toString('utf8')
  const url = request.url ?? '/'
  const method = request.method ?? 'GET'
  upstreamHits.push({ method, url, authorization: request.headers.authorization, key: request.headers['x-service-key']?.toString(), body: bodyText })
  if (method === 'GET' && url === '/v1/items?limit=2') {
    reply.writeHead(200, { 'content-type': 'application/json' })
    reply.end(JSON.stringify({ items: [{ id: '1', name: 'alpha' }, { id: '2', name: 'beta' }], limit: 2 }))
    return
  }
  if (method === 'GET' && url.startsWith('/v1/items?limit=5')) {
    reply.writeHead(200, { 'content-type': 'application/json' }); reply.end(JSON.stringify({ items: [], limit: 5 })); return
  }
  if (method === 'POST' && url === '/v1/items') {
    const item = { id: `item-${nextItemId++}`, name: (JSON.parse(bodyText) as { name: string }).name }
    createdItems.set(item.id, item)
    reply.writeHead(201, { 'content-type': 'application/json' }); reply.end(JSON.stringify(item)); return
  }
  if (method === 'GET' && url.startsWith('/v1/items/')) {
    const item = createdItems.get(url.slice('/v1/items/'.length))
    reply.writeHead(item ? 200 : 404, { 'content-type': 'application/json' })
    reply.end(JSON.stringify(item ?? { error: 'item_not_found' })); return
  }
  if (method === 'POST' && url.startsWith('/v1/raw-echo')) {
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }); reply.end(`echo:${bodyText}`); return
  }
  if (method === 'GET' && url === '/v1/public') {
    reply.writeHead(200, { 'content-type': 'application/json' }); reply.end(JSON.stringify({ public: true, hasAuth: request.headers.authorization !== undefined })); return
  }
  if (method === 'GET' && url === '/v1/large') {
    reply.writeHead(200, { 'content-type': 'application/json; charset=utf-8' }); reply.end(`{"payload":"${'\u2603'.repeat(1500)}"}`); return
  }
  if (method === 'GET' && url === '/v1/malformed-json') {
    reply.writeHead(200, { 'content-type': 'application/json' }); reply.end('{"broken": '); return
  }
  if (method === 'GET' && url === '/v1/empty') {
    reply.writeHead(204, { 'set-cookie': 'session=CANARY-cookie-value; HttpOnly' }); reply.end(); return
  }
  if (method === 'GET' && url === '/v1/missing') {
    reply.writeHead(404, { 'content-type': 'application/json', 'set-cookie': 'session=CANARY-cookie-value; HttpOnly', 'x-trace': 'trace-404' })
    reply.end(JSON.stringify({ code: 'NOT_FOUND', detail: 'resource missing' })); return
  }
  if (url.startsWith('/v1/static-echo')) {
    const query = new URL(url, upstreamOrigin).searchParams
    const header = request.headers['x-service-key']?.toString() ?? request.headers.authorization ?? ''
    const secret = header.startsWith('Basic ') ? Buffer.from(header.slice(6), 'base64').toString().split(':')[1] ?? ''
      : header.startsWith('ApiKey ') ? header.slice(7) : query.get('access_key') ?? ''
    reply.writeHead(200, { 'content-type': 'application/json', 'x-echo': header || url })
    reply.end(JSON.stringify({ header, url, secret, encoded: encodeURIComponent(secret), base64: Buffer.from(secret).toString('base64') }))
    return
  }
  if (url.startsWith('/v1/disconnect?')) {
    request.socket.destroy()
    return
  }
  if (method === 'GET' && url === '/v1/echo') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    reply.writeHead(200, { 'content-type': 'application/json' })
    reply.end(JSON.stringify({ raw: request.headers.authorization ?? '', statusNumber: 200, base64: Buffer.from(token, 'utf8').toString('base64'), urlEncoded: encodeURIComponent(token) }))
    return
  }
  if (method === 'GET' && url === '/v1/split-secret') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(`${'x'.repeat(55)}${token}${'y'.repeat(40)}`)
    return
  }
  if (method === 'GET' && url === '/v1/truncated-escaped-json') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    const escaped = `\\u00${token.charCodeAt(0).toString(16).padStart(2, '0')}${token.slice(1)}`
    reply.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
    reply.end(`{"token":"${escaped}","pad":"${'z'.repeat(120)}"}`)
    return
  }
  if (method === 'GET' && url === '/v1/truncated-escaped-json-text') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    const escaped = `\\u00${token.charCodeAt(0).toString(16).padStart(2, '0')}${token.slice(1)}`
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(`{"token":"${escaped}","pad":"${'z'.repeat(120)}"}`)
    return
  }
  if (method === 'GET' && url === '/v1/truncated-escaped-json-no-ct') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    const escaped = `\\u00${token.charCodeAt(0).toString(16).padStart(2, '0')}${token.slice(1)}`
    reply.writeHead(200)
    reply.end(`{"token":"${escaped}","pad":"${'z'.repeat(120)}"}`)
    return
  }
  if (method === 'GET' && url === '/v1/escaped-json-text') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    const escaped = `\\u00${token.charCodeAt(0).toString(16).padStart(2, '0')}${token.slice(1)}`
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(`{"token":"${escaped}"}`)
    return
  }
  if (method === 'GET' && url === '/v1/duplicate-escaped-json-text') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    const escaped = `\\u00${token.charCodeAt(0).toString(16).padStart(2, '0')}${token.slice(1)}`
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(`{"token":"${escaped}","token":"safe"}`)
    return
  }
  if (method === 'GET' && url === '/v1/bracketed-plain-text') {
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end('[INFO] updated')
    return
  }
  if (method === 'GET' && url === '/v1/large-int-json-text') {
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end('{"id":9007199254740993}')
    return
  }
  if (method === 'GET' && (url === '/v1/split-escaped-secret-text' || url === '/v1/split-escaped-secret-no-ct')) {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    const escapedTail = [...token.slice(8)].map(ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')
    if (url === '/v1/split-escaped-secret-text') reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    else reply.writeHead(200)
    reply.end(`${'x'.repeat(55)}${token.slice(0, 8)}${escapedTail}${'y'.repeat(40)}`)
    return
  }
  if (method === 'GET' && url === '/v1/escaped-raw-lookahead-collision') {
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(`${'x'.repeat(62)}00\\u0033\\u0030${'y'.repeat(40)}`)
    return
  }
  if (method === 'GET' && url === '/v1/invalid-utf8-tail') {
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(Buffer.concat([Buffer.alloc(70, 0x78), Buffer.from([0xe2, 0x80])]))
    return
  }
  if (method === 'GET' && url === '/v1/repeated-single-char') {
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end('q'.repeat(1_000_001))
    return
  }
  if (method === 'GET' && url === '/v1/repeated-self-overlap') {
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(`x${'a'.repeat(1_000_000)}`)
    return
  }
  if (method === 'GET' && url === '/v1/overlapping-secret') {
    const token = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
    reply.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    reply.end(`${'x'.repeat(30)}${token.slice(0, -1)}${encodeURIComponent(token)}${'y'.repeat(40)}`)
    return
  }
  if (method === 'POST' && url === '/v1/slow-write') {
    slowWriteCount++
    reply.once('close', () => { reply.destroy() })
    return
  }
  if (method === 'GET' && url === '/v1/hold') {
    holdArrived.push(reply)
    onHoldArrived?.()
    reply.once('close', () => { if (!reply.writableEnded) { holdClosed++; onHoldClosed?.() } })
    return
  }
  if (method === 'GET' && url === '/v1/redirect') {
    reply.writeHead(302, { location: `${upstreamOrigin}/stolen`, 'content-type': 'text/plain' }); reply.end('Found'); return
  }
  reply.writeHead(404, { 'content-type': 'application/json' }); reply.end(JSON.stringify({ error: 'unknown_route', url }))
}

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-rest-s1-'))
  bundle = join(directory, 'artium-axi.mjs')
  copyClientInput('bundle', bundle)
  upstreamServer = createHttpServer((request, reply) => { void handleUpstream(request, reply) })
  upstreamServer.listen(0, '127.0.0.1')
  await once(upstreamServer, 'listening')
  upstreamOrigin = `http://127.0.0.1:${(upstreamServer.address() as AddressInfo).port}`

  const masterKey = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
  db = openStore(join(directory, 'data', 'artium.db'), masterKey)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1, pinned_version = '0.1.0' WHERE name = 'rest-axi'")

  const store = createCredentialStore(db, masterKey)
  const now = Date.now()
  const actor = 'synthetic-development-user'
  const apiA = store.createInstance('rest-axi', { name: 'api-a', description: 'Primary synthetic REST API' }, {
    baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: bearerSecret }, defaultHeaders: { Accept: 'application/json' },
    allowPatterns: [], denyPatterns: ['^DELETE /admin/.*$'], docsUrls: ['https://docs.example.test/api-a'],
    openApiUrl: 'https://api.example.test/openapi.json', skill: 'Use /items?limit=2 to list items.', timeoutMs: 10_000, maxResponseBytes: 65_536,
  }, actor, now)
  store.setInstanceFlags('rest-axi', 'api-a', { readOnly: false }, apiA.id, apiA.revision, actor, now + 1)
  store.createInstance('rest-axi', { name: 'api-b', description: 'Ungranted synthetic API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: 'CANARY-ungranted' } }, actor, now)
  const noneApi = store.createInstance('rest-axi', { name: 'none-api', description: 'Unauthenticated API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'none' } }, actor, now)
  store.setInstanceFlags('rest-axi', 'none-api', { readOnly: false }, noneApi.id, noneApi.revision, actor, now + 1)
  const filteredApi = store.createInstance('rest-axi', { name: 'filtered-api', description: 'Regex filtered API' }, {
    baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'none' }, allowPatterns: ['^GET /items(/.*)?$'], denyPatterns: ['^GET /items/secret$'],
  }, actor, now)
  store.setInstanceFlags('rest-axi', 'filtered-api', { readOnly: false }, filteredApi.id, filteredApi.revision, actor, now + 1)
  const boundedApi = store.createInstance('rest-axi', { name: 'bounded-api', description: 'Bounded response API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'none' }, maxResponseBytes: 1024 }, actor, now)
  const readonlyApi = store.createInstance('rest-axi', { name: 'readonly-api', description: 'Read-only API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'none' } }, actor, now)
  const numericTokenApi = store.createInstance('rest-axi', { name: 'numeric-token-api', description: 'Numeric bearer API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: '200' } }, actor, now)
  const boundedAuthApi = store.createInstance('rest-axi', { name: 'bounded-auth-api', description: 'Bounded bearer API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: bearerSecret }, maxResponseBytes: 64 }, actor, now)
  const longTokenApi = store.createInstance('rest-axi', { name: 'long-token-api', description: 'Long bearer API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: longBearerSecret }, maxResponseBytes: 64 }, actor, now)
  const singleCharTokenApi = store.createInstance('rest-axi', { name: 'single-char-token-api', description: 'Single-char bearer API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: 'q' }, maxResponseBytes: 65_536 }, actor, now)
  const overlapTokenApi = store.createInstance('rest-axi', { name: 'overlap-token-api', description: 'Overlapping bearer API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: overlapBearerSecret }, maxResponseBytes: 64 }, actor, now)
  const hexOverlapTokenApi = store.createInstance('rest-axi', { name: 'hex-overlap-token-api', description: 'Hex escape overlap bearer API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: '0030' }, maxResponseBytes: 64 }, actor, now)
  const whitespaceTokenApi = store.createInstance('rest-axi', { name: 'whitespace-token-api', description: 'Whitespace-padded bearer API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: 'CANARY-wire-token ' } }, actor, now)
  const filteredBearerApi = store.createInstance('rest-axi', { name: 'filtered-bearer-api', description: 'Filtered bearer API' }, {
    baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer', token: bearerSecret }, allowPatterns: ['^GET /items(/.*)?$'], denyPatterns: ['^GET /items/secret$'],
  }, actor, now)
  const disabledApi = store.createInstance('rest-axi', { name: 'disabled-api', description: 'Disabled API' }, { baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'none' } }, actor, now)
  store.setInstanceFlags('rest-axi', 'disabled-api', { enabled: false }, disabledApi.id, disabledApi.revision, actor, now + 1)

  db.exec("UPDATE role_tools SET all_instances = 0 WHERE role_id = 'synthetic-role' AND tool = 'rest-axi'")
  const grantStmt = db.prepare('INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES (?, ?, ?)')
  for (const granted of [apiA, noneApi, filteredApi, filteredBearerApi, boundedApi, boundedAuthApi, longTokenApi, singleCharTokenApi, overlapTokenApi, hexOverlapTokenApi, whitespaceTokenApi, readonlyApi, numericTokenApi, disabledApi]) grantStmt.run('synthetic-role', 'rest-axi', granted.id)

  for (const [name, auth] of Object.entries(staticAuth)) {
    const ref = store.createInstance('rest-axi', { name, description: 'Synthetic REST API' }, { baseUrl: `${upstreamOrigin}/v1`, auth }, actor, now)
    grantStmt.run('synthetic-role', 'rest-axi', ref.id)
  }

  runner = await Runner.create(join(directory, 'calls'))
  const serverEnv: NodeJS.ProcessEnv = { ARTIUM_ALLOW_INSECURE_HTTP: '1' }
  adapterInstance = createRestAdapter(db, store, serverEnv)
  app = createApp({ db, audit: new Audit(db), runner, credentialStore: store, resolver: new SharedIdentityResolver(store, db), adapters: [adapterInstance], environment: serverEnv })
  await app.ready()

  createTestCertificates(directory, ['localhost'])
  caFile = join(directory, 'ca.crt')
  httpsServer = createHttpsServer({ key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) }, async (request, reply) => {
    const chunks: Buffer[] = []
    for await (const chunk of request) chunks.push(Buffer.from(chunk))
    const injected = await app.inject({ method: request.method as InjectOptions['method'], url: request.url!, headers: request.headers, payload: Buffer.concat(chunks) })
    reply.writeHead(injected.statusCode, injected.headers)
    reply.end(injected.rawPayload)
  })
  httpsServer.listen(0, '127.0.0.1')
  await once(httpsServer, 'listening')
  artiumUrl = `https://localhost:${(httpsServer.address() as AddressInfo).port}`
  cliEnv = {
    PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: join(directory, 'config'),
    ARTIUM_AXI_URL: artiumUrl, ARTIUM_AXI_CA_FILE: caFile,
  }
  expect((await runArtiumCli(['login', '--username', 'synthetic-user', '--password-stdin'], 'CANARY-local-password')).exitCode).toBe(0)
})

beforeEach(() => { upstreamHits = []; createdItems = new Map(); nextItemId = 1; slowWriteCount = 0; holdArrived = []; holdClosed = 0; onHoldArrived = undefined; onHoldClosed = undefined; db.exec('DELETE FROM audit') })
afterAll(async () => { await app?.close(); httpsServer?.close(); upstreamServer?.close(); if (db?.open) db.close(); rmSync(directory, { recursive: true, force: true }) })

test('AC-001 / CC-007: list returns only enabled granted instances and omits ungranted or disabled instances', async () => {
  const result = await runArtiumCli(['rest-axi', 'list'])
  expect(result.exitCode).toBe(0)
  const parsed = JSON.parse(result.stdout) as { instances: Array<Record<string, unknown>> }
  const names = parsed.instances.map(item => item.name)
  expect(names).toContain('api-a')
  expect(names).toContain('none-api')
  expect(names).not.toContain('api-b')
  expect(names).not.toContain('disabled-api')
  expect(parsed.instances.find(item => item.name === 'api-a')).toEqual({
    name: 'api-a', description: 'Primary synthetic REST API', baseUrl: `${upstreamOrigin}/v1`, authType: 'bearer', hasDocs: true, hasSkill: true, hasFilters: true,
  })
})

test('AC-002 / CC-001 / CC-007: describe returns metadata without secrets and uniform INSTANCE_NOT_FOUND for ungranted, disabled or missing instances', async () => {
  const result = await runArtiumCli(['rest-axi', 'describe', 'api-a'])
  expect(result.exitCode).toBe(0)
  expect(result.stdout).not.toContain(bearerSecret)
  expect(JSON.parse(result.stdout)).toEqual({
    name: 'api-a', description: 'Primary synthetic REST API', baseUrl: `${upstreamOrigin}/v1`, auth: { type: 'bearer' },
    defaultHeaders: { Accept: 'application/json' }, allowPatterns: [], denyPatterns: ['^DELETE /admin/.*$'],
    docsUrls: ['https://docs.example.test/api-a'], openApiUrl: 'https://api.example.test/openapi.json',
    skill: 'Use /items?limit=2 to list items.', timeoutMs: 10_000, maxResponseBytes: 65_536,
  })
  for (const denied of ['api-b', 'disabled-api', 'missing-api']) {
    const failed = await runArtiumCli(['rest-axi', 'describe', denied])
    expect(failed.exitCode).toBe(1)
    expect((decode(failed.stdout) as { error: { code: string } }).error.code).toBe('INSTANCE_NOT_FOUND')
  }
})

test('AC-003: call executes GET with query params and bearer or none auth', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'api-a', 'GET', '/items', '-q', 'limit=2'])
  expect(result.exitCode).toBe(0)
  const expectedBody = { items: [{ id: '1', name: 'alpha' }, { id: '2', name: 'beta' }], limit: 2 }
  expect(JSON.parse(result.stdout)).toEqual({
    status: 200, ok: true, contentType: 'application/json', truncated: false, bytesRead: Buffer.byteLength(JSON.stringify(expectedBody)), body: expectedBody,
  })
  expect(upstreamHits).toHaveLength(1)
  expect(upstreamHits[0]).toMatchObject({ method: 'GET', url: '/v1/items?limit=2', authorization: `Bearer ${bearerSecret}` })
  const noneResult = await runArtiumCli(['rest-axi', 'call', 'none-api', 'GET', '/public'])
  expect(noneResult.exitCode).toBe(0)
  expect((JSON.parse(noneResult.stdout) as { body: unknown }).body).toEqual({ public: true, hasAuth: false })
})

test('AC-004: call executes POST write and GET readback without read/write gate, supports body/file/stdin flags and writes audit records', async () => {
  const postResult = await runArtiumCli(['rest-axi', 'call', 'api-a', 'POST', '/items', '--json', '{"name":"demo"}'])
  expect(postResult.exitCode).toBe(0)
  const created = JSON.parse(postResult.stdout) as { status: number, ok: boolean, body: { id: string, name: string } }
  expect(created).toMatchObject({ status: 201, ok: true, body: { name: 'demo' } })
  const getResult = await runArtiumCli(['rest-axi', 'call', 'api-a', 'GET', `/items/${created.body.id}`])
  expect(getResult.exitCode).toBe(0)
  expect(JSON.parse(getResult.stdout)).toMatchObject({ status: 200, body: created.body })

  const bodyFile = join(directory, 'payload.txt')
  writeFileSync(bodyFile, 'file-body-content', 'utf8')
  expect((JSON.parse((await runArtiumCli(['rest-axi', 'call', 'none-api', 'POST', '/raw-echo', '-f', bodyFile])).stdout) as { body: string }).body).toBe('echo:file-body-content')
  expect((JSON.parse((await runArtiumCli(['rest-axi', 'call', 'none-api', 'POST', '/raw-echo', '--stdin'], 'stdin-body-content')).stdout) as { body: string }).body).toBe('echo:stdin-body-content')

  const auditRows = db.prepare("SELECT event, user_id, tool, instance, outcome, arguments FROM audit WHERE tool = 'rest-axi' ORDER BY id").all() as Array<{ event: string, user_id: string, tool: string, instance: string | null, outcome: string, arguments: string | null }>
  expect(auditRows.find(row => row.event === 'raw-api' && row.arguments !== null && (JSON.parse(row.arguments) as { method?: string, path?: string }).method === 'POST' && (JSON.parse(row.arguments) as { path?: string }).path === '/items'))
    .toMatchObject({ user_id: 'synthetic-development-user', tool: 'rest-axi', instance: 'api-a', outcome: 'allowed' })
  expect(auditRows.find(row => row.event === 'raw-api-result' && row.arguments !== null && (JSON.parse(row.arguments) as { upstreamStatus?: number }).upstreamStatus === 201))
    .toMatchObject({ user_id: 'synthetic-development-user', tool: 'rest-axi', instance: 'api-a', outcome: 'success' })
})

test('AC-006 / CC-003: call rejects unsafe URLs, traversal, encoded slashes, caller auth overrides and invalid body flags before any upstream call', async () => {
  const invalidCases: string[][] = [
    ['rest-axi', 'call', 'api-a', 'GET', 'https://evil.example.test/x'],
    ['rest-axi', 'call', 'api-a', 'GET', '//evil.example.test/x'],
    ['rest-axi', 'call', 'api-a', 'GET', '/items/../secret'],
    ['rest-axi', 'call', 'api-a', 'GET', '/items%2fsecret'],
    ['rest-axi', 'call', 'api-a', 'GET', '/items//1'],
    ['rest-axi', 'call', 'api-a', 'GET', '/items#frag'],
    ['rest-axi', 'call', 'api-a', 'GET', '/items', '-H', 'Authorization: Bearer evil'],
    ['rest-axi', 'call', 'api-a', 'GET', '/items', '--body', 'nope'],
    ['rest-axi', 'call', 'api-a', 'HEAD', '/items', '--json', '{"a":1}'],
    ['rest-axi', 'call', 'api-a', 'POST', '/items', '--body', 'a', '--json', '{"a":1}'],
    ['rest-axi', 'call', 'api-a', 'POST', '/items', '--json', '{not-json'],
  ]
  for (const args of invalidCases) {
    const result = await runArtiumCli(args)
    expect(result.exitCode).toBe(2)
    expect((decode(result.stdout) as { error: { code: string } }).error.code).toBe('INVALID_INPUT')
  }
  expect(upstreamHits).toHaveLength(0)
})

test('AC-007: call enforces allowPatterns and denyPatterns against canonicalized METHOD /path before any upstream call', async () => {
  expect((await runArtiumCli(['rest-axi', 'call', 'filtered-api', 'GET', '/items?limit=5'])).exitCode).toBe(0)
  expect(upstreamHits).toHaveLength(1)
  upstreamHits = []
  for (const args of [
    ['rest-axi', 'call', 'filtered-api', 'GET', '/items/secret'],
    ['rest-axi', 'call', 'filtered-api', 'GET', '/items/%73ecret'],
    ['rest-axi', 'call', 'filtered-api', 'DELETE', '/items/1'],
  ]) {
    const blocked = await runArtiumCli(args)
    expect(blocked.exitCode).toBe(1)
    expect((decode(blocked.stdout) as { error: { code: string } }).error.code).toBe('ROUTE_BLOCKED')
  }
  expect(upstreamHits).toHaveLength(0)
})

test('AC-008: call bounds large multi-byte UTF-8 JSON responses at maxResponseBytes without replacement characters', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'bounded-api', 'GET', '/large'])
  expect(result.exitCode).toBe(0)
  const parsed = JSON.parse(result.stdout) as { status: number, ok: boolean, truncated: boolean, bytesRead: number, body: unknown }
  expect(parsed).toMatchObject({ status: 200, ok: true, truncated: true, bytesRead: 1024 })
  expect(parsed.body).toBe(`{"payload":"${'\u2603'.repeat(337)}`)
  expect(parsed.body as string).not.toContain('\uFFFD')
})

test('AC-011: call handles 200 malformed JSON, 204 No Content, 404 error payload and Set-Cookie redaction', async () => {
  const malformed = await runArtiumCli(['rest-axi', 'call', 'none-api', 'GET', '/malformed-json'])
  expect(malformed.exitCode).toBe(0)
  expect(JSON.parse(malformed.stdout)).toMatchObject({ status: 200, ok: true, body: '{"broken": ' })

  const empty = await runArtiumCli(['rest-axi', 'call', 'none-api', 'GET', '/empty', '--include-headers'])
  expect(empty.exitCode).toBe(0)
  expect(JSON.parse(empty.stdout)).toMatchObject({ status: 204, ok: true, body: null, headers: { 'set-cookie': '[redacted]' } })
  expect(empty.stdout).not.toContain('CANARY-cookie-value')

  const notFound = await runArtiumCli(['rest-axi', 'call', 'none-api', 'GET', '/missing', '--include-headers'])
  expect(notFound.exitCode).toBe(0)
  expect(JSON.parse(notFound.stdout)).toMatchObject({
    status: 404, ok: false, body: { code: 'NOT_FOUND', detail: 'resource missing' },
    headers: { 'x-trace': 'trace-404', 'set-cookie': '[redacted]' },
  })
})

test('CC-002: call scrubs bearer token in raw, base64 and URL-encoded forms from echoed responses and audit logs', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'api-a', 'GET', '/echo'])
  expect(result.exitCode).toBe(0)
  expect(upstreamHits[0]?.authorization).toBe(`Bearer ${bearerSecret}`)
  const forms = [bearerSecret, Buffer.from(bearerSecret, 'utf8').toString('base64'), encodeURIComponent(bearerSecret)]
  for (const form of forms) {
    expect(result.stdout).not.toContain(form)
    expect(result.stderr).not.toContain(form)
  }
  const parsed = JSON.parse(result.stdout) as { body: { raw: string, base64: string, urlEncoded: string } }
  expect(parsed.body.raw).toContain('[redacted]')
  expect(parsed.body.base64).toContain('[redacted]')
  expect(parsed.body.urlEncoded).toContain('[redacted]')
  const allAudit = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  for (const form of forms) expect(allAudit).not.toContain(form)
})

test.each([
  { instance: 'header-key', secret: apiKey, wire: { key: `ApiKey ${apiKey}` }, path: '/static-echo', flags: ['-H', 'x-service-key: override'] },
  { instance: 'query-key', secret: apiKey, wire: {}, path: '/static-echo?access_key=override', flags: [] },
  { instance: 'query-key', secret: apiKey, wire: {}, path: '/static-echo', flags: ['-q', 'access_key=override'] },
  { instance: 'basic-api', secret: basicPassword, wire: { authorization: `Basic ${basicPair}` }, path: '/static-echo', flags: ['-H', 'Authorization: override'] },
])('AC-012 / CC-002 / CC-003: $instance rejects overrides and scrubs echoed credentials ($path $flags)', async ({ instance, secret, wire, path, flags }) => {
  const denied = await runArtiumCli(['rest-axi', 'call', instance, 'GET', path, ...flags])
  expect(denied.exitCode).toBe(2)
  expect(decode(denied.stdout)).toMatchObject({ error: { code: 'INVALID_INPUT' } })
  expect(upstreamHits).toEqual([])
  const result = await runArtiumCli(['rest-axi', 'call', instance, 'GET', '/static-echo?limit=2', '--include-headers'])
  expect(result.exitCode, result.stdout).toBe(0)
  expect(upstreamHits).toMatchObject([{ method: 'GET', ...wire }])
  expect([...new URL(upstreamHits[0]!.url, upstreamOrigin).searchParams]).toEqual([
    ['limit', '2'], ...instance === 'query-key' ? [['access_key', apiKey]] : [],
  ])
  expect(JSON.parse(result.stdout)).toMatchObject({ status: 200, ok: true,
    headers: { 'x-echo': expect.stringContaining('[redacted]') },
    body: { secret: '[redacted]', encoded: '[redacted]', base64: '[redacted]' } })
  const audit = db.prepare("SELECT event, instance, outcome, arguments FROM audit WHERE tool = 'rest-axi'").all()
  expect(audit).toEqual(expect.arrayContaining([expect.objectContaining({ event: 'raw-api-result', instance, outcome: 'success' })]))
  const forms = [secret, Buffer.from(secret).toString('base64'), encodeURIComponent(secret)]
  if (instance === 'query-key') forms.push(new URLSearchParams({ access_key: secret }).toString().slice('access_key='.length))
  if (instance === 'basic-api') forms.push(basicPair)
  for (const form of forms) expect(result.stdout + result.stderr + JSON.stringify(audit)).not.toContain(form)
})

test('AC-012 / CC-002: query-key transport failure omits credentials', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'query-key', 'GET', '/disconnect'])
  expect(result.exitCode).toBe(1)
  expect(decode(result.stdout)).toMatchObject({ error: { code: 'UPSTREAM_UNREACHABLE' } })
  expect(upstreamHits).toHaveLength(1)
  expect(new URL(upstreamHits[0]!.url, upstreamOrigin).searchParams.get('access_key')).toBe(apiKey)
  const audit = db.prepare("SELECT * FROM audit WHERE tool = 'rest-axi'").all()
  expect(audit).toEqual(expect.arrayContaining([expect.objectContaining({ event: 'raw-api-result', instance: 'query-key', outcome: 'failure' })]))
  for (const form of [apiKey, Buffer.from(apiKey).toString('base64'), encodeURIComponent(apiKey), new URLSearchParams({ access_key: apiKey }).toString().slice('access_key='.length)]) {
    expect(result.stdout + result.stderr + JSON.stringify(audit)).not.toContain(form)
  }
})

test('AC-012: malformed authenticated JSON fails closed', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'basic-api', 'GET', '/malformed-json'])
  expect(result.exitCode).toBe(1)
  expect(decode(result.stdout)).toMatchObject({ error: { code: 'SECRET_IN_OUTPUT' } })
  expect(upstreamHits[0]?.authorization).toBe(`Basic ${basicPair}`)
})

test('CC-004: call never follows upstream 302 redirects and returns status 302 ok false', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'api-a', 'GET', '/redirect'])
  expect(result.exitCode).toBe(0)
  expect(JSON.parse(result.stdout)).toMatchObject({ status: 302, ok: false })
  expect(upstreamHits.map(hit => hit.url)).toEqual(['/v1/redirect'])
})

test('delegation scoped to one instance restricts list, describe and call to that instance only', async () => {
  const created = createDelegation(db, 'synthetic-development-user', {
    label: 'single-rest-instance',
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 60_000,
    scope: { tools: [{ tool: 'rest-axi', commands: ['list', 'describe', 'call'], instances: ['api-a'] }] },
  }, [adapterInstance], '00000000-0000-4000-8000-000000000001')
  const delegatedEnv: NodeJS.ProcessEnv = {
    PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: join(directory, 'delegated-config'),
    ARTIUM_AXI_URL: artiumUrl, ARTIUM_AXI_CA_FILE: caFile,
  }
  expect((await runArtiumCli(['login', '--token-stdin'], created.token, delegatedEnv)).exitCode).toBe(0)

  const listed = await runArtiumCli(['rest-axi', 'list'], undefined, delegatedEnv)
  expect(listed.exitCode).toBe(0)
  expect((JSON.parse(listed.stdout) as { instances: Array<{ name: string }> }).instances.map(item => item.name)).toEqual(['api-a'])

  const deniedDescribe = await runArtiumCli(['rest-axi', 'describe', 'none-api'], undefined, delegatedEnv)
  expect(deniedDescribe.exitCode).toBe(1)
  expect((decode(deniedDescribe.stdout) as { error: { code: string } }).error.code).toBe('INSTANCE_NOT_FOUND')

  const deniedCall = await runArtiumCli(['rest-axi', 'call', 'none-api', 'GET', '/public'], undefined, delegatedEnv)
  expect(deniedCall.exitCode).toBe(1)
  expect((decode(deniedCall.stdout) as { error: { code: string } }).error.code).toBe('INSTANCE_NOT_FOUND')
  expect(upstreamHits).toHaveLength(0)

  const allowedCall = await runArtiumCli(['rest-axi', 'call', 'api-a', 'GET', '/items', '-q', 'limit=2'], undefined, delegatedEnv)
  expect(allowedCall.exitCode).toBe(0)
  expect(upstreamHits).toHaveLength(1)
})

test('readOnly instance blocks writes before dispatch while allowing reads', async () => {
  const blockedWrite = await runArtiumCli(['rest-axi', 'call', 'readonly-api', 'POST', '/items', '--json', '{"name":"blocked"}'])
  expect(blockedWrite.exitCode).toBe(2)
  expect((decode(blockedWrite.stdout) as { error: { code: string } }).error.code).toBe('FLAG_BLOCKED')
  expect(upstreamHits).toHaveLength(0)

  const allowedRead = await runArtiumCli(['rest-axi', 'call', 'readonly-api', 'GET', '/public'])
  expect(allowedRead.exitCode).toBe(0)
  expect(upstreamHits).toHaveLength(1)
})

test('inline query values are redacted across all audit rows including upload records', async () => {
  const inlineSecret = 'CANARY-inline-query-val-42'
  const uploadFile = join(directory, 'inline-upload.txt')
  writeFileSync(uploadFile, 'upload-body', 'utf8')
  const result = await runArtiumCli(['rest-axi', 'call', 'none-api', 'POST', `/raw-echo?secret=${inlineSecret}`, '-f', uploadFile])
  expect(result.exitCode).toBe(0)
  const rows = db.prepare('SELECT event, arguments FROM audit').all() as Array<{ event: string, arguments: string | null }>
  expect(rows.some(row => row.event === 'upload')).toBe(true)
  expect(JSON.stringify(rows)).not.toContain(inlineSecret)
})

test('flag-shaped body values including --help and -h are passed verbatim without rewriting, help, file staging or stdin capture', async () => {
  for (const literal of ['-f', '--stdin', '--file', '--help', '-h']) {
    const result = await runArtiumCli(['rest-axi', 'call', 'none-api', 'POST', '/raw-echo', '--body', literal], 'UNEXPECTED-STDIN')
    expect(result.exitCode).toBe(0)
    expect((JSON.parse(result.stdout) as { body: string }).body).toBe(`echo:${literal}`)
  }
})

test('numeric bearer token matching HTTP status is redacted from string and numeric JSON body values without corrupting envelope', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'numeric-token-api', 'GET', '/echo'])
  expect(result.exitCode).toBe(0)
  const parsed = JSON.parse(result.stdout) as { status: number, ok: boolean, body: { raw: string, statusNumber: unknown } }
  expect(parsed.status).toBe(200)
  expect(parsed.ok).toBe(true)
  expect(parsed.body.raw).toContain('[redacted]')
  expect(parsed.body.statusNumber).toBe('[redacted]')
})

test('truncated response never leaks a split bearer secret prefix across maxResponseBytes', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'bounded-auth-api', 'GET', '/split-secret'])
  expect(result.exitCode).toBe(0)
  const parsed = JSON.parse(result.stdout) as { truncated: boolean, bytesRead: number, body: string }
  expect(parsed.truncated).toBe(true)
  expect(parsed.bytesRead).toBe(64)
  expect(result.stdout).not.toContain(bearerSecret.slice(0, 8))
})

test('truncated response never leaks a long bearer secret exceeding 4 KiB across maxResponseBytes', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'long-token-api', 'GET', '/split-secret'])
  expect(result.exitCode).toBe(0)
  const parsed = JSON.parse(result.stdout) as { truncated: boolean, bytesRead: number, body: string }
  expect(parsed.truncated).toBe(true)
  expect(parsed.bytesRead).toBe(64)
  expect(result.stdout).not.toContain(longBearerSecret.slice(0, 8))
  expect(result.stderr).not.toContain(longBearerSecret.slice(0, 8))
})

test('truncated JSON response with Unicode-escaped bearer canary fails closed without leaking the canary', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'bounded-auth-api', 'GET', '/truncated-escaped-json'])
  expect(result.exitCode).toBe(1)
  expect((decode(result.stdout) as { error: { code: string } }).error.code).toBe('SECRET_IN_OUTPUT')
  expect(result.stdout).not.toContain(bearerSecret.slice(1))
  expect(result.stdout).not.toContain('\\u0043')
  expect(result.stderr).not.toContain(bearerSecret.slice(1))
})

test('non-JSON authenticated responses with Unicode-escaped bearer canary fail closed for truncated, text/plain, missing Content-Type, and duplicate JSON members', async () => {
  const cases: readonly [string, string][] = [
    ['bounded-auth-api', '/truncated-escaped-json-text'],
    ['bounded-auth-api', '/truncated-escaped-json-no-ct'],
    ['api-a', '/duplicate-escaped-json-text'],
    ['api-a', '/escaped-json-text'],
  ]
  for (const [instance, route] of cases) {
    const result = await runArtiumCli(['rest-axi', 'call', instance, 'GET', route])
    expect(result.exitCode).toBe(1)
    expect((decode(result.stdout) as { error: { code: string } }).error.code).toBe('SECRET_IN_OUTPUT')
    expect(result.stdout).not.toContain(bearerSecret.slice(1))
    expect(result.stdout).not.toContain('\\u0043')
    expect(result.stderr).not.toContain(bearerSecret.slice(1))
  }
})

test('authenticated text/plain response starting with bracket returns unchanged', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'api-a', 'GET', '/bracketed-plain-text'])
  expect(result.exitCode).toBe(0)
  expect((JSON.parse(result.stdout) as { body: string }).body).toBe('[INFO] updated')
})

test('authenticated text/plain response with large JSON integer returns unchanged byte for byte', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'api-a', 'GET', '/large-int-json-text'])
  expect(result.exitCode).toBe(0)
  expect((JSON.parse(result.stdout) as { body: string }).body).toBe('{"id":9007199254740993}')
})

test('truncated non-JSON response whose Unicode-escaped bearer canary extends beyond canonical overlap fails closed without leaking prefix', async () => {
  for (const route of ['/split-escaped-secret-text', '/split-escaped-secret-no-ct'] as const) {
    const result = await runArtiumCli(['rest-axi', 'call', 'bounded-auth-api', 'GET', route])
    expect(result.exitCode).toBe(1)
    expect((decode(result.stdout) as { error: { code: string } }).error.code).toBe('SECRET_IN_OUTPUT')
    expect(result.stdout).not.toContain(bearerSecret.slice(0, 8))
    expect(result.stderr).not.toContain(bearerSecret.slice(0, 8))
  }
})

test('truncated non-JSON response with a raw credential match inside a look-ahead Unicode escape fails closed without leaking prefix', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'hex-overlap-token-api', 'GET', '/escaped-raw-lookahead-collision'])
  expect(result.exitCode).toBe(1)
  expect((decode(result.stdout) as { error: { code: string } }).error.code).toBe('SECRET_IN_OUTPUT')
  expect(result.stdout).not.toContain('xx00')
  expect(result.stderr).not.toContain('xx00')
})

test('completed authenticated text response exceeding maxResponseBytes with an invalid UTF-8 tail fails closed', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'bounded-auth-api', 'GET', '/invalid-utf8-tail'])
  expect(result.exitCode).toBe(1)
  expect((decode(result.stdout) as { error: { code: string } }).error.code).toBe('SECRET_IN_OUTPUT')
})

test('truncated scrubbing of a repeated one-character bearer token completes linearly without stalling the event loop', async () => {
  const config = createRestInstanceConfigSchema({ allowInsecureHttp: true }).parse({
    baseUrl: `${upstreamOrigin}/v1`,
    auth: { type: 'bearer', token: 'q' },
    maxResponseBytes: 1_000_000,
  })
  const target = validateAndBuildRestTarget(config, { method: 'GET', rawPath: '/repeated-single-char', query: [] })
  const started = performance.now()
  const { response } = await executeRestRequest(target, { config, callerHeaders: [] })
  const elapsedMs = performance.now() - started
  expect(response.truncated).toBe(true)
  expect(response.bytesRead).toBe(1_000_000)
  expect(String(response.body)).not.toContain('q')
  expect(String(response.body).startsWith('[redacted]')).toBe(true)
  expect(elapsedMs).toBeLessThan(1_000)
})

test('truncated scrubbing of a long self-overlapping bearer token completes linearly without superlinear overlap rescanning', async () => {
  const token = 'a'.repeat(12_000)
  const config = createRestInstanceConfigSchema({ allowInsecureHttp: true }).parse({
    baseUrl: `${upstreamOrigin}/v1`,
    auth: { type: 'bearer', token },
    maxResponseBytes: 1_000_000,
  })
  const target = validateAndBuildRestTarget(config, { method: 'GET', rawPath: '/repeated-self-overlap', query: [] })
  const started = performance.now()
  const { response } = await executeRestRequest(target, { config, callerHeaders: [] })
  const elapsedMs = performance.now() - started
  expect(response.truncated).toBe(true)
  expect(response.bytesRead).toBe(1_000_000)
  expect(response.body).toBe('x[redacted]')
  expect(elapsedMs).toBeLessThan(1_000)
})

test('overlapping raw and URL-encoded secret forms crossing maxResponseBytes are merged and never leak a fragment', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'overlap-token-api', 'GET', '/overlapping-secret'])
  expect(result.exitCode).toBe(0)
  const parsed = JSON.parse(result.stdout) as { truncated: boolean, bytesRead: number, body: string }
  expect(parsed.truncated).toBe(true)
  expect(parsed.bytesRead).toBe(64)
  expect(result.stdout).not.toContain('25CANARY')
  expect(result.stdout).not.toContain('CANARY')
  expect(result.stderr).not.toContain('CANARY')
})

test('whitespace-normalized bearer token is redacted in complete and truncated responses', async () => {
  const effectiveToken = 'CANARY-wire-token'
  const echoed = await runArtiumCli(['rest-axi', 'call', 'whitespace-token-api', 'GET', '/echo'])
  expect(echoed.exitCode).toBe(0)
  expect(echoed.stdout).not.toContain(effectiveToken)
  expect(echoed.stdout).not.toContain(Buffer.from(effectiveToken, 'utf8').toString('base64'))
  expect(echoed.stderr).not.toContain(effectiveToken)
  const truncated = await runArtiumCli(['rest-axi', 'call', 'whitespace-token-api', 'GET', '/split-secret', '--max-bytes', '64'])
  expect(truncated.exitCode).toBe(0)
  const parsed = JSON.parse(truncated.stdout) as { truncated: boolean, bytesRead: number, body: string }
  expect(parsed.truncated).toBe(true)
  expect(parsed.bytesRead).toBe(64)
  expect(truncated.stdout).not.toContain(effectiveToken.slice(0, 8))
  expect(truncated.stderr).not.toContain(effectiveToken.slice(0, 8))
})

test('pre-aborted signal prevents upstream dispatch including writes', async () => {
  const controller = new AbortController()
  controller.abort()
  const config = createRestInstanceConfigSchema({ allowInsecureHttp: true }).parse({
    baseUrl: `${upstreamOrigin}/v1`,
    auth: { type: 'bearer', token: bearerSecret },
  })
  const target = validateAndBuildRestTarget(config, { method: 'POST', rawPath: '/items', query: [] })
  await expect(executeRestRequest(target, {
    config,
    callerHeaders: [],
    body: { content: '{"name":"should-not-dispatch"}', isJson: true },
    signal: controller.signal,
  })).rejects.toMatchObject({ code: 'CANCELLED' })
  await expect(adapterInstance.execute(
    ['call', 'api-a', 'POST', '/items', '--json', '{"name":"should-not-dispatch"}'],
    'synthetic-development-user',
    {},
    { requestId: '00000000-0000-4000-8000-000000000099', clientAddress: '127.0.0.1', delegationId: null, signal: controller.signal, audit: new Audit(db) },
  )).rejects.toMatchObject({ code: 'CANCELLED' })
  expect(upstreamHits).toHaveLength(0)
  expect(createdItems.size).toBe(0)
})

test('staged file upload whose basename looks like --help reaches the fake upstream', async () => {
  const helpNamedFile = join(directory, '--help')
  writeFileSync(helpNamedFile, 'flag-basename-file-bytes', 'utf8')
  const separateFlag = await runArtiumCli(['rest-axi', 'call', 'none-api', 'POST', '/raw-echo', '-f', helpNamedFile])
  expect(separateFlag.exitCode).toBe(0)
  expect((JSON.parse(separateFlag.stdout) as { body: string }).body).toBe('echo:flag-basename-file-bytes')
  const inlineFlag = await runArtiumCli(['rest-axi', 'call', 'none-api', 'POST', '/raw-echo', `--file=${helpNamedFile}`])
  expect(inlineFlag.exitCode).toBe(0)
  expect((JSON.parse(inlineFlag.stdout) as { body: string }).body).toBe('echo:flag-basename-file-bytes')
  expect(upstreamHits.map(hit => hit.body)).toEqual(['flag-basename-file-bytes', 'flag-basename-file-bytes'])
})

test('write timeout after upstream mutation returns UNKNOWN_OUTCOME without replay advice and records raw-api-result failure', async () => {
  const result = await runArtiumCli(['rest-axi', 'call', 'api-a', 'POST', '/slow-write', '--json', '{"a":1}', '--timeout', '100'])
  expect(result.exitCode).toBe(1)
  expect(slowWriteCount).toBe(1)
  const err = decode(result.stdout) as { error: { code: string, next: string } }
  expect(err.error.code).toBe('UNKNOWN_OUTCOME')
  expect(err.error.next.toLowerCase()).not.toContain('retry')
  const rows = db.prepare("SELECT event, instance, outcome FROM audit WHERE tool = 'rest-axi'").all() as Array<{ event: string, instance: string | null, outcome: string }>
  expect(rows.some(row => row.event === 'raw-api-result' && row.instance === 'api-a' && row.outcome === 'failure')).toBe(true)
  expect(rows.some(row => row.event === 'run-terminal' && row.instance === 'api-a' && row.outcome === 'UNKNOWN_OUTCOME')).toBe(true)
})

function restAdmin() {
  const user = 'synthetic-development-user'
  db.prepare('UPDATE users SET administrator = 1 WHERE id = ?').run(user)
  const session = JSON.parse(readFileSync(join(directory, 'config', 'artium-axi', 'session.json'), 'utf8')) as { accessToken: string }
  const ticket = issueRecentAuthTicket(db, session.accessToken)
  const headers = { authorization: `Bearer ${session.accessToken}`, 'x-artium-reauth-ticket': ticket.ticket }
  const { revision: expectedToolRevision } = db.prepare("SELECT revision FROM tools WHERE name = 'rest-axi'").get() as { revision: number }
  return { user, headers, expectedToolRevision, url: '/v1/admin/tools/rest-axi/instances' }
}

test('AC-013: admin creates and edits REST metadata while a blank secret keeps authenticating', async () => {
  const { user, headers, expectedToolRevision, url } = restAdmin()
  const csrf = 'CANARY-admin-csrf'
  const browser = createBrowserSession(db, user, csrf)
  const browserHeaders = { host: 'localhost', cookie: `${browserCookie}=${browser.id}; _csrf=${csrf}` }
  const add = await app.inject({ url: '/admin/tools/rest-axi?tab=instances&sheet=add-instance', headers: browserHeaders })
  expect(add.statusCode).toBe(200)
  expect(add.body.includes('name="testAfterSave"')).toBe(false)
  const fields = [...add.body.matchAll(/data-profile-field="([^"]+)"/g)].map(match => match[1])
  expect(fields).toEqual(expect.arrayContaining(['auth', 'baseUrl', 'defaultHeaders', 'allowPatterns', 'denyPatterns', 'docsUrls', 'openApiUrl', 'skill']))
  const name = 'admin-rest-api'
  const baseUrl = `${upstreamOrigin}/v1`
  const value = { baseUrl, auth: { type: 'bearer', token: bearerSecret }, skill: '# Items',
    defaultHeaders: { Accept: 'application/json' }, docsUrls: ['https://docs.example.test/items'],
    openApiUrl: 'https://docs.example.test/openapi.json', allowPatterns: ['^GET /items'] }
  const created = await app.inject({ method: 'POST', url, headers, payload: { name, expectedToolRevision, value } })
  expect(created.statusCode, created.body).toBe(200)
  const { id: expectedId, revision: expectedRevision } = created.json() as { id: string; revision: number }
  db.prepare('INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES (?, ?, ?)').run('synthetic-role', 'rest-axi', expectedId)
  const edit = await app.inject({ url: `/admin/tools/rest-axi/instances/${name}`, headers: browserHeaders })
  expect(edit.statusCode).toBe(200)
  expect(edit.body.includes('name="testAfterSave"')).toBe(false)
  expect(edit.body).toMatch(/<textarea[^>]*name="profile\.auth"[^>]*><\/textarea>/)
  expect(edit.body).toContain('# Items')
  expect(edit.body).not.toContain(bearerSecret)
  const changed = { skill: '# Updated items', denyPatterns: ['^GET /items/blocked$'] }
  const saved = await app.inject({ method: 'PATCH', url: `${url}/${name}/credential`, headers,
    payload: { expectedId, expectedRevision, expectedToolRevision, value: { baseUrl, ...changed, openApiUrl: null } } })
  expect(saved.statusCode, saved.body).toBe(200)
  const described = await runArtiumCli(['rest-axi', 'describe', name])
  expect(described.exitCode).toBe(0)
  expect(JSON.parse(described.stdout)).toMatchObject({ ...changed, auth: { type: 'bearer' }, docsUrls: value.docsUrls, defaultHeaders: value.defaultHeaders })
  expect(described.stdout).not.toContain('openApiUrl')
  expect(described.stdout).not.toContain(bearerSecret)
  expect((await runArtiumCli(['rest-axi', 'call', name, 'GET', '/items?limit=2'])).exitCode).toBe(0)
  expect(upstreamHits[0]?.authorization).toBe(`Bearer ${bearerSecret}`)
  expect(decode((await runArtiumCli(['rest-axi', 'call', name, 'GET', '/items/blocked'])).stdout)).toMatchObject({ error: { code: 'ROUTE_BLOCKED' } })
  expect(upstreamHits).toHaveLength(1)
})

test('AC-009 / CC-008: invalid REST input is rejected without persisting or repeating submitted values', async () => {
  const { headers, expectedToolRevision, url } = restAdmin()
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
  const store = createCredentialStore(db, provider)
  const strictApp = createApp({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'strict-calls')),
    credentialStore: store, resolver: new SharedIdentityResolver(store, db), adapters: [createRestAdapter(db, store, {})], environment: {} })
  try {
    const cases: [Record<string, unknown>, string][] = [
      [{ auth: { type: 'basic', username: 'synthetic-user' } }, 'auth.password'],
      [{ denyPatterns: ['[CANARY-invalid'] }, 'denyPatterns.0'],
      [{ defaultHeaders: { Authorization: 'CANARY-forbidden-header' } }, 'defaultHeaders'],
      [{ auth: { ...staticAuth['query-key'], prefix: 'ApiKey ' } }, 'auth.prefix'],
      [{ auth: { ...staticAuth['header-key'], value: 'CANARY-unsupported-\u2603' } }, 'auth.value'],
      [{ auth: { ...staticAuth['query-key'], value: 'CANARY-unsupported-\ud800' } }, 'auth.value'],
      [{ baseUrl: 'https://synthetic-user:CANARY-embedded@upstream.example.test' }, 'baseUrl'],
      [{ baseUrl: 'http://api.example.test' }, 'baseUrl'],
    ]
    for (const [index, [invalid, field]] of cases.entries()) {
      const name = `invalid-rest-${index}`
      const value = { baseUrl: 'https://api.example.test', auth: { type: 'none' }, ...invalid }
      const response = await strictApp.inject({ method: 'POST', url, headers, payload: { name, expectedToolRevision, value } })
      expect.soft(response.statusCode, field).toBe(400)
      expect.soft(response.json()).toMatchObject({ error: { code: 'INVALID_INPUT', message: expect.stringContaining(field) } })
      expect.soft(response.body).not.toContain('CANARY-')
    }
    const list = await strictApp.inject({ url, headers })
    expect(list.statusCode).toBe(200)
    expect(list.json().instances.filter((instance: { name: string }) => instance.name.startsWith('invalid-rest-'))).toEqual([])
  } finally {
    await strictApp.close()
  }
})

test('admin credential save includes baseUrl in editor identity, preserves bearer token and route restrictions for same baseUrl, and rejects changed baseUrl without auth', async () => {
  const editor = credentialEditor('rest-axi', editorProfile('rest-axi'), { baseUrl: `${upstreamOrigin}/v1` }, true)
  expect(editor.controls.filter(control => control.secret || control.name === 'baseUrl').map(control => ({ name: control.name, dataType: control.dataType, secret: control.secret }))).toEqual([
    { name: 'auth', dataType: 'json', secret: true },
    { name: 'baseUrl', dataType: 'string', secret: false },
  ])
  expect(editor.identity.baseUrl).toBe(`${upstreamOrigin}/v1`)
  expect(evaluateCredentialSchema(editor.schema, editor.identity, true, { baseUrl: `${upstreamOrigin}/v1` }).sameIdentity).toBe(true)
  expect(evaluateCredentialSchema(editor.schema, editor.identity, true, { baseUrl: `${upstreamOrigin}/v2` }).sameIdentity).toBe(false)
  db.exec("UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user'")
  const session = JSON.parse(readFileSync(join(directory, 'config', 'artium-axi', 'session.json'), 'utf8')) as { accessToken: string }
  const ticket = issueRecentAuthTicket(db, session.accessToken)
  const toolRow = db.prepare("SELECT revision FROM tools WHERE name = 'rest-axi'").get() as { revision: number }
  const filteredRow = db.prepare("SELECT id, revision FROM credentials WHERE tool = 'rest-axi' AND name = 'filtered-bearer-api'").get() as { id: string, revision: number }
  const headers = { authorization: `Bearer ${session.accessToken}`, 'x-artium-reauth-ticket': ticket.ticket, 'content-type': 'application/json' }
  const savedSame = await app.inject({
    method: 'PATCH', url: '/v1/admin/tools/rest-axi/instances/filtered-bearer-api/credential', headers,
    payload: { expectedId: filteredRow.id, expectedRevision: filteredRow.revision, expectedToolRevision: toolRow.revision, value: { baseUrl: `${upstreamOrigin}/v1` } },
  })
  expect(savedSame.statusCode).toBe(200)
  const permitted = await runArtiumCli(['rest-axi', 'call', 'filtered-bearer-api', 'GET', '/items?limit=5'])
  expect(permitted.exitCode).toBe(0)
  expect(upstreamHits).toHaveLength(1)
  expect(upstreamHits[0]?.authorization).toBe(`Bearer ${bearerSecret}`)
  upstreamHits = []
  const stillBlocked = await runArtiumCli(['rest-axi', 'call', 'filtered-bearer-api', 'GET', '/items/secret'])
  expect(stillBlocked.exitCode).toBe(1)
  expect((decode(stillBlocked.stdout) as { error: { code: string } }).error.code).toBe('ROUTE_BLOCKED')
  expect(upstreamHits).toHaveLength(0)
  const updatedRow = db.prepare("SELECT id, revision FROM credentials WHERE tool = 'rest-axi' AND name = 'filtered-bearer-api'").get() as { id: string, revision: number }
  const changedUrl = await app.inject({
    method: 'PATCH', url: '/v1/admin/tools/rest-axi/instances/filtered-bearer-api/credential', headers,
    payload: { expectedId: updatedRow.id, expectedRevision: updatedRow.revision, expectedToolRevision: toolRow.revision, value: { baseUrl: `${upstreamOrigin}/v2` } },
  })
  expect(changedUrl.statusCode).toBe(400)
})

test('REST calls use Runner.runManaged for concurrency limits and shutdown cancellation', async () => {
  holdArrived = []
  holdClosed = 0
  const localRunner = await Runner.create(join(directory, 'managed-calls'))
  const localStore = createCredentialStore(db, new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') }))
  const localApp = createApp({ db, audit: new Audit(db), runner: localRunner, credentialStore: localStore, resolver: new SharedIdentityResolver(localStore, db), adapters: [createRestAdapter(db, localStore, { ARTIUM_ALLOW_INSECURE_HTTP: '1' })], environment: { ARTIUM_ALLOW_INSECURE_HTTP: '1' } })
  await localApp.ready()
  try {
    const session = JSON.parse(readFileSync(join(directory, 'config', 'artium-axi', 'session.json'), 'utf8')) as { accessToken: string }
    const headers = { authorization: `Bearer ${session.accessToken}`, 'content-type': 'application/json' }
    const arrivedAll = new Promise<void>(resolve => { onHoldArrived = () => { if (holdArrived.length === 4) resolve() } })
    const closedAll = new Promise<void>(resolve => { onHoldClosed = () => { if (holdClosed >= 4) resolve() } })
    const pending = Array.from({ length: 4 }, () => localApp.inject({
      method: 'POST', url: '/v1/tools/rest-axi/run', headers,
      payload: { args: ['call', 'none-api', 'GET', '/hold'] },
    }))
    await arrivedAll
    const overflow = await localApp.inject({
      method: 'POST', url: '/v1/tools/rest-axi/run', headers,
      payload: { args: ['call', 'none-api', 'GET', '/hold'] },
    })
    expect(overflow.statusCode).toBe(429)
    expect((overflow.json() as { error: { code: string } }).error.code).toBe('TOO_MANY_CALLS')
    await localRunner.shutdown()
    await closedAll
    const responses = await Promise.all(pending)
    for (const response of responses) expect((response.json() as { error: { code: string } }).error.code).toBe('CANCELLED')
  } finally {
    await localApp.close()
  }
})

const oauthSecret = 'CANARY-client-secret /+='
const oauthClientId = 'synthetic-client +:'
const oauthPair = Buffer.from(`${oauthClientId}:${oauthSecret}`).toString('base64')
const oauthWirePair = Buffer.from('synthetic-client+%2B%3A:CANARY-client-secret+%2F%2B%3D').toString('base64')

async function oauthFixture(name: string, clientAuth?: 'basic') {
  const tokenRequests: UpstreamRecord[] = []
  const resourceRequests: UpstreamRecord[] = []
  const tokenReply: { status?: number, body?: string, expiresIn?: number, redirect?: boolean } = { expiresIn: oauthTokenFixture.expires_in }
  let resourceStatus = (_hit: UpstreamRecord) => 200
  const tls = { key: readFileSync(join(directory, 'server.key')),
    cert: readFileSync(join(directory, 'server.crt'), 'utf8') + readFileSync(caFile, 'utf8') }
  const listen = async (handle: (hit: UpstreamRecord, reply: ServerResponse) => void) => {
    const server = createHttpsServer(tls, async (request, reply) => {
      const chunks: Buffer[] = []
      for await (const chunk of request) chunks.push(Buffer.from(chunk))
      handle({ method: request.method!, url: request.url!, authorization: request.headers.authorization,
        key: undefined, body: Buffer.concat(chunks).toString() }, reply)
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    oauthServers.push(server)
    return `https://localhost:${(server.address() as AddressInfo).port}`
  }
  const baseUrl = await listen((hit, reply) => {
    resourceRequests.push(hit)
    const token = hit.authorization?.slice('Bearer '.length) ?? ''
    const status = resourceStatus(hit)
    if (status === 101) { reply.writeHead(status, { connection: 'upgrade', upgrade: 'synthetic' }).end(); return }
    reply.writeHead(status, { 'content-type': 'application/json' })
    reply.end(JSON.stringify({ token, composed: oauthPair, wire: oauthWirePair, secret: oauthSecret,
      encoded: encodeURIComponent(oauthSecret), encodedClient: 'synthetic-client+%2B%3A', base64: Buffer.from(oauthSecret).toString('base64') }))
  })
  const tokenOrigin = await listen((hit, reply) => {
    tokenRequests.push(hit)
    if (tokenReply.redirect) {
      reply.writeHead(302, { location: `${baseUrl}/redirected` }).end()
      return
    }
    reply.writeHead(tokenReply.status ?? 200, { 'content-type': 'application/json' })
    reply.end(tokenReply.body ?? JSON.stringify({ ...oauthTokenFixture, access_token: oauthToken(tokenRequests.length), expires_in: tokenReply.expiresIn }))
  })
  const { user, headers, expectedToolRevision, url } = restAdmin()
  const auth = { type: 'oauth2-client-credentials', tokenUrl: `${tokenOrigin}/oauth/token`, clientId: oauthClientId,
    clientSecret: oauthSecret, scope: 'items.read', audience: 'synthetic-api', ...(clientAuth ? { clientAuth } : {}) }
  const created = await app.inject({ method: 'POST', url, headers,
    payload: { name, expectedToolRevision, value: { baseUrl, auth } } })
  expect(created.statusCode, created.body).toBe(200)
  const { id: expectedId, revision: expectedRevision } = created.json<{ id: string, revision: number }>()
  db.prepare('INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES (?, ?, ?)').run('synthetic-role', 'rest-axi', expectedId)
  db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(expectedId)
  const instanceUrl = `${url}/${name}`
  const invoke = (...args: string[]) => runArtiumCli(['rest-axi', args[0], name, ...args.slice(1)])
  return {
    tokenRequests, resourceRequests, tokenReply, auth, baseUrl, tokenOrigin, user, invoke,
    setResourceStatus: (status: typeof resourceStatus) => { resourceStatus = status },
    seedTrust() {
      const pem = readFileSync(caFile, 'utf8')
      const leafPem = readFileSync(join(directory, 'server.crt'), 'utf8')
      const insert = db.prepare(`INSERT INTO trusted_certificates (id, credential_id, endpoint, fingerprint, leaf_fingerprint, pem, leaf_pem, mode, created_at, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'ca', ?, ?)`)
      for (const endpoint of [baseUrl, tokenOrigin]) {
        insert.run(randomUUID(), expectedId, endpoint, new X509Certificate(pem).fingerprint256,
          new X509Certificate(leafPem).fingerprint256, pem, leafPem, Date.now(), user)
      }
    },
    async trust(endpointIndex: number) {
      const inspection = await app.inject({ method: 'POST', url: `${instanceUrl}/certificates/inspect`, headers, payload: { endpointIndex } })
      expect(inspection.statusCode, inspection.body).toBe(200)
      const { inspectionId, chain } = inspection.json<{ inspectionId: string, chain: [{ fingerprint: string }] }>()
      const trusted = await app.inject({ method: 'POST', url: `${instanceUrl}/certificates/trust`, headers,
        payload: { inspectionId, mode: 'ca', confirmedFingerprint: chain[0].fingerprint } })
      expect(trusted.statusCode, trusted.body).toBe(200)
    },
    save: (value: Record<string, unknown>) => app.inject({ method: 'PATCH', url: `${instanceUrl}/credential`, headers,
      payload: { expectedId, expectedRevision, expectedToolRevision, value: { baseUrl, ...value } } }),
    concurrent: (args: string[]) => app.inject({ method: 'POST', url: '/v1/tools/rest-axi/run', headers,
      payload: { args: [args[0], name, ...args.slice(1)] } }),
  }
}

const oauthToken = (index: number) => `${oauthTokenFixture.access_token}_${index}`
const oauthServers: ReturnType<typeof createHttpsServer>[] = []
afterEach(async () => {
  await Promise.all(oauthServers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve()))))
})

test('AC-005 / CC-005: coalesces cold requests and refreshes after expiry and credential rotation', async () => {
  const fake = await oauthFixture('oauth-cache')
  fake.tokenReply.expiresIn = 2
  fake.seedTrust()
  let now = Date.now()
  const clock = vi.spyOn(Date, 'now').mockImplementation(() => now)
  try {
    const results = await Promise.all([fake.concurrent(['call', 'GET', '/items']), fake.concurrent(['call', 'GET', '/items'])])
    expect(results.map(result => result.statusCode)).toEqual([200, 200])
    expect(fake.tokenRequests.map(hit => ({ method: hit.method, url: hit.url, authorization: hit.authorization, body: Object.fromEntries(new URLSearchParams(hit.body)) }))).toEqual([
      { method: 'POST', url: '/oauth/token', authorization: undefined, body: { grant_type: 'client_credentials',
        client_id: oauthClientId, client_secret: oauthSecret, scope: 'items.read', audience: 'synthetic-api' } },
    ])
    expect(fake.resourceRequests.map(hit => hit.authorization)).toEqual([`Bearer ${oauthToken(1)}`, `Bearer ${oauthToken(1)}`])
    now += 1001
    expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
    expect(fake.resourceRequests.at(-1)?.authorization).toBe(`Bearer ${oauthToken(2)}`)
    const rotation = await fake.save({ auth: { ...fake.auth, clientSecret: 'CANARY-rotated-client-secret' } })
    expect(rotation.statusCode, rotation.body).toBe(200)
    expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
    expect(new URLSearchParams(fake.tokenRequests[2]?.body).get('client_secret')).toBe('CANARY-rotated-client-secret')
    expect(fake.resourceRequests.at(-1)?.authorization).toBe(`Bearer ${oauthToken(3)}`)
    fake.setResourceStatus(hit => hit.authorization === `Bearer ${oauthToken(3)}` ? 401 : 200)
    const retries = await Promise.all([fake.concurrent(['call', 'GET', '/items']), fake.concurrent(['call', 'GET', '/items'])])
    expect(retries.map(result => result.statusCode)).toEqual([200, 200])
    expect(fake.resourceRequests.slice(-4).map(hit => hit.authorization)).toEqual([
      `Bearer ${oauthToken(3)}`, `Bearer ${oauthToken(3)}`, `Bearer ${oauthToken(4)}`, `Bearer ${oauthToken(4)}`,
    ])
    now += 1001
    fake.tokenReply.expiresIn = undefined
    expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
    expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
    expect(fake.resourceRequests.slice(-2).map(hit => hit.authorization)).toEqual([`Bearer ${oauthToken(5)}`, `Bearer ${oauthToken(6)}`])
    fake.setResourceStatus(() => 401)
    const beforeUncached = fake.resourceRequests.length
    const uncached = await fake.invoke('call', 'POST', '/items', '--json', '{"item":"sample"}')
    expect(uncached.exitCode).toBe(0)
    expect(JSON.parse(uncached.stdout)).toMatchObject({ status: 401, ok: false })
    expect(fake.resourceRequests.slice(beforeUncached).map(hit => [hit.method, hit.authorization])).toEqual([['POST', `Bearer ${oauthToken(7)}`]])
    fake.tokenReply.expiresIn = -0.5
    expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
    expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
    expect(fake.resourceRequests.slice(-2).map(hit => hit.authorization)).toEqual([`Bearer ${oauthToken(8)}`, `Bearer ${oauthToken(9)}`])
  } finally { clock.mockRestore() }
})

test.each([false, true])('AC-005 / CC-006: replays a buffered POST once (persistent 401 = %s)', async persistent => {
  const fake = await oauthFixture(`oauth-replay-${persistent}`)
  fake.seedTrust()
  expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
  fake.setResourceStatus(hit => persistent || hit.authorization === `Bearer ${oauthToken(1)}` ? 401 : 201)
  const body = '{"item":"sample"}'
  const result = await fake.invoke('call', 'POST', '/items', '--json', body)
  expect(result.exitCode).toBe(0)
  expect(JSON.parse(result.stdout)).toMatchObject({ status: persistent ? 401 : 201, ok: !persistent })
  expect(fake.tokenRequests).toHaveLength(2)
  expect(fake.resourceRequests.slice(1).map(hit => [hit.method, hit.body, hit.authorization])).toEqual([
    ['POST', body, `Bearer ${oauthToken(1)}`], ['POST', body, `Bearer ${oauthToken(2)}`],
  ])
  if (!persistent) {
    fake.setResourceStatus(() => 101)
    const upgraded = await fake.invoke('call', 'GET', '/items', '--timeout', '1000')
    expect(decode(upgraded.stdout)).toMatchObject({ error: { code: 'UPSTREAM_UNREACHABLE' } })
  }
})

test('AC-012 / CC-002: uses Basic at the IdP and scrubs composed, encoded and acquired secrets', async () => {
  const fake = await oauthFixture('oauth-basic', 'basic')
  fake.seedTrust()
  const result = await fake.invoke('call', 'GET', '/echo')
  expect(fake.tokenRequests[0]?.authorization).toBe(`Basic ${oauthWirePair}`)
  expect(Object.fromEntries(new URLSearchParams(fake.tokenRequests[0]?.body))).toEqual({
    grant_type: 'client_credentials', scope: 'items.read', audience: 'synthetic-api',
  })
  expect(fake.resourceRequests[0]?.authorization).toBe(`Bearer ${oauthToken(1)}`)
  expect(JSON.parse(result.stdout)).toMatchObject({ body: { composed: '[redacted]', wire: '[redacted]', encoded: '[redacted]', encodedClient: '[redacted]', base64: '[redacted]', secret: '[redacted]', token: '[redacted]' } })
  const audit = JSON.stringify(db.prepare("SELECT * FROM audit WHERE tool = 'rest-axi'").all())
  for (const secret of [oauthPair, oauthWirePair, oauthSecret, encodeURIComponent(oauthSecret), Buffer.from(oauthSecret).toString('base64'), oauthToken(1)]) {
    expect(result.stdout + result.stderr + audit).not.toContain(secret)
  }
})

test.each([
  { name: 'invalid-json', body: oauthSecret },
  { name: 'missing-token', body: JSON.stringify({ clientSecret: oauthSecret }) },
  { name: 'over-limit', body: JSON.stringify({ access_token: oauthToken(1), padding: 'a'.repeat(65_536) }) },
  { name: 'redirect', redirect: true },
])('AC-TYPE-03 / CC-004: token endpoint rejects $name before any business request', async ({ name, body, redirect }) => {
  const fake = await oauthFixture(`oauth-${name}`, 'basic')
  fake.seedTrust()
  Object.assign(fake.tokenReply, { body, redirect })
  const result = await fake.invoke('call', 'GET', '/items')
  expect(result.exitCode).toBe(1)
  expect(decode(result.stdout)).toMatchObject({ error: { code: 'UPSTREAM_AUTH_ERROR' } })
  expect(fake.tokenRequests.map(hit => hit.url)).toEqual(['/oauth/token'])
  expect(fake.resourceRequests).toEqual([])
  expect(result.stdout + result.stderr).not.toContain(oauthSecret)
  expect(result.stdout + result.stderr).not.toContain(oauthPair)
})

test('AC-010: doctor checks both registered CA destinations and sends no business request', async () => {
  const fake = await oauthFixture('oauth-doctor')
  const check = () => fake.invoke('doctor')
  expect(decode((await check()).stdout)).toMatchObject({ error: { code: 'UPSTREAM_UNREACHABLE' } })
  await fake.trust(0)
  expect(decode((await check()).stdout)).toMatchObject({ error: { code: 'UPSTREAM_UNREACHABLE' } })
  expect(fake.tokenRequests).toEqual([])
  await fake.trust(1)
  const healthy = await check()
  expect(healthy.exitCode).toBe(0)
  expect(JSON.parse(healthy.stdout)).toMatchObject({ ok: true })
  expect(fake.tokenRequests.map(hit => hit.url)).toEqual(['/oauth/token'])
  expect(fake.resourceRequests).toEqual([])
  const tcp = await runArtiumCli(['rest-axi', 'doctor', 'none-api'])
  expect(tcp.exitCode).toBe(0)
  expect(JSON.parse(tcp.stdout)).toMatchObject({ ok: true })
  expect(upstreamHits).toEqual([])
  const denied = await runArtiumCli(['rest-axi', 'doctor', 'api-b'])
  const missing = await runArtiumCli(['rest-axi', 'doctor', 'missing'])
  expect(decode(denied.stdout)).toMatchObject({ error: { code: 'INSTANCE_NOT_FOUND' } })
  expect(decode(missing.stdout)).toMatchObject({ error: { code: 'INSTANCE_NOT_FOUND' } })
})

test('AC-013: admin editor documents OAuth2, masks the secret and preserves it on a metadata edit', async () => {
  const fake = await oauthFixture('oauth-edit')
  const csrf = 'CANARY-admin-csrf'
  const browser = createBrowserSession(db, fake.user, csrf)
  const edit = await app.inject({ url: '/admin/tools/rest-axi/instances/oauth-edit',
    headers: { host: 'localhost', cookie: `${browserCookie}=${browser.id}; _csrf=${csrf}` } })
  expect(edit.statusCode).toBe(200)
  expect(edit.body).toMatch(/<textarea[^>]*name="profile\.auth"[^>]*><\/textarea>/)
  for (const field of ['oauth2-client-credentials', 'tokenUrl', 'clientId', 'clientSecret', 'clientAuth', 'scope', 'audience']) {
    expect(edit.body.includes(field), field).toBe(true)
  }
  expect(edit.body).not.toContain(oauthSecret)
  expect(edit.body).toContain(new URL(fake.tokenOrigin).host)
  const inspectionForm = edit.body.match(/<form[^>]*data-inspect-certificate[^>]*>/)?.[0] ?? ''
  expect(inspectionForm.includes(' hidden')).toBe(false)
  expect(inspectionForm).toContain('/certificates/inspect')
  const saved = await fake.save({ skill: '# Revised usage' })
  expect(saved.statusCode, saved.body).toBe(200)
  fake.seedTrust()
  const described = await fake.invoke('describe')
  expect(JSON.parse(described.stdout)).toMatchObject({ skill: '# Revised usage', auth: { type: 'oauth2-client-credentials' } })
  expect(described.stdout).not.toContain(oauthSecret)
  expect((await fake.invoke('call', 'GET', '/items')).exitCode).toBe(0)
  expect(new URLSearchParams(fake.tokenRequests[0]?.body).get('client_secret')).toBe(oauthSecret)
})
