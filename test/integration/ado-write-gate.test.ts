import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { toolRunPlugin } from '../../src/server/routes/tool-run.js'
import { createPluginApp } from '../fixtures/plugin-app.js'
import { createAdoAdapter } from '../../src/server/adapters/ado.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { allowRawApi, issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: ReturnType<typeof openStore>
let app: ReturnType<typeof createPluginApp>
let headers: Record<string, string>
let adapter: ReturnType<typeof createAdoAdapter>

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-ado-gate-'))
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  db = openStore(join(directory, 'artium.db'), provider)
  const store = createCredentialStore(db, provider)
  await seedToolUser(db)
  allowRawApi(db, 'ado-axi')
  store.replaceCredential('ado-axi', { org: 'synthetic-org', project: 'Synthetic Project', auth: 'pat',
    token: 'CANARY-ado-pat', allowWrites: true }, 0, 'synthetic-development-user', Date.now())
  db.exec(`UPDATE tools SET enabled = 1, native_settings = '{"allowWrites":true}' WHERE name = 'ado-axi'`)
  adapter = createAdoAdapter(new EmbeddedSecretSource(store))
  const prepare = adapter.prepare.bind(adapter)
  adapter.prepare = async (...input) => {
    const call = await prepare(...input)
    return { ...call, executable: process.execPath,
      args: [join(process.cwd(), 'test/fake-tool/ado-gate-child.ts'), ...call.args],
      environment: { ...call.environment, ARTIUM_TEST_ADO_RECORD: join(directory, 'children.jsonl') } }
  }
  const runner = await Runner.create(join(directory, 'calls'))
  app = createPluginApp({ db, audit: new Audit(db, Date.now, () => {}), environment: {},
    mount: shell => shell.mount(toolRunPlugin, { runner, adapters: [adapter], resolver: new SharedIdentityResolver(store, db) }) })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }
  // Ambient server settings must never unlock a read child.
  vi.stubEnv('ADO_AXI_WRITES', '1')
  vi.stubEnv('ADO_AXI_READ_ONLY', '0')
})

afterEach(async () => {
  vi.unstubAllEnvs()
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

const run = (args: (string | null)[], extra = {}) => app.inject({ method: 'POST', url: '/v1/tools/ado-axi/run', headers,
  payload: { args, ...extra } })

test.each(['project list', 'query run synthetic-query', 'area list', 'iteration list', 'work-item link types',
  'security group list', 'service-endpoint list', 'variable-group list', 'agent list --pool 1', 'pool list', 'queue list',
  'user list', 'team list', 'repo policy list', 'pipeline show 7', 'pipeline variable list --pipeline 7',
  'pipeline release list', 'pipeline folder list', 'pipeline runs artifact list 8', 'work-item delete --help',
  'wiki list', 'wiki page get --wiki Synthetic.wiki --path /Home', 'api _apis/wiki/wikis --paginate'])(
  '%s runs a child without the write switch even when server writes are enabled', async command => {
    const result = await run(command.split(' '))
    expect(result.json(), result.body).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"true"}\n' })
  })

test.each([
  ['work-item', 'update', '42', '--title', 'Synthetic title'],
  ['work-item', 'delete', '42', '--if-rev', '3'],
  ['wi', 'delete', '42', '--if-rev', '3', '--destroy', '--confirm-destroy'],
  ['work-item', 'links', 'remove', '42', '--index', '0', '--if-rev', '3'],
  ['pipeline', 'create', '--definition', '{"name":"Synthetic"}'],
  ['pipeline', 'update', '7', '--definition', '{"name":"Synthetic"}'],
  ['pipeline', 'delete', '7', '--if-rev', '3', '--confirm-delete'],
  ['pipeline', 'build', 'cancel', '8'],
  ['pipeline', 'build', 'tag', 'add', '8', '--tag', 'Synthetic'],
  ['pipeline', 'runs', 'tag', 'remove', '8', '--tag', 'Synthetic'],
  ['pipeline', 'folder', 'create', '--path', '\\Synthetic'],
  ['pipeline', 'folder', 'delete', '--path', '\\Synthetic', '--confirm-delete'],
  ['pipeline', 'release', 'create', '--definition', '7'],
  ['repo', 'create', '--name', 'Synthetic'],
  ['repo', 'update', '--repo', 'Synthetic', '--disabled', 'true'],
  ['repo', 'delete', '--repo', 'Synthetic', '--confirm-delete'],
  ['repo', 'import', '--repo', 'Synthetic', '--source-url', 'https://git.test/synthetic.git'],
  ['repo', 'policy', 'create', '--policy-json', '{}'],
  ['repo', 'policy', 'update', '7', '--policy-json', '{}'],
  ['repo', 'policy', 'delete', '7', '--if-rev', '3', '--confirm-delete'],
  ['wiki', 'page', 'create', '--wiki', 'Synthetic.wiki', '--path', '/Home', '--content', '# Synthetic'],
  ['wiki', 'page', 'update', '--wiki', 'Synthetic.wiki', '--path', '/Home', '--content', '# Synthetic'],
].map(args => [args]))('%j only reaches the child with the write switch after host authorization', async args => {
  db.exec("UPDATE tools SET native_settings = '{}' WHERE name = 'ado-axi'")
  expect((await run(args)).json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
  db.exec(`UPDATE tools SET native_settings = '{"allowWrites":true}' WHERE name = 'ado-axi'`)
  const result = await run(args)
  expect(result.json(), result.body).toMatchObject({ exitCode: 0, stdout: '{"writes":"1","readOnly":null}\n' })
  expect(readFileSync(join(directory, 'children.jsonl'), 'utf8')).toBe('{"writes":"1","readOnly":null}\n')
})

test.each([
  { args: ['project', 'list'], environment: { ADO_AXI_WRITES: '1' } },
  { args: ['project', 'list'], env: { ADO_AXI_WRITES: '1' } },
  { args: ['project', 'list', '--ADO_AXI_WRITES=1'] },
])('refuses client environment injection before starting the child: %j', async ({ args, ...extra }) => {
  expect((await run(args, extra)).json()).toMatchObject({ error: { code: 'INVALID_INPUT' } })
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
})

test('raw API writes run with the write switch off and still match configured write routes', async () => {
  const args = ['api', '_apis/wit/workitems/42', '--method', 'PATCH', '--body', '[]']
  db.exec("UPDATE tools SET native_settings = '{}' WHERE name = 'ado-axi'")
  allowRawApi(db, 'ado-axi', 'read-writes', [])
  expect((await run(args)).json()).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"false"}\n' })
  allowRawApi(db, 'ado-axi', 'read-writes', ['PATCH _apis/git/**'])
  expect((await run(args)).json()).toMatchObject({ error: { code: 'RAW_API_DENIED' } })
  allowRawApi(db, 'ado-axi', 'read-writes', ['PATCH _apis/wit/workitems/*'])
  expect((await run(args)).json()).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"false"}\n' })
  expect((await run(['api', '_apis/wit/workitems/42'])).json()).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"true"}\n' })
  expect(readFileSync(join(directory, 'children.jsonl'), 'utf8').trim().split('\n')).toHaveLength(3)
})

test('a delegated api read grant refuses raw writes while an api write grant sends them with the write switch off', async () => {
  db.exec("UPDATE tools SET native_settings = '{}' WHERE name = 'ado-axi'")
  allowRawApi(db, 'ado-axi', 'read-writes', [])
  const write = ['api', '_apis/wit/workitems/42', '--method', 'PATCH', '--body', '[]']
  const delegated = (apiWrites: boolean) => {
    const minted = createDelegation(db, 'synthetic-development-user', { label: 'Synthetic', readOnly: false, reusable: false,
      expiresAt: Date.now() + 600_000, scope: { tools: [{ tool: 'ado-axi', commands: ['api'], ...(apiWrites ? { apiWrites: true as const } : {}) }] } }, [adapter])
    const authorization = `Bearer ${exchangeDelegation(db, minted.token).accessToken}`
    return (args: string[]) => app.inject({ method: 'POST', url: '/v1/tools/ado-axi/run', headers: { authorization }, payload: { args } })
  }
  const reader = delegated(false)
  expect((await reader(write)).json()).toMatchObject({ error: { code: 'DELEGATED_SCOPE_DENIED' } })
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
  expect((await reader(['api', '_apis/wit/workitems/42'])).json()).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"true"}\n' })
  expect((await delegated(true)(write)).json()).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"false"}\n' })
})

test('read-only instance refuses raw writes and runs read children with the read-only switch', async () => {
  allowRawApi(db, 'ado-axi', 'read-writes', ['PATCH _apis/wit/workitems/*'])
  db.exec("UPDATE credentials SET read_only = 1 WHERE tool = 'ado-axi'")
  const result = await run(['api', '_apis/wit/workitems/42', '--method', 'PATCH', '--body', '[]'])
  expect(result.json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
  expect(db.prepare("SELECT event, outcome FROM audit WHERE tool = 'ado-axi' AND event IN ('denial', 'run-start', 'run-terminal')").all())
    .toEqual([{ event: 'denial', outcome: 'FLAG_BLOCKED' }])
  for (const args of [['api', '_apis/projects', '--no-project'], ['work-item', 'delete', '--help']]) {
    const read = await run(args)
    expect(read.json(), read.body).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"true"}\n' })
  }
})

test.each([
  ['api', 'POST', '_apis/wit/workitems/42', '--help'],
  ['api', '_apis/wit/workitems/42', '--method', 'POST', '--help'],
].map(args => [args]))('%j reaches native help without the write switch while writes and raw API are off', async args => {
  db.exec("UPDATE tools SET native_settings = '{}', raw_api_mode = 'off' WHERE name = 'ado-axi'")
  const result = await run(args)
  expect(result.json(), result.body).toMatchObject({ exitCode: 0, stdout: '{"writes":null,"readOnly":"true"}\n' })
})

test('a malformed raw API body names invalid JSON and its position without echoing the body', async () => {
  const body = '{\n  "title": "CANARY-ado-body"\n  "state": "Active"\n}'
  const result = await run(['api', 'POST', '_apis/wit/workitems/42', '--body', body])
  expect(result.json()).toMatchObject({ error: { code: 'INVALID_INPUT',
    message: `--body is not valid JSON at position ${body.indexOf('"state"')} (line 3 column 3).` } })
  expect(result.body).not.toContain('CANARY-ado-body')
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain('CANARY-ado-body')
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
})

test.each(['--method=CANARY-ado-body', '--query=CANARY-ado-body'])('a flag-like body %s stays a literal body and out of audit', async body => {
  const result = await run(['api', 'POST', '_apis/wit/workitems/42', '--body', body])
  expect(result.json()).toMatchObject({ error: { code: 'INVALID_INPUT', message: '--body is not valid JSON at position 1 (line 1 column 2).' } })
  const records = db.prepare("SELECT arguments FROM audit WHERE event = 'raw-api'").all() as { arguments: string }[]
  expect(records.map(record => JSON.parse(record.arguments))).toMatchObject([{ method: 'POST', path: '_apis/wit/workitems/42', query: [],
    bodyBytes: Buffer.byteLength(body) }])
  expect(result.body).not.toContain('CANARY-ado-body')
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain('CANARY-ado-body')
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
})

test.each([
  { scenario: 'on its own', trailingArgs: [] },
  { scenario: 'with a trailing null argument', trailingArgs: [null] },
])('an oversized raw API body $scenario names the 64 KiB limit without echoing the body', async ({ trailingArgs }) => {
  const body = JSON.stringify({ title: 'CANARY-ado-body'.padEnd(64 * 1024, '.') })
  const result = await run(['api', 'POST', '_apis/wit/workitems/42', '--body', body, ...trailingArgs])
  expect(result.statusCode).toBe(400)
  expect(result.json()).toMatchObject({ error: { code: 'INVALID_INPUT',
    message: `Argument 5 is ${Buffer.byteLength(body)} bytes, over the 65536-byte (64 KiB) limit.` } })
  expect(result.body).not.toContain('CANARY-ado-body')
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain('CANARY-ado-body')
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
})

test('raw API calls follow the tool mode and role grant, are audited as denials, and never block help or named commands', async () => {
  const read = ['api', '_apis/wit/workitems/42']
  const write = ['api', '_apis/wit/workitems/42', '--method', 'PATCH', '--body', '[]']
  const code = async (args: string[]) => (await run(args)).json().error?.code
  db.exec("UPDATE tools SET raw_api_mode = 'off' WHERE name = 'ado-axi'")
  expect(await code(read)).toBe('RAW_API_DENIED')
  expect(await code(['api', '--help'])).toBeUndefined()
  expect(await code(['project', 'list'])).toBeUndefined()
  db.exec("UPDATE tools SET raw_api_mode = 'read' WHERE name = 'ado-axi'")
  expect(await code(read)).toBeUndefined()
  expect(await code(write)).toBe('RAW_API_DENIED')
  db.exec("UPDATE tools SET raw_api_mode = 'read-writes' WHERE name = 'ado-axi'")
  expect(await code(write)).toBeUndefined()
  db.exec("UPDATE role_tools SET raw_api = 0 WHERE tool = 'ado-axi'")
  expect(await code(read)).toBe('RAW_API_DENIED')
  expect(await code(['project', 'list'])).toBeUndefined()
  expect(db.prepare("SELECT outcome FROM audit WHERE event = 'denial' AND tool = 'ado-axi' ORDER BY id").all().map(row => (row as { outcome: string }).outcome))
    .toEqual(['RAW_API_DENIED', 'RAW_API_DENIED', 'RAW_API_DENIED'])
})

test('every raw call is journaled with its decision, matched route and result, refusals included', async () => {
  allowRawApi(db, 'ado-axi', 'read', [])
  db.exec(`UPDATE tools SET raw_api_routes = '{"get":["_apis/wit/**"],"write":[]}' WHERE name = 'ado-axi'`)
  const emptySha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  expect((await run(['api', '_apis/wit/workitems/42', '--query', '$expand=all'])).json()).toMatchObject({ exitCode: 0 })
  expect((await run(['api', '_apis/git/repositories'])).json()).toMatchObject({ error: { code: 'RAW_API_DENIED' } })
  expect(db.prepare("SELECT event, outcome, arguments FROM audit WHERE event IN ('raw-api', 'raw-api-result') ORDER BY id").all()).toEqual([
    { event: 'raw-api', outcome: 'allowed', arguments: JSON.stringify({ method: 'GET', path: '_apis/wit/workitems/42',
      query: [{ name: '$expand', sha256: '5ef5ef0364b6939c4ca61f34b393f7b368d1be8619647aaf83d5b395919ab629' }],
      decision: 'allowed', route: '_apis/wit/**', bodySha256: emptySha, bodyBytes: 0 }) },
    { event: 'raw-api-result', outcome: 'success', arguments: JSON.stringify({ upstreamStatus: null, exitCode: 0 }) },
    { event: 'raw-api', outcome: 'refused', arguments: JSON.stringify({ method: 'GET', path: '_apis/git/repositories', query: [],
      decision: 'refused', route: null, bodySha256: emptySha, bodyBytes: 0 }) },
  ])
})

test('a refused raw call carrying a delegation token is journaled without the token', async () => {
  allowRawApi(db, 'ado-axi', 'read', [])
  const token = `artd_${'A'.repeat(43)}`
  expect((await run(['api', `_apis/wit/${token}`])).json()).toMatchObject({ error: { code: 'INVALID_INPUT' } })
  const records = db.prepare("SELECT outcome, arguments FROM audit WHERE event = 'raw-api'").all() as { outcome: string, arguments: string }[]
  expect(records).toEqual([{ outcome: 'refused', arguments: JSON.stringify({ method: '', path: null, query: [], decision: 'refused', route: null,
    bodySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', bodyBytes: 0 }) }])
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain(token)
})

test.each([
  ['work-item', 'attach', '42', '--file', '/tmp/synthetic.txt'],
  ['work-item', 'attachment', 'get', '42', '--name', 'synthetic.txt'],
  ['pipeline', 'runs', 'artifact', 'download', '8', '--name', 'synthetic', '--out', '/tmp/synthetic.zip'],
].map(args => [args]))('refuses unsupported file transport before starting the child: %j', async args => {
  expect((await run(args)).json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
  expect(existsSync(join(directory, 'children.jsonl'))).toBe(false)
})
