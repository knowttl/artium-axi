import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test, vi } from 'vitest'
import { decode, encode } from '@toon-format/toon'
import inventory from '../../../tools/inventories/ado-axi.json' with { type: 'json' }
import { rewriteSuggestions } from '../../cli/rewrite.js'
import { toolView } from '../../cli/views.js'
import { redactArguments } from '../audit/redact.js'
import { prepareRunJournal } from './run-journal.js'
import { adoCredentialSchema, adoProfile, createAdoAdapter } from './ado.js'
import { AzureTokenCache } from './azure-token-cache.js'
import { adoPathPrefix } from '../config.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { FakeTokenTransport, azureTestTenant, azureTestToken } from '../../../test/fixtures/azure-token-transport.js'

const reference = { id: 'synthetic-ado', tool: 'ado-axi' as const, revision: 1 }
const credential = { org: 'synthetic-org', project: 'Synthetic Project', auth: 'pat', token: 'CANARY-ado-pat' }
const serviceCredential = { org: 'synthetic-org', auth: 'client-secret', tenantId: azureTestTenant,
  clientId: '22222222-2222-4222-8222-222222222222', clientSecret: 'CANARY-ado-client-secret' }
const adapter = (allowWrites = false) => createAdoAdapter({ getCredential: async () => ({ ...credential, allowWrites }) })

test.each(['org', 'profile', 'config'].flatMap(flag => [
  [`--${flag}`, 'other', 'project', 'list'], [`--${flag}=other`, 'project', 'list'],
  ['project', `--${flag}=other`, 'list'], ['project', 'list', `--${flag}`, 'other'], ['project', 'list', `--${flag}=other`],
]).map(args => [args]))('refuses managed overrides before fetching a PAT: %j', async args => {
  const getCredential = vi.fn()
  await expect(createAdoAdapter({ getCredential }).prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})

test.each([
  ['api', 'POST', '_apis/projects'], ['api', 'PATCH', '_apis/projects'], ['api', 'DELETE', '_apis/projects'],
  ['api', 'HEAD', '_apis/projects'], ['api', 'PUT', '_apis/projects'], ['api', 'OPTIONS', '_apis/projects'],
  ['api', '_apis/projects', '--method=post'], ['api', 'GET', '_apis/projects', '--method', 'POST'],
  ['api', '_apis/projects', '--body', '{}'], ['api', '_apis/projects', '--content-type=json'],
  ['api', 'https://dev.azure.com/other/_apis/projects'], ['api', '//dev.azure.com/other/_apis/projects'],
].map(args => [args]))('refuses unsafe api calls with writes enabled: %j', async args => {
  await expect(adapter(true).prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
})

test.each([
  ['api', '_apis/projects'], ['api', 'GET', '_apis/projects'], ['api', 'get', '_apis/projects', '--method=get'],
  ['api', '--method', 'GET', '_apis/projects', '--host', 'vssps', '--no-project'],
].map(args => [args]))('permits only unambiguous api GET calls: %j', async args => {
  expect((await adapter().prepare(args, reference)).effect).toBe('read')
})

test.each([['--method', 'GET'], ['--method=GET'], ['-X', 'GET']].map(flags => [flags]))(
  'refuses conflicting api method selectors even with help: %j', async flags => {
    const args = ['api', 'POST', '_apis/projects', ...flags, '--help']
    const ado = adapter()
    await expect(ado.prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
    expect(ado.classify(args).effect).toBe('write')
  },
)

test.each([
  { args: ['api', '_apis/projects', '--method=GET', '--method=DELETE'],
    message: 'Flag --method was given more than once for ado-axi.', next: 'Pass --method once.' },
  { args: ['api', '_apis/projects', '--raw', '--raw'], message: 'Flag --raw was given more than once for ado-axi.', next: 'Pass --raw once.' },
  { args: ['project', 'list', '--limit=1', '--limit=2'], message: 'Flag --limit was given more than once for ado-axi.', next: 'Pass --limit once.' },
  { args: ['project', 'list', '--limit'], message: 'Flag --limit needs a value for ado-axi.',
    next: 'Pass a value after --limit, or use --limit=<value>.' },
  { args: ['project', 'list', '--full=maybe'], message: 'Flag --full accepts only true or false for ado-axi.',
    next: 'Pass --full alone, or use --full=true or --full=false.' },
  { args: ['project', 'list', 'ignored'], message: 'Too many arguments for ado-axi project list.',
    next: 'Run artium-axi ado-axi project list --help for its usage.' },
  ...[[], ['POST'], ['--method=POST'], ['_apis/projects', '_apis/teams'],
    ['_apis/projects', '_apis/teams', '--method', 'POST']].map(suffix => ({
    args: ['api', ...suffix], message: 'ado-axi api needs one path, optionally after the method.',
    next: 'Use artium-axi ado-axi api [METHOD] <path> [--body <json>], or run artium-axi ado-axi api --help.',
  })),
  { args: ['api', 'POST', '_apis/projects', '_apis/teams', '--help'], message: 'Too many arguments for ado-axi api.',
    next: 'Run artium-axi ado-axi api --help for its usage.' },
  { args: ['project', 'list', '--unknown'], message: 'Unknown flag --unknown for ado-axi.' },
  { args: ['project', 'list', '--body', '{}'], message: 'Unknown flag --body for ado-axi project list.' },
])('refuses malformed or repeated flags with a specific reason: $args', async ({ args, ...reason }) => {
  await expect(adapter().prepare(args, reference)).rejects.toMatchObject({ code: 'INVALID_INPUT', ...reason })
})

test.each([
  { body: 'notjson', position: 1, line: 1, column: 2 },
  { body: '{"title":"CANARY-ado-body",}', position: 27, line: 1, column: 28 },
  { body: '{\n  "title": "CANARY-ado-body"\n  "state": "Active"\n}', position: 33, line: 3, column: 3 },
  { body: '{"title":"CANARY-ado-body\u0001"}', position: 25, line: 1, column: 26 },
  { body: '[{"title":"CANARY-ado-body"}', position: 28, line: 1, column: 29 },
  { body: '{"title":"CANARY-ado-body"} []', position: 28, line: 1, column: 29 },
  { body: '', position: 0, line: 1, column: 1 },
  { body: '['.repeat(60000), position: 60000, line: 1, column: 60001 },
])('names invalid JSON and its position for a malformed api body without echoing it: $position', async ({ body, position, line, column }) => {
  const error = await adapter(true).prepare(['api', 'POST', '_apis/projects', '--body', body], reference).catch(error => error)
  expect(error).toMatchObject({ code: 'INVALID_INPUT', message: `--body is not valid JSON at position ${position} (line ${line} column ${column}).`,
    next: `Fix the JSON at that position. In a shell, wrap the whole body in single quotes so its double quotes survive, for example --body '{"name":"value"}'.` })
  expect(JSON.stringify({ message: error.message, next: error.next })).not.toContain('CANARY-ado-body')
})

test('names the adapter body limit and how to stay within it', async () => {
  const body = '"' + 'é'.repeat(32767) + 'x"'
  await expect(adapter(true).prepare(['api', 'POST', '_apis/projects', `--body=${body}`], reference)).rejects.toMatchObject({
    code: 'INVALID_INPUT', message: '--body is 65537 bytes, over the 65536-byte (64 KiB) limit.',
    next: 'Send a smaller JSON body, or split the change into several requests.',
  })
})

test.each([
  ['api', 'POST', '_apis/projects', '--help'], ['api', 'POST', '--help'], ['api', '_apis/projects', '--method', 'PATCH', '--help'],
  ['api', 'DELETE', '_apis/projects', '--body', 'notjson', '--help'],
].map(args => [args]))('passes api help for a write method to native help as a read: %j', async args => {
  const call = await adapter().prepare(args, reference)
  expect(call).toMatchObject({ effect: 'read', invocation: { command: 'api', help: true } })
  expect(call.args).toContain('--help')
})

test.each([
  ['pr', 'update', '42', '--description', ''], ['pr', 'update', '42', '--description='],
  ['work-item', 'update', '42', '--tags', ''], ['work-item', 'update', '42', '--description', ''],
  ['work-item', 'update', '42', '--assigned-to', ''],
].map(args => [args]))('preserves explicit empty update values: %j', async args => {
  const call = await adapter(true).prepare(args, reference)
  expect(call.effect).toBe('write')
  expect(call.args.at(-1)).toBe('')
})

test.each([
  { args: ['work-item', 'create', '--type', 'Task', '--title', 'Synthetic title'],
    check: ['work-item', 'list', '--state', 'all', '--limit', '1000', '--search', 'Synthetic title', '--type', 'Task'] },
  { args: ['work-item', 'update', '42', '--set', '{"Custom.Value":"changed"}'],
    check: ['api', '_apis/wit/workitems/42', '--no-project', '--query', '$expand=all', '--full'] },
  { args: ['work-item', 'links', 'add', '42', '--related', '43'],
    check: ['api', '_apis/wit/workitems/42', '--no-project', '--query', '$expand=all', '--full'] },
  { args: ['work-item', 'delete', '42', '--destroy', '--confirm-destroy', '--if-rev', '3'],
    check: ['api', '_apis/wit/workitems/42', '--no-project', '--query', '$expand=all', '--full'] },
  { args: ['work-item', 'link', 'remove', '42', '--index', '0'],
    check: ['api', '_apis/wit/workitems/42', '--no-project', '--query', '$expand=all', '--full'] },
  { args: ['repo', 'update', '--repo', 'Synthetic Repo', '--name', 'Renamed'],
    check: ['repo', 'list', '--full', '--limit', '1000'] },
  { args: ['repo', 'policy', 'delete', '7', '--if-rev', '3', '--confirm-delete'],
    check: ['repo', 'policy', 'show', '7', '--full'] },
  { args: ['pipeline', 'update', '7', '--definition', '{"name":"Synthetic"}'],
    check: ['pipeline', 'show', '7', '--full'] },
  { args: ['pipeline', 'build', 'tag', 'add', '8', '--tag', 'Synthetic'],
    check: ['api', '_apis/build/builds/8', '--full'] },
  { args: ['pipeline', 'folder', 'create', '--path', '\\Synthetic'],
    check: ['pipeline', 'folder', 'list', '--full', '--path', '\\Synthetic'] },
  { args: ['pipeline', 'release', 'create', '--definition', '7', '--draft'],
    check: ['pipeline', 'release', 'list', '--full', '--limit', '1000', '--definition', '7'] },
  { args: ['wi', 'comment', '42', '--body', 'Synthetic comment'],
    check: ['api', '_apis/wit/workItems/42/comments', '--api-version', '7.1-preview.4', '--query', '$order=desc&$top=200', '--full'] },
  { args: ['pr', 'create', '--repo', 'Synthetic Repo', '--source', 'feature', '--target', 'main', '--title', 'Synthetic PR'],
    check: ['pr', 'list', '--status', 'all', '--limit', '1000', '--repo', 'Synthetic Repo', '--source', 'feature', '--target', 'main'] },
  ...['update', 'complete', 'abandon', 'approve', 'vote'].map(operation => ({
    args: ['prs', operation, '42'], check: ['api', '_apis/git/pullrequests/42', '--full', '--no-project'],
  })),
  ...['add', 'remove'].map(operation => ({ args: ['pr', 'reviewer', operation, '42', '--repo', 'Synthetic Repo'],
    check: ['api', '_apis/git/repositories/Synthetic%20Repo/pullrequests/42', '--full'] })),
  { args: ['pr', 'comment', '42', '--body', 'Synthetic comment'], check: ['pr', 'get', '42', '--threads', '--full'] },
  ...['resolve', 'reopen', 'reply'].map(operation => ({ args: ['pr', 'thread', operation, '--id', '42', '--thread', '5'],
    check: ['pr', 'get', '42', '--threads', '--full'] })),
  { args: ['pipeline', 'run', '7', '--branch', 'feature'],
    check: ['pipeline', 'runs', '--limit', '1000', '--pipeline', '7', '--branch', 'feature'] },
  { args: ['pipelines', 'run', '--pipeline', '7', '--branch', 'refs/heads/feature'],
    check: ['pipeline', 'runs', '--limit', '1000', '--pipeline', '7', '--branch', 'refs/heads/feature'] },
  ...['create', 'delete'].map(operation => ({ args: ['refs', operation, '--repo', 'Synthetic Repo', '--name', 'feature'],
    check: ['ref', 'list', '--full', '--repo', 'Synthetic Repo', '--name', 'feature'] })),
  ...['create', 'update'].map(operation => ({ args: ['wiki', 'page', operation, '--wiki', 'Synthetic.wiki', '--path', '/Home', '--content', '# Synthetic'],
    check: ['wiki', 'page', 'get', '--wiki', 'Synthetic.wiki', '--path', '/Home', '--full'] })),
])('provides an operation-specific recovery read for $args', async ({ args, check }) => {
  const call = await adapter(true).prepare([...args, '--project', 'Other Project'], reference)
  expect(call.write?.checkArgs).toEqual([...check, '--project', 'Other Project'])
  expect((await adapter().prepare(call.write!.checkArgs, reference)).effect).toBe('read')
})

test.each([
  ['wiki', 'list', '--limit', '5'], ['wiki', 'page', 'get', '--wiki', 'Synthetic.wiki', '--path', '/Home', '--full'],
].map(args => [args]))('classifies wiki reads without write access: %j', async args => {
  expect((await adapter().prepare(args, reference)).effect).toBe('read')
})

test.each([
  ['wiki', 'page', 'create', '--wiki', 'Synthetic.wiki', '--path', '/Home', '--content', '# Synthetic'],
  ['wiki', 'page', 'update', '--wiki', 'Synthetic.wiki', '--path', '/Home', '--content', '# Synthetic', '--if-match', '"etag"'],
].map(args => [args]))('gates wiki writes behind allowWrites: %j', async args => {
  await expect(adapter().prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect((await adapter(true).prepare(args, reference)).environment.ADO_AXI_WRITES).toBe('1')
})

test.each(['create', 'update'].map(operation => [operation]))('refuses wiki %s --file because server-local paths are unsupported', async operation => {
  const getCredential = vi.fn()
  await expect(createAdoAdapter({ getCredential }).prepare(['wiki', 'page', operation, '--wiki', 'Synthetic.wiki', '--path', '/Home', '--file', '/etc/hostname'], reference))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})

test.each([
  ['wiki', 'page', 'create', '--wiki', 'Synthetic.wiki', '--content', 'x'],
  ['wiki', 'page', 'update', '--path', '/Home', '--content', 'x'],
].map(args => [args]))('requires --wiki and --path for wiki writes: %j', async args => {
  await expect(adapter(true).prepare(args, reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test.each(['create', 'update'].flatMap(operation => [
  { args: ['wiki', 'page', operation, '--content', 'CANARY-wiki-content'], expected: ['wiki', '[redacted]', '[redacted]', '--content', '[redacted]'] },
  { args: ['wiki', 'page', operation, '--content=CANARY-wiki-content'], expected: ['wiki', '[redacted]', '[redacted]', '--content=[redacted]'] },
]))('redacts wiki page content in journaled arguments: $args', ({ args, expected }) => {
  expect(redactArguments(args, adapter(true).sensitiveArguments!(args))).toEqual(expected)
})

test.each([
  ['api', '_apis/wiki/wikis', '--paginate'], ['api', '_apis/wiki/wikis', '--paginate=true'], ['api', '--paginate', 'true', '_apis/wiki/wikis'],
].map(args => [args]))('accepts --paginate as a boolean on api GET: %j', async args => {
  const call = await adapter().prepare(args, reference)
  expect(call.effect).toBe('read')
  expect(call.args).toEqual(['api', '_apis/wiki/wikis', '--paginate=true'])
})

test.each([{ stdin: '' }, { stdin: '{}' }, { files: [{ name: 'body', contentBase64: 'eA==' }] }])('refuses stdin and files: %j', async input => {
  const getCredential = vi.fn()
  await expect(createAdoAdapter({ getCredential }).prepare(['api', '_apis/projects'], reference, input))
    .rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
})

test('materializes an isolated PAT profile and registers both raw and Basic credentials', async () => {
  const call = await adapter().prepare(['--project', 'Other Project', 'project', 'list'], reference)
  expect(call.environment).toEqual({ ADO_AXI_CONFIG: 'ado-profile.json', ARTIUM_SECRET_0: credential.token, ADO_AXI_READ_ONLY: 'true' })
  expect(JSON.parse(call.files[0].content as string)).toEqual({ defaultProfile: 'artium', profiles: {
    artium: { org: credential.org, project: credential.project, auth: 'pat', patEnv: 'ARTIUM_SECRET_0' },
  } })
  expect(call.secrets).toEqual([credential.token, Buffer.from(`:${credential.token}`).toString('base64')])
  expect(JSON.stringify(call.files)).not.toContain(credential.token)
  expect(call.args).toEqual(['project', 'list', '--project', 'Other Project'])
  expect(call.pathPrefix).toBeUndefined()
})

test('mints and reuses a DevOps token with an isolated az profile and invalidates on replacement', async () => {
  const network = new FakeTokenTransport()
  const adapter = createAdoAdapter({ getCredential: async () => serviceCredential }, new AzureTokenCache(network))
  const call = await adapter.prepare(['project', 'list'], reference)
  expect(call.environment).toEqual({ ADO_AXI_CONFIG: 'ado-profile.json', ARTIUM_SECRET_0: azureTestToken, ADO_AXI_READ_ONLY: 'true',
    ARTIUM_ADO_EXPIRES_ON: expect.stringMatching(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/) })
  expect(call.pathPrefix).toBe(adoPathPrefix)
  expect(JSON.parse(call.files[0].content as string)).toEqual({ defaultProfile: 'artium', profiles: {
    artium: { org: serviceCredential.org, auth: 'az' },
  } })
  expect(call.secrets).toEqual([serviceCredential.clientSecret, azureTestToken])
  await adapter.prepare(['project', 'list'], reference)
  expect(network.requests).toHaveLength(1)
  expect(network.requests[0].form.get('scope')).toBe('499b84ac-1321-427f-aa17-267ca6975798/.default')
  adapter.invalidateCredential!({ ...reference, revision: 2 })
  await expect(adapter.prepare([], reference)).rejects.toMatchObject({ code: 'REVISION_CONFLICT' })
  await adapter.prepare([], { ...reference, revision: 2 })
  expect(network.requests).toHaveLength(2)
})

test.each([
  { ...serviceCredential, token: credential.token }, { ...serviceCredential, clientId: 'invalid' },
  { ...serviceCredential, tenantId: 'invalid' }, { ...serviceCredential, clientSecret: '' },
  { ...serviceCredential, clientSecret: '   ' }, { ...serviceCredential, clientSecret: undefined },
  { ...credential, tenantId: azureTestTenant }, { ...credential, clientSecret: 'CANARY-extra' },
])('refuses mixed or incomplete authentication fields: %j', value => {
  expect(adoCredentialSchema.safeParse(value).success).toBe(false)
})

test('requires a revision for client-secret acquisition', async () => {
  const network = new FakeTokenTransport()
  const adapter = createAdoAdapter({ getCredential: async () => serviceCredential }, new AzureTokenCache(network))
  await expect(adapter.prepare([], { ...reference, revision: undefined })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
  expect(network.requests).toEqual([])
})

test('makes the ADO login endpoint inspectable and passes its scoped trust to token acquisition', async () => {
  const trust = [{ endpoint: 'https://login.microsoftonline.com/', pem: 'synthetic-certificate',
    fingerprint: 'synthetic-anchor', leafFingerprint: 'synthetic-leaf', mode: 'pin' as const }]
  const cache = new AzureTokenCache(new FakeTokenTransport())
  const acquire = vi.spyOn(cache, 'acquire')
  const adapter = createAdoAdapter({ getCredential: async () => serviceCredential, getTrust: () => trust }, cache)
  expect(toolEndpoints('ado-axi', serviceCredential).map(url => url.href)).toEqual([
    'https://login.microsoftonline.com/', 'https://dev.azure.com/', 'https://vsrm.dev.azure.com/',
    'https://vssps.dev.azure.com/', 'https://almsearch.dev.azure.com/',
  ])
  const call = await adapter.prepare(['project', 'list'], reference)
  expect(call.environment.ARTIUM_SECRET_0).toBe(azureTestToken)
  expect(acquire).toHaveBeenCalledWith(expect.objectContaining({ trust }), { required: ['devops'], optional: [] })
})

test.each([
  { ...credential, auth: 'client-secret' }, { ...credential, auth: 'az' }, { ...credential, token: undefined },
  { ...credential, token: '   ' }, { ...credential, token: { env: 'OTHER' } }, { ...credential, org: 'bad/org' },
  { ...credential, clientId: 'synthetic-client' },
])('rejects unsupported credential shapes: %j', async value => {
  expect(adoCredentialSchema.safeParse(value).success).toBe(false)
  await expect(createAdoAdapter({ getCredential: async () => value }).prepare([], reference))
    .rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
})

test.each(['https://dev.azure.com/synthetic-org/', 'https://synthetic-org.visualstudio.com', ' synthetic-org '])('normalizes organization input: %s', org => {
  expect(adoProfile.parseInput({ ...credential, org }).value.org).toBe('synthetic-org')
})

test.each(['https://dev.azure.com/synthetic-org/Project', 'https://reader@dev.azure.com/synthetic-org', 'https://dev.azure.com/synthetic-org?other=1'])('rejects ambiguous organization input with a field reason: %s', org => {
  expect(() => adoProfile.parseInput({ ...credential, org })).toThrow('org must be an Azure DevOps organization')
})

test.each([
  ['api', 'POST', '_apis/projects', '--body', '{}'],
  ['api', '_apis/wit/workitems/42', '--method', 'PATCH', '--body', '[]'],
].map(args => [args]))('sends raw api write %j with the write switch off and without the named write switch', async args => {
  const call = await createAdoAdapter({ getCredential: async () => credential, getSettings: () => ({}) }).prepare(args, reference)
  expect(call.effect).toBe('write')
  expect(call.environment).toMatchObject({ ADO_AXI_READ_ONLY: 'false' })
  expect(call.environment.ADO_AXI_WRITES).toBeUndefined()
})

test('rejects references for other tools before retrieving a credential', async () => {
  const getCredential = vi.fn()
  await expect(createAdoAdapter({ getCredential }).prepare([], { ...reference, tool: 'az-axi' })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
  expect(getCredential).not.toHaveBeenCalled()
})

test('checks current host settings before retrieving a write credential', async () => {
  const getCredential = vi.fn(async () => ({ ...credential, allowWrites: true }))
  await expect(createAdoAdapter({ getCredential, getSettings: () => ({}) }).prepare(['pr', 'abandon', '42'], reference))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})

test.each([['read', true, 'read'], ['read', false, 'read'], ['write', true, 'write'], ['write', false, 'unknown']] as const)(
  'journals host-classified %s with success=%s as %s', async (effect, succeeded, action) => {
    expect(await (await prepareRunJournal({}, 'ado-axi', effect)).action(succeeded)).toBe(action)
  })

test('refuses an absent host classification', async () => {
  await expect(prepareRunJournal({}, 'ado-axi')).rejects.toThrow('Missing host-classified effect')
})

test.each(['--help', 'work-item', 'work-item update', 'wi update', 'pr', 'pr update', 'prs update', 'pipeline', 'test', 'repo', 'ref', 'project', 'api', 'doctor'])(
  'rewrites published %s help to managed guidance', command => {
    const args = command === '--help' ? [command] : [...command.split(' '), '--help']
    const result = spawnSync(process.execPath, ['tools/node_modules/@knowttl/ado-axi/dist/bin/ado-axi.js', ...args], { encoding: 'utf8' })
    expect(result.status, result.stderr).toBe(0)
    const output = rewriteSuggestions(result.stdout, 'ado-axi')
    expect(output).toContain('Artium manages the organization')
    expect(output).not.toMatch(/--(?:org|profile|config)\b|ado-axi config|ado-axi update|az (?:CLI )?login|piped stdin|--timeout 1800/)
    expect(output).not.toMatch(/ADO_AXI_(?:WRITES|READ_ONLY)|without enablement/)
    expect(output).toContain('artium-axi ado-axi')
    expect(output).not.toContain('"built-in":')
    expect(output).not.toContain('update --check')
    if (['work-item', 'work-item update', 'wi update'].includes(command)) {
      expect(output).toContain('update  <id> [--state <state>] [--title "..."] [--assigned-to <user>] [--area <path>]')
    }
    if (['pr', 'pr update', 'prs update'].includes(command)) {
      expect(output).toContain('update  <id> [--title "..."] [--description "..."] [--draft true|false] [--auto-complete true|false]')
      expect(output).toContain('MSYS_NO_PATHCONV=1 artium-axi ado-axi pr comment 812 --file /src/File.cs --line 10 --body "..."  # Git Bash')
      expect(output).not.toContain('MSYS_NO_PATHCONV=1 ado-axi')
    }
    expect(rewriteSuggestions(output, 'ado-axi')).toBe(output)
  })

test.each([
  ['api', 'POST', '_apis/projects', '--body', '{}'],
  ['api', '_apis/projects', '--body', '{}'],
  ['api', 'DELETE', '_apis/projects/synthetic'],
].map(args => [args]))('the pinned CLI refuses raw write %j under the environment of a managed read child', async args => {
  const read = await adapter(true).prepare(['api', '_apis/projects'], reference)
  expect(read.effect).toBe('read')
  const result = spawnSync(process.execPath, ['tools/node_modules/@knowttl/ado-axi/dist/bin/ado-axi.js', ...args],
    { encoding: 'utf8', env: { PATH: process.env.PATH, ...read.environment } })
  expect(result.status).not.toBe(0)
  expect(result.stdout).toContain('code: READ_ONLY')
})

test('discovery presents a managed example', () => {
  expect(toolView({ name: 'ado-axi', version: '0.5.4', status: 'unconfigured', instances: [] })).toContain('artium-axi --instance <name> ado-axi project list --limit 1')
})

test.each(['json', 'toon'])('rewrites %s suggestions without touching data fields', format => {
  const document = { body: 'ado-axi config list', help: ['Run `ado-axi project list --org other`',
    'Run `ado-axi config list`', 'Run `az login`', 'Set ADO_AXI_PAT to your PAT'] }
  const original = format === 'json' ? JSON.stringify(document) : encode(document) + '\n'
  const output = rewriteSuggestions(original, 'ado-axi')
  const parsed = (format === 'json' ? JSON.parse(output) : decode(output)) as typeof document
  expect(parsed.body).toBe(document.body)
  expect(parsed.help[0]).toBe('Run `artium-axi ado-axi project list`')
  expect(parsed.help.slice(1)).toEqual(Array(3).fill(expect.stringContaining('Artium manages the organization')))
  expect(rewriteSuggestions(output, 'ado-axi')).toBe(output)
})

test.each([
  { format: 'TOON', serialize: (value: unknown) => encode(value) + '\n' },
  { format: 'JSON', serialize: JSON.stringify },
].flatMap(format => [
  { ...format, reason: 'HTTP 404', detail: 'Not Found' },
  { ...format, reason: 'sign-in page',
    detail: "Azure DevOps answered with a sign-in page although the credential works for org 'synthetic-org', so this path is not a REST API route" },
]))('uses the managed API command in the $format NOT_FOUND hint for $reason', ({ serialize, detail }) => {
  const document = { error: 'not found: /synthetic-org/unknown-route', code: 'NOT_FOUND',
    help: [detail, 'Azure DevOps REST API paths start with _apis/, for example `ado-axi api _apis/pipelines`'] }
  const expected = serialize({ ...document,
    help: [detail, 'Azure DevOps REST API paths start with _apis/, for example `artium-axi --instance synthetic-a ado-axi api _apis/projects --no-project`'] })
  const invocation = { command: 'api unknown-route', help: false, instance: 'synthetic-a' }
  expect(rewriteSuggestions(serialize(document), 'ado-axi', false, invocation)).toBe(expected)
  expect(rewriteSuggestions(expected, 'ado-axi', false, invocation)).toBe(expected)
})

test.each(['json', 'toon'])('preserves the Git Bash assignment in %s command suggestions', format => {
  const example = 'MSYS_NO_PATHCONV=1 ado-axi pr comment 812 --file /src/File.cs --line 10'
  const document = { body: example, help: [example] }
  const original = format === 'json' ? JSON.stringify(document) : encode(document) + '\n'
  const output = rewriteSuggestions(original, 'ado-axi')
  expect(format === 'json' ? JSON.parse(output) : decode(output)).toEqual({ body: example,
    help: ['MSYS_NO_PATHCONV=1 artium-axi ado-axi pr comment 812 --file /src/File.cs --line 10'] })
  expect(rewriteSuggestions(output, 'ado-axi')).toBe(output)
})

test.each(inventory.sources)('requires review when the recorded $path digest changes', source => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-ado-inventory-'))
  try {
    mkdirSync(join(directory, 'scripts'))
    mkdirSync(join(directory, 'tools/inventories'), { recursive: true })
    symlinkSync(join(process.cwd(), 'tools/node_modules'), join(directory, 'tools/node_modules'), 'dir')
    writeFileSync(join(directory, 'scripts/ado-inventory.ts'), readFileSync('scripts/ado-inventory.ts'))
    writeFileSync(join(directory, 'scripts/sorted-readdir.mjs'), readFileSync('scripts/sorted-readdir.mjs'))
    writeFileSync(join(directory, 'tools/integrity.json'), readFileSync('tools/integrity.json'))
    const changed = { ...inventory, sources: inventory.sources.map(entry => entry.path === source.path ? { ...entry, sha256: '0'.repeat(64) } : entry) }
    writeFileSync(join(directory, 'tools/inventories/ado-axi.json'), JSON.stringify(changed, null, 2) + '\n')
    const result = spawnSync(process.execPath, [join(directory, 'scripts/ado-inventory.ts')], { encoding: 'utf8' })
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('Inventory out of date: ado-axi')
  } finally { rmSync(directory, { recursive: true, force: true }) }
})
