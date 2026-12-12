import { expect, test, vi } from 'vitest'
import { decode, encode } from '@toon-format/toon'
import { rewriteSuggestions } from '../../cli/rewrite.js'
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

test('blocked overrides, unsafe api calls, conflicting methods, and malformed flags fail before credential load', async () => {
  const getCredential = vi.fn()
  const isolated = createAdoAdapter({ getCredential })
  for (const args of [
    ['--org', 'other', 'project', 'list'], ['project', 'list', '--profile=other'], ['project', 'list', '--config', 'x'],
    ['api', 'https://dev.azure.com/other/_apis/projects'], ['api', 'POST', '_apis/projects', '--method', 'GET', '--help'],
    ['wiki', 'page', 'create', '--wiki', 'S.wiki', '--path', '/Home', '--file', '/etc/hostname'],
  ]) await expect(isolated.prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  await expect(isolated.prepare(['api', '_apis/projects'], reference, { stdin: '{}' })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  await expect(isolated.prepare([], { ...reference, tool: 'az-axi' })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
  expect(getCredential).not.toHaveBeenCalled()
  for (const args of [
    ['api', '_apis/projects', '--method=GET', '--method=DELETE'], ['project', 'list', '--limit'],
    ['project', 'list', '--full=maybe'], ['project', 'list', '--unknown'], ['api'], ['api', 'POST'],
  ]) await expect(adapter().prepare(args, reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect((await adapter().prepare(['api', 'POST', '_apis/projects', '--help'], reference)).effect).toBe('read')
  expect((await adapter().prepare(['api', '_apis/wiki/wikis', '--paginate'], reference)).args).toEqual(['api', '_apis/wiki/wikis', '--paginate=true'])
})

test('invalid JSON bodies report exact position without echoing secrets and enforce 64 KiB body limit', async () => {
  const err = await adapter(true).prepare(['api', 'POST', '_apis/projects', '--body', '{"title":"CANARY-ado-body",}'], reference).catch(e => e)
  expect(err).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('position 27 (line 1 column 28)') })
  expect(JSON.stringify({ m: err.message, n: err.next })).not.toContain('CANARY-ado-body')
  const oversized = '"' + 'é'.repeat(32767) + 'x"'
  await expect(adapter(true).prepare(['api', 'POST', '_apis/projects', `--body=${oversized}`], reference))
    .rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('65536-byte') })
})

test('raw api writes are open passthroughs while named/wiki writes require allowWrites and carry recovery reads', async () => {
  const raw = await createAdoAdapter({ getCredential: async () => credential, getSettings: () => ({}) })
    .prepare(['api', 'POST', '_apis/projects', '--body', '{}'], reference)
  expect(raw).toMatchObject({ effect: 'write', environment: { ADO_AXI_READ_ONLY: 'false' } })
  expect(raw.environment.ADO_AXI_WRITES).toBeUndefined()
  const getCred = vi.fn(async () => ({ ...credential, allowWrites: true }))
  await expect(createAdoAdapter({ getCredential: getCred, getSettings: () => ({}) }).prepare(['pr', 'abandon', '42'], reference))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCred).not.toHaveBeenCalled()
  for (const [args, check] of [
    [['work-item', 'update', '42', '--description', ''], ['api', '_apis/wit/workitems/42', '--no-project', '--query', '$expand=all', '--full']],
    [['pr', 'comment', '42', '--body', 'Synthetic'], ['pr', 'get', '42', '--threads', '--full']],
    [['wiki', 'page', 'create', '--wiki', 'S.wiki', '--path', '/Home', '--content', '# S'], ['wiki', 'page', 'get', '--wiki', 'S.wiki', '--path', '/Home', '--full']],
  ] as const) {
    const call = await adapter(true).prepare([...args, '--project', 'Other'], reference)
    expect(call).toMatchObject({ effect: 'write', environment: { ADO_AXI_WRITES: '1' } })
    expect(call.write?.checkArgs).toEqual([...check, '--project', 'Other'])
    expect((await adapter().prepare(call.write!.checkArgs, reference)).effect).toBe('read')
  }
  expect(redactArguments(['wiki', 'page', 'create', '--content', 'CANARY'], adapter(true).sensitiveArguments!(['wiki', 'page', 'create', '--content', 'CANARY'])))
    .toEqual(['wiki', '[redacted]', '[redacted]', '--content', '[redacted]'])
})

test('PAT profile registers raw+Basic secrets, service principal mints/caches/invalidates tokens with scoped trust', async () => {
  const pat = await adapter().prepare(['--project', 'Other', 'project', 'list'], reference)
  expect(pat.environment).toEqual({ ADO_AXI_CONFIG: 'ado-profile.json', ARTIUM_SECRET_0: credential.token, ADO_AXI_READ_ONLY: 'true' })
  expect(pat.secrets).toEqual([credential.token, Buffer.from(`:${credential.token}`).toString('base64')])
  expect(JSON.stringify(pat.files)).not.toContain(credential.token)

  const trust = [{ endpoint: 'https://login.microsoftonline.com/', pem: 'synthetic-pem', fingerprint: 'a', leafFingerprint: 'l', mode: 'pin' as const }]
  const network = new FakeTokenTransport()
  const cache = new AzureTokenCache(network)
  const acquire = vi.spyOn(cache, 'acquire')
  const sp = createAdoAdapter({ getCredential: async () => serviceCredential, getTrust: () => trust }, cache)
  expect(toolEndpoints('ado-axi', serviceCredential).map(u => u.href)).toContain('https://login.microsoftonline.com/')
  const spCall = await sp.prepare(['project', 'list'], reference)
  expect(spCall).toMatchObject({ pathPrefix: adoPathPrefix, secrets: [serviceCredential.clientSecret, azureTestToken] })
  expect(acquire).toHaveBeenCalledWith(expect.objectContaining({ trust }), { required: ['devops'], optional: [] })
  await sp.prepare(['project', 'list'], reference)
  expect(network.requests).toHaveLength(1)
  sp.invalidateCredential!({ ...reference, revision: 2 })
  await expect(sp.prepare([], reference)).rejects.toMatchObject({ code: 'REVISION_CONFLICT' })
  await sp.prepare([], { ...reference, revision: 2 })
  expect(network.requests).toHaveLength(2)
  await expect(sp.prepare([], { ...reference, revision: undefined })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
})

test('credential validation, org normalization, run journal, and suggestion rewriting', async () => {
  for (const bad of [{ ...serviceCredential, token: 't' }, { ...credential, auth: 'az' }, { ...credential, org: 'bad/org' }, { ...credential, token: ' ' }]) {
    expect(adoCredentialSchema.safeParse(bad).success).toBe(false)
  }
  expect(adoProfile.parseInput({ ...credential, org: 'https://dev.azure.com/synthetic-org/' }).value.org).toBe('synthetic-org')
  expect(() => adoProfile.parseInput({ ...credential, org: 'https://dev.azure.com/synthetic-org/Project' })).toThrow('org must be an Azure DevOps organization')
  expect(await (await prepareRunJournal({}, 'ado-axi', 'write')).action(false)).toBe('unknown')
  await expect(prepareRunJournal({}, 'ado-axi')).rejects.toThrow('Missing host-classified effect')
  const doc = { body: 'ado-axi config list', help: ['Run `ado-axi project list --org other`', 'Run `az login`', 'MSYS_NO_PATHCONV=1 ado-axi pr comment 812 --file /src/File.cs'] }
  const out = decode(rewriteSuggestions(encode(doc) + '\n', 'ado-axi')) as typeof doc
  expect(out.body).toBe(doc.body)
  expect(out.help[0]).toBe('Run `artium-axi ado-axi project list`')
  expect(out.help[1]).toContain('Artium manages the organization')
  expect(out.help[2]).toBe('MSYS_NO_PATHCONV=1 artium-axi ado-axi pr comment 812 --file /src/File.cs')
})
