import { generateKeyPairSync } from 'node:crypto'
import { expect, test, vi } from 'vitest'
import { encode, decode } from '@toon-format/toon'
import { FakeTokenTransport, azureTestTenant, azureTestToken } from '../../../test/fixtures/azure-token-transport.js'
import { SecretScanner } from '../runner/scan.js'
import { createAzAdapter, azCredentialSchema } from './az.js'
import { AzureTokenCache } from './azure-token-cache.js'
import { azureAudiences } from './azure-tokens.js'
import { loadCredentialProfile } from './credential-profile.js'
import { rewriteSuggestions } from '../../cli/rewrite.js'
import { toolView } from '../../cli/views.js'
import { redactArguments } from '../audit/redact.js'

const reference = { id: 'synthetic-azure', tool: 'az-axi' as const, revision: 1 }
const credential = { auth: 'secret' as const, tenantId: azureTestTenant,
  clientId: '22222222-2222-4222-8222-222222222222', clientSecret: 'CANARY-azure-secret',
  subscriptions: ['synthetic-subscription'], allowWrites: true,
  workspaces: { synthetic: '33333333-3333-4333-8333-333333333333' } }
const writeLog = '/data/tool-logs/az-axi/writes.log'

test('positional KQL redaction, unknown flag diagnostics, and hosted discovery flags', () => {
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog)
  expect(redactArguments(['--full', 'rg', 'query', 'Resources | count'], adapter.sensitiveArguments(['--full', 'rg', 'query', 'Resources | count'])))
    .toEqual(['--full', 'rg', 'query', '[redacted]'])
  expect(() => adapter.validateArgs(['rg', 'query', '--graph-query', 'Resources | count']))
    .toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: 'Unknown flag --graph-query for az-axi rg query.', next: expect.stringContaining('--file') }))
  const view = toolView({ name: 'az-axi', status: 'ok', version: '0.2.2', instances: [] })
  const help = JSON.parse(view.split('upstreamHelp: ')[1]) as string
  const flags = help.split('\n').find(l => l.startsWith('Flags: '))!.slice(7).split(', ')
  expect(flags).not.toEqual(expect.arrayContaining(['--config', '--profile', '--tenant']))
  const recovery = decode(rewriteSuggestions(encode({ help: ["Run `az-axi api GET 'https://management.azure.com/x' --config /tmp/c --profile artium --tenant t`"] }), 'az-axi')) as { help: string[] }
  expect(recovery.help[0]).toBe("Run `artium-axi az-axi api GET 'https://management.azure.com/x'`")
})

test.each([
  [['sub', 'list'], 'arm', false],
  [['logs', 'query', 'Heartbeat', '-w', 'synthetic'], 'logs', false],
  [['api', '/v1.0/users', '--resource=graph'], 'graph', true],
  [['storage', 'blob', 'list', '--account-name=s', '--container-name=s'], 'storage', false],
  [['keyvault', 'secret', 'list', '--vault-name=s'], 'vault', false],
  [['acr', 'repository', 'list', '--name=s'], 'registry', false],
] as const)('selects only the required %s audience token and retains native settings', async (args, resource, readOnly) => {
  const transport = new FakeTokenTransport()
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog,
    new AzureTokenCache(transport), loadCredentialProfile('az-axi', 'tools/node_modules/@knowttl/az-axi/axi-credential.schema.json'))
  const call = await adapter.prepare(args, reference)
  expect(transport.requests.map(r => r.form.get('scope'))).toEqual([`${azureAudiences[resource]}/.default`])
  expect(call.environment).toEqual({ ARTIUM_SECRET_0: azureTestToken, AZ_AXI_READ_ONLY: String(readOnly), AZ_AXI_WRITE_LOG: writeLog })
  expect(JSON.parse(String(call.files[0].content)).profiles.artium).toMatchObject({ auth: 'token', [`${resource}Token`]: { env: 'ARTIUM_SECRET_0' } })
  expect(call.secrets).toEqual(expect.arrayContaining([credential.clientSecret, azureTestToken]))
})

test('leading selectors stay before literal query, help mints no token, and certificate assertion is scanned', async () => {
  const transport = new FakeTokenTransport()
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(transport))
  await adapter.prepare(['sub', 'list', '--help'], reference)
  expect(transport.requests).toEqual([])
  const query = 'Resources | where name == "--subscription=literal"'
  const call = await adapter.prepare(['--subscription=other', 'rg', 'query', '--', query], reference)
  expect(call.args).toEqual(['rg', 'query', '--subscription=other', '--', query])

  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } })
  const certTransport = new FakeTokenTransport()
  const certCall = await createAzAdapter({ getCredential: async () => ({ auth: 'certificate', tenantId: credential.tenantId, clientId: credential.clientId,
    privateKey, thumbprintSha256: 'ab'.repeat(32), allowWrites: true }) }, writeLog, new AzureTokenCache(certTransport)).prepare(['sub', 'list'], reference)
  const assertion = certTransport.requests[0].form.get('client_assertion')!
  expect(certCall.secrets).toEqual(expect.arrayContaining([privateKey, assertion, azureTestToken]))
  expect(certCall.files[0].content).not.toContain(privateKey)
  expect(new SecretScanner(certCall.secrets).scan('stdout', Buffer.from(encodeURIComponent(assertion)))).toBe(true)
  expect(azCredentialSchema.safeParse({ ...credential, tokenEnv: { arm: 'OTHER' } }).success).toBe(false)
  await expect(adapter.prepare(['sub', 'list'], { id: reference.id, tool: reference.tool })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
})

test('unsafe routes, retired api flags, and file/body-file upload boundaries', async () => {
  const getCredential = vi.fn()
  const isolated = createAzAdapter({ getCredential }, writeLog)
  for (const args of [
    ['config', 'list'], ['setup'], ['sub', 'list', '--profile=other'], ['--tenant=other', 'sub', 'list'],
    ['api', '/v1.0/users', '--resource=graph', '--resource=arm'],
    ['api', 'PATCH', '/subscriptions/s/resourceGroups/s', '--execute'],
    ['api', 'PATCH', '/subscriptions/s/resourceGroups/s', '--dry-run'],
  ]) await expect(isolated.prepare(args, reference)).rejects.toBeDefined()
  expect(getCredential).not.toHaveBeenCalled()

  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
  for (const [args, flag] of [
    [['rg', 'query'], 'file'],
    [['api', 'PATCH', '/subscriptions/s/resourceGroups/s', '--api-version=2022-12-01'], 'body-file'],
  ] as const) {
    await expect(adapter.prepare([...args, `--${flag}=/data/artium.db`], reference)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
    await expect(adapter.prepare([...args, `--${flag}=-`], reference, { stdin: 'x' })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
    const ok = await adapter.prepare([...args, `--${flag}=-input.json`], reference, { files: [{ name: '-input.json', contentBase64: 'c3ludGhldGlj' }] })
    expect(ok.args.slice(-2)).toEqual([`--${flag}`, '-input.json'])
    expect(() => adapter.validateArgs([...args, `--${flag}=-missing.json`], { files: [{ name: '-input.json', contentBase64: 'c3ludGhldGlj' }] }))
      .toThrow(expect.objectContaining({ code: 'UNSUPPORTED_INPUT' }))
  }
})

test('classify, ARM passthrough writes, named write gating, and exact read recovery guidance', async () => {
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
  for (const [args, effect] of [
    [['api', 'GET', '/subscriptions'], 'read'], [['api', 'POST', '/providers/Microsoft.ResourceGraph/resources'], 'read'],
    [['api', 'POST', '/v1/workspaces/s/query', '--resource=logs'], 'read'], [['api', 'PATCH', '/subscriptions/s/resourceGroups/s'], 'write'],
    [['api', 'POST', '/v1.0/users', '--resource=graph'], 'write'],
    [['api', 'POST', '/subscriptions/s/resourceGroups/s/providers/Microsoft.Storage/storageAccounts/s/listKeys'], 'write'],
  ] as const) expect(adapter.classify([...args]).effect).toBe(effect)

  const off = createAzAdapter({ getCredential: async () => ({ ...credential, allowWrites: false }), getSettings: () => ({}) }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
  const rawWrite = await off.prepare(['api', 'PATCH', '/subscriptions/s/resourceGroups/s', '--body', '{}'], reference)
  expect(rawWrite).toMatchObject({ environment: { AZ_AXI_READ_ONLY: 'false' }, write: { operation: 'PATCH' } })
  await expect(off.prepare(['tag', 'update', '--subscription=s', '--resource-id=/subscriptions/s/resourceGroups/s', '--operation=merge', '--tags=a=b', '--execute'], reference))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })

  for (const [args, op] of [
    [['api', 'PUT', '/subscriptions/s/resourceGroups/s'], 'PUT'],
    [['tag', 'update', '--subscription=s', '--resource-id=/subscriptions/s/resourceGroups/s', '--operation=merge', '--tags=a=b', '--execute'], 'tag update'],
    [['sentinel', 'incident', 'update', '-s', 's', '-g', 's', '--workspace-name=s', '-n', 's', '--status=Closed', '--execute'], 'sentinel incident update'],
  ] as const) {
    const call = await adapter.prepare([...args], reference)
    expect(call.write?.operation).toBe(op)
    expect((await adapter.prepare(call.write!.checkArgs, reference)).write).toBeUndefined()
  }
  expect((await adapter.prepare(['api', 'POST', '/v1.0/users', '--resource=graph'], reference)).write).toBeUndefined()
})

test.each([['with the tool\'s schema', true], ['without a loaded schema', false]])('%s, leaves the write scope to Azure only when told so and no list is stored', async (_name, loaded) => {
  const profile = loaded ? loadCredentialProfile('az-axi', 'tools/node_modules/@knowttl/az-axi/axi-credential.schema.json') : undefined
  const { subscriptions: _, ...open } = credential, read = ['sub', 'list']
  const prepared = async (stored: Record<string, unknown>, vendorDecidesScope?: () => boolean) => {
    const call = await createAzAdapter({ getCredential: async () => stored, vendorDecidesScope }, writeLog, new AzureTokenCache(new FakeTokenTransport()), profile).prepare(read, reference)
    return (JSON.parse(String(call.files[0]!.content)) as { profiles: { artium: Record<string, unknown> } }).profiles.artium
  }
  const scope = (p: Record<string, unknown>) => Object.fromEntries(['allowWrites', 'subscriptions', 'writeManagementGroups', 'writeTenant'].filter(k => k in p).map(k => [k, p[k]]))
  const limits = { writeManagementGroups: [], writeTenant: false }, decides = () => true
  expect(scope(await prepared(open, decides))).toEqual({ allowWrites: true })
  expect(scope(await prepared(credential, decides))).toEqual({ allowWrites: true, subscriptions: credential.subscriptions, ...limits })
  expect(scope(await prepared({ ...open, allowWrites: false }, decides))).toEqual({ allowWrites: false, ...limits })
  for (const source of [undefined, () => false]) {
    // With the schema Artium refuses the missing list. Without it the empty scopes make the tool refuse it.
    if (loaded) await expect(prepared(open, source)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
    else expect(scope(await prepared(open, source))).toEqual({ allowWrites: true, ...limits })
  }
  await expect(prepared({ ...open, subscriptions: null }, decides)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
  if (loaded) await expect(prepared({ ...open, subscriptions: [] }, decides)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
  else expect(scope(await prepared({ ...open, subscriptions: [] }, decides))).toEqual({ allowWrites: true, subscriptions: [], ...limits })
})
