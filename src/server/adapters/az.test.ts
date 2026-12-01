import { generateKeyPairSync } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { expect, test, vi } from 'vitest'
import { FakeTokenTransport, azureTestTenant, azureTestToken } from '../../../test/fixtures/azure-token-transport.js'
import { SecretScanner } from '../runner/scan.js'
import { createAzAdapter, azCredentialSchema } from './az.js'
import { AzureTokenCache } from './azure-token-cache.js'
import { azureAudiences } from './azure-tokens.js'
import { loadCredentialProfile } from './credential-profile.js'
import { decode, encode } from '@toon-format/toon'
import { rewriteSuggestions } from '../../cli/rewrite.js'
import { toolView } from '../../cli/views.js'
import { redactArguments } from '../audit/redact.js'

const reference = { id: 'synthetic-azure', tool: 'az-axi' as const, revision: 1 }
const credential = { auth: 'secret' as const, tenantId: azureTestTenant,
  clientId: '22222222-2222-4222-8222-222222222222', clientSecret: 'CANARY-azure-secret',
  subscriptions: ['synthetic-subscription'], allowWrites: true,
  workspaces: { synthetic: '33333333-3333-4333-8333-333333333333' } }
const writeLog = '/data/tool-logs/az-axi/writes.log'

test.each([
  { args: ['graph', 'query', 'Resources | count'], safe: ['graph', 'query', '[redacted]'] },
  { args: ['--full', 'rg', 'query', 'Resources | count'], safe: ['--full', 'rg', 'query', '[redacted]'] },
  { args: ['monitor', 'log-analytics', 'query', 'Heartbeat | count'], safe: ['monitor', 'log-analytics', 'query', '[redacted]'] },
])('positional KQL is redacted even when upstream rejects its spelling: $args', ({ args, safe }) => {
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog)
  adapter.validateArgs(args)
  expect(redactArguments(args, adapter.sensitiveArguments(args))).toEqual(safe)
})

test('unknown Azure flags identify the flag and valid command flags before credential access', () => {
  const adapter = createAzAdapter({ getCredential: vi.fn() }, writeLog)
  expect(() => adapter.validateArgs(['rg', 'query', '--graph-query', 'Resources | count']))
    .toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: 'Unknown flag --graph-query for az-axi rg query.',
      next: expect.stringContaining('--file') }))
})

test('Azure query help retains usable input examples with the hosted executable', () => {
  const upstream = spawnSync(process.execPath, ['tools/node_modules/@knowttl/az-axi/dist/bin/az-axi.js', 'rg', 'query', '--help'],
    { encoding: 'utf8' })
  expect(upstream.status).toBe(0)
  const hosted = rewriteSuggestions(upstream.stdout, 'az-axi')
  expect(hosted).toContain('artium-axi az-axi rg query --file query.kql')
  expect(hosted).toContain('cat query.kql | artium-axi az-axi rg query')
  expect(rewriteSuggestions(hosted, 'az-axi')).toBe(hosted)
})

test('hosted discovery advertises only flags accepted by the managed adapter', () => {
  const view = toolView({ name: 'az-axi', status: 'ok', version: '0.1.18', instances: [] })
  const help = JSON.parse(view.split('upstreamHelp: ')[1]) as string
  const flags = help.split('\n').find(line => line.startsWith('Flags: '))!.slice(7).split(', ')
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog)
  expect(flags).not.toEqual(expect.arrayContaining(['--config', '--profile', '--tenant']))
  for (const flag of flags) {
    adapter.validateArgs(['sub', 'list', flag, ...(['--help', '--full'].includes(flag) ? [] : ['1'])])
  }
})

test.each([
  [], ['sub', 'list'], ['account', 'list'], ['doctor'], ['auth', 'status'],
  ['storage', 'blob', 'list'], ['keyvault', 'secret', 'list'], ['acr', 'repository', 'list'],
  ['monitor', 'metrics', 'list'], ['vm', 'list'], ['network', 'nsg', 'list'],
  ['policy', 'assignment', 'list'], ['role', 'definition', 'list'], ['security', 'pricing', 'list'],
].map(args => [args]))('forwarded Azure help omits managed selectors: %j', args => {
  const upstream = spawnSync(process.execPath, ['tools/node_modules/@knowttl/az-axi/dist/bin/az-axi.js', ...args, '--help'],
    { encoding: 'utf8' })
  expect(upstream.status).toBe(0)
  const hosted = rewriteSuggestions(upstream.stdout, 'az-axi')
  expect(hosted).not.toMatch(/--(?:config|profile|tenant)\b/)
  expect(hosted).toContain('--full')
  expect(hosted).toContain('--subscription')
  expect(hosted).not.toMatch(/(?<!artium-axi )\baz-axi(?=\s|$)/)
  expect(rewriteSuggestions(hosted, 'az-axi')).toBe(hosted)
})

test.each(['json', 'toon'])('Azure %s invalid-input help filters declarations without changing data', format => {
  const upstream = spawnSync(process.execPath, ['tools/node_modules/@knowttl/az-axi/dist/bin/az-axi.js', 'sub', 'list', '--invalid'],
    { encoding: 'utf8' })
  expect(upstream.status).toBe(2)
  const error = decode(upstream.stdout) as { code: string, help: string[] }
  const value = { ...error, data: { help: 'Flags: --config, --profile, --tenant', name: '--profile' } }
  const input = format === 'json' ? JSON.stringify(value) : encode(value)
  const output = rewriteSuggestions(input, 'az-axi')
  const parsed = (format === 'json' ? JSON.parse(output) : decode(output)) as typeof value
  expect(parsed.code).toBe('UNKNOWN_FLAG')
  expect(parsed.help.join('\n')).not.toMatch(/--(?:config|profile|tenant)\b/)
  expect(parsed.help.join('\n')).toContain('--subscription')
  expect(parsed.help.join('\n')).toContain('Run `artium-axi az-axi sub list --help` for usage')
  expect(parsed.data).toEqual(value.data)
  expect(rewriteSuggestions(output, 'az-axi')).toBe(output)
})

test.each(['json', 'toon'].flatMap(format => ['Run', 'Check current state before trying again:'].flatMap(prose =>
  ['', 'artium-axi '].flatMap(prefix => [
    '--config /tmp/call/az-profile.json --profile artium --tenant synthetic',
    "--config='/tmp/call with spaces/az-profile.json' --profile=artium --tenant=synthetic",
  ].map(selectors => ({ format, prose, prefix, selectors }))))))(
  'hosted $format $prose recovery retains its read target with prefix "$prefix" and $selectors',
  async ({ format, prose, prefix, selectors }) => {
    const target = 'https://management.azure.com/subscriptions/synthetic-subscription/resourceGroups/synthetic?api-version=2022-12-01'
    const command = `az-axi api GET '${target}' --full`
    const value = { error: { code: 'UNKNOWN_OUTCOME' }, help: [`${prose} \`${prefix}${command} ${selectors}\``] }
    const input = format === 'json' ? JSON.stringify(value) : encode(value)
    const output = rewriteSuggestions(input, 'az-axi')
    const parsed = (format === 'json' ? JSON.parse(output) : decode(output)) as typeof value
    expect(parsed).toEqual({ ...value, help: [`${prose} \`artium-axi ${command}\``] })
    expect(rewriteSuggestions(output, 'az-axi')).toBe(output)
    const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog,
      new AzureTokenCache(new FakeTokenTransport()))
    const call = await adapter.prepare(['api', 'GET', target, '--full'], reference)
    expect(call.args).toEqual(['api', 'GET', target, '--full'])
    expect(call.environment.ARTIUM_SECRET_0).toBe(azureTestToken)
  })

test.each([
  [['sub', 'list'], 'armToken'],
  [['logs', 'query', 'Heartbeat', '-w', 'synthetic'], 'logsToken'],
  [['api', '/v1.0/users', '--resource=graph'], 'graphToken', true],
  [['storage', 'blob', 'list', '--account-name=synthetic', '--container-name=synthetic'], 'storageToken'],
  [['keyvault', 'secret', 'list', '--vault-name=synthetic'], 'vaultToken'],
  [['acr', 'repository', 'list', '--name=synthetic'], 'registryToken'],
] as const)('migrated az profile uses the brokered %s token through its shipped schema: %s', async (args, field, readOnly: boolean = false) => {
  const transport = new FakeTokenTransport()
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog,
    new AzureTokenCache(transport), loadCredentialProfile('az-axi', 'tools/node_modules/@knowttl/az-axi/axi-credential.schema.json'))
  const call = await adapter.prepare(args, reference)
  expect(call.files[0].name).toBe('az-axi/config.json')
  expect(JSON.parse(String(call.files[0].content))).toEqual({ version: 1, defaultProfile: 'artium', profiles: {
    artium: { auth: 'token', tenantId: credential.tenantId, subscriptions: credential.subscriptions,
      allowWrites: true, workspaces: credential.workspaces, [field]: { env: 'ARTIUM_SECRET_0' } },
  } })
  expect(call.environment).toEqual({ ARTIUM_SECRET_0: azureTestToken, AZ_AXI_READ_ONLY: String(readOnly), AZ_AXI_WRITE_LOG: writeLog })
  expect(transport.requests).toHaveLength(1)
  expect(call.secrets).toEqual(expect.arrayContaining([credential.clientSecret, azureTestToken]))
})

test.each([
  ['empty dashboard', [], 'arm'],
  ['explicit dashboard', ['home'], 'arm'],
  ['sub list', ['sub', 'list'], 'arm'],
  ['activity fetch budget', ['activity', 'list', '--all', '--max-rows', '2000'], 'arm'],
  ['metrics fetch budget', ['monitor', 'metrics', 'list', '--max-rows=2000'], 'arm'],
  ['subscription override', ['group', 'list', '-s', 'other', '--subscription=third'], 'arm'],
  ['leading subscription', ['--subscription=other', 'group', 'list'], 'arm'],
  ['canonical query', ['monitor', 'log-analytics', 'query', '--analytics-query', 'Heartbeat', '-w', 'synthetic'], 'logs'],
  ['alias query', ['logs', 'query', 'Heartbeat', '-w', 'synthetic'], 'logs'],
  ['literal query', ['logs', 'query', '-w', 'synthetic', '--', '--help'], 'logs'],
  ['Graph API', ['api', '/v1.0/users', '--resource=graph'], 'graph', true],
  ['storage', ['storage', 'blob', 'list', '--account-name=synthetic', '--container-name=synthetic'], 'storage'],
  ['vault', ['keyvault', 'secret', 'list', '--vault-name=synthetic'], 'vault'],
  ['registry', ['acr', 'repository', 'list', '--name=synthetic'], 'registry'],
] as const)('%s selects only the required token and retains native settings', async (_name, args, resource, readOnly: boolean = false) => {
  const transport = new FakeTokenTransport()
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(transport))
  const call = await adapter.prepare(args, reference)
  expect(transport.requests.map(request => request.form.get('scope'))).toEqual([`${azureAudiences[resource]}/.default`])
  expect(call.environment).toEqual({ AZ_AXI_CONFIG: 'az-profile.json', AZ_AXI_WRITE_LOG: writeLog,
    AZ_AXI_READ_ONLY: String(readOnly), ARTIUM_SECRET_0: azureTestToken })
  expect(JSON.parse(call.files[0].content as string)).toEqual({ version: 1, defaultProfile: 'artium', profiles: {
    artium: { auth: 'token', tenantId: credential.tenantId, subscriptions: credential.subscriptions,
      allowWrites: true, workspaces: credential.workspaces, [`${resource}Token`]: { env: 'ARTIUM_SECRET_0' } },
  } })
  if (_name !== 'leading subscription') expect(call.args).toEqual(args)
  expect(call.secrets).toEqual(expect.arrayContaining([credential.clientSecret, azureTestToken]))
})

test.each([
  [['rg', 'query'], ['--subscription=other']],
  [['logs', 'query', '-w', 'synthetic'], ['--subscription=other']],
  [['rg', 'query'], ['--subscription', 'other']],
  [['logs', 'query', '-w', 'synthetic'], ['--subscription', 'other']],
  [['rg', 'query'], ['-s', 'other']],
  [['logs', 'query', '-w', 'synthetic'], ['-s', 'other']],
  [['rg', 'query'], ['-s=other']],
  [['logs', 'query', '-w', 'synthetic'], ['-s=other']],
  [['rg', 'query'], ['--management-group=synthetic']],
  [['logs', 'query', '-w', 'synthetic'], ['--full']],
  [['rg', 'query'], ['--fields=name', '--limit=12']],
] as const)('leading selectors stay before the literal query: %j %j', async (command, selectors) => {
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
  const query = 'Resources | where name == "--subscription=literal"\n| take 1'
  const args = [...selectors, ...command, '--', query]
  adapter.validateArgs(args)
  const call = await adapter.prepare(args, reference)
  expect(call.args).toEqual([...command, ...selectors, '--', query])
  expect(JSON.parse(call.files[0].content as string).profiles.artium.subscriptions).toEqual(credential.subscriptions)
})

test.each([
  [['sub', 'list'], undefined],
  [['sub', 'list'], []],
  [['api', '/v1.0/users', '--resource=graph'], undefined],
  [['api', '/v1.0/users', '--resource=graph'], []],
] as const)('write-enabled credentials without write subscriptions prepare reads: %j %j', async (args, subscriptions) => {
  const adapter = createAzAdapter({ getCredential: async () => ({ ...credential, subscriptions }) }, writeLog,
    new AzureTokenCache(new FakeTokenTransport()))
  const call = await adapter.prepare(args, reference)
  expect(call.args).toEqual(args)
  const profile = JSON.parse(call.files[0].content as string).profiles.artium
  expect(profile.allowWrites).toBe(true)
  expect(profile.subscriptions).toEqual(subscriptions)
})

test.each([
  ['config', 'list'], ['setup'], ['az', 'group', 'list'], ['update'],
  ['sub', 'list', '--profile=other'], ['--tenant=other', 'sub', 'list'],
  ['sub', 'list', '--config', '/data/artium.db'], ['sub', 'list', '--tenant', 'other'],
  ['api', '/v1.0/users', '--resource=graph', '--resource=arm'],
].map(args => [args]))('unsafe or unsupported route fails before credential access: %j', async args => {
  const getCredential = vi.fn()
  await expect(createAzAdapter({ getCredential }, writeLog).prepare(args, reference)).rejects.toBeDefined()
  expect(getCredential).not.toHaveBeenCalled()
})

test.each(['file', 'body-file'])('%s only transports an uploaded leaf and normalizes equals syntax', async flag => {
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
  const args = flag === 'file' ? ['logs', 'query', '-w', 'synthetic'] : ['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--api-version=2022-12-01']
  await expect(adapter.prepare([...args, `--${flag}=/data/artium.db`], reference)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  await expect(adapter.prepare([...args, `--${flag}=-`], reference, { stdin: 'synthetic' })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  const call = await adapter.prepare([...args, `--${flag}=input.json`], reference,
    { files: [{ name: 'input.json', contentBase64: 'c3ludGhldGlj' }] })
  expect(call.args.slice(-2)).toEqual([`--${flag}`, 'input.json'])
  expect(call.fileArguments).toEqual([call.args.length - 1])
})

test.each([
  { command: ['graph', 'query'], flag: 'file' },
  { command: ['rg', 'query'], flag: 'file' },
  { command: ['logs', 'query', '-w', 'synthetic'], flag: 'file' },
  { command: ['monitor', 'log-analytics', 'query', '-w', 'synthetic'], flag: 'file' },
  { command: ['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--api-version=2022-12-01'], flag: 'body-file' },
].flatMap(route => ['separated', 'equals'].flatMap(syntax => ['input.json', '-input.json'].map(name => ({ ...route, syntax, name })))))(
  '$command accepts the uploaded $name through $syntax --$flag', async ({ command, flag, syntax, name }) => {
    const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
    const args = [...command, ...(syntax === 'equals' ? [`--${flag}=${name}`] : [`--${flag}`, name]), '--full']
    const input = { files: [{ name, contentBase64: 'c3ludGhldGlj' }] }
    adapter.validateArgs(args, input)
    const call = await adapter.prepare(args, reference, input)
    expect(call.args).toEqual([...command, `--${flag}`, name, '--full'])
    expect(call.fileArguments).toEqual([command.length + 1])
  })

test.each(['file', 'body-file'].flatMap(flag => ['separated', 'equals'].map(syntax => ({ flag, syntax }))))(
  '--$flag rejects an unmatched dash-prefixed leaf in $syntax form', ({ flag, syntax }) => {
    const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog)
    const command = flag === 'file' ? ['rg', 'query'] : ['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic']
    const args = [...command, ...(syntax === 'equals' ? [`--${flag}=-missing.json`] : [`--${flag}`, '-missing.json'])]
    expect(() => adapter.validateArgs(args, { files: [{ name: '-input.json', contentBase64: 'c3ludGhldGlj' }] }))
      .toThrow(expect.objectContaining({ code: syntax === 'equals' ? 'UNSUPPORTED_INPUT' : 'INVALID_INPUT' }))
  })

test('certificate preparation keeps the key and exact assertion in the scan set', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } })
  const transport = new FakeTokenTransport()
  const value = { auth: 'certificate', tenantId: credential.tenantId, clientId: credential.clientId,
    privateKey, thumbprintSha256: 'ab'.repeat(32), allowWrites: true }
  const call = await createAzAdapter({ getCredential: async () => value }, writeLog, new AzureTokenCache(transport))
    .prepare(['sub', 'list'], reference)
  const assertion = transport.requests[0].form.get('client_assertion')!
  expect(call.secrets).toEqual(expect.arrayContaining([privateKey, assertion, azureTestToken]))
  expect(call.files[0].content).not.toContain(privateKey)
  for (const secret of [privateKey, assertion, azureTestToken]) {
    const scanner = new SecretScanner(call.secrets)
    expect(scanner.scan('stdout', Buffer.from(encodeURIComponent(secret)))).toBe(true)
  }
})

test('invalid profile or missing revision fails safely', async () => {
  expect(azCredentialSchema.safeParse({ ...credential, tokenEnv: { arm: 'OTHER' } }).success).toBe(false)
  await expect(createAzAdapter({ getCredential: async () => credential }, writeLog)
    .prepare(['sub', 'list'], { id: reference.id, tool: reference.tool })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
})

test.each([[['sub', 'list', '--help']], [['home', '--help']], [['--help']], [['--version']]])('local call %j does not mint a token', async args => {
  const transport = new FakeTokenTransport()
  await createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(transport)).prepare(args, reference)
  expect(transport.requests).toEqual([])
})

test.each([
  [['api', 'GET', '/subscriptions'], 'read'],
  [['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--help'], 'read'],
  [['api', 'POST', '/providers/Microsoft.ResourceGraph/resources'], 'read'],
  [['api', 'POST', '/v1/workspaces/synthetic/query', '--resource=logs'], 'read'],
  [['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic'], 'write'],
  [['api', 'PUT', '/subscriptions/synthetic-subscription/resourceGroups/synthetic'], 'write'],
  [['api', 'POST', '/v1.0/users', '--resource=graph'], 'write'],
  [['api', 'POST', '/subscriptions/synthetic-subscription/resourceGroups/synthetic/providers/Microsoft.Storage/storageAccounts/synthetic/listKeys'], 'write'],
  [['sub', 'list'], 'read'],
])('classify %j as %s', (args, effect) => {
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog)
  expect(adapter.classify(args).effect).toBe(effect)
})

test.each([
  { args: ['api', 'PUT', '/subscriptions/synthetic-subscription/resourceGroups/synthetic'], operation: 'PUT',
    target: '/subscriptions/synthetic-subscription/resourceGroups/synthetic',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--full'] },
  { args: ['api', 'patch', '/subscriptions/synthetic-subscription/resourceGroups/synthetic'], operation: 'PATCH',
    target: '/subscriptions/synthetic-subscription/resourceGroups/synthetic',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--full'] },
  { args: ['--full', 'api', 'DELETE', '/subscriptions/synthetic-subscription/resourceGroups/synthetic'], operation: 'DELETE',
    target: '/subscriptions/synthetic-subscription/resourceGroups/synthetic',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--full'] },
  { args: ['api', 'POST', '/subscriptions/synthetic-subscription/resourceGroups/synthetic/action'], operation: 'POST',
    target: '/subscriptions/synthetic-subscription/resourceGroups/synthetic/action',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--full'] },
  { args: ['tag', 'update', '--subscription=synthetic-subscription', '--resource-id=/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--operation=merge', '--tags=synthetic=yes', '--execute'],
    operation: 'tag update', target: '/subscriptions/synthetic-subscription/resourceGroups/synthetic',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/resourceGroups/synthetic/providers/Microsoft.Resources/tags/default', '--api-version', '2021-04-01', '--full'] },
  { args: ['security', 'alert', 'update', '-s', 'synthetic-subscription', '-l', 'synthetic', '-n', 'synthetic', '--status=resolve', '--execute'],
    operation: 'security alert update', target: '/subscriptions/synthetic-subscription/providers/Microsoft.Security/locations/synthetic/alerts/synthetic',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/providers/Microsoft.Security/locations/synthetic/alerts/synthetic', '--api-version', '2022-01-01', '--full'] },
  { args: ['defender', 'alerts', 'update', '-s', 'synthetic-subscription', '-l', 'synthetic', '-n', 'synthetic', '--status=resolve', '--execute'],
    operation: 'security alert update', target: '/subscriptions/synthetic-subscription/providers/Microsoft.Security/locations/synthetic/alerts/synthetic',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/providers/Microsoft.Security/locations/synthetic/alerts/synthetic', '--api-version', '2022-01-01', '--full'] },
  { args: ['sentinel', 'incident', 'update', '-s', 'synthetic-subscription', '-g', 'synthetic', '--workspace-name=synthetic', '-n', 'synthetic', '--status=Closed', '--execute'],
    operation: 'sentinel incident update', target: { subscription: 'synthetic-subscription', 'resource-group': 'synthetic', 'workspace-name': 'synthetic', name: 'synthetic' },
    afterCheck: "Use the returned incident id as <incident-ARM-id>, then inspect all incident fields before retrying: artium-axi az-axi api GET '<incident-ARM-id>' --api-version 2025-09-01 --full",
    checkArgs: ['sentinel', 'incident', 'show', '--subscription', 'synthetic-subscription', '--resource-group', 'synthetic', '--workspace-name', 'synthetic', '--name', 'synthetic', '--full'] },
  { args: ['sentinel', 'incident', 'comment', 'create', '-s', 'synthetic-subscription', '-g', 'synthetic', '--workspace-name=synthetic', '--incident-id=synthetic', '--message=synthetic', '--execute'],
    operation: 'sentinel incident comment create', target: { subscription: 'synthetic-subscription', 'resource-group': 'synthetic', 'workspace-name': 'synthetic', 'incident-id': 'synthetic' },
    afterCheck: "Use the returned incident id as <incident-ARM-id>, then inspect the comments before retrying: artium-axi az-axi api GET '<incident-ARM-id>/comments' --api-version 2025-09-01 --all --full",
    checkArgs: ['sentinel', 'incident', 'show', '--subscription', 'synthetic-subscription', '--resource-group', 'synthetic', '--workspace-name', 'synthetic', '--incident-id', 'synthetic', '--full'] },
  { args: ['network', 'nsg', 'rule', 'create', '-s', 'synthetic-subscription', '-g', 'synthetic', '--nsg-name=synthetic', '-n', 'synthetic', '--execute'],
    operation: 'network nsg rule create', target: '/subscriptions/synthetic-subscription/resourceGroups/synthetic/providers/Microsoft.Network/networkSecurityGroups/synthetic/securityRules/synthetic',
    checkArgs: ['api', 'GET', '/subscriptions/synthetic-subscription/resourceGroups/synthetic/providers/Microsoft.Network/networkSecurityGroups/synthetic/securityRules/synthetic', '--api-version', '2024-05-01', '--full'] },
])('executed mutation $args carries exact read recovery guidance', async ({ args, operation, target, checkArgs, afterCheck }) => {
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
  const call = await adapter.prepare(args, reference)
  expect(call.write).toEqual({ operation, target: JSON.stringify(target), checkArgs, afterCheck })
  adapter.validateArgs(call.write!.checkArgs)
  const check = await adapter.prepare(call.write!.checkArgs, reference)
  expect(check.write).toBeUndefined()
})

test.each([
  ['api', 'GET', '/subscriptions'],
  ['api', 'HEAD', '/subscriptions'],
  ['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--help'],
  ['api', 'POST', '/providers/Microsoft.ResourceGraph/resources'],
  ['api', 'POST', '/subscriptions/synthetic/providers/Microsoft.Resources/deployments/synthetic/whatIf'],
  ['api', 'POST', '/subscriptions/synthetic/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults'],
  ['api', 'POST', '/subscriptions/synthetic/providers/Microsoft.SecurityInsights/incidents/11111111-1111-4111-8111-111111111111/alerts'],
  ['api', 'POST', '/v1.0/directoryObjects/getByIds', '--resource=graph'],
  ['api', 'POST', '/v1/workspaces/synthetic/query', '--resource=logs'],
  ['api', 'POST', '/v1.0/users', '--resource=graph'],
  ['tag', 'update', '--resource-id=/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--execute=false'],
].map(args => [args]))('read, help, preview or tool-refused non-ARM write %j has no ambiguous-write mapping', async args => {
  const call = await createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(new FakeTokenTransport()))
    .prepare(args, reference)
  expect(call.write).toBeUndefined()
})

test.each([
  ['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--body', '{}'],
  ['api', 'DELETE', '/subscriptions/synthetic-subscription/resourceGroups/synthetic'],
].map(args => [args]))('ARM api write %j prepares with the write switch off and the native read-only switch false', async args => {
  const adapter = createAzAdapter({ getCredential: async () => ({ ...credential, allowWrites: false }), getSettings: () => ({}) },
    writeLog, new AzureTokenCache(new FakeTokenTransport()))
  expect(adapter.executesWrite!(args)).toBe(true)
  const call = await adapter.prepare(args, reference)
  expect(call.environment.AZ_AXI_READ_ONLY).toBe('false')
  expect(call.args).toEqual(args)
  expect(call.write?.operation).toBe(args[1])
})

test('named Azure writes still require the write switch', async () => {
  const adapter = createAzAdapter({ getCredential: async () => credential, getSettings: () => ({}) }, writeLog,
    new AzureTokenCache(new FakeTokenTransport()))
  await expect(adapter.prepare(['tag', 'update', '--subscription=synthetic-subscription',
    '--resource-id=/subscriptions/synthetic-subscription/resourceGroups/synthetic', '--operation=merge', '--tags=synthetic=yes', '--execute'], reference))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
})

test.each(['execute', 'confirm=synthetic', 'timeout=5', 'no-wait', 'dry-run'])('api refuses the retired --%s flag', flag => {
  const adapter = createAzAdapter({ getCredential: vi.fn() }, writeLog)
  expect(() => adapter.validateArgs(['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/synthetic', `--${flag}`]))
    .toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
})

test.each([
  { name: 'credential-returning action', args: ['api', 'POST', '/subscriptions/synthetic-subscription/resourceGroups/synthetic/providers/Microsoft.Storage/storageAccounts/synthetic/listKeys', '--api-version=2023-01-01'],
    message: 'returns credentials' },
  { name: 'Graph write', args: ['api', 'POST', '/v1.0/users', '--resource=graph', '--body', '{}'], message: 'are not supported' },
  { name: 'Logs write', args: ['api', 'PUT', '/v1/workspaces/synthetic/query', '--resource=logs', '--body', '{}'], message: 'are not supported' },
])('the pinned CLI refuses an api $name before sending it', async ({ args, message }) => {
  const transport = new FakeTokenTransport()
  const adapter = createAzAdapter({ getCredential: async () => credential }, writeLog, new AzureTokenCache(transport))
  const call = await adapter.prepare(args, reference)
  const cwd = mkdtempSync(join(tmpdir(), 'artium-az-boundary-'))
  try {
    for (const file of call.files) {
      mkdirSync(dirname(join(cwd, file.name)), { recursive: true, mode: 0o700 })
      writeFileSync(join(cwd, file.name), file.content, { mode: 0o600 })
    }
    const egress = join(cwd, 'egress.log')
    const result = spawnSync(process.execPath, ['--import', join(process.cwd(), 'test/fake-service/no-egress.mjs'),
      join(process.cwd(), 'tools/node_modules/@knowttl/az-axi/dist/bin/az-axi.js'), ...call.args],
    { encoding: 'utf8', cwd, env: { PATH: process.env.PATH, ...call.environment, ARTIUM_TEST_EGRESS_LOG: egress } })
    expect(result.status).not.toBe(0)
    expect(decode(result.stdout)).toMatchObject({ code: 'READ_ONLY', error: expect.stringContaining(message) })
    expect(existsSync(egress)).toBe(false)
  } finally {
    rmSync(cwd, { recursive: true, force: true })
  }
})
