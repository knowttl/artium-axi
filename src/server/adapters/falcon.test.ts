import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { withFakeService } from '../../../test/fake-service/fixture.js'
import { Runner } from '../runner/runner.js'
import type { RunnerInput } from '../runner/input.js'
import { createFalconAdapter, falconManifest, falconWritePolicy, prepareFalcon } from './falcon.js'
import { CredentialProfile } from './credential-profile.js'
import { prepareRunJournal } from './run-journal.js'
import { toolPaths } from '../config.js'
import { toolInput } from '../../cli/input.js'

let directory: string
let configuration: { clientIdFile: string, clientSecretFile: string, region: string, memberCid?: string }
const writeCalls = [
  ['search', 'start', '--query', 'synthetic'], ['search', 'stop', 'synthetic-search'],
  ['host', 'usb', 'a'.repeat(32)], ['identity', 'activity', 'a'.repeat(32)], ['malquery', 'search', '--string', 'synthetic'],
  ['rtr', 'run', 'a'.repeat(32), '--command', 'ps', '--execute', '--confirm', `${'a'.repeat(32)}:ps`],
]
beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'artium-falcon-test-'))
  configuration = { clientIdFile: join(directory, 'client-id'), clientSecretFile: join(directory, 'client-secret'), region: 'us-2' }
  await writeFile(configuration.clientIdFile, 'CANARY-falcon-id\n', { mode: 0o600 })
  await writeFile(configuration.clientSecretFile, 'CANARY-falcon-secret\n', { mode: 0o600 })
})
afterEach(async () => { await rm(directory, { recursive: true, force: true }) })

test.each([false, true].flatMap(managed => [
  { managed, settings: {} },
  { managed, settings: { allowWrites: true } },
  { managed, settings: { writes: { allowWrites: true, operations: ['malquery search'] } } },
  { managed, settings: { writes: { allowWrites: true, operations: ['rtr run', 'malquery search'] } } },
  { managed, settings: { writes: { allowWrites: false, operations: ['malquery search'] } } },
]))('passive admission stays read-only with managed=$managed and settings=$settings', async ({ managed, settings }) => {
  const value = { clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2', ...settings }
  const profile = managed ? new CredentialProfile({ type: 'object', additionalProperties: false,
    properties: { clientId: { type: 'string' }, clientSecret: { type: 'object', 'x-secret': true,
      properties: { env: { type: 'string' } }, required: ['env'] }, region: { type: 'string' } } }, 'falcon-axi') : undefined
  const adapter = createFalconAdapter({ getCredential: async () => value }, join(directory, 'writes.log'), profile)
  const reference = { id: 'synthetic', tool: 'falcon-axi' as const }
  const quota = await adapter.prepare(['malquery', 'quota'], reference)
  expect(quota.environment.FALCON_AXI_READ_ONLY).toBe('true')
  expect(quota.effect).toBe('read')
  expect(JSON.parse(quota.files[0].content as string).profiles.artium).not.toHaveProperty('writes')
  for (const args of writeCalls) {
    await expect(adapter.prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }
})

test.each(writeCalls.map(args => ({ args })))('security refuses an ungranted write $args before retrieving credentials', async ({ args }) => {
  const getCredential = vi.fn()
  await expect(createFalconAdapter({ getCredential }).prepare(args, { id: 'synthetic', tool: 'falcon-axi' }))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})

test.each(writeCalls.map(args => ({ args })))('the exact Falcon grant enables native execution for $args', async ({ args }) => {
  const operation = args.slice(0, 2).join(' ')
  const adapter = createFalconAdapter({ getSettings: () => ({ writes: { allowWrites: true, operations: [operation] } }),
    getCredential: async () => ({ clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2', rtr: { enabled: true, commands: ['ps'] } }) },
  join(directory, 'writes.log'))
  const call = await adapter.prepare(args, { id: 'synthetic', tool: 'falcon-axi', revision: 1 })
  expect(call.environment.FALCON_AXI_READ_ONLY).toBe('false')
  expect(call.effect).toBe('write')
  expect(call.args.slice(1)).toEqual(args)
})

const rawGrant = { writes: { allowWrites: true, operations: ['raw write'] } }
const rawCredential = { clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }
const rawAdapter = (settings: Record<string, unknown> = {}) => createFalconAdapter({ getSettings: () => settings,
  getCredential: async () => rawCredential }, join(directory, 'writes.log'))
const synthetic = { id: 'synthetic', tool: 'falcon-axi' as const, revision: 1 }
const nativeWrites = (call: { files: { content: string | Uint8Array }[] }) => JSON.parse(call.files[0].content as string).profiles.artium.writes

test('raw get is a read that never carries a native write opt-in', async () => {
  const call = await rawAdapter(rawGrant).prepare(['raw', 'get', '--path', '/synthetic/v1', '--query', 'limit=5'], synthetic)
  expect(call).toMatchObject({ invocation: { command: 'raw get', help: false }, effect: 'read', environment: { FALCON_AXI_READ_ONLY: 'true' } })
  expect(nativeWrites(call)).toBeUndefined()
})

test.each([{}, { writes: { allowWrites: false, operations: ['rtr run'] } }, rawGrant])('raw write sends without a write grant under settings %j', async settings => {
  const adapter = rawAdapter(settings)
  const args = ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1']
  expect(adapter.executesWrite?.(args)).toBe(true)
  const call = await adapter.prepare(args, synthetic)
  expect(call).toMatchObject({ effect: 'write', environment: { FALCON_AXI_READ_ONLY: 'false' } })
  expect(call.args.slice(1)).toEqual(args)
  expect(nativeWrites(call)).toBeUndefined()
})

test.each([['--execute'], ['--confirm', 'synthetic']])('raw write refuses the retired %s flag before reading credentials', async (...flag) => {
  const getCredential = vi.fn(async () => rawCredential)
  await expect(createFalconAdapter({ getCredential }).prepare(['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1', ...flag], synthetic))
    .rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
})

test('raw write and identity graphql are not offered as write operations to grant', () => {
  const { supportedOperations } = falconWritePolicy.read({})
  expect(supportedOperations).toEqual(expect.arrayContaining(['identity rule create', 'identity traffic-exclusion remove', 'rtr run']))
  expect(supportedOperations).not.toContain('raw write')
  expect(supportedOperations).not.toContain('identity graphql')
  expect(falconWritePolicy.read({ writes: { allowWrites: true, operations: ['raw write', 'malquery search'] } }).allowedOperations).toEqual(['malquery search'])
  expect(() => falconWritePolicy.update({}, { enabled: true, operations: ['raw write'], expectedRevision: 1 })).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
})

test.each([
  { operation: 'identity rule create', nativeOperation: 'identity-rule-create', other: 'identity rule delete',
    args: ['identity', 'rule', 'create', '--body-file', '-'], input: { stdin: '{}' } },
  { operation: 'identity rule delete', nativeOperation: 'identity-rule-delete', other: 'identity rule create',
    args: ['identity', 'rule', 'delete', 'synthetic-rule'], input: {} },
  { operation: 'identity traffic-exclusion remove', nativeOperation: 'identity-traffic-exclusion-remove', other: 'identity rule delete',
    args: ['identity', 'traffic-exclusion', 'remove', '192.0.2.10,2001:db8::1'], input: {} },
].flatMap(call => [
  { ...call, extra: [], effect: 'read', readOnly: 'true' },
  { ...call, extra: ['--execute', '--confirm', 'synthetic'], effect: 'write', readOnly: 'false' },
]))('$operation $extra needs the exact grant before any credential is read and carries the native opt-in', async ({ operation, nativeOperation, other, args, input, extra, effect, readOnly }) => {
  const getCredential = vi.fn(async () => rawCredential)
  const prepare = (settings: Record<string, unknown>) => createFalconAdapter({ getSettings: () => settings, getCredential },
    join(directory, 'writes.log')).prepare([...args, ...extra], synthetic, input)
  for (const settings of [{}, { writes: { allowWrites: false, operations: [operation] } }, { writes: { allowWrites: true, operations: [other, 'raw write'] } }]) {
    await expect(prepare(settings)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }
  expect(getCredential).not.toHaveBeenCalled()
  const call = await prepare({ writes: { allowWrites: true, operations: [operation] } })
  expect(call).toMatchObject({ effect, environment: { FALCON_AXI_READ_ONLY: readOnly } })
  expect(nativeWrites(call)).toEqual({ allowWrites: true, operations: [nativeOperation] })
})

test('a rule help request needs no grant', async () => {
  const call = await rawAdapter().prepare(['identity', 'rule', 'create', '--help'], synthetic)
  expect(call).toMatchObject({ effect: 'read', invocation: { command: 'identity rule create', help: true } })
  expect(nativeWrites(call)).toBeUndefined()
})

test('identity graphql reads without a write grant or an injected read-only switch', async () => {
  const call = await rawAdapter().prepare(['identity', 'graphql', '--query', 'query { synthetic }', '--all'], synthetic)
  expect(call).toMatchObject({ effect: 'read', environment: { FALCON_AXI_READ_ONLY: 'false' } })
  expect(nativeWrites(call)).toBeUndefined()
})

const removal = 'mutation RemoveTrafficInspectionExclusions { removeFromTrafficInspectionExclusionList(input: { ips: ["192.0.2.10"] }) { __typename } }'

test.each([{}, { writes: { allowWrites: false, operations: ['identity traffic-exclusion remove'] } }])('an identity graphql mutation sends as a write without a grant under settings %j', async settings => {
  const args = ['identity', 'graphql', '--query', removal]
  const adapter = rawAdapter(settings)
  expect(adapter.classify(args)).toEqual({ command: 'identity graphql', effect: 'write' })
  const call = await adapter.prepare(args, synthetic)
  expect(call).toMatchObject({ effect: 'write', environment: { FALCON_AXI_READ_ONLY: 'false' } })
  expect(nativeWrites(call)).toBeUndefined()
})

test.each([
  ['an anonymous query', '{ mutation }', 'read'],
  ['a named query selecting a field called mutation', 'query Synthetic { mutation subscription }', 'read'],
  ['a query named mutation', 'query mutation { __typename }', 'read'],
  ['a fragment named subscription', 'fragment subscription on Synthetic { id }\nquery { synthetic { ...subscription } }', 'read'],
  ['a query with a directive named mutation', 'query Synthetic @mutation { __typename }', 'read'],
  ['a query whose comment names a mutation', '# mutation Hidden { x }\nquery { synthetic }', 'read'],
  ['a query whose string argument names a mutation', 'query { synthetic(name: "mutation { x }") }', 'read'],
  ['a query whose block string names a mutation', 'query { synthetic(name: """mutation { x }""") }', 'read'],
  ['a mutation after a fragment', 'fragment F on Synthetic { id }\nmutation { synthetic { ...F } }', 'write'],
  ['a mutation after a scalar definition', 'scalar Date\nmutation { synthetic }', 'write'],
  ['a mutation after a comment', '# synthetic\nmutation { synthetic }', 'write'],
  ['a subscription', 'subscription { synthetic }', 'write'],
] as const)('identity graphql classifies %s as a %s', (_name, query, effect) => {
  expect(rawAdapter().classify(['identity', 'graphql', '--query', query])).toEqual({ command: 'identity graphql', effect })
})

test('identity graphql classifies an uploaded mutation file as a write', async () => {
  const input = { files: [{ name: 'mutation.graphql', contentBase64: Buffer.from(removal).toString('base64') }] }
  const args = ['identity', 'graphql', '--query', '@mutation.graphql']
  expect(rawAdapter().classify(args, input)).toEqual({ command: 'identity graphql', effect: 'write' })
  expect(await rawAdapter().prepare(args, synthetic, input)).toMatchObject({ effect: 'write' })
})

const queryUpload = { name: 'query.graphql', contentBase64: Buffer.from('query { synthetic }').toString('base64') }

test.each(['--query @query.graphql', '--query=@query.graphql'])('identity graphql help skips the file named in %s', async flags => {
  const { args, files } = await toolInput('falcon-axi', ['identity', 'graphql', ...flags.split(' '), '--help'])
  const adapter = rawAdapter()
  expect(files).toBeUndefined()
  const call = await adapter.prepare(args, synthetic, { files })
  expect(call).toMatchObject({ effect: 'read', invocation: { command: 'identity graphql', help: true }, fileArguments: [] })
  await expect(adapter.prepare(args, synthetic, { files: [queryUpload] })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test('identity graphql runs the staged copy of an uploaded query file', async () => {
  const call = await rawAdapter().prepare(['identity', 'graphql', '--query', '@query.graphql', '--all'], synthetic, { files: [queryUpload] })
  expect(call).toMatchObject({ effect: 'read', fileArguments: [] })
  expect(call.args.slice(1)).toEqual(['identity', 'graphql', '--query', '@/proc/self/cwd/falcon-axi/uploads/query.graphql', '--all'])
  expect(call.files.at(-1)).toEqual({ name: 'falcon-axi/uploads/query.graphql', content: Buffer.from('query { synthetic }') })
})

test.each([
  { flags: ['--query', '@missing.graphql', '--query=mutation { synthetic }'], effect: 'write', staged: false },
  { flags: ['--query', 'mutation { synthetic }', '--query', '@missing.graphql', '--query', 'query mutation { __typename }'], effect: 'read', staged: false },
  { flags: ['--query=@missing.graphql', '--query', '@upload.graphql'], effect: 'read', staged: true },
])('identity graphql stages and classifies only the final query in $flags', async ({ flags, effect, staged }) => {
  const path = join(directory, 'upload.graphql')
  await writeFile(path, 'query mutation { __typename }')
  const last = flags.map(arg => arg === '@upload.graphql' ? `@${path}` : arg)
  const { args, files } = await toolInput('falcon-axi', ['identity', 'graphql', ...last])
  const adapter = rawAdapter()
  expect(adapter.classify(args, { files })).toEqual({ command: 'identity graphql', effect })
  expect(adapter.executesWrite?.(args, { files })).toBe(effect === 'write')
  const call = await adapter.prepare(args, synthetic, { files })
  expect(call.effect).toBe(effect)
  expect(call.args.at(-1)).toBe(staged ? '@/proc/self/cwd/falcon-axi/uploads/query.graphql' : flags.at(-1))
  expect(files?.map(file => file.name) ?? []).toEqual(staged ? ['upload.graphql'] : [])
})

test.each([
  { args: ['--query', '@/etc/hostname'], input: {} },
  { args: ['--query', '@/etc/hostname'], input: { files: [queryUpload] } },
  { args: ['--query', '@dir/query.graphql'], input: { files: [queryUpload] } },
  { args: ['--query', '@../query.graphql'], input: { files: [queryUpload] } },
  { args: ['--query', '@query.graphql'], input: {} },
  { args: ['--query', '@query.graphql'], input: { files: [{ ...queryUpload, name: 'other.graphql' }] } },
  { args: ['--query', '@query.graphql'], input: { files: [queryUpload, { ...queryUpload, name: 'extra.graphql' }] } },
  { args: ['--query=@query.graphql'], input: { files: [queryUpload] } },
])('identity graphql refuses $args before reading credentials with input $input', async ({ args, input }) => {
  const getCredential = vi.fn(async () => rawCredential)
  await expect(createFalconAdapter({ getCredential }).prepare(['identity', 'graphql', ...args], synthetic, input))
    .rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
})

test.each([
  { name: 'an uploaded identity graphql mutation', args: ['identity', 'graphql', '--query', '@query.graphql'], file: 'query.graphql', body: 'mutation { synthetic }' },
  { name: 'a raw write', args: ['raw', 'write', '--method', 'POST', '--path', '/identity-protection/combined/graphql/v1', '--body-file', 'body.json'],
    file: 'body.json', body: '{"query":"mutation { synthetic }"}' },
])('the pinned CLI refuses $name under the explicit read-only switch before sending', async ({ args, file, body }) => {
  const runner = await Runner.create(join(directory, 'calls'))
  try {
    const input = { files: [{ name: file, contentBase64: Buffer.from(body).toString('base64') }] }
    const call = await rawAdapter().prepare(args, synthetic, input)
    const result = await runner.run('synthetic-user', call.executable,
      [join(process.cwd(), 'tools/node_modules/@knowttl/falcon-axi/.typescript-build/src/bin.js'), ...call.args.slice(1)],
      { ...call.environment, FALCON_AXI_READ_ONLY: 'true' }, call.secrets, call.limits, { ...input, fileArguments: call.fileArguments }, call.files)
    expect(result.exitCode).toBe(1)
    expect(result.stdout + result.stderr).toMatch(/READ_ONLY_VIOLATION/)
  } finally { await runner.shutdown() }
})

test('raw files are uploaded leaves or the single explicit stdin and nothing else', async () => {
  const adapter = rawAdapter(rawGrant)
  const file = { name: 'body.json', contentBase64: Buffer.from('{}').toString('base64') }
  const write = ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1']
  const uploaded = await adapter.prepare([...write, '--body-file=body.json'], synthetic, { files: [file] })
  expect(uploaded.args.slice(1)).toEqual([...write, '--body-file', 'body.json'])
  expect(uploaded.fileArguments?.map(index => uploaded.args[index])).toEqual(['body.json'])
  const stdin = await adapter.prepare([...write, '--body-file', '-'], synthetic, { stdin: '{}' })
  expect(stdin.fileArguments).toEqual([])
  for (const [args, input] of [
    [[...write, '--body-file', '/tmp/body.json'], {}],
    [[...write, '--body-file', '-'], {}],
    [write, { stdin: '{}' }],
    [write, { files: [file] }],
    [[...write, '--body-file', 'body.json'], { files: [file], stdin: '{}' }],
  ] satisfies [string[], RunnerInput][]) await expect(adapter.prepare(args, synthetic, input)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test.each([
  { operation: 'identity rule create', args: ['identity', 'rule', 'create', '--body-file', '-'],
    input: { stdin: '{"name":"synthetic-rule","action":"ALLOW","trigger":"access","enabled":false,"simulationMode":true}' } },
  { operation: 'identity rule delete', args: ['identity', 'rule', 'delete', 'synthetic-rule'], input: {} },
])('the pinned CLI previews $operation through the injected profile opt-in', async ({ operation, args, input }) => {
  const runner = await Runner.create(join(directory, 'calls'))
  try {
    const call = await rawAdapter({ writes: { allowWrites: true, operations: [operation] } }).prepare(args, synthetic, input)
    const result = await runner.run('synthetic-user', call.executable,
      [join(process.cwd(), 'tools/node_modules/@knowttl/falcon-axi/.typescript-build/src/bin.js'), ...call.args.slice(1)],
      call.environment, call.secrets, call.limits, { ...input, fileArguments: call.fileArguments }, call.files)
    expect(result.exitCode, result.stdout + result.stderr).toBe(0)
    expect(result.stdout).toMatch(/preview:[\s\S]*confirm:/)
  } finally { await runner.shutdown() }
})

test('falcon binds the credential id and revision for reads and raw writes', async () => {
  for (const args of [['raw', 'get', '--path', '/synthetic/v1'], ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1']]) {
    const call = await rawAdapter(rawGrant).prepare(args, { ...synthetic, revision: 7 })
    expect(call.environment.FALCON_AXI_CREDENTIAL_REVISION).toBe('synthetic:7')
  }
})

test('Falcon write switch keeps MalQuery off for legacy RTR opt-ins and retains choices while disabled', () => {
  expect(falconWritePolicy.read({})).toMatchObject({ enabled: false, allowedOperations: [] })
  expect(falconWritePolicy.read({ allowWrites: true })).toMatchObject({ capable: true, enabled: true, allowedOperations: ['rtr run'] })
  const settings = { rtr: { enabled: true }, writes: { allowWrites: true, operations: ['malquery search'] } }
  expect(falconWritePolicy.read(settings)).toMatchObject({ capable: true, enabled: true, allowedOperations: ['malquery search'] })
  expect(falconWritePolicy.update(settings, { enabled: false, expectedRevision: 1 })).toEqual({ rtr: { enabled: true },
    writes: { allowWrites: false, operations: ['malquery search'] } })
  expect(settings.writes).toEqual({ allowWrites: true, operations: ['malquery search'] })
})

test('MalQuery submissions without native journal evidence are never reported as reads', async () => {
  const journal = await prepareRunJournal({ FALCON_AXI_WRITE_LOG: join(directory, 'writes.log') }, 'falcon-axi', 'write')
  expect(await journal.action(true)).toBe('unknown')
})

test.each([false, true])('RTR profile opt-in and command narrowing remain independent of execute permission %s', async allowWrites => {
  const credential = { clientId: 'CANARY-falcon-id', clientSecret: 'CANARY-falcon-secret', region: 'us-2',
    allowWrites, rtr: { enabled: true, commands: ['ps'] } }
  const args = ['rtr', 'run', 'a'.repeat(32), '--command', 'ps', '--execute', '--confirm', `${'a'.repeat(32)}:ps`]
  const getCredential = vi.fn(async () => credential)
  await expect(createFalconAdapter({ getCredential }, join(directory, 'writes.log'))
    .prepare(args, { id: 'synthetic', tool: 'falcon-axi' })).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})

const blocked = [
  ['--region', 'https://appliance.test'], ['--region=https://appliance.test'],
  ['--member-cid', 'synthetic-child'], ['--member-cid=synthetic-child'],
  ['--allow-unknown-origin'], ['--allow-unknown-origin=false'],
  ['--no-member-cid'], ['--no-member-cid=false'],
  ['--profile', 'synthetic'], ['--profile=synthetic'],
  ['--config', 'synthetic.json'], ['--config=synthetic.json'],
  ['--region=us-1', '--region=us-2'], ['--member-cid=one', '--member-cid=two'],
  ['--'], ['--', '--region=us-1'], ['--', '--member-cid=synthetic'],
]
test.each(blocked)('security refuses %j before reading credentials or calling the runner', async (...override) => {
  const run = vi.fn()
  const unavailable = { ...configuration, clientIdFile: join(directory, 'missing-id'), clientSecretFile: join(directory, 'missing-secret') }
  await expect(prepareFalcon(['detection', 'list', ...override], unavailable).then(run))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED', source: 'artium-axi' })
  expect(run).not.toHaveBeenCalled()
})

test.each(['setup', 'config', 'profile', 'credentials', 'export', 'auth login', 'auth logout'])
  ('security refuses local operation %s before credential access', async command => {
    await expect(prepareFalcon(command.split(' '), { ...configuration, clientIdFile: '/missing' }))
      .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  })

test.each([undefined, 'synthetic-member'])('preparation adds the managed region and optional member %s', async memberCid => {
  const args = ['search', 'status', 'synthetic-search', '--repository=synthetic', '--wait', '30']
  const result = await prepareFalcon(args, { ...configuration, memberCid })
  expect(result).toMatchObject({
    executable: process.execPath, invocation: { command: 'search status', help: false },
    args: [toolPaths['falcon-axi'], ...args], effect: 'read',
    environment: { ARTIUM_SECRET_0: 'CANARY-falcon-secret', FALCON_AXI_READ_ONLY: 'true' },
    limits: { timeoutMs: 65_000, terminationGraceMs: 12_000 },
  })
  expect(result.limits).not.toHaveProperty('runtime')
  expect(JSON.parse(result.files[0].content as string).profiles.artium).toEqual({ clientId: 'CANARY-falcon-id',
    clientSecret: { env: 'ARTIUM_SECRET_0' }, region: 'us-2', ...(memberCid ? { memberCid } : {}) })
})

test('managed Falcon profiles preserve the session cleanup grace period', async () => {
  const prepared = await prepareFalcon(['rtr', 'session', 'list'], configuration)
  expect(prepared.limits).toEqual({ timeoutMs: 65_000, terminationGraceMs: 12_000 })
})

test.each([
  ['--sha256', 'a'.repeat(64)], ['--sha256=' + 'a'.repeat(64)],
])('sandbox SHA-256 selector %j survives both preparation paths (R1)', async (...selector) => {
  const args = ['sandbox', 'list', ...selector]
  const adapter = createFalconAdapter({ getCredential: async () => ({ clientId: 'CANARY-falcon-id',
    clientSecret: 'CANARY-falcon-secret', region: 'us-2' }) })
  expect((await adapter.prepare(args, { id: 'synthetic', tool: 'falcon-axi' })).args)
    .toEqual([toolPaths['falcon-axi'], ...args])
  expect((await prepareFalcon(args, configuration)).args).toEqual([toolPaths['falcon-axi'], ...args])
})

test.each([
  ['--sha256', 'a'.repeat(64)], ['--sha256=' + 'a'.repeat(64)],
])('SHA-256 selector %j remains restricted to declaring commands (R1)', async (...selector) => {
  const getCredential = vi.fn()
  await expect(createFalconAdapter({ getCredential }).prepare(['detection', 'list', ...selector],
    { id: 'synthetic', tool: 'falcon-axi' })).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
})

test.each(['', '\n', '   '])('empty secret file %j is unavailable', async value => {
  await writeFile(configuration.clientSecretFile, value)
  await expect(prepareFalcon([], configuration)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
})

test('unreadable secret file produces safe credential diagnostics', async () => {
  const failure = await prepareFalcon([], { ...configuration, clientSecretFile: join(directory, 'missing') }).catch(error => error)
  expect(failure).toMatchObject({ code: 'CREDENTIAL_INVALID' })
  expect(String(failure)).not.toContain(directory)
})

test('native help remains available and unknown options are refused before credential access', async () => {
  expect((await prepareFalcon(['host', 'list', '--help'], configuration)).args)
    .toEqual([toolPaths['falcon-axi'], 'host', 'list', '--help'])
  await expect(prepareFalcon(['detection', 'list', '-r', 'us-1', '--synthetic'], configuration))
    .rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(falconManifest.parser.aliases).toEqual({})
  expect(falconManifest.parser.shortFlags).toEqual({})
})

test.each(['login list', 'account list', 'cloud-asset list', 'identity rule list', 'detection process synthetic-detection',
  'process show pid:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:123', 'process tree pid:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:123',
  'sandbox list', 'sandbox show synthetic-report', 'file-change list', 'file-change show synthetic-change',
  'policy show synthetic-policy', 'malquery show aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  'malquery quota', 'malquery status synthetic-search', 'identity list', 'identity show aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  'identity timeline aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'identity assessment', 'identity graphql --query synthetic --variables {} --limit 5 --cursor synthetic',
  'identity graphql --query synthetic --all --max-rows 10', 'identity sensor aggregate --name synthetic --type synthetic --field synthetic --filter synthetic --size 5'])
  ('new read command %s keeps managed credentials and investigation operations enabled', async command => {
    const args = command.split(' ')
    const prepared = await prepareFalcon(args, configuration)
    expect(prepared.args).toEqual([toolPaths['falcon-axi'], ...args])
    expect(prepared.environment.FALCON_AXI_READ_ONLY).toBe('true')
  })

test.each(['detection', 'host', 'search', 'identity rule'])('%s group help stays terminal for the pinned parser', async group => {
  const args = [...group.split(' '), '--help']
  expect((await prepareFalcon(args, { ...configuration, memberCid: 'synthetic-member' })).args).toEqual([toolPaths['falcon-axi'], ...args])
})

test('security prepared canaries reach only the trusted TLS fake through the real runner', async () => {
  await withFakeService(async ({ directory: certificates, port, send }) => {
    const runner = await Runner.create(join(directory, 'calls'))
    try {
      const prepared = await prepareFalcon(['detection', 'list'], configuration)
      const program = `
        const https = require('node:https'), fs = require('node:fs');
        const body = new URLSearchParams({ client_id: 'CANARY-falcon-id', client_secret: process.env.ARTIUM_SECRET_0 }).toString();
        const request = https.request({ hostname: 'localhost', port: ${port}, path: '/oauth2/token', method: 'POST',
          ca: fs.readFileSync(${JSON.stringify(join(certificates, 'ca.crt'))}), headers: { 'content-type': 'application/x-www-form-urlencoded' } }, response => {
          response.on('data', chunk => process.stdout.write(chunk));
        });
        request.on('error', () => process.exit(1)); request.end(body);
      `
      const result = await runner.run('synthetic-user', process.execPath, ['-e', program], prepared.environment, prepared.secrets)
      expect(result.exitCode).toBe(0)
      const evidence = JSON.parse(await send('/__evidence'))
      expect(evidence.requests).toEqual([{ method: 'POST', host: `localhost:${port}`, path: '/oauth2/token', canaryReceived: true }])
    } finally { await runner.shutdown() }
  })
})

test.each(['ARTIUM_SECRET_0'])('security the runner suppresses injected %s', async name => {
  const runner = await Runner.create(join(directory, 'calls'))
  try {
    const prepared = await prepareFalcon([], configuration)
    await expect(runner.run('synthetic-user', process.execPath, ['-e', `console.log(process.env.${name})`], prepared.environment, prepared.secrets))
      .rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  } finally { await runner.shutdown() }
})
