import { expect, test, vi } from 'vitest'
import { redactArguments } from '../audit/redact.js'
import { SecretScanner } from '../runner/scan.js'
import { createMgAdapter } from './mg.js'
import { loadCredentialProfile } from './credential-profile.js'

const reference = { id: 'synthetic-graph', tool: 'mg-axi' as const, revision: 1 }
const identity = { tenantId: '00000000-0000-0000-0000-000000000001', clientId: '00000000-0000-0000-0000-000000000002' }
const writes = { allowWrites: true, operations: ['mg.entra.group.member.add'] }

test.each([
  { ...identity, auth: 'secret', clientSecret: 'CANARY-graph-secret' },
  { ...identity, auth: 'certificate', privateKey: 'CANARY-graph-key', thumbprint: 'AB'.repeat(20) },
])('$auth profile references the supplied holder and retains native policy', async credential => {
  const call = await createMgAdapter({ getCredential: async () => ({ ...credential, writes }) }, '/tmp/writes.log')
    .prepare(['entra', 'user', 'list'], reference)
  const profile = JSON.parse(call.files[0].content as string).profiles.artium
  const holder = profile.credentialRef.secretEnv ?? profile.credentialRef.keyEnv
  const secret = 'clientSecret' in credential ? credential.clientSecret : credential.privateKey
  expect(call.environment[holder]).toBe(secret)
  expect(profile).toMatchObject({ mode: 'application', allowDeviceCode: false, writes })
  expect(profile.enabledPacks).toEqual(['entra'])
  expect(call.files[0].content).not.toContain(secret)
  for (const value of call.secrets) {
    expect(new SecretScanner(call.secrets).scan('stdout', Buffer.from(encodeURIComponent(value)))).toBe(true)
    expect(new SecretScanner(call.secrets).scan('stderr', Buffer.from(Buffer.from(value).toString('base64')))).toBe(true)
  }
})

test.each([
  ['entra', 'user', 'list', '--profile=other'], ['entra', 'user', 'list', '--config', '/data/artium.db'],
  ['login'], ['profile', 'create'], ['setup', 'hooks'], ['update'], ['api', 'POST', '/users'],
  ['api', 'PUT', '/users'], ['api', 'PATCH', '/users'], ['api', 'DELETE', '/users'],
  ['api', 'HEAD', '/users'], ['api', 'OPTIONS', '/users'],
  ['entra', 'user', 'list', '--scopes', 'https://graph.microsoft.com/User.Read.All'],
].map(args => [args]))('blocked override or command refuses credential retrieval: %j', async args => {
  const getCredential = vi.fn()
  await expect(createMgAdapter({ getCredential }, '/tmp/writes.log').prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})

test('only cursor stdin is accepted as input', async () => {
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, auth: 'secret', clientSecret: 'CANARY-secret' }) }, '/tmp/writes.log')
  expect(() => adapter.validateArgs(['entra', 'user', 'list'], { stdin: 'unreviewed' })).toThrow()
  expect(() => adapter.validateArgs(['entra', 'user', 'list'], { files: [{ name: 'input', contentBase64: '' }] })).toThrow()
  const call = await adapter.prepare(['entra', 'user', 'list', '--cursor=-'], reference, { stdin: 'opaque' })
  expect(call.args).toEqual(['entra', 'user', 'list', '--cursor=-'])
  expect(JSON.parse(call.files[0].content as string).profiles.artium.writes).toBeUndefined()
})

test.each([
  ['entra', 'user', 'list', '--full', 'extra'],
  ['entra', 'user', 'list', '--cursor', 'synthetic-cursor', 'extra'],
].map(args => [args]))('trailing positional arguments are named before credential retrieval: %j', async args => {
  const getCredential = vi.fn()
  const adapter = createMgAdapter({ getCredential }, '/tmp/writes.log')
  const error = { code: 'INVALID_INPUT', message: 'Unexpected argument "extra" for mg-axi entra user list.' }
  expect(() => adapter.validateArgs(args)).toThrow(expect.objectContaining(error))
  await expect(adapter.prepare(args, reference)).rejects.toMatchObject(error)
  expect(getCredential).not.toHaveBeenCalled()
})

test.each([
  ['api'], ['api', '--help'], ['api', 'gte', '/users'],
].map(args => [args]))('invalid API commands name the problem before credential retrieval: %j', async args => {
  const getCredential = vi.fn()
  const adapter = createMgAdapter({ getCredential }, '/tmp/writes.log')
  await expect(adapter.prepare(args, reference)).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('command "api') })
  expect(getCredential).not.toHaveBeenCalled()
})

test('reviewed API GET retains its path and flags', async () => {
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, auth: 'secret', clientSecret: 'CANARY-secret' }) }, '/tmp/writes.log')
  const args = ['api', 'get', '/users', '--full']
  expect(() => adapter.validateArgs(args)).not.toThrow()
  expect((await adapter.prepare(args, reference)).args).toEqual(args)
})

const rawWriteArgs = (method: string) => ['api', method, '/users/synthetic', '--body', '{"displayName":"Synthetic"}']
const publishedProfile = () => loadCredentialProfile('mg-axi', 'tools/node_modules/@knowttl/mg-axi/axi-credential.schema.json')
const switchedOff = { allowWrites: false, operations: ['mg.entra.group.member.add'] }

test.each([false, true].flatMap(published => ['post', 'put', 'patch', 'delete'].map(method => [published, method] as const)))(
  'published=%s api %s is an open passthrough write that runs with the write switch off', async (published, method) => {
    const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, ...(published ? { mode: 'application' } : {}),
      auth: published ? 'client-secret' : 'secret', clientSecret: 'CANARY-secret', writes: switchedOff }) }, '/tmp/writes.log',
    published ? publishedProfile() : undefined)
    const args = rawWriteArgs(method)
    expect(adapter.classify(args)).toEqual({ command: `api ${method}`, effect: 'write' })
    expect(adapter.openPassthroughs).toContain(`api ${method}`)
    const call = await adapter.prepare(args, reference)
    expect(call).toMatchObject({ args, effect: 'write', environment: { MG_AXI_READ_ONLY: 'false' } })
    expect(JSON.parse(call.files[0].content as string).profiles.artium).not.toHaveProperty('rawWrites')
  })

test.each([
  ['api', 'get', '/users'], ['entra', 'user', 'list'], ['api', 'post', '--help'],
  ['api', 'post', '/users/synthetic', '--help'],
  ['entra', 'group', 'member', 'add', '--group', 'synthetic', '--user', 'synthetic', '--execute'],
].map(args => [args]))('%j stays read-only while the write switch is off', async args => {
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, mode: 'application', auth: 'client-secret',
    clientSecret: 'CANARY-secret', writes: switchedOff }) }, '/tmp/writes.log', publishedProfile())
  const call = await adapter.prepare(args, reference)
  expect(call.environment.MG_AXI_READ_ONLY).toBe('true')
})

test.each([
  [true, ['api', 'get', '/users'], true], [true, ['api', 'post', '/$batch', '--body', '{}'], true],
  [true, ['api', 'get', '/users', '--help'], false], [true, ['entra', 'user', 'list'], false],
  [false, ['api', 'get', '/users'], false], [false, ['api', 'post', '/$batch', '--body', '{}'], false],
] as const)('rawReadWrites=%s lifts the file and batch denials only for a raw call: %j', async (rawReadWrites, args, lifted) => {
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, mode: 'application', auth: 'client-secret',
    clientSecret: 'CANARY-secret', writes }) }, '/tmp/writes.log', publishedProfile())
  const call = await adapter.prepare([...args], reference, undefined, { rawReadWrites })
  const profile = JSON.parse(call.files[0].content as string).profiles.artium
  if (lifted) expect(profile).toMatchObject({ rawBatch: true, sensitiveAreas: ['files'] })
  else expect(profile).not.toHaveProperty('rawBatch')
})

test.each([
  ['api', 'post', '/users', '--scopes', 'https://graph.microsoft.com/User.ReadWrite.All'],
  ['api', 'post', '/users', '--profile', 'other'], ['api', 'post', '/users', '--config', '/data/artium.db'],
  ['api', 'head', '/users'], ['api', 'options', '/users'],
].map(args => [args]))('raw write boundary %j refuses credential retrieval', async args => {
  const getCredential = vi.fn()
  await expect(createMgAdapter({ getCredential }, '/tmp/writes.log').prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})

test('raw write bodies are redacted audit arguments', () => {
  const adapter = createMgAdapter({ getCredential: vi.fn() }, '/tmp/writes.log')
  const args = ['api', 'post', '/users', '--body', 'CANARY-private-value', '--body=CANARY-private-value']
  expect(redactArguments(args, adapter.sensitiveArguments(args)))
    .toEqual(['api', 'post', '/users', '--body', '[redacted]', '--body=[redacted]'])
})

test.each(['owners', 'users'])('device %s retains its positional ID and pagination flags', async command => {
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, auth: 'secret', clientSecret: 'CANARY-secret' }) }, '/tmp/writes.log')
  const args = ['entra', 'device', command, '00000000-0000-0000-0000-000000000003', '--all']
  expect((await adapter.prepare(args, reference)).args).toEqual(args)
})

test.each(['owners', 'users'])('device %s refuses extra positional IDs before credential retrieval', async command => {
  const getCredential = vi.fn()
  await expect(createMgAdapter({ getCredential }, '/tmp/writes.log')
    .prepare(['entra', 'device', command, 'synthetic-device', 'extra'], reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
})

const hunting = ['security', 'hunting', 'query', '--file=query.kql']
const query = 'DeviceEvents | where ActionType == "CANARY-query" | take 1'
const upload = { name: 'query.kql', contentBase64: Buffer.from(query).toString('base64') }

test.each([false, true])('hunting requires explicit administrator opt-in with published profile: %s', async published => {
  let enabledPacks = ['entra']
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, ...(published ? { mode: 'application' } : {}),
    auth: published ? 'client-secret' : 'secret', clientSecret: 'CANARY-secret', enabledPacks }) }, '/tmp/writes.log',
  published ? loadCredentialProfile('mg-axi', 'tools/node_modules/@knowttl/mg-axi/axi-credential.schema.json') : undefined)
  await expect(adapter.prepare(hunting, reference, { files: [upload] })).rejects.toMatchObject({
    code: 'FLAG_BLOCKED', message: expect.stringContaining('enabledPacks') })
  enabledPacks = ['entra', 'security']
  const call = await adapter.prepare(hunting, reference, { files: [upload] })
  expect(call.args).toEqual(['security', 'hunting', 'query', '--file', 'query.kql'])
  expect(call.fileArguments).toEqual([4])
  expect(JSON.parse(call.files[0].content as string).profiles.artium.enabledPacks).toEqual(enabledPacks)
  expect(new SecretScanner(call.secrets).scan('stdout', Buffer.from(query))).toBe(true)
  expect(new SecretScanner(call.secrets).scan('stderr', Buffer.from('CANARY-secret'))).toBe(true)
})

test.each([
  { files: [] },
  { files: [upload, { ...upload, name: 'extra.kql' }] },
  { files: [{ ...upload, name: '../query.kql' }] },
  { files: [{ ...upload, contentBase64: Buffer.alloc(65537, 65).toString('base64') }] },
  { files: [{ ...upload, contentBase64: Buffer.from([0xff]).toString('base64') }] },
  { files: [{ ...upload, contentBase64: Buffer.from('a\0b').toString('base64') }] },
  { files: [upload], stdin: query },
])('hunting refuses unreviewed upload case %# without retrieving credentials', async input => {
  const getCredential = vi.fn()
  await expect(createMgAdapter({ getCredential }, '/tmp/writes.log').prepare(hunting, reference, input))
    .rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
})

test.each(['../query.kql', '/tmp/query.kql', 'other.kql', '-'])('hunting refuses caller paths: %s', async name => {
  const adapter = createMgAdapter({ getCredential: vi.fn() }, '/tmp/writes.log')
  await expect(adapter.prepare(['security', 'hunting', 'query', '--file', name], reference, { files: [upload] }))
    .rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test('hunting accepts the exact byte cap', async () => {
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity,
    auth: 'secret', clientSecret: 'CANARY-secret', enabledPacks: ['entra', 'security'] }) }, '/tmp/writes.log')
  const call = await adapter.prepare(hunting, reference,
    { files: [{ ...upload, contentBase64: Buffer.alloc(65536, 65).toString('base64') }] })
  expect(call.fileArguments).toEqual([4])
})

test.each([
  [...hunting, query],
  ['security', 'hunting', 'query', '--file=' + query + '\n'],
].map(args => [args]))('hunting diagnostic case %# does not echo query arguments', args => {
  const adapter = createMgAdapter({ getCredential: vi.fn() }, '/tmp/writes.log')
  expect(() => adapter.validateArgs(args, { files: [upload] }))
    .toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: 'The request input is invalid.' }))
})
