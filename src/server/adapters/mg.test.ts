import { expect, test, vi } from 'vitest'
import { redactArguments } from '../audit/redact.js'
import { SecretScanner } from '../runner/scan.js'
import { createMgAdapter } from './mg.js'
import { loadCredentialProfile } from './credential-profile.js'

const reference = { id: 'synthetic-graph', tool: 'mg-axi' as const, revision: 1 }
const identity = { tenantId: '00000000-0000-0000-0000-000000000001', clientId: '00000000-0000-0000-0000-000000000002' }
const writes = { allowWrites: true, operations: ['mg.entra.group.member.add'] }
const publishedProfile = () => loadCredentialProfile('mg-axi', 'tools/node_modules/@knowttl/mg-axi/axi-credential.schema.json')

test('secret and certificate profiles isolate secrets, retain native policy, and scan encoded forms', async () => {
  for (const cred of [
    { ...identity, auth: 'secret', clientSecret: 'CANARY-graph-secret' },
    { ...identity, auth: 'certificate', privateKey: 'CANARY-graph-key', thumbprint: 'AB'.repeat(20) },
  ]) {
    const call = await createMgAdapter({ getCredential: async () => ({ ...cred, writes }) }, '/tmp/writes.log').prepare(['entra', 'user', 'list'], reference)
    const profile = JSON.parse(call.files[0].content as string).profiles.artium
    const secret = 'clientSecret' in cred ? cred.clientSecret : cred.privateKey
    expect(call.environment[profile.credentialRef.secretEnv ?? profile.credentialRef.keyEnv]).toBe(secret)
    expect(profile).toMatchObject({ mode: 'application', allowDeviceCode: false, writes, enabledPacks: ['entra'] })
    expect(call.files[0].content).not.toContain(secret)
    expect(new SecretScanner(call.secrets).scan('stdout', Buffer.from(encodeURIComponent(secret)))).toBe(true)
  }
})

test('blocked overrides, invalid commands, cursor stdin, and trailing positionals fail before credential load', async () => {
  const getCredential = vi.fn()
  const isolated = createMgAdapter({ getCredential }, '/tmp/writes.log')
  for (const args of [
    ['entra', 'user', 'list', '--profile=other'], ['login'], ['setup', 'hooks'], ['api', 'HEAD', '/users'],
    ['api', 'post', '/users', '--scopes', 'https://graph.microsoft.com/User.ReadWrite.All'],
  ]) await expect(isolated.prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  for (const args of [['entra', 'user', 'list', '--full', 'extra'], ['api'], ['api', 'gte', '/users'], ['entra', 'device', 'owners', 'd', 'extra']]) {
    await expect(isolated.prepare(args, reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  }
  expect(getCredential).not.toHaveBeenCalled()
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, auth: 'secret', clientSecret: 'CANARY' }) }, '/tmp/writes.log')
  expect(() => adapter.validateArgs(['entra', 'user', 'list'], { stdin: 'unreviewed' })).toThrow()
  expect((await adapter.prepare(['entra', 'user', 'list', '--cursor=-'], reference, { stdin: 'opaque' })).args).toEqual(['entra', 'user', 'list', '--cursor=-'])
  expect(redactArguments(['api', 'post', '/users', '--body', 'CANARY'], adapter.sensitiveArguments(['api', 'post', '/users', '--body', 'CANARY'])))
    .toEqual(['api', 'post', '/users', '--body', '[redacted]'])
})

test('api writes are open passthroughs, rawReadWrites lifts batch/files only on raw calls, and named writes stay gated', async () => {
  const switchedOff = { allowWrites: false, operations: ['mg.entra.group.member.add'] }
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, mode: 'application', auth: 'client-secret', clientSecret: 'CANARY', writes: switchedOff }) },
    '/tmp/writes.log', publishedProfile())
  for (const method of ['post', 'put', 'patch', 'delete']) {
    const call = await adapter.prepare(['api', method, '/users/s', '--body', '{}'], reference)
    expect(call).toMatchObject({ effect: 'write', environment: { MG_AXI_READ_ONLY: 'false' } })
  }
  expect((await adapter.prepare(['api', 'get', '/users'], reference)).environment.MG_AXI_READ_ONLY).toBe('true')
  expect((await adapter.prepare(['entra', 'group', 'member', 'add', '--group', 's', '--user', 's', '--execute'], reference)).environment.MG_AXI_READ_ONLY).toBe('true')
  const rawLifted = await adapter.prepare(['api', 'post', '/$batch', '--body', '{}'], reference, undefined, { rawReadWrites: true })
  expect(JSON.parse(rawLifted.files[0].content as string).profiles.artium).toMatchObject({ rawBatch: true, sensitiveAreas: ['files'] })
  const nonRaw = await adapter.prepare(['entra', 'user', 'list'], reference, undefined, { rawReadWrites: true })
  expect(JSON.parse(nonRaw.files[0].content as string).profiles.artium).toMatchObject({ rawBatch: false, sensitiveAreas: [] })
})

test('security hunting requires enabledPacks opt-in, enforces 64 KiB UTF-8 upload rules, and scans query', async () => {
  const hunting = ['security', 'hunting', 'query', '--file=query.kql']
  const query = 'DeviceEvents | where ActionType == "CANARY-query" | take 1'
  const upload = { name: 'query.kql', contentBase64: Buffer.from(query).toString('base64') }
  let enabledPacks = ['entra']
  const adapter = createMgAdapter({ getCredential: async () => ({ ...identity, mode: 'application', auth: 'client-secret', clientSecret: 'CANARY-secret', enabledPacks }) },
    '/tmp/writes.log', publishedProfile())
  await expect(adapter.prepare(hunting, reference, { files: [upload] })).rejects.toMatchObject({ code: 'FLAG_BLOCKED', message: expect.stringContaining('enabledPacks') })
  enabledPacks = ['entra', 'security']
  const call = await adapter.prepare(hunting, reference, { files: [upload] })
  expect(call.fileArguments).toEqual([4])
  expect(new SecretScanner(call.secrets).scan('stdout', Buffer.from(query))).toBe(true)
  for (const bad of [{ files: [] }, { files: [{ ...upload, name: '../q.kql' }] }, { files: [{ ...upload, contentBase64: Buffer.alloc(65537, 65).toString('base64') }] }, { files: [{ ...upload, contentBase64: Buffer.from('a\0b').toString('base64') }] }]) {
    await expect(adapter.prepare(hunting, reference, bad)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  }
  await expect(adapter.prepare(['security', 'hunting', 'query', '--file', '/tmp/q.kql'], reference, { files: [upload] })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  expect(() => adapter.validateArgs([...hunting, query], { files: [upload] })).toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: 'The request input is invalid.' }))
})
