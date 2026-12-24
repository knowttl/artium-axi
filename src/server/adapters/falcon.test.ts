import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { withFakeService } from '../../../test/fake-service/fixture.js'
import { Runner } from '../runner/runner.js'
import { createFalconAdapter, falconManifest, falconWritePolicy, prepareFalcon } from './falcon.js'
import { prepareRunJournal } from './run-journal.js'
import { SharedIdentityResolver } from '../policy/identity-resolver.js'
import { EmbeddedSecretSource } from '../store/secret-source.js'
import { createCredentialStore, openStore } from '../store/db.js'
import { encryptCredential } from '../store/crypto.js'
import { EnvironmentKeyProvider } from '../store/key-provider.js'
import { grantToolAccess } from '../../../test/fixtures/tokens.js'
import { toolSettings, withCallSettings } from '../policy/tool-settings.js'
import { toolPaths } from '../config.js'
import { toolInput } from '../../cli/input.js'

let directory: string
let configuration: { clientIdFile: string, clientSecretFile: string, region: string, memberCid?: string }
const rawCredential = { clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }
const synthetic = { id: 'synthetic', tool: 'falcon-axi' as const, revision: 1 }
const rawAdapter = (settings: Record<string, unknown> = {}) =>
  createFalconAdapter({ getSettings: () => settings, getCredential: async () => rawCredential }, join(directory, 'writes.log'))
const nativeWrites = (call: { files: { content: string | Uint8Array }[] }) => JSON.parse(call.files[0].content as string).profiles.artium.writes

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'artium-falcon-test-'))
  configuration = { clientIdFile: join(directory, 'client-id'), clientSecretFile: join(directory, 'client-secret'), region: 'us-2' }
  await writeFile(configuration.clientIdFile, 'CANARY-falcon-id\n', { mode: 0o600 })
  await writeFile(configuration.clientSecretFile, 'CANARY-falcon-secret\n', { mode: 0o600 })
})
afterEach(async () => { await rm(directory, { recursive: true, force: true }) })

test('ungranted writes refuse before credential access and exact grants enable native execution', async () => {
  const writeCalls = [
    ['search', 'start', '--query', 'synthetic'], ['malquery', 'search', '--string', 'synthetic'],
    ['rtr', 'run', 'a'.repeat(32), '--command', 'ps', '--execute', '--confirm', `${'a'.repeat(32)}:ps`],
  ]
  for (const args of writeCalls) {
    const getCredential = vi.fn()
    await expect(createFalconAdapter({ getCredential }).prepare(args, synthetic)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
    expect(getCredential).not.toHaveBeenCalled()
    const op = args.slice(0, 2).join(' ')
    const granted = createFalconAdapter({ getSettings: () => ({ writes: { allowWrites: true, operations: [op] } }),
      getCredential: async () => ({ ...rawCredential, rtr: { enabled: true, commands: ['ps'] } }) }, join(directory, 'writes.log'))
    const call = await granted.prepare(args, synthetic)
    expect(call).toMatchObject({ effect: 'write', environment: { FALCON_AXI_READ_ONLY: 'false' } })
  }
  expect(falconWritePolicy.read({ allowWrites: true })).toMatchObject({ enabled: true, allowedOperations: ['rtr run'] })
  expect(falconWritePolicy.read({}).supportedOperations).not.toContain('raw write')
  expect(() => falconWritePolicy.update({}, { enabled: true, operations: ['raw write'], expectedRevision: 1 })).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  const journal = await prepareRunJournal({ FALCON_AXI_WRITE_LOG: join(directory, 'writes.log') }, 'falcon-axi', 'write')
  expect(await journal.action(true)).toBe('unknown')
})

test('raw get/write passthrough, revision binding, retired flags, and file/stdin rules', async () => {
  const get = await rawAdapter().prepare(['raw', 'get', '--path', '/synthetic/v1'], { ...synthetic, revision: 7 })
  expect(get).toMatchObject({ effect: 'read', environment: { FALCON_AXI_READ_ONLY: 'true', FALCON_AXI_CREDENTIAL_REVISION: 'synthetic:7' } })
  const write = await rawAdapter().prepare(['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1', '--body-file', '-'], { ...synthetic, revision: 7 }, { stdin: '{}' })
  expect(write).toMatchObject({ effect: 'write', environment: { FALCON_AXI_READ_ONLY: 'false', FALCON_AXI_CREDENTIAL_REVISION: 'synthetic:7' } })
  expect(nativeWrites(write)).toEqual({ allowWrites: false, operations: [] })
  await expect(rawAdapter().prepare(['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1', '--execute'], synthetic)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  for (const [args, input] of [
    [['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1', '--body-file', '/tmp/body.json'], {}],
    [['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1'], { stdin: '{}' }],
  ] as const) await expect(rawAdapter().prepare([...args], synthetic, input)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test('every call hands the tool its write and RTR settings, with the read commands when no RTR list is saved', async () => {
  const reads = ['cat', 'cd', 'csrutil', 'env', 'eventlog', 'filehash', 'getsid', 'ifconfig', 'ipconfig', 'ls', 'mount', 'netstat', 'ps', 'reg query', 'users']
  for (const [saved, handed] of [
    [undefined, { enabled: false, commands: reads }], [{ enabled: false }, { enabled: false, commands: reads }], [{ enabled: true }, { enabled: true, commands: reads }],
    [{ enabled: true, commands: ['ps'] }, { enabled: true, commands: ['ps'] }], [{ enabled: true, commands: [] }, { enabled: true, commands: [] }],
  ] as const) {
    const adapter = createFalconAdapter({ getCredential: async () => ({ ...rawCredential, ...saved ? { rtr: saved } : {} }) }, join(directory, 'writes.log'))
    const profile = JSON.parse((await adapter.prepare(['detection', 'list'], synthetic)).files![0].content as string).profiles.artium
    expect(profile).toMatchObject({ writes: { allowWrites: false, operations: [] }, rtr: handed })
    expect(profile).not.toHaveProperty('showSecrets')
  }
})

test('identity rule writes require exact grants and identity graphql classifies queries vs mutations/uploads', async () => {
  const getCredential = vi.fn(async () => rawCredential)
  const make = (settings: Record<string, unknown>) => createFalconAdapter({ getSettings: () => settings, getCredential }, join(directory, 'writes.log'))
  await expect(make({}).prepare(['identity', 'rule', 'delete', 'r1', '--execute', '--confirm', 's'], synthetic)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
  const ruleCall = await make({ writes: { allowWrites: true, operations: ['identity rule delete'] } })
    .prepare(['identity', 'rule', 'delete', 'r1', '--execute', '--confirm', 's'], synthetic)
  expect(nativeWrites(ruleCall)).toEqual({ allowWrites: true, operations: ['identity-rule-delete'] })
  for (const [q, effect] of [
    ['query mutation { __typename }', 'read'], ['# mutation Hidden { x }\nquery { synthetic }', 'read'],
    ['query { synthetic(name: "mutation { x }") }', 'read'], ['fragment F on S { id }\nmutation { synthetic { ...F } }', 'write'],
    ['subscription { synthetic }', 'write'],
  ] as const) expect(rawAdapter().classify(['identity', 'graphql', '--query', q])).toEqual({ command: 'identity graphql', effect })
  const uploadPath = join(directory, 'upload.graphql')
  await writeFile(uploadPath, 'mutation { synthetic }')
  const { args, files } = await toolInput('falcon-axi', ['identity', 'graphql', '--query', '@missing.graphql', '--query', `@${uploadPath}`])
  expect(rawAdapter().classify(args, { files })).toEqual({ command: 'identity graphql', effect: 'write' })
  const staged = await rawAdapter().prepare(args, synthetic, { files })
  expect(staged.args.at(-1)).toBe('@/proc/self/cwd/falcon-axi/uploads/query.graphql')
  await expect(rawAdapter().prepare(['identity', 'graphql', '--query', '@/etc/hostname'], synthetic)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test('blocked overrides, SHA-256 selector scoping, secret file validation, and store persistence', async () => {
  for (const args of [['detection', 'list', '--region', 'us-1'], ['detection', 'list', '--member-cid=x'], ['detection', 'list', '--profile=x'], ['detection', 'list', '--config=x'], ['detection', 'list', '--'], ['auth', 'login']]) {
    await expect(prepareFalcon(args, { ...configuration, clientIdFile: '/missing' }))
      .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }
  const sha = 'a'.repeat(64)
  expect((await prepareFalcon(['sandbox', 'list', '--sha256', sha], configuration)).args).toEqual([toolPaths['falcon-axi'], 'sandbox', 'list', '--sha256', sha])
  await expect(rawAdapter().prepare(['detection', 'list', '--sha256', sha], synthetic)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(falconManifest.parser.aliases).toEqual({})
  const missing = await prepareFalcon([], { ...configuration, clientSecretFile: join(directory, 'missing') }).catch(e => e)
  expect(missing).toMatchObject({ code: 'CREDENTIAL_INVALID' })
  expect(String(missing)).not.toContain(directory)
  await expect(rawAdapter().prepare([], { ...synthetic, tool: 'vectra-axi' as never })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })

  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 3).toString('base64') })
  const dbFile = join(directory, 'artium.db')
  const db = openStore(dbFile, provider)
  db.prepare('INSERT INTO credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES (@id, @tool, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag)')
    .run(encryptCredential('synthetic-falcon', 'falcon-axi', Buffer.from(JSON.stringify({ ...rawCredential, memberCid: 'm' })), provider.getKey()))
  db.close()
  const reopened = openStore(dbFile, provider)
  try {
    grantToolAccess(reopened, 'synthetic-user')
    const store = createCredentialStore(reopened, provider)
    const id = await new SharedIdentityResolver(store, reopened).resolve('synthetic-user', 'falcon-axi')
    // As a call does, the adapter prepares under the settings that apply.
    const prepared = await withCallSettings('falcon-axi', toolSettings(reopened, 'falcon-axi'), () => createFalconAdapter(new EmbeddedSecretSource(store)).prepare(['detection', 'list', '--help'], id))
    expect(prepared.limits).toEqual({ timeoutMs: 65_000, terminationGraceMs: 12_000 })
    expect(JSON.parse(prepared.files[0].content as string).profiles.artium).toMatchObject({ clientSecret: { env: 'ARTIUM_SECRET_0' }, memberCid: 'm' })
  } finally { reopened.close() }
})

test('security prepared canaries reach trusted TLS fake and runner blocks secret exfiltration', async () => {
  await withFakeService(async ({ directory: certs, port, send }) => {
    const runner = await Runner.create(join(directory, 'calls'))
    try {
      const prepared = await prepareFalcon(['detection', 'list'], configuration)
      const program = `const https=require('node:https'),fs=require('node:fs');const req=https.request({hostname:'localhost',port:${port},path:'/oauth2/token',method:'POST',ca:fs.readFileSync(${JSON.stringify(join(certs, 'ca.crt'))}),headers:{'content-type':'application/x-www-form-urlencoded'}},r=>r.on('data',c=>process.stdout.write(c)));req.end(new URLSearchParams({client_id:'CANARY-falcon-id',client_secret:process.env.ARTIUM_SECRET_0}).toString());`
      expect((await runner.run('falcon-axi', 'synthetic-user', process.execPath, ['-e', program], prepared.environment, prepared.secrets)).exitCode).toBe(0)
      expect(JSON.parse(await send('/__evidence')).requests).toEqual([{ method: 'POST', host: `localhost:${port}`, path: '/oauth2/token', canaryReceived: true }])
      await expect(runner.run('falcon-axi', 'synthetic-user', process.execPath, ['-e', 'console.log(process.env.ARTIUM_SECRET_0)'], prepared.environment, prepared.secrets))
        .rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
    } finally { await runner.shutdown() }
  })
})
