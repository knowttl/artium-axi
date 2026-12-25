import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import schema from '../../../test/fixtures/axi-credential.schema.json' with { type: 'json' }
import azSchema from '../../../test/fixtures/az-credential.schema.json' with { type: 'json' }
import { CredentialProfile, loadCredentialProfile } from './credential-profile.js'
import { createMgAdapter } from './mg.js'
import { Runner } from '../runner/runner.js'
import { formatNames } from 'ajv-formats/dist/formats.js'
import { credentialFormats, standardCredentialFormats } from './credential-input.js'

const identity = { mode: 'application', tenantId: '11111111-1111-4111-8111-111111111111', clientId: '22222222-2222-4222-8222-222222222222' }
const credential = { ...identity, auth: 'client-secret', clientSecret: 'CANARY-host-secret' }
const worker = fileURLToPath(new URL('../../../test/fixtures/credential-worker.ts', import.meta.url))
let directory: string

beforeEach(() => { directory = mkdtempSync(join(tmpdir(), 'artium-profile-')) })
afterEach(() => { vi.unstubAllEnvs(); rmSync(directory, { recursive: true, force: true }) })

test('custom formats declare normalization policy and save-boundary normalizes origins, tokens, PEMs, and LDAP URLs', () => {
  for (const f of Object.values(credentialFormats)) expect(typeof f.normalize === 'function' || f.normalize === 'none').toBe(true)
  expect(Object.keys(standardCredentialFormats).sort()).toEqual([...formatNames].sort())

  const vectra = loadCredentialProfile('vectra-axi', join(process.cwd(), 'tools/node_modules/@knowttl/vectra-axi/axi-credential.schema.json'))!
  for (const [origin, expected] of [['https://Appliance.Test:443/', 'https://appliance.test'], [' https://appliance.test ', 'https://appliance.test']] as const) {
    const res = vectra.parseInput({ kind: 'qux', apiVersion: '2.5', auth: 'token', origin, token: ' CANARY-token\n' })
    expect(res.value).toMatchObject({ origin: expected, token: 'CANARY-token' })
    expect(JSON.stringify(res.normalizations)).not.toContain('CANARY')
  }
  for (const bad of ['https://appliance.test/path', 'http://appliance.test', 'https://CANARY-user:CANARY-pw@appliance.test']) {
    let err: unknown
    try { vectra.parseInput({ kind: 'qux', apiVersion: '2.5', auth: 'token', origin: bad, token: 'CANARY-tok' }) } catch (e) { err = e }
    expect(err).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('origin') })
    expect(String(err)).not.toContain('CANARY')
  }
  const ldap = loadCredentialProfile('ldap-axi', join(process.cwd(), 'tools/node_modules/@knowttl/ldap-axi/axi-credential.schema.json'))!
  expect(ldap.parseInput({ url: ' LDAPS://DIRECTORY.test:636/ ', auth: 'simple', bindDn: 'uid=s', bindPassword: 'CANARY pw', startTls: false }).value.url).toBe('ldaps://directory.test')
  const pemProfile = new CredentialProfile({ type: 'object', properties: { value: { type: 'string', contentMediaType: 'application/x-pem-file', pattern: '^-----BEGIN [\\s\\S]*-----END KEY-----$' } } })
  expect(pemProfile.parseInput({ value: ' \r\n-----BEGIN KEY-----\r\nLINE\r\n-----END KEY-----\r\n' }).value.value).toBe('-----BEGIN KEY-----\nLINE\n-----END KEY-----')
  expect(() => new CredentialProfile({ type: 'object', properties: { enabled: { type: 'boolean' } } }).parseInput({ enabled: ' true ' })).toThrow('enabled must be boolean.')
})

test('an LDAP address with white space, control characters or an @ sign is refused at save but still runs once stored', () => {
  const schemaFile = join(process.cwd(), 'tools/node_modules/@knowttl/ldap-axi/axi-credential.schema.json'), ldap = loadCredentialProfile('ldap-axi', schemaFile)!
  const fields = { auth: 'simple', bindDn: 'uid=s', bindPassword: 'CANARY pw', startTls: false }
  // The tool gets the address without the characters the URL parser drops. Any other character reaches it as stored.
  for (const [url, read] of [['ldaps://directory.test ', 'ldaps://directory.test'], ['ldaps://directory.test\u0001', 'ldaps://directory.test'], ['ldaps://directory\t.test', 'ldaps://directory.test'], ['ldaps://directory\u0001.test', 'ldaps://directory\u0001.test'],
    ['ldaps://directory.test\u00a0', 'ldaps://directory.test\u00a0'], ['ldaps://@directory.test', 'ldaps://directory.test'], ['ldaps://:@directory.test', 'ldaps://directory.test']] as const) {
    expect(() => ldap.parseInput({ ...fields, url })).toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: expect.stringMatching(/^url must not contain white space, control characters or an @ sign\./) }))
    const stored = { ...fields, url }, config = ldap.prepare('ldap-axi', stored, undefined, true).files!.find(f => f.name === 'ldap-axi/config.json')!
    expect(JSON.parse(String(config.content)).profiles.artium.url).toBe(read)
    expect(stored.url).toBe(url)
  }
  expect(ldap.parseInput({ ...fields, url: 'ldaps://directory.test' }).value.url).toBe('ldaps://directory.test')
  const unpatterned = JSON.parse(readFileSync(schemaFile, 'utf8')); delete unpatterned.properties.url.pattern
  const caseBlind = new CredentialProfile(unpatterned, 'ldap-axi')
  expect(() => caseBlind.parseInput({ ...fields, url: 'LDAP://directory.test' })).toThrow('startTls must be true for this URL.')
  expect(() => caseBlind.parseInput({ ...fields, url: 'LDAPS://directory.test', startTls: true })).toThrow('startTls must be false for this URL.')
})

test('schema diagnostics report concrete field errors, oneOf/anyOf conflicts, and bounds without leaking secrets', () => {
  const { oneOf, ...common } = schema
  for (const kw of ['oneOf', 'anyOf'] as const) {
    const p = new CredentialProfile({ ...common, [kw]: oneOf })
    const bad = { ...credential, privateKey: 'CANARY-key', tenantId: 'CANARY-bad-uuid' }
    const res = p.credentialSchema.safeParse(bad)
    expect(res.success).toBe(false)
    expect(JSON.stringify(res)).not.toContain('CANARY')
    expect(() => p.parseInput(bad)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: expect.stringContaining('must satisfy the selected credential field combination') }))
  }
  for (const [field, val, msg] of [
    [{ type: 'string' }, true, 'value must be string.'],
    [{ type: 'object', required: ['nested'] }, {}, 'value.nested is required.'],
    [{ type: 'object', additionalProperties: false }, { x: 'CANARY' }, 'value.x is an unsupported field.'],
    [{ type: 'string', format: 'uuid' }, 'CANARY', 'value must match the uuid format.'],
    [{ type: 'number', minimum: 1 }, 0, 'value must be >= 1.'],
    [{ type: 'array', minItems: 2 }, ['CANARY'], 'value must contain at least 2 items.'],
    [{ type: 'array', uniqueItems: true }, ['CANARY', 'CANARY'], 'value must contain unique items.'],
    [{ type: 'object', not: { required: ['a', 'b'] } }, { a: 'CANARY', b: 'CANARY' }, 'value.a, value.b must not be used in this field combination.'],
    [{ type: 'string', not: { pattern: '\\s' } }, 'CANARY value', 'value must not contain whitespace.'],
    [{ type: 'number', multipleOf: 2 }, 3, 'value must satisfy the credential schema.'],
  ] as const) {
    const p = new CredentialProfile({ type: 'object', properties: { value: field } })
    expect(() => p.parseInput({ value: val })).toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: expect.stringContaining(msg) }))
    expect(JSON.stringify(p.credentialSchema.safeParse({ value: val }))).not.toContain('CANARY')
  }
  const az = loadCredentialProfile('az-axi', join(process.cwd(), 'tools/node_modules/@knowttl/az-axi/axi-credential.schema.json'))!
  expect(() => az.parseInput({ auth: 'token', armToken: 'CANARY', tokenEnv: { arm: 'E' } })).toThrow('armToken, tokenEnv.arm must not be used')
  expect(az.parseInput({ auth: 'token', tokenEnv: { arm: ' SYNTHETIC_ENV ' } }).value).toEqual({ auth: 'token', tokenEnv: { arm: 'SYNTHETIC_ENV' } })
  const mg = loadCredentialProfile('mg-axi', join(process.cwd(), 'tools/node_modules/@knowttl/mg-axi/axi-credential.schema.json'))!
  expect(() => mg.parseInput({ ...credential, rawWrites: true })).toThrow('rawWrites is an unsupported field.')
})

test('loadCredentialProfile, SecretRef materialization, nested draft 2020-12 secrets, and flat az tokens', async () => {
  const path = join(directory, 'axi-credential.schema.json')
  expect(loadCredentialProfile('mg-axi', path)).toBeUndefined()
  writeFileSync(path, JSON.stringify(schema))
  expect(loadCredentialProfile('mg-axi', path)?.credentialSchema.safeParse(credential).success).toBe(true)
  writeFileSync(path, '{')
  expect(() => loadCredentialProfile('mg-axi', path)).toThrow(expect.objectContaining({ code: 'CREDENTIAL_INVALID' }))

  const profile = new CredentialProfile(schema)
  const prepared = profile.prepare('mg-axi', credential, join(directory, 'writes.log'), true)
  expect(prepared.environment).toEqual({ ARTIUM_SECRET_0: credential.clientSecret, MG_AXI_READ_ONLY: 'true', MG_AXI_WRITE_LOG: join(directory, 'writes.log') })
  expect(JSON.parse(String(prepared.files[0].content)).profiles.artium.clientSecret).toEqual({ env: 'ARTIUM_SECRET_0' })
  expect(JSON.stringify(prepared.files)).not.toContain(credential.clientSecret)
  expect(profile.metadata(credential)).toEqual({ ...identity, auth: 'client-secret' })

  const nested = new CredentialProfile({ $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object',
    additionalProperties: false, required: ['keys'], properties: { keys: { type: 'array', items: { $ref: '#/$defs/key' } } },
    $defs: { key: { 'x-secret': true, type: 'object', additionalProperties: false, required: ['env'], properties: { env: { type: 'string' } } } } })
  expect(nested.prepare('falcon-axi', { keys: ['CANARY-a', 'CANARY-b'] }, join(directory, 'w.log'), false).environment)
    .toMatchObject({ ARTIUM_SECRET_0: 'CANARY-a', ARTIUM_SECRET_1: 'CANARY-b' })

  const invalid = structuredClone(schema)
  invalid.$defs.secret.oneOf[0].properties!.env!.pattern = '^OTHER_'
  expect(() => new CredentialProfile(invalid).prepare('mg-axi', credential, join(directory, 'w.log'), false)).toThrow(expect.objectContaining({ code: 'CREDENTIAL_INVALID' }))

  const azPrepared = new CredentialProfile(azSchema).prepare('az-axi', { auth: 'token', tenantId: identity.tenantId, armToken: 'CANARY-a', logsToken: 'CANARY-l' }, join(directory, 'w.log'), true)
  expect(azPrepared.secrets).toEqual(['CANARY-a', 'CANARY-l'])
  expect(new CredentialProfile(azSchema).prepare('az-axi', { auth: 'az', tenantId: identity.tenantId }, join(directory, 'w.log'), false).secrets).toEqual([])

  const mgAdapter = createMgAdapter({ getCredential: async () => ({ ...identity, auth: 'certificate', privateKey: 'CANARY-pk', thumbprintSha256: 'a'.repeat(64) }) }, join(directory, 'w.log'), profile)
  const mgCall = await mgAdapter.prepare(['entra', 'user', 'list'], { id: 's', tool: 'mg-axi', revision: 1 })
  expect(mgCall.environment.ARTIUM_SECRET_0).toBe('CANARY-pk')
  expect(mgCall.invocation).toEqual({ command: 'entra user list', help: false })
})

test('connection worker custody: private 0600 profile, crash/restart cleanup, no ambient env, and canary blocking', async () => {
  const secretCred = { ...credential, clientSecret: 'CANARY-selected secret"/+' }
  const prepared = new CredentialProfile(schema).prepare('mg-axi', secretCred, join(directory, 'writes.log'), true)
  const callsRoot = join(directory, 'calls')
  const abandoned = join(callsRoot, 'artium-call-abandoned', 'config', 'mg-axi')
  await mkdir(abandoned, { recursive: true, mode: 0o700 })
  await writeFile(join(abandoned, 'config.json'), prepared.files[0].content, { mode: 0o600 })
  const runner = await Runner.create(callsRoot)
  try {
    await expect(readFile(join(abandoned, 'config.json'))).rejects.toMatchObject({ code: 'ENOENT' })
    vi.stubEnv('SSH_AUTH_SOCK', '/synthetic/agent')
    vi.stubEnv('ARTIUM_SECRET_99', 'CANARY-unselected')
    const run = (stdin: string) => runner.run('hybrid-axi', 'synthetic-owner', process.execPath, [worker], prepared.environment, prepared.secrets, {}, { stdin }, prepared.files)
    const ok = await run('inspect\ninspect\nclose\n')
    expect(ok.exitCode).toBe(0)
    const [first, second] = ok.stdout.trim().split('\n').map(l => JSON.parse(l))
    expect(second).toEqual(first)
    expect(first.profileMode).toBe(0o600)
    expect(first.environmentNames).not.toContain('SSH_AUTH_SOCK')
    expect(first.environmentNames).not.toContain('ARTIUM_SECRET_99')
    await expect(stat(dirname(first.directories.HOME.path))).rejects.toMatchObject({ code: 'ENOENT' })
    await expect(run('inspect\ncrash\n')).rejects.toMatchObject({ code: 'PROCESS_SIGNAL' })
    for (const form of ['stdout:raw', 'stderr:base64', 'stdout:url']) {
      const err = await run(`inspect\n${form}\nclose\n`).catch(e => e)
      expect(err).toMatchObject({ code: 'SECRET_IN_OUTPUT' })
      expect(JSON.stringify(err)).not.toContain('CANARY')
    }
    expect(await readdir(callsRoot)).toEqual([])
  } finally { await runner.shutdown() }
})

test('tool-wide session and operation lists merged into the credential are not handed to the native profile', () => {
  const published = (tool: 'shodan-axi' | 'kubernetes-axi') => loadCredentialProfile(tool, join(process.cwd(), `tools/node_modules/@knowttl/${tool}/axi-credential.schema.json`))!
  const shodan = { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }
  const kubernetes = { origin: 'https://127.0.0.1:1', auth: 'token', namespace: 'synthetic', certificateAuthority: 'CANARY-CA-PEM', token: 'CANARY-kubernetes-token' }
  for (const [tool, credential, setting] of [['shodan-axi', shodan, { allowedOperations: { streams: ['OP-046'] } }], ['kubernetes-axi', kubernetes, { allowedSessionKinds: ['logs'] }]] as const) {
    const profile = published(tool), key = Object.keys(setting)[0]
    expect(() => profile.prepare(tool, credential, undefined, true)).not.toThrow()
    const prepared = profile.prepare(tool, { ...credential, ...setting }, undefined, true)
    expect(JSON.parse(String(prepared.files.find(f => f.name.endsWith('.json'))!.content)).profiles.artium).not.toHaveProperty(key)
  }
})
