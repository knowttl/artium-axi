import { once } from 'node:events'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { adminCommand } from '../src/cli/admin/index.js'

vi.mock('../src/server/health/preflight.js', () => ({
  preflight: async () => {},
  inspectEndpoint: async () => ({ chain: [] }),
  preflightEndpoint: async () => {},
}))
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { createFalconAdapter } from '../src/server/adapters/falcon.js'
import { createLdapAdapter } from '../src/server/adapters/ldap.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { ArtiumError, errors } from '../src/shared/errors.js'
import { fakeTool } from './fake-tool/tool.js'
import { seedToolUser } from './fixtures/tokens.js'
import { previewThenSave } from './fixtures/admin-cli.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let requestCount: number
let seenRequests: { method: string, url: string, body: string }[]

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 14).toString('base64') })

async function runAdmin(args: string[], env = adminEnv): Promise<{ stdout: string, stderr: string }> {
  let stdout = ''
  let stderr = ''
  await adminCommand(args, (stream, text) => {
    if (stream === 'stdout') stdout += text
    else stderr += text
  }, undefined, env)
  return { stdout, stderr }
}

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-instances-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
  `)
  const store = createCredentialStore(db, key)
  const source = new EmbeddedSecretSource(store), adapters = [createFalconAdapter(source), createLdapAdapter(source)]
  for (const adapter of adapters) {
    const prepare = adapter.prepare.bind(adapter)
    adapter.prepare = async (args, ref, input) => ({ ...await prepare(args, ref, input), executable: fakeTool.executable, args: [...fakeTool.args, 'print', 'healthy'], limits: { timeoutMs: 5_000 } })
  }
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters,
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  requestCount = 0
  seenRequests = []
  server = createServer(async (req, res) => {
    requestCount++
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const rawBody = Buffer.concat(chunks)
    seenRequests.push({ method: req.method!, url: req.url!, body: rawBody.toString('utf8') })
    const response = await app.inject({
      method: req.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url: req.url!,
      headers: req.headers,
      payload: rawBody.length ? rawBody : undefined,
    })
    res.writeHead(response.statusCode, response.headers as Record<string, string | string[]>)
    res.end(response.rawPayload)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  const login = issueLoginTokens(db, 'synthetic-development-user')
  if (login.status !== 'authenticated') throw new Error('expected authenticated')
  const ticket = issueRecentAuthTicket(db, login.accessToken).ticket
  const cfg = join(directory, 'cfg-admin')
  adminEnv = { ...process.env, XDG_CONFIG_HOME: cfg, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  const session = new SessionStore(url, join(cfg, 'artium-axi', 'session.json')).write({
    status: 'authenticated',
    accessToken: login.accessToken,
    refreshToken: login.refreshToken,
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  writeReauthTicket({ ticket, expiresAt: Date.now() + 900_000, serverUrl: url, loginGeneration: session.loginGeneration }, adminEnv)
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('instances create --dry-run, create with --secret-file, list, show, update, credential PATCH/PUT, test, and delete with Tier-3 confirm work with zero canary leaks', async () => {
  const canarySecret1 = 'CANARY-falcon-instance-secret-11111'
  const canarySecret2 = 'CANARY-falcon-instance-secret-22222'
  const secretFile1 = join(directory, 's1.txt')
  const secretFile2 = join(directory, 's2.txt')
  writeFileSync(secretFile1, `${canarySecret1}\n`, { mode: 0o600 })
  chmodSync(secretFile1, 0o600)
  writeFileSync(secretFile2, `${canarySecret2}\n`, { mode: 0o600 })
  chmodSync(secretFile2, 0o600)

  const captured: string[] = []
  const run = async (args: string[]) => {
    const res = await runAdmin(args)
    captured.push(res.stdout, res.stderr)
    return res
  }

  const dryRequired = await run(['instances', 'create', 'falcon-axi', 'prod', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--dry-run'])
  expect(dryRequired.stdout).toContain('status: dry-run')
  expect(dryRequired.stdout).toContain('accessFingerprint:')
  expect((db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'falcon-axi'").get() as { n: number }).n).toBe(0)

  const dryProvided = await run(['instances', 'create', 'falcon-axi', 'prod', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--secret-file', `clientSecret=${secretFile1}`, '--dry-run'])
  expect(dryProvided.stdout).toContain('status: dry-run')
  expect(dryProvided.stdout).toContain('accessFingerprint:')
  expect((db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'falcon-axi'").get() as { n: number }).n).toBe(0)

  const created = await previewThenSave(run, ['instances', 'create', 'falcon-axi', 'prod', '--description', 'Production', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--secret-file', `clientSecret=${secretFile1}`])
  expect(created.stdout).toContain('status: created')
  expect((db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'falcon-axi' AND name = 'prod'").get() as { n: number }).n).toBe(1)

  const createAudit = db.prepare("SELECT user_id, action, tool, instance FROM audit WHERE event = 'admin-change' AND action = 'create-instance' AND instance = 'prod'").get() as { user_id: string, action: string, tool: string, instance: string } | undefined
  expect(createAudit).toEqual({ user_id: 'synthetic-development-user', action: 'create-instance', tool: 'falcon-axi', instance: 'prod' })

  const list = await run(['instances', 'list', 'falcon-axi'])
  expect(list.stdout).toContain('prod')
  expect(list.stdout).toContain('1 of 1 total')

  const show = await run(['instances', 'show', 'falcon-axi', 'prod'])
  expect(show.stdout).toContain('clientId: cid-1')

  const tested = await run(['instances', 'test', 'falcon-axi', 'prod', '--retest'])
  expect(tested.stdout).toContain('status: ok')

  const updDry = await run(['instances', 'update', 'falcon-axi', 'prod', '--writable', '--dry-run'])
  expect(updDry.stdout).toContain('status: dry-run')
  const upd = await previewThenSave(run, ['instances', 'update', 'falcon-axi', 'prod', '--writable', '--description', 'Prod RW'])
  expect(upd.stdout).toContain('readOnly: false')
  const updNoop = await previewThenSave(run, ['instances', 'update', 'falcon-axi', 'prod', '--writable', '--description', 'Prod RW'])
  expect(updNoop.stdout).toContain('status: no-op')

  const credPatchDry = await run(['instances', 'credential', 'falcon-axi', 'prod', '--field', 'memberCid=m-1', '--dry-run'])
  expect(credPatchDry.stdout).toContain('status: dry-run')
  const credPatch = await previewThenSave(run, ['instances', 'credential', 'falcon-axi', 'prod', '--field', 'memberCid=m-1'])
  expect(credPatch.stdout).toContain('status: saved')
  expect(credPatch.stdout).toContain('memberCid: m-1')

  const credPut = await previewThenSave(run, ['instances', 'credential', 'falcon-axi', 'prod', '--replace', '--field', 'clientId=cid-2', '--field', 'region=us-2', '--secret-file', `clientSecret=${secretFile2}`])
  expect(credPut.stdout).toContain('status: replaced')
  expect(credPut.stdout).toContain('clientId: cid-2')

  let missingConfirmErr: unknown
  try { await previewThenSave(runAdmin, ['instances', 'delete', 'falcon-axi', 'prod']) } catch (err) { missingConfirmErr = err }
  expect(missingConfirmErr).toBeInstanceOf(ArtiumError)
  expect(errors[(missingConfirmErr as ArtiumError).code].exitCode).toBe(2)

  let wrongConfirmErr: unknown
  try { await previewThenSave(runAdmin, ['instances', 'delete', 'falcon-axi', 'prod', '--confirm', 'wrong-name']) } catch (err) { wrongConfirmErr = err }
  expect(wrongConfirmErr).toBeInstanceOf(ArtiumError)
  expect((wrongConfirmErr as ArtiumError).code).toBe('CONFIRMATION_REQUIRED')

  const delDry = await run(['instances', 'delete', 'falcon-axi', 'prod', '--confirm', 'prod', '--dry-run'])
  expect(delDry.stdout).toContain('status: dry-run')
  const del = await previewThenSave(run, ['instances', 'delete', 'falcon-axi', 'prod', '--confirm', 'prod'])
  expect(del.stdout).toContain('status: deleted')
  expect((db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'falcon-axi' AND name = 'prod'").get() as { n: number }).n).toBe(0)

  const allAudit = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  const allOutput = captured.join('\n')
  for (const canary of [canarySecret1, canarySecret2]) {
    expect(allOutput).not.toContain(canary)
    expect(allAudit).not.toContain(canary)
  }
})

test('instances subcommands reject unknown flags and inline secret fields offline with zero HTTP calls', async () => {
  const cases = [
    ['instances', 'list', 'falcon-axi', '--bogus'],
    ['instances', 'show', 'falcon-axi', 'prod', '--bogus'],
    ['instances', 'create', 'falcon-axi', 'prod', '--bogus'],
    ['instances', 'create', 'falcon-axi', 'prod', '--field', 'clientSecret=CANARY-never-sent'],
    ['instances', 'update', 'falcon-axi', 'prod', '--bogus'],
    ['instances', 'credential', 'falcon-axi', 'prod', '--bogus'],
    ['instances', 'delete', 'falcon-axi', 'prod', '--bogus'],
    ['instances', 'test', 'falcon-axi', 'prod', '--bogus'],
  ]
  for (const args of cases) {
    requestCount = 0
    let caught: unknown
    try { await runAdmin(args) } catch (err) { caught = err }
    expect(caught, args.join(' ')).toBeInstanceOf(ArtiumError)
    expect(errors[(caught as ArtiumError).code].exitCode, args.join(' ')).toBe(2)
    expect(requestCount, args.join(' ')).toBe(0)
    expect((caught as ArtiumError).message).not.toContain('CANARY-never-sent')
  }
  expect(seenRequests.every(r => !r.body.includes('CANARY-never-sent'))).toBe(true)
})

test('a create dry run reads no secret and sends no credential value, and its fingerprint saves the real value', async () => {
  const secret = 'CANARY-falcon-dry-run-secret-33333', secretFile = join(directory, 's3.txt'), missing = join(directory, 'never-written.txt')
  writeFileSync(secretFile, `${secret}\n`, { mode: 0o600 })
  const count = () => (db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'falcon-axi' AND name = 'prod'").get() as { n: number }).n
  const previews = () => seenRequests.filter(r => r.url.includes('/preview/')).map(r => JSON.parse(r.body) as Record<string, unknown>)
  const dryRun = async (args: string[]) => JSON.parse((await runAdmin([...args, '--dry-run', '--json'])).stdout) as { status: string, accessFingerprint: string, next: string }

  const create = await dryRun(['instances', 'create', 'falcon-axi', 'prod', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--secret-file', `clientSecret=${missing}`])
  expect(create.status).toBe('dry-run')
  expect(previews()).toEqual([expect.objectContaining({ name: 'prod', value: {} })])
  expect(count()).toBe(0)
  await runAdmin(['instances', 'create', 'falcon-axi', 'prod', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--secret-file', `clientSecret=${secretFile}`, '--access-fingerprint', create.accessFingerprint])
  expect(count()).toBe(1)
})

test('a credential dry run reads no secret and sends no credential value, and its fingerprint saves the real value', async () => {
  const secret = 'CANARY-falcon-dry-run-secret-55555', secretFile = join(directory, 's5.txt'), missing = join(directory, 'never-written.txt')
  writeFileSync(secretFile, `${secret}\n`, { mode: 0o600 })
  await previewThenSave(runAdmin, ['instances', 'create', 'falcon-axi', 'prod', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--secret-file', `clientSecret=${secretFile}`])
  const previews = () => seenRequests.filter(r => r.url.includes('/preview/')).map(r => JSON.parse(r.body) as Record<string, unknown>)
  const dryRun = async (args: string[]) => JSON.parse((await runAdmin([...args, '--dry-run', '--json'])).stdout) as { status: string, accessFingerprint: string, next: string }
  seenRequests.length = 0
  const replace = ['instances', 'credential', 'falcon-axi', 'prod', '--replace', '--field', 'clientId=cid-2', '--field', 'region=us-2']
  const credential = await dryRun([...replace, '--secret-file', `clientSecret=${missing}`])
  expect(previews()).toEqual([expect.objectContaining({ value: {} })])
  expect(JSON.stringify(seenRequests)).not.toContain(secret)
  expect(JSON.parse((await runAdmin([...replace, '--secret-file', `clientSecret=${secretFile}`, '--access-fingerprint', credential.accessFingerprint, '--json'])).stdout)).toMatchObject({ status: 'replaced' })
})

test('a delete dry run needs no --confirm and saves nothing, and its next step names the confirmation and deletes', async () => {
  const secretFile = join(directory, 's4.txt'); writeFileSync(secretFile, 'CANARY-falcon-delete-secret-44444\n', { mode: 0o600 })
  await previewThenSave(runAdmin, ['instances', 'create', 'falcon-axi', 'prod', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--secret-file', `clientSecret=${secretFile}`])
  const count = () => (db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'falcon-axi' AND name = 'prod'").get() as { n: number }).n
  const del = JSON.parse((await runAdmin(['instances', 'delete', 'falcon-axi', 'prod', '--dry-run', '--json'])).stdout) as { accessFingerprint: string, next: string }
  expect(del.next).toBe(`artium-axi admin instances delete falcon-axi prod --json --confirm=prod --access-fingerprint ${del.accessFingerprint}`)
  expect(count()).toBe(1)
  expect(JSON.parse((await runAdmin(del.next.split(' ').slice(2))).stdout)).toMatchObject({ status: 'deleted' })
  expect(count()).toBe(0)
})

const canaryLogin = 'https://CANARY-user:CANARY-password@api.example.test'
const refusedInput: [string, string, string, unknown][] = [
  ['a login in a REST base URL', 'rest-axi', 'baseUrl', canaryLogin],
  ['a login in a base URL that does not parse', 'rest-axi', 'baseUrl', 'https://CANARY-user:CANARY/password@api.example.test'],
  ['a query in a REST base URL', 'rest-axi', 'baseUrl', 'https://api.example.test/?key=CANARY-query'],
  ['an authentication header', 'rest-axi', 'defaultHeaders', { Authorization: 'Bearer CANARY-bearer' }],
  ['a session header', 'rest-axi', 'defaultHeaders', { 'X-Env': 'lab', cookie: 'session=CANARY-session' }],
  ['a header typed as its own name', 'rest-axi', 'defaultHeaders', { 'X-Key: CANARY-header': 'lab' }],
  ['a login in a documentation URL', 'rest-axi', 'docsUrls', ['https://docs.example.test', canaryLogin]],
  ['a login in an OpenAPI URL', 'rest-axi', 'openApiUrl', `${canaryLogin}/openapi.json`],
  ['a login in an origin', 'gitea-axi', 'origin', canaryLogin],
  ['a login without a scheme in a host', 'beyondtrust-axi', 'host', 'CANARY-user:CANARY-password@tenant.example.test'],
  ['a permission with an unknown level', 'gh-axi', 'permissions', { contents: 'read', token: 'CANARY-permission' }],
  ['a permission with an invalid name', 'gh-axi', 'permissions', { 'CANARY-permission': 'read' }],
  ['permissions that are text', 'gh-axi', 'permissions', 'CANARY-permission'],
  ['a repository with an invalid name', 'gh-axi', 'repositories', ['notes', 'CANARY repository']],
  ['an extra Check Point download member', 'checkpoint-axi', 'downloads', { allow: true, token: 'CANARY-download' }],
  ['an extra BeyondTrust download member', 'beyondtrust-axi', 'downloads', { allow: true, 'CANARY-download': true }],
  ['an extra UniFi certificate member', 'unifi-axi', 'tls', { connectAddress: '192.0.2.10', token: 'CANARY-certificate' }],
  ['a UniFi connection address that is no address', 'unifi-axi', 'tls', { connectAddress: 'CANARY-address' }],
  ['an extra Proxmox certificate member', 'proxmox-axi', 'certificatePin', { sha256: 'a'.repeat(64), token: 'CANARY-certificate' }],
  ['an unknown UniFi certificate member set to null', 'unifi-axi', 'tls', { connectAddress: '192.0.2.10', 'CANARY-name': null }],
  ['an unknown Proxmox certificate member set to null', 'proxmox-axi', 'certificatePin', { sha256: 'a'.repeat(64), 'CANARY-name': null }],
  ['a Proxmox fingerprint set to null', 'proxmox-axi', 'certificatePin', { sha256: null, origin: 'https://CANARY.example.test' }],
  ['a sensitive Graph area', 'mg-axi', 'sensitiveAreas', ['CANARY-area']],
  ['a REST pattern that is not text', 'rest-axi', 'allowPatterns', [{ token: 'CANARY-pattern' }]],
  ['text for a certificate setting', 'unifi-axi', 'tls', 'CANARY-key'],
  ['a login in an LDAP URL', 'ldap-axi', 'url', 'ldaps://CANARY-user:CANARY-password@directory.example.test'],
]
const inputForms: [string, (field: string, value: unknown) => string[]][] = [
  ['--field', (field, value) => ['--field', `${field}=${typeof value === 'string' ? value : JSON.stringify(value)}`]],
  ['--field=', (field, value) => [`--field=${field}=${typeof value === 'string' ? value : JSON.stringify(value)}`]],
  ['--config-json', (field, value) => ['--config-json', JSON.stringify({ [field]: value })]],
]
test.each(refusedInput.flatMap(([what, ...rest]) => inputForms.map(([form, flags]) => [what, form, ...rest, flags] as const)))('%s in %s is refused before any request and never repeated', async (_what, _form, tool, field, value, flags) => {
  const saves = [['--dry-run'], ['--access-fingerprint', 'A'.repeat(43)], []]
  for (const command of [['create', tool, 'lab'], ['credential', tool, 'lab'], ['credential', tool, 'lab', '--replace']]) for (const save of saves) {
    let output = '', refusal: ArtiumError | undefined
    try { await adminCommand(['instances', ...command, ...flags(field, value), ...save], (_stream, text) => { output += text }, undefined, adminEnv) } catch (error) { refusal = error as ArtiumError }
    expect(refusal).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining(field) })
    expect(output + refusal!.message + refusal!.next).not.toContain('CANARY')
  }
  expect(seenRequests).toEqual([])
})

// The server parses an address as a browser does, so these all hold a login.
test.each([
  ['written plainly', 'https://CANARY-user:CANARY-pass@docs.example.test/b', 'https://CANARY-user@api.example.test/openapi.json'],
  ['after a space or with one slash', ' https://CANARY-user:CANARY-pass@docs.example.test/b', 'https:/CANARY-user@api.example.test/openapi.json'],
  ['with backslashes or a tab in it', 'https:\\\\CANARY-user:CANARY-pass@docs.example.test\\b', 'ht\ttps://CANARY-user@api.example.test/openapi.json'],
])('a dry run never shows the login of an address an earlier release saved, %s', async (_how, docs, openApiUrl) => {
  createCredentialStore(db, key).createInstance('rest-axi', { name: 'legacy', description: '' }, { baseUrl: 'https://api.example.test', auth: { type: 'none' }, docsUrls: ['https://docs.example.test/a', docs], openApiUrl }, 'synthetic-development-user', 1000)
  const output = (await runAdmin(['instances', 'credential', 'rest-axi', 'legacy', '--config-json', JSON.stringify({ docsUrls: ['https://docs.example.test/a'], openApiUrl: null }), '--dry-run', '--json'])).stdout
  expect(output).not.toContain('CANARY')
  expect((JSON.parse(output) as { changes: object[] }).changes).toEqual(expect.arrayContaining([
    { field: 'docsUrls', before: ['https://docs.example.test/a', 'https://[redacted]@docs.example.test/b'], after: ['https://docs.example.test/a'] }, { field: 'openApiUrl', before: 'https://[redacted]@api.example.test/openapi.json', after: null }]))
})

// JSON input is saved as it is, so text that only a --field flag would turn into another type is refused as text.
test.each<[string, Record<string, unknown>]>([
  ['defaultHeaders', { defaultHeaders: JSON.stringify({ 'X-Env': 'CANARY-header' }) }], ['docsUrls', { docsUrls: '["https://docs.example.test"]' }], ['openApiUrl', { openApiUrl: 'null' }], ['baseUrl', { baseUrl: null }],
])('a %s of the wrong type in --config-json is refused before any request and never repeated', async (field, config) => {
  for (const command of [['create'], ['credential']]) {
    let output = '', refusal: ArtiumError | undefined
    try { await adminCommand(['instances', ...command, 'rest-axi', 'lab', '--config-json', JSON.stringify({ baseUrl: 'https://api.example.test', ...config }), '--dry-run', '--json'], (_stream, text) => { output += text }, undefined, adminEnv) } catch (error) { refusal = error as ArtiumError }
    expect(refusal).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining(field) }); expect(output + refusal!.message + refusal!.next).not.toContain('CANARY')
  }
  expect(seenRequests).toEqual([])
})

test.each<[string, string, unknown]>([
  ['falcon-axi', 'clientId', { token: 'CANARY-object' }], ['gh-axi', 'appId', ['CANARY-list']], ['rest-axi', 'timeoutMs', { token: 'CANARY-object' }],
])('an object or a list for the %s field %s, which takes one value, is refused before any request and never repeated', async (tool, field, value) => {
  for (const command of ['create', 'credential']) for (const mode of [['--dry-run'], ['--access-fingerprint', 'A'.repeat(43)]]) {
    const refusal = await runAdmin(['instances', command, tool, 'lab', '--config-json', JSON.stringify({ [field]: value }), ...mode]).catch((error: unknown) => error) as ArtiumError
    expect(refusal).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining(field) }); expect(`${refusal.message} ${refusal.next}`).not.toContain('CANARY')
  }
  expect(seenRequests).toEqual([])
})

// JSON.parse reads this number as Infinity, and JSON.stringify would then print and send null.
test('a number that is out of range is refused before any request', async () => {
  for (const command of ['create', 'credential']) for (const mode of [['--dry-run'], ['--access-fingerprint', 'A'.repeat(43)]]) {
    await expect(runAdmin(['instances', command, 'falcon-axi', 'lab', '--config-json', '{"memberCid":1e999}', ...mode])).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('memberCid') })
  }
  expect(seenRequests).toEqual([])
})

test.each<[string, string, string[]]>([
  ['gh-axi', 'permissions', ['--config-json', '{"permissions":null}']], ['falcon-axi', 'memberCid', ['--config-json', '{"memberCid":null}']], ['unifi-axi', 'tls', ['--config-json', '{"tls":null}']], ['unifi-axi', 'tls', ['--field', 'tls=null']],
  ['proxmox-axi', 'caBundle', ['--field', 'caBundle=null']], ['kubernetes-axi', 'tlsServerName', ['--field', 'tlsServerName=null']],
  ['rest-axi', 'openApiUrl', ['--config-json', '{"openApiUrl":null}']], ['rest-axi', 'timeoutMs', ['--field', 'timeoutMs=null']],
])('a null for the %s field %s is refused where no saved value can be cleared, before any request', async (tool, field, flags) => {
  for (const command of [['create', tool, 'lab'], ['credential', tool, 'lab', '--replace']]) for (const mode of [['--dry-run'], ['--access-fingerprint', 'A'.repeat(43)]]) {
    await expect(runAdmin(['instances', ...command, ...flags, ...mode])).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringMatching(new RegExp(`^${field} was refused: It must not be null`)) })
  }
  expect(seenRequests).toEqual([])
})

test.each([
  ['checkpoint-axi', 'downloads', '{"allow":"CANARY-first","allow":true}', { allow: true }], ['unifi-axi', 'tls', '{"connectAddress":"CANARY-first","connectAddress":"192.0.2.10"}', { connectAddress: '192.0.2.10' }],
])('the dry run of a %s field %s that gives a name twice shows only the value it checked', async (tool, field, text, value) => {
  const { stdout } = await runAdmin(['instances', 'create', tool, 'lab', '--field', `${field}=${text}`, '--dry-run', '--json'])
  const plan = JSON.parse(stdout) as { changes: object[], next: string }
  expect(stdout).not.toContain('CANARY'); expect(plan.changes).toContainEqual({ field, before: null, after: value }); expect(plan.next).toContain(`'${field}=${JSON.stringify(value)}'`)
})

// The server trims text, completes a partial certificate setting and clears one set to null, so a dry run takes them too.
test.each<[string, Record<string, unknown>]>([
  ['gh-axi', { permissions: { contents: 'read', pull_requests: ' write ' }, repositories: ['notes ', 'app.site'] }], ['mg-axi', { sensitiveAreas: [] }], ['checkpoint-axi', { downloads: { allow: false } }], ['beyondtrust-axi', { downloads: { allow: true } }],
  ['unifi-axi', { tls: { connectAddress: '2001:db8::1' } }], ['proxmox-axi', { certificatePin: { sha256: 'a'.repeat(64), replaceHostname: true } }], ['rest-axi', { allowPatterns: ['^GET /'], timeoutMs: 500 }],
])('a dry run shows the valid structured fields of %s', async (tool, fields) => {
  const { changes } = JSON.parse((await runAdmin(['instances', 'create', tool, 'lab', '--config-json', JSON.stringify(fields), '--dry-run', '--json'])).stdout) as { changes: { field: string, after: unknown }[] }
  for (const [field, after] of Object.entries(fields)) expect(changes).toContainEqual({ field, before: null, after })
})

test.each<[string, string[], object | null]>([
  ['the whole setting in JSON', ['--config-json', '{"tls":null}'], null], ['the whole setting', ['--field', 'tls=null'], null],
  ['only the connection address', ['--config-json', '{"tls":{"connectAddress":null}}'], { trustedCertificatePem: '-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE-----', peerFingerprintSha256: 'a'.repeat(64) }],
])('a credential dry run shows a certificate setting cleared with null: %s', async (_what, input, after) => {
  const tls = { trustedCertificatePem: '-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE-----', peerFingerprintSha256: 'a'.repeat(64), connectAddress: '192.0.2.10' }
  createCredentialStore(db, key).createInstance('unifi-axi', { name: 'lab', description: '' }, { origin: 'https://unifi.example.test', apiKey: 'CANARY-key', tls }, 'synthetic-development-user', Date.now())
  const { changes } = JSON.parse((await runAdmin(['instances', 'credential', 'unifi-axi', 'lab', ...input, '--dry-run', '--json'])).stdout) as { changes: object[] }
  expect(changes).toContainEqual({ field: 'tls', before: tls, after })
})

test.each<[string, string[], object[]]>([
  ['a pin set to null', ['--field', 'certificatePin=null'], [{ field: 'certificatePin', before: { sha256: 'a'.repeat(64), origin: 'https://pve.example.test' }, after: null }]],
  ['a pin given in part', ['--field', 'certificatePin={"replaceHostname":true}'], [{ field: 'certificatePin', before: { sha256: 'a'.repeat(64), origin: 'https://pve.example.test' }, after: { sha256: 'a'.repeat(64), origin: 'https://pve.example.test', replaceHostname: true } }]],
  ['a new address, which the saved trust does not cover', ['--field', 'origin=https://new.example.test'], [
    { field: 'origin', before: 'https://pve.example.test', after: 'https://new.example.test' }, { field: 'caBundle', before: 'synthetic-ca', after: null }, { field: 'certificatePin', before: { sha256: 'a'.repeat(64), origin: 'https://pve.example.test' }, after: null }]],
  ['a replacement that leaves the trust out', ['--replace', '--field', 'auth=api-token', '--field', 'origin=https://pve.example.test', '--field', 'tokenId=reader@pve!artium'], [
    { field: 'caBundle', before: 'synthetic-ca', after: null }, { field: 'certificatePin', before: { sha256: 'a'.repeat(64), origin: 'https://pve.example.test' }, after: null }]],
  ['a trusted certificate set to null', ['--field', 'caBundle=null'], [{ field: 'caBundle', before: 'synthetic-ca', after: null }]],
  ['the same address written another way, which keeps the trust', ['--field', 'origin= https://PVE.example.test/'], []],
  ['a change to another field, which keeps the trust', ['--field', 'tokenId=other@pve!artium'], [{ field: 'tokenId', before: 'reader@pve!artium', after: 'other@pve!artium' }]],
])('a credential dry run shows what happens to the saved certificate trust: %s', async (_what, flags, changes) => {
  createCredentialStore(db, key).createInstance('proxmox-axi', { name: 'lab', description: '' }, { auth: 'api-token', origin: 'https://pve.example.test', tokenId: 'reader@pve!artium', token: 'CANARY-proxmox-token', caBundle: 'synthetic-ca', certificatePin: { sha256: 'a'.repeat(64), origin: 'https://pve.example.test' } }, 'synthetic-development-user', Date.now())
  const { stdout } = await runAdmin(['instances', 'credential', 'proxmox-axi', 'lab', ...flags, '--dry-run', '--json'])
  expect(stdout).not.toContain('CANARY')
  const shown = (JSON.parse(stdout) as { changes: { before: unknown }[] }).changes.filter(c => c.before !== '[redacted]')
  expect(shown).toHaveLength(changes.length); expect(shown).toEqual(expect.arrayContaining(changes))
})

// The server keeps a valid LDAP address as it was typed, so only one it has to rewrite counts as the same address.
test.each([
  ['the same address', 'ldaps://directory.example.test', true], ['an address it rewrites to the saved one', 'LDAPS://directory.example.test', true],
  ['a valid address written another way', 'ldaps://DIRECTORY.example.test:636/', false],
])('an LDAP dry run and its save agree on the saved certificate for %s', async (_what, url, kept) => {
  const secretFile = join(directory, 'ldap.txt'), store = createCredentialStore(db, key)
  writeFileSync(secretFile, 'CANARY-ldap-password\n', { mode: 0o600 })
  store.createInstance('ldap-axi', { name: 'lab', description: '' }, { auth: 'simple', url: 'ldaps://directory.example.test', bindDn: 'cn=reader', bindPassword: 'CANARY-ldap-password', caFile: 'synthetic-ca' }, 'synthetic-development-user', Date.now())
  const save = ['instances', 'credential', 'ldap-axi', 'lab', '--field', `url=${url}`, '--secret-file', `bindPassword=${secretFile}`]
  const plan = JSON.parse((await runAdmin([...save, '--dry-run', '--json'])).stdout) as { changes: { field: string }[], accessFingerprint: string }
  expect(plan.changes.filter(c => c.field === 'caFile')).toEqual(kept ? [] : [{ field: 'caFile', before: 'synthetic-ca', after: null }])
  await runAdmin([...save, '--access-fingerprint', plan.accessFingerprint])
  const { caFile } = store.readCredential(store.findInstance('ldap-axi', 'lab')!) as { caFile?: string }
  expect(caFile).toBe(kept ? 'synthetic-ca' : undefined)
})

test('a certificate setting given with --field is saved as the object that was checked, and null removes it', async () => {
  const secretFile = join(directory, 's6.txt'), sha256 = 'a'.repeat(64), origin = 'https://pve.example.test'
  writeFileSync(secretFile, 'CANARY-proxmox-token\n', { mode: 0o600 })
  const fields = ['--field', 'auth=api-token', '--field', `origin=${origin}`, '--field', 'tokenId=reader@pve!artium']
  const saved = () => { const store = createCredentialStore(db, key); return (store.readCredential(store.listInstances('proxmox-axi')[0]!) as Record<string, unknown>).certificatePin }
  await previewThenSave(runAdmin, ['instances', 'create', 'proxmox-axi', 'lab', ...fields, '--field', `certificatePin={"sha256":"${'b'.repeat(64)}","sha256":"${sha256}"}`, '--secret-file', `token=${secretFile}`])
  expect(saved()).toEqual({ sha256, origin })
  await previewThenSave(runAdmin, ['instances', 'credential', 'proxmox-axi', 'lab', ...fields, '--field', 'certificatePin=null'])
  expect(saved()).toBeUndefined()
})

test.each([
  ['--field', (headers: object) => ['--field', 'baseUrl=https://api.example.test', '--field', `defaultHeaders=${JSON.stringify(headers)}`], ['--field', 'baseUrl=https://api.example.test', '--field', `'defaultHeaders={"X-Env":<value>,"X-Team":<value>}'`]],
  ['--config-json', (headers: object) => ['--config-json', JSON.stringify({ baseUrl: 'https://api.example.test', defaultHeaders: headers })], ['--config-json', `'{"baseUrl":"https://api.example.test","defaultHeaders":{"X-Env":<value>,"X-Team":<value>}}'`]],
])('the dry runs of a REST instance name its default headers from %s without their values', async (_form, flags, shown) => {
  const auth = join(directory, 'auth.json'); writeFileSync(auth, '{"type":"none"}', { mode: 0o600 })
  const headers = { 'X-Env': 'CANARY-env', 'X-Team': 'CANARY-team' }, create = ['instances', 'create', 'rest-axi', 'lab', ...flags(headers), '--secret-file', `auth=${auth}`]
  const dryRun = async (args: string[]) => (await runAdmin([...args, '--dry-run', '--json'])).stdout
  const created = await dryRun(create), plan = JSON.parse(created) as { changes: object[], next: string, accessFingerprint: string }
  expect(created).not.toContain('CANARY'); expect(JSON.stringify(seenRequests)).not.toContain('CANARY')
  expect(plan.changes).toContainEqual({ field: 'defaultHeaders', before: null, after: ['X-Env', 'X-Team'] })
  expect(plan.next).toContain(['artium-axi admin instances create rest-axi lab', ...shown].join(' '))

  await runAdmin([...create, '--access-fingerprint', plan.accessFingerprint])
  const saved = () => (createCredentialStore(db, key).readCredential(createCredentialStore(db, key).findInstance('rest-axi', 'lab')!) as { defaultHeaders: object }).defaultHeaders
  expect(saved()).toEqual(headers)

  seenRequests.length = 0
  const changed = await dryRun(['instances', 'credential', 'rest-axi', 'lab', ...flags({ 'X-Env': 'CANARY-other', 'X-Team': 'CANARY-team' })])
  expect(changed).not.toContain('CANARY'); expect(JSON.stringify(seenRequests)).not.toContain('CANARY')
  expect((JSON.parse(changed) as { changes: object[] }).changes).toContainEqual({ field: 'defaultHeaders', before: ['X-Env', 'X-Team'], after: ['X-Env', 'X-Team'] })
  // The placeholder is not JSON, so the printed line cannot save it as a header value.
  await expect(runAdmin(['instances', 'credential', 'rest-axi', 'lab', ...flags(headers).map(a => a.replaceAll(/"CANARY-[a-z]+"/g, '<value>')), '--access-fingerprint', plan.accessFingerprint])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(saved()).toEqual(headers)
})

test.each([
  ['awx-origin', ['instances', 'awx-origin', 'lab', '--origin']],
  ['gh-connect', ['instances', 'gh-connect', 'lab', '--origin']],
])('%s refuses an origin that holds a login before any request and never repeats it', async (_command, args) => {
  for (const save of [['--dry-run'], ['--access-fingerprint', 'A'.repeat(43)], []]) {
    const refusal = await runAdmin([...args, canaryLogin, ...save]).catch((error: unknown) => error) as ArtiumError
    expect(refusal).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('--origin') })
    expect(`${refusal.message} ${refusal.next}`).not.toContain('CANARY')
  }
  expect(seenRequests).toEqual([])
})
