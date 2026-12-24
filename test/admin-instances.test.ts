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
  const falcon = createFalconAdapter(new EmbeddedSecretSource(store))
  const falconPrepare = falcon.prepare.bind(falcon)
  falcon.prepare = async (args, ref, input) => {
    const call = await falconPrepare(args, ref, input)
    return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, 'print', 'healthy'], limits: { timeoutMs: 5_000 } }
  }
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [falcon],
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
  expect(del.next).toBe(`artium-axi admin instances delete falcon-axi prod --json --confirm prod --access-fingerprint ${del.accessFingerprint}`)
  expect(count()).toBe(1)
  expect(JSON.parse((await runAdmin(del.next.split(' ').slice(2))).stdout)).toMatchObject({ status: 'deleted' })
  expect(count()).toBe(0)
})
