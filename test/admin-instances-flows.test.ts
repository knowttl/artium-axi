import { once } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { adminCommand } from '../src/cli/admin/index.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { ArtiumError, errors } from '../src/shared/errors.js'
import { createTestCertificates } from './fake-service/certificates.js'
import { seedToolUser } from './fixtures/tokens.js'
import { previewThenSave } from './fixtures/admin-cli.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let requestCount: number

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 15).toString('base64') })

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
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-flows-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name IN ('awx-axi', 'az-axi', 'gh-axi');
  `)
  const store = createCredentialStore(db, key)
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  requestCount = 0
  server = createServer(async (req, res) => {
    requestCount++
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const response = await app.inject({
      method: req.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url: req.url!,
      headers: req.headers,
      payload: chunks.length ? Buffer.concat(chunks) : undefined,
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

test('awx-origin saves origin and two-step credential save completes without leaking token', async () => {
  const awxToken = 'CANARY-awx-controller-token-555'
  const tokenFile = join(directory, 'awx-token.txt')
  writeFileSync(tokenFile, `${awxToken}\n`, { mode: 0o600 })
  chmodSync(tokenFile, 0o600)

  const dry = await runAdmin(['instances', 'awx-origin', 'ctrl', '--origin', 'https://awx.example.test', '--dry-run'])
  expect(dry.stdout).toContain('status: dry-run')
  expect((db.prepare("SELECT COUNT(*) AS n FROM credentials WHERE tool = 'awx-axi'").get() as { n: number }).n).toBe(0)

  const saved = await previewThenSave(runAdmin, ['instances', 'awx-origin', 'ctrl', '--origin', 'https://awx.example.test'])
  expect(saved.stdout).toContain('status: saved')
  expect(saved.stdout).toContain('https://awx.example.test')

  const cred = await previewThenSave(runAdmin, ['instances', 'credential', 'awx-axi', 'ctrl', '--field', 'signIn=token', '--secret-file', `token=${tokenFile}`])
  expect(cred.stdout).toContain('status: saved')
  expect(cred.stdout).toContain('configured: true')
  expect(cred.stdout).not.toContain(awxToken)
  expect(cred.stderr).not.toContain(awxToken)
})

test('certificatePem secret file creates az-axi instance and derives thumbprintSha256 without echoing key', async () => {
  const certDir = join(directory, 'certs')
  mkdirSync(certDir)
  createTestCertificates(certDir, ['localhost'])
  const keyPem = readFileSync(join(certDir, 'server.key'), 'utf8')
  const certPem = readFileSync(join(certDir, 'server.crt'), 'utf8')
  const combinedPath = join(directory, 'combined.pem')
  writeFileSync(combinedPath, `${certPem}\n${keyPem}`, { mode: 0o600 })
  chmodSync(combinedPath, 0o600)

  const res = await previewThenSave(runAdmin, [
    'instances', 'create', 'az-axi', 'azure-prod',
    '--field', 'tenantId=00000000-0000-4000-8000-000000000001',
    '--field', 'clientId=00000000-0000-4000-8000-000000000002',
    '--field', 'auth=certificate',
    '--secret-file', `certificatePem=${combinedPath}`,
  ])
  expect(res.stdout).toContain('status: created')
  expect(res.stdout).toContain('thumbprintSha256:')
  expect(res.stdout).not.toContain('PRIVATE KEY')
  expect(res.stderr).not.toContain('PRIVATE KEY')
})

test('gh-connect --cancel --dry-run previews cancellation without sending a POST request', async () => {
  requestCount = 0
  const cancelId = '00000000-0000-4000-8000-000000000099'
  const res = await runAdmin(['instances', 'gh-connect', '--cancel', cancelId, '--dry-run'])
  expect(requestCount).toBe(0)
  expect(res.stdout).toContain('status: dry-run')
  expect(res.stdout).toContain('action: instances.gh-connect.cancel')
  expect(res.stdout).toContain(cancelId)
})

test.each([[['--cancel', '00000000-0000-4000-8000-000000000099']], [['--cancel=00000000-0000-4000-8000-000000000099']]])('gh-connect %j reaches the server without a fingerprint, and its dry run does not', async cancel => {
  const args = ['instances', 'gh-connect', ...cancel]
  await expect(runAdmin(args)).rejects.toMatchObject({ code: 'NOT_FOUND' })
  requestCount = 0
  expect((await runAdmin([...args, '--dry-run'])).stdout).toContain('action: instances.gh-connect.cancel')
  expect(requestCount).toBe(0)
})

test.each([
  ['--dry-run=true', ['tools', 'disable', 'gh-axi']],
  ['--browser-secret-intake=true', ['instances', 'create', 'gh-axi', 'gh-new']],
])('%s is refused offline, so a flag that takes no value cannot turn a dry run or an intake into a save', async (flag, args) => {
  requestCount = 0
  await expect(runAdmin([...args, flag, '--access-fingerprint', 'A'.repeat(43)])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(requestCount).toBe(0)
})

test('gh-connect supports --dry-run and --cancel and rejects unknown flags offline', async () => {
  const dry = await runAdmin(['instances', 'gh-connect', 'gh-prod', '--origin', 'https://github.com', '--dry-run'])
  expect(dry.stdout).toContain('status: dry-run')
  expect(dry.stdout).not.toContain('status: no-op')

  let cancelErr: unknown
  try {
    await runAdmin(['instances', 'gh-connect', '--cancel', '00000000-0000-4000-8000-000000000099'])
  } catch (err) { cancelErr = err }
  expect(cancelErr).toBeInstanceOf(ArtiumError)
  expect((cancelErr as ArtiumError).code).toBe('NOT_FOUND')

  for (const args of [
    ['instances', 'awx-origin', 'ctrl', '--bogus'],
    ['instances', 'gh-connect', 'gh-prod', '--bogus'],
  ]) {
    requestCount = 0
    let caught: unknown
    try { await runAdmin(args) } catch (err) { caught = err }
    expect(caught).toBeInstanceOf(ArtiumError)
    expect(errors[(caught as ArtiumError).code].exitCode).toBe(2)
    expect(requestCount).toBe(0)
  }
})
