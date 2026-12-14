import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { createServer as createTlsServer } from 'node:tls'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { adminCommand } from '../src/cli/admin/index.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { createAwxAdapter } from '../src/server/adapters/awx.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { ArtiumError, errors } from '../src/shared/errors.js'
import { createTestCertificates } from './fake-service/certificates.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let tlsServer: ReturnType<typeof createTlsServer>
let url: string
let tlsEndpoint: string
let adminEnv: NodeJS.ProcessEnv
let requestCount: number

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 16).toString('base64') })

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
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-certs-'))
  const certDir = join(directory, 'certs')
  mkdirSync(certDir)
  createTestCertificates(certDir, ['localhost'])
  const caPem = readFileSync(join(certDir, 'ca.crt'), 'utf8')
  tlsServer = createTlsServer({
    key: readFileSync(join(certDir, 'server.key')),
    cert: readFileSync(join(certDir, 'server.crt'), 'utf8') + '\n' + caPem,
  }, socket => {
    socket.on('data', () => {
      const body = JSON.stringify({ ok: true })
      socket.end(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`)
    })
  })
  tlsServer.on('tlsClientError', () => {})
  await new Promise<void>(resolve => tlsServer.listen(0, '127.0.0.1', resolve))
  tlsEndpoint = `https://localhost:${(tlsServer.address() as AddressInfo).port}`

  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user'; UPDATE tools SET enabled = 1 WHERE name = 'awx-axi';")
  const store = createCredentialStore(db, key)
  store.createInstance('awx-axi', { name: 'ctrl', description: '' }, { origin: tlsEndpoint, token: 'CANARY-awx-cert-token' }, 'synthetic-development-user', Date.now())
  const source = new EmbeddedSecretSource(store)
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [createAwxAdapter(source)],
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
  if (tlsServer.listening) await new Promise<void>(resolve => tlsServer.close(() => resolve()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('certs inspect, wrong fingerprint rejection, trust --mode ca, list, and remove work with audit parity', async () => {
  const emptyList = await runAdmin(['certs', 'list', 'awx-axi', 'ctrl'])
  expect(emptyList.stdout).toContain('0 trusted certificates found')

  const inspectJson = await runAdmin(['certs', 'inspect', 'awx-axi', 'ctrl', '--json'])
  const inspected = JSON.parse(inspectJson.stdout)
  expect(inspected.inspectionId).toBeTruthy()
  const fingerprint = inspected.chain[0].fingerprint as string

  let wrongFpErr: unknown
  try {
    await runAdmin(['certs', 'trust', 'awx-axi', 'ctrl', '--inspection', inspected.inspectionId, '--fingerprint', '00'.repeat(32), '--mode', 'ca'])
  } catch (err) { wrongFpErr = err }
  expect(wrongFpErr).toBeInstanceOf(ArtiumError)
  expect((wrongFpErr as ArtiumError).code).toBe('INVALID_INPUT')
  expect((db.prepare('SELECT COUNT(*) AS n FROM trusted_certificates').get() as { n: number }).n).toBe(0)

  const trustDry = await runAdmin(['certs', 'trust', 'awx-axi', 'ctrl', '--inspection', inspected.inspectionId, '--fingerprint', fingerprint, '--mode', 'ca', '--dry-run'])
  expect(trustDry.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT COUNT(*) AS n FROM trusted_certificates').get() as { n: number }).n).toBe(0)

  const trusted = await runAdmin(['certs', 'trust', 'awx-axi', 'ctrl', '--inspection', inspected.inspectionId, '--fingerprint', fingerprint, '--mode', 'ca'])
  expect(trusted.stdout).toContain('status: trusted')

  const trustAudit = db.prepare("SELECT user_id, action, tool, instance FROM audit WHERE event = 'admin-change' AND action = 'trust-certificate'").get() as { user_id: string, action: string, tool: string, instance: string } | undefined
  expect(trustAudit).toEqual({ user_id: 'synthetic-development-user', action: 'trust-certificate', tool: 'awx-axi', instance: 'ctrl' })

  const listAfter = await runAdmin(['certs', 'list', 'awx-axi', 'ctrl', '--json'])
  const certs = JSON.parse(listAfter.stdout).certificates as { id: string, mode: string }[]
  expect(certs).toHaveLength(1)
  expect(certs[0]!.mode).toBe('ca')

  const removeDry = await runAdmin(['certs', 'remove', 'awx-axi', 'ctrl', certs[0]!.id, '--dry-run'])
  expect(removeDry.stdout).toContain('status: dry-run')

  const removed = await runAdmin(['certs', 'remove', 'awx-axi', 'ctrl', certs[0]!.id])
  expect(removed.stdout).toContain('status: removed')
  expect((db.prepare('SELECT COUNT(*) AS n FROM trusted_certificates').get() as { n: number }).n).toBe(0)
})

test('certs subcommands reject unknown flags offline with exit code 2 and zero HTTP calls', async () => {
  const cases = [
    ['certs', 'list', 'awx-axi', '--bogus'],
    ['certs', 'inspect', 'awx-axi', '--bogus'],
    ['certs', 'trust', 'awx-axi', '--bogus'],
    ['certs', 'use-name', 'awx-axi', '--bogus'],
    ['certs', 'remove', 'awx-axi', 'cert-1', '--bogus'],
  ]
  for (const args of cases) {
    requestCount = 0
    let caught: unknown
    try { await runAdmin(args) } catch (err) { caught = err }
    expect(caught, args.join(' ')).toBeInstanceOf(ArtiumError)
    expect(errors[(caught as ArtiumError).code].exitCode, args.join(' ')).toBe(2)
    expect(requestCount, args.join(' ')).toBe(0)
  }
})
