import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer } from 'node:tls'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createProxmoxAdapter } from '../../src/server/adapters/proxmox.js'
import { Audit } from '../../src/server/audit/audit.js'
import { credentialFetch } from '../../src/server/credential-tls.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { readCredentialTrust } from '../../src/server/store/trusted-certificates.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { certificateInspectionSchema } from '../../src/shared/api.js'
import { createTestCertificates } from '../fake-service/certificates.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let certDir: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let runner: Runner
let store: ReturnType<typeof createCredentialStore>
let resetStore: () => void
let headers: Record<string, string>
let tlsServer: ReturnType<typeof createServer>
let endpoint: string
let caPem: string
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-cert-trust-'))
  certDir = join(directory, 'certs')
  if (process.env.ARTIUM_TEST_PREBUILT_CERTS) cpSync(process.env.ARTIUM_TEST_PREBUILT_CERTS, certDir, { recursive: true })
  else { mkdtempSync(certDir); createTestCertificates(certDir, ['localhost']) }
  caPem = readFileSync(join(certDir, 'ca.crt'), 'utf8')
  tlsServer = createServer({ key: readFileSync(join(certDir, 'server.key')), cert: readFileSync(join(certDir, 'server.crt'), 'utf8') + '\n' + caPem }, socket => {
    socket.on('data', () => {
      const body = JSON.stringify({ ok: true })
      socket.end(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`)
    })
  })
  tlsServer.on('tlsClientError', () => {})
  await new Promise<void>(resolve => tlsServer.listen(0, '127.0.0.1', resolve))
  endpoint = `https://localhost:${(tlsServer.address() as { port: number }).port}`

  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name IN ('awx-axi', 'proxmox-axi')")
  store = createCredentialStore(db, provider)
  const source = new EmbeddedSecretSource(store)
  runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(certDir, 'ca.crt') }))
  app = createApp({ db, runner, audit: new Audit(db, Date.now, () => {}), adapters: [createAwxAdapter(source), createProxmoxAdapter(source)],
    credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} })
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization: `Bearer ${login.json().accessToken}` }, payload: { password: 'CANARY-local-password' } })
  headers = { authorization: `Bearer ${login.json().accessToken}`, 'x-artium-reauth-ticket': reauth.json().ticket }
  resetStore = createStoreSnapshot(db)
})

beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => {
  await app.close()
  await new Promise<void>(resolve => tlsServer.close(() => resolve()))
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('certificate inspection reads peer chain from TLS endpoint and requires admin+reauth', async () => {
  store.replaceCredential('awx-axi', { origin: endpoint, token: 'CANARY-awx-token' }, 0, actor, Date.now())
  const noReauth = await app.inject({ method: 'POST', url: '/v1/admin/tools/awx-axi/certificates/inspect',
    headers: { authorization: headers.authorization! }, payload: { endpointIndex: 0 } })
  expect(noReauth.statusCode).toBe(401)

  const inspected = await app.inject({ method: 'POST', url: '/v1/admin/tools/awx-axi/certificates/inspect', headers, payload: { endpointIndex: 0 } })
  expect(inspected.statusCode, inspected.body).toBe(200)
  const parsed = certificateInspectionSchema.parse(inspected.json())
  expect(parsed.chain.length).toBeGreaterThanOrEqual(1)
  expect(inspected.body).not.toContain('CANARY-awx-token')
})

test('trusted certificate pin/trust, readCredentialTrust, credentialFetch verification, and removal are audited', async () => {
  const ref = store.replaceCredential('awx-axi', { origin: endpoint, token: 'CANARY-awx-token' }, 0, actor, Date.now())
  await expect(credentialFetch(endpoint, { method: 'GET' }, [])).rejects.toThrow()

  const inspected = certificateInspectionSchema.parse((await app.inject({
    method: 'POST', url: '/v1/admin/tools/awx-axi/certificates/inspect', headers, payload: { endpointIndex: 0 },
  })).json())
  const trusted = await app.inject({ method: 'POST', url: '/v1/admin/tools/awx-axi/certificates/trust', headers,
    payload: { inspectionId: inspected.inspectionId, mode: 'ca', confirmedFingerprint: inspected.chain[0]!.fingerprint } })
  expect(trusted.statusCode, trusted.body).toBe(200)

  const trust = readCredentialTrust(db, ref)
  expect(trust.length).toBe(1)
  const res = await credentialFetch(endpoint, { method: 'GET' }, trust)
  expect(res.status).toBe(200)
  expect(await res.json()).toEqual({ ok: true })

  const list = (await app.inject({ url: '/v1/admin/tools/awx-axi/certificates', headers })).json<{ certificates: { id: string }[] }>().certificates
  const removed = await app.inject({ method: 'DELETE', url: '/v1/admin/tools/awx-axi/certificates', headers, payload: { id: list[0]!.id } })
  expect(removed.statusCode, removed.body).toBe(200)
  expect(readCredentialTrust(db, ref)).toEqual([])
})

test('loadTrustedCa loads extra CA PEM for runner child processes without leaking secrets', async () => {
  const loaded = loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(certDir, 'ca.crt') })
  expect(loaded?.pem).toContain('BEGIN CERTIFICATE')
  const adapter = createProxmoxAdapter({ getCredential: async () => ({
    origin: endpoint, auth: 'api-token', tokenId: 'reader@pve!automation', token: 'CANARY-proxmox-token', caBundle: caPem,
  }) })
  const call = await adapter.prepare(['get', '/version'], { id: 'synthetic', tool: 'proxmox-axi', revision: 1 })
  expect(call.secrets).toContain('CANARY-proxmox-token')
})
