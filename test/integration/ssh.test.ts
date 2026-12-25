import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createSshAdapter } from '../../src/server/adapters/ssh.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let hosts: SshHosts
let resetStore: () => void
let headers: Record<string, string>
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 6).toString('base64') })
const input = { host: 'synthetic-host', command: 'id', confirm: true }

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-ssh-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'ssh-axi'")
  const store = createCredentialStore(db, provider)
  hosts = new SshHosts(db, provider)
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
    credentialStore: store, sshHosts: hosts, sshExecution: { provider, writeLog: join(directory, 'writes.log'),
      executable: join(process.cwd(), 'tools/node_modules/@knowttl/ssh-axi/dist/hosted.js') },
    resolver: new SharedIdentityResolver(store, db), adapters: [createSshAdapter(hosts, join(directory, 'writes.log'))], environment: {} })
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization: `Bearer ${login.json().accessToken}` }, payload: { password: 'CANARY-local-password' } })
  headers = { authorization: `Bearer ${login.json().accessToken}`, 'x-artium-reauth-ticket': reauth.json().ticket }
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

/** An admin SSH change through its preview, saved with the preview's fingerprint as the admin screens do. After a refused preview the save is sent too, must refuse for the same reason and is the answer. */
async function adminSave(route: string, payload: Record<string, unknown>, extra: Record<string, string> = {}) {
  const url = `/v1/admin/ssh/${route}`
  const preview = await app.inject({ method: 'POST', url: `${url}/preview/post`, headers: { ...headers, ...extra }, payload })
  const refused = preview.statusCode !== 200, saved = await app.inject({ method: 'POST', url, headers: { ...headers, ...extra }, payload: { ...payload, accessFingerprint: refused ? 'A'.repeat(43) : preview.json().fingerprint } })
  if (refused) expect(saved.json()).toMatchObject({ error: { code: preview.json().error.code } })
  return saved
}
const post = (route: string, payload: Record<string, unknown>, id = headers) => app.inject({ method: 'POST', url: `/v1/ssh/${route}`, headers: id, payload })

function provision(opts: { readOnly?: number, sudo?: number, userSudo?: number } = {}) {
  db.prepare(`INSERT INTO ssh_hosts (id,address,port,approved_host_keys,allowed_addresses,enabled,read_only)
    VALUES ('synthetic-host','127.0.0.1',22,'["ssh-ed25519 YWJj"]','["127.0.0.1"]',1,?)`).run(opts.readOnly ?? 0)
  hosts.replaceCredential('ordinary-key', { privateKey: 'CANARY-private-key', passphrase: 'CANARY-private-passphrase' }, 0, 'synthetic-development-user')
  db.prepare(`INSERT INTO ssh_bindings (host_id,username,credential_id,sudo) VALUES ('synthetic-host','ordinary','ordinary-key',?)`).run(opts.sudo ?? 0)
  db.prepare(`INSERT INTO role_ssh_hosts (role_id,host_id,sudo) VALUES ('synthetic-role','synthetic-host',?)`).run(opts.userSudo ?? 0)
}

function delegated(commands?: readonly string[], readOnly = false) {
  const adapter = createSshAdapter(hosts, join(directory, 'writes.log'))
  const tools = [{ tool: 'ssh-axi' as const, ...(commands ? { commands: [...commands] } : {}) }]
  const token = createDelegation(db, 'synthetic-development-user', { label: 'Synthetic', scope: { tools },
    readOnly, reusable: true, expiresAt: Date.now() + 600000 }, [adapter])
  return { authorization: `Bearer ${exchangeDelegation(db, token.token).accessToken}` }
}

test('SSH execution preparation succeeds without tool write switch and enforces read-only host & delegated scope', async () => {
  provision()
  const prepared = await post('prepare', input)
  expect(prepared.statusCode, prepared.body).toBe(200)
  expect(prepared.json().host).toBe('synthetic-host')
  expect(prepared.body).not.toContain('CANARY-private-key')

  // Delegated exec without apiWrites or read-only token is refused
  expect((await post('prepare', input, delegated(['exec', 'execution show', 'execution cancel']))).json().error.code).toBe('DELEGATED_SCOPE_DENIED')
  expect((await post('prepare', input, delegated(undefined, true))).json().error.code).toBe('DELEGATED_SCOPE_DENIED')

  // Read-only host refuses execution
  db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'synthetic-host'")
  expect([400, 403, 404]).toContain((await post('prepare', input)).statusCode)
})

test('SSH sudo requires both host binding sudo and the role giving sudo on the host', async () => {
  provision({ sudo: 0, userSudo: 0 })
  expect([403, 404]).toContain((await post('prepare', { ...input, sudo: true })).statusCode)

  db.exec("UPDATE ssh_bindings SET sudo = 1 WHERE host_id = 'synthetic-host'")
  expect([403, 404]).toContain((await post('prepare', { ...input, sudo: true })).statusCode)

  db.exec("UPDATE role_ssh_hosts SET sudo = 1 WHERE host_id = 'synthetic-host'")
  expect((await post('prepare', { ...input, sudo: true })).statusCode).toBe(200)
})

test('SSH admin host and credential CRUD hide secrets and check revisions', async () => {
  const savedCred = await app.inject({ method: 'POST', url: '/v1/admin/ssh/credential', headers,
    payload: { id: 'key-1', privateKey: 'CANARY-ssh-key', passphrase: 'CANARY-passphrase', expectedRevision: 0, confirm: true } })
  expect(savedCred.statusCode, savedCred.body).toBe(200)
  expect(savedCred.body).not.toContain('CANARY-ssh-key')
  expect(savedCred.body).not.toContain('CANARY-passphrase')

  const savedHost = await adminSave('hosts', { id: 'host-1', address: '127.0.0.1', port: 22, approvedHostKeys: ['ssh-ed25519 YWJj'], allowedAddresses: ['127.0.0.1'],
      independentVerification: 'Synthetic offline key verification', enabled: true, readOnly: true, commandSeconds: 600, outputBytes: 65536, idleMinutes: 60, expectedRevision: 0, confirm: true })
  expect(savedHost.statusCode, savedHost.body).toBe(200)

  const unconfirmed = await adminSave('host-delete', { id: 'host-1', expectedRevision: 1, confirm: true })
  expect(unconfirmed.statusCode).toBe(428)
  expect(unconfirmed.json().error.code).toBe('CONFIRMATION_REQUIRED')
  const confirmed = { 'x-artium-confirm-name': 'host-1' }
  const staleDelete = await adminSave('host-delete', { id: 'host-1', expectedRevision: 99, confirm: true }, confirmed)
  expect(staleDelete.statusCode).toBe(409)
  expect(staleDelete.json().error.code).toBe('REVISION_CONFLICT')
  const deleted = await adminSave('host-delete', { id: 'host-1', expectedRevision: 1, confirm: true }, confirmed)
  expect(deleted.statusCode).toBe(200)
})
