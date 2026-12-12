import { once } from 'node:events'
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { adminCommand } from '../src/cli/admin/index.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore, sessionPath } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let requestCount = 0

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 23).toString('base64') })
const sampleHostKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

beforeEach(async () => {
  requestCount = 0
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-ssh-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';")
  const store = createCredentialStore(db, key)
  const sshHosts = new SshHosts(db, key)
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    sshHosts,
    sshExecution: { provider: key, writeLog: join(directory, 'ssh-writes.log') },
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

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
  const ticket = issueRecentAuthTicket(db, login.accessToken)
  adminEnv = {
    XDG_CONFIG_HOME: join(directory, 'cfg'),
    ARTIUM_AXI_URL: url,
    ARTIUM_AXI_TEST_HTTP: '1',
  }
  const sessions = new SessionStore(url, sessionPath(process.platform, adminEnv))
  const stored = sessions.write(login)
  writeReauthTicket(
    { ticket: ticket.ticket, expiresAt: ticket.expiresAt, serverUrl: url, loginGeneration: stored.loginGeneration },
    adminEnv,
  )
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((res, rej) => server.close(err => err ? rej(err) : res()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

async function runAdmin(args: string[]): Promise<{ stdout: string, stderr: string }> {
  let stdout = ''
  let stderr = ''
  await adminCommand(args, (stream, text) => {
    if (stream === 'stdout') stdout += text
    else stderr += text
  }, undefined, adminEnv)
  return { stdout, stderr }
}

test('admin ssh hosts, credentials --secret-file, bindings, grants, audit list/export, and deletes work end to end with zero canary leaks', async () => {
  const canaryKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY-SSH-PRIVATE-KEY-888999\n-----END OPENSSH PRIVATE KEY-----'
  const canaryPass = 'CANARY-SSH-PASSPHRASE-777666'
  const keyFile = join(directory, 'ssh-key.pem')
  const passFile = join(directory, 'ssh-pass.txt')
  writeFileSync(keyFile, `${canaryKey}\n`, { mode: 0o600 })
  chmodSync(keyFile, 0o600)
  writeFileSync(passFile, `${canaryPass}\n`, { mode: 0o600 })
  chmodSync(passFile, 0o600)

  const insertUser = db.prepare("INSERT INTO users (id, username, display_name, source, password_hash, administrator, must_change, updated_at, updated_by) VALUES (?, ?, ?, 'sso', NULL, 0, 0, 1000, 'synthetic-development-user')")
  for (let i = 0; i < 101; i++) insertUser.run(`00000000-0000-4000-8000-${String(i + 1000).padStart(12, '0')}`, `aaa-user-${String(i).padStart(3, '0')}`, 'Synthetic User')
  const targetId = 'ffffffff-ffff-4fff-8fff-ffffffffffff'
  insertUser.run(targetId, 'zzz-target', 'Target User')

  const captured: string[] = []
  const run = async (args: string[]) => {
    const out = await runAdmin(args)
    captured.push(out.stdout, out.stderr)
    return out
  }

  const dryHost = await run([
    'ssh', 'hosts', 'save', 'bastion',
    '--address', '10.0.0.10',
    '--host-key', sampleHostKey,
    '--allowed-address', '10.0.0.10',
    '--verification', 'Verified out of band via console',
    '--dry-run',
  ])
  expect(dryHost.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT COUNT(*) AS n FROM ssh_hosts').get() as { n: number }).n).toBe(0)

  const savedHost = await run([
    'ssh', 'hosts', 'save', 'bastion',
    '--address', '10.0.0.10',
    '--host-key', sampleHostKey,
    '--allowed-address', '10.0.0.10',
    '--verification', 'Verified out of band via console',
  ])
  expect(savedHost.stdout).toContain('status: created')

  const noopHost = await run(['ssh', 'hosts', 'save', 'bastion', '--address', '10.0.0.10'])
  expect(noopHost.stdout).toContain('status: no-op')

  const dryCred = await run([
    'ssh', 'credentials', 'save', 'ops-key',
    '--secret-file', `privateKey=${keyFile}`,
    '--secret-file', `passphrase=${passFile}`,
    '--dry-run',
  ])
  expect(dryCred.stdout).toContain('status: dry-run')
  expect(dryCred.stdout).toContain('[provided]')
  expect(dryCred.stdout).not.toContain(canaryKey)
  expect(dryCred.stdout).not.toContain(canaryPass)

  const savedCred = await run([
    'ssh', 'credentials', 'save', 'ops-key',
    '--secret-file', `privateKey=${keyFile}`,
    '--secret-file', `passphrase=${passFile}`,
  ])
  expect(savedCred.stdout).toContain('status: created')

  const listedCreds = await run(['ssh', 'credentials', 'list', '--json'])
  expect(JSON.parse(listedCreds.stdout).credentials).toHaveLength(1)

  const dryBinding = await run(['ssh', 'bindings', 'save', '--host', 'bastion', '--username', 'ops', '--credential', 'ops-key', '--dry-run'])
  expect(dryBinding.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT COUNT(*) AS n FROM ssh_bindings').get() as { n: number }).n).toBe(0)

  const savedBinding = await run(['ssh', 'bindings', 'save', '--host', 'bastion', '--username', 'ops', '--credential', 'ops-key'])
  expect(savedBinding.stdout).toContain('status: saved')

  await expect(runAdmin([
    'ssh', 'bindings', 'save', '--host', 'bastion', '--username', 'ops2', '--credential', 'ops-key', '--expected-revision', '1',
  ])).rejects.toMatchObject({ code: 'REVISION_CONFLICT' })

  const dryGrant = await run(['ssh', 'grants', 'save', '--host', 'bastion', '--user', 'synthetic-user', '--shell', '--dry-run'])
  expect(dryGrant.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT COUNT(*) AS n FROM ssh_grants').get() as { n: number }).n).toBe(0)

  const savedGrant = await run(['ssh', 'grants', 'save', '--host', 'bastion', '--user', targetId, '--shell', '--json'])
  expect(JSON.parse(savedGrant.stdout)).toMatchObject({ status: 'saved', user: targetId })

  const auditList = await run(['ssh', 'audit', 'list', '--json'])
  expect(JSON.parse(auditList.stdout).executions).toEqual([])

  const exportFile = join(directory, 'ssh-audit.json')
  const exported = await run(['ssh', 'audit', 'export', '--output', exportFile, '--json'])
  expect(JSON.parse(exported.stdout).status).toBe('exported')
  expect(statSync(exportFile).mode & 0o777).toBe(0o600)
  expect(JSON.parse(readFileSync(exportFile, 'utf8')).executions).toEqual([])

  await expect(runAdmin(['ssh', 'audit', 'export', '--output', exportFile])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  const linkPath = join(directory, 'ssh-audit-link.json')
  symlinkSync(exportFile, linkPath)
  await expect(runAdmin(['ssh', 'audit', 'export', '--output', linkPath])).rejects.toMatchObject({ code: 'INVALID_INPUT' })

  await expect(runAdmin(['ssh', 'credentials', 'delete', 'ops-key'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  const delCred = await run(['ssh', 'credentials', 'delete', 'ops-key', '--confirm', 'ops-key'])
  expect(delCred.stdout).toContain('status: deleted')

  await expect(runAdmin(['ssh', 'hosts', 'delete', 'bastion'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  const delHost = await run(['ssh', 'hosts', 'delete', 'bastion', '--confirm', 'bastion'])
  expect(delHost.stdout).toContain('status: deleted')

  const auditRows = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  for (const canary of [canaryKey, canaryPass]) {
    expect(captured.join('\n')).not.toContain(canary)
    expect(auditRows).not.toContain(canary)
  }
})

test('unknown ssh flags fail offline with exit 2', async () => {
  requestCount = 0
  await expect(runAdmin(['ssh', 'hosts', 'list', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['ssh', 'credentials', 'list', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['ssh', 'bindings', 'save', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['ssh', 'grants', 'save', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['ssh', 'audit', 'list', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(requestCount).toBe(0)
})
