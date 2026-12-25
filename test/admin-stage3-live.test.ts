import { execFile, execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { reauthPath } from '../src/cli/reauth.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { ProviderCredentials } from '../src/server/store/provider-credentials.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { previewThenSave } from './fixtures/admin-cli.js'
import { seedToolUser } from './fixtures/tokens.js'

const execute = promisify(execFile)

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let bundle: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 27).toString('base64') })
const sampleHostKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-stage3-live-'))
  bundle = join(directory, 'artium-axi.mjs')
  execFileSync(process.execPath, [resolve('scripts/build-cli.mjs'), bundle], { stdio: 'inherit' })

  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1, break_glass = 1 WHERE id = 'synthetic-development-user';
    INSERT INTO roles (id, name, updated_at, updated_by) VALUES ('00000000-0000-4000-8000-000000000401', 'secops', 1000, 'synthetic-development-user');
    INSERT INTO users (id, username, display_name, source, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000402', 'sso-eve', 'SSO Eve', 'sso', NULL, 0, 0, 1000, 'synthetic-development-user');
  `)

  const store = createCredentialStore(db, key)
  const providerCredentials = new ProviderCredentials(db, key)
  const sshHosts = new SshHosts(db, key)
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    providerCredentials,
    sshHosts,
    sshExecution: { provider: key, writeLog: join(directory, 'ssh-writes.log') },
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  server = createServer(async (req, res) => {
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
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((res, rej) => server.close(err => err ? rej(err) : res()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

async function runCliSubprocess(args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number, stdout: string, stderr: string }> {
  try {
    const result = await execute(process.execPath, [bundle, ...args], { cwd: directory, env, timeout: 15_000 })
    return { code: 0, stdout: result.stdout, stderr: result.stderr }
  } catch (error) {
    const failed = error as { code?: number, stdout?: string, stderr?: string }
    return { code: typeof failed.code === 'number' ? failed.code : 1, stdout: failed.stdout ?? '', stderr: failed.stderr ?? '' }
  }
}

test('Stage 3 end-to-end live workflow passes with zero canary secret leaks in stdout, stderr, or SQLite audit', async () => {
  const adminPassword = 'CANARY-local-password'
  const oidcSecret = 'CANARY-stage3-oidc-secret-111222'
  const sshPrivateKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY-stage3-ssh-key-333444\n-----END OPENSSH PRIVATE KEY-----'

  const adminPwFile = join(directory, 'admin-pw.txt')
  const oidcSecretFile = join(directory, 'oidc-secret.txt')
  const sshKeyFile = join(directory, 'ssh-key.pem')
  for (const [path, value] of [[adminPwFile, adminPassword], [oidcSecretFile, oidcSecret], [sshKeyFile, sshPrivateKey]] as const) {
    writeFileSync(path, `${value}\n`, { mode: 0o600 })
    chmodSync(path, 0o600)
  }

  const captured: string[] = []
  const run = async (args: string[], env: NodeJS.ProcessEnv) => {
    const res = await runCliSubprocess(args, env)
    captured.push(res.stdout, res.stderr)
    return res
  }

  const adminEnv: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: directory,
    XDG_CONFIG_HOME: join(directory, 'cfg-admin'),
    ARTIUM_AXI_URL: url,
    ARTIUM_AXI_TEST_HTTP: '1',
  }

  expect((await run(['login', '--username', 'synthetic-user', '--password-file', adminPwFile], adminEnv)).code).toBe(0)
  expect((await run(['admin', 'reauth', '--password-file', adminPwFile], adminEnv)).code).toBe(0)
  const cachedTicket = JSON.parse(readFileSync(reauthPath(process.platform, adminEnv), 'utf8')).ticket as string

  const providerCreate = await run(['admin', 'sso', 'providers', 'create', '--name', 'Lab OIDC', '--kind', 'oidc', '--issuer', 'https://oidc.example.test', '--json'], adminEnv)
  expect(providerCreate.code).toBe(0)
  const providerId = JSON.parse(providerCreate.stdout).provider.id as string

  const providerCred = await run(['admin', 'sso', 'providers', 'credential', 'Lab OIDC', '--field', 'auth=secret', '--field', 'clientId=lab-client', '--secret-file', `clientSecret=${oidcSecretFile}`], adminEnv)
  expect(providerCred.code).toBe(0)

  const providerEnable = await run(['admin', 'sso', 'providers', 'enable', 'Lab OIDC'], adminEnv)
  expect(providerEnable.code).toBe(0)

  db.prepare('INSERT INTO identities (provider_id, issuer, subject, user_id, claim_values, claims_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(providerId, 'https://oidc.example.test', 'sub-eve', '00000000-0000-4000-8000-000000000402', '{"groups":["secops"]}', 1700000000000, 1700000000000)

  const ruleCreate = await previewThenSave(run, ['admin', 'sso', 'rules', 'create', '--provider', 'Lab OIDC', '--claim', 'groups', '--value', 'secops', '--role', 'secops', '--json'], adminEnv)
  expect(ruleCreate.code).toBe(0)
  const ruleId = JSON.parse(ruleCreate.stdout).rule.id as string

  const ruleMatches = await run(['admin', 'sso', 'rules', 'matches', ruleId, '--json'], adminEnv)
  expect(ruleMatches.code).toBe(0)
  expect(JSON.parse(ruleMatches.stdout).matches).toHaveLength(1)

  const inviteNoDest = await run(['admin', 'sso', 'invitations', 'create', '--provider', 'Lab OIDC', '--username', 'new-user', '--display-name', 'New User'], adminEnv)
  expect(inviteNoDest.code).toBe(2)

  const claimFile = join(directory, 'live-claim-url.txt')
  const inviteOk = await previewThenSave(run, ['admin', 'sso', 'invitations', 'create', '--provider', 'Lab OIDC', '--username', 'new-user', '--display-name', 'New User', '--role', 'secops', '--claim-url-file', claimFile], adminEnv)
  expect(inviteOk.code).toBe(0)
  expect(statSync(claimFile).mode & 0o777).toBe(0o600)
  const claimUrl = readFileSync(claimFile, 'utf8').trim()

  const tokenUpdate = await run(['admin', 'tokens', 'settings', '--enable-minting', '--max-lifetime-hours', '6', '--sso-window-days', '3'], adminEnv)
  expect(tokenUpdate.code).toBe(0)
  expect((await run(['admin', 'tokens', 'settings', '--json'], adminEnv)).code).toBe(0)

  expect((await previewThenSave(run, [
    'admin', 'ssh', 'hosts', 'save', 'app01',
    '--address', '10.0.1.5',
    '--host-key', sampleHostKey,
    '--allowed-address', '10.0.1.5',
    '--verification', 'Verified console fingerprint',
  ], adminEnv)).code).toBe(0)
  expect((await run(['admin', 'ssh', 'credentials', 'save', 'app-key', '--secret-file', `privateKey=${sshKeyFile}`], adminEnv)).code).toBe(0)
  expect((await previewThenSave(run, ['admin', 'ssh', 'bindings', 'save', '--host', 'app01', '--username', 'deploy', '--credential', 'app-key'], adminEnv)).code).toBe(0)
  const personGrant = await run(['admin', 'ssh', 'grants', 'save', '--host', 'app01', '--user', 'synthetic-user', '--shell'], adminEnv)
  expect(personGrant.code).toBe(2)
  expect(personGrant.stdout).toContain('Valid subcommands: hosts, credentials, bindings, audit.')

  const sshAuditExport = join(directory, 'live-ssh-audit.json')
  expect((await run(['admin', 'ssh', 'audit', 'list'], adminEnv)).code).toBe(0)
  expect((await run(['admin', 'ssh', 'audit', 'export', '--output', sshAuditExport], adminEnv)).code).toBe(0)
  expect(statSync(sshAuditExport).mode & 0o777).toBe(0o600)

  const auditList = await run(['admin', 'audit', 'list', '--limit', '20'], adminEnv)
  expect(auditList.code).toBe(0)
  const auditExport = join(directory, 'live-audit.jsonl')
  expect((await run(['admin', 'audit', 'export', '--format', 'jsonl', '--output', auditExport], adminEnv)).code).toBe(0)
  expect(statSync(auditExport).mode & 0o777).toBe(0o600)
  expect((await run(['admin', 'audit', 'export', '--format', 'jsonl', '--output', auditExport], adminEnv)).code).toBe(2)

  expect((await run(['admin', 'reauth', '--clear'], adminEnv)).code).toBe(0)

  const auditRows = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  const combined = captured.join('\n')
  for (const canary of [adminPassword, oidcSecret, sshPrivateKey, cachedTicket, claimUrl]) {
    expect(combined).not.toContain(canary)
    expect(auditRows).not.toContain(canary)
  }
})
