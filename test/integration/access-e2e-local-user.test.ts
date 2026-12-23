import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, expect, test, vi } from 'vitest'
import { createShodanAdapter } from '../../src/server/adapters/shodan.js'
import { createSshAdapter } from '../../src/server/adapters/ssh.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { toolPaths } from '../../src/server/config.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import type { RoleAccess } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { runInProcessCli } from '../fixtures/in-process-cli.js'
import { seedToolUser } from '../fixtures/tokens.js'

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) =>
    original.spawn(command, args[0]?.endsWith('/shodan-stream-worker.js') ? [fileURLToPath(new URL('../fake-service/shodan-stream-worker.mjs', import.meta.url))] : args, options) }
})

// The local-user acceptance case of proposal sections 2.3, 6.3 and 7.5 for the parts the browser fixture cannot host: SSH commands and an open session.
// An administrator creates a local user, a role and its access through the admin routes with their preview twins.
// The user signs in through the real CLI with the temporary password, replaces it, and makes each call through the CLI or the session API with their own token.
// Only the remote side is replaced: the SSH tool process returns a synthetic result, and the Shodan stream worker is the synthetic fixture worker.
// Expected answers come from the proposal: section 2.1 (SSH host at Read/write, the sudo tick), 7.5 (re-check every second), 2.2 (Check a call runs nothing and gives the same answer).

const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const adminPassword = 'CANARY-local-password'
let directory: string, db: Database.Database, app: ReturnType<typeof createApp>, base: string, admin: Record<string, string>, shodanInstance: string
const sshExecutable = join(process.cwd(), 'tools/node_modules/@knowttl/ssh-axi/dist/hosted.js'), previousShodan = toolPaths['shodan-axi']

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-e2e-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; DELETE FROM user_roles; UPDATE tools SET enabled = 1 WHERE name IN ('ssh-axi', 'shodan-axi')")
  const store = createCredentialStore(db, provider), hosts = new SshHosts(db, provider)
  db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('bastion-01', '192.0.2.10', 22, '["ssh-ed25519 YWJj"]', '["192.0.2.10"]', 1, 0)`)
  hosts.replaceCredential('ordinary-key', { privateKey: 'CANARY-ordinary-key', passphrase: 'CANARY-ordinary-passphrase' }, 0, 'synthetic-development-user')
  hosts.replaceCredential('sudo-key', { privateKey: 'CANARY-sudo-key', passphrase: 'CANARY-sudo-passphrase' }, 0, 'synthetic-development-user')
  db.exec(`INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('bastion-01', 'synthetic-ordinary', 'ordinary-key', 0), ('bastion-01', 'synthetic-root', 'sudo-key', 1)`)
  db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('sudo-only-01', '192.0.2.11', 22, '["ssh-ed25519 YWJj"]', '["192.0.2.11"]', 1, 0);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('sudo-only-01', 'synthetic-root', 'sudo-key', 1)`)
  store.replaceCredential('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, 0, 'synthetic-development-user', Date.now())
  shodanInstance = (db.prepare("SELECT id FROM credentials WHERE tool = 'shodan-axi'").get() as { id: string }).id
  db.prepare("UPDATE credentials SET read_only = 0 WHERE id = ?").run(shodanInstance)
  const sessions = { grants: {}, perUser: 1, perCredential: 1, total: 1, sessionEvents: 10, totalEvents: 10, sessionBytes: 4096, totalBytes: 4096, retentionSeconds: 60, leaseSeconds: 30 }
  db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'shodan-axi'").run(JSON.stringify({ sessions, allowedOperations: { streams: ['OP-046'] } }))
  db.prepare("UPDATE access_settings SET access_model = 'trial'").run()
  Object.assign(toolPaths, { 'shodan-axi': join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi/bin/shodan-axi.js') })
  const runner = await Runner.create(join(directory, 'calls'))
  app = createApp({ db, audit: new Audit(db), runner, credentialStore: store, sshHosts: hosts,
    sshExecution: { provider, writeLog: join(directory, 'ssh-writes.log'), executable: sshExecutable },
    resolver: new SharedIdentityResolver(store, db), adapters: [createSshAdapter(hosts, join(directory, 'ssh-writes.log'), sshExecutable), createShodanAdapter(new EmbeddedSecretSource(store))], environment: {} })
  base = await app.listen({ host: '127.0.0.1', port: 0 })
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: adminPassword } })
  const authorization = `Bearer ${login.json().accessToken as string}`
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password: adminPassword } })
  admin = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
})
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); Object.assign(toolPaths, { 'shodan-axi': previousShodan }); rmSync(directory, { recursive: true, force: true }) })

type Method = 'POST' | 'PUT' | 'PATCH'
const call = (method: Method | 'GET', url: string, payload?: unknown, headers = admin) => app.inject({ method, url, headers, payload: payload as Record<string, unknown> | undefined })
/** An administrator's change through its preview twin, saved with the preview's fingerprint as the admin screens do. */
async function adminChange(method: Method, url: string, payload: Record<string, unknown>) {
  const preview = await call('POST', `${url}/preview/${method.toLowerCase()}`, payload)
  expect(preview.statusCode, preview.body).toBe(200)
  const saved = await call(method, url, { ...payload, accessFingerprint: preview.json().fingerprint })
  expect(saved.statusCode, saved.body).toBeLessThan(300)
  return saved.json()
}
const revision = (table: 'roles' | 'users', id: string) => (db.prepare(`SELECT revision FROM ${table} WHERE id = ?`).get(id) as { revision: number }).revision

let people = 0
/** An administrator creates a local user and a role with `access`, and gives the user the role. The user then signs in through the CLI and replaces the temporary password. */
async function localUserWithRole(access: RoleAccess) {
  const n = people++, username = `local-user-${n}`, home = join(directory, `home-${n}`)
  const person = await adminChange('POST', '/v1/admin/users', { username, displayName: `Local User ${n}`, temporaryPassword: 'CANARY-temporary-password', administrator: false, roleIds: [] })
  const role = (await call('POST', '/v1/admin/roles', { name: `Local role ${n}` })).json() as { id: string }
  await adminChange('PUT', `/v1/admin/roles/${role.id}/access`, { access, expectedRevision: revision('roles', role.id) })
  await adminChange('PUT', `/v1/admin/users/${person.id}/role`, { roleId: role.id, expectedRevision: revision('users', person.id) })
  mkdirSync(home, { mode: 0o700 })
  const env = { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, 'cfg'), ARTIUM_AXI_URL: base, ARTIUM_AXI_TEST_HTTP: '1' }
  const secret = (name: string, value: string) => { const file = join(home, name); writeFileSync(file, value, { mode: 0o600 }); return file }
  const cli = (args: string[]) => runInProcessCli(args, { env })
  const first = await cli(['login', '--username', username, '--password-file', secret('temporary', 'CANARY-temporary-password')])
  expect(first.stdout).toContain('PASSWORD_CHANGE_REQUIRED')
  const changed = await cli(['passwd', '--password-file', secret('new', 'CANARY-replaced-password')])
  expect(changed.code, changed.stdout + changed.stderr).toBe(0)
  const login = await cli(['login', '--username', username, '--password-file', secret('new', 'CANARY-replaced-password')])
  expect(login.code, login.stdout + login.stderr).toBe(0)
  return { userId: person.id as string, roleId: role.id, cli, password: 'CANARY-replaced-password', username }
}
const counts = () => db.prepare("SELECT (SELECT COUNT(*) FROM ssh_executions) AS executions, (SELECT COUNT(*) FROM audit WHERE event = 'run-start') AS runs").get()
const check = async (userId: string, kind: string, target = 'bastion-01', tool = 'ssh-axi') => {
  const r = await call('POST', '/v1/admin/access-check', { userId, tool, target, call: { kind } })
  expect(r.statusCode, r.body).toBe(200)
  return r.json().result as { answer: string, decidedBy?: string, reason?: { code: string } }
}

/** Replaces the remote side of an SSH command only. It records the account and remote command the server chose after authorizing the call. */
function syntheticSshRemote() {
  const ran: { account: string, command: string }[] = []
  const original = Runner.prototype.run
  vi.spyOn(Runner.prototype, 'run').mockImplementation(async function (this: Runner, ...args: Parameters<Runner['run']>) {
    if (args[2][0] !== sshExecutable) return original.apply(this, args)
    const ipc = (args[5] as { trustedIpc: { hosts: { username: string }[], execution: { command: string } } }).trustedIpc
    ran.push({ account: ipc.hosts[0]!.username, command: ipc.execution.command })
    const stream = { text: 'synthetic output\n', receivedBytes: 17, retainedBytes: 17, truncated: false, encodingLoss: false, withheld: false, unit: 'bytes' }
    return { stdout: JSON.stringify({ address: '192.0.2.10', outcome: 'completed', remoteExit: 0, remoteSignal: null, termination: 'remote-exit', stdout: stream, stderr: { ...stream, text: '', receivedBytes: 0, retainedBytes: 0 }, durationMs: 1 }),
      stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
  })
  return ran
}

/** The user's own bearer session, from the password they set through the CLI. */
async function signedIn(user: { username: string, password: string }) {
  const session = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: user.username, password: user.password } })
  expect(session.statusCode, session.body).toBe(200)
  return { authorization: `Bearer ${session.json().accessToken as string}` }
}
/**
 * An SSH command through the routes `artium-axi ssh-axi exec` calls: prepare, submit, then show until it finishes.
 * The CLI itself refuses to keep its recovery receipt inside the egress-isolation namespace, where root-owned folders show as an unmapped owner, so the test makes the same calls.
 */
async function sshExec(headers: Record<string, string>, sudo: boolean, host = 'bastion-01') {
  const input = { host, command: 'id', confirm: true, sudo }
  const prepared = await call('POST', '/v1/ssh/prepare', input, headers)
  if (prepared.statusCode !== 200) return prepared.json() as { error: { code: string, message: string } }
  let result = (await call('POST', '/v1/ssh/submit', { requestKey: prepared.json().requestKey, input }, headers)).json()
  for (let i = 0; i < 200 && result.outcome === 'running'; i++) { await new Promise(resolve => setTimeout(resolve, 25)); result = (await call('POST', '/v1/ssh/show', { id: result.id }, headers)).json() }
  return result as { outcome: string, remoteExit: number | null, account: string }
}

test('SSH: a host at Read/write without sudo runs an ordinary command and refuses sudo, and Check a call answers the same without running anything', async () => {
  const ran = syntheticSshRemote()
  const user = await localUserWithRole({ tools: {}, sshHosts: { 'bastion-01': { sudo: false } } }), headers = await signedIn(user)
  expect(await sshExec(headers, false)).toMatchObject({ outcome: 'completed', remoteExit: 0, account: 'synthetic-ordinary' })
  expect(ran).toEqual([{ account: 'synthetic-ordinary', command: 'id' }])

  // Without the sudo tick the host has no sudo account for this person, so the call is refused as not found, which hides the account.
  const refused = await sshExec(headers, true) as { error?: { code: string } }
  expect(refused.error?.code).toBe('NOT_FOUND')
  expect(ran).toHaveLength(1)

  const before = counts()
  expect(await check(user.userId, 'command')).toMatchObject({ answer: 'allowed' })
  expect(await check(user.userId, 'sudo-command')).toMatchObject({ answer: 'denied', reason: { code: 'NOT_FOUND', message: 'Your role gives this host without sudo.', next: 'Ask an administrator for sudo on this host through your role.' } })
  expect(counts()).toEqual(before)
  expect(ran).toHaveLength(1)
}, 60_000)

test('SSH: with the sudo tick on the host, a command with sudo runs as the host\'s sudo account, and Check a call says so', async () => {
  const ran = syntheticSshRemote()
  const user = await localUserWithRole({ tools: {}, sshHosts: { 'bastion-01': { sudo: true } } }), headers = await signedIn(user)
  expect(await sshExec(headers, true)).toMatchObject({ outcome: 'completed', remoteExit: 0, account: 'synthetic-root' })
  expect(ran).toEqual([{ account: 'synthetic-root', command: "sudo -n -- /bin/sh -c 'id'" }])
  const before = counts()
  expect(await check(user.userId, 'sudo-command')).toMatchObject({ answer: 'allowed' })
  expect(counts()).toEqual(before)
}, 60_000)

test('an open stream session stops within the re-check interval after the role loses the instance', async () => {
  const user = await localUserWithRole({ tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: { [shodanInstance]: 'read' } } }, sshHosts: {} })
  const headers = await signedIn(user), prefix = '/v1/tools/shodan-axi/sessions'
  const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 30000, idleTimeout: 30000 }, limits: {}, acceptUnknownCost: true }
  const preview = await call('POST', `${prefix}/preview`, input, headers)
  const started = await call('POST', `${prefix}/start`, { ...input, confirm: preview.json().confirm }, headers)
  expect(started.statusCode, started.body).toBe(200)
  const id = started.json().id as string, show = async () => (await call('GET', `${prefix}/${id}`, undefined, headers)).json() as { state?: string, error?: { code: string } }
  for (let i = 0; i < 100 && (await show()).state !== 'running'; i++) await new Promise(resolve => setTimeout(resolve, 50))
  expect(await show()).toMatchObject({ state: 'running' })

  await adminChange('PUT', `/v1/admin/roles/${user.roleId}/access`, { access: { tools: {}, sshHosts: {} }, expectedRevision: revision('roles', user.roleId) })
  const removed = performance.now()
  let answer = await show()
  while (!answer.error && performance.now() - removed < 5000) { await new Promise(resolve => setTimeout(resolve, 50)); answer = await show() }
  expect(answer.error?.code).toBe('TOOL_NOT_GRANTED')
  // The re-check runs every second; allow one more second for the stop to be recorded under load.
  expect(performance.now() - removed).toBeLessThan(2000 + 1000)
  expect(await check(user.userId, 'read', shodanInstance, 'shodan-axi')).toMatchObject({ answer: 'denied' })
}, 60_000)

test('SSH: a host with only a sudo account runs a command with sudo, a lock refuses it, and Check a call and the Account page say the same in the trial and while paused', async () => {
  const ran = syntheticSshRemote()
  const user = await localUserWithRole({ tools: {}, sshHosts: { 'sudo-only-01': { sudo: true } } }), headers = await signedIn(user)
  const page = { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, user.userId, 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
  const accountRow = async () => { const body = (await app.inject({ url: '/account', headers: page })).body; return body.includes('sudo-only-01') ? /Only with sudo/.test(body) ? 'only with sudo' : /Host locked for everyone/.test(body) ? 'locked' : 'other' : 'absent' }
  const sudoOnly = async () => ({ real: await sshExec(headers, true, 'sudo-only-01') as { outcome?: string; account?: string; error?: { code: string; message: string } }, check: await check(user.userId, 'sudo-command', 'sudo-only-01') as { answer: string; reason?: { code: string; message: string } }, account: await accountRow() })
  const allowed = { real: { outcome: 'completed', account: 'synthetic-root' }, check: { answer: 'allowed' }, account: 'only with sudo' }
  const locked = { real: { error: { code: 'FLAG_BLOCKED', message: 'This host is locked read only, so commands cannot run on it.' } }, check: { answer: 'denied', reason: { code: 'FLAG_BLOCKED', message: 'This host is locked read only, so commands cannot run on it.' } }, account: 'locked' }

  expect(await sudoOnly()).toMatchObject(allowed)
  db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'sudo-only-01'")
  expect(await sudoOnly()).toMatchObject(locked)

  db.exec(`UPDATE ssh_hosts SET read_only = 0 WHERE id = 'sudo-only-01'; UPDATE access_settings SET access_model = 'trial-paused';
    INSERT OR IGNORE INTO roles (id, name) VALUES ('old-sudo', 'Old sudo'); INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES ('${user.userId}', 'old-sudo'); INSERT OR IGNORE INTO role_tools (role_id, tool) VALUES ('old-sudo', 'ssh-axi');
    INSERT OR REPLACE INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('${user.userId}', 'sudo-only-01', 1, 1)`)
  try {
    expect(await sudoOnly()).toMatchObject(allowed)
    db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'sudo-only-01'")
    expect(await sudoOnly()).toMatchObject(locked)
  } finally { db.exec("UPDATE access_settings SET access_model = 'trial'; UPDATE ssh_hosts SET read_only = 0 WHERE id = 'sudo-only-01'") }
  expect(ran).toEqual([{ account: 'synthetic-root', command: "sudo -n -- /bin/sh -c 'id'" }, { account: 'synthetic-root', command: "sudo -n -- /bin/sh -c 'id'" }])
}, 60_000)
