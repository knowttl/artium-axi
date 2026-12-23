import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { createGhAdapter } from '../src/server/adapters/gh.js'
import { createHybridAdapter } from '../src/server/adapters/hybrid.js'
import { createTenableAdapter } from '../src/server/adapters/tenable.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore, type MutableCredentialStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type AccessModel, type RoleAccess } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { keepShadowRebuildCurrent } from './fixtures/shadow-rebuild.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { seedToolUser } from './fixtures/tokens.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'

// Expected answers come from the proposal: section 2.2 (the four answers and the denied messages) and 7.3 (who answers in each state).

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 6).toString('base64') })
const admin = 'synthetic-development-user', person = 'checked-person', password = 'CANARY-local-password'
const environment: NodeJS.ProcessEnv = {}
let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, app: ReturnType<typeof createAppShell>['app'], headers: Record<string, string>, reset: () => void
let ids: { lab: string; scanner: string; repo: string }
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-check-api-'))
  db = openStore(join(directory, 'artium.db'), key); store = createCredentialStore(db, key); restrictEveryTool(db)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; UPDATE tools SET enabled = 1; INSERT INTO roles (id, name) VALUES ('checked-role', 'Checked role')`)
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, 'Checked person', 'CANARY-hash', 0)").run(person, person)
  ids = {
    lab: store.createInstance('hybrid-axi', { name: 'lab', description: '' }, { apiKey: 'CANARY-hybrid-lab' }, admin, 1000).id,
    scanner: store.createInstance('tenable-axi', { name: 'scanner', description: '' }, { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, admin, 1000).id,
    repo: store.createInstance('gh-axi', { name: 'repo', description: '' }, { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }, admin, 1000).id,
  }
  db.exec(`UPDATE credentials SET read_only = 0;
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('ssh-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('build-host', '192.0.2.10', 22, '[]', '[]', 1, 0);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('build-host', 'synthetic', 'ssh-key', 0)`)
  keepShadowRebuildCurrent(db); setPersonRole(db, person, { roleId: 'checked-role', ruleId: null })
  const source = new EmbeddedSecretSource(store), writeLog = join(directory, 'writes.log')
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment,
    adapters: [createHybridAdapter(source, writeLog), createTenableAdapter(source, writeLog), createGhAdapter(source)], sshHosts: new SshHosts(db, key) }).app
  await app.ready()
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  const authorization = `Bearer ${login.json().accessToken as string}`
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
  headers = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  reset = createStoreSnapshot(db)
})
beforeEach(() => { reset(); setModel('trial'); delete environment.SSH_AXI_READ_ONLY })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const setModel = (m: AccessModel) => db.prepare('UPDATE access_settings SET access_model = ?').run(m)
const give = (access: Partial<RoleAccess>) => replaceRoleAccess(db, 'checked-role', { tools: {}, sshHosts: {}, ...access }, null, 1000)
const hybridLevel = (level: 'read' | 'write') => give({ tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.lab]: level } } } })
const settings = (tool: string, value: unknown) => db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(value), tool)
const post = (body: Record<string, unknown>) => app.inject({ method: 'POST', url: '/v1/admin/access-check', headers, payload: body })
async function check(tool: string, target: string, call: unknown) { const r = await post({ userId: person, tool, target, call }); expect(r.statusCode, r.body).toBe(200); return r.json() }

describe('a kind of call', () => {
  beforeEach(() => { settings('hybrid-axi', { writes: { allowWrites: true, operations: ['submitUrl'] } }) })

  test('a change on Read/write is allowed for the listed actions, with a link to the Safety limits', async () => {
    hybridLevel('write')
    expect((await check('hybrid-axi', ids.lab, { kind: 'change' })).result).toEqual({ answer: 'allowed-for-listed-actions', title: 'Allowed for listed actions', decidedBy: 'tool-limit', safetyLimits: '/admin/tools/hybrid-axi?tab=limits' })
  })

  test('a change on Read only is denied by the role, with the message that asks for Read/write through the role', async () => {
    hybridLevel('read')
    expect((await check('hybrid-axi', ids.lab, { kind: 'change' })).result).toEqual({ answer: 'denied', title: 'Denied', decidedBy: 'role',
      reason: { code: 'READ_ONLY_ACCESS', message: 'Your role gives Read only on this instance.', next: 'Ask an administrator for Read/write on this instance through your role.' } })
  })

  test('a locked instance and a tool limit each deny a change with their own message', async () => {
    hybridLevel('write'); db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.lab)
    expect((await check('hybrid-axi', ids.lab, { kind: 'change' })).result).toMatchObject({ answer: 'denied', decidedBy: 'instance-lock', reason: { code: 'FLAG_BLOCKED', next: 'Ask an administrator. A role change will not help.' } })
    db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(ids.lab); settings('hybrid-axi', { writes: { allowWrites: false, operations: [] } })
    expect((await check('hybrid-axi', ids.lab, { kind: 'change' })).result).toMatchObject({ answer: 'denied', decidedBy: 'tool-limit', reason: { code: 'FLAG_BLOCKED', next: 'Ask an administrator. The tool does not allow this action for anyone.' } })
  })

  test('a read depends on the exact command, and an instance the role does not give is not found', async () => {
    hybridLevel('read')
    expect((await check('hybrid-axi', ids.lab, { kind: 'read' })).result).toMatchObject({ answer: 'depends-on-the-request', title: 'Depends on the request', dependsOn: expect.stringContaining('exact command') })
    give({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.scanner]: 'read' } } } })
    expect((await check('hybrid-axi', ids.lab, { kind: 'read' })).result).toMatchObject({ answer: 'denied', reason: { code: 'TOOL_NOT_GRANTED' } })
  })

  test('raw calls are allowed for the listed routes, and a Read only level cannot make a raw change', async () => {
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'tenable-axi'").run(JSON.stringify({ get: ['api/v1/t1/**'], write: ['POST api/v1/t1/tags'] }))
    const tenable = (level: 'read' | 'write') => give({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { [ids.scanner]: level } } } })
    tenable('write')
    expect((await check('tenable-axi', ids.scanner, { kind: 'raw-change' })).result).toEqual({ answer: 'allowed-for-listed-routes', title: 'Allowed for listed routes', decidedBy: 'tool-limit', safetyLimits: '/admin/tools/tenable-axi?tab=limits', routes: ['POST api/v1/t1/tags'] })
    expect((await check('tenable-axi', ids.scanner, { kind: 'raw-read' })).result).toMatchObject({ answer: 'allowed-for-listed-routes', routes: ['api/v1/t1/**'] })
    tenable('read')
    expect((await check('tenable-axi', ids.scanner, { kind: 'raw-change' })).result).toMatchObject({ answer: 'denied', decidedBy: 'role', reason: { code: 'READ_ONLY_ACCESS' } })
    db.prepare("UPDATE tools SET raw_api_mode = 'read' WHERE name = 'tenable-axi'").run()
    expect((await check('tenable-axi', ids.scanner, { kind: 'raw-change' })).result).toMatchObject({ answer: 'denied', reason: { code: 'RAW_API_DENIED' } })
  })
})

describe('a complete request', () => {
  test('a GitHub change depends on the confirmation value its preview returns', async () => {
    settings('gh-axi', { writes: { allowWrites: true, operations: ['issue create'] } })
    give({ tools: { 'gh-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.repo]: 'write' } } } })
    const create = ['issue', 'create', '--repo', 'owner/repository', '--title', 'Synthetic', '--confirm', 'synthetic']
    expect((await check('gh-axi', ids.repo, { args: create })).result).toMatchObject({ answer: 'depends-on-the-request', dependsOn: expect.stringContaining('confirmation value') })
    expect((await check('gh-axi', ids.repo, { args: ['issue', 'list', '--repo', 'owner/repository'] })).result).toMatchObject({ answer: 'allowed', effect: 'read' })
  })

  test('invalid arguments are denied by argument validation, and nothing is run', async () => {
    hybridLevel('write')
    expect((await check('hybrid-axi', ids.lab, { args: ['no-such-command'] })).result).toMatchObject({ answer: 'denied', reason: { code: 'INVALID_INPUT' } })
  })
})

describe('an SSH host', () => {
  test('commands on a locked host are denied by the lock while listing and connections stay allowed, and sudo needs the tick and an account', async () => {
    give({ sshHosts: { 'build-host': { sudo: false } } })
    for (const kind of ['list', 'connect', 'command']) expect((await check('ssh-axi', 'build-host', { kind })).result, kind).toMatchObject({ answer: 'allowed' })
    expect((await check('ssh-axi', 'build-host', { kind: 'sudo-command' })).result).toMatchObject({ answer: 'denied', reason: { code: 'NOT_FOUND' } })
    db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'build-host'")
    expect((await check('ssh-axi', 'build-host', { kind: 'command' })).result).toMatchObject({ answer: 'denied', decidedBy: 'instance-lock', reason: { code: 'FLAG_BLOCKED', message: 'This host is locked read only, so commands cannot run on it.' } })
    expect((await check('ssh-axi', 'build-host', { kind: 'connect' })).result).toMatchObject({ answer: 'allowed' })
  })
})

describe('sudo on an SSH host the role gives with sudo', () => {
  // The worded refusal each decider gives elsewhere (section 2.2), so the answer never pairs a decider with the generic endpoint text.
  const sudoAccount = () => db.exec(`INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('root-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('build-host', 'root', 'root-key', 1)`)
  const sudo = async () => (await check('ssh-axi', 'build-host', { kind: 'sudo-command' })).result
  beforeEach(() => { give({ sshHosts: { 'build-host': { sudo: true } } }) })

  test.each([
    ['no-sudo-account', () => {}, 'NOT_FOUND', 'This host has no sudo account, so no command can run on it with sudo.', 'Run the command without sudo, or ask an administrator to add a sudo account to this host.'],
    ['instance-off', () => { sudoAccount(); db.exec("UPDATE ssh_hosts SET enabled = 0 WHERE id = 'build-host'") }, 'NOT_FOUND', 'This host is turned off.', 'Use another host, or ask an administrator to turn it on.'],
    ['instance-lock', () => { sudoAccount(); db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'build-host'") }, 'FLAG_BLOCKED', 'This host is locked read only, so commands cannot run on it.', 'Ask an administrator. A role change will not help.'],
    ['tool-limit', () => { sudoAccount(); environment.SSH_AXI_READ_ONLY = '1' }, 'FLAG_BLOCKED', "The tool's Safety limits do not allow this action.", 'Ask an administrator. The tool does not allow this action for anyone.'],
    ['tool-off', () => { sudoAccount(); db.exec("UPDATE tools SET enabled = 0 WHERE name = 'ssh-axi'") }, 'TOOL_DISABLED', 'The tool is disabled.', 'Ask the administrator to enable the tool.'],
    ['person-disabled', () => { sudoAccount(); db.prepare('UPDATE users SET disabled = 1 WHERE id = ?').run(person) }, 'USER_DISABLED', 'The user is disabled.', 'Ask the administrator to enable the user.'],
  ] as const)('%s denies a sudo command with its own message and next step', async (decidedBy, arrange, code, message, next) => {
    arrange()
    expect(await sudo()).toEqual({ answer: 'denied', title: 'Denied', decidedBy, reason: { code, message, next } })
  })

  test('with a sudo account and nothing in the way a sudo command is allowed', async () => {
    sudoAccount()
    expect(await sudo()).toMatchObject({ answer: 'allowed' })
  })
})

describe('the request itself', () => {
  test('a call that does not fit the tool is refused, and an unknown person or target is not found', async () => {
    const fail = async (body: Record<string, unknown>) => { const r = await post(body); return [r.statusCode, r.json().error.code] }
    expect(await fail({ userId: person, tool: 'ssh-axi', target: 'build-host', call: { kind: 'change' } })).toEqual([400, 'INVALID_INPUT'])
    expect(await fail({ userId: person, tool: 'ssh-axi', target: 'build-host', call: { args: ['ls'] } })).toEqual([400, 'INVALID_INPUT'])
    expect(await fail({ userId: person, tool: 'hybrid-axi', target: ids.lab, call: { kind: 'sudo-command' } })).toEqual([400, 'INVALID_INPUT'])
    expect(await fail({ userId: person, tool: 'hybrid-axi', target: ids.scanner, call: { kind: 'read' } })).toEqual([404, 'NOT_FOUND'])
    expect(await fail({ userId: 'nobody', tool: 'hybrid-axi', target: ids.lab, call: { kind: 'read' } })).toEqual([404, 'NOT_FOUND'])
  })

  test('the answer is never cached', async () => {
    const r = await post({ userId: person, tool: 'hybrid-axi', target: ids.lab, call: { kind: 'read' } })
    expect(r.headers['cache-control']).toBe('no-store')
  })
})
