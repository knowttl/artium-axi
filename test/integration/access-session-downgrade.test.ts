import { mkdtempSync, readdirSync, realpathSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import type { AddressInfo, Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createKubernetesAdapter } from '../../src/server/adapters/kubernetes.js'
import { createProxmoxAdapter } from '../../src/server/adapters/proxmox.js'
import { createSshAdapter } from '../../src/server/adapters/ssh.js'
import { createApp, type AppOptions } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type InstanceLevel, type InstanceTool, type RoleAccess } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) =>
    original.spawn(command, args[0]?.endsWith('/hosted-session.js') ? [fileURLToPath(new URL('../fake-service/kubernetes-hosted-session.mjs', import.meta.url))] : args, options),
  fork: (modulePath: string, args: string[], options: import('node:child_process').ForkOptions) =>
    original.fork(modulePath, args, modulePath.endsWith('/connection-worker.js') ? { ...options, execArgv: [...options.execArgv ?? [], '--import', new URL('../fixtures/namespace-root-owner.mjs', import.meta.url).href] } : options) }
})

// Proposal section 7.5: a change applies to the next call, and an open session is re-checked every second and stopped when the check fails.
// Each stop test sends no request while the access is lowered, because a request re-checks open sessions too. It then gives the access back, so only a session the timer stopped is gone.
// The "given back before the next re-check" tests show that giving the access back restores a session that was not stopped.

const user = 'synthetic-development-user', tools = join(process.cwd(), 'tools/node_modules/@knowttl')
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
interface Change { name: string; lower: () => void; giveBack: () => void }

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, app: ReturnType<typeof createApp> | undefined, headers: { authorization: string }
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-session-downgrade-'))
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider)
  await seedToolUser(db)
  db.exec(`INSERT INTO roles (id, name) VALUES ('new-role', 'New role'), ('other-role', 'Other role'); UPDATE access_settings SET access_model = 'trial'`)
  setPersonRole(db, user, { roleId: 'new-role', ruleId: null })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, user)}` }
})
afterEach(async () => { await app?.close(); app = undefined; db.close(); rmSync(directory, { recursive: true, force: true }) })

async function startApp(options: Pick<AppOptions, 'adapters' | 'sshHosts' | 'sshExecution'>) {
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')), resolver: new SharedIdentityResolver(store, db), credentialStore: store, environment: {}, ...options })
  await app.ready()
}
const call = (method: 'GET' | 'POST' | 'DELETE', url: string, payload?: Record<string, unknown>) => app!.inject({ method, url, headers, ...(payload ? { payload } : {}) })
const grant = (access: Partial<RoleAccess>) => { replaceRoleAccess(db, 'new-role', { tools: {}, sshHosts: {}, ...access }, null, 1000) }
const level = (tool: InstanceTool, l: InstanceLevel | 'none') => grant({ tools: { [tool]: { laterLevel: 'none', rawApi: false, instances: l === 'none' ? {} : { [instanceId(tool)]: l } } } })
const instanceId = (tool: InstanceTool) => store.findCredential(tool)!.id
const set = (table: 'tools' | 'credentials' | 'ssh_hosts', column: 'enabled' | 'read_only', key: string, value: number) => { db.prepare(`UPDATE ${table} SET ${column} = ? WHERE ${table === 'tools' ? 'name' : 'id'} = ?`).run(value, key) }
const configure = (tool: InstanceTool, credential: Record<string, unknown>, settings: Record<string, unknown>) => {
  store.replaceCredential(tool, credential, 0, user, Date.now()); set('credentials', 'read_only', instanceId(tool), 0)
  db.prepare('UPDATE tools SET enabled = 1, native_settings = ? WHERE name = ?').run(JSON.stringify(settings), tool)
}

const role = (id: string) => setPersonRole(db, user, { roleId: id, ruleId: null })
const otherRole = (target: string): Change => ({ name: `the person moves to a role without the ${target}`, lower: () => role('other-role'), giveBack: () => role('new-role') })
const toolOff = (tool: InstanceTool | 'ssh-axi'): Change => ({ name: 'the tool is turned off', lower: () => set('tools', 'enabled', tool, 0), giveBack: () => set('tools', 'enabled', tool, 1) })
// Saving an instance also raises its revision, which ends the open sessions bound to it for good, so this change is not in the given-back tests.
const saveEnabled = (tool: InstanceTool, enabled: boolean) => { const [c] = store.listInstances(tool); store.setInstanceFlags(tool, c!.name, { enabled }, c!.id, c!.revision, user, Date.now()) }
const instanceOff = (tool: InstanceTool): Change => ({ name: 'the instance is turned off', lower: () => saveEnabled(tool, false), giveBack: () => saveEnabled(tool, true) })
// Only the flag changes here, with no revision change, so the re-check itself must see the instance is off or locked.
const instanceFlagOff = (tool: InstanceTool): Change => ({ name: 'the instance is turned off without a revision change', lower: () => set('credentials', 'enabled', instanceId(tool), 0), giveBack: () => set('credentials', 'enabled', instanceId(tool), 1) })
const lock = (tool: InstanceTool): Change => ({ name: 'the instance is locked', lower: () => set('credentials', 'read_only', instanceId(tool), 1), giveBack: () => set('credentials', 'read_only', instanceId(tool), 0) })
const lowered = (tool: InstanceTool, to: InstanceLevel | 'none', name: string): Change => ({ name, lower: () => level(tool, to), giveBack: () => level(tool, 'write') })
const readOnlyRole = (tool: InstanceTool) => lowered(tool, 'read', 'the role is lowered to Read only')
const noAccess = (tool: InstanceTool) => lowered(tool, 'none', 'the role no longer gives the instance')

const threeRechecks = () => new Promise(resolve => setTimeout(resolve, 3500))
const eventually = (check: () => void | Promise<void>) => vi.waitFor(check, { timeout: 15_000, interval: 100 })
const flicker = (changes: readonly Change[]) => { for (const c of changes) { c.lower(); c.giveBack() } }

describe('Proxmox streams', () => {
  const tool = 'proxmox-axi', prefix = '/v1/tools/proxmox-axi/streams', operation = 'OP-POST-04add518d5'
  const readArgs = ['transfer', 'get', '/nodes/{node}/rrd', '--api-node', 'synthetic']
  const writeArgs = ['duplex', 'create', '/nodes/{node}/termproxy', '--api-node', 'synthetic', '--confirm', `00000000-0000-4000-8000-000000000000.${'a'.repeat(64)}`]
  beforeEach(async () => {
    configure(tool, { origin: 'https://127.0.0.1:1', auth: 'api-token', tokenId: 'synthetic@pve!stream', token: 'CANARY-proxmox-token' }, { hostWrites: { allowWrites: true, operations: [operation] } })
    level(tool, 'write'); await startApp({ adapters: [createProxmoxAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))] })
  })
  const open = async (args: string[]) => { const r = await call('POST', prefix, { args }); expect(r.statusCode, r.body).toBe(200); expect(leases()).toEqual([`stream-${r.json().id}`]); return r.json().id as string }
  const leases = () => readdirSync(join(directory, 'tool-logs/proxmox-axi/byte-streams'))
  const close = (id: string) => call('DELETE', `${prefix}/${id}`)

  test.each([
    ...[otherRole('instance'), noAccess(tool), toolOff(tool), instanceOff(tool), instanceFlagOff(tool)].map(change => ({ effect: 'read', args: readArgs, change })),
    ...[otherRole('instance'), readOnlyRole(tool), lock(tool), toolOff(tool)].map(change => ({ effect: 'write', args: writeArgs, change })),
  ])('an open $effect stream is stopped at its next re-check once $change.name', async ({ args, change }) => {
    const id = await open(args)
    change.lower(); await eventually(() => expect(leases()).toEqual([])); change.giveBack()
    await eventually(async () => expect((await close(id)).json().error.code).toBe('NOT_FOUND'))
  })

  test('an open write stream stays open when the access is given back before the next re-check', async () => {
    const id = await open(writeArgs)
    flicker([otherRole('instance'), readOnlyRole(tool), noAccess(tool), lock(tool), toolOff(tool), instanceFlagOff(tool)]); await threeRechecks()
    expect((await close(id)).statusCode).toBe(204)
  })

  test('an open read stream stays open when the role is lowered to Read only', async () => {
    const id = await open(readArgs)
    level(tool, 'read'); await threeRechecks()
    expect((await close(id)).statusCode).toBe(204)
  })
})

describe('Kubernetes sessions', () => {
  const tool = 'kubernetes-axi', prefix = '/v1/tools/kubernetes-axi/sessions'
  beforeEach(async () => {
    configure(tool, { origin: 'https://127.0.0.1:1', auth: 'token', namespace: 'synthetic', certificateAuthority: 'CANARY-CA-PEM', token: 'CANARY-kubernetes-token' }, { allowWrites: true, allowedSessionKinds: ['logs', 'exec'], sessions: { grants: {} } })
    level(tool, 'write'); await startApp({ adapters: [await createKubernetesAdapter(new EmbeddedSecretSource(store), join(tools, 'kubernetes-axi/bin/kubernetes-axi.js'), join(directory, 'requests'))] })
  })
  const show = (id: string) => call('GET', `${prefix}/${id}`)
  const open = async (kind: 'logs' | 'exec') => {
    const r = await call('POST', prefix, { kind, argv: kind === 'logs' ? ['logs', 'synthetic-pod', '--follow'] : ['prepare', '--', 'exec', 'synthetic-pod', '--', 'sh'] }); expect(r.statusCode, r.body).toBe(200)
    const id = r.json().id as string
    if (kind === 'exec') { const confirmed = await call('POST', `${prefix}/${id}/confirm`, { digest: r.json().preview.digest }); expect(confirmed.statusCode, confirmed.body).toBe(200) }
    await eventually(async () => expect((await show(id)).json()).toMatchObject({ state: 'running', outputBytes: { stdout: 25 } }))
    return id
  }
  const ended = () => db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal' AND tool = 'kubernetes-axi' AND user_id = ?").all(user)

  test.each([
    ...[otherRole('instance'), noAccess(tool), toolOff(tool), instanceOff(tool)].map(change => ({ kind: 'logs' as const, change })),
    ...[otherRole('instance'), readOnlyRole(tool), lock(tool), toolOff(tool)].map(change => ({ kind: 'exec' as const, change })),
  ])('an open $kind session is stopped at its next re-check once $change.name', async ({ kind, change }) => {
    const id = await open(kind); expect(ended()).toEqual([])
    change.lower(); await eventually(() => expect(ended()).toEqual([{ outcome: 'interrupted' }])); change.giveBack()
    await eventually(async () => expect((await show(id)).json().error?.code).toBe('NOT_FOUND'))
  })

  test('an open exec session keeps running when the access is given back before the next re-check', async () => {
    const id = await open('exec')
    flicker([otherRole('instance'), readOnlyRole(tool), noAccess(tool), lock(tool), toolOff(tool)]); await threeRechecks()
    expect((await show(id)).json()).toMatchObject({ state: 'running' })
  })

  test('an open logs session keeps running when the role is lowered to Read only', async () => {
    const id = await open('logs')
    level(tool, 'read'); await threeRechecks()
    expect((await show(id)).json()).toMatchObject({ state: 'running' })
  })
})

describe('SSH connections', () => {
  // The real connection worker signs in to an SSH server on loopback, through the ssh2 copy the pinned ssh-axi uses.
  const executable = join(tools, 'ssh-axi/dist/hosted.js'), ssh2 = createRequire(realpathSync(executable))('ssh2'), host = 'synthetic-host'
  let server: Server, signedIn: string[]
  const hostAccess = (sudo: boolean) => grant({ sshHosts: { [host]: { sudo } } })
  const noHost: Change = { name: 'the role no longer gives the host', lower: () => grant({}), giveBack: () => hostAccess(true) }
  const hostOff: Change = { name: 'the host is turned off', lower: () => set('ssh_hosts', 'enabled', host, 0), giveBack: () => set('ssh_hosts', 'enabled', host, 1) }
  const noSudo: Change = { name: 'the role loses sudo on the host', lower: () => hostAccess(false), giveBack: () => hostAccess(true) }
  beforeEach(async () => {
    const hostKey = ssh2.utils.generateKeyPairSync('ed25519'), userKey = ssh2.utils.generateKeyPairSync('ed25519'), hosts = new SshHosts(db, provider)
    signedIn = []
    server = new ssh2.Server({ hostKeys: [hostKey.private] }, (client: import('node:events').EventEmitter) => {
      let username = ''
      client.on('authentication', (context: { method: string; username: string; accept(): void; reject(methods: string[]): void }) => { username = context.username; if (context.method === 'publickey') context.accept(); else context.reject(['publickey']) })
      client.on('ready', () => { signedIn.push(username) }); client.on('error', () => {})
      client.on('close', () => { signedIn = signedIn.filter(u => u !== username) })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    db.prepare("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES (?, '127.0.0.1', ?, ?, '[\"127.0.0.1\"]', 1, 0)")
      .run(host, (server.address() as AddressInfo).port, JSON.stringify([hostKey.public.split(' ').slice(0, 2).join(' ')]))
    for (const [username, sudo] of [['ordinary', 0], ['elevated', 1]] as const) {
      hosts.replaceCredential(`${username}-key`, { privateKey: userKey.private }, 0, user)
      db.prepare('INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES (?, ?, ?, ?)').run(host, username, `${username}-key`, sudo)
    }
    set('tools', 'enabled', 'ssh-axi', 1); hostAccess(true)
    const writeLog = join(directory, 'writes.log')
    await startApp({ adapters: [createSshAdapter(hosts, writeLog)], sshHosts: hosts, sshExecution: { provider, writeLog, executable } })
  })
  afterEach(async () => { await app?.close(); app = undefined; await new Promise<void>(resolve => server.close(() => resolve())) })
  const open = async (sudo: boolean) => {
    const r = await call('POST', '/v1/ssh/connection/open', { host, sudo }); expect(r.statusCode, r.body).toBe(200); expect(r.json()).toMatchObject({ state: 'idle' })
    await eventually(() => expect(signedIn).toContain(sudo ? 'elevated' : 'ordinary')); return r.json().id as string
  }
  const state = async (id: string) => (await call('POST', '/v1/ssh/connection/show', { id })).json().state
  const listed = async () => (await call('POST', '/v1/ssh/connection/list', {})).json().connections.map((c: { id: string }) => c.id)

  test.each([otherRole('host'), noHost, toolOff('ssh-axi'), hostOff])('an open connection is closed at its next re-check once $name', async change => {
    const id = await open(false)
    change.lower(); await eventually(() => expect(signedIn).toEqual([])); change.giveBack()
    await eventually(async () => expect(await state(id)).toBe('closed'))
    expect(await listed()).toEqual([])
  })

  test('losing sudo on the host closes the open sudo connection and leaves the ordinary one open', async () => {
    const ordinary = await open(false), elevated = await open(true)
    noSudo.lower(); await eventually(() => expect(signedIn).toEqual(['ordinary'])); await threeRechecks(); noSudo.giveBack()
    expect([await state(ordinary), await state(elevated)]).toEqual(['idle', 'closed'])
    expect(signedIn).toEqual(['ordinary'])
  })

  test('an open sudo connection stays open when the access is given back before the next re-check', async () => {
    const id = await open(true)
    flicker([otherRole('host'), noHost, noSudo, toolOff('ssh-axi'), hostOff]); await threeRechecks()
    expect(await state(id)).toBe('idle'); expect(signedIn).toEqual(['elevated'])
  })
})
