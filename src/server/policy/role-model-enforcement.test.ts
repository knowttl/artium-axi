import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { toolSchema } from '../../shared/api.js'
import type { ArtiumError } from '../../shared/errors.js'
import { createSshAdapter } from '../adapters/ssh.js'
import { accountTokens } from '../admin/delegated-tokens.js'
import type { BrowserSession } from '../auth/sessions.js'
import { createTenableAdapter } from '../adapters/tenable.js'
import { ProxmoxAccess, proxmoxTrust } from '../runner/proxmox.js'
import { migrate } from '../store/db.js'
import { replaceRoleAccess, setPersonRole, type RoleAccess } from '../store/role-access.js'
import { SshHosts } from '../store/ssh-hosts.js'
import { checkInstanceChange, checkRawApiPolicy, checkSshCommand, checkToolPolicy, decideSshCommand, instanceGranted, instanceReadOnly, kubernetesBinding, shodanBinding, shodanScanBinding, sshBinding } from './policy.js'

// Expected answers come from the proposal: section 6.2 (paths) and 2.2 (denied messages).

let db: Database.Database
beforeEach(() => {
  db = new Database(':memory:'); db.pragma('foreign_keys = ON'); migrate(db)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash) VALUES ('person', 'person', 'Person', 'h');
    INSERT INTO roles (id, name) VALUES ('new-role', 'New role');
    INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('family', 'person', 0, 9999999999999);`)
  for (const tool of toolSchema.options) db.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES (?, 1, 'v')").run(tool)
  setPersonRole(db, 'person', { roleId: 'new-role', ruleId: null })
})
afterEach(() => { db.close() })

const instance = (id: string, tool: string, { locked = false } = {}) => db.prepare(`INSERT INTO credentials (id, tool, name, enabled, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag)
  VALUES (?, ?, ?, 1, ?, 1, 'k', zeroblob(12), x'00', zeroblob(16))`).run(id, tool, id, Number(locked))
const newGrant = (access: Partial<RoleAccess>) => replaceRoleAccess(db, 'new-role', { tools: {}, sshHosts: {}, ...access }, null, 1000)
const settings = (tool: string, value: unknown) => db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(value), tool)
const owner = { user: 'person', family: 'family' }

describe('the role decides', () => {
  beforeEach(() => { instance('lab', 'falcon-axi'); instance('production', 'falcon-axi') })

  test('an instance the role does not give is not found', () => {
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
    newGrant({ tools: { 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'read' } } } })
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).not.toThrow()
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'production')).toThrow(expect.objectContaining({ code: 'INSTANCE_NOT_FOUND' }))
    expect(instanceGranted(db, 'person', 'falcon-axi', 'production')).toBe(false)
  })

  test('a person whose role gives no instance of the tool is refused', () => {
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  })

})


describe('a change on an instance', () => {
  beforeEach(() => { instance('lab', 'gitea-axi'); settings('gitea-axi', { writes: { allowWrites: true, operations: ['repo.create'] } }) })
  const change = () => checkInstanceChange(db, 'person', 'gitea-axi', 'lab', () => true)

  test('a Read only role refuses it with READ_ONLY_ACCESS and the next step from section 2.2', () => {
    newGrant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'read' } } } })
    expect(change).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS', next: 'Ask an administrator for Read/write on this instance through your role.' }))
    expect(instanceReadOnly(db, 'person', 'gitea-axi', { id: 'lab' })).toBe(true)
  })

  test('a lock refuses it with FLAG_BLOCKED saying a role change will not help', () => {
    db.exec("UPDATE credentials SET read_only = 1"); newGrant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write' } } } })
    expect(change).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', message: 'This instance is locked read only, so no change can be made on it.', next: 'Ask an administrator. A role change will not help.' }))
  })

  test('Read/write allows it, and the tool limits are left to the tool-limit wrapper', () => {
    newGrant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write' } } } })
    expect(change).not.toThrow()
    settings('gitea-axi', {})
    expect(change).not.toThrow()
    expect(instanceReadOnly(db, 'person', 'gitea-axi', { id: 'lab' })).toBe(false)
  })

})

describe('Raw API', () => {
  const tenable = createTenableAdapter({ getCredential: async () => ({}) }, join(process.cwd(), 'synthetic-policy.log'))
  const write = ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags']
  beforeEach(() => {
    instance('lab', 'tenable-axi')
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'tenable-axi'").run(JSON.stringify({ get: [], write: ['POST **'] }))
  })

  test('a raw change on a Read only instance is refused with READ_ONLY_ACCESS, and allowed on Read/write', () => {
    newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { lab: 'read' } } } })
    expect(() => checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' }))
    newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { lab: 'write' } } } })
    expect(checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toEqual({ readWrites: true, route: 'POST **' })
  })

  test('Raw API needs the role checkbox', () => {
    newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write' } } } })
    expect(() => checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  })

})

describe('Kubernetes sessions', () => {
  beforeEach(() => {
    instance('cluster', 'kubernetes-axi')
    settings('kubernetes-axi', { allowWrites: true, allowedSessionKinds: ['logs', 'exec'], sessions: { lifetimeSeconds: 60, outputBytes: 1024 } })
  })
  const bind = (kind: 'logs' | 'exec' | 'watch') => () => kubernetesBinding(db, owner, 'cluster', kind)

  test('the level and the tool-wide list decide each kind', () => {
    newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'read' } } } })
    expect(bind('logs')).not.toThrow()
    expect(bind('exec')).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' }))
    expect(bind('watch')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. The tool does not allow this action for anyone.' }))
    newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'write' } } } })
    expect(bind('exec')).not.toThrow()
  })

  test('a downgrade while a session is open fails its next re-check', () => {
    newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'write' } } } })
    expect(bind('exec')).not.toThrow()
    newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: {} } } })
    expect(bind('exec')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
    expect(() => kubernetesBinding(db, owner, 'cluster')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  })

})

describe('Shodan', () => {
  const policy = { perUser: 1, perCredential: 1, total: 1, sessionEvents: 10, totalEvents: 10, sessionBytes: 4096, totalBytes: 4096, retentionSeconds: 60, leaseSeconds: 60 }
  const scans = { maxScanCredits: 10, maxRequests: 10 }
  const credential = { id: 'shodan', tool: 'shodan-axi' as const, revision: 1 }
  beforeEach(() => {
    instance('shodan', 'shodan-axi')
    settings('shodan-axi', { sessions: policy, scans, allowedOperations: { streams: ['OP-046'], scans: ['OP-009'] } })
  })

  test('streams need the tool-wide list and Read only, scans need Read/write', () => {
    newGrant({ tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: { shodan: 'read' } } } })
    expect(() => shodanBinding(db, owner, credential, 'OP-046')).not.toThrow()
    expect(() => shodanBinding(db, owner, credential, 'OP-047')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. The tool does not allow this action for anyone.' }))
    expect(() => shodanScanBinding(db, owner, credential, ['OP-009'])).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' }))
    newGrant({ tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: { shodan: 'write' } } } })
    expect(() => shodanScanBinding(db, owner, credential, ['OP-009'])).not.toThrow()
    db.exec("UPDATE credentials SET read_only = 1")
    expect(() => shodanScanBinding(db, owner, credential, ['OP-009'])).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. A role change will not help.' }))
  })

})

describe('Proxmox streams', () => {
  test('a downgrade fails the access check the stream re-runs', () => {
    instance('node', 'proxmox-axi'); newGrant({ tools: { 'proxmox-axi': { laterLevel: 'none', rawApi: false, instances: { node: 'write' } } } })
    const access = new ProxmoxAccess(db, { hasInstances: () => true } as never, {} as never, {} as never)
    const credential = { id: 'node', tool: 'proxmox-axi' as const, revision: 1 }, stream = { userId: 'person', familyId: 'family', trustRevision: proxmoxTrust(db, credential), credential, operation: 'op' }
    const write = () => checkInstanceChange(db, 'person', 'proxmox-axi', 'node', () => true)
    expect(write).not.toThrow(); expect(access.valid(stream)).toBe(true)
    newGrant({ tools: { 'proxmox-axi': { laterLevel: 'none', rawApi: false, instances: { node: 'read' } } } })
    expect(write).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' })); expect(access.valid(stream)).toBe(true)
    newGrant({ tools: { 'proxmox-axi': { laterLevel: 'none', rawApi: false, instances: {} } } })
    expect(access.valid(stream)).toBe(false)
  })
})

describe('SSH', () => {
  let hosts: SshHosts
  beforeEach(() => {
    hosts = new SshHosts(db, { getKey: () => ({ id: 'k', bytes: Buffer.alloc(32) }) } as never)
    db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('alpha', '192.0.2.10', 22, '[]', '[]', 1, 0), ('beta', '192.0.2.11', 22, '[]', '[]', 1, 0);
      INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('a', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('a-sudo', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('b', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
      INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('alpha', 'ordinary', 'a', 0), ('alpha', 'root', 'a-sudo', 1), ('beta', 'ordinary', 'b', 0);`)
    settings('ssh-axi', { allowWrites: true })
  })
  const listed = (sudo = false) => () => sshBinding(db, hosts, owner, 'alpha', sudo)

  test('the role lists the host and opens connections, the sudo tick adds sudo, and a hidden host is not found', () => {
    newGrant({ sshHosts: { alpha: { sudo: false } } })
    expect(hosts.list('person').map(h => h.id)).toEqual(['alpha'])
    expect(listed()).not.toThrow()
    expect(listed(true)).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    expect(() => sshBinding(db, hosts, owner, 'beta')).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    newGrant({ sshHosts: { alpha: { sudo: true } } })
    expect(listed(true)).not.toThrow()
  })

  test('a hidden host, a host that does not exist and sudo without the tick get one answer, which fits an SSH host', async () => {
    db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'beta'")
    newGrant({ sshHosts: { alpha: { sudo: false } } })
    const adapter = createSshAdapter(hosts, '/synthetic/writes.log', join(process.cwd(), 'tools/node_modules/@knowttl/ssh-axi/dist/hosted.js')), caught = async (call: () => unknown) => { try { await call() } catch (error) { const { code, message, next } = error as ArtiumError; return { code, message, next } } }
    const command = (id: string, sudo = false) => () => decideSshCommand(db, 'person', id, sudo, {}, () => sshBinding(db, hosts, owner, id, sudo))
    const refusals = await Promise.all([
      ...(['beta', 'no-such-host'] as const).flatMap(id => [() => sshBinding(db, hosts, owner, id), command(id), () => adapter.prepareForCaller!(['doctor', id], 'person')]),
      listed(true), command('alpha', true),
    ].map(caught))
    const answer = { code: 'NOT_FOUND', message: 'This SSH host, or sudo on it, is not available to you.', next: 'Run artium-axi ssh-axi host list to see your hosts, or ask an administrator for access.' }
    expect(refusals).toEqual(refusals.map(() => answer))
  })

  test('a host lock and the process setting block commands with what decided, never connections', () => {
    newGrant({ sshHosts: { alpha: { sudo: false } } })
    expect(() => checkSshCommand(db, 'person', 'alpha', false, {})).not.toThrow()
    expect(() => checkSshCommand(db, 'person', 'alpha', false, { SSH_AXI_READ_ONLY: 'true' })).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. The tool does not allow this action for anyone.' }))
    db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'alpha'")
    expect(() => checkSshCommand(db, 'person', 'alpha', false, {})).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', message: 'This host is locked read only, so commands cannot run on it.' }))
    expect(listed()).not.toThrow()
    expect(() => checkSshCommand(db, 'person', 'beta', false, {})).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
  })

  test('a downgrade while a connection is open fails its every-second re-check', () => {
    newGrant({ sshHosts: { alpha: { sudo: true } } })
    const ordinary = sshBinding(db, hosts, owner, 'alpha').hash
    expect(listed(true)).not.toThrow()
    newGrant({ sshHosts: { alpha: { sudo: false } } })
    expect(sshBinding(db, hosts, owner, 'alpha').hash).toBe(ordinary)
    expect(listed(true)).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    newGrant({ sshHosts: {} })
    expect(listed()).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  })

  test('the token page offers SSH commands only while some host can run them', () => {
    newGrant({ sshHosts: { alpha: { sudo: false } } })
    const commands = () => accountTokens(db, { user_id: 'person' } as BrowserSession, [createSshAdapter(hosts, '/synthetic/writes.log')]).choices[0].commands
    expect(commands()).toContain('exec')
    vi.stubEnv('SSH_AXI_READ_ONLY', 'true')
    try { expect(commands()).not.toContain('exec') } finally { vi.unstubAllEnvs() }
    db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'alpha'")
    expect(commands()).not.toContain('exec')
    expect(commands()).toContain('host list')
  })

})
