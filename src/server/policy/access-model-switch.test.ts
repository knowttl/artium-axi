import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { toolSchema } from '../../shared/api.js'
import { createSshAdapter } from '../adapters/ssh.js'
import { accountTokens } from '../admin/delegated-tokens.js'
import type { BrowserSession } from '../auth/sessions.js'
import { createTenableAdapter } from '../adapters/tenable.js'
import { ProxmoxAccess } from '../runner/proxmox.js'
import { accessMismatchLimit, readAccessMismatches, recordAccessMismatch } from '../store/access-mismatches.js'
import { migrate } from '../store/db.js'
import { replaceRoleAccess, setPersonRole, type AccessModel, type RoleAccess } from '../store/role-access.js'
import { SshHosts } from '../store/ssh-hosts.js'
import { checkInstanceChange, checkRawApiPolicy, checkSshCommand, checkToolPolicy, instanceGranted, instanceReadOnly, kubernetesBinding, shodanBinding, shodanScanBinding, sshBinding } from './policy.js'
import { keepShadowRebuildCurrent } from '../../../test/fixtures/shadow-rebuild.js'

// Expected answers come from the proposal: section 7.3 (who decides per state), 6.2 (paths), 2.2 (denied messages) and 7.2 (mismatch record).

let db: Database.Database
beforeEach(() => {
  db = new Database(':memory:'); db.pragma('foreign_keys = ON'); migrate(db)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash) VALUES ('person', 'person', 'Person', 'h');
    INSERT INTO roles (id, name) VALUES ('old-role', 'Old role'), ('new-role', 'New role');
    INSERT INTO user_roles (user_id, role_id) VALUES ('person', 'old-role');
    INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('family', 'person', 0, 9999999999999);`)
  for (const tool of toolSchema.options) db.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES (?, 1, 'v')").run(tool)
  setPersonRole(db, 'person', { roleId: 'new-role', ruleId: null }); keepShadowRebuildCurrent(db)
})
afterEach(() => { db.close() })

const model = (m: AccessModel) => db.prepare('UPDATE access_settings SET access_model = ?').run(m)
const instance = (id: string, tool: string, { locked = false } = {}) => db.prepare(`INSERT INTO credentials (id, tool, name, enabled, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag)
  VALUES (?, ?, ?, 1, ?, 1, 'k', zeroblob(12), x'00', zeroblob(16))`).run(id, tool, id, Number(locked))
const oldGrant = (tool: string, flags: { raw_api?: number; writes?: number } = {}) => db.prepare('INSERT INTO role_tools (role_id, tool, all_instances, raw_api, writes) VALUES (?, ?, 1, ?, ?)').run('old-role', tool, flags.raw_api ?? 0, flags.writes ?? 0)
const newGrant = (access: Partial<RoleAccess>) => replaceRoleAccess(db, 'new-role', { tools: {}, sshHosts: {}, ...access }, null, 1000)
const settings = (tool: string, value: unknown) => db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(value), tool)
const mismatches = () => readAccessMismatches(db).map(({ userId, tool, targetId, kind, oldAnswer, newAnswer }) => ({ userId, tool, targetId, kind, oldAnswer, newAnswer }))
const owner = { user: 'person', family: 'family' }

describe('who decides in each state', () => {
  beforeEach(() => { instance('lab', 'falcon-axi'); instance('production', 'falcon-axi'); oldGrant('falcon-axi') })

  test('in shadow the old tables decide, and a different new answer is recorded with person, tool, target and kind only', () => {
    model('shadow')
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).not.toThrow()
    expect(mismatches()).toEqual([{ userId: 'person', tool: 'falcon-axi', targetId: 'lab', kind: 'instance', oldAnswer: 'allowed', newAnswer: 'denied:TOOL_NOT_GRANTED' }])
    expect(Object.keys(readAccessMismatches(db)[0]).sort()).toEqual(['count', 'firstSeenAt', 'kind', 'lastSeenAt', 'newAnswer', 'oldAnswer', 'targetId', 'tool', 'userId'])
  })

  test('in trial the role model decides, and an instance the role does not give is not found', () => {
    model('trial')
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
    newGrant({ tools: { 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'read' } } } })
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).not.toThrow()
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'production')).toThrow(expect.objectContaining({ code: 'INSTANCE_NOT_FOUND' }))
    expect(instanceGranted(db, 'person', 'falcon-axi', 'production')).toBe(false)
    expect(mismatches()).toEqual([])
  })

  test('in final the role model decides', () => {
    model('final')
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  })

  test('in a paused trial the old tables decide and nothing is compared', () => {
    model('trial-paused')
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).not.toThrow()
    expect(mismatches()).toEqual([])
  })

  test('equal answers record nothing', () => {
    model('shadow'); newGrant({ tools: { 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write', production: 'read' } } } })
    checkToolPolicy(db, 'person', 'falcon-axi', 'lab'); checkToolPolicy(db, 'person', 'falcon-axi', 'production'); checkToolPolicy(db, 'person', 'falcon-axi')
    expect(mismatches()).toEqual([])
  })

  test('an old refusal the new model would allow is recorded, and the old refusal stands', () => {
    model('shadow'); db.exec("DELETE FROM role_tools"); newGrant({ tools: { 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'read' } } } })
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
    expect(mismatches()).toEqual([{ userId: 'person', tool: 'falcon-axi', targetId: 'lab', kind: 'instance', oldAnswer: 'denied:TOOL_NOT_GRANTED', newAnswer: 'allowed' }])
  })

  test('a comparison that fails never changes the outcome or fails the call', () => {
    model('shadow'); db.exec('DROP TABLE access_mismatches')
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).not.toThrow()
    db.exec('DELETE FROM role_tools')
    expect(() => checkToolPolicy(db, 'person', 'falcon-axi', 'lab')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  })
})

describe('the mismatch record', () => {
  const mismatch = (n: number) => ({ userId: 'person', tool: 'falcon-axi' as const, targetId: `instance-${n}`, kind: 'instance', oldAnswer: 'allowed', newAnswer: 'denied' })

  test(`keeps the ${accessMismatchLimit} most recent mismatches`, () => {
    for (let n = 0; n < accessMismatchLimit + 5; n++) recordAccessMismatch(db, mismatch(n), 1000 + n)
    const kept = readAccessMismatches(db)
    expect(kept).toHaveLength(accessMismatchLimit)
    expect(kept[0]!.targetId).toBe(`instance-${accessMismatchLimit + 4}`)
    expect(kept.some(m => m.targetId === 'instance-4')).toBe(false)
  })

  test('a repeat within a minute is not written again, and a later one counts', () => {
    recordAccessMismatch(db, mismatch(1), 1000); recordAccessMismatch(db, mismatch(1), 30_000)
    expect(readAccessMismatches(db)).toMatchObject([{ count: 1, firstSeenAt: 1000, lastSeenAt: 1000 }])
    recordAccessMismatch(db, mismatch(1), 62_000)
    expect(readAccessMismatches(db)).toMatchObject([{ count: 2, firstSeenAt: 1000, lastSeenAt: 62_000 }])
  })

  test('a full throttle forgets only its oldest key, so recent repeats stay throttled', () => {
    for (let n = 0; n <= accessMismatchLimit; n++) recordAccessMismatch(db, mismatch(n), 1000)
    recordAccessMismatch(db, mismatch(1), 2000)
    expect(readAccessMismatches(db).find(m => m.targetId === 'instance-1')).toMatchObject({ count: 1, lastSeenAt: 1000 })
  })
})

describe('a change on an instance', () => {
  beforeEach(() => { instance('lab', 'gitea-axi'); oldGrant('gitea-axi'); settings('gitea-axi', { writes: { allowWrites: true, operations: ['repo.create'] } }) })
  const change = (locked: boolean) => () => checkInstanceChange(db, 'person', 'gitea-axi', 'lab', locked, () => true)

  test('in trial a Read only role refuses it with READ_ONLY_ACCESS and the next step from section 2.2', () => {
    model('trial'); newGrant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'read' } } } })
    expect(change(false)).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS', next: 'Ask an administrator for Read/write on this instance through your role.' }))
    expect(instanceReadOnly(db, 'person', 'gitea-axi', { id: 'lab', readOnly: false })).toBe(true)
  })

  test('in trial a lock refuses it with FLAG_BLOCKED saying a role change will not help', () => {
    model('trial'); db.exec("UPDATE credentials SET read_only = 1"); newGrant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write' } } } })
    expect(change(false)).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', message: 'This instance is locked read only, so no change can be made on it.', next: 'Ask an administrator. A role change will not help.' }))
  })

  test('in trial Read/write allows it, and the tool limits are left to the tool-limit wrapper', () => {
    model('trial'); newGrant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write' } } } })
    expect(change(true)).not.toThrow()
    settings('gitea-axi', {})
    expect(change(false)).not.toThrow()
    expect(instanceReadOnly(db, 'person', 'gitea-axi', { id: 'lab', readOnly: true })).toBe(false)
  })

  test('in shadow the lock flag the old code read decides, with the bare FLAG_BLOCKED of today', () => {
    model('shadow'); newGrant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'read' } } } })
    expect(change(false)).not.toThrow()
    expect(change(true)).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', message: 'The arguments override the managed tool boundary.' }))
    expect(mismatches()).toEqual([{ userId: 'person', tool: 'gitea-axi', targetId: 'lab', kind: 'change', oldAnswer: 'allowed', newAnswer: 'denied:READ_ONLY_ACCESS' }])
  })
})

describe('Raw API', () => {
  const tenable = createTenableAdapter({ getCredential: async () => ({}) }, join(process.cwd(), 'synthetic-policy.log'))
  const write = ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags']
  beforeEach(() => {
    instance('lab', 'tenable-axi'); oldGrant('tenable-axi', { raw_api: 1 })
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'tenable-axi'").run(JSON.stringify({ get: [], write: ['POST **'] }))
  })

  test('in trial a raw change on a Read only instance is refused with READ_ONLY_ACCESS, and allowed on Read/write', () => {
    model('trial'); newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { lab: 'read' } } } })
    expect(() => checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' }))
    newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { lab: 'write' } } } })
    expect(checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toEqual({ readWrites: true, route: 'POST **' })
  })

  test('in trial Raw API needs the role checkbox', () => {
    model('trial'); newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write' } } } })
    expect(() => checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  })

  test('in shadow a raw change on a locked instance records no Raw API mismatch, as the old lock refuses it later', () => {
    model('shadow'); db.prepare("UPDATE credentials SET read_only = 1 WHERE id = 'lab'").run()
    newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { lab: 'write' } } } })
    expect(checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toEqual({ readWrites: true, route: 'POST **' })
    expect(mismatches().filter(m => m.kind === 'raw-write')).toEqual([])
  })

  test('in shadow a role without the Raw API checkbox records the Raw API mismatch once, not a raw change mismatch too', () => {
    model('shadow'); newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: false, instances: { lab: 'write' } } } })
    expect(checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toEqual({ readWrites: true, route: 'POST **' })
    expect(mismatches().map(m => m.kind)).not.toContain('raw-write')
  })

  test('in shadow the old role flag decides', () => {
    model('shadow'); newGrant({ tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { lab: 'read' } } } })
    expect(checkRawApiPolicy(db, 'person', tenable, write, undefined, 'lab')).toEqual({ readWrites: true, route: 'POST **' })
    expect(mismatches()).toEqual([{ userId: 'person', tool: 'tenable-axi', targetId: 'lab', kind: 'raw-write', oldAnswer: 'allowed', newAnswer: 'denied:READ_ONLY_ACCESS' }])
  })
})

describe('Kubernetes sessions', () => {
  beforeEach(() => {
    instance('cluster', 'kubernetes-axi'); oldGrant('kubernetes-axi')
    settings('kubernetes-axi', { allowWrites: true, allowedSessionKinds: ['logs', 'exec'], sessions: { grants: { person: ['logs'] }, lifetimeSeconds: 60, outputBytes: 1024 } })
  })
  const bind = (kind: 'logs' | 'exec' | 'watch') => () => kubernetesBinding(db, owner, 'cluster', kind)

  test('in trial the level and the tool-wide list decide each kind', () => {
    model('trial'); newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'read' } } } })
    expect(bind('logs')).not.toThrow()
    expect(bind('exec')).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' }))
    expect(bind('watch')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. The tool does not allow this action for anyone.' }))
    newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'write' } } } })
    expect(bind('exec')).not.toThrow()
  })

  test('in trial a downgrade while a session is open fails its next re-check', () => {
    model('trial'); newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'write' } } } })
    expect(bind('exec')).not.toThrow()
    newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: {} } } })
    expect(bind('exec')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
    expect(() => kubernetesBinding(db, owner, 'cluster')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  })

  test('in trial an open session is not stopped by a change to the old per-person list', () => {
    model('trial'); newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'read' } } } })
    const opened = kubernetesBinding(db, owner, 'cluster', 'logs').hash
    settings('kubernetes-axi', { allowWrites: true, allowedSessionKinds: ['logs', 'exec'], sessions: { grants: {}, lifetimeSeconds: 60, outputBytes: 1024 } })
    expect(kubernetesBinding(db, owner, 'cluster', 'logs').hash).toBe(opened)
  })

  test('in shadow the per-person list decides', () => {
    model('shadow'); newGrant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { cluster: 'write' } } } })
    expect(bind('exec')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
    expect(mismatches()).toContainEqual({ userId: 'person', tool: 'kubernetes-axi', targetId: 'cluster', kind: 'kubernetes-session:exec', oldAnswer: 'denied:TOOL_NOT_GRANTED', newAnswer: 'allowed' })
  })
})

describe('Shodan', () => {
  const policy = { grants: { person: ['OP-046'] }, perUser: 1, perCredential: 1, total: 1, sessionEvents: 10, totalEvents: 10, sessionBytes: 4096, totalBytes: 4096, retentionSeconds: 60, leaseSeconds: 60 }
  const scans = { grants: { person: ['OP-009'] }, maxScanCredits: 10, maxRequests: 10 }
  const credential = { id: 'shodan', tool: 'shodan-axi' as const, revision: 1 }
  beforeEach(() => {
    instance('shodan', 'shodan-axi'); oldGrant('shodan-axi')
    settings('shodan-axi', { sessions: { ...policy, grants: {} }, scans: { ...scans, grants: {} }, allowedOperations: { streams: ['OP-046'], scans: ['OP-009'] } })
  })

  test('in trial streams need the tool-wide list and Read only, scans need Read/write', () => {
    model('trial'); newGrant({ tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: { shodan: 'read' } } } })
    expect(() => shodanBinding(db, owner, credential, 'OP-046')).not.toThrow()
    expect(() => shodanBinding(db, owner, credential, 'OP-047')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. The tool does not allow this action for anyone.' }))
    expect(() => shodanScanBinding(db, owner, credential, ['OP-009'])).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' }))
    newGrant({ tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: { shodan: 'write' } } } })
    expect(() => shodanScanBinding(db, owner, credential, ['OP-009'])).not.toThrow()
    db.exec("UPDATE credentials SET read_only = 1")
    expect(() => shodanScanBinding(db, owner, credential, ['OP-009'])).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. A role change will not help.' }))
  })

  test('in shadow the per-person lists decide', () => {
    model('shadow'); newGrant({ tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: { shodan: 'write' } } } })
    expect(() => shodanBinding(db, owner, credential, 'OP-046')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
    settings('shodan-axi', { sessions: policy, scans, allowedOperations: { streams: ['OP-046'], scans: ['OP-009'] } })
    expect(() => shodanBinding(db, owner, credential, 'OP-046')).not.toThrow()
  })
})

describe('Proxmox streams', () => {
  test('in trial a downgrade fails the access check the stream re-runs', () => {
    instance('node', 'proxmox-axi'); model('trial'); newGrant({ tools: { 'proxmox-axi': { laterLevel: 'none', rawApi: false, instances: { node: 'write' } } } })
    const access = new ProxmoxAccess(db, { hasInstances: () => true } as never, {} as never, {} as never)
    const stream = { userId: 'person', familyId: 'family', trustRevision: 'none', credential: { id: 'node', tool: 'proxmox-axi' as const, revision: 1 }, operation: 'op' }
    const write = () => checkInstanceChange(db, 'person', 'proxmox-axi', 'node', false, () => true)
    expect(write).not.toThrow()
    newGrant({ tools: { 'proxmox-axi': { laterLevel: 'none', rawApi: false, instances: { node: 'read' } } } })
    expect(write).toThrow(expect.objectContaining({ code: 'READ_ONLY_ACCESS' }))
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
      INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('alpha', 'ordinary', 'a', 0), ('alpha', 'root', 'a-sudo', 1), ('beta', 'ordinary', 'b', 0);
      INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('person', 'beta', 1, 0);`)
    settings('ssh-axi', { allowWrites: true }); oldGrant('ssh-axi')
  })
  const listed = (sudo = false) => () => sshBinding(db, hosts, owner, 'alpha', sudo)

  test('in trial the role lists the host and opens connections, the sudo tick adds sudo, and a hidden host is not found', () => {
    model('trial'); newGrant({ sshHosts: { alpha: { sudo: false } } })
    expect(hosts.list('person').map(h => h.id)).toEqual(['alpha'])
    expect(listed()).not.toThrow()
    expect(listed(true)).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    expect(() => sshBinding(db, hosts, owner, 'beta')).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    newGrant({ sshHosts: { alpha: { sudo: true } } })
    expect(listed(true)).not.toThrow()
  })

  test('in trial a host lock and the process setting block commands with what decided, never connections', () => {
    model('trial'); newGrant({ sshHosts: { alpha: { sudo: false } } })
    expect(() => checkSshCommand(db, 'person', 'alpha', false, {})).not.toThrow()
    expect(() => checkSshCommand(db, 'person', 'alpha', false, { SSH_AXI_READ_ONLY: 'true' })).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. The tool does not allow this action for anyone.' }))
    db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'alpha'")
    expect(() => checkSshCommand(db, 'person', 'alpha', false, {})).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', message: 'This host is locked read only, so commands cannot run on it.' }))
    expect(listed()).not.toThrow()
    expect(() => checkSshCommand(db, 'person', 'beta', false, {})).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
  })

  test('in trial a downgrade while a connection is open fails its every-second re-check', () => {
    model('trial'); newGrant({ sshHosts: { alpha: { sudo: true } } })
    const ordinary = sshBinding(db, hosts, owner, 'alpha').hash
    expect(listed(true)).not.toThrow()
    newGrant({ sshHosts: { alpha: { sudo: false } } })
    expect(sshBinding(db, hosts, owner, 'alpha').hash).toBe(ordinary)
    expect(listed(true)).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    newGrant({ sshHosts: {} })
    expect(listed()).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  })

  test('in trial the token page offers SSH commands only while some host can run them', () => {
    model('trial'); newGrant({ sshHosts: { alpha: { sudo: false } } })
    const commands = () => accountTokens(db, { user_id: 'person' } as BrowserSession, [createSshAdapter(hosts, '/synthetic/writes.log')]).choices[0].commands
    expect(commands()).toContain('exec')
    vi.stubEnv('SSH_AXI_READ_ONLY', 'true')
    try { expect(commands()).not.toContain('exec') } finally { vi.unstubAllEnvs() }
    db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'alpha'")
    expect(commands()).not.toContain('exec')
    expect(commands()).toContain('host list')
  })

  test('in shadow the per-person grants decide, and each host listed differently is recorded', () => {
    model('shadow'); newGrant({ sshHosts: { alpha: { sudo: false } } })
    expect(hosts.list('person').map(h => h.id)).toEqual(['beta'])
    expect(mismatches()).toEqual(expect.arrayContaining([
      { userId: 'person', tool: 'ssh-axi', targetId: 'alpha', kind: 'ssh-list', oldAnswer: 'denied', newAnswer: 'allowed' },
      { userId: 'person', tool: 'ssh-axi', targetId: 'beta', kind: 'ssh-list', oldAnswer: 'allowed', newAnswer: 'denied' },
    ]))
  })
})
