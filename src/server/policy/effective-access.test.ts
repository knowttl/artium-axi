import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { nativeSettingsSchemas, toolSchema } from '../../shared/api.js'
import { giteaWriteOperations } from '../../shared/gitea-writes.js'
import { createAdoAdapter } from '../adapters/ado.js'
import { createAwxAdapter } from '../adapters/awx.js'
import { createAzAdapter } from '../adapters/az.js'
import { createGhAdapter } from '../adapters/gh.js'
import { writePolicies } from '../admin/tools.js'
import { createKubernetesAdapter } from '../adapters/kubernetes.js'
import { checkpointWritePolicy, createBeyondtrustAdapter, createCheckpointAdapter, createFalconAdapter, createGiteaAdapter, createHaAdapter, createHybridAdapter, createLdapAdapter, createMgAdapter, createShodanAdapter, createTechnitiumAdapter, createTenableAdapter, createUnifiAdapter, createVectraAdapter,
  vectraWritePolicy } from '../adapters/standard.js'
import { createProxmoxAdapter } from '../adapters/proxmox.js'
import { migrate } from '../store/db.js'
import { replaceRoleAccess, setPersonRole, type AccessLevel, type InstanceTool, type RoleAccess } from '../store/role-access.js'
import { effectiveAccess, hasTool, rawApiCapabilities, toolWriteCatalogues, type AccessDecider } from './policy.js'

// Every expected answer below is written from the proposal's tables (sections 2.1, 2.4 and 6.2), not computed.

let db: Database.Database
beforeEach(() => {
  db = new Database(':memory:'); db.pragma('foreign_keys = ON'); migrate(db)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash) VALUES ('person', 'person', 'Person', 'h');
    INSERT INTO roles (id, name) VALUES ('role', 'Role'), ('other', 'Other');`)
  for (const tool of toolSchema.options) db.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES (?, 1, 'v')").run(tool)
  setPersonRole(db, 'person', { roleId: 'role', ruleId: null })
})
afterEach(() => { db.close() })

const instance = (id: string, tool: InstanceTool, { enabled = true, locked = false } = {}) => db.prepare(`INSERT INTO credentials (id, tool, name, enabled, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag)
  VALUES (?, ?, ?, ?, ?, 1, 'k', zeroblob(12), x'00', zeroblob(16))`).run(id, tool, id, Number(enabled), Number(locked))
const settings = (tool: string, value: unknown) => db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(value), tool)
const rawApiMode = (tool: string, mode: string, routes?: { get: string[]; write: string[] }) => db.prepare('UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(mode, routes ? JSON.stringify(routes) : null, tool)
const grant = (access: Partial<RoleAccess>, roleId = 'role') => replaceRoleAccess(db, roleId, { tools: {}, sshHosts: {}, ...access }, null, 1000)
const giteaWrites = { writes: { allowWrites: true, operations: [giteaWriteOperations[0]] } }

interface InstanceCase {
  name: string; tool?: InstanceTool; role?: AccessLevel | 'no-role'; rawApi?: boolean; toolOn?: boolean; instanceOn?: boolean; locked?: boolean
  toolSettings?: unknown; mode?: string; routes?: { get: string[]; write: string[] }; person?: 'enabled' | 'disabled' | 'archived'
  expect: [AccessLevel, AccessDecider, AccessLevel, AccessDecider]
}
const instanceGrid: InstanceCase[] = [
  { name: 'Read/write on a writable instance gives listed changes and raw changes', expect: ['write', 'role', 'write', 'role'] },
  { name: 'Read only gives reads and raw reads only', role: 'read', expect: ['read', 'role', 'read', 'role'] },
  { name: 'No row on the instance is No access', role: 'none', expect: ['none', 'role', 'none', 'role'] },
  { name: 'A person with no role has nothing', role: 'no-role', expect: ['none', 'no-role', 'none', 'no-role'] },
  { name: 'A lock lowers Read/write to Read only', locked: true, expect: ['read', 'instance-lock', 'read', 'instance-lock'] },
  { name: 'A lock does not decide when the role already gives Read only', role: 'read', locked: true, expect: ['read', 'role', 'read', 'role'] },
  { name: 'Named writes off lowers the level but raw changes follow the Raw API mode (I13)', toolSettings: { writes: { ...giteaWrites.writes, allowWrites: false } }, expect: ['read', 'tool-limit', 'write', 'role'] },
  { name: 'Raw API mode Read caps raw at reads', mode: 'read', expect: ['write', 'role', 'read', 'tool-limit'] },
  { name: 'Raw API mode Off removes raw calls', mode: 'off', expect: ['write', 'role', 'none', 'tool-limit'] },
  { name: 'Raw API needs the role checkbox', rawApi: false, expect: ['write', 'role', 'none', 'role'] },
  { name: 'Raw API checkbox on Read only gives raw reads only', role: 'read', mode: 'read-writes', routes: { get: [], write: ['POST **'] }, expect: ['read', 'role', 'read', 'role'] },
  { name: 'A tool turned off reaches nobody', toolOn: false, expect: ['none', 'tool-off', 'none', 'tool-off'] },
  { name: 'An instance turned off reaches nobody', instanceOn: false, expect: ['none', 'instance-off', 'none', 'instance-off'] },
  { name: 'Tool off is named before instance off and the lock', toolOn: false, instanceOn: false, locked: true, expect: ['none', 'tool-off', 'none', 'tool-off'] },
  { name: 'A disabled person has nothing', person: 'disabled', expect: ['none', 'person-disabled', 'none', 'person-disabled'] },
  { name: 'An archived person has nothing', person: 'archived', expect: ['none', 'person-disabled', 'none', 'person-disabled'] },
  { name: 'A disabled person with no role is reported as no role', person: 'disabled', role: 'no-role', expect: ['none', 'no-role', 'none', 'no-role'] },
  { name: 'The role decides when it gives No access even with the tool off', role: 'none', toolOn: false, expect: ['none', 'role', 'none', 'role'] },
  { name: 'Read only with the tool off is decided by the tool', role: 'read', toolOn: false, expect: ['none', 'tool-off', 'none', 'tool-off'] },
  { name: 'The lock is named before the tool limit', locked: true, toolSettings: {}, expect: ['read', 'instance-lock', 'read', 'instance-lock'] },
  { name: 'GitHub offers raw reads only', tool: 'gh-axi', toolSettings: { writes: { allowWrites: true, operations: ['issue create'] } }, expect: ['write', 'role', 'read', 'tool-limit'] },
  { name: 'A tool with no change actions offers Read only and no raw calls', tool: 'ldap-axi', toolSettings: {}, mode: 'off', expect: ['read', 'tool-limit', 'none', 'tool-limit'] },
  { name: 'Writes on with an empty Safety limits list allow no change', tool: 'proxmox-axi', toolSettings: { hostWrites: { allowWrites: true, operations: [] } }, mode: 'off', expect: ['read', 'tool-limit', 'none', 'tool-limit'] },
  { name: 'A tool with no Raw API names the tool limit for raw calls, not the role', tool: 'shodan-axi', role: 'none', toolSettings: {}, expect: ['none', 'role', 'none', 'tool-limit'] },
  { name: 'Falcon identity graphql writes need no switch or list, so Read/write stays usable with only raw write listed', tool: 'falcon-axi', toolSettings: { writes: { allowWrites: true, operations: ['raw write'] } }, expect: ['write', 'role', 'write', 'role'] },
  { name: 'Tenable raw-write alone is not a named change', tool: 'tenable-axi', toolSettings: { writes: { allowWrites: true, operations: ['raw-write'] } }, expect: ['read', 'tool-limit', 'write', 'role'] },
  { name: 'A Vectra name outside its write catalogue is not a named change', tool: 'vectra-axi', toolSettings: { writes: { allowWrites: true, operations: ['notes.set'] } }, expect: ['read', 'tool-limit', 'write', 'role'] },
  { name: 'A Vectra catalogue name is a named change', tool: 'vectra-axi', toolSettings: { writes: { allowWrites: true, operations: ['qux.account.note.add'] } }, expect: ['write', 'role', 'write', 'role'] },
  { name: 'A Check Point event action name is a supported dynamic change', tool: 'checkpoint-axi', toolSettings: { writes: { allowWrites: true, operations: ['event.action.release'] } }, expect: ['write', 'role', 'none', 'tool-limit'] },
  { name: 'A Check Point name outside its catalogue is not a named change', tool: 'checkpoint-axi', toolSettings: { writes: { allowWrites: true, operations: ['email.release'] } }, expect: ['read', 'tool-limit', 'none', 'tool-limit'] },
]

describe('instance levels', () => {
  test.each(instanceGrid)('$name', c => {
    const tool = c.tool ?? 'gitea-axi'
    instance('target', tool, { enabled: c.instanceOn ?? true, locked: c.locked ?? false })
    settings(tool, c.toolSettings ?? giteaWrites); rawApiMode(tool, c.mode ?? 'read-writes', c.routes)
    if (c.toolOn === false) db.prepare('UPDATE tools SET enabled = 0 WHERE name = ?').run(tool)
    if (c.person === 'disabled') db.exec("UPDATE users SET disabled = 1 WHERE id = 'person'")
    if (c.person === 'archived') db.exec("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'person'")
    const role = c.role ?? 'write'
    if (role === 'no-role') setPersonRole(db, 'person', null)
    grant({ tools: { [tool]: { laterLevel: 'none', rawApi: c.rawApi ?? true, instances: role === 'read' || role === 'write' ? { target: role } : {} } } })
    const access = effectiveAccess(db, 'person', tool, 'target')
    expect([access?.level, access?.decidedBy, access?.rawApi.level, access?.rawApi.decidedBy]).toEqual(c.expect)
    expect(access?.roleLevel).toBe(role === 'read' || role === 'write' ? role : 'none')
  })

  test('"instances added later" never counts at enforcement time', () => {
    instance('target', 'gitea-axi'); settings('gitea-axi', giteaWrites); rawApiMode('gitea-axi', 'read-writes')
    grant({ tools: { 'gitea-axi': { laterLevel: 'write', rawApi: true, instances: {} } } })
    expect(effectiveAccess(db, 'person', 'gitea-axi', 'target')).toMatchObject({ level: 'none', roleLevel: 'none', decidedBy: 'role', rawApi: { level: 'none', decidedBy: 'role' } })
  })

  test('one role per person: another role\'s level does not apply', () => {
    instance('target', 'gitea-axi'); settings('gitea-axi', giteaWrites)
    grant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { target: 'write' } } } }, 'other')
    expect(effectiveAccess(db, 'person', 'gitea-axi', 'target')).toMatchObject({ level: 'none', decidedBy: 'role' })
  })

  test('an unknown person, an unknown instance or an instance of another tool is not found', () => {
    instance('target', 'gitea-axi')
    expect(effectiveAccess(db, 'missing', 'gitea-axi', 'target')).toBeUndefined()
    expect(effectiveAccess(db, 'person', 'gitea-axi', 'missing')).toBeUndefined()
    expect(effectiveAccess(db, 'person', 'falcon-axi', 'target')).toBeUndefined()
  })
})

describe('Kubernetes sessions follow the level and the tool-wide list', () => {
  const kinds = ['watch', 'exec', 'logs', 'port-forward']
  test.each([
    { name: 'Read/write gives every listed kind', role: 'write', expect: ['write', 'role', ['watch', 'exec', 'logs', 'port-forward']] },
    { name: 'Read only gives watch and logs', role: 'read', expect: ['read', 'role', ['watch', 'logs']] },
    { name: 'A lock leaves watch and logs', role: 'write', locked: true, expect: ['read', 'instance-lock', ['watch', 'logs']] },
    { name: 'Writes off leaves watch and logs', role: 'write', allowWrites: false, expect: ['read', 'tool-limit', ['watch', 'logs']] },
    { name: 'An empty list gives no sessions', role: 'write', list: [], expect: ['write', 'role', []] },
    { name: 'No access gives no sessions', role: 'none', expect: ['none', 'role', []] },
  ] as const)('$name', c => {
    instance('cluster', 'kubernetes-axi', { locked: 'locked' in c && c.locked })
    settings('kubernetes-axi', { allowWrites: 'allowWrites' in c ? c.allowWrites : true, allowedSessionKinds: 'list' in c ? c.list : kinds })
    grant({ tools: { 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: c.role === 'none' ? {} : { cluster: c.role } } } })
    const a = effectiveAccess(db, 'person', 'kubernetes-axi', 'cluster')
    expect([a?.level, a?.decidedBy, a?.kubernetesSessions]).toEqual(c.expect)
  })
})

describe('Shodan operations follow the level and the tool-wide list', () => {
  // OP-046 is the alert stream, OP-009 scan submit, OP-013 alert create and CLI-005 download, from tools/inventories/shodan-axi.json.
  const all = { streams: ['OP-046'], scans: ['OP-009'], writes: ['OP-013'], exports: ['CLI-005'] }, none = { streams: [], scans: [], writes: [], exports: [] }
  test.each([
    { name: 'Read/write gives streams, scans, changes and exports', role: 'write', expect: ['write', 'role', all] },
    { name: 'Read only gives streams only', role: 'read', expect: ['read', 'role', { ...none, streams: ['OP-046'] }] },
    { name: 'A lock leaves streams only', role: 'write', locked: true, expect: ['read', 'instance-lock', { ...none, streams: ['OP-046'] }] },
    { name: 'A list with only streams allows no change', role: 'write', list: { streams: ['OP-046'] }, expect: ['read', 'tool-limit', { ...none, streams: ['OP-046'] }] },
    { name: 'A stored stream code under scans fails closed', role: 'write', list: { streams: ['OP-046'], scans: ['OP-046'] }, expect: ['read', 'tool-limit', none] },
    { name: 'No access gives nothing', role: 'none', expect: ['none', 'role', none] },
  ] as const)('$name', c => {
    instance('shodan', 'shodan-axi', { locked: 'locked' in c && c.locked })
    settings('shodan-axi', { allowedOperations: 'list' in c ? c.list : all })
    grant({ tools: { 'shodan-axi': { laterLevel: 'none', rawApi: false, instances: c.role === 'none' ? {} : { shodan: c.role } } } })
    const a = effectiveAccess(db, 'person', 'shodan-axi', 'shodan')
    expect([a?.level, a?.decidedBy, a?.shodanOperations]).toEqual(c.expect)
  })
})

describe('SSH hosts', () => {
  interface SshCase {
    name: string; row?: 'sudo' | 'plain' | 'none' | 'no-role'; hostOn?: boolean; locked?: boolean; toolOn?: boolean; allowWrites?: boolean; env?: NodeJS.ProcessEnv
    accounts?: 'both' | 'ordinary' | 'sudo'; person?: 'disabled'
    // ordinary list, connect, command, then sudo list, connect, command. "+" allowed, "-" denied, then what decided.
    expect: [string, string, string, string, string, string]
  }
  const all = (a: string): SshCase['expect'] => [a, a, a, a, a, a]
  const grid: SshCase[] = [
    { name: 'Read/write with sudo uses both accounts', expect: all('+role') },
    { name: 'Read/write without sudo uses the ordinary account only', row: 'plain', expect: ['+role', '+role', '+role', '-role', '-role', '-role'] },
    { name: 'No row is No access', row: 'none', expect: all('-role') },
    { name: 'No role is nothing', row: 'no-role', expect: all('-no-role') },
    { name: 'A lock blocks commands, not listing or connections', locked: true, expect: ['+role', '+role', '-instance-lock', '+role', '+role', '-instance-lock'] },
    { name: 'SSH_AXI_READ_ONLY blocks commands as a tool limit', env: { SSH_AXI_READ_ONLY: '1' }, expect: ['+role', '+role', '-tool-limit', '+role', '+role', '-tool-limit'] },
    { name: 'SSH_AXI_READ_ONLY=false blocks nothing', env: { SSH_AXI_READ_ONLY: 'false' }, expect: all('+role') },
    { name: 'The SSH tool write switch does not block commands, as today', allowWrites: false, expect: all('+role') },
    { name: 'Unset tool settings block nothing', allowWrites: undefined, expect: all('+role') },
    { name: 'A sudo tick without a sudo account on the host gives no sudo', accounts: 'ordinary', expect: ['+role', '+role', '+role', '-no-sudo-account', '-no-sudo-account', '-no-sudo-account'] },
    { name: 'No sudo tick is decided by the role even without a sudo account', row: 'plain', accounts: 'ordinary', expect: ['+role', '+role', '+role', '-role', '-role', '-role'] },
    { name: 'A host turned off reaches nobody', hostOn: false, expect: all('-instance-off') },
    { name: 'The SSH tool turned off reaches nobody', toolOn: false, expect: all('-tool-off') },
    { name: 'A disabled person has nothing', person: 'disabled', expect: all('-person-disabled') },
    { name: 'A missing sudo account is named before the lock', locked: true, accounts: 'ordinary', expect: ['+role', '+role', '-instance-lock', '-no-sudo-account', '-no-sudo-account', '-no-sudo-account'] },
    { name: 'A host with only a sudo account is not listed but offers sudo', accounts: 'sudo', expect: ['-no-ordinary-account', '-no-ordinary-account', '-no-ordinary-account', '-no-ordinary-account', '+role', '+role'] },
  ]
  const host = ({ enabled = true, locked = false, accounts = 'both' as SshCase['accounts'] } = {}) => {
    db.prepare("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('host', '192.0.2.10', 22, '[]', '[]', ?, ?)").run(Number(enabled), Number(locked))
    db.exec("INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('plain-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 1), ('sudo-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 1)")
    if (accounts !== 'sudo') db.exec("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('host', 'synthetic', 'plain-key', 0)")
    if (accounts !== 'ordinary') db.exec("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('host', 'synthetic-admin', 'sudo-key', 1)")
  }
  test.each(grid)('$name', c => {
    host({ enabled: c.hostOn ?? true, locked: c.locked ?? false, accounts: c.accounts ?? 'both' })
    settings('ssh-axi', c.allowWrites === undefined ? {} : { allowWrites: c.allowWrites })
    if (c.toolOn === false) db.exec("UPDATE tools SET enabled = 0 WHERE name = 'ssh-axi'")
    if (c.person === 'disabled') db.exec("UPDATE users SET disabled = 1 WHERE id = 'person'")
    const row = c.row ?? 'sudo'
    if (row === 'no-role') setPersonRole(db, 'person', null)
    grant({ sshHosts: row === 'sudo' || row === 'plain' ? { host: { sudo: row === 'sudo' } } : {} })
    const a = effectiveAccess(db, 'person', 'ssh-axi', 'host', c.env ?? {})!
    const show = (x: { allowed: boolean; decidedBy: string }) => `${x.allowed ? '+' : '-'}${x.decidedBy}`
    expect([a.ordinary.list, a.ordinary.connect, a.ordinary.command, a.sudo.list, a.sudo.connect, a.sudo.command].map(show)).toEqual(c.expect)
    expect([a.roleLevel, a.roleSudo]).toEqual([row === 'sudo' || row === 'plain' ? 'write' : 'none', row === 'sudo'])
  })

  test('an unknown host is not found', () => { expect(effectiveAccess(db, 'person', 'ssh-axi', 'missing', {})).toBeUndefined() })
})

describe('hasTool', () => {
  test('a level on an existing instance counts, whether or not it is turned on', () => {
    instance('off', 'gitea-axi', { enabled: false })
    grant({ tools: { 'gitea-axi': { laterLevel: 'none', rawApi: false, instances: { off: 'read' } } } })
    expect(hasTool(db, 'person', 'gitea-axi')).toBe(true)
    expect(hasTool(db, 'person', 'falcon-axi')).toBe(false)
  })
  test('"added later" and the Raw API checkbox alone do not count', () => {
    instance('lab', 'gitea-axi')
    grant({ tools: { 'gitea-axi': { laterLevel: 'write', rawApi: true, instances: {} } } })
    expect(hasTool(db, 'person', 'gitea-axi')).toBe(false)
  })
  test('an SSH host row counts, whether or not the host is turned on, and a person with no role has no tool', () => {
    db.exec("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled) VALUES ('host', '192.0.2.10', 22, '[]', '[]', 0)")
    expect(hasTool(db, 'person', 'ssh-axi')).toBe(false)
    grant({ sshHosts: { host: { sudo: false } } })
    expect(hasTool(db, 'person', 'ssh-axi')).toBe(true)
    setPersonRole(db, 'person', null)
    expect(hasTool(db, 'person', 'ssh-axi')).toBe(false)
  })
})

test('the raw API capability table matches every adapter', async () => {
  const source = { getCredential: async () => ({}) }, log = join(process.cwd(), 'synthetic-policy.log')
  const adapters = [createAdoAdapter(source), createAwxAdapter(source), createAzAdapter(source, log), createBeyondtrustAdapter(source, log), createCheckpointAdapter(source, log),
    createFalconAdapter(source, log), createGhAdapter(source), createGiteaAdapter(source, log), createHaAdapter(source, log), createHybridAdapter(source, log), createLdapAdapter(source),
    createMgAdapter(source, log), createProxmoxAdapter(source, log), createShodanAdapter(source), createTechnitiumAdapter(source, log), createTenableAdapter(source, log), createUnifiAdapter(source, log), createVectraAdapter(source, log),
    await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))]
  const actual = Object.fromEntries(adapters.filter(a => a.rawApi).map(a => [a.name, { writes: a.rawApi!.writes, openWrites: Boolean(a.rawApi!.writes && a.openPassthroughs?.length) }]))
  expect(rawApiCapabilities).toEqual(actual)
})

test('the write catalogues match every adapter write policy', () => {
  const sorted = (a: readonly string[] | null | undefined) => [...a ?? []].sort()
  const withCatalogue = Object.entries(writePolicies).filter(([, p]) => p.read({}).supportedOperations !== null)
  expect(Object.fromEntries(Object.keys(toolWriteCatalogues).map(t => [t, sorted(toolWriteCatalogues[t as keyof typeof toolWriteCatalogues])])))
    .toEqual(Object.fromEntries(withCatalogue.map(([t, p]) => [t, sorted(p.read({}).supportedOperations)])))
  const dynamic = checkpointWritePolicy.read({ writes: { allowWrites: true, operations: ['event.action.release', 'email.release'] } }).supportedOperations
  expect([dynamic?.includes('event.action.release'), dynamic?.includes('email.release')]).toEqual([true, false])
})

test('the Shodan writes list accepts every code a write command needs, including OP-040 for alert domain', () => {
  const parse = (writes: string[]) => nativeSettingsSchemas['shodan-axi'].safeParse({ allowedOperations: { writes } }).success
  expect([parse(['OP-013', 'OP-019', 'OP-040']), parse(['OP-046'])]).toEqual([true, false])
})
