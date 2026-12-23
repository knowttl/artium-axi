import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, beforeAll, beforeEach, expect, test } from 'vitest'
import { accessMigrationAdapters, oldRecords } from '../../../test/fixtures/access-migration.js'
import { toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { writePolicies } from '../admin/tools.js'
import type { Adapter } from '../adapters/types.js'
import { createSshAdapter } from '../adapters/ssh.js'
import { authorizeDelegatedOperation, delegatedDiscovery } from '../auth/delegations.js'
import { SharedIdentityResolver, checkRawApiCall, checkSshCommand, checkToolPolicy, effectiveAccess, instanceGranted, kubernetesBinding, rawApiGranted, roleWriteGranted, shodanBinding, shodanScanBinding, sshHostChangeable, sshHostReached } from '../policy/policy.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import { protectedCommand } from '../policy/credential-commands.js'
import { requestToolSettings, toolLimits } from '../policy/tool-limits.js'
import { storedToolSettings, toolSettings } from '../policy/tool-settings.js'
import { migrate, openStore, validateSchema, type ToolName } from './db.js'
import { EnvironmentKeyProvider } from './key-provider.js'
import { accessModels, type InstanceTool } from './role-access.js'
import { ACCESS_MIGRATION_SQL, ACCESS_MISMATCHES_SQL, ACCESS_MODEL_SQL, ACCESS_RESTORE_REVIEW_SQL, BASELINE_SCHEMA, COMMAND_RESTRICTIONS_VERSION } from './schema.js'
import { hasSshConfiguration, SshHosts } from './ssh-hosts.js'

let adapters: Adapter<unknown>[], db: Database.Database
beforeAll(async () => { adapters = [...await accessMigrationAdapters(), createSshAdapter({} as never, '/tmp/unused.log')] })
afterEach(() => db.close())

/** A store at the last version before "Restrict commands", with every tool enabled. */
function storeAtVersion46(file = ':memory:') {
  const d = new Database(file); d.pragma('foreign_keys = ON')
  d.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)'); d.exec(BASELINE_SCHEMA)
  for (const [version, sql] of [[43, ACCESS_MODEL_SQL], [44, ACCESS_MIGRATION_SQL], [45, ACCESS_MISMATCHES_SQL], [46, ACCESS_RESTORE_REVIEW_SQL]] as const) { d.exec(sql); d.prepare('INSERT INTO migrations (version) VALUES (?)').run(version) }
  for (const tool of toolSchema.options) d.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES (?, 1, 'v')").run(tool)
  d.exec("INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('admin', 'admin', 'Admin', 'h', 1, 0); INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test')")
  return d
}

const roles = ['reader', 'writer', 'mixed', 'raw-reader'] as const
const people = [...roles.map(r => `has-${r}`), 'no-role', 'disabled-writer'] as const
/**
 * A generated matrix of every instance tool, each with an unlocked, a locked and a turned-off instance, and settings that differ by tool:
 * writes off, one allowed operation or every allowed operation, each Raw API mode, with and without routes, and the tool itself on or off.
 * Roles are given in both models: Read only, Read/write with Raw API, Read/write on one instance and Read on the others, and Read with Raw API.
 * Kubernetes session kinds, Shodan streams and scans and SSH hosts with and without sudo, locked, off and without a sudo account are given in both models too.
 */
function seedMatrix(d: Database.Database) {
  const seed = oldRecords(d), run = (sql: string, ...args: unknown[]) => d.prepare(sql).run(...args)
  for (const p of people) { seed.person(p, { disabled: p === 'disabled-writer' }); run('INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES (?, ?, 0, 9999999999999)', `family-${p}`, p) }
  for (const r of roles) seed.role(r)
  const tools = adapters.map(a => a.name).filter((t): t is InstanceTool => t !== 'ssh-axi' && t !== 'rest-axi')
  tools.forEach((tool, i) => {
    const ids = { open: `${tool}-open`, locked: `${tool}-locked`, off: `${tool}-off` }
    seed.instance(ids.open, tool); seed.instance(ids.locked, tool, { locked: true }); seed.instance(ids.off, tool, { enabled: false })
    const policy = writePolicies[tool as keyof typeof writePolicies] as typeof writePolicies['gitea-axi'] | undefined, state = policy?.read({}), ops = state?.supportedOperations
    if (policy && state?.capable && i % 3 !== 0) seed.settings(tool, policy.update({}, { enabled: true, operations: ops ? (i % 3 === 1 ? ops.slice(0, 1) : ops.slice(0, 64)) : undefined, expectedRevision: 1 }))
    seed.rawApi(tool, (['off', 'read', 'read-writes'] as const)[i % 3]!, i % 2 ? { get: ['x/*'], write: ['POST x/*', 'DELETE x/*'] } : undefined)
    if (i % 7 === 6) seed.toolOff(tool)
    seed.roleTool('reader', tool); seed.roleTool('writer', tool, { rawApi: true, writes: true }); seed.roleTool('mixed', tool, { instances: [ids.open], writes: true }); seed.roleTool('raw-reader', tool, { rawApi: true })
    for (const [role, level, raw] of [['reader', 'read', 0], ['writer', 'write', 1], ['raw-reader', 'read', 1], ['mixed', 'read', 0]] as const) {
      run('INSERT INTO role_tool_access (role_id, tool, later_level, raw_api) VALUES (?, ?, ?, ?)', role, tool, level, raw)
      for (const id of Object.values(ids)) run('INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES (?, ?, ?, ?)', role, tool, id, role === 'mixed' && id === ids.open ? 'write' : level)
    }
  })
  // The Kubernetes session kinds and Shodan operations: the old model's per-person grants and the role model's tool-wide lists.
  seed.settings('kubernetes-axi', { allowedSessionKinds: ['logs', 'exec'], sessions: { grants: { 'has-writer': ['logs', 'exec'], 'has-reader': ['logs'], 'has-mixed': ['exec'] }, lifetimeSeconds: 60, outputBytes: 1024 } })
  seed.shodanGrants({ streams: { 'has-writer': ['OP-046'], 'has-reader': ['OP-046'] }, scans: { 'has-writer': ['OP-009'], 'has-mixed': ['OP-009'] } })
  seed.settings('shodan-axi', { allowedOperations: { streams: ['OP-046'], scans: ['OP-009'] } })
  seed.roleTool('writer', 'ssh-axi'); seed.roleTool('mixed', 'ssh-axi')
  for (const [host, options] of [['h-open', {}], ['h-locked', { locked: true }], ['h-off', { enabled: false }], ['h-ordinary-only', { sudoAccount: false }]] as const) {
    seed.host(host, options)
    seed.sshGrant('has-writer', host, true); seed.sshGrant('has-mixed', host, false)
    for (const [role, sudo] of [['writer', 1], ['mixed', 0]] as const) run('INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES (?, ?, ?)', role, host, sudo)
  }
  for (const r of roles) { seed.hold(`has-${r}`, r); run('UPDATE users SET role_id = ? WHERE id = ?', r, `has-${r}`) }
  seed.hold('disabled-writer', 'writer'); run("UPDATE users SET role_id = 'writer' WHERE id = 'disabled-writer'")
  return tools
}

const outcome = (fn: () => unknown) => { try { const v = fn(); return v === undefined ? 'allowed' : v } catch (e) { return `denied:${e instanceof ArtiumError ? e.code : String(e)}` } }
type Routes = Partial<Record<'commands' | 'writeCommands' | 'workflows' | 'managedCommands' | 'streamCommands', readonly { command: string }[]>>
const commandSample = (tool: ToolName) => (['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const)
  .flatMap(section => ((toolManifests[tool] as Routes)[section] ?? []).map(c => c.command).filter((_, i, all) => all.length <= 40 || i % Math.ceil(all.length / 40) === 0))

const rawCall = (method: string, path: string) => ({ method, path, query: [], bodySha256: '', bodyBytes: 0 })
const tokenHolders = ['has-writer', 'has-mixed', 'has-reader', 'no-role'] as const
/**
 * Delegated token scopes, each for the holders it names or for every holder: every tool but Proxmox and Kubernetes read only and read-write, an instance scope, exact command picks and credential commands.
 * Kubernetes discovery is the slow part, so only the credential scope enumerates it, for one holder with a mix of roles.
 */
type TokenScope = { tools: { tool: ToolName; instances?: string[]; commands?: string[] }[] }
const tokenScopes = (tools: readonly InstanceTool[]): [string, TokenScope, boolean, (readonly string[])?][] => {
  const wide = tools.filter(t => t !== 'proxmox-axi' && t !== 'kubernetes-axi').map(tool => ({ tool }))
  return [
    ['wide read', { tools: wide }, true, ['has-writer', 'has-reader', 'p']],
    ['wide write', { tools: wide }, false, ['has-writer', 'has-reader', 'p']],
    ['instance', { tools: [{ tool: 'gitea-axi', instances: ['gitea-axi-open'] }, { tool: 'proxmox-axi', instances: ['proxmox-axi-locked'] }] }, false],
    ['exact', { tools: [{ tool: 'gitea-axi', commands: ['repo list', 'issue create'] }, { tool: 'ha-axi', commands: ['states list', 'states set'] }] }, false],
    ['credential', { tools: [{ tool: 'technitium-axi', commands: ['user create-token'] }, { tool: 'kubernetes-axi', commands: ['create token'] }, { tool: 'awx-axi', commands: ['user token-create'] }] }, false, ['has-mixed', 'p']],
  ]
}
const tokenOperations: [ToolName, string, 'read' | 'write', string | undefined][] = [
  ['gitea-axi', 'repo list', 'read', undefined], ['gitea-axi', 'issue create', 'write', 'gitea-axi-open'], ['gitea-axi', 'issue create', 'write', 'gitea-axi-locked'], ['ha-axi', 'states set', 'write', undefined],
  ['technitium-axi', 'user create-token', 'write', undefined], ['kubernetes-axi', 'create token', 'write', undefined], ['awx-axi', 'user token-create', 'write', undefined], ['proxmox-axi', 'get /version', 'read', 'proxmox-axi-locked'],
]

/** Every access answer the matrix covers: per person and instance or host, per tool and command, and per delegated token, in each access model. */
function accessMatrix(d: Database.Database, tools: readonly InstanceTool[], persons: readonly string[] = people, holders: readonly string[] = tokenHolders) {
  const answers: Record<string, unknown> = {}, adapterOf = new Map(adapters.map(a => [a.name, a]))
  for (const tool of [...tools, 'ssh-axi' as const]) {
    const adapter = adapterOf.get(tool)!
    for (const command of commandSample(tool)) answers[`${tool} ${command}`] = outcome(() => { const args = command.split(' '), l = toolLimits(adapter, args, undefined, requestToolSettings(d, adapter, args, undefined).native); return { change: l.change, refusal: l.refusal instanceof ArtiumError ? l.refusal.code : l.refusal === undefined ? null : 'other', dependsOn: l.dependsOn ?? null } })
  }
  for (const model of accessModels) {
    d.prepare('UPDATE access_settings SET access_model = ?').run(model);
    for (const tool of tools) {
      const adapter = adapterOf.get(tool)!
      for (const person of persons) {
        answers[`${model} ${person} ${tool}`] = outcome(() => checkToolPolicy(d, person, tool))
        for (const id of [`${tool}-open`, `${tool}-locked`, `${tool}-off`]) answers[`${model} ${person} ${id}`] = {
          effective: effectiveAccess(d, person, tool, id), instance: outcome(() => instanceGranted(d, person, tool, id)), rawApi: outcome(() => rawApiGranted(d, person, tool, id)), roleWrite: outcome(() => roleWriteGranted(d, person, tool, id)),
          policy: outcome(() => checkToolPolicy(d, person, tool, id)),
          rawRead: outcome(() => checkRawApiCall(d, person, adapter, 'read', false, id, rawCall('GET', 'x/y'))),
          rawWrites: [rawCall('POST', 'x/y'), rawCall('DELETE', 'x/y'), rawCall('DELETE', 'z/y')].map(call => outcome(() => checkRawApiCall(d, person, adapter, 'write', false, id, call))),
          ...(tool === 'kubernetes-axi' ? { sessions: kubernetesSessionKind.options.map(kind => outcome(() => kubernetesBinding(d, { user: person, family: `family-${person}` }, id, kind).hash)) } : {}),
          ...(tool === 'shodan-axi' ? { stream: outcome(() => shodanBinding(d, { user: person, family: `family-${person}` }, { id, tool, revision: 1 }, 'OP-046').hash), scan: outcome(() => shodanScanBinding(d, { user: person, family: `family-${person}` }, { id, tool, revision: 1 }, ['OP-009']).hash) } : {}),
        }
      }
    }
    for (const person of persons) {
      const sshHosts = new SshHosts(d, {} as never)
      answers[`${model} ${person} ssh-axi`] = { policy: outcome(() => checkToolPolicy(d, person, 'ssh-axi')), configured: hasSshConfiguration(d, person), listed: sshHosts.list(person).map(h => h.id) }
      for (const host of ['h-open', 'h-locked', 'h-off', 'h-ordinary-only']) answers[`${model} ${person} ${host}`] = {
        effective: effectiveAccess(d, person, 'ssh-axi', host), policy: outcome(() => checkToolPolicy(d, person, 'ssh-axi', host)), reached: [false, true].map(sudo => sshHostReached(d, person, host, sudo)),
        changeable: sshHostChangeable(d, person, host), binding: [false, true].map(sudo => outcome(() => sshHosts.executionBinding(person, host, sudo).username)), command: [false, true].map(sudo => outcome(() => checkSshCommand(d, person, host, sudo, {}))),
      }
    }
    for (const person of holders) for (const [name, scope, readOnly, only] of tokenScopes(tools)) {
      if (only && !only.includes(person)) continue
      const delegation = { scopeJson: JSON.stringify(scope), readOnly }
      answers[`${model} ${person} token ${name}`] = {
        discovery: outcome(() => delegatedDiscovery(d, person, delegation, adapters.filter(a => scope.tools.some(t => t.tool === a.name)))),
        operations: tokenOperations.map(([tool, command, effect, instance]) => outcome(() => authorizeDelegatedOperation(d, person, delegation, adapterOf.get(tool)!, { command, effect }, instance))),
      }
    }
  }
  d.prepare("UPDATE access_settings SET access_model = 'shadow'").run()
  return answers
}
const tablesOf = (d: Database.Database) => (d.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('migrations', 'access_mismatches') ORDER BY name").all() as { name: string }[]).map(r => r.name)
const rows = (d: Database.Database) => Object.fromEntries(tablesOf(d).map(t => [t, d.prepare(`SELECT * FROM "${t}" ORDER BY rowid`).all().map(r => { const { restrict_commands: _, ...rest } = r as Record<string, unknown>; return rest })]))

beforeEach(() => { db = storeAtVersion46() })

test('the migration turns "Restrict commands" on for every existing tool and changes no access answer, gaining or losing nothing', () => {
  const tools = seedMatrix(db), before = accessMatrix(db, tools), stored = rows(db)
  const levels = new Set(Object.values(before).flatMap(v => { const e = (v as { effective?: { level?: string; rawApi?: { level: string } } }).effective; return e?.rawApi ? [`${e.level}/${e.rawApi.level}`] : [] }))
  expect(Object.keys(before).length).toBeGreaterThan(2000)
  expect(levels).toEqual(new Set(['none/none', 'read/none', 'read/read', 'write/none', 'write/read', 'write/write']))
  expect(migrate(db)).toEqual([COMMAND_RESTRICTIONS_VERSION])
  expect(db.prepare('SELECT name, restrict_commands FROM tools ORDER BY name').all()).toEqual([...toolSchema.options].sort().map(name => ({ name, restrict_commands: 1 })))
  expect(rows(db)).toEqual(stored)
  const after = accessMatrix(db, tools), changed = Object.keys(before).filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]))
  expect(changed).toEqual([])
  expect(() => validateSchema(db)).not.toThrow()
}, 120_000)

test('the saved access migration fixture keeps every answer through the migration', () => {
  const seed = oldRecords(db)
  seed.person('p'); seed.role('r'); seed.hold('p', 'r'); seed.instance('gitea-axi-open', 'gitea-axi'); seed.instance('gitea-axi-locked', 'gitea-axi', { locked: true }); seed.instance('gitea-axi-off', 'gitea-axi', { enabled: false }); seed.roleTool('r', 'gitea-axi', { instances: ['gitea-axi-open'], rawApi: true, writes: true })
  seed.settings('gitea-axi', { writes: { allowWrites: true, operations: ['issueCreateIssue'] } }); seed.rawApi('gitea-axi', 'read-writes', { get: ['repos/*/*'], write: ['DELETE repos/*/*'] })
  for (const tool of ['kubernetes-axi', 'shodan-axi'] as const) { seed.instance(`${tool}-open`, tool); seed.instance(`${tool}-locked`, tool, { locked: true }); seed.instance(`${tool}-off`, tool, { enabled: false }); seed.roleTool('r', tool) }
  seed.kubernetesSessions({ p: ['logs'] }); seed.shodanGrants({ streams: { p: ['OP-046'] } })
  db.prepare("INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('family-p', 'p', 0, 9999999999999)").run()
  const tools: InstanceTool[] = ['gitea-axi', 'kubernetes-axi', 'shodan-axi'], before = accessMatrix(db, tools, ['p'], ['p'])
  expect(before['shadow p gitea-axi-open']).toMatchObject({ instance: true, rawApi: true })
  expect((before['shadow p kubernetes-axi-open'] as { sessions: unknown[] }).sessions[kubernetesSessionKind.options.indexOf('logs')]).toEqual(expect.any(String))
  expect((before['shadow p shodan-axi-open'] as { stream: unknown }).stream).toEqual(expect.any(String))
  migrate(db)
  const after = accessMatrix(db, tools, ['p'], ['p'])
  expect(Object.keys(before).filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]))).toEqual([])
  expect(Object.keys(after)).toEqual(Object.keys(before))
})

test('the migration runs once: a second run changes nothing', () => {
  migrate(db); const after = rows(db)
  expect(migrate(db)).toEqual([])
  expect(rows(db)).toEqual(after)
  expect(db.prepare('SELECT MAX(version) AS v FROM migrations').get()).toEqual({ v: COMMAND_RESTRICTIONS_VERSION })
})

test('a failed upgrade leaves the store at the old version with no restriction column', () => {
  db.pragma('foreign_keys = OFF'); db.prepare("INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES ('orphan', 'no-such-tool', 'orphan', 1, 'k', zeroblob(12), x'00', zeroblob(16))").run(); db.pragma('foreign_keys = ON')
  const stored = rows(db)
  expect(() => migrate(db)).toThrow(expect.objectContaining({ code: 'STORE_SCHEMA_INVALID' }))
  expect(db.prepare('SELECT MAX(version) AS v FROM migrations').get()).toEqual({ v: 46 })
  expect((db.prepare('PRAGMA table_info(tools)').all() as { name: string }[]).map(c => c.name)).not.toContain('restrict_commands')
  expect(rows(db)).toEqual(stored)
})

test('an upgraded store keeps "Restrict commands" on for every tool row it has, and only a tool this version seeds first starts with it off', () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-restrict-')), key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 8).toString('base64') })
  const restriction = (d: Database.Database) => Object.fromEntries((d.prepare('SELECT name, restrict_commands FROM tools ORDER BY name').all() as { name: string; restrict_commands: number }[]).map(r => [r.name, r.restrict_commands]))
  try {
    const old = storeAtVersion46(join(directory, 'upgraded.db')); old.prepare("DELETE FROM tools WHERE name = 'rest-axi'").run(); old.prepare('INSERT INTO store_metadata (id, master_key_id) VALUES (1, ?)').run(key.getKey().id); old.close()
    const upgraded = openStore(join(directory, 'upgraded.db'), key)
    try { expect(restriction(upgraded)).toEqual(Object.fromEntries(toolSchema.options.map(t => [t, t === 'rest-axi' ? 0 : 1]))) } finally { upgraded.close() }
    const fresh = openStore(join(directory, 'fresh.db'), key)
    try {
      expect(restriction(fresh)).toEqual(Object.fromEntries(toolSchema.options.map(t => [t, 0])))
      expect(() => fresh.prepare("UPDATE tools SET restrict_commands = 2 WHERE name = 'gh-axi'").run()).toThrow(/CHECK constraint/)
    } finally { fresh.close() }
  } finally { rmSync(directory, { recursive: true, force: true }) }
})

const writeAnswers = (d: Database.Database, tools: readonly ToolName[]) => {
  const answers: Record<string, unknown> = {}
  for (const adapter of adapters.filter(a => tools.includes(a.name))) for (const command of commandSample(adapter.name)) {
    const args = command.split(' '), applied = requestToolSettings(d, adapter, args, undefined)
    answers[`${adapter.name} ${command}`] = { vendorDecides: applied.vendorDecides, settings: JSON.stringify(applied.native), refusal: outcome(() => { const l = toolLimits(adapter, args, undefined, applied.native); return l.refusal instanceof ArtiumError ? `${l.refusal.code}: ${l.refusal.message}` : l.refusal === undefined ? null : 'other' }) }
  }
  return answers
}
const unrestrict = (d: Database.Database) => d.prepare('UPDATE tools SET restrict_commands = 0').run()

test('with "Restrict commands" off, only the role model changes, Read/write reaches the writes and Read gains nothing', () => {
  const tools = seedMatrix(db); migrate(db)
  const on = accessMatrix(db, tools); unrestrict(db); const off = accessMatrix(db, tools)
  const changed = Object.keys(on).filter(k => JSON.stringify(on[k]) !== JSON.stringify(off[k]))
  expect(changed.length).toBeGreaterThan(0)
  expect(changed.filter(k => !/^(?:trial|final) /.test(k))).toEqual([])
  // Kubernetes keeps its settings, and LDAP has no write path.
  const toolOff = new Set((db.prepare('SELECT name FROM tools WHERE enabled = 0').all() as { name: string }[]).map(r => r.name))
  type Answer = { effective?: { level: string; decidedBy: string; rawApi?: unknown }; operations?: unknown[]; [k: string]: unknown }
  for (const model of ['trial', 'final']) for (const tool of tools) for (const person of people) for (const id of [`${tool}-open`, `${tool}-locked`, `${tool}-off`]) {
    const before = on[`${model} ${person} ${id}`] as Answer, after = off[`${model} ${person} ${id}`] as Answer
    const { effective: e1, ...rest1 } = before, { effective: e2, ...rest2 } = after
    expect(rest2, `${model} ${person} ${id}`).toEqual(rest1)
    expect(e2?.rawApi, `${model} ${person} ${id}`).toEqual(e1?.rawApi)
    const roleWrites = (person === 'has-writer' || person === 'has-mixed' && id === `${tool}-open`) && id !== `${tool}-locked` && id !== `${tool}-off`
    if (!roleWrites || toolOff.has(tool) || tool === 'kubernetes-axi' || tool === 'ldap-axi') expect(e2, `${model} ${person} ${id}`).toEqual(e1)
    else expect(e2, `${model} ${person} ${id}`).toMatchObject({ level: 'write', decidedBy: 'role' })
  }
  // A delegated token's operations, including every credential command, answer as before. Discovery here has no resolver, so it lists names without the holder's level.
  for (const key of changed.filter(k => k.includes(' token '))) expect((off[key] as Answer).operations, key).toEqual((on[key] as Answer).operations)
}, 300_000)

test('with "Restrict commands" off, discovery through instances still gives a Read holder no writes', () => {
  const tools = seedMatrix(db); migrate(db); unrestrict(db); db.prepare("UPDATE access_settings SET access_model = 'final'").run()
  const store = { listInstances: (tool: ToolName) => (db.prepare('SELECT id, tool, name, description, revision, enabled, read_only FROM credentials WHERE tool = ?').all(tool) as { id: string; tool: ToolName; name: string; description: string; revision: number; enabled: number; read_only: number }[]).map(r => ({ ...r, enabled: !!r.enabled, readOnly: !!r.read_only })), readCredential: () => ({}) }
  const resolver = new SharedIdentityResolver(store as never, db), delegation = { scopeJson: JSON.stringify({ tools: tools.filter(t => t !== 'kubernetes-axi').map(tool => ({ tool })) }), readOnly: false }
  const listed = (person: string) => delegatedDiscovery(db, person, delegation, adapters, resolver) as { adapter: { name: string }; readOnly: boolean }[]
  expect(listed('has-reader').length).toBeGreaterThan(5)
  expect(listed('has-reader').filter(t => !t.readOnly).map(t => t.adapter.name)).toEqual([])
  expect(listed('has-writer').filter(t => !t.readOnly).length).toBeGreaterThan(5)
}, 120_000)

test('with "Restrict commands" off, every protected command keeps today\'s settings by name, alias, nested call, other case and token', () => {
  seedMatrix(db); migrate(db); db.prepare("UPDATE tools SET native_settings = '{}', enabled = 1").run()
  const all = toolSchema.options, protectedByTool = new Map(adapters.map(a => [a.name, (['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const).flatMap(s => ((toolManifests[a.name] as Routes)[s] ?? []).map(c => c.command)).filter(c => protectedCommand(a.name, c))]))
  const protectedAnswers = (d: Database.Database) => Object.fromEntries(adapters.flatMap(adapter => protectedByTool.get(adapter.name)!.map(command => {
    const args = command.split(' '), applied = requestToolSettings(d, adapter, args, undefined)
    return [`${adapter.name} ${command}`, { vendorDecides: applied.vendorDecides, refusal: outcome(() => { const l = toolLimits(adapter, args, undefined, applied.native); return l.refusal instanceof ArtiumError ? l.refusal.code : l.refusal === undefined ? null : 'other' }) }]
  })))
  const token = (d: Database.Database) => adapters.flatMap(adapter => protectedByTool.get(adapter.name)!.map(command => outcome(() => authorizeDelegatedOperation(d, 'has-writer', { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name, commands: [command] }] }), readOnly: false }, adapter, { command, effect: 'write' }, `${adapter.name}-open`))))
  for (const model of ['trial', 'final'] as const) {
    db.prepare('UPDATE access_settings SET access_model = ?').run(model); db.prepare('UPDATE tools SET restrict_commands = 1').run()
    const before = protectedAnswers(db), beforeToken = token(db), beforeWrites = writeAnswers(db, all)
    unrestrict(db)
    const after = protectedAnswers(db)
    expect(Object.keys(after).length).toBeGreaterThan(80)
    expect(after).toEqual(before)
    expect(Object.values(after).every(a => !a.vendorDecides)).toBe(true)
    expect(token(db)).toEqual(beforeToken)
    // Every other command the vendor decides on: the settings checked here and handed to the tool process no longer refuse it.
    const writes = writeAnswers(db, all), refusal = (a: unknown) => (a as { refusal: unknown }).refusal, opened = Object.keys(writes).filter(k => refusal(writes[k]) !== refusal(beforeWrites[k]) || (writes[k] as { settings: string }).settings !== (beforeWrites[k] as { settings: string }).settings)
    expect(new Set(opened.map(k => k.split(' ')[0]))).toEqual(new Set(['ado-axi', 'awx-axi', 'az-axi', 'beyondtrust-axi', 'checkpoint-axi', 'falcon-axi', 'gh-axi', 'gitea-axi', 'ha-axi', 'hybrid-axi', 'mg-axi', 'proxmox-axi', 'shodan-axi', 'ssh-axi', 'technitium-axi', 'tenable-axi', 'unifi-axi', 'vectra-axi']))
    expect(opened.filter(k => !(writes[k] as { vendorDecides: boolean }).vendorDecides)).toEqual([])
    // Still refused by the settings: commands the inventory blocks outright, Check Point event actions (kept as listed), and Check Point exceptions here only because the sample names no exception type.
    const blocked = (k: string) => { const [tool, ...words] = k.split(' '); return (['commands', 'writeCommands'] as const).some(sec => (((toolManifests[tool as ToolName] as Routes)[sec] ?? []) as readonly { command: string; effect?: string }[]).some(r => r.command === words.join(' ') && r.effect === 'blocked')) }
    expect(Object.keys(writes).filter(k => String(refusal(writes[k])).includes('not enabled for the tool') && (writes[k] as { vendorDecides: boolean }).vendorDecides && !blocked(k)))
      .toEqual(['checkpoint-axi event action', 'checkpoint-axi exception create', 'checkpoint-axi exception remove', 'checkpoint-axi exception remove-items', 'checkpoint-axi exception update'])
  }
  const cp = adapters.find(a => a.name === 'checkpoint-axi')!, typed = ['exception', 'create', 'anomaly'], cpRefusal = () => outcome(() => (toolLimits(cp, typed, undefined, requestToolSettings(db, cp, typed, undefined).native).refusal as Error | undefined)?.message ?? null)
  expect(cpRefusal()).toBe(null)
  db.prepare('UPDATE tools SET restrict_commands = 1').run(); expect(cpRefusal()).toMatch(/not enabled for the tool/); unrestrict(db)
  const px = adapters.find(a => a.name === 'proxmox-axi')!, tech = adapters.find(a => a.name === 'technitium-axi')!
  const execute = (...children: { path: string; method: string }[]) => ['create', '/nodes/{node}/execute', '--api-node', 'n1', '--api-commands', JSON.stringify(children), '--preview']
  const decides = (adapter: Adapter<unknown>, args: string[]) => requestToolSettings(db, adapter, args, undefined).vendorDecides
  expect(decides(px, execute({ path: 'qemu/100/status/start', method: 'POST' }))).toBe(true)
  expect(decides(px, execute({ path: 'qemu/100/status/start', method: 'POST' }, { path: 'certificates/custom', method: 'POST' }))).toBe(false)
  expect(decides(px, execute({ path: 'qemu/100/config', method: 'PUT' }))).toBe(false)
  expect(decides(px, ['put', '/access/password', '--preview'])).toBe(false)
  expect(decides(px, ['SET', '/access/password', '--preview'])).toBe(false)
  expect(decides(tech, ['user', 'create-token'])).toBe(false)
  expect(decides(tech, ['USER', 'CREATE-TOKEN'])).toBe(false)
  expect(decides(tech, ['settings', 'get'])).toBe(false)
  for (const tool of all) expect(toolSettings(db, tool).rawApiMode).toBe(storedToolSettings(db, tool).rawApiMode)
  expect(toolSettings(db, 'kubernetes-axi').vendorDecides).toBe(false)
  db.prepare("UPDATE access_settings SET access_model = 'trial-paused'").run()
  expect(all.filter(tool => toolSettings(db, tool).vendorDecides)).toEqual([])
}, 300_000)
