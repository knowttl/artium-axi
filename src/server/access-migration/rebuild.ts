import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import { toolAllowsWrites } from '../../shared/api.js'
import { changesAllowed, parseRawApiRoutes, rawApiCapabilities } from '../policy/policy.js'
import { log } from '../log.js'
import { stmt, type ToolName } from '../store/db.js'
import { accessModel, readPersonRole, readRoleAccess, setPersonRole, type AccessLevel, type InstanceTool, type PersonRole, type RoleAccess, type RoleToolAccess } from '../store/role-access.js'
import { readOperationDecisions, type OperationDecision } from './decisions.js'
import { noToolSettings, storedToolSettings, type ToolSettings } from '../policy/tool-settings.js'

// Shadow rebuild (proposal sections 7.1 and 6.1): computes the role model from the old records and writes only new tables and columns, plus generated roles, which old readers never see (legacy_roles).
// The same old records always give the same new records, including the ids of generated roles, which are derived from their content.

/** Tools whose named changes also need the role's write grant today (`Adapter.requiresRoleWriteGrant`). A test keeps it equal to the adapters. */
export const roleWriteGrantTools: ReadonlySet<ToolName> = new Set<ToolName>(['ha-axi'])

interface RoleTool { allInstances: boolean; rawApi: boolean; writes: boolean; instances: ReadonlySet<string> }
interface OldPerson { id: string; archived: boolean; held: { roleId: string; ruleId: string | null }[]; sshGrants: ReadonlyMap<string, boolean>; shodanChanges: boolean }
export interface OldRecords {
  people: OldPerson[]; roles: { id: string; name: string }[]; roleTools: ReadonlyMap<string, ReadonlyMap<ToolName, RoleTool>>; rules: { id: string; providerId: string; roleId: string }[]
  invitations: { id: string; open: boolean; roleIds: string[] }[]; instances: ReadonlyMap<InstanceTool, { id: string; locked: boolean }[]>
  tools: ReadonlyMap<ToolName, { settings: ToolSettings; rawApiMode: string; rawApiRoutes: string | null }>; decisions: OperationDecision[]
}
export interface GeneratedRole { id: string; name: string; description: string; sources: string[]; access: RoleAccess }
export interface RebuildPlan {
  /** Content for every role, existing and generated. */
  roleAccess: Map<string, RoleAccess>
  generated: Map<string, GeneratedRole>
  people: Map<string, PersonRole | null>
  invitations: Map<string, { roleId: string | null; roleNames: string[] | null }>
  rulePositions: Map<string, number>
}

const grantsOf = (value: unknown): Record<string, string[]> => (value as { grants?: Record<string, string[]> } | undefined)?.grants ?? {}
export const readToolRecords = (db: Database.Database): OldRecords['tools'] => new Map((stmt(db, 'SELECT name FROM tools ORDER BY name').all() as { name: ToolName }[])
  .map(({ name }) => { const t = storedToolSettings(db, name); return [name, { settings: t.native, rawApiMode: t.rawApiMode, rawApiRoutes: t.rawApiRoutes }] }))
export function readOldRecords(db: Database.Database): OldRecords {
  const tools = readToolRecords(db)
  const shodan = tools.get('shodan-axi')?.settings ?? noToolSettings, shodanChangers = new Set((['scans', 'writes', 'exports'] as const).flatMap(k => Object.entries(grantsOf(shodan[k])).filter(([, ops]) => ops.length).map(([user]) => user)))
  const held = new Map<string, OldPerson['held']>(), sshGrants = new Map<string, Map<string, boolean>>()
  for (const r of stmt(db, 'SELECT user_id, role_id, origin FROM user_roles ORDER BY user_id, role_id, origin').all() as { user_id: string; role_id: string; origin: string }[])
    (held.get(r.user_id) ?? held.set(r.user_id, []).get(r.user_id)!).push({ roleId: r.role_id, ruleId: r.origin === 'direct' ? null : r.origin })
  for (const g of stmt(db, 'SELECT user_id, host_id, sudo FROM ssh_grants WHERE shell = 1 ORDER BY user_id, host_id').all() as { user_id: string; host_id: string; sudo: number }[])
    (sshGrants.get(g.user_id) ?? sshGrants.set(g.user_id, new Map()).get(g.user_id)!).set(g.host_id, g.sudo === 1)
  const roleTools = new Map<string, Map<ToolName, RoleTool>>(), selected = new Map<string, Set<string>>()
  for (const r of stmt(db, 'SELECT role_id, tool, credential_id FROM role_tool_instances ORDER BY role_id, tool, credential_id').all() as { role_id: string; tool: string; credential_id: string }[])
    (selected.get(`${r.role_id}\0${r.tool}`) ?? selected.set(`${r.role_id}\0${r.tool}`, new Set()).get(`${r.role_id}\0${r.tool}`)!).add(r.credential_id)
  for (const r of stmt(db, 'SELECT role_id, tool, all_instances, raw_api, writes FROM role_tools ORDER BY role_id, tool').all() as { role_id: string; tool: ToolName; all_instances: number; raw_api: number; writes: number }[])
    (roleTools.get(r.role_id) ?? roleTools.set(r.role_id, new Map()).get(r.role_id)!).set(r.tool, { allInstances: r.all_instances === 1, rawApi: r.raw_api === 1, writes: r.writes === 1, instances: selected.get(`${r.role_id}\0${r.tool}`) ?? new Set() })
  const instances = new Map<InstanceTool, { id: string; locked: boolean }[]>()
  for (const c of stmt(db, "SELECT id, tool, read_only FROM credentials WHERE tool != 'ssh-axi' ORDER BY tool, id").all() as { id: string; tool: InstanceTool; read_only: number }[])
    (instances.get(c.tool) ?? instances.set(c.tool, []).get(c.tool)!).push({ id: c.id, locked: c.read_only === 1 })
  const invitationRoles = new Map<string, string[]>()
  for (const r of stmt(db, 'SELECT invitation_id, role_id FROM invitation_roles ORDER BY invitation_id, role_id').all() as { invitation_id: string; role_id: string }[])
    (invitationRoles.get(r.invitation_id) ?? invitationRoles.set(r.invitation_id, []).get(r.invitation_id)!).push(r.role_id)
  return {
    people: (stmt(db, 'SELECT id, archived_at FROM users ORDER BY rowid').all() as { id: string; archived_at: number | null }[])
      .map(u => ({ id: u.id, archived: u.archived_at !== null, held: held.get(u.id) ?? [], sshGrants: sshGrants.get(u.id) ?? new Map(), shodanChanges: shodanChangers.has(u.id) })),
    roles: stmt(db, 'SELECT id, name FROM roles ORDER BY id').all() as { id: string; name: string }[], roleTools,
    rules: (stmt(db, 'SELECT id, provider_id, role_id FROM role_rules ORDER BY rowid').all() as { id: string; provider_id: string; role_id: string }[]).map(r => ({ id: r.id, providerId: r.provider_id, roleId: r.role_id })),
    invitations: (stmt(db, 'SELECT id, claimed_at, revoked_at FROM invitations ORDER BY id').all() as { id: string; claimed_at: number | null; revoked_at: number | null }[])
      .map(i => ({ id: i.id, open: i.claimed_at === null && i.revoked_at === null, roleIds: invitationRoles.get(i.id) ?? [] })),
    instances, tools, decisions: readOperationDecisions(db),
  }
}

const rank = { none: 0, read: 1, write: 2 } as const
const lower = <L extends AccessLevel>(a: L, b: L): L => rank[a] <= rank[b] ? a : b, higher = <L extends AccessLevel>(a: L, b: L): L => rank[a] >= rank[b] ? a : b
const sortedRecord = <T>(entries: Iterable<[string, T]>): Record<string, T> => Object.fromEntries([...entries].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
export const canonicalAccess = (a: RoleAccess): string => JSON.stringify({
  tools: sortedRecord(Object.entries(a.tools).map(([t, v]): [string, RoleToolAccess] => [t, { laterLevel: v.laterLevel, rawApi: v.rawApi, instances: sortedRecord(Object.entries(v.instances)) }])),
  sshHosts: sortedRecord(Object.entries(a.sshHosts).map(([h, v]) => [h, { sudo: v.sudo }])),
})
const toolEntries = (a: RoleAccess) => Object.entries(a.tools) as [InstanceTool, RoleToolAccess][]

/**
 * Builds the "changes work today" test of proposal section 7.1 for each tool and instance: whether the old code lets this role, and this person, change the instance.
 * The old model's copy uses the same test (section 7.3), so "writable" means the same in both places.
 */
export function changesWorkToday(tools: OldRecords['tools']) {
  const named = new Map<ToolName, boolean>(), raw = new Map<ToolName, boolean>()
  const namedOn = (tool: InstanceTool) => { let v = named.get(tool); if (v === undefined) { named.set(tool, v = changesAllowed(tool, tools.get(tool)?.settings ?? noToolSettings)) } return v }
  const rawOn = (tool: InstanceTool) => {
    let v = raw.get(tool)
    if (v === undefined) { const t = tools.get(tool), cap = rawApiCapabilities[tool]; raw.set(tool, v = !!t && !!cap?.writes && t.rawApiMode === 'read-writes' && (cap.openWrites || parseRawApiRoutes(t.rawApiRoutes).write.length > 0)) }
    return v
  }
  return (tool: InstanceTool, instance: { locked: boolean }, roleTool: Pick<RoleTool, 'rawApi' | 'writes'>, person: Pick<OldPerson, 'shodanChanges'> | null): boolean => {
    if (instance.locked) return false
    if (tool === 'shodan-axi') return !!person?.shodanChanges
    if (tool === 'kubernetes-axi') return toolAllowsWrites(tool, tools.get(tool)?.settings ?? noToolSettings)
    // The new model has no per-role write grant, so Raw API changes alone never lift such a tool to write: that would give its named changes to everyone in the role.
    if (roleWriteGrantTools.has(tool)) return namedOn(tool) && roleTool.writes
    return namedOn(tool) || (roleTool.rawApi && rawOn(tool))
  }
}

/** What a role would have to contain to give exactly what these old roles give, with the person's own SSH grants and Shodan permissions when a person is given. */
function profiler(old: OldRecords) {
  const changesWork = changesWorkToday(old.tools)
  return (roleIds: readonly string[], person: OldPerson | null): RoleAccess => {
    const tools: RoleAccess['tools'] = {}, sshHosts: RoleAccess['sshHosts'] = {}
    for (const roleId of roleIds) for (const [tool, rt] of old.roleTools.get(roleId) ?? []) {
      if (tool === 'ssh-axi') continue
      const t = tools[tool] ??= { laterLevel: 'none', rawApi: true, instances: {} }
      t.rawApi &&= rt.rawApi; if (rt.allInstances) t.laterLevel = 'read'
      for (const c of old.instances.get(tool) ?? []) if (rt.allInstances || rt.instances.has(c.id)) t.instances[c.id] = higher(t.instances[c.id] ?? 'read', changesWork(tool, c, rt, person) ? 'write' : 'read')
    }
    if (person && roleIds.some(r => old.roleTools.get(r)?.has('ssh-axi'))) for (const [host, sudo] of person.sshGrants) sshHosts[host] = { sudo }
    return { tools, sshHosts }
  }
}
function meet(a: RoleAccess, b: RoleAccess): RoleAccess {
  const tools: RoleAccess['tools'] = {}, sshHosts: RoleAccess['sshHosts'] = {}
  for (const [tool, x] of toolEntries(a)) {
    const y = b.tools[tool]; if (!y) continue
    tools[tool] = { laterLevel: lower(x.laterLevel, y.laterLevel), rawApi: x.rawApi && y.rawApi, instances: Object.fromEntries(Object.entries(x.instances).flatMap(([c, l]) => y.instances[c] ? [[c, lower(l, y.instances[c])]] : [])) }
  }
  for (const [host, s] of Object.entries(a.sshHosts)) if (b.sshHosts[host]) sshHosts[host] = { sudo: s.sudo && b.sshHosts[host].sudo }
  return { tools, sshHosts }
}
/** Whether `have` gives at least everything `need` gives. */
function covers(have: RoleAccess, need: RoleAccess): boolean {
  for (const [tool, n] of toolEntries(need)) {
    const h = have.tools[tool], reached = Object.keys(n.instances).length > 0
    if (!h) { if (reached || n.laterLevel !== 'none') return false; continue }
    if (rank[h.laterLevel] < rank[n.laterLevel] || (n.rawApi && reached && !h.rawApi)) return false
    if (Object.entries(n.instances).some(([c, l]) => rank[h.instances[c] ?? 'none'] < rank[l])) return false
  }
  return Object.entries(need.sshHosts).every(([host, s]) => have.sshHosts[host] && (!s.sudo || have.sshHosts[host].sudo))
}

const maxExactRules = 10
/**
 * The starting rule order of one provider (proposal section 6.1): the one in which the fewest people lose something, ties by insertion order.
 * Only people who hold two or more of the provider's rules depend on the order. Rules linked through such people are ordered exactly when there are at most ten of them, and keep insertion order otherwise.
 */
export function startingRuleOrder(ruleCount: number, people: readonly { held: bigint; good: bigint }[]): number[] {
  const parent = Array.from({ length: ruleCount }, (_, i) => i), find = (i: number): number => parent[i] === i ? i : (parent[i] = find(parent[i]!))
  const bits = (mask: bigint) => Array.from({ length: ruleCount }, (_, i) => i).filter(i => has(mask, i)), shared = people.filter(p => bits(p.held).length > 1)
  for (const p of shared) { const [first, ...rest] = bits(p.held); for (const r of rest) parent[find(r)] = find(first!) }
  const groups = new Map<number, number[]>(); for (let i = 0; i < ruleCount; i++) (groups.get(find(i)) ?? groups.set(find(i), []).get(find(i))!).push(i)
  const ordered = [...groups.values()].map(rules => rules.length < 2 || rules.length > maxExactRules ? rules : exactOrder(rules, shared.filter(p => rules.some(r => has(p.held, r)))))
  const order: number[] = []
  while (ordered.some(o => o.length)) { const next = ordered.filter(o => o.length).reduce((a, b) => a[0]! <= b[0]! ? a : b); order.push(next.shift()!) }
  return order
}
const has = (mask: bigint, i: number) => (mask >> BigInt(i) & 1n) === 1n
function exactOrder(rules: number[], people: readonly { held: bigint; good: bigint }[]): number[] {
  const k = rules.length, full = (1 << k) - 1, local = (mask: bigint) => rules.reduce((m, r, i) => has(mask, r) ? m | 1 << i : m, 0)
  const ps = people.map(p => ({ held: local(p.held), good: local(p.good) })), best = new Int32Array(1 << k)
  const cost = (placed: number, r: number) => ps.reduce((n, p) => n + Number((p.held >> r & 1) === 1 && (p.held & placed) === 0 && (p.good >> r & 1) === 0), 0)
  for (let placed = full - 1; placed >= 0; placed--) { let min = Infinity; for (let r = 0; r < k; r++) if (!(placed >> r & 1)) min = Math.min(min, cost(placed, r) + best[placed | 1 << r]!); best[placed] = min }
  const order: number[] = []
  for (let placed = 0; placed !== full;) for (let r = 0; r < k; r++) if (!(placed >> r & 1) && cost(placed, r) + best[placed | 1 << r]! === best[placed]) { order.push(rules[r]!); placed |= 1 << r; break }
  return order
}

const sha256 = (v: string) => createHash('sha256').update(v).digest('hex')
export function planRebuild(old: OldRecords): RebuildPlan {
  const profile = profiler(old), roleNames = new Map(old.roles.map(r => [r.id, r.name]))
  const arrival = new Set([...old.rules.map(r => r.roleId), ...old.invitations.filter(i => i.open).flatMap(i => i.roleIds)]), members = new Map<string, OldPerson[]>()
  for (const p of old.people) if (!p.archived) for (const roleId of new Set(p.held.map(h => h.roleId))) (members.get(roleId) ?? members.set(roleId, []).get(roleId)!).push(p)
  const carried = new Map<string, RoleAccess>(), carry = (roleId: string): RoleAccess => {
    let c = carried.get(roleId)
    if (!c) { const m = members.get(roleId) ?? []; carried.set(roleId, c = arrival.has(roleId) || !m.length ? profile([roleId], null) : m.map(p => profile([roleId], p)).reduce(meet)) }
    return c
  }

  const rulePositions = new Map<string, number>(), rulesByProvider = new Map<string, typeof old.rules>()
  for (const r of old.rules) (rulesByProvider.get(r.providerId) ?? rulesByProvider.set(r.providerId, []).get(r.providerId)!).push(r)
  for (const rules of rulesByProvider.values()) {
    const index = new Map(rules.map((r, i) => [r.id, i])), people: { held: bigint; good: bigint }[] = []
    for (const p of old.people) {
      const held = p.held.filter(h => h.ruleId !== null && index.has(h.ruleId)); if (!held.length) continue
      const today = profile([...new Set(p.held.map(h => h.roleId))], p)
      people.push(held.reduce((m, h) => { const bit = 1n << BigInt(index.get(h.ruleId!)!); return { held: m.held | bit, good: covers(carry(h.roleId), today) ? m.good | bit : m.good } }, { held: 0n, good: 0n }))
    }
    startingRuleOrder(rules.length, people).forEach((i, position) => rulePositions.set(rules[i]!.id, position + 1))
  }

  const generated = new Map<string, GeneratedRole>(), generate = (access: RoleAccess, sources: readonly string[]): string => {
    const id = `generated-${sha256(canonicalAccess(access)).slice(0, 24)}`, g = generated.get(id)
    if (g) g.sources = [...new Set([...g.sources, ...sources])].sort(); else generated.set(id, { id, name: '', description: '', sources: [...sources].sort(), access })
    return id
  }
  const people = new Map<string, PersonRole | null>()
  for (const p of old.people) {
    const ruled = p.held.filter(h => h.ruleId !== null).sort((a, b) => rulePositions.get(a.ruleId!)! - rulePositions.get(b.ruleId!)! || (a.ruleId! < b.ruleId! ? -1 : 1))[0]
    const roleIds = [...new Set(p.held.map(h => h.roleId))].sort()
    people.set(p.id, ruled ? { roleId: ruled.roleId, ruleId: ruled.ruleId } : !roleIds.length ? null
      : roleIds.length === 1 && canonicalAccess(profile(roleIds, p)) === canonicalAccess(carry(roleIds[0]!)) ? { roleId: roleIds[0]!, ruleId: null }
      : { roleId: generate(profile(roleIds, p), roleIds), ruleId: null })
  }
  const invitations = new Map(old.invitations.map(i => [i.id, !i.open ? { roleId: null, roleNames: i.roleIds.map(r => roleNames.get(r) ?? r).sort() }
    : { roleId: i.roleIds.length === 1 ? i.roleIds[0]! : i.roleIds.length ? generate(profile(i.roleIds, null), i.roleIds) : null, roleNames: null }]))
  for (const g of generated.values()) {
    const labels = g.sources.map(r => roleNames.get(r) ?? r), joined = labels.length > 3 ? `${labels.slice(0, 3).join(' + ')} + ${labels.length - 3} more` : labels.join(' + ')
    g.name = `${joined} (generated ${g.id.slice(-6)})`; g.description = `Built by the access migration from ${labels.join(', ')}. Review it and move its people to an existing role.`.slice(0, 500)
  }
  const roleAccess = new Map<string, RoleAccess>(old.roles.filter(r => !generated.has(r.id)).map(r => [r.id, carry(r.id)]))
  for (const g of generated.values()) roleAccess.set(g.id, g.access)
  return { roleAccess, generated, people, invitations, rulePositions }
}

function writeRoleAccess(db: Database.Database, roleId: string, access: RoleAccess): void {
  if (canonicalAccess(readRoleAccess(db, roleId)) === canonicalAccess(access)) return
  for (const table of ['role_tool_access', 'role_instance_levels', 'role_ssh_hosts']) stmt(db, `DELETE FROM ${table} WHERE role_id = ?`).run(roleId)
  for (const [tool, t] of toolEntries(access)) {
    stmt(db, 'INSERT INTO role_tool_access (role_id, tool, later_level, raw_api) VALUES (?, ?, ?, ?)').run(roleId, tool, t.laterLevel, Number(t.rawApi))
    for (const [credentialId, level] of Object.entries(t.instances)) stmt(db, 'INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES (?, ?, ?, ?)').run(roleId, tool, credentialId, level)
  }
  for (const [hostId, h] of Object.entries(access.sshHosts)) stmt(db, 'INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES (?, ?, ?)').run(roleId, hostId, Number(h.sudo))
}
/** Writes a plan. Every write is skipped when the stored value already matches, so applying the same plan twice changes nothing. */
function applyRebuildPlan(db: Database.Database, plan: RebuildPlan): void {
  stmt(db, 'UPDATE access_migration_state SET rebuilding = 1 WHERE id = 1').run()
  try { writePlan(db, plan) } finally { stmt(db, 'UPDATE access_migration_state SET rebuilding = 0 WHERE id = 1').run() }
}
function writePlan(db: Database.Database, plan: RebuildPlan): void {
  for (const g of plan.generated.values()) {
    const cur = stmt(db, 'SELECT name, description, needs_review FROM roles WHERE id = ?').get(g.id) as { name: string; description: string; needs_review: number } | undefined
    if (!cur) stmt(db, 'INSERT INTO roles (id, name, description, needs_review) VALUES (?, ?, ?, 1)').run(g.id, g.name, g.description)
    else if (cur.name !== g.name || cur.description !== g.description || cur.needs_review !== 1) stmt(db, 'UPDATE roles SET name = ?, description = ?, needs_review = 1 WHERE id = ?').run(g.name, g.description, g.id)
    stmt(db, 'INSERT OR IGNORE INTO access_migration_generated_roles (role_id) VALUES (?)').run(g.id)
    const sources = (stmt(db, 'SELECT source_role_id FROM generated_role_sources WHERE role_id = ? ORDER BY source_role_id').all(g.id) as { source_role_id: string }[]).map(r => r.source_role_id)
    if (sources.join('\0') !== g.sources.join('\0')) { stmt(db, 'DELETE FROM generated_role_sources WHERE role_id = ?').run(g.id); for (const s of g.sources) stmt(db, 'INSERT INTO generated_role_sources (role_id, source_role_id) VALUES (?, ?)').run(g.id, s) }
  }
  for (const [roleId, access] of plan.roleAccess) writeRoleAccess(db, roleId, access)
  for (const [userId, role] of plan.people) { const cur = readPersonRole(db, userId); if (cur?.roleId !== role?.roleId || cur?.ruleId !== role?.ruleId) setPersonRole(db, userId, role) }
  for (const [id, inv] of plan.invitations) {
    const names = inv.roleNames && JSON.stringify(inv.roleNames)
    stmt(db, 'UPDATE invitations SET role_id = ?, role_names = ? WHERE id = ? AND (role_id IS NOT ? OR role_names IS NOT ?)').run(inv.roleId, names, id, inv.roleId, names)
  }
  // The generated-role triggers keep every old record from naming a generated role, so nothing can hold one back.
  for (const { role_id: id } of stmt(db, 'SELECT role_id FROM access_migration_generated_roles ORDER BY role_id').all() as { role_id: string }[]) if (!plan.generated.has(id)) stmt(db, 'DELETE FROM roles WHERE id = ?').run(id)
  const moved = [...plan.rulePositions].filter(([id, position]) => (stmt(db, 'SELECT position FROM role_rules WHERE id = ?').get(id) as { position: number | null }).position !== position)
  for (const [id] of moved) stmt(db, 'UPDATE role_rules SET position = NULL WHERE id = ?').run(id)
  for (const [id, position] of moved) stmt(db, 'UPDATE role_rules SET position = ? WHERE id = ?').run(position, id)
}

const readState = (db: Database.Database) => stmt(db, 'SELECT source_revision, rebuilt_revision FROM access_migration_state WHERE id = 1').get() as { source_revision: number; rebuilt_revision: number }
const isFresh = (db: Database.Database) => { const s = readState(db); return s.source_revision === s.rebuilt_revision }
function rebuild(db: Database.Database, force: boolean): boolean {
  if (accessModel(db) !== 'shadow' || (!force && isFresh(db))) return false
  return db.transaction(() => {
    if (accessModel(db) !== 'shadow' || (!force && isFresh(db))) return false
    applyRebuildPlan(db, planRebuild(readOldRecords(db)))
    stmt(db, 'UPDATE access_migration_state SET rebuilt_revision = source_revision WHERE id = 1').run()
    return true
  }).immediate()
}
/**
 * Brings the new records up to date with the old ones, in shadow only (proposal section 7.2). Returns whether it rebuilt.
 * Triggers on every old access table bump a change counter, so this is one indexed read when nothing changed. Call it before reading the new records in shadow.
 */
export const ensureShadowRebuild = (db: Database.Database): boolean => rebuild(db, false)
const scheduled = new WeakSet<Database.Database>(), loggedFailures = new WeakMap<Database.Database, Set<string>>()
/** Runs `ensureShadowRebuild` once, after the current call and its transaction, however often it is asked for meanwhile. */
export function scheduleShadowRebuild(db: Database.Database): void {
  if (scheduled.has(db)) return
  scheduled.add(db)
  // A store closed meanwhile, or a rebuild that fails, leaves the comparison waiting for the next request to ask again. Each distinct failure is logged once.
  setImmediate(() => {
    scheduled.delete(db); if (!db.open) return
    try { ensureShadowRebuild(db) } catch (e) {
      const failure = { errorClass: e instanceof Error ? e.constructor.name : typeof e, message: e instanceof Error ? e.message.slice(0, 200) : null }, key = JSON.stringify(failure)
      const logged = loggedFailures.get(db) ?? new Set<string>(); loggedFailures.set(db, logged)
      if (!logged.has(key)) { logged.add(key); log('error', 'shadow-rebuild', failure) }
    }
  })
}
/** Rebuilds even when the counter says the records are current, for the step that starts the trial. Shadow only. */
export const forceShadowRebuild = (db: Database.Database): boolean => rebuild(db, true)
