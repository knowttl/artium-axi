import { isDeepStrictEqual } from 'node:util'
import type Database from 'better-sqlite3'
import { toolAllowsWrites } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { changesAllowed, openWriteCommands, parseRawApiRoutes, rawApiCapabilities } from '../policy/policy.js'
import { stmt, type ToolName } from '../store/db.js'
import type { InstanceTool, InstanceLevel } from '../store/role-access.js'
import { readToolRecords, roleWriteGrantTools, type OldRecords } from './rebuild.js'
import { compareOldModelCopy, type AccessMigrationDependencies, type CopyRow } from './report.js'
import { noToolSettings } from '../policy/call-settings.js'

// The old model's copy of proposal section 7.3: the old tables written as a whole from the role model, so the old enforcement code can run on them in a paused trial.
// The rule: for every person, target and kind of call, the old code reading the copy answers the same as the role model or less. Where the old model cannot say what the role says, the copy says less.
// It is written when the trial starts and again after every access change while the trial runs or is paused. It is never written in shadow, where the old tables are the source.

const kubernetesReadKinds: readonly string[] = ['watch', 'logs']
const shodanKeys = { streams: 'sessions', scans: 'scans', writes: 'writes', exports: 'exports' } as const
type Grants = Record<string, string[]>
interface RoleCopy { tools: Map<InstanceTool, { rawApi: boolean; writes: boolean; instances: string[] }>; hosts: Map<string, boolean>; reaches: Set<InstanceTool>; writes: Set<InstanceTool> }

/**
 * Whether the old code could let this role change this unlocked instance by any path: a named change, an open write or passthrough, Raw API, a Kubernetes session, a Shodan grant or the role write grant.
 * It must never answer no where the old code would allow a change, because the copy keeps a Read only instance only when the answer is no.
 * The rebuild's "changes work today" test answers differently on purpose for tools with a role write grant, where it may lose access but the copy must never give it.
 */
export function oldCodeCouldChange(tools: OldRecords['tools']) {
  const settingsOf = (tool: InstanceTool) => tools.get(tool)?.settings ?? noToolSettings
  const rawWrites = (tool: InstanceTool) => { const t = tools.get(tool), cap = rawApiCapabilities[tool]; return !!t && !!cap?.writes && t.rawApiMode === 'read-writes' && (cap.openWrites || parseRawApiRoutes(t.rawApiRoutes).write.length > 0) }
  return (tool: InstanceTool, instance: { locked: boolean }, roleTool: { rawApi: boolean; writes: boolean }, person: { shodanChanges: boolean }): boolean => {
    if (instance.locked) return false
    if (roleTool.rawApi && rawWrites(tool)) return true
    if (openWriteCommands[tool]?.length) return true
    if (tool === 'shodan-axi') return person.shodanChanges
    if (tool === 'kubernetes-axi') return toolAllowsWrites(tool, settingsOf(tool))
    if (roleWriteGrantTools.has(tool)) return roleTool.writes && changesAllowed(tool, settingsOf(tool))
    return changesAllowed(tool, settingsOf(tool))
  }
}

function planCopy(db: Database.Database): Map<string, RoleCopy> {
  const tools = readToolRecords(db), changesWork = oldCodeCouldChange(tools), roles = new Map<string, RoleCopy>()
  const shodanOps = (tools.get('shodan-axi')?.settings.allowedOperations ?? {}) as Partial<Record<keyof typeof shodanKeys, string[]>>
  const shodanChanges = !!(shodanOps.scans?.length || shodanOps.writes?.length || shodanOps.exports?.length)
  const roleOf = (id: string) => roles.get(id) ?? roles.set(id, { tools: new Map(), hosts: new Map(), reaches: new Set(), writes: new Set() }).get(id)!
  for (const r of stmt(db, 'SELECT id FROM roles ORDER BY id').all() as { id: string }[]) roleOf(r.id)
  const levels = stmt(db, 'SELECT l.role_id, l.tool, l.credential_id, l.level, c.read_only, a.raw_api FROM role_instance_levels l JOIN credentials c ON c.id = l.credential_id AND c.tool = l.tool LEFT JOIN role_tool_access a ON a.role_id = l.role_id AND a.tool = l.tool ORDER BY l.role_id, l.tool, l.credential_id')
    .all() as { role_id: string; tool: InstanceTool; credential_id: string; level: InstanceLevel; read_only: number; raw_api: number | null }[]
  for (const l of levels) if (l.level === 'write') roleOf(l.role_id).writes.add(l.tool)
  for (const l of levels) {
    const role = roleOf(l.role_id), t = role.tools.get(l.tool) ?? role.tools.set(l.tool, { rawApi: l.raw_api === 1, writes: role.writes.has(l.tool), instances: [] }).get(l.tool)!
    // Read only on something the old code would let this role change cannot be held by the old model, so the copy leaves that instance out.
    const person = { shodanChanges: shodanChanges && role.writes.has('shodan-axi') }
    if (l.level === 'read' && changesWork(l.tool, { locked: l.read_only === 1 }, t, person)) continue
    t.instances.push(l.credential_id); role.reaches.add(l.tool)
  }
  for (const h of stmt(db, 'SELECT role_id, host_id, sudo FROM role_ssh_hosts ORDER BY role_id, host_id').all() as { role_id: string; host_id: string; sudo: number }[]) roleOf(h.role_id).hosts.set(h.host_id, h.sudo === 1)
  return roles
}

/** The per-person Kubernetes and Shodan lists in the copy: each person gets what the tool-wide list gives at their role's level, and nobody keeps a grant their role no longer gives. */
function personLists(settings: Record<string, unknown>, tool: 'kubernetes-axi' | 'shodan-axi', people: { id: string; role: RoleCopy | undefined }[]): Record<string, unknown> {
  const next = structuredClone(settings), reaching = people.filter(p => p.role?.reaches.has(tool))
  const grants = (allowed: readonly string[] | undefined, needsWrite: boolean): Grants =>
    Object.fromEntries(reaching.flatMap(p => (needsWrite && !p.role!.writes.has(tool)) || !allowed?.length ? [] : [[p.id, [...allowed]]]))
  if (tool === 'kubernetes-axi') {
    const sessions = next.sessions as { grants?: Grants } | undefined, kinds = (settings.allowedSessionKinds ?? []) as string[]
    if (sessions) sessions.grants = Object.fromEntries(reaching.flatMap(p => { const own = kinds.filter(k => kubernetesReadKinds.includes(k) || p.role!.writes.has(tool)); return own.length ? [[p.id, own]] : [] }))
    return next
  }
  const ops = (settings.allowedOperations ?? {}) as Partial<Record<keyof typeof shodanKeys, string[]>>
  for (const [category, key] of Object.entries(shodanKeys) as [keyof typeof shodanKeys, string][]) {
    const policy = next[key] as { grants?: Grants } | undefined
    if (policy) policy.grants = grants(ops[category], category !== 'streams')
  }
  return next
}

/**
 * Writes the whole copy from the role model in the caller's transaction. Each person has their one role in `user_roles`, each role reaches only the instances it may hold in the old model,
 * SSH grants follow each person's role, and open invitations name their one role. Tool settings are rewritten only where the per-person lists change, and no revision moves.
 */
export function writeOldModelCopy(db: Database.Database): void {
  const roles = planCopy(db)
  const people = (stmt(db, 'SELECT id, role_id, role_rule_id FROM users ORDER BY id').all() as { id: string; role_id: string | null; role_rule_id: string | null }[])
  for (const table of ['role_tool_instances', 'role_tools', 'user_roles', 'ssh_grants', 'invitation_roles']) stmt(db, `DELETE FROM ${table}`).run()
  for (const [roleId, role] of roles) {
    for (const [tool, t] of role.tools) {
      if (!t.instances.length) continue
      stmt(db, 'INSERT INTO role_tools (role_id, tool, raw_api, all_instances, writes) VALUES (?, ?, ?, 0, ?)').run(roleId, tool, Number(t.rawApi), Number(t.writes && roleWriteGrantTools.has(tool)))
      for (const id of t.instances) stmt(db, 'INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES (?, ?, ?)').run(roleId, tool, id)
    }
    if (role.hosts.size) stmt(db, "INSERT INTO role_tools (role_id, tool, raw_api, all_instances, writes) VALUES (?, 'ssh-axi', 0, 1, 0)").run(roleId)
  }
  for (const p of people) {
    if (p.role_id === null) continue
    stmt(db, 'INSERT INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)').run(p.id, p.role_id, p.role_rule_id ?? 'direct')
    for (const [host, sudo] of roles.get(p.role_id)?.hosts ?? []) stmt(db, 'INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES (?, ?, 1, ?)').run(p.id, host, Number(sudo))
  }
  stmt(db, 'INSERT INTO invitation_roles (invitation_id, role_id) SELECT id, role_id FROM invitations WHERE role_id IS NOT NULL').run()
  const members = people.map(p => ({ id: p.id, role: p.role_id === null ? undefined : roles.get(p.role_id) }))
  for (const tool of ['kubernetes-axi', 'shodan-axi'] as const satisfies readonly ToolName[]) {
    const row = stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string } | undefined; if (!row) continue
    const settings = JSON.parse(row.native_settings) as Record<string, unknown>, next = personLists(settings, tool, members)
    if (!isDeepStrictEqual(settings, next)) stmt(db, 'UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(next), tool)
  }
}

const checks = new WeakMap<Database.Database, AccessMigrationDependencies>()
/** The adapters and hosts the copy check of every save in a trial runs with. The admin API sets them when it starts. */
export const useOldModelCopyCheck = (db: Database.Database, deps: AccessMigrationDependencies): void => { checks.set(db, deps) }

/**
 * Writes the copy and checks the copy rule for every person, target and kind of call, in the caller's transaction. A copy that would give anyone more than the role model throws, so the caller's transaction undoes everything.
 * Without `deps` it uses those set by `useOldModelCopyCheck`, and refuses when there are none, because an unchecked copy must never be written.
 */
export function writeCheckedOldModelCopy(db: Database.Database, deps: AccessMigrationDependencies | undefined = checks.get(db), refusal?: string): void {
  if (!deps) throw new ArtiumError('INTERNAL_ERROR', 'The old model copy cannot be checked on this server.')
  writeOldModelCopy(db)
  const { violations } = compareOldModelCopy(db, deps)
  if (violations.length) { const e = new ArtiumError('ACCESS_COPY_INVALID', refusal); e.accessEffect = { violations } satisfies { violations: CopyRow[] }; throw e }
}
