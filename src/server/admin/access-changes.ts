import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { accessChangeRoutes, previewPath } from '../../shared/access-change-routes.js'
import { toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { AdminChangeAction } from '../audit/admin-actions.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { effectiveAccess, type InstanceAccess, type SshHostAccess } from '../policy/policy.js'
import type { MountedShell, PluginApp } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import { readLaterLevels, type AccessLevel } from '../store/role-access.js'
import { adminChangeError, auditAdminChange, stmt } from './forms.js'
import type { PreviewEntry, RestrictPreview } from './restrict-commands.js'

// The one contract for every change to anything effectiveAccess reads (proposal section 6.3).
// Every admin route that writes such a table or setting is registered with onAccessChange, which also registers its preview twin.

export const accessChangeKinds = [
  'role-access', 'role-members', 'role-delete', 'person-role', 'person-create', 'person-status', 'person-archive',
  'instance-save', 'instance-flags', 'instance-delete', 'ssh-host-save', 'ssh-host-delete', 'ssh-binding-save', 'ssh-credential-delete',
  'tool-settings', 'safety-limits', 'raw-api-mode', 'raw-api-routes', 'restrict-commands', 'show-secrets', 'sso-rule-create', 'sso-rule-edit', 'sso-rule-delete', 'invitation-create', 'invitation-resend',
] as const
export type AccessChangeKind = typeof accessChangeKinds[number]
/** Who a change can affect, resolved before and after the write. Archived people are left out unless named by id. */
export type AccessPeople = 'everyone' | 'nobody' | { readonly ids: readonly string[] } | { readonly role: string } | { readonly rule: string }
/**
 * Asks the run, before the write, how it answers each command or Raw API route the tool offers. The function it returns asks again after the write and compares.
 * That is undefined when the save changes nothing the run reads, and `unavailable` when the tool cannot be asked. `rawApi` marks routes, which only Raw API holders can call.
 */
export type OperationMeasure = (db: Database.Database, tool: ToolName) => () => MeasuredPreview | readonly MeasuredPreview[] | undefined
/** What an edit opens and closes. With `rawApi` it holds Raw API routes, which only the people with Raw API calls can use. */
export type MeasuredPreview = RestrictPreview & { rawApi?: true }
/**
 * `tools` narrows the targets that are compared, for changes that cannot affect other tools.
 * `operations` lists what a save opens or closes where no level changes.
 */
export interface AccessReach { readonly people: AccessPeople; readonly tools?: readonly ToolName[]; readonly operations?: OperationMeasure }
export interface AccessChange extends AccessReach { readonly kind: AccessChangeKind }

export type TargetAnswer = Omit<InstanceAccess, 'target' | 'tool' | 'credentialId'> | Omit<SshHostAccess, 'target' | 'hostId'>
/** A target whose answer differs. Null means the person's role gives no level on it. */
export interface TargetEffect { tool: ToolName; targetId: string; targetName: string; before: TargetAnswer | null; after: TargetAnswer | null }
export interface LaterLevelEffect { tool: ToolName; before: AccessLevel; after: AccessLevel }
/** What a person's account can do besides using tools. `enabled` means turned on and not archived. How such a person may sign in depends on the sign-in settings too. */
export interface AccountState { administrator: boolean; enabled: boolean; breakGlass: boolean }
export interface AffectedPerson { id: string; username: string; displayName: string }
/** People whose effect is identical share one group. `account` is null when nothing changes there, and its `before` is null for a person the change creates. */
export interface AccessEffectGroup {
  count: number; people: AffectedPerson[]; account: { before: AccountState | null; after: AccountState } | null
  role: { before: string | null; after: string | null }; targets: TargetEffect[]; later: LaterLevelEffect[]
}
export interface RoleLaterLevelEffect extends LaterLevelEffect { roleId: string; roleName: string }
/**
 * The roles that give a level on a tool, the instances or SSH hosts each of them reaches at that level now, and the people who reach them.
 * `later` lists the roles that give the level on instances or hosts added later. They reach none of those yet, so their people do not count.
 */
export interface OperationHolders { level: 'read' | 'write'; roles: string[]; targets: { roleId: string; role: string; reaches: { id: string; name: string }[] }[]; later: { roleId: string; role: string }[]; count: number; people: AffectedPerson[] }
/**
 * Commands a save opens or closes on a tool without any instance changing level, the ones whose answer then needs the request, and who holds the level they need:
 * Read only or Read/write for reads, and Read/write for writes, one entry for each level that changes.
 * With `rawApi` they are Raw API routes, and the holders are the people whose role also allows Raw API calls.
 * `settingChanges` are commands whose answer stays the same while a setting they also need changes, such as Falcon's rtr run.
 * `notes` explains a listed command: the setting it also needs, or why it depends on the request. `unavailable` says why the commands could not be worked out.
 */
export interface OperationEffect { tool: ToolName; opened: string[]; closed: string[]; depends: string[]; settingChanges: string[]; notes: Record<string, string>; unavailable?: string; rawApi?: true; holders: OperationHolders[] }
/**
 * What a change does to access. `laterInstances` is the per-role "instances added later" level that changed. `peopleAffected` counts the people in the groups and the holders of the operations.
 * The fingerprint covers everything except people's display names. It names people, roles, instances and SSH hosts by id, so one deleted and made again under the same name differs.
 * A row the change creates gets a new id in the save, so it is named by its username, or by its tool and name, and marked as created.
 */
export interface AccessEffect { kind: AccessChangeKind; peopleAffected: number; groups: AccessEffectGroup[]; laterInstances: RoleLaterLevelEffect[]; operations: OperationEffect[]; fingerprint: string }

interface PersonState { account: AccountState | null; role: string | null; targets: Map<string, RoleTarget>; later: Map<ToolName, AccessLevel> }
const noPerson: PersonState = { account: null, role: null, targets: new Map(), later: new Map() }

const userIds = (db: Database.Database, sql: string, ...args: string[]) => (stmt(db, sql).all(...args) as { id: string }[]).map(r => r.id)
function resolvePeople(db: Database.Database, people: AccessPeople): string[] {
  if (people === 'nobody') return []
  if (people === 'everyone') return userIds(db, 'SELECT id FROM users WHERE archived_at IS NULL ORDER BY id')
  if ('ids' in people) return [...new Set(people.ids)]
  return 'role' in people ? userIds(db, 'SELECT id FROM users WHERE role_id = ? AND archived_at IS NULL ORDER BY id', people.role) : userIds(db, 'SELECT id FROM users WHERE role_rule_id = ? AND archived_at IS NULL ORDER BY id', people.rule)
}
function answerOf(access: InstanceAccess | SshHostAccess): TargetAnswer {
  if (access.target === 'ssh-host') { const { target: _t, hostId: _h, ...answer } = access; return answer }
  const { target: _t, tool: _tool, credentialId: _c, ...answer } = access; return answer
}
/** One target the person's role gives a level on, with what effectiveAccess answers for it now. */
export interface RoleTarget { tool: ToolName; targetId: string; targetName: string; answer: TargetAnswer }
const activeTools: ReadonlySet<string> = new Set(toolSchema.options)
/** Every target the person's role gives a level on, answered by effectiveAccess. Empty when they have no role. */
export function roleTargets(db: Database.Database, userId: string, environment: NodeJS.ProcessEnv, tools?: ReadonlySet<ToolName>): RoleTarget[] {
  const rows = stmt(db, `SELECT l.tool, c.id, c.name FROM users u JOIN role_instance_levels l ON l.role_id = u.role_id JOIN credentials c ON c.id = l.credential_id WHERE u.id = ?
    UNION ALL SELECT 'ssh-axi' AS tool, h.id, h.id AS name FROM users u JOIN role_ssh_hosts g ON g.role_id = u.role_id JOIN ssh_hosts h ON h.id = g.host_id WHERE u.id = ? ORDER BY 1, 3`).all(userId, userId) as { tool: string; id: string; name: string }[]
  return rows.flatMap(r => { if (!activeTools.has(r.tool)) return []; const tool = r.tool as ToolName; if (tools && !tools.has(tool)) return []; const access = effectiveAccess(db, userId, tool, r.id, environment); return access ? [{ tool, targetId: r.id, targetName: r.name, answer: answerOf(access) }] : [] })
}
// Only targets the person's role gives are measured: on any other target the role level is No access, so every limit leaves the answer at No access.
function personState(db: Database.Database, userId: string, tools: ReadonlySet<ToolName> | undefined, environment: NodeJS.ProcessEnv): PersonState {
  const user = stmt(db, 'SELECT role_id, administrator, disabled, archived_at, break_glass FROM users WHERE id = ?').get(userId) as { role_id: string | null; administrator: number; disabled: number; archived_at: number | null; break_glass: number } | undefined
  if (!user) return noPerson
  const account = { administrator: user.administrator === 1, enabled: user.disabled === 0 && user.archived_at === null, breakGlass: user.break_glass === 1 }
  if (!user.role_id) return { ...noPerson, account }
  const targets = new Map(roleTargets(db, userId, environment, tools).map(t => [`${t.tool}\0${t.targetId}`, t]))
  const later = new Map((stmt(db, "SELECT tool, later_level FROM role_tool_access WHERE role_id = ? AND later_level != 'none'").all(user.role_id) as { tool: string; later_level: AccessLevel }[]).filter(r => activeTools.has(r.tool)).map(r => [r.tool as ToolName, r.later_level]))
  return { account, role: user.role_id, targets, later }
}
const roleLaterLevels = (db: Database.Database) => new Map((stmt(db, 'SELECT a.role_id, r.name, a.tool, a.later_level FROM role_tool_access a JOIN roles r ON r.id = a.role_id').all() as { role_id: string; name: string; tool: string; later_level: AccessLevel }[]).filter(r => activeTools.has(r.tool)).map(r => [`${r.role_id}\0${r.tool}`, r as { role_id: string; name: string; tool: ToolName; later_level: AccessLevel }]))
// Sorted keys, so grouping and fingerprints never depend on the order fields were built in.
export const canonical = (value: unknown): string => JSON.stringify(value, (_key, v: unknown) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : v)
const same = (a: unknown, b: unknown) => canonical(a) === canonical(b)

// A new account that is not an administrator gives nothing by itself, so creating one is no effect.
const accountEffect = (before: AccountState | null, after: AccountState | null): AccessEffectGroup['account'] => after && (before ? !same(before, after) : after.administrator) ? { before, after } : null
function personEffect(before: PersonState, after: PersonState): Omit<AccessEffectGroup, 'count' | 'people'> | undefined {
  const targets = [...new Set([...before.targets.keys(), ...after.targets.keys()])].flatMap(key => {
    const b = before.targets.get(key), a = after.targets.get(key), { tool, targetId, targetName } = (a ?? b)!
    return same(b?.answer, a?.answer) ? [] : [{ tool, targetId, targetName, before: b?.answer ?? null, after: a?.answer ?? null }]
  }).sort((x, y) => x.tool.localeCompare(y.tool) || x.targetName.localeCompare(y.targetName) || x.targetId.localeCompare(y.targetId))
  const later = [...new Set([...before.later.keys(), ...after.later.keys()])].sort().flatMap(tool => {
    const b = before.later.get(tool) ?? 'none', a = after.later.get(tool) ?? 'none'; return b === a ? [] : [{ tool, before: b, after: a }]
  })
  const account = accountEffect(before.account, after.account)
  return account || targets.length || later.length || before.role !== after.role ? { account, role: { before: before.role, after: after.role }, targets, later } : undefined
}
// The rows a fingerprint names by id, each with the words that name it when the save itself creates it.
type Row = 'person' | 'role' | 'target'
const rowKey = (row: Row, id: string, tool = '') => `${row}\0${tool}\0${id}`
const rowNames = (db: Database.Database) => new Map<string, unknown>([
  ...(stmt(db, 'SELECT id, username FROM users').all() as { id: string; username: string }[]).map(r => [rowKey('person', r.id), r.username] as const),
  ...(stmt(db, 'SELECT id, name FROM roles').all() as { id: string; name: string }[]).map(r => [rowKey('role', r.id), r.name] as const),
  ...(stmt(db, "SELECT tool, id, name FROM credentials UNION ALL SELECT 'ssh-axi', id, id FROM ssh_hosts").all() as { tool: ToolName; id: string; name: string }[]).map(r => [rowKey('target', r.id, r.tool), { tool: r.tool, name: r.name }] as const),
])
type Identify = (row: Row, id: string, tool?: ToolName) => unknown
/** Names a row by its id. A row the save creates gets another id in the save than in the preview, so one that was not there before the write is named by what the save calls it, marked as created. */
const identifyRows = (before: ReadonlyMap<string, unknown>, after: ReadonlyMap<string, unknown>): Identify => (row, id, tool) => {
  const key = rowKey(row, id, tool); return before.has(key) || !after.has(key) ? id : { created: after.get(key) }
}
function fingerprintOf(kind: AccessChangeKind, groups: AccessEffectGroup[], later: RoleLaterLevelEffect[], operations: OperationEffect[], identify: Identify): string {
  const people = (list: readonly AffectedPerson[]) => list.map(p => identify('person', p.id)), role = (id: string | null) => id === null ? null : identify('role', id)
  const fields = {
    kind,
    operations: operations.map(o => ({ ...o, holders: o.holders.map(h => ({
      ...h, people: people(h.people), later: h.later.map(l => ({ ...l, roleId: role(l.roleId) })),
      targets: h.targets.map(t => ({ ...t, roleId: role(t.roleId), reaches: t.reaches.map(r => ({ ...r, id: identify('target', r.id, o.tool) })) })),
    })) })),
    groups: groups.map(g => ({ ...g, people: people(g.people), role: { before: role(g.role.before), after: role(g.role.after) }, targets: g.targets.map(t => ({ ...t, targetId: identify('target', t.targetId, t.tool) })) })),
    later: later.map(({ roleName: _n, ...l }) => ({ ...l, roleId: role(l.roleId) })),
  }
  return createHash('sha256').update(canonical(fields)).digest('base64url')
}
function effectOf(db: Database.Database, kind: AccessChangeKind, people: Map<string, Omit<AccessEffectGroup, 'count' | 'people'>>, laterBefore: ReturnType<typeof roleLaterLevels>, laterAfter: ReturnType<typeof roleLaterLevels>, operations: OperationEffect[], identify: Identify): AccessEffect {
  const byEffect = new Map<string, { effect: Omit<AccessEffectGroup, 'count' | 'people'>; ids: string[] }>()
  for (const [id, effect] of people) { const key = canonical(effect), group = byEffect.get(key); if (group) group.ids.push(id); else byEffect.set(key, { effect, ids: [id] }) }
  const names = new Map((stmt(db, 'SELECT id, username, display_name AS displayName FROM users WHERE id IN (SELECT value FROM json_each(?))').all(JSON.stringify([...people.keys()])) as AffectedPerson[]).map(u => [u.id, u]))
  const groups = [...byEffect.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, { effect, ids }]) => ({ count: ids.length, people: ids.sort().map(id => names.get(id) ?? { id, username: id, displayName: id }), ...effect }))
  const laterInstances = [...new Set([...laterBefore.keys(), ...laterAfter.keys()])].sort().flatMap(key => {
    const b = laterBefore.get(key), a = laterAfter.get(key), { role_id: roleId, name: roleName, tool } = (a ?? b)!, before = b?.later_level ?? 'none', after = a?.later_level ?? 'none'
    return before === after ? [] : [{ roleId, roleName, tool, before, after }]
  })
  const affected = new Set([...people.keys(), ...operations.flatMap(o => o.holders.flatMap(h => h.people.map(p => p.id)))])
  return { kind, peopleAffected: affected.size, groups, laterInstances, operations, fingerprint: fingerprintOf(kind, groups, laterInstances, operations, identify) }
}

/** Whether a save without a fingerprint is allowed: never, or only when it changes nothing effectiveAccess reads. */
export type FingerprintRule = 'always' | 'when-access-reads-change'
// The tool and instance rows effectiveAccess reads besides the role model and people, which every effect already covers.
const accessInputs = (db: Database.Database) => canonical([
  (stmt(db, 'SELECT name, enabled, native_settings, raw_api_mode, raw_api_routes, restrict_commands FROM tools ORDER BY name').all() as { native_settings: string; raw_api_routes: string | null }[])
    .map(t => ({ ...t, native_settings: JSON.parse(t.native_settings) as unknown, raw_api_routes: t.raw_api_routes === null ? null : JSON.parse(t.raw_api_routes) as unknown })),
  stmt(db, 'SELECT id, enabled, read_only FROM credentials ORDER BY id').all(), stmt(db, 'SELECT id FROM ssh_hosts ORDER BY id').all(),
])
const allTools = (db: Database.Database) => (stmt(db, 'SELECT name FROM tools ORDER BY name').all() as { name: ToolName }[]).map(t => t.name)
// The roles and people that reach the tool at a level now: active people, an enabled tool, and an enabled instance or SSH host, unlocked for a write.
// A role's level for instances added later reaches nothing until one is added, so it is listed apart. An SSH role reaches a host through an account on it, and its sudo account only with sudo.
// A Raw API route also needs the role's Raw API checkbox for the tool.
function holdersOf(db: Database.Database, tool: ToolName, level: 'read' | 'write', rawApi: boolean): OperationHolders {
  if (!stmt(db, 'SELECT 1 FROM tools WHERE name = ? AND enabled = 1').get(tool)) return { level, roles: [], targets: [], later: [], count: 0, people: [] }
  const unlocked = level === 'write' ? 1 : 0
  const reached = (tool === 'ssh-axi'
    ? stmt(db, `SELECT r.id AS roleId, r.name AS role, h.id, h.id || CASE WHEN MAX(b.sudo) = 0 THEN '' WHEN MIN(b.sudo) = 0 THEN ' with and without sudo' ELSE ' with sudo' END AS name
      FROM role_ssh_hosts g JOIN roles r ON r.id = g.role_id JOIN ssh_hosts h ON h.id = g.host_id JOIN ssh_bindings b ON b.host_id = h.id AND b.sudo <= g.sudo
      WHERE h.enabled = 1 AND NOT (@unlocked = 1 AND h.read_only = 1) GROUP BY r.id, h.id ORDER BY r.name, r.id, h.id`).all({ unlocked })
    : stmt(db, `SELECT r.id AS roleId, r.name AS role, c.id, c.name FROM role_instance_levels l JOIN roles r ON r.id = l.role_id JOIN credentials c ON c.id = l.credential_id AND c.tool = l.tool
      WHERE l.tool = @tool AND (l.level = 'write' OR @unlocked = 0 AND l.level = 'read') AND c.enabled = 1 AND NOT (@unlocked = 1 AND c.read_only = 1)
      AND (@rawApi = 0 OR EXISTS (SELECT 1 FROM role_tool_access a WHERE a.role_id = r.id AND a.tool = l.tool AND a.raw_api = 1)) ORDER BY r.name, r.id, c.name`).all({ tool, unlocked, rawApi: Number(rawApi) })) as { roleId: string; role: string; id: string; name: string }[]
  const byRole = new Map<string, OperationHolders['targets'][number]>()
  for (const { roleId, role, id, name } of reached) { const seen = byRole.get(roleId); if (seen) seen.reaches.push({ id, name }); else byRole.set(roleId, { roleId, role, reaches: [{ id, name }] }) }
  const people = stmt(db, 'SELECT id, username, display_name AS displayName FROM users WHERE archived_at IS NULL AND disabled = 0 AND role_id IN (SELECT value FROM json_each(?)) ORDER BY id').all(JSON.stringify([...byRole.keys()])) as AffectedPerson[]
  const callsRawApi = (roleId: string) => !!stmt(db, 'SELECT 1 FROM role_tool_access WHERE role_id = ? AND tool = ? AND raw_api = 1').get(roleId, tool)
  const later = readLaterLevels(db, tool).filter(r => (level === 'read' || r.level === 'write') && (!rawApi || callsRawApi(r.roleId))).map(r => ({ roleId: r.roleId, role: r.name })), targets = [...byRole.values()]
  return { level, roles: targets.map(t => t.role), targets, later, count: people.length, people }
}
function operationEffects(db: Database.Database, measures: readonly (readonly [ToolName, ReturnType<OperationMeasure>])[]): OperationEffect[] {
  return measures.flatMap(([tool, compare]) => [compare() ?? []].flat().map(preview => [tool, preview] as const)).flatMap(([tool, preview]): OperationEffect[] => {
    const { lists: { opens, closes, depends }, settingChanges, rawApi } = preview
    if (preview.unavailable) return [{ tool, opened: [], closed: [], depends: [], settingChanges: [], notes: {}, unavailable: preview.unavailable, ...(rawApi ? { rawApi } : {}), holders: (['read', 'write'] as const).map(l => holdersOf(db, tool, l, !!rawApi)) }]
    if (!preview.changes) return []
    const changed = [...opens, ...closes, ...depends, ...settingChanges], levels = (['read', 'write'] as const).filter(l => changed.some(e => e.effect === l))
    const names = (list: readonly PreviewEntry[]) => list.map(e => e.command)
    return [{ tool, opened: names(opens), closed: names(closes), depends: names(depends), settingChanges: names(settingChanges), notes: Object.fromEntries(changed.flatMap(e => e.note ? [[e.command, e.note]] : [])), ...(rawApi ? { rawApi } : {}), holders: levels.map(l => holdersOf(db, tool, l, !!rawApi)) }]
  })
}
interface Measured<T> { value: T; effect: AccessEffect; needsFingerprint: boolean }
/** Runs the write and works out its effect from effectiveAccess before and after, in the caller's transaction. */
function measure<T>(db: Database.Database, change: AccessChange, environment: NodeJS.ProcessEnv, rule: FingerprintRule, write: () => T): Measured<T> {
  const tools = change.tools && new Set(change.tools), beforeIds = resolvePeople(db, change.people)
  const rowsBefore = rowNames(db)
  const before = new Map(beforeIds.map(id => [id, personState(db, id, tools, environment)])), laterBefore = roleLaterLevels(db), inputsBefore = rule === 'always' ? '' : accessInputs(db)
  const { operations } = change, measures = operations ? (change.tools ?? allTools(db)).map(t => [t, operations(db, t)] as const) : []
  const value = write()
  const effects = new Map<string, Omit<AccessEffectGroup, 'count' | 'people'>>(), afterIds = new Set([...beforeIds, ...resolvePeople(db, change.people)])
  for (const id of afterIds) { const e = personEffect(before.get(id) ?? noPerson, personState(db, id, tools, environment)); if (e) effects.set(id, e) }
  const effect = effectOf(db, change.kind, effects, laterBefore, roleLaterLevels(db), operationEffects(db, measures), identifyRows(rowsBefore, rowNames(db)))
  return { value, effect, needsFingerprint: rule === 'always' || effect.peopleAffected > 0 || effect.laterInstances.length > 0 || effect.operations.length > 0 || inputsBefore !== accessInputs(db) }
}

const rollback = Symbol('preview rollback')
/** `preview(change)`: saves nothing. The write runs in a transaction that is always rolled back. */
export function previewAccessChange(db: Database.Database, change: AccessChange, environment: NodeJS.ProcessEnv, write: () => unknown): AccessEffect {
  return measureRolledBack(db, change, environment, 'always', write).effect
}
function measureRolledBack(db: Database.Database, change: AccessChange, environment: NodeJS.ProcessEnv, rule: FingerprintRule, write: () => unknown): Measured<unknown> {
  let measured: Measured<unknown> | undefined
  try { db.transaction(() => { measured = measure(db, change, environment, rule, write); throw rollback }).immediate() } catch (e) { if (e !== rollback) throw adminChangeError(e) }
  return measured!
}

/**
 * `apply(change, fingerprint)`: runs inside the save transaction, recomputes the effect and refuses unless it is the one previewed.
 * The fingerprint may be left out only under `when-access-reads-change`, when the save changes nothing effectiveAccess reads.
 */
export function applyAccessChange<T>(db: Database.Database, change: AccessChange, fingerprint: string | undefined, environment: NodeJS.ProcessEnv, write: () => T, rule: FingerprintRule = 'always'): T {
  if (!db.inTransaction) throw new ArtiumError('INTERNAL_ERROR', 'An access change must run inside its save transaction.')
  const measured = measure(db, change, environment, rule, write)
  requirePreviewed(measured, fingerprint)
  return measured.value
}
function requirePreviewed({ effect, needsFingerprint }: Measured<unknown>, fingerprint: string | undefined): void {
  if (fingerprint === undefined && needsFingerprint) throw new ArtiumError('ACCESS_PREVIEW_REQUIRED')
  if (fingerprint !== undefined && fingerprint !== effect.fingerprint) { const stale = new ArtiumError('ACCESS_PREVIEW_STALE'); stale.accessEffect = effect; throw stale }
}

export { previewPath }
export interface AccessSave {
  readonly previewing: boolean
  /** Runs the write as this route's access change in one audited transaction. For the preview twin it rolls the write back and answers with the effect. */
  change<T>(reach: AccessReach, events: AuditEvent | AuditEvent[], write: () => T): T
  /** The same as `change`, audited as `auditAdminChange` does. */
  adminChange<T>(reach: AccessReach, action: AdminChangeAction, targetId: string, write: (actor: string, now: number) => T, extra?: Partial<Extract<AuditEvent, { event: 'admin-change' }>>): T
  /** For a route whose write happens in a later request: checks the fingerprint against the effect of `write` without saving it, and returns the fingerprint for `applyAccessChange` in that request. */
  deferred(reach: AccessReach, write: () => unknown): string | undefined
}
export interface AccessRouteContext { app: PluginApp; db: Database.Database; audit: Audit; authorize: (request: FastifyRequest) => string; environment: NodeJS.ProcessEnv }
export const accessRouteContext = (shell: MountedShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string): AccessRouteContext => ({ app: shell.app, db, audit, authorize, environment: shell.services.environment })
class Previewed { constructor(readonly effect: AccessEffect) {} }
const fingerprintPattern = /^[A-Za-z0-9_-]{43}$/
function takeFingerprint(req: FastifyRequest): string | undefined {
  const body = req.body; if (body === null || typeof body !== 'object' || Array.isArray(body) || !Object.hasOwn(body, 'accessFingerprint')) return undefined
  const { accessFingerprint, ...rest } = body as Record<string, unknown>; req.body = rest
  if (typeof accessFingerprint !== 'string' || !fingerprintPattern.test(accessFingerprint)) throw new ArtiumError('INVALID_INPUT', 'accessFingerprint must be the fingerprint a preview returned.')
  return accessFingerprint
}

/**
 * Registers an access-changing admin route and its preview twin, `POST <path>/preview/<method>`, which takes the same input and answers with the effect.
 * The save refuses a fingerprint that no longer matches. Under the `always` rule a request without `accessFingerprint` is refused before the handler runs.
 */
export function onAccessChange<R extends { method: 'POST' | 'PUT' | 'PATCH' | 'DELETE'; path: string }>(ctx: AccessRouteContext, route: R, kind: AccessChangeKind, handler: (req: FastifyRequest, reply: FastifyReply, save: AccessSave) => Promise<unknown>, rule: FingerprintRule = 'always'): void {
  const { app, db, audit, authorize, environment } = ctx
  if (!(accessChangeRoutes as readonly string[]).includes(`${route.method} ${route.path}`)) throw new Error(`${route.method} ${route.path} changes access but is missing from accessChangeRoutes, so its forms would save without a preview`)
  app.route({ method: route.method, url: route.path, handler: async (req, reply) => {
    authorize(req); const fingerprint = takeFingerprint(req)
    if (fingerprint === undefined && rule === 'always') throw new ArtiumError('ACCESS_PREVIEW_REQUIRED')
    return handler(req, reply, {
      previewing: false,
      change: (reach, events, write) => audit.change(events, () => applyAccessChange(db, { kind, ...reach }, fingerprint, environment, write, rule)).value,
      adminChange: (reach, action, targetId, write, extra) => auditAdminChange(audit, authorize, req, action, targetId, (actor, now) => applyAccessChange(db, { kind, ...reach }, fingerprint, environment, () => write(actor, now), rule), extra),
      deferred: (reach, write) => { requirePreviewed(measureRolledBack(db, { kind, ...reach }, environment, rule, () => { authorize(req); return write() }), fingerprint); return fingerprint },
    })
  } })
  app.route({ method: 'POST', url: previewPath(route), handler: async (req, reply) => {
    authorize(req); takeFingerprint(req); reply.header('Cache-Control', 'no-store')
    const preview = (reach: AccessReach, write: () => unknown) => new Previewed(previewAccessChange(db, { kind, ...reach }, environment, write))
    try {
      await handler(req, reply, {
        previewing: true,
        change: (reach, _events, write) => { throw preview(reach, () => { authorize(req); return write() }) },
        adminChange: (reach, _action, _targetId, write) => { throw preview(reach, () => write(authorize(req), Date.now())) },
        deferred: (reach, write) => { throw preview(reach, () => { authorize(req); return write() }) },
      })
    } catch (e) { if (e instanceof Previewed) return reply.code(200).send(e.effect); throw e }
    return reply.code(200).send(previewAccessChange(db, { kind, people: 'nobody' }, environment, () => undefined))
  } })
}
