import { createHash } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { accessChangeRoutes, previewPath } from '../../shared/access-change-routes.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { scheduleShadowRebuild } from '../access-migration/rebuild.js'
import { effectiveAccess, type InstanceAccess, type SshHostAccess } from '../policy/policy.js'
import type { MountedShell, PluginApp } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import { accessModel, type AccessLevel, type AccessModel } from '../store/role-access.js'
import { adminChangeError, auditAdminChange, stmt } from './forms.js'
import { writeCheckedOldModelCopy } from '../access-migration/copy.js'
import { heldStep, noteAccessChange, refuseWhileHeld } from '../access-migration/hold.js'
import { storedToolSettings, toolSettings } from '../policy/tool-settings.js'
import { comparePreview, type CommandDecision, type PreviewEntry } from './restrict-commands.js'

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
/** `tools` narrows the targets that are compared, for changes that cannot affect other tools. */
/**
 * `decisions` asks the run how it answers each command the tool offers, so the effect lists the commands a save opens or closes where no level changes.
 * It returns undefined when the tool cannot be asked, and the effect then says so. `changedOnly` names only the commands whose answer can change, for a switch that changes a few.
 */
export interface AccessReach { readonly people: AccessPeople; readonly tools?: readonly ToolName[]; readonly decisions?: (db: Database.Database, tool: ToolName) => CommandDecision[] | undefined; readonly changedOnly?: boolean }
export interface AccessChange extends AccessReach { readonly kind: AccessChangeKind }

export type TargetAnswer = Omit<InstanceAccess, 'target' | 'tool' | 'credentialId'> | Omit<SshHostAccess, 'target' | 'hostId'>
/** A target whose answer differs. Null means the person's role gives no level on it. */
export interface TargetEffect { tool: ToolName; targetId: string; targetName: string; before: TargetAnswer | null; after: TargetAnswer | null }
export interface LaterLevelEffect { tool: ToolName; before: AccessLevel; after: AccessLevel }
/** People whose effect is identical share one group. */
export interface AccessEffectGroup {
  count: number; people: { id: string; username: string; displayName: string }[]
  role: { before: string | null; after: string | null }; targets: TargetEffect[]; later: LaterLevelEffect[]
}
export interface RoleLaterLevelEffect extends LaterLevelEffect { roleId: string; roleName: string }
/**
 * What a change does to access. `laterInstances` is the per-role "instances added later" level that changed.
 * The fingerprint covers everything except people's and roles' display names. It names a target by tool and name, and a person the change creates by username, because each gets a new id in the save.
 */
/**
 * Commands a save opens or closes on a tool without any instance changing level, the ones whose answer then needs the request, and who holds the level they need:
 * Read only or Read/write for reads, and Read/write for writes, one entry for each level that changes.
 * `settingChanges` are commands whose answer stays the same while a setting they also need changes, such as Falcon's rtr run.
 * `notes` explains a listed command: the setting it also needs, or why it depends on the request. `unavailable` says why the commands could not be worked out.
 */
export interface OperationEffect { tool: ToolName; opened: string[]; closed: string[]; depends: string[]; settingChanges: string[]; notes: Record<string, string>; unavailable?: string; holders: { level: 'read' | 'write'; roles: string[]; people: number }[] }
export interface AccessEffect { kind: AccessChangeKind; accessModel: AccessModel; peopleAffected: number; groups: AccessEffectGroup[]; laterInstances: RoleLaterLevelEffect[]; operations: OperationEffect[]; fingerprint: string }

interface PersonState { role: string | null; targets: Map<string, RoleTarget>; later: Map<ToolName, AccessLevel> }
const noPerson: PersonState = { role: null, targets: new Map(), later: new Map() }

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
/** Every target the person's role gives a level on, answered by effectiveAccess. Empty when they have no role. */
export function roleTargets(db: Database.Database, userId: string, environment: NodeJS.ProcessEnv, tools?: ReadonlySet<ToolName>): RoleTarget[] {
  const rows = stmt(db, `SELECT l.tool, c.id, c.name FROM users u JOIN role_instance_levels l ON l.role_id = u.role_id JOIN credentials c ON c.id = l.credential_id WHERE u.id = ?
    UNION ALL SELECT 'ssh-axi' AS tool, h.id, h.id AS name FROM users u JOIN role_ssh_hosts g ON g.role_id = u.role_id JOIN ssh_hosts h ON h.id = g.host_id WHERE u.id = ? ORDER BY 1, 3`).all(userId, userId) as { tool: ToolName; id: string; name: string }[]
  return rows.flatMap(r => { if (tools && !tools.has(r.tool)) return []; const access = effectiveAccess(db, userId, r.tool, r.id, environment); return access ? [{ tool: r.tool, targetId: r.id, targetName: r.name, answer: answerOf(access) }] : [] })
}
// Only targets the person's role gives are measured: on any other target the role level is No access, so every limit leaves the answer at No access.
function personState(db: Database.Database, userId: string, tools: ReadonlySet<ToolName> | undefined, environment: NodeJS.ProcessEnv): PersonState {
  const user = stmt(db, 'SELECT role_id FROM users WHERE id = ?').get(userId) as { role_id: string | null } | undefined
  if (!user?.role_id) return noPerson
  const targets = new Map(roleTargets(db, userId, environment, tools).map(t => [`${t.tool}\0${t.targetId}`, t]))
  const later = new Map((stmt(db, "SELECT tool, later_level FROM role_tool_access WHERE role_id = ? AND later_level != 'none'").all(user.role_id) as { tool: ToolName; later_level: AccessLevel }[]).map(r => [r.tool, r.later_level]))
  return { role: user.role_id, targets, later }
}
const roleLaterLevels = (db: Database.Database) => new Map((stmt(db, 'SELECT a.role_id, r.name, a.tool, a.later_level FROM role_tool_access a JOIN roles r ON r.id = a.role_id').all() as { role_id: string; name: string; tool: ToolName; later_level: AccessLevel }[]).map(r => [`${r.role_id}\0${r.tool}`, r]))
// Sorted keys, so grouping and fingerprints never depend on the order fields were built in.
const canonical = (value: unknown): string => JSON.stringify(value, (_key, v: unknown) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : v)
const same = (a: unknown, b: unknown) => canonical(a) === canonical(b)

function personEffect(before: PersonState, after: PersonState): Omit<AccessEffectGroup, 'count' | 'people'> | undefined {
  const targets = [...new Set([...before.targets.keys(), ...after.targets.keys()])].flatMap(key => {
    const b = before.targets.get(key), a = after.targets.get(key), { tool, targetId, targetName } = (a ?? b)!
    return same(b?.answer, a?.answer) ? [] : [{ tool, targetId, targetName, before: b?.answer ?? null, after: a?.answer ?? null }]
  }).sort((x, y) => x.tool.localeCompare(y.tool) || x.targetName.localeCompare(y.targetName) || x.targetId.localeCompare(y.targetId))
  const later = [...new Set([...before.later.keys(), ...after.later.keys()])].sort().flatMap(tool => {
    const b = before.later.get(tool) ?? 'none', a = after.later.get(tool) ?? 'none'; return b === a ? [] : [{ tool, before: b, after: a }]
  })
  return targets.length || later.length || before.role !== after.role ? { role: { before: before.role, after: after.role }, targets, later } : undefined
}
function fingerprintOf(kind: AccessChangeKind, model: AccessModel, groups: AccessEffectGroup[], later: RoleLaterLevelEffect[], operations: OperationEffect[], created: ReadonlySet<string>): string {
  const fields = { kind, model, operations, groups: groups.map(({ people, targets, ...g }) => ({ ...g, people: people.map(p => created.has(p.id) ? { created: p.username } : p.id), targets: targets.map(({ targetId: _id, ...t }) => t) })), later: later.map(({ roleName: _n, ...l }) => l) }
  return createHash('sha256').update(canonical(fields)).digest('base64url')
}
function effectOf(db: Database.Database, kind: AccessChangeKind, model: AccessModel, people: Map<string, Omit<AccessEffectGroup, 'count' | 'people'>>, laterBefore: ReturnType<typeof roleLaterLevels>, laterAfter: ReturnType<typeof roleLaterLevels>, operations: OperationEffect[], created: ReadonlySet<string>): AccessEffect {
  const byEffect = new Map<string, { effect: Omit<AccessEffectGroup, 'count' | 'people'>; ids: string[] }>()
  for (const [id, effect] of people) { const key = canonical(effect), group = byEffect.get(key); if (group) group.ids.push(id); else byEffect.set(key, { effect, ids: [id] }) }
  const names = new Map((stmt(db, 'SELECT id, username, display_name AS displayName FROM users WHERE id IN (SELECT value FROM json_each(?))').all(JSON.stringify([...people.keys()])) as { id: string; username: string; displayName: string }[]).map(u => [u.id, u]))
  const groups = [...byEffect.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, { effect, ids }]) => ({ count: ids.length, people: ids.sort().map(id => names.get(id) ?? { id, username: id, displayName: id }), ...effect }))
  const laterInstances = [...new Set([...laterBefore.keys(), ...laterAfter.keys()])].sort().flatMap(key => {
    const b = laterBefore.get(key), a = laterAfter.get(key), { role_id: roleId, name: roleName, tool } = (a ?? b)!, before = b?.later_level ?? 'none', after = a?.later_level ?? 'none'
    return before === after ? [] : [{ roleId, roleName, tool, before, after }]
  })
  return { kind, accessModel: model, peopleAffected: people.size, groups, laterInstances, operations, fingerprint: fingerprintOf(kind, model, groups, laterInstances, operations, created) }
}

/** Whether a save without a fingerprint is allowed outside `shadow`: never, or only when it changes nothing effectiveAccess reads. */
export type FingerprintRule = 'always' | 'when-access-reads-change'
// The tool and instance rows effectiveAccess reads besides the role model and people, which every effect already covers.
const accessInputs = (db: Database.Database) => canonical([
  (stmt(db, 'SELECT name, enabled, native_settings, raw_api_mode, raw_api_routes, restrict_commands FROM tools ORDER BY name').all() as { native_settings: string; raw_api_routes: string | null }[])
    .map(t => ({ ...t, native_settings: JSON.parse(t.native_settings) as unknown, raw_api_routes: t.raw_api_routes === null ? null : JSON.parse(t.raw_api_routes) as unknown })),
  stmt(db, 'SELECT id, enabled, read_only FROM credentials ORDER BY id').all(), stmt(db, 'SELECT id FROM ssh_hosts ORDER BY id').all(),
])
const allTools = (db: Database.Database) => (stmt(db, 'SELECT name FROM tools ORDER BY name').all() as { name: ToolName }[]).map(t => t.name)
// The people who reach the tool at a level through a role: active people, an enabled tool, and an enabled instance or SSH host, unlocked for a write.
// A role's level for instances added later counts too. An SSH role reaches its hosts through role_ssh_hosts, which has no level.
function holdersOf(db: Database.Database, tool: ToolName, level: 'read' | 'write'): OperationEffect['holders'][number] {
  const levels = level === 'write' ? "('write')" : "('read', 'write')", unlocked = level === 'write' ? ' AND c.read_only = 0' : '', hostUnlocked = level === 'write' ? ' AND h.read_only = 0' : ''
  const roles = `SELECT l.role_id FROM role_instance_levels l JOIN credentials c ON c.id = l.credential_id WHERE l.tool = @tool AND l.level IN ${levels} AND c.enabled = 1${unlocked}
    UNION SELECT role_id FROM role_tool_access WHERE tool = @tool AND later_level IN ${levels}${tool === 'ssh-axi' ? ` UNION SELECT r.role_id FROM role_ssh_hosts r JOIN ssh_hosts h ON h.id = r.host_id WHERE h.enabled = 1${hostUnlocked}` : ''}`
  if (!stmt(db, 'SELECT 1 FROM tools WHERE name = ? AND enabled = 1').get(tool)) return { level, roles: [], people: 0 }
  return {
    level,
    roles: (stmt(db, `SELECT name FROM roles WHERE id IN (${roles}) ORDER BY name`).all({ tool }) as { name: string }[]).map(r => r.name),
    people: (stmt(db, `SELECT count(*) AS n FROM users WHERE archived_at IS NULL AND disabled = 0 AND role_id IN (${roles})`).get({ tool }) as { n: number }).n,
  }
}
function operationEffects(db: Database.Database, reach: AccessReach, before: ReadonlyMap<ToolName, CommandDecision[] | undefined>): OperationEffect[] {
  return [...before].flatMap(([tool, b]) => {
    const preview = comparePreview(b, reach.decisions!(db, tool)), { opens, closes } = preview.lists, settingChanges = preview.settingChanges
    // "Show secrets" changes the settings of a few commands only, so it names only the commands whose answer it can change, not every command that depends on the request.
    const depends = reach.changedOnly ? preview.lists.depends.filter(e => e.changed) : preview.lists.depends
    if (preview.unavailable) return [{ tool, opened: [], closed: [], depends: [], settingChanges: [], notes: {}, unavailable: preview.unavailable, holders: [] }]
    if (!preview.changes) return []
    const changed = [...opens, ...closes, ...depends, ...settingChanges], levels = (['read', 'write'] as const).filter(l => changed.some(e => e.effect === l))
    const names = (list: readonly PreviewEntry[]) => list.map(e => e.command)
    return [{ tool, opened: names(opens), closed: names(closes), depends: names(depends), settingChanges: names(settingChanges), notes: Object.fromEntries(changed.flatMap(e => e.note ? [[e.command, e.note]] : [])), holders: levels.map(l => holdersOf(db, tool, l)) }]
  })
}
interface Measured<T> { value: T; effect: AccessEffect; needsFingerprint: boolean }
/** Runs the write and works out its effect from effectiveAccess before and after, in the caller's transaction. */
function measure<T>(db: Database.Database, change: AccessChange, environment: NodeJS.ProcessEnv, rule: FingerprintRule, write: () => T): Measured<T> {
  const model = accessModel(db), tools = change.tools && new Set(change.tools), beforeIds = resolvePeople(db, change.people)
  const existed = new Set(userIds(db, 'SELECT id FROM users WHERE id IN (SELECT value FROM json_each(?))', JSON.stringify(beforeIds)))
  const before = new Map(beforeIds.map(id => [id, personState(db, id, tools, environment)])), laterBefore = roleLaterLevels(db), inputsBefore = rule === 'always' ? '' : accessInputs(db)
  const decisions = model === 'shadow' ? undefined : change.decisions, decisionsBefore = new Map(decisions ? (change.tools ?? allTools(db)).map(t => [t, decisions(db, t)]) : [])
  const value = write()
  const effects = new Map<string, Omit<AccessEffectGroup, 'count' | 'people'>>(), afterIds = new Set([...beforeIds, ...resolvePeople(db, change.people)])
  for (const id of afterIds) { const e = personEffect(before.get(id) ?? noPerson, personState(db, id, tools, environment)); if (e) effects.set(id, e) }
  const effect = effectOf(db, change.kind, model, effects, laterBefore, roleLaterLevels(db), decisions ? operationEffects(db, change, decisionsBefore) : [], new Set([...afterIds].filter(id => !existed.has(id))))
  return { value, effect, needsFingerprint: model !== 'shadow' && (rule === 'always' || effect.peopleAffected > 0 || effect.laterInstances.length > 0 || effect.operations.length > 0 || inputsBefore !== accessInputs(db)) }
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
 * The fingerprint may be left out while the access model is `shadow`, so the current screens keep working there, and under `when-access-reads-change` when the save changes nothing effectiveAccess reads.
 */
export function applyAccessChange<T>(db: Database.Database, change: AccessChange, fingerprint: string | undefined, environment: NodeJS.ProcessEnv, write: () => T, rule: FingerprintRule = 'always'): T {
  if (!db.inTransaction) throw new ArtiumError('INTERNAL_ERROR', 'An access change must run inside its save transaction.')
  const held = heldStep(db) !== undefined, limitsBefore = held ? toolLimits(db) : null
  const measured = measure(db, change, environment, rule, write)
  requirePreviewed(measured, fingerprint)
  if (held && (givesAccess(measured.effect) || widens(limitsBefore!, toolLimits(db)))) throw new ArtiumError('ACCESS_CHANGE_HELD')
  afterAccessChange(db, change, measured.effect)
  return measured.value
}
// Everything an answer allows, so that "gives access" is "allows something it did not allow before".
function allowedParts(a: TargetAnswer | null): Set<string> {
  const parts = new Set<string>(); if (!a) return parts
  if ('ordinary' in a) { for (const [account, actions] of [['ordinary', a.ordinary], ['sudo', a.sudo]] as const) for (const [action, answer] of Object.entries(actions)) if (answer.allowed) parts.add(`${account}:${action}`); return parts }
  const rank = { none: 0, read: 1, write: 2 } as const
  for (let r = 1; r <= rank[a.level]; r++) parts.add(`level:${r}`)
  for (let r = 1; r <= rank[a.rawApi.level]; r++) parts.add(`raw:${r}`)
  if (a.namedChanges) parts.add('named')
  for (const k of a.kubernetesSessions ?? []) parts.add(`kubernetes:${k}`)
  for (const [category, ops] of Object.entries(a.shodanOperations ?? {})) for (const op of ops) parts.add(`shodan:${category}:${op}`)
  return parts
}
const rawModeRank: Record<string, number> = { off: 0, read: 1, 'read-writes': 2 }
const listed = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
/**
 * Whether tool settings changed in any way other than dropping items from a list. Each tool's write policy reads its own flags and caps from these settings,
 * and a flag may allow or restrict, so every other difference counts: a switch either way, a cap raised, lowered or removed, a new item or key.
 * That holds some saves that only take access away, and never misses one that widens.
 */
function settingsWiden(before: unknown, after: unknown): boolean {
  if (Array.isArray(before) && Array.isArray(after)) return after.some(a => !before.some(b => isDeepStrictEqual(a, b)))
  if (isRecord(before) && isRecord(after)) return [...new Set([...Object.keys(before), ...Object.keys(after)])].some(k => !(k in before) || !(k in after) || settingsWiden(before[k], after[k]))
  return !isDeepStrictEqual(before, after)
}
interface ToolLimits { settings: unknown; stored: unknown; restricted: boolean; rawMode: number; routes: Set<string> }
/**
 * The tool-wide limits a held step compares before and after a save: the native settings that apply and the stored ones, the Raw API mode, each Raw API route and the "Restrict commands" setting.
 * The stored settings count on their own because a protected command keeps them while the tool's other commands follow the vendor.
 * An answer can stay the same while these widen, for example a new operation on a tool whose named changes were already usable.
 * A route is a name, not a set of calls, so replacing a route with a narrower one still counts as new. That holds more than needed and never less.
 */
function toolLimits(db: Database.Database): Map<string, ToolLimits> {
  const out = new Map<string, ToolLimits>()
  for (const { name, restrict } of stmt(db, 'SELECT name, restrict_commands AS restrict FROM tools').all() as { name: ToolName; restrict: number }[]) {
    const t = toolSettings(db, name), routes = t.rawApiRoutes === null ? {} : JSON.parse(t.rawApiRoutes) as Record<string, unknown>, parts = new Set<string>()
    // An empty route list lets every read through, and every write through an open passthrough, so it counts as the widest list.
    for (const kind of ['get', 'write']) { const patterns = listed(routes[kind]); if (!patterns.length) parts.add(`${kind}\0*`); for (const pattern of patterns) parts.add(`${kind}\0${pattern}`) }
    out.set(name, { settings: t.native, stored: storedToolSettings(db, name).native, restricted: restrict !== 0, rawMode: rawModeRank[t.rawApiMode] ?? 0, routes: parts })
  }
  return out
}
const widens = (before: ReadonlyMap<string, ToolLimits>, after: ReadonlyMap<string, ToolLimits>): boolean => [...after].some(([name, a]) => {
  const b = before.get(name); return !b || settingsWiden(b.settings, a.settings) || settingsWiden(b.stored, a.stored) || b.restricted && !a.restricted || a.rawMode > b.rawMode || [...a.routes].some(r => !b.routes.has(r))
})
/** Whether a change gives anyone something they could not do before, now or on instances added later. Such changes are held while a step of section 7.3 runs. */
export function givesAccess(effect: AccessEffect): boolean {
  const rank = { none: 0, read: 1, write: 2 } as const
  if (effect.laterInstances.some(l => rank[l.after] > rank[l.before]) || effect.operations.some(o => o.opened.length > 0 || o.depends.length > 0 || o.settingChanges.length > 0 || o.unavailable !== undefined)) return true
  return effect.groups.some(g => g.later.some(l => rank[l.after] > rank[l.before]) || g.targets.some(t => { const before = allowedParts(t.before); return [...allowedParts(t.after)].some(p => !before.has(p)) }))
}
function requirePreviewed({ effect, needsFingerprint }: Measured<unknown>, fingerprint: string | undefined): void {
  if (fingerprint === undefined && needsFingerprint) throw new ArtiumError('ACCESS_PREVIEW_REQUIRED')
  if (fingerprint !== undefined && fingerprint !== effect.fingerprint) { const stale = new ArtiumError('ACCESS_PREVIEW_STALE'); stale.accessEffect = effect; throw stale }
}

/**
 * The one point after every access change is written and before it commits. It counts the change for a held step.
 * In shadow the save changed the old records, so the rebuild catches up once the save has committed.
 * In a running or paused trial it rewrites the old model's copy and checks it (proposal section 7.3), refusing the save if the copy would give anyone more than the role model.
 * The whole copy is rewritten, which covers the people in `effect` and keeps the copy a function of the role model alone.
 */
function afterAccessChange(db: Database.Database, _change: AccessChange, effect: AccessEffect): void {
  if (accessModel(db) === 'shadow') scheduleShadowRebuild(db)
  else if (effect.accessModel === 'trial' || effect.accessModel === 'trial-paused') writeCheckedOldModelCopy(db, undefined, 'This save would let the old model copy give someone more than the role model. Nothing was saved.')
  // Counted only once nothing can refuse the save, so a refused save does not make a held step start over.
  noteAccessChange(db)
}

export { previewPath }
export interface AccessSave {
  readonly previewing: boolean
  /** Runs the write as this route's access change in one audited transaction. For the preview twin it rolls the write back and answers with the effect. */
  change<T>(reach: AccessReach, events: AuditEvent | AuditEvent[], write: () => T): T
  /** The same as `change`, audited as `auditAdminChange` does. */
  adminChange<T>(reach: AccessReach, action: string, targetId: string, write: (actor: string, now: number) => T, extra?: Partial<Extract<AuditEvent, { event: 'admin-change' }>>): T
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
 * Outside `shadow` the save refuses a fingerprint that no longer matches. Under the `always` rule a request without `accessFingerprint` is refused before the handler runs.
 */
export function onAccessChange<R extends { method: 'POST' | 'PUT' | 'PATCH' | 'DELETE'; path: string }>(ctx: AccessRouteContext, route: R, kind: AccessChangeKind, handler: (req: FastifyRequest, reply: FastifyReply, save: AccessSave) => Promise<unknown>, rule: FingerprintRule = 'always'): void {
  const { app, db, audit, authorize, environment } = ctx
  if (!(accessChangeRoutes as readonly string[]).includes(`${route.method} ${route.path}`)) throw new Error(`${route.method} ${route.path} changes access but is missing from accessChangeRoutes, so its forms would save without a preview`)
  app.route({ method: route.method, url: route.path, handler: async (req, reply) => {
    authorize(req); const fingerprint = takeFingerprint(req)
    if (fingerprint === undefined && rule === 'always' && accessModel(db) !== 'shadow') throw new ArtiumError('ACCESS_PREVIEW_REQUIRED')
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

/** Old access routes are refused in every state after `shadow`, so nothing changes access outside this contract. In shadow they are refused while a step holds changes, because their effect is not measured. */
export function refuseReplacedAccessRoute(db: Database.Database): void { if (accessModel(db) !== 'shadow') throw new ArtiumError('ACCESS_ROUTE_REPLACED'); refuseWhileHeld(db) }
/** The role model's own routes are refused in `shadow`, where the old model decides. */
export function requireRoleAccessModel(db: Database.Database): AccessModel { const model = accessModel(db); if (model === 'shadow') throw new ArtiumError('ACCESS_MODEL_NOT_STARTED'); return model }
