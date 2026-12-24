import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import { z } from 'zod'
import { rawApiModeSchema, rawApiRoutesSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { revokeUserSessions } from '../auth/tokens.js'
import { parseRawApiRoutes } from '../policy/policy.js'
import { showSecretsStored } from '../policy/call-settings.js'
import { canonicalSettings, restrictCommandsStored, storedToolSettings } from '../policy/tool-settings.js'
import { stmt, type ToolName } from '../store/db.js'
import { setPersonRole } from '../store/role-access.js'
import { allowedAccessKeys } from './access-calls.js'

// The restore procedure of proposal section 7.3. A restore cannot trust the audit log to say what was removed since the backup, so it works from an export of the store being replaced.
// With an export, the restored server lets in administrators only until every line the restore gives beyond the export is reduced or accepted by name.
// Without one, every open invitation is revoked at restore, and administrators confirm the people on each role, role by role.

const personStates = ['enabled', 'disabled', 'archived'] as const, invitationStates = ['pending', 'expired', 'claimed', 'revoked'] as const
// Not a z.record, which leaves out a `__proto__` key, so the comparison would not see it.
const storedSettingsSchema = z.custom<Record<string, unknown>>(v => !!v && typeof v === 'object' && !Array.isArray(v))
const toolLimitsSchema = z.strictObject({ nativeSettings: storedSettingsSchema, restrictCommands: z.boolean(), rawApiMode: rawApiModeSchema, rawApiRoutes: rawApiRoutesSchema })
type ToolLimits = z.infer<typeof toolLimitsSchema>
/** A list that names each entry once. Of two entries for one tool or person, the review would compare only the last. */
const uniqueList = <T extends z.ZodType>(entry: T, name: (e: z.infer<T>) => string) => z.array(entry).refine(list => new Set(list.map(name)).size === list.length)
export const accessExportSchema = z.strictObject({
  // Exports from earlier releases name the access model their store was in. This release writes `final` only.
  format: z.literal('artium-access-export'), version: z.literal(1), exportedAt: z.string(), accessModel: z.enum(['shadow', 'trial', 'trial-paused', 'final']),
  people: uniqueList(z.strictObject({ id: z.string(), username: z.string(), state: z.enum(personStates), administrator: z.boolean() }), p => p.id),
  invitations: uniqueList(z.strictObject({ id: z.string(), state: z.enum(invitationStates) }), i => i.id),
  targets: uniqueList(z.strictObject({ tool: toolSchema, id: z.string(), name: z.string(), enabled: z.boolean(), locked: z.boolean() }), t => `${t.tool}\0${t.id}`),
  /** The exports of releases up to 0.0.73 have no `limits`. */
  tools: uniqueList(z.strictObject({ name: toolSchema, enabled: z.boolean(), limits: toolLimitsSchema.optional() }), t => t.name),
  /** Every call a person can make, as `person\0tool\0target\0call\0detail`. */
  access: z.array(z.string()),
})
export type AccessExport = z.infer<typeof accessExportSchema>

/** Everything stored on the tool that limits its calls for every caller. Comparing it whole needs no list of which setting gives what. */
function toolLimits(db: Database.Database, tool: ToolName): ToolLimits {
  const { native, rawApiMode, rawApiRoutes } = storedToolSettings(db, tool)
  return JSON.parse(canonicalSettings({ nativeSettings: { ...native, ...(showSecretsStored(db, tool) ? { showSecrets: true } : {}) }, restrictCommands: restrictCommandsStored(db, tool), rawApiMode, rawApiRoutes: parseRawApiRoutes(rawApiRoutes) })!) as ToolLimits
}

/** What every person can reach per target and kind of call, who is disabled or archived, every invitation's state, every lock and on-or-off switch, and each tool's limits. */
export function buildAccessExport(db: Database.Database, environment: NodeJS.ProcessEnv): AccessExport {
  const now = Date.now()
  return {
    format: 'artium-access-export', version: 1, exportedAt: new Date(now).toISOString(), accessModel: 'final',
    people: (stmt(db, 'SELECT id, username, disabled, archived_at, administrator FROM users ORDER BY id').all() as { id: string; username: string; disabled: number; archived_at: number | null; administrator: number }[])
      .map(p => ({ id: p.id, username: p.username, state: p.archived_at !== null ? 'archived' : p.disabled ? 'disabled' : 'enabled', administrator: p.administrator === 1 })),
    invitations: (stmt(db, 'SELECT id, claimed_at, revoked_at, expires_at FROM invitations ORDER BY id').all() as { id: string; claimed_at: number | null; revoked_at: number | null; expires_at: number }[])
      .map(i => ({ id: i.id, state: i.claimed_at !== null ? 'claimed' : i.revoked_at !== null ? 'revoked' : i.expires_at <= now ? 'expired' : 'pending' })),
    targets: [...(stmt(db, "SELECT tool, id, name, enabled, read_only FROM credentials WHERE tool != 'ssh-axi' ORDER BY tool, id").all() as { tool: ToolName; id: string; name: string; enabled: number; read_only: number }[]),
      ...(stmt(db, "SELECT 'ssh-axi' AS tool, id, id AS name, enabled, read_only FROM ssh_hosts ORDER BY id").all() as { tool: ToolName; id: string; name: string; enabled: number; read_only: number }[])]
      .map(t => ({ tool: t.tool, id: t.id, name: t.name, enabled: t.enabled === 1, locked: t.read_only === 1 })),
    tools: (stmt(db, 'SELECT name, enabled FROM tools ORDER BY name').all() as { name: ToolName; enabled: number }[]).map(t => ({ name: t.name, enabled: t.enabled === 1, limits: toolLimits(db, t.name) })),
    access: allowedAccessKeys(db, environment),
  }
}

export type RestoreLineKind = 'tool-on' | 'tool-limits' | 'target-on' | 'target-unlocked' | 'person-enabled' | 'administrator' | 'invitation-open' | 'access' | 'role-members'
export type RestoreReduction = 'turn-off-tool' | 'turn-off-target' | 'lock-target' | 'disable-person' | 'demote-administrator' | 'revoke-invitation' | 'remove-role' | null
/**
 * One thing the restore gives beyond the export, or one role whose people need confirming. `confirmName` is what the administrator types to accept or confirm it.
 * `reduction` is the offered change that removes it, or null for a role confirmation.
 * A `tool-limits` line has the top-level settings that differ in `changes`, each without `before` or `now` where it is not set, or no `changes` when the export does not record the tool's limits.
 */
export interface SettingChange { setting: string; before?: unknown; now?: unknown }
export interface RestoreLine { key: string; kind: RestoreLineKind; reduction: RestoreReduction; confirmName: string; subject: string; tool: ToolName | null; target: string | null; call: string | null; detail: string | null; members?: string[]; changes?: SettingChange[] }
export interface RestoreReview { mode: 'export' | 'no-export'; startedAt: number; lines: RestoreLine[] }

interface ReviewRow { mode: 'export' | 'no-export'; access_export: string | null; started_at: number }
const reviewRow = (db: Database.Database) => {
  try { return stmt(db, 'SELECT mode, access_export, started_at FROM access_restore_review WHERE id = 1').get() as ReviewRow | undefined }
  catch (e) { if (e instanceof Error && /no such table: access_restore_review/.test(e.message)) return undefined; throw e }
}
/** The open review's mode, or null when none is open. */
export function readRestoreReview(db: Database.Database): { mode: 'export' | 'no-export'; startedAt: number } | null {
  const r = reviewRow(db); return r ? { mode: r.mode, startedAt: r.started_at } : null
}

/** Opens the review in a freshly restored store, before it serves anyone. Without an export, every open invitation is revoked. */
export function openRestoreReview(db: Database.Database, accessExport: AccessExport | null, now = Date.now()): void {
  db.transaction(() => {
    stmt(db, 'DELETE FROM access_restore_accepted').run(); stmt(db, 'DELETE FROM access_restore_confirmed_roles').run()
    stmt(db, 'INSERT INTO access_restore_review (id, mode, access_export, started_at) VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET mode = excluded.mode, access_export = excluded.access_export, started_at = excluded.started_at').run(accessExport ? 'export' : 'no-export', accessExport && JSON.stringify(accessExport), now)
    if (!accessExport) stmt(db, 'UPDATE invitations SET revoked_at = ?, revision = revision + 1 WHERE claimed_at IS NULL AND revoked_at IS NULL').run(now)
  }).immediate()
}

const line = (kind: RestoreLineKind, reduction: RestoreReduction, key: string, confirmName: string, subject: string, rest: Partial<Pick<RestoreLine, 'tool' | 'target' | 'call' | 'detail' | 'members' | 'changes'>> = {}): RestoreLine =>
  ({ key: `${kind}:${key}`, kind, reduction, confirmName, subject, tool: rest.tool ?? null, target: rest.target ?? null, call: rest.call ?? null, detail: rest.detail ?? null, ...(rest.members ? { members: rest.members } : {}), ...(rest.changes ? { changes: rest.changes } : {}) })
const open = (state: string) => state === 'pending' || state === 'expired'

/** The settings that differ between two objects. It reads own keys only, so a setting named like an object method has its own value. */
export function settingChanges(was: Record<string, unknown>, is: Record<string, unknown>): SettingChange[] {
  const own = (o: Record<string, unknown>, k: string) => Object.hasOwn(o, k) ? o[k] : undefined
  return [...new Set([...Object.keys(was), ...Object.keys(is)])].map(setting => ({ setting, before: own(was, setting), now: own(is, setting) })).filter(c => canonicalSettings(c.before) !== canonicalSettings(c.now))
}
/** The differences by name, to explain a line. Whether there is one is decided by the whole limits, not here. */
function limitChanges({ nativeSettings: was, ...before }: ToolLimits, { nativeSettings: is, ...now }: ToolLimits): SettingChange[] {
  return [...settingChanges(was, is), ...settingChanges(before, now)].sort((a, b) => a.setting < b.setting ? -1 : 1)
}
function exportLines(db: Database.Database, environment: NodeJS.ProcessEnv, exported: AccessExport): RestoreLine[] {
  const now = buildAccessExport(db, environment), lines: RestoreLine[] = []
  const tools = new Map(exported.tools.map(t => [t.name, t])), targets = new Map(exported.targets.map(t => [`${t.tool}\0${t.id}`, t])), people = new Map(exported.people.map(p => [p.id, p])), invitations = new Map(exported.invitations.map(i => [i.id, i]))
  for (const t of now.tools) if (t.enabled && !tools.get(t.name)?.enabled) lines.push(line('tool-on', 'turn-off-tool', t.name, t.name, t.name, { tool: t.name }))
  for (const t of now.tools) {
    const before = tools.get(t.name)?.limits, limits = canonicalSettings(t.limits)!
    // The digest makes accepting the line hold only for the limits it was accepted with.
    if (t.enabled && canonicalSettings(before) !== limits) lines.push(line('tool-limits', 'turn-off-tool', `${t.name}\0${createHash('sha256').update(limits).digest('base64url')}`, t.name, t.name, { tool: t.name, changes: before && limitChanges(before, t.limits!) }))
  }
  for (const t of now.targets) {
    const before = targets.get(`${t.tool}\0${t.id}`)
    if (t.enabled && !before?.enabled) lines.push(line('target-on', 'turn-off-target', `${t.tool}\0${t.id}`, t.name, t.name, { tool: t.tool, target: t.id }))
    if (!t.locked && before?.locked !== false) lines.push(line('target-unlocked', 'lock-target', `${t.tool}\0${t.id}`, t.name, t.name, { tool: t.tool, target: t.id }))
  }
  for (const p of now.people) {
    if (p.state === 'enabled' && people.get(p.id)?.state !== 'enabled') lines.push(line('person-enabled', 'disable-person', p.id, p.username, p.username))
    if (p.administrator && !people.get(p.id)?.administrator) lines.push(line('administrator', 'demote-administrator', p.id, p.username, p.username))
  }
  for (const i of now.invitations) if (open(i.state) && !open(invitations.get(i.id)?.state ?? 'revoked')) lines.push(line('invitation-open', 'revoke-invitation', i.id, i.id, i.id))
  const usernames = new Map(now.people.map(p => [p.id, p.username])), before = new Set(exported.access)
  for (const key of now.access) {
    if (before.has(key)) continue
    const [person, tool, target, call, detail] = key.split('\0') as [string, ToolName, string, string, string], username = usernames.get(person) ?? person
    lines.push(line('access', 'remove-role', key, username, username, { tool, target: target || null, call, detail }))
  }
  return lines
}
function roleLines(db: Database.Database): RestoreLine[] {
  const sql = 'SELECT r.id, r.name, u.username FROM users u JOIN roles r ON r.id = u.role_id WHERE u.archived_at IS NULL AND r.id NOT IN (SELECT role_id FROM access_restore_confirmed_roles) ORDER BY r.name, u.username'
  const roles = new Map<string, { name: string; members: string[] }>()
  for (const r of stmt(db, sql).all() as { id: string; name: string; username: string }[]) (roles.get(r.id) ?? roles.set(r.id, { name: r.name, members: [] }).get(r.id)!).members.push(r.username)
  return [...roles].map(([id, r]) => line('role-members', null, id, r.name, r.name, { members: r.members }))
}

/** The open review with what is still left, or null when no review is open. Reading it changes nothing, so a review whose list is empty stays open until an administrator closes it. */
export function restoreReview(db: Database.Database, environment: NodeJS.ProcessEnv): RestoreReview | null {
  const r = reviewRow(db); if (!r) return null
  const accepted = new Set((stmt(db, 'SELECT line FROM access_restore_accepted').all() as { line: string }[]).map(a => a.line))
  const lines = r.mode === 'export' ? exportLines(db, environment, accessExportSchema.parse(JSON.parse(r.access_export!))).filter(l => !accepted.has(l.key)) : roleLines(db)
  return { mode: r.mode, startedAt: r.started_at, lines }
}
function closeRestoreReview(db: Database.Database): void {
  for (const table of ['access_restore_accepted', 'access_restore_confirmed_roles', 'access_restore_review']) stmt(db, `DELETE FROM ${table}`).run()
}
/** Closes an open review whose list is empty, in the caller's transaction, so the server serves everyone again. A review with lines left is refused. */
export function closeEmptyRestoreReview(db: Database.Database, environment: NodeJS.ProcessEnv): void {
  const review = restoreReview(db, environment)
  if (!review) throw new ArtiumError('NOT_FOUND', 'No restore review is open.', 'Reload the restore review page.')
  if (review.lines.length) throw new ArtiumError('INVALID_INPUT', `The restore review still has ${review.lines.length} line${review.lines.length === 1 ? '' : 's'} to resolve.`, 'Reduce, accept or confirm every line first.')
  closeRestoreReview(db)
}

export type RestoreAction = 'reduce' | 'accept' | 'confirm'
/** Applies the offered reduction to one line, or accepts or confirms it by its typed name. Every reduction only takes access away. Returns the line it resolved. */
export function resolveRestoreLine(db: Database.Database, environment: NodeJS.ProcessEnv, key: string, action: RestoreAction, confirmName: string | undefined, actor: string, now: number): RestoreLine {
  const found = restoreReview(db, environment)?.lines.find(l => l.key === key)
  if (!found) throw new ArtiumError('NOT_FOUND', 'This restore review line is no longer open.', 'Reload the restore review.')
  if (action !== 'reduce' && confirmName !== found.confirmName) throw new ArtiumError('CONFIRMATION_REQUIRED', `Type ${found.confirmName} to ${action} this line.`, 'Repeat the request with confirmName set to the exact name shown on the line.')
  if (action === 'confirm' ? found.kind !== 'role-members' : found.kind === 'role-members' || (action === 'reduce' && found.reduction === null)) throw new ArtiumError('INVALID_INPUT', `This line cannot be resolved with ${action}.`)
  db.transaction(() => {
    if (action === 'accept') stmt(db, 'INSERT INTO access_restore_accepted (line, accepted_by, accepted_at) VALUES (?, ?, ?)').run(found.key, actor, now)
    else if (action === 'confirm') stmt(db, 'INSERT INTO access_restore_confirmed_roles (role_id, confirmed_by, confirmed_at) VALUES (?, ?, ?)').run(found.key.slice('role-members:'.length), actor, now)
    else reduce(db, found, actor, now)
    if (!restoreReview(db, environment)!.lines.length) closeRestoreReview(db)
  }).immediate()
  return found
}

const personOf = (l: RestoreLine) => ['person-enabled', 'administrator', 'access'].includes(l.kind) ? l.key.slice(l.kind.length + 1).split('\0')[0]! : null
/** Whether the reduction of `l` can resolve the other line too, so that only those that can resolve every line are tried. */
function couldResolve(l: RestoreLine, other: RestoreLine): boolean {
  switch (l.reduction) {
    case 'turn-off-tool': return other.tool === l.tool
    case 'turn-off-target': case 'lock-target': return other.tool === l.tool && (other.target === null || other.target === l.target)
    case 'disable-person': case 'demote-administrator': case 'remove-role': return personOf(other) === personOf(l)
    default: return other === l
  }
}
const undo = Symbol('undo a tried reduction')
/** The keys of the lines whose reduction closes the review. One reduction can resolve several lines, so it runs as `resolveRestoreLine` does, in a transaction that is always rolled back. */
export function closingReductions(db: Database.Database, environment: NodeJS.ProcessEnv, lines: readonly RestoreLine[], actor: string): ReadonlySet<string> {
  const closes = (l: RestoreLine) => {
    let closed = false
    try { db.transaction(() => { resolveRestoreLine(db, environment, l.key, 'reduce', undefined, actor, Date.now()); closed = !readRestoreReview(db); throw undo }).immediate() }
    catch (e) { if (e !== undo && !(e instanceof Error && e.message === 'LAST_ADMINISTRATOR')) throw e }
    return closed
  }
  // Lines that share a reduction here also share what it changes, so each reduction is tried once.
  const tried = new Map<RestoreReduction, boolean>()
  return new Set(lines.filter(l => {
    if (l.reduction === null || !lines.every(other => couldResolve(l, other))) return false
    if (!tried.has(l.reduction)) tried.set(l.reduction, closes(l))
    return tried.get(l.reduction)!
  }).map(l => l.key))
}
function reduce(db: Database.Database, l: RestoreLine, actor: string, now: number): void {
  const id = l.key.slice(l.kind.length + 1), [tool, target] = id.split('\0') as [ToolName, string], table = tool === 'ssh-axi' ? 'ssh_hosts' : 'credentials'
  switch (l.reduction) {
    case 'turn-off-tool': stmt(db, 'UPDATE tools SET enabled = 0, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(now, actor, tool); return
    case 'turn-off-target': stmt(db, `UPDATE ${table} SET enabled = 0, revision = revision + 1 WHERE id = ?`).run(target); return
    case 'lock-target': stmt(db, `UPDATE ${table} SET read_only = 1, revision = revision + 1 WHERE id = ?`).run(target); return
    case 'disable-person': stmt(db, 'UPDATE users SET disabled = 1, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id); revokeUserSessions(db, id, now); return
    case 'demote-administrator': stmt(db, 'UPDATE users SET administrator = 0, break_glass = 0, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id); revokeUserSessions(db, id, now); return
    case 'revoke-invitation': stmt(db, 'UPDATE invitations SET revoked_at = ?, revision = revision + 1 WHERE id = ? AND revoked_at IS NULL AND claimed_at IS NULL').run(now, id); return
    case 'remove-role': {
      const person = id.split('\0')[0]!
      setPersonRole(db, person, null)
      stmt(db, 'UPDATE users SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, person)
      return
    }
    default: throw new ArtiumError('INVALID_INPUT')
  }
}
