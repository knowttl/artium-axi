import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import { nativeSettingsSchemas, toolSchema, toolWriteAllowList } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import type { Adapter } from '../adapters/types.js'
import { answeringFrom, checkRawApiPolicy, checkToolPolicy, effectiveAccess, hasTool, instanceGranted, kubernetesBinding, namedWriteAllowed, openWriteCommands, parseRawApiRoutes, roleWriteGranted, shodanBinding, shodanExportBinding, shodanScanBinding, shodanWriteBinding, sshBinding, type InstanceAccess, type SshHostAccess } from '../policy/policy.js'
import type { RawApiCall } from '../policy/raw-api.js'
import { stmt, type ToolName } from '../store/db.js'
import { accessModel, setPersonRole, type AccessLevel, type AccessModel, type InstanceTool } from '../store/role-access.js'
import type { SshHosts } from '../store/ssh-hosts.js'
import { readOperationDecisions, shodanOperation, writeChosenOperationLists, type OperationChoice, type OperationDecision, type OperationTool, type ShodanOperationCategory } from './decisions.js'
import { generatedRoleInvitationsSql, generatedRolePeopleSql } from './needs-review.js'
import { ensureShadowRebuild } from './rebuild.js'

// The comparison report of proposal section 7.2.
// Old answers come from today's enforcement functions and new answers from effectiveAccess, both evaluated in one transaction that is always rolled back.
// Inside it every person is treated as enabled, because enabling a person must not give more than the report showed, and each person gets a scratch session so the session-bound policy functions can run.

export interface AccessMigrationDependencies { adapters: readonly Adapter<unknown>[]; sshHosts: SshHosts; environment: NodeJS.ProcessEnv }
export type PersonState = 'enabled' | 'disabled' | 'archived'
/** A person, or a new arrival through one SSO rule or one open invitation. */
export type ReportSubject = { kind: 'person'; id: string; username: string; state: PersonState } | { kind: 'sso-rule' | 'invitation'; id: string }
export const reportCalls = ['has-tool', 'see', 'read', 'change', 'raw-read', 'raw-change', 'kubernetes-session', 'shodan-stream', 'shodan-scan', 'shodan-scan-with-stream', 'shodan-write', 'shodan-export', 'ssh-list', 'ssh-connect', 'ssh-command'] as const
export type ReportCall = typeof reportCalls[number]
/**
 * Where the difference applies. `now` is the current state. The others are a change that has not happened yet:
 * `turned-on` the tool and every instance or host of it switched on, `unlocked` this instance or host unlocked as well, `added-later` a new instance or host created now.
 */
export type ReportScenario = 'now' | 'turned-on' | 'unlocked' | 'added-later'
/** `gain` and `loss` are differences people have now. `later` is every difference for a new arrival or in a later scenario, with `old` and `new` saying which way. `chosen` is a gain an admin turned on by name. */
export type ReportCategory = 'gain' | 'loss' | 'later' | 'chosen'
export interface ReportRow { category: ReportCategory; subject: ReportSubject; tool: ToolName; target: string | null; targetName: string | null; call: ReportCall; detail: string; scenario: ReportScenario; old: boolean; new: boolean }
/** One per-operation card: who holds the operation today, who would gain it if it were turned on for the whole tool, and the decision so far. */
export interface OperationCard { tool: OperationTool; operation: string; holders: string[]; wouldGain: string[]; decision: OperationChoice | null }
export interface AccessMigrationReport {
  accessModel: AccessModel
  /** Over the decisions and the sets of gains and losses only (proposal section 7.2), so a later difference or an unrelated change does not alter it. */
  fingerprint: string
  summary: { compared: number; gains: number; losses: number; later: number; chosen: number }
  rows: ReportRow[]; cards: OperationCard[]; decisions: OperationDecision[]
  generatedRoles: { id: string; name: string; sources: string[]; people: string[]; invitations: string[] }[]
  rawApiRoles: { roleId: string; tools: InstanceTool[] }[]
  sshGrantsWithoutTool: { userId: string; hostId: string }[]
  ruleOrder: { providerId: string; ruleIds: string[] }[]
}

/** A raw read and a raw change that each adapter classifies as Raw API, so `checkRawApiPolicy` can answer for a route pattern without a real request. A test keeps one entry per Raw API adapter. */
export const rawApiProbeArguments: Partial<Record<ToolName, { read: readonly string[]; change?: readonly string[] }>> = {
  'ado-axi': { read: ['api', '_apis/projects'], change: ['api', '_apis/x', '--method', 'POST', '--body', '{}'] }, 'awx-axi': { read: ['api', 'get', '/api/v2/ping/'], change: ['api', 'post', '/api/v2/x/'] },
  'az-axi': { read: ['api', 'GET', '/subscriptions'], change: ['api', 'PUT', '/subscriptions/x'] }, 'falcon-axi': { read: ['raw', 'get', '--path', '/x'], change: ['raw', 'write', '--method', 'POST', '--path', '/x'] },
  'gh-axi': { read: ['api', 'repos/o/r'] }, 'gitea-axi': { read: ['api', 'repos/o/r'], change: ['api', 'repos/o/r', '--method', 'DELETE'] }, 'ha-axi': { read: ['api', 'GET', 'states'], change: ['api', 'POST', 'services/x'] },
  'hybrid-axi': { read: ['api', 'get', 'x'], change: ['api', 'post', 'x'] }, 'mg-axi': { read: ['api', 'get', '/me'], change: ['api', 'post', '/x'] },
  'tenable-axi': { read: ['raw', 'get', '--path', '/x'], change: ['raw', 'write', '--method', 'POST', '--path', '/x'] }, 'vectra-axi': { read: ['api', 'get', '--path', 'x'], change: ['api', 'post', '/x'] },
  'kubernetes-axi': { read: ['native', '--', 'get', 'pods'], change: ['native', '--', 'delete', '--raw', '/api/v1/x'] },
}
const kubernetesReadKinds: readonly string[] = ['watch', 'logs'], collectionStream = 'OP-046'
const shodanGrantKey = { streams: 'sessions', scans: 'scans', writes: 'writes', exports: 'exports' } as const
const routeCall = (entry: string, write: boolean): RawApiCall => {
  const [method, pattern] = write ? entry === '*' ? ['POST', 'x'] : entry.split(' ') as [string, string] : ['GET', entry === '*' ? 'x' : entry]
  return { method, path: pattern.split('/').map(s => s === '*' || s === '**' ? 'x' : s).join('/'), query: [], bodySha256: '', bodyBytes: 0 }
}
const allowed = (fn: () => unknown): boolean => { try { fn(); return true } catch (e) { if (e instanceof ArtiumError) return false; throw e } }
const rollback = Symbol('rollback')
function rolledBack<T>(db: Database.Database, fn: () => T): T {
  let out: T | undefined
  try { db.transaction(() => { out = fn(); throw rollback })() } catch (e) { if (e !== rollback) throw e }
  return out as T
}

interface Answer { call: ReportCall; detail: string; old: boolean; new: boolean }
interface Target { tool: ToolName; id: string | null; name: string | null }
interface Subject { subject: ReportSubject; userId: string }
interface Evaluated extends Subject { target: Target; answers: Answer[]; level?: AccessLevel }
type ShodanSettings = ReturnType<typeof nativeSettingsSchemas['shodan-axi']['parse']>

function evaluator(db: Database.Database, deps: AccessMigrationDependencies) {
  const environment = deps.environment, adapters = new Map(deps.adapters.map(a => [a.name, a]))
  const settingsOf = (tool: ToolName) => JSON.parse((stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings) as Record<string, unknown>
  const shodanSettings = (): ShodanSettings => nativeSettingsSchemas['shodan-axi'].parse(settingsOf('shodan-axi'))
  const shodanOps = (category: ShodanOperationCategory) => { const s = shodanSettings(); return [...new Set([...Object.values(s[shodanGrantKey[category]]?.grants ?? {}).flat(), ...s.allowedOperations?.[category] ?? []])].sort() }
  const owner = (userId: string) => ({ user: userId, family: `access-report:${userId}` })

  function instance(userId: string, tool: InstanceTool, credentialId: string): { answers: Answer[]; level: AccessLevel } {
    const c = stmt(db, 'SELECT enabled, read_only, revision FROM credentials WHERE id = ?').get(credentialId) as { enabled: number; read_only: number; revision: number }
    const a = effectiveAccess(db, userId, tool, credentialId, environment) as InstanceAccess, settings = settingsOf(tool), locked = c.read_only === 1, adapter = adapters.get(tool)
    // The credential resolver is stood in for by the enabled flag, to avoid decrypting. So its AWX origin-only check is not modelled in the old answer.
    const read = allowed(() => checkToolPolicy(db, userId, tool, credentialId)) && c.enabled === 1, out: Answer[] = [
      { call: 'see', detail: '', old: instanceGranted(db, userId, tool, credentialId), new: a.roleLevel !== 'none' },
      { call: 'read', detail: '', old: read, new: a.level !== 'none' },
    ]
    if (tool !== 'shodan-axi') {
      // Each named change goes through the same Safety limits step on both sides, so a refused operation is no difference and only the role model can make one.
      const change = read && !locked && (!adapter?.requiresRoleWriteGrant || roleWriteGranted(db, userId, tool, credentialId))
      for (const action of (toolWriteAllowList(tool, settings) ?? ['*']).filter(op => namedWriteAllowed(tool, op, settings))) out.push({ call: 'change', detail: action, old: change, new: a.level === 'write' })
      // Open writes skip the role write grant today, as they skip the switch.
      for (const command of openWriteCommands[tool] ?? []) out.push({ call: 'change', detail: command, old: read && !locked, new: a.level === 'write' })
    }
    const probe = rawApiProbeArguments[tool]
    if (adapter?.rawApi && probe) {
      const routes = parseRawApiRoutes((stmt(db, 'SELECT raw_api_routes FROM tools WHERE name = ?').get(tool) as { raw_api_routes: string | null }).raw_api_routes)
      for (const route of routes.get.length ? routes.get : ['*']) out.push({ call: 'raw-read', detail: route, old: read && allowed(() => checkRawApiPolicy(db, userId, adapter, probe.read, undefined, credentialId, routeCall(route, false))), new: a.rawApi.level !== 'none' })
      if (probe.change) for (const route of routes.write.length ? routes.write : adapter.openPassthroughs?.length ? ['*'] : [])
        out.push({ call: 'raw-change', detail: route, old: read && !locked && allowed(() => checkRawApiPolicy(db, userId, adapter, probe.change!, undefined, credentialId, routeCall(route, true))), new: a.rawApi.level === 'write' })
    }
    if (tool === 'kubernetes-axi') for (const kind of kubernetesSessionKind.options)
      out.push({ call: 'kubernetes-session', detail: kind, old: read && allowed(() => kubernetesBinding(db, owner(userId), credentialId, kind)), new: a.kubernetesSessions!.includes(kind) })
    if (tool === 'shodan-axi') {
      const ref = { id: credentialId, tool, revision: c.revision }, ops = a.shodanOperations!, o = owner(userId)
      for (const op of shodanOps('streams')) out.push({ call: 'shodan-stream', detail: op, old: read && allowed(() => shodanBinding(db, o, ref, op)), new: ops.streams.includes(op) })
      for (const op of shodanOps('scans')) out.push(
        { call: 'shodan-scan', detail: op, old: read && allowed(() => shodanScanBinding(db, o, ref, [op])), new: ops.scans.includes(op) },
        { call: 'shodan-scan-with-stream', detail: `${op}+${collectionStream}`, old: read && allowed(() => shodanScanBinding(db, o, ref, [op], collectionStream)), new: ops.scans.includes(op) && ops.streams.includes(collectionStream) })
      for (const op of shodanOps('writes')) out.push({ call: 'shodan-write', detail: op, old: read && allowed(() => shodanWriteBinding(db, o, ref, [op])), new: ops.writes.includes(op) })
      for (const op of shodanOps('exports')) out.push({ call: 'shodan-export', detail: op, old: read && allowed(() => shodanExportBinding(db, o, ref, op)), new: ops.exports.includes(op) })
    }
    return { answers: out, level: a.level }
  }
  function sshHost(userId: string, hostId: string, listed: ReadonlySet<string>): Answer[] {
    const a = effectiveAccess(db, userId, 'ssh-axi', hostId, environment) as SshHostAccess, h = stmt(db, 'SELECT read_only FROM ssh_hosts WHERE id = ?').get(hostId) as { read_only: number }
    const commandsOpen = !(environment.SSH_AXI_READ_ONLY && !['false', '0'].includes(environment.SSH_AXI_READ_ONLY)) && h.read_only === 0
    const out: Answer[] = [{ call: 'ssh-list', detail: 'ordinary', old: listed.has(hostId), new: a.ordinary.list.allowed }]
    for (const sudo of [false, true]) {
      const connect = allowed(() => sshBinding(db, deps.sshHosts, owner(userId), hostId, sudo)), actions = sudo ? a.sudo : a.ordinary, detail = sudo ? 'sudo' : 'ordinary'
      out.push({ call: 'ssh-connect', detail, old: connect, new: actions.connect.allowed }, { call: 'ssh-command', detail, old: connect && commandsOpen, new: actions.command.allowed })
    }
    return out
  }
  const listedHosts = (userId: string) => new Set(allowed(() => checkToolPolicy(db, userId, 'ssh-axi')) ? deps.sshHosts.list(userId).map(h => h.id) : [])
  const targetsOf = (tool: ToolName): Target[] => tool === 'ssh-axi'
    ? (stmt(db, 'SELECT id FROM ssh_hosts ORDER BY id').all() as { id: string }[]).map(h => ({ tool, id: h.id, name: h.id }))
    : (stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? ORDER BY name').all(tool) as { id: string; name: string }[]).map(c => ({ tool, id: c.id, name: c.name }))
  /** Every answer for the subjects on the given targets. A null target id asks "has the tool", with the tool switched on so the switch does not hide the grant. */
  const evaluate = (subjects: readonly Subject[], targets: readonly Target[]): Evaluated[] => subjects.flatMap(s => {
    const listed = targets.some(t => t.tool === 'ssh-axi' && t.id !== null) ? listedHosts(s.userId) : new Set<string>()
    return targets.map((target): Evaluated => target.id === null
      ? { ...s, target, answers: [{ call: 'has-tool', detail: '', old: rolledBack(db, () => { stmt(db, 'UPDATE tools SET enabled = 1 WHERE name = ?').run(target.tool); return allowed(() => checkToolPolicy(db, s.userId, target.tool)) }), new: hasTool(db, s.userId, target.tool) }] }
      : target.tool === 'ssh-axi' ? { ...s, target, answers: sshHost(s.userId, target.id, listed) } : { ...s, target, ...instance(s.userId, target.tool as InstanceTool, target.id) })
  })
  return { evaluate, targetsOf }
}

const byCodeUnits = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0
const subjectKey = (s: ReportSubject) => `${s.kind}:${s.id}`
const answerKey = (r: Pick<ReportRow, 'subject' | 'tool' | 'target' | 'call' | 'detail'>) => [subjectKey(r.subject), r.tool, r.target ?? '', r.call, r.detail].join('\0')
const rowKey = (r: ReportRow) => `${answerKey(r)}\0${r.scenario}`
function decidedOn(decisions: readonly OperationDecision[]) {
  const on = new Set(decisions.filter(d => d.choice === 'on').map(d => `${d.tool}\0${d.operation}`)), shodan = (category: ShodanOperationCategory, code: string) => on.has(`shodan-axi\0${shodanOperation(category, code)}`)
  return (call: ReportCall, detail: string): boolean => {
    if (call === 'kubernetes-session') return on.has(`kubernetes-axi\0${detail}`)
    if (call === 'shodan-scan-with-stream') { const [scan, stream] = detail.split('+') as [string, string]; return shodan('scans', scan) && shodan('streams', stream) }
    const category = ({ 'shodan-stream': 'streams', 'shodan-scan': 'scans', 'shodan-write': 'writes', 'shodan-export': 'exports' } as const)[call as 'shodan-stream']
    return category !== undefined && shodan(category, detail)
  }
}

const reportUser = (kind: string, id: string) => `access-report-${kind}:${id}`
/** Inside the rolled-back transaction: every person enabled with a scratch session, plus one synthetic arrival per SSO rule and per open invitation. */
function seedPeople(db: Database.Database): Subject[] {
  const people = stmt(db, 'SELECT id, username, disabled, archived_at FROM users ORDER BY username').all() as { id: string; username: string; disabled: number; archived_at: number | null }[]
  stmt(db, 'UPDATE users SET disabled = 0, archived_at = NULL WHERE disabled = 1 OR archived_at IS NOT NULL').run()
  return people.map(p => ({ userId: p.id, subject: { kind: 'person', id: p.id, username: p.username, state: p.archived_at !== null ? 'archived' : p.disabled ? 'disabled' : 'enabled' } }))
}
const seedSessions = (db: Database.Database, subjects: readonly Subject[], now: number) => { for (const s of subjects) stmt(db, 'INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').run(`access-report:${s.userId}`, s.userId, now, now + 3_600_000) }
function seedSubjects(db: Database.Database, now: number): Subject[] {
  const subjects = seedPeople(db)
  const arrival = (kind: 'sso-rule' | 'invitation', id: string) => { const userId = reportUser(kind, id); stmt(db, "INSERT INTO users (id, username, display_name, source, must_change) VALUES (?, ?, 'Arrival', 'sso', 0)").run(userId, userId); subjects.push({ userId, subject: { kind, id } }); return userId }
  for (const r of stmt(db, 'SELECT id, role_id FROM role_rules ORDER BY id').all() as { id: string; role_id: string }[]) {
    const userId = arrival('sso-rule', r.id); stmt(db, 'INSERT INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)').run(userId, r.role_id, r.id); setPersonRole(db, userId, { roleId: r.role_id, ruleId: r.id })
  }
  for (const i of stmt(db, 'SELECT id, role_id FROM invitations WHERE claimed_at IS NULL AND revoked_at IS NULL ORDER BY id').all() as { id: string; role_id: string | null }[]) {
    const userId = arrival('invitation', i.id); stmt(db, 'INSERT OR IGNORE INTO user_roles (user_id, role_id) SELECT ?, role_id FROM invitation_roles WHERE invitation_id = ?').run(userId, i.id); setPersonRole(db, userId, i.role_id === null ? null : { roleId: i.role_id, ruleId: null })
  }
  seedSessions(db, subjects, now)
  return subjects
}
/** Creates a new instance or host as the role model would, copying each role's "added later" level. SSH hosts copy nothing, because "added later" is always No access there. */
function addLaterTarget(db: Database.Database, tool: ToolName, now: number): Target {
  const id = reportUser('new', tool)
  if (tool === 'ssh-axi') {
    for (const c of ['ordinary', 'sudo']) stmt(db, "INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES (?, 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), ?)").run(`${id}:${c}`, now)
    stmt(db, "INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES (?, '192.0.2.1', 22, '[]', '[]', 1, 0)").run(id)
    for (const [c, sudo] of [['ordinary', 0], ['sudo', 1]] as const) stmt(db, 'INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES (?, ?, ?, ?)').run(id, c, `${id}:${c}`, sudo)
    return { tool, id, name: 'added later' }
  }
  const taken = new Set((stmt(db, 'SELECT name FROM credentials WHERE tool = ?').all(tool) as { name: string }[]).map(c => c.name))
  let name = 'addedlater'; for (let n = 2; taken.has(name); n++) name = `addedlater${n}`
  stmt(db, "INSERT INTO credentials (id, tool, name, enabled, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES (?, ?, ?, 1, 1, 1, 'k', zeroblob(12), x'00', zeroblob(16))").run(id, tool, name)
  stmt(db, "INSERT INTO role_instance_levels (role_id, tool, credential_id, level) SELECT role_id, tool, ?, later_level FROM role_tool_access WHERE tool = ? AND later_level != 'none'").run(id, tool)
  return { tool, id, name }
}

function compare(db: Database.Database, deps: AccessMigrationDependencies, decisions: readonly OperationDecision[]) {
  const now = Date.now(); writeChosenOperationLists(db, null, now)
  const { evaluate, targetsOf } = evaluator(db, deps), subjects = seedSubjects(db, now), chosen = decidedOn(decisions)
  const rows: ReportRow[] = [], seen = new Map<string, Answer>(), levels = new Map<string, AccessLevel>()
  let compared = 0
  const record = (evaluated: Evaluated[], scenario: ReportScenario) => {
    for (const e of evaluated) {
      if (scenario === 'now' && e.level && e.subject.kind === 'person') { const k = `${e.userId}\0${e.target.tool}`, cur = levels.get(k) ?? 'none'; if (e.level === 'write' || (e.level === 'read' && cur === 'none')) levels.set(k, e.level) }
      for (const a of e.answers) {
        compared++
        const row = { subject: e.subject, tool: e.target.tool, target: e.target.id, targetName: e.target.name, call: a.call, detail: a.detail, scenario, old: a.old, new: a.new }, key = answerKey(row)
        if (scenario === 'now') seen.set(key, a)
        if (a.old === a.new) continue
        const before = scenario === 'now' ? undefined : seen.get(key); if (before && before.old === a.old && before.new === a.new) continue
        const gain = a.new && !a.old
        rows.push({ category: gain && chosen(a.call, a.detail) ? 'chosen' : scenario !== 'now' || e.subject.kind !== 'person' ? 'later' : gain ? 'gain' : 'loss', ...row })
      }
    }
  }
  const tools = toolSchema.options
  record(evaluate(subjects, tools.flatMap(tool => [{ tool, id: null, name: null }, ...targetsOf(tool)])), 'now')
  for (const tool of tools) {
    const table = tool === 'ssh-axi' ? 'ssh_hosts' : 'credentials', scope = tool === 'ssh-axi' ? '' : ' AND tool = ?', args = tool === 'ssh-axi' ? [] : [tool]
    const switchOn = () => { stmt(db, 'UPDATE tools SET enabled = 1 WHERE name = ?').run(tool); stmt(db, `UPDATE ${table} SET enabled = 1 WHERE enabled = 0${scope}`).run(...args) }
    const off = (stmt(db, 'SELECT enabled FROM tools WHERE name = ?').get(tool) as { enabled: number }).enabled === 0 || !!stmt(db, `SELECT 1 FROM ${table} WHERE enabled = 0${scope} LIMIT 1`).get(...args)
    if (off) rolledBack(db, () => { switchOn(); record(evaluate(subjects, targetsOf(tool)), 'turned-on') })
    for (const target of targetsOf(tool)) if ((stmt(db, `SELECT read_only FROM ${table} WHERE id = ?`).get(target.id) as { read_only: number }).read_only === 1)
      rolledBack(db, () => { switchOn(); stmt(db, `UPDATE ${table} SET read_only = 0 WHERE id = ?`).run(target.id); record(evaluate(subjects, [target]), 'unlocked') })
    if (stmt(db, 'SELECT 1 FROM role_tools WHERE tool = ? LIMIT 1').get(tool)) rolledBack(db, () => { switchOn(); record(evaluate(subjects, [addLaterTarget(db, tool, now)]), 'added-later') })
  }
  return { rows, compared, levels }
}

function operationCards(db: Database.Database, decisions: readonly OperationDecision[], levels: ReadonlyMap<string, AccessLevel>, people: readonly string[]): OperationCard[] {
  const settings = (tool: ToolName) => JSON.parse((stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings) as Record<string, { grants?: Record<string, string[]> } | undefined>
  const holders = new Map<string, Set<string>>(), add = (key: string, user: string) => (holders.get(key) ?? holders.set(key, new Set()).get(key)!).add(user)
  for (const [user, kinds] of Object.entries(settings('kubernetes-axi').sessions?.grants ?? {})) for (const k of kinds) add(`kubernetes-axi\0${k}`, user)
  const shodan = settings('shodan-axi')
  for (const category of ['streams', 'scans', 'writes', 'exports'] as const) for (const [user, ops] of Object.entries(shodan[shodanGrantKey[category]]?.grants ?? {})) for (const op of ops) add(`shodan-axi\0${shodanOperation(category, op)}`, user)
  for (const d of decisions) holders.get(`${d.tool}\0${d.operation}`) ?? holders.set(`${d.tool}\0${d.operation}`, new Set())
  return [...holders.entries()].sort(([a], [b]) => a < b ? -1 : 1).map(([key, users]) => {
    const [tool, operation] = key.split('\0') as [OperationTool, string], needs: AccessLevel = tool === 'kubernetes-axi' ? kubernetesReadKinds.includes(operation) ? 'read' : 'write' : operation.startsWith('streams:') ? 'read' : 'write'
    const permits = (user: string) => { const l = levels.get(`${user}\0${tool}`) ?? 'none'; return needs === 'read' ? l !== 'none' : l === 'write' }
    return { tool, operation, holders: [...users].sort(), wouldGain: people.filter(u => !users.has(u) && permits(u)), decision: decisions.find(d => `${d.tool}\0${d.operation}` === key)?.choice ?? null }
  })
}

/**
 * Builds the comparison report, rebuilding the new records first when in shadow. The rebuild commits to the new-model tables and generated roles only, and every scratch change of the comparison is rolled back.
 * Gains must be zero apart from `chosen` rows before the trial may start, and every loss must be accepted on the review page.
 */
export function buildAccessMigrationReport(db: Database.Database, deps: AccessMigrationDependencies): AccessMigrationReport {
  ensureShadowRebuild(db)
  const decisions = readOperationDecisions(db), people = (stmt(db, 'SELECT id FROM users WHERE archived_at IS NULL ORDER BY id').all() as { id: string }[]).map(u => u.id)
  const { rows, compared, levels } = rolledBack(db, () => compare(db, deps, decisions))
  rows.sort((a, b) => byCodeUnits(a.category, b.category) || byCodeUnits(rowKey(a), rowKey(b)))
  const count = (c: ReportCategory) => rows.filter(r => r.category === c).length
  const fingerprint = createHash('sha256').update(JSON.stringify({ decisions: decisions.map(d => [d.tool, d.operation, d.choice]), rows: rows.filter(r => r.category === 'gain' || r.category === 'loss').map(r => [r.category, rowKey(r), r.old, r.new]) })).digest('hex')
  const rawApi = new Map<string, InstanceTool[]>()
  for (const r of stmt(db, 'SELECT role_id, tool FROM role_tool_access WHERE raw_api = 1 ORDER BY role_id, tool').all() as { role_id: string; tool: InstanceTool }[]) (rawApi.get(r.role_id) ?? rawApi.set(r.role_id, []).get(r.role_id)!).push(r.tool)
  const ruleOrder = new Map<string, string[]>()
  for (const r of stmt(db, 'SELECT provider_id, id FROM role_rules ORDER BY provider_id, position, rowid').all() as { provider_id: string; id: string }[]) (ruleOrder.get(r.provider_id) ?? ruleOrder.set(r.provider_id, []).get(r.provider_id)!).push(r.id)
  return {
    accessModel: accessModel(db), fingerprint, summary: { compared, gains: count('gain'), losses: count('loss'), later: count('later'), chosen: count('chosen') }, rows,
    cards: operationCards(db, decisions, levels, people), decisions,
    generatedRoles: readGeneratedRoles(db),
    rawApiRoles: [...rawApi].map(([roleId, tools]) => ({ roleId, tools })),
    sshGrantsWithoutTool: (stmt(db, "SELECT g.user_id, g.host_id FROM ssh_grants g WHERE g.shell = 1 AND NOT EXISTS (SELECT 1 FROM user_roles u JOIN role_tools t ON t.role_id = u.role_id AND t.tool = 'ssh-axi' WHERE u.user_id = g.user_id) ORDER BY g.user_id, g.host_id").all() as { user_id: string; host_id: string }[]).map(g => ({ userId: g.user_id, hostId: g.host_id })),
    ruleOrder: [...ruleOrder].map(([providerId, ruleIds]) => ({ providerId, ruleIds })),
  }
}

/**
 * The generated roles with the roles they were built from, their active people and the open invitations that point at them. They stay on Needs review until none has either.
 * An archived person cannot gain a role, so cannot be moved off one, and is left out. A role held only by archived people counts as resolved.
 */
export function readGeneratedRoles(db: Database.Database): AccessMigrationReport['generatedRoles'] {
  const ids = (sql: string, id: string) => (stmt(db, sql).all(id) as { id: string }[]).map(r => r.id)
  return (stmt(db, 'SELECT r.id, r.name FROM access_migration_generated_roles g JOIN roles r ON r.id = g.role_id ORDER BY r.id').all() as { id: string; name: string }[])
    .map(g => ({ ...g, sources: ids('SELECT source_role_id AS id FROM generated_role_sources WHERE role_id = ? ORDER BY source_role_id', g.id), people: ids(`${generatedRolePeopleSql('?')} ORDER BY id`, g.id), invitations: ids(`${generatedRoleInvitationsSql('?')} ORDER BY id`, g.id) }))
}

/** One person's answer that differs between the old code on the old model's copy and the role model, now. */
export type CopyRow = Pick<ReportRow, 'subject' | 'tool' | 'target' | 'targetName' | 'call' | 'detail' | 'old' | 'new'>
/**
 * Compares the old code reading the old model's copy with the role model, for every person, target and kind of call (proposal section 7.3), in a transaction that is always rolled back.
 * Every person is treated as enabled, as in the report. `violations` break the copy rule: the old code allows what the role model does not. `losses` are what a paused trial takes away.
 */
export function compareOldModelCopy(db: Database.Database, deps: AccessMigrationDependencies): { violations: CopyRow[]; losses: CopyRow[] } {
  const rows = answeringFrom('old-model', () => rolledBack(db, () => {
    const { evaluate, targetsOf } = evaluator(db, deps), subjects = seedPeople(db); seedSessions(db, subjects, Date.now())
    return evaluate(subjects, toolSchema.options.flatMap(tool => [{ tool, id: null, name: null }, ...targetsOf(tool)]))
      .flatMap(e => e.answers.filter(a => a.old !== a.new).map(a => ({ subject: e.subject, tool: e.target.tool, target: e.target.id, targetName: e.target.name, call: a.call, detail: a.detail, old: a.old, new: a.new })))
  }))
  rows.sort((a, b) => byCodeUnits(answerKey(a), answerKey(b)))
  return { violations: rows.filter(r => r.old), losses: rows.filter(r => r.new) }
}

/** One call a person can make right now, as `person\0tool\0target\0call\0detail`. */
export const accessKey = (r: { person: string; tool: ToolName; target: string | null; call: ReportCall; detail: string }) => [r.person, r.tool, r.target ?? '', r.call, r.detail].join('\0')
/**
 * Every call each person can make right now, answered by the model that enforces calls in the current state, with people's real enabled and archived states.
 * The restore procedure of proposal section 7.3 exports this from the store being replaced and compares the restored store with it.
 */
export function enforcedAccess(db: Database.Database, deps: AccessMigrationDependencies): string[] {
  const model = accessModel(db), oldDecides = model === 'shadow' || model === 'trial-paused'
  const keys = answeringFrom('old-model', () => rolledBack(db, () => {
    const { evaluate, targetsOf } = evaluator(db, deps), people = stmt(db, 'SELECT id, username FROM users ORDER BY username').all() as { id: string; username: string }[]
    const subjects: Subject[] = people.map(p => ({ userId: p.id, subject: { kind: 'person', id: p.id, username: p.username, state: 'enabled' } })); seedSessions(db, subjects, Date.now())
    return evaluate(subjects, toolSchema.options.flatMap(tool => [{ tool, id: null, name: null }, ...targetsOf(tool)]))
      .flatMap(e => e.answers.filter(a => oldDecides ? a.old : a.new).map(a => accessKey({ person: e.userId, tool: e.target.tool, target: e.target.id, call: a.call, detail: a.detail })))
  }))
  return [...new Set(keys)].sort(byCodeUnits)
}

const csvColumns = ['category', 'subject_kind', 'subject', 'person_state', 'tool', 'target', 'target_name', 'call', 'detail', 'scenario', 'old', 'new'] as const
const csvCell = (v: string) => `"${v.replaceAll('"', '""')}"`
/** The report's rows as CSV. The fingerprint and summary travel in the JSON form and in response headers. */
export function reportCsv(report: AccessMigrationReport): string {
  const lines = report.rows.map(r => [r.category, r.subject.kind, r.subject.kind === 'person' ? r.subject.username : r.subject.id, r.subject.kind === 'person' ? r.subject.state : '', r.tool, r.target ?? '', r.targetName ?? '', r.call, r.detail, r.scenario, String(r.old), String(r.new)].map(csvCell).join(','))
  return [csvColumns.join(','), ...lines].map(l => l + '\r\n').join('')
}
