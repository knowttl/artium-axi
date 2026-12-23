import type Database from 'better-sqlite3'
import { afterEach, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { accessMigrationAdapters, keylessSshHosts, oldAccessStore, oldRecords } from '../../../test/fixtures/access-migration.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import type { Adapter } from '../adapters/types.js'
import { rawApiCapabilities, rawApiCommand, shodanBinding } from '../policy/policy.js'
import type { ToolName } from '../store/db.js'
import { readRoleAccess, type InstanceTool } from '../store/role-access.js'
import { setOperationDecision } from './decisions.js'
import { ensureShadowRebuild } from './rebuild.js'
import type { ToolAdminOptions } from '../admin/tools.js'
import { buildAccessMigrationReport, rawApiProbeArguments, reportCsv, type AccessMigrationDependencies, type AccessMigrationReport, type ReportRow } from './report.js'

// The zero-gain rule is the proposal's own invariant (section 7): nobody gains access an admin did not choose by name.
// Expected losses are the cases the proposal lists in sections 7.1 and 2.4.

let adapters: Adapter<unknown>[], db: Database.Database, o: ReturnType<typeof oldRecords>
beforeAll(async () => { adapters = await accessMigrationAdapters() })
beforeEach(() => { db = oldAccessStore(); o = oldRecords(db) })
afterEach(() => { db.close() })
// The report and the tool admin routes answer from the server's environment, never the process's, so callers must pass it.
// @ts-expect-error environment is required
export const reportWithoutEnvironment = (deps: Omit<AccessMigrationDependencies, 'environment'>): AccessMigrationDependencies => ({ ...deps })
// @ts-expect-error environment is required
export const toolAdminWithoutEnvironment = (options: Omit<ToolAdminOptions, 'environment'>): ToolAdminOptions => ({ ...options })
const report = (environment: NodeJS.ProcessEnv = {}) => buildAccessMigrationReport(db, { adapters, sshHosts: keylessSshHosts(db), environment })
const gainsOf = (r: AccessMigrationReport) => r.rows.filter(x => x.category !== 'chosen' && x.new && !x.old)
const find = (r: AccessMigrationReport, match: Partial<Omit<ReportRow, 'subject'>> & { subject?: string }) => r.rows.filter(x => (match.subject === undefined || x.subject.id === match.subject) && Object.entries(match).every(([k, v]) => k === 'subject' || x[k as keyof ReportRow] === v))

function seedMixed() {
  for (const id of ['maya', 'lee', 'nora']) o.person(id)
  for (const id of ['ravi', 'sam']) o.person(id, { sso: true })
  o.person('dis', { disabled: true }); o.person('arc', { archived: true })
  for (const id of ['soc', 'ops', 'resp', 'readers']) o.role(id)
  o.instance('prod', 'gitea-axi'); o.instance('lab', 'gitea-axi', { locked: true }); o.settings('gitea-axi', { writes: { allowWrites: true, operations: ['issueCreateIssue', 'issueEditIssue'] } })
  o.rawApi('gitea-axi', 'read-writes', { get: ['repos/*', 'orgs/**'], write: ['POST repos/*/issues'] })
  o.instance('v1', 'vectra-axi'); o.rawApi('vectra-axi', 'read-writes', { get: [], write: ['POST detections/*'] })
  o.instance('k1', 'kubernetes-axi'); o.instance('k2', 'kubernetes-axi', { locked: true }); o.settings('kubernetes-axi', { allowWrites: true })
  o.instance('s1', 'shodan-axi')
  o.host('h1'); o.host('h2', { locked: true }); o.settings('ssh-axi', { allowWrites: true })
  o.roleTool('soc', 'gitea-axi', { rawApi: true }); o.roleTool('soc', 'kubernetes-axi'); o.roleTool('soc', 'shodan-axi')
  o.roleTool('ops', 'gitea-axi', { instances: ['prod'] }); o.roleTool('ops', 'vectra-axi', { rawApi: true }); o.roleTool('ops', 'ssh-axi')
  o.roleTool('resp', 'kubernetes-axi'); o.roleTool('resp', 'ssh-axi'); o.roleTool('readers', 'gitea-axi', { instances: [] })
  o.rule('r-soc', 'soc'); o.rule('r-ops', 'ops'); o.rule('r-resp', 'resp'); o.rule('r-resp-again', 'soc', 'r-resp')
  o.hold('maya', 'soc'); o.hold('maya', 'ops'); o.hold('lee', 'ops'); o.hold('nora', 'readers'); o.hold('dis', 'soc'); o.hold('arc', 'ops'); o.hold('arc', 'resp')
  o.hold('ravi', 'soc', 'r-soc'); o.hold('ravi', 'ops', 'r-ops'); o.hold('sam', 'resp', 'r-resp'); o.hold('sam', 'soc', 'r-resp-again')
  o.sshGrant('maya', 'h1', true); o.sshGrant('maya', 'h2'); o.sshGrant('lee', 'h1'); o.sshGrant('sam', 'h1', true); o.sshGrant('nora', 'h1', true); o.sshGrant('arc', 'h2', true)
  o.kubernetesSessions({ maya: ['exec', 'logs'], sam: ['logs'], dis: ['watch'], arc: ['logs'] })
  o.shodanGrants({ streams: { maya: ['OP-046'], dis: ['OP-047'] }, scans: { maya: ['OP-009'] }, writes: { dis: ['OP-013'] }, exports: { maya: ['CLI-005'] } })
  o.invitation('inv-two', ['soc', 'ops']); o.invitation('inv-expired', ['resp'], 'expired'); o.invitation('inv-revoked', ['ops'], 'revoked')
}

describe('the comparison report on seeded data', () => {
  test('has zero gains and lists the losses the proposal names', () => {
    seedMixed()
    const r = report()
    expect(gainsOf(r)).toEqual([])
    expect(r.summary).toMatchObject({ gains: 0, chosen: 0 })
    expect(r.summary.losses).toBeGreaterThan(0)
    // Kubernetes and Shodan operations held today default to off for the whole tool.
    expect(find(r, { subject: 'maya', target: 'k1', call: 'kubernetes-session', detail: 'exec', scenario: 'now' })).toMatchObject([{ category: 'loss', old: true, new: false }])
    expect(find(r, { subject: 'maya', target: 's1', call: 'shodan-export', detail: 'CLI-005' })).toMatchObject([{ category: 'loss' }])
    // A generated role has Raw API only if every part that reached the tool had it, compared per route pattern.
    expect(find(r, { subject: 'maya', target: 'prod', call: 'raw-read', scenario: 'now' }).map(x => x.detail).sort()).toEqual(['orgs/**', 'repos/*'])
    expect(find(r, { subject: 'maya', target: 'prod', call: 'raw-change', scenario: 'now' }).map(x => x.detail)).toEqual(['POST repos/*/issues'])
    // An SSO person matched by two rules keeps the first and loses what only the second gave.
    expect(find(r, { subject: 'ravi', tool: 'ssh-axi', call: 'has-tool' })).toMatchObject([{ category: 'loss' }])
    expect(find(r, { subject: 'ravi', tool: 'vectra-axi', call: 'read', scenario: 'now' })).toMatchObject([{ category: 'loss' }])
    // SSO members of a role people can arrive in lose their per-person SSH access.
    expect(find(r, { subject: 'sam', target: 'h1', call: 'ssh-connect' }).map(x => [x.detail, x.category])).toEqual([['ordinary', 'loss'], ['sudo', 'loss']])
    // Hand-set members with SSH grants keep them, through the role or a generated role.
    expect(find(r, { subject: 'lee', tool: 'ssh-axi' })).toEqual([])
    expect(find(r, { subject: 'maya', tool: 'ssh-axi' })).toEqual([])
    // A grant held without the SSH tool gives nothing today and is reported separately.
    expect(find(r, { subject: 'nora', tool: 'ssh-axi' })).toEqual([])
    expect(r.sshGrantsWithoutTool).toEqual([{ userId: 'nora', hostId: 'h1' }])
    // Someone whose role reaches no instance of a tool stops seeing the empty tool.
    expect(find(r, { subject: 'nora', tool: 'gitea-axi', call: 'has-tool' })).toMatchObject([{ category: 'loss', old: true, new: false, target: null }])
  })

  test('compares disabled and archived people as if they were enabled', () => {
    seedMixed()
    const r = report(), dis = r.rows.filter(x => x.subject.id === 'dis'), arc = r.rows.filter(x => x.subject.id === 'arc')
    expect(dis.length).toBeGreaterThan(0)
    expect(dis[0]!.subject).toMatchObject({ kind: 'person', state: 'disabled' })
    expect(find(r, { subject: 'dis', call: 'shodan-write', detail: 'OP-013' })).toMatchObject([{ category: 'loss' }])
    expect(arc[0]!.subject).toMatchObject({ kind: 'person', state: 'archived' })
    expect(find(r, { subject: 'arc', target: 'k1', call: 'kubernetes-session', detail: 'logs', scenario: 'now' })).toMatchObject([{ category: 'loss', old: true, new: false }])
    expect(find(r, { subject: 'arc', tool: 'ssh-axi' })).toEqual([])
  })

  test('a later arrival through an SSO rule or an open invitation gets no SSH host, sudo or per-person operation', () => {
    seedMixed()
    const r = report(), arrivals = r.rows.filter(x => x.subject.kind !== 'person')
    expect(arrivals.length).toBeGreaterThan(0)
    expect(arrivals.every(x => x.category === 'later' && !x.new)).toBe(true)
    ensureShadowRebuild(db)
    const arrivalRoles = (db.prepare("SELECT role_id AS id FROM role_rules UNION SELECT role_id FROM invitations WHERE role_id IS NOT NULL AND claimed_at IS NULL AND revoked_at IS NULL").all() as { id: string }[]).map(x => x.id)
    expect(arrivalRoles.length).toBe(4)
    for (const id of arrivalRoles) expect(readRoleAccess(db, id).sshHosts).toEqual({})
    const lists = (tool: ToolName) => JSON.parse((db.prepare('SELECT native_settings AS s FROM tools WHERE name = ?').get(tool) as { s: string }).s)
    expect([lists('kubernetes-axi').allowedSessionKinds, lists('shodan-axi').allowedOperations]).toEqual([undefined, undefined])
  })

  test('lists a change that would start working after an unlock as a difference that only matters later', () => {
    seedMixed()
    expect(find(report(), { subject: 'lee', target: 'h2', call: 'ssh-command', scenario: 'unlocked' })).toEqual([])
    expect(find(report(), { subject: 'maya', target: 'lab', call: 'change', scenario: 'unlocked' }).map(x => [x.detail, x.category, x.old, x.new])).toEqual([['issueCreateIssue', 'later', true, false], ['issueEditIssue', 'later', true, false]])
  })

  test('a named change the Safety limits refuse on both sides is no difference, so a list of codes the tool does not have reports no loss', () => {
    o.person('maya'); o.role('dev'); o.instance('prod', 'gitea-axi'); o.roleTool('dev', 'gitea-axi'); o.hold('maya', 'dev')
    o.settings('gitea-axi', { writes: { allowWrites: true, operations: ['issue create', 'notAGiteaOperation'] } })
    const r = report()
    expect(find(r, { subject: 'maya', call: 'change' })).toEqual([])
    expect(r.summary.losses).toBe(0)
    o.settings('gitea-axi', { writes: { allowWrites: true, operations: ['issue create', 'issueCreateIssue'] } })
    expect(find(report(), { subject: 'maya', call: 'change' })).toEqual([])
  })

  test('an open write that needs no tool write switch is a change row, so an SSO person who keeps a role without it shows the loss', () => {
    o.person('ravi', { sso: true }); o.role('first'); o.role('second'); o.instance('api', 'rest-axi'); o.instance('fc', 'falcon-axi')
    o.roleTool('first', 'gitea-axi'); o.roleTool('second', 'rest-axi'); o.roleTool('second', 'falcon-axi')
    o.rule('r1', 'first'); o.rule('r2', 'second'); o.hold('ravi', 'first', 'r1'); o.hold('ravi', 'second', 'r2')
    const r = report()
    expect(find(r, { subject: 'ravi', target: 'api', call: 'change', scenario: 'now' })).toMatchObject([{ category: 'loss', detail: 'call', old: true, new: false }])
    expect(find(r, { subject: 'ravi', target: 'fc', call: 'change', scenario: 'now' })).toMatchObject([{ category: 'loss', detail: 'identity graphql', old: true, new: false }])
  })

  test('a person who keeps their only role keeps its open writes, so there is no difference', () => {
    o.person('maya'); o.role('ops'); o.instance('api', 'rest-axi'); o.roleTool('ops', 'rest-axi'); o.hold('maya', 'ops')
    expect(find(report(), { subject: 'maya', tool: 'rest-axi' })).toEqual([])
  })

  test('turning an operation on by name is a chosen gain, never a gain, and changes the fingerprint', () => {
    seedMixed()
    const before = report()
    setOperationDecision(db, 'kubernetes-axi', 'exec', 'on', 'admin', 1, 'exec')
    const after = report()
    expect(gainsOf(after)).toEqual([])
    expect(find(after, { subject: 'maya', call: 'kubernetes-session', detail: 'exec', scenario: 'now' })).toEqual([])
    expect(find(after, { subject: 'lee', call: 'kubernetes-session', detail: 'exec' })).toEqual([])
    expect(find(after, { subject: 'dis', target: 'k1', call: 'kubernetes-session', detail: 'exec' })).toMatchObject([{ category: 'chosen', old: false, new: true }])
    expect(after.summary.chosen).toBeGreaterThan(0)
    expect(after.fingerprint).not.toBe(before.fingerprint)
    expect(after.cards.find(c => c.operation === 'exec')).toMatchObject({ tool: 'kubernetes-axi', holders: ['maya'], decision: 'on' })
  })

  test('a Home Assistant role with Raw API but no write grant loses raw changes instead of gaining named changes', () => {
    o.person('maya'); o.role('home'); o.instance('ha1', 'ha-axi'); o.invitation('inv', ['home'])
    o.settings('ha-axi', { writes: { allowWrites: true, operations: ['actions.call'] } }); o.rawApi('ha-axi', 'read-writes')
    o.roleTool('home', 'ha-axi', { rawApi: true }); o.hold('maya', 'home')
    const r = report()
    expect(r.rows.filter(x => x.new && !x.old)).toEqual([])
    expect(find(r, { subject: 'maya', target: 'ha1', call: 'raw-change', scenario: 'now' })).toMatchObject([{ category: 'loss', old: true, new: false }])
  })

  test('neither the rebuild nor the report changes the tools table, so an open Shodan session keeps its binding', () => {
    seedMixed(); setOperationDecision(db, 'shodan-axi', 'streams:OP-046', 'on', 'admin', 1, 'streams:OP-046'); setOperationDecision(db, 'kubernetes-axi', 'exec', 'on', 'admin', 1, 'exec')
    db.prepare("INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('family', 'maya', 1, ?)").run(Date.now() + 3_600_000)
    const credential = { id: 's1', tool: 'shodan-axi' as const, revision: (db.prepare("SELECT revision FROM credentials WHERE id = 's1'").get() as { revision: number }).revision }
    const state = () => [shodanBinding(db, { user: 'maya', family: 'family' }, credential, 'OP-046').hash, db.prepare('SELECT name, native_settings, revision FROM tools ORDER BY name').all()]
    const before = state()
    ensureShadowRebuild(db)
    expect(state()).toEqual(before)
    const r = report()
    expect(state()).toEqual(before)
    // The report still sees the chosen lists: the stream and the session kind turned on by name are kept, not lost.
    expect(find(r, { subject: 'maya', target: 's1', call: 'shodan-stream', detail: 'OP-046' })).toEqual([])
    expect(find(r, { subject: 'maya', target: 'k1', call: 'kubernetes-session', detail: 'exec', scenario: 'now' })).toEqual([])
  })

  test('the fingerprint covers gains and losses only, so a change that alters only later differences keeps it', () => {
    seedMixed()
    const before = report()
    o.invitation('inv-readers', ['readers'])
    const after = report(), key = (x: ReportRow) => JSON.stringify([x.category, x.subject, x.tool, x.target, x.call, x.detail, x.scenario])
    expect(find(after, { subject: 'inv-readers' }).map(x => x.category)).toContain('later')
    expect(after.rows.filter(x => x.category === 'gain' || x.category === 'loss').map(key)).toEqual(before.rows.filter(x => x.category === 'gain' || x.category === 'loss').map(key))
    expect(after.fingerprint).toBe(before.fingerprint)
  })

  test('the fingerprint ignores changes that do not alter a gain, loss or decision', () => {
    seedMixed()
    const before = report().fingerprint
    db.prepare("UPDATE users SET last_sso_sign_in_at = 5 WHERE id = 'ravi'").run(); o.person('newcomer'); o.role('unused')
    expect(report().fingerprint).toBe(before)
    // Like nora, a role that reaches no instance of a tool loses the empty tool.
    o.hold('newcomer', 'readers')
    expect(report().fingerprint).not.toBe(before)
  })

  test('cards name who holds each operation and who would gain it at their level', () => {
    seedMixed()
    const cards = report().cards
    expect(cards.map(c => `${c.tool} ${c.operation}`)).toEqual(['kubernetes-axi exec', 'kubernetes-axi logs', 'kubernetes-axi watch', 'shodan-axi exports:CLI-005', 'shodan-axi scans:OP-009', 'shodan-axi streams:OP-046', 'shodan-axi streams:OP-047', 'shodan-axi writes:OP-013'])
    expect(cards.find(c => c.operation === 'logs')).toMatchObject({ holders: ['arc', 'maya', 'sam'], decision: null })
    expect(cards.find(c => c.operation === 'logs')!.wouldGain).toContain('ravi')
    expect(cards.find(c => c.operation === 'logs')!.wouldGain).not.toContain('lee')
    expect(cards.flatMap(c => c.wouldGain)).not.toContain('arc')
  })

  test('reads only and leaves every table as it was', () => {
    seedMixed(); ensureShadowRebuild(db)
    const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as { name: string }[]).map(t => t.name)
    const snapshot = () => tables.map(t => db.prepare(`SELECT * FROM ${t}`).all())
    const before = snapshot(); report()
    expect(snapshot()).toEqual(before)
  })

  test('the CSV has one line per row and the summary columns', () => {
    seedMixed()
    const r = report(), lines = reportCsv(r).split('\r\n')
    expect(lines[0]).toBe('category,subject_kind,subject,person_state,tool,target,target_name,call,detail,scenario,old,new')
    expect(lines.length).toBe(r.rows.length + 2)
    expect(lines).toContain('"loss","person","maya","enabled","kubernetes-axi","k1","k1","kubernetes-session","exec","now","true","false"')
  })
})

test('every Raw API adapter has probe arguments that it classifies as a raw read and a raw change', () => {
  const raw = adapters.filter(a => a.rawApi)
  expect(Object.keys(rawApiProbeArguments).sort()).toEqual(raw.map(a => a.name).sort())
  for (const a of raw) {
    const probe = rawApiProbeArguments[a.name]!, effect = (args: readonly string[]) => a.rawApi!.effect?.(args) ?? a.classify(args).effect
    expect([a.name, rawApiCommand(a, a.classify(probe.read).command) || rawApiCommand(a, probe.read.join(' ')), effect(probe.read)]).toEqual([a.name, true, 'read'])
    if (!a.rawApi!.writes) { expect(probe.change).toBeUndefined(); continue }
    expect([a.name, effect(probe.change!), a.openPassthroughs?.includes(a.classify(probe.change!).command)]).toEqual([a.name, 'write', true])
  }
})

describe('property', () => {
  // A small deterministic generator, so a failing seed can be replayed.
  const random = (seed: number) => () => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = (t + Math.imul(t ^ t >>> 7, 61 | t)) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296 }
  function seedRandom(next: () => number) {
    const pick = <T>(xs: readonly T[]) => xs[Math.floor(next() * xs.length)]!, chance = (p: number) => next() < p, some = <T>(xs: readonly T[], p = 0.4) => xs.filter(() => chance(p))
    const rawWriteTools = (Object.keys(rawApiCapabilities) as InstanceTool[]).filter(t => rawApiCapabilities[t]?.writes).sort()
    const tools = [...new Set([...rawWriteTools, 'gitea-axi', 'shodan-axi'] as ToolName[])], instances: Record<string, string[]> = {}
    for (const tool of tools) { instances[tool] = []; for (let i = 0; i < Math.floor(next() * 3); i++) { const id = `${tool.split('-')[0]}${i}`; o.instance(id, tool, { locked: chance(0.4), enabled: chance(0.8) }); instances[tool]!.push(id) } if (chance(0.15)) o.toolOff(tool) }
    if (chance(0.6)) o.settings('gitea-axi', { writes: { allowWrites: true, operations: some(['issueCreateIssue', 'issueEditIssue'], 0.7) } })
    if (chance(0.5)) o.settings('ha-axi', { writes: { allowWrites: true, operations: ['actions.call'] } })
    o.settings('kubernetes-axi', { allowWrites: chance(0.5) })
    for (const tool of rawWriteTools) o.rawApi(tool, pick(['off', 'read', 'read-writes'] as const), chance(0.5) ? { get: some(['repos/*', 'x/**']), write: some(['POST repos/*', 'DELETE x/*']) } : undefined)
    const hosts = Array.from({ length: Math.floor(next() * 3) }, (_, i) => `h${i}`)
    for (const h of hosts) o.host(h, { locked: chance(0.4), enabled: chance(0.8), sudoAccount: chance(0.7) })
    if (chance(0.7)) o.settings('ssh-axi', { allowWrites: true })
    const roles = Array.from({ length: 1 + Math.floor(next() * 4) }, (_, i) => `role${i}`)
    for (const r of roles) { o.role(r); for (const tool of [...some(tools), ...(chance(0.4) ? ['ssh-axi' as const] : [])]) o.roleTool(r, tool, { ...(tool !== 'ssh-axi' && chance(0.4) ? { instances: some(instances[tool] ?? []) } : {}), rawApi: chance(0.5), writes: chance(0.5) }) }
    const rules = Array.from({ length: Math.floor(next() * 4) }, (_, i) => ({ id: `rule${i}`, role: pick(roles) }))
    const shared = new Set<string>(); for (const rule of rules) { const value = chance(0.3) && !shared.has(rule.role) ? 'shared' : rule.id; if (value === 'shared') shared.add(rule.role); o.rule(rule.id, rule.role, value) }
    const people = Array.from({ length: 1 + Math.floor(next() * 6) }, (_, i) => `p${i}`), k8s: Record<string, string[]> = {}, grants = { streams: {} as Record<string, string[]>, scans: {} as Record<string, string[]>, writes: {} as Record<string, string[]>, exports: {} as Record<string, string[]> }
    for (const p of people) {
      const sso = chance(0.4), archived = chance(0.15); o.person(p, { sso, archived, disabled: !archived && chance(0.15) })
      for (const r of new Set(some(roles))) o.hold(p, r)
      if (sso) for (const rule of some(rules, 0.6)) o.hold(p, rule.role, rule.id)
      for (const h of some(hosts, 0.5)) o.sshGrant(p, h, chance(0.5))
      k8s[p] = some(kubernetesSessionKind.options, 0.3); grants.streams[p] = some(['OP-046', 'OP-047'], 0.3); grants.scans[p] = some(['OP-009'], 0.3); grants.writes[p] = some(['OP-013'], 0.3); grants.exports[p] = some(['CLI-005'], 0.3)
    }
    o.kubernetesSessions(k8s); o.shodanGrants(grants)
    for (let i = 0; i < Math.floor(next() * 3); i++) o.invitation(`inv${i}`, [...new Set(some(roles, 0.5))], pick(['pending', 'expired', 'claimed', 'revoked'] as const))
    for (const kind of some(kubernetesSessionKind.options, 0.15)) setOperationDecision(db, 'kubernetes-axi', kind, pick(['on', 'off'] as const), 'admin', 1, kind)
    if (chance(0.2)) setOperationDecision(db, 'shodan-axi', 'streams:OP-046', 'on', 'admin', 1, 'streams:OP-046')
  }

  test.each(Array.from({ length: 4 }, (_, i) => i))('random old states have zero gains apart from chosen ones (batch %i)', batch => {
    for (let seed = batch * 6; seed < batch * 6 + 6; seed++) {
      db.close(); db = oldAccessStore(); o = oldRecords(db); seedRandom(random(seed))
      const r = report({ SSH_AXI_READ_ONLY: seed % 5 === 0 ? '1' : '0' })
      expect({ seed, gains: gainsOf(r) }).toEqual({ seed, gains: [] })
      expect(r.summary.gains).toBe(0)
    }
  })
})
