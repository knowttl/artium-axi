import { rmSync } from 'node:fs'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { accessMigrationAdapters, keylessSshHosts } from './fixtures/access-migration.js'
import { trialKey, trialStore, type TrialStore } from './fixtures/access-trial.js'
import { useOldModelCopyCheck } from '../src/server/access-migration/copy.js'
import { rawApiProbeArguments } from '../src/server/access-migration/report.js'
import { AccessMoves, type AccessMove } from '../src/server/access-migration/trial.js'
import { applyAccessChange, previewAccessChange, type AccessChange, type AccessChangeKind } from '../src/server/admin/access-changes.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { checkInstanceChange, checkRawApiPolicy, checkToolPolicy, decideSshCommand, instanceReadOnly, kubernetesBinding, namedWriteAllowed, roleWriteGranted, shodanBinding, shodanExportBinding, shodanScanBinding, shodanWriteBinding, sshBinding } from '../src/server/policy/policy.js'
import { accessModel, replaceRoleAccess, setPersonRole, type AccessModel, type InstanceTool, type RoleAccess } from '../src/server/store/role-access.js'
import { haWriteOperations } from '../src/shared/api.js'
import { kubernetesSessionKind } from '../src/shared/kubernetes.js'
import { toolSettings } from '../src/server/policy/tool-settings.js'
import { testSettings } from './fixtures/tool-settings.js'

// Proposal section 7.3: for every person, target and kind of call, the old code reading the copy answers the same as the role model or less, after every change, including going back and resuming.
// The oracle below is an independent model of the role model, written from sections 2.1 and 6.2: what each person should be able to do given the levels, locks and limits the test itself chose.
// In the trial the server must answer exactly as the oracle. In a paused trial it may answer less, never more.
// The tools cover each way the old code changes an instance: named changes (Gitea, Kubernetes), named changes that also need the role write grant (Home Assistant),
// open writes (Falcon), Raw API and open passthroughs (all but Shodan), Kubernetes session kinds and Shodan operations from the tool-wide lists.
// Each run prints its seed. Rerun one with ACCESS_TRIAL_SEED=<seed>.

const people = ['p1', 'p2', 'p3', 'p4'] as const, roles = ['r1', 'r2', 'r3'] as const, environment = {}
const rawTools = ['gitea-axi', 'ha-axi', 'kubernetes-axi', 'falcon-axi'] as const, namedTools = ['gitea-axi', 'ha-axi', 'kubernetes-axi'] as const, routeTools = rawTools
type Level = 'none' | 'read' | 'write'
type RawMode = 'off' | 'read' | 'read-writes'
type RawTool = typeof rawTools[number]
const kubernetesKinds = kubernetesSessionKind.options, kubernetesReadKinds: readonly string[] = ['watch', 'logs']
const shodanCatalogue = { streams: ['OP-046', 'OP-047'], scans: ['OP-009'], writes: ['OP-013'], exports: ['CLI-005'] } as const
type ShodanCategory = keyof typeof shodanCatalogue
interface Target { tool: InstanceTool; name: string; id: string }
interface Model {
  roles: Record<string, { levels: Record<string, Level>; rawApi: Record<RawTool, boolean>; hosts: Record<string, { sudo: boolean } | undefined> }>
  person: Record<string, { role: string | null; enabled: boolean }>
  locked: Record<string, boolean>; hostLocked: Record<string, boolean>
  named: Record<typeof namedTools[number], boolean>; rawMode: Record<RawTool, RawMode>; writeRoutes: Record<typeof routeTools[number], boolean>
  kinds: string[]; shodan: Record<ShodanCategory, string[]>
}
const sudoAccount: Record<string, boolean> = { h1: true, h2: false }
const rank = { none: 0, read: 1, write: 2 } as const
const lower = (a: Level, b: Level): Level => rank[a] <= rank[b] ? a : b

function mulberry32(seed: number) { return () => { seed |= 0; seed = seed + 0x6D2B79F5 | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296 } }

let adapters: Adapter<unknown>[], haOperation: string
beforeAll(async () => { adapters = await accessMigrationAdapters(); haOperation = haWriteOperations.find(op => namedWriteAllowed('ha-axi', op, haSettings(true, op)))! })
let s: TrialStore | undefined
afterEach(() => { s?.db.close(); if (s) rmSync(s.directory, { recursive: true, force: true }); s = undefined })

const targetsOf = (s: TrialStore): Target[] => [
  ...Object.entries(s.instances).map(([name, id]) => ({ tool: 'gitea-axi' as const, name, id })),
  ...Object.entries(s.more).flatMap(([tool, ids]) => Object.entries(ids).map(([n, id]) => ({ tool: tool as InstanceTool, name: `${tool} ${n}`, id }))),
]

/** What the oracle says each call should answer. */
function expected(m: Model, s: TrialStore, person: string): Record<string, boolean> {
  const p = m.person[person]!, role = p.role === null ? undefined : m.roles[p.role], out: Record<string, boolean> = {}
  for (const t of targetsOf(s)) {
    const level: Level = p.enabled ? role?.levels[t.id] ?? 'none' : 'none', usable = m.locked[t.id] ? lower(level, 'read') : level
    // A tool whose limits allow no change other than Raw API caps the level at Read only.
    const changes = t.tool === 'falcon-axi' ? true : t.tool === 'shodan-axi' ? m.shodan.scans.length + m.shodan.writes.length + m.shodan.exports.length > 0 : m.named[t.tool as typeof namedTools[number]]
    const named = changes ? usable : lower(usable, 'read')
    out[`read ${t.name}`] = named !== 'none'
    if (t.tool !== 'shodan-axi') out[`change ${t.name}`] = named === 'write'
    if ((rawTools as readonly string[]).includes(t.tool)) {
      const tool = t.tool as RawTool, limit: Level = m.rawMode[tool] === 'off' ? 'none' : m.rawMode[tool] === 'read' ? 'read' : 'write', raw = lower(role?.rawApi[tool] ? usable : 'none', limit)
      out[`raw-read ${t.name}`] = raw !== 'none'; out[`raw-change ${t.name}`] = raw === 'write'
    }
    if (t.tool === 'kubernetes-axi') for (const kind of kubernetesKinds) out[`session ${kind} ${t.name}`] = m.kinds.includes(kind) && (kubernetesReadKinds.includes(kind) ? named !== 'none' : named === 'write')
    if (t.tool === 'shodan-axi') for (const category of Object.keys(shodanCatalogue) as ShodanCategory[]) for (const op of shodanCatalogue[category])
      out[`shodan ${category} ${op} ${t.name}`] = m.shodan[category].includes(op) && (category === 'streams' ? named !== 'none' : named === 'write')
  }
  for (const host of s.hosts) {
    const grant = role?.hosts[host], reach = p.enabled && !!grant, sudo = reach && !!grant?.sudo && sudoAccount[host]!
    out[`ssh-list ${host}`] = reach; out[`ssh-connect ${host}`] = reach; out[`ssh-command ${host}`] = reach && !m.hostLocked[host]
    out[`ssh-connect-sudo ${host}`] = sudo; out[`ssh-command-sudo ${host}`] = sudo && !m.hostLocked[host]
  }
  return out
}
const ok = (fn: () => unknown) => { try { fn(); return true } catch (e) { if (e instanceof Error && 'code' in e) return false; throw e } }
const routeOf = (entry: string, write: boolean) => {
  const [method, pattern] = write ? entry === '*' ? ['POST', 'x'] : entry.split(' ') as [string, string] : ['GET', entry === '*' ? 'x' : entry]
  return { method, path: pattern.split('/').map(p => p === '*' || p === '**' ? 'x' : p).join('/'), query: [], bodySha256: '', bodyBytes: 0 }
}
/** What the server answers through its real entry points, in whichever model decides now. */
function actual(m: Model, s: TrialStore, person: string): Record<string, boolean> {
  const { db } = s, hosts = keylessSshHosts(db), owner = { user: person, family: `family-${person}` }, out: Record<string, boolean> = {}
  for (const t of targetsOf(s)) {
    const adapter = adapters.find(a => a.name === t.tool)!, locked = m.locked[t.id]!, read = ok(() => checkToolPolicy(db, person, t.tool, t.id))
    const settings = toolSettings(db, t.tool).native
    out[`read ${t.name}`] = read
    if (t.tool === 'falcon-axi') out[`change ${t.name}`] = read && ok(() => checkInstanceChange(db, person, t.tool, t.id, locked, () => true))
    else if (t.tool !== 'shodan-axi') {
      const op = t.tool === 'gitea-axi' ? 'issueCreateIssue' : t.tool === 'ha-axi' ? haOperation : '*'
      out[`change ${t.name}`] = read && !instanceReadOnly(db, person, t.tool, { id: t.id, readOnly: locked }) && (!adapter.requiresRoleWriteGrant || roleWriteGranted(db, person, t.tool, t.id)) && namedWriteAllowed(t.tool as Exclude<InstanceTool, 'shodan-axi'>, op, settings)
    }
    const probe = rawApiProbeArguments[t.tool]
    if (probe?.change) {
      const routes = JSON.parse((db.prepare('SELECT raw_api_routes FROM tools WHERE name = ?').get(t.tool) as { raw_api_routes: string | null }).raw_api_routes ?? '{"get":[],"write":[]}') as { get: string[]; write: string[] }
      out[`raw-read ${t.name}`] = read && ok(() => checkRawApiPolicy(db, person, adapter, probe.read, undefined, t.id, routeOf(routes.get[0] ?? '*', false)))
      out[`raw-change ${t.name}`] = read && ok(() => checkInstanceChange(db, person, t.tool, t.id, locked, () => true)) && ok(() => checkRawApiPolicy(db, person, adapter, probe.change!, undefined, t.id, routeOf(routes.write[0] ?? '*', true)))
    }
    if (t.tool === 'kubernetes-axi') for (const kind of kubernetesKinds) out[`session ${kind} ${t.name}`] = read && ok(() => kubernetesBinding(db, owner, t.id, kind))
    if (t.tool === 'shodan-axi') {
      const ref = { id: t.id, tool: 'shodan-axi' as const, revision: (db.prepare('SELECT revision FROM credentials WHERE id = ?').get(t.id) as { revision: number }).revision }
      const call: Record<ShodanCategory, (op: string) => unknown> = { streams: op => shodanBinding(db, owner, ref, op), scans: op => shodanScanBinding(db, owner, ref, [op]), writes: op => shodanWriteBinding(db, owner, ref, [op]), exports: op => shodanExportBinding(db, owner, ref, op) }
      for (const category of Object.keys(shodanCatalogue) as ShodanCategory[]) for (const op of shodanCatalogue[category]) out[`shodan ${category} ${op} ${t.name}`] = read && ok(() => call[category](op))
    }
  }
  const listed = new Set(ok(() => checkToolPolicy(db, person, 'ssh-axi')) ? hosts.list(person).map(h => h.id) : [])
  for (const host of s.hosts) {
    out[`ssh-list ${host}`] = listed.has(host)
    for (const sudo of [false, true]) {
      const suffix = sudo ? '-sudo' : ''
      out[`ssh-connect${suffix} ${host}`] = ok(() => sshBinding(db, hosts, owner, host, sudo))
      out[`ssh-command${suffix} ${host}`] = ok(() => decideSshCommand(db, person, host, sudo, environment, () => sshBinding(db, hosts, owner, host, sudo)))
    }
  }
  return out
}

// Every kind of call the trial allowed at least once, by call and tool, so the run shows the oracle is not answering no everywhere.
const allowedInTrial = new Set<string>()
function checkRule(m: Model, s: TrialStore, context: string): void {
  const model: AccessModel = accessModel(s.db)
  for (const person of people) {
    const want = expected(m, s, person), got = actual(m, s, person)
    if (model === 'trial') for (const [k, v] of Object.entries(want)) if (v) allowedInTrial.add(k.split(' ').slice(0, -1).join(' '))
    if (model === 'trial') expect(got, `${context}: ${person} in the trial answers as the role model`).toEqual(want)
    else expect(Object.entries(got).filter(([k, v]) => v && !want[k]).map(([k]) => k), `${context}: ${person} in a paused trial is allowed nothing the role model does not give`).toEqual([])
  }
}

function contract(s: TrialStore) {
  return (change: AccessChange, write: () => void) => {
    const fingerprint = previewAccessChange(s.db, change, environment, write).fingerprint
    s.db.transaction(() => applyAccessChange(s.db, change, fingerprint, environment, write)).immediate()
  }
}
const roleAccess = (m: Model, role: string, s: TrialStore): RoleAccess => {
  const r = m.roles[role]!, tools: RoleAccess['tools'] = {}
  for (const t of targetsOf(s)) {
    const level = r.levels[t.id]; if (!level || level === 'none') continue
    tools[t.tool] ??= { laterLevel: 'none', rawApi: (rawTools as readonly string[]).includes(t.tool) && r.rawApi[t.tool as RawTool], instances: {} }
    tools[t.tool]!.instances[t.id] = level
  }
  return { tools, sshHosts: Object.fromEntries(s.hosts.flatMap(h => r.hosts[h] ? [[h, r.hosts[h]!]] : [])) }
}
const giteaSettings = (named: boolean) => ({ writes: { allowWrites: named, operations: ['issueCreateIssue'] } })
const haSettings = (named: boolean, op = haOperation) => testSettings({ writes: { allowWrites: named, operations: [op] } })
const kubernetesSettings = (m: Model) => ({ allowWrites: m.named['kubernetes-axi'], sessions: { grants: {} }, allowedSessionKinds: m.kinds })
const shodanPolicy = { maxQueryCredits: 10, maxRequests: 10 }, streamPolicy = { perUser: 1, perCredential: 1, total: 1, sessionEvents: 1, totalEvents: 1, sessionBytes: 1, totalBytes: 1, retentionSeconds: 1, leaseSeconds: 1 }
const shodanSettings = (m: Model) => ({ sessions: { grants: {}, ...streamPolicy }, scans: { grants: {}, maxScanCredits: 10, maxRequests: 10 }, writes: { grants: {}, ...shodanPolicy }, exports: { grants: {}, ...shodanPolicy, maxRecords: 1, maxBytes: 1, retentionSeconds: 1 }, allowedOperations: m.shodan })
const routesOf = (m: Model, tool: RawTool) => JSON.stringify({ get: ['**'], write: m.writeRoutes[tool] ? ['POST **'] : [] })

async function startTrial(s: TrialStore, moves: AccessMoves): Promise<void> {
  s.db.prepare('UPDATE access_settings SET backup_directory = ?').run(s.backups)
  const preview = moves.preview('trial'); expect(preview.blockers).toEqual([])
  await moves.run('trial', preview.fingerprint, 'admin', step => s.db.transaction(step).immediate())
  expect(accessModel(s.db)).toBe('trial')
}
async function move(s: TrialStore, moves: AccessMoves, which: AccessMove) {
  await moves.run(which, moves.preview(which).fingerprint, 'admin', step => s.db.transaction(step).immediate())
}

const seeds = process.env.ACCESS_TRIAL_SEED ? [Number(process.env.ACCESS_TRIAL_SEED)] : [1, 2, 3, 4, 5, 6]
describe('the trial rule over seeded random sequences of access changes, pauses and resumes', () => {
  test.each(seeds)('seed %i', async seed => {
    s = trialStore(); const random = mulberry32(seed), pick = <T>(items: readonly T[]): T => items[Math.floor(random() * items.length)]!, save = contract(s), db = s.db
    const some = <T>(items: readonly T[]): T[] => items.filter(() => random() < 0.5)
    const moves = new AccessMoves(db, { adapters, sshHosts: keylessSshHosts(db), environment, backup: { databaseFile: s.file, keyProvider: trialKey } })
    useOldModelCopyCheck(db, { adapters, sshHosts: keylessSshHosts(db), environment })
    await startTrial(s, moves)
    const targets = targetsOf(s), levels = (): Record<string, Level> => Object.fromEntries(targets.map(t => [t.id, pick(['none', 'read', 'write'] as const)]))
    const rawApi = () => Object.fromEntries(rawTools.map(t => [t, random() < 0.5])) as Record<RawTool, boolean>
    const hostGrants = () => Object.fromEntries(s!.hosts.map(h => [h, pick([undefined, { sudo: false }, { sudo: true }])]))
    const m: Model = {
      roles: Object.fromEntries(roles.map(r => [r, { levels: levels(), rawApi: rawApi(), hosts: hostGrants() }])),
      person: Object.fromEntries(people.map(p => [p, { role: pick([...roles, null]), enabled: true }])),
      locked: Object.fromEntries(targets.map(t => [t.id, t.name === 'c'])), hostLocked: { h1: false, h2: false },
      named: { 'gitea-axi': true, 'ha-axi': true, 'kubernetes-axi': true }, rawMode: { 'gitea-axi': 'read-writes', 'ha-axi': 'read-writes', 'kubernetes-axi': 'read-writes', 'falcon-axi': 'read-writes' },
      writeRoutes: { 'gitea-axi': true, 'ha-axi': false, 'kubernetes-axi': true, 'falcon-axi': false }, kinds: [...kubernetesKinds], shodan: { streams: [...shodanCatalogue.streams], scans: [...shodanCatalogue.scans], writes: [...shodanCatalogue.writes], exports: [...shodanCatalogue.exports] },
    }
    const tool = (name: string, kind: AccessChangeKind, sql: string, ...args: unknown[]) => save({ kind, people: 'everyone', tools: [name as InstanceTool] }, () => { db.prepare(sql).run(...args) })
    const writeSettings = (name: string) => tool(name, 'safety-limits', 'UPDATE tools SET native_settings = ? WHERE name = ?', JSON.stringify(
      name === 'gitea-axi' ? giteaSettings(m.named['gitea-axi']) : name === 'ha-axi' ? haSettings(m.named['ha-axi']) : name === 'kubernetes-axi' ? kubernetesSettings(m) : shodanSettings(m)), name)
    const writeRaw = (name: RawTool) => tool(name, 'raw-api-mode', 'UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?', m.rawMode[name], routesOf(m, name), name)
    // Step 0 sets every limit, role and person through the contract, so the oracle knows the whole role model from here on.
    for (const name of ['gitea-axi', 'ha-axi', 'kubernetes-axi', 'shodan-axi']) writeSettings(name)
    for (const name of rawTools) writeRaw(name)
    for (const r of roles) save({ kind: 'role-access', people: { role: r } }, () => { replaceRoleAccess(db, r, roleAccess(m, r, s!), 'admin', Date.now()) })
    for (const p of people) save({ kind: 'person-role', people: { ids: [p] } }, () => setPersonRole(db, p, m.person[p]!.role === null ? null : { roleId: m.person[p]!.role!, ruleId: null }))
    const log: string[] = ['start']
    checkRule(m, s, `seed ${seed} after ${log.join(', ')}`)
    for (let step = 0; step < 40; step++) {
      const kind = pick(['role', 'role', 'person', 'lock', 'lock', 'host-lock', 'named', 'raw-mode', 'routes', 'kinds', 'shodan', 'enable', 'move', 'move'] as const)
      if (kind === 'role') { const r = pick(roles); m.roles[r] = { levels: levels(), rawApi: rawApi(), hosts: hostGrants() }; save({ kind: 'role-access', people: { role: r } }, () => { replaceRoleAccess(db, r, roleAccess(m, r, s!), 'admin', Date.now()) }); log.push(`role ${r}`) }
      if (kind === 'person') { const p = pick(people), r = pick([...roles, null]); m.person[p]!.role = r; save({ kind: 'person-role', people: { ids: [p] } }, () => setPersonRole(db, p, r === null ? null : { roleId: r, ruleId: null })); log.push(`person ${p} to ${r}`) }
      if (kind === 'lock') { const t = pick(targets); m.locked[t.id] = !m.locked[t.id]; tool(t.tool, 'instance-flags', 'UPDATE credentials SET read_only = ? WHERE id = ?', Number(m.locked[t.id]), t.id); log.push(`${m.locked[t.id] ? 'lock' : 'unlock'} ${t.name}`) }
      if (kind === 'host-lock') { const h = pick(s.hosts); m.hostLocked[h] = !m.hostLocked[h]; save({ kind: 'ssh-host-save', people: 'everyone', tools: ['ssh-axi'] }, () => db.prepare('UPDATE ssh_hosts SET read_only = ? WHERE id = ?').run(Number(m.hostLocked[h]), h)); log.push(`${m.hostLocked[h] ? 'lock' : 'unlock'} ${h}`) }
      if (kind === 'named') { const name = pick(namedTools); m.named[name] = !m.named[name]; writeSettings(name); log.push(`${name} named changes ${m.named[name]}`) }
      if (kind === 'raw-mode') { const name = pick(rawTools); m.rawMode[name] = pick(['off', 'read', 'read-writes'] as const); writeRaw(name); log.push(`${name} raw mode ${m.rawMode[name]}`) }
      if (kind === 'routes') { const name = pick(routeTools); m.writeRoutes[name] = !m.writeRoutes[name]; tool(name, 'raw-api-routes', 'UPDATE tools SET raw_api_routes = ? WHERE name = ?', routesOf(m, name), name); log.push(`${name} write routes ${m.writeRoutes[name]}`) }
      if (kind === 'kinds') { m.kinds = some(kubernetesKinds); writeSettings('kubernetes-axi'); log.push(`kubernetes kinds ${m.kinds.join('+') || 'none'}`) }
      if (kind === 'shodan') { m.shodan = Object.fromEntries((Object.keys(shodanCatalogue) as ShodanCategory[]).map(c => [c, some(shodanCatalogue[c])])) as Model['shodan']; writeSettings('shodan-axi'); log.push(`shodan ${JSON.stringify(m.shodan)}`) }
      if (kind === 'enable') { const p = pick(people); m.person[p]!.enabled = !m.person[p]!.enabled; save({ kind: 'person-status', people: { ids: [p] } }, () => db.prepare('UPDATE users SET disabled = ? WHERE id = ?').run(Number(!m.person[p]!.enabled), p)); log.push(`${m.person[p]!.enabled ? 'enable' : 'disable'} ${p}`) }
      if (kind === 'move') { const which = accessModel(db) === 'trial' ? 'pause' : 'resume'; await move(s, moves, which); log.push(which) }
      checkRule(m, s, `seed ${seed} after ${log.join(', ')}`)
    }
  }, 300_000)
  afterAll(() => {
    if (process.env.ACCESS_TRIAL_SEED) return
    const calls = ['read', 'change', 'raw-read', 'raw-change'], every = [...calls, ...['ha-axi', 'kubernetes-axi', 'falcon-axi'].flatMap(tool => calls.map(c => `${c} ${tool}`)), 'read shodan-axi',
      ...kubernetesKinds.map(k => `session ${k} kubernetes-axi`), ...Object.entries(shodanCatalogue).flatMap(([c, ops]) => ops.map(op => `shodan ${c} ${op} shodan-axi`)), 'ssh-list', 'ssh-connect', 'ssh-connect-sudo', 'ssh-command', 'ssh-command-sudo']
    expect(every.filter(k => !allowedInTrial.has(k)), 'kinds of call the trial never allowed').toEqual([])
  })
})
