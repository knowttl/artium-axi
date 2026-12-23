import { rmSync } from 'node:fs'
import { afterEach, beforeAll, describe, expect, test } from 'vitest'
import { accessMigrationAdapters, keylessSshHosts } from './fixtures/access-migration.js'
import { giteaRoutes, trialKey, trialStore, type TrialStore } from './fixtures/access-trial.js'
import { AccessMoves, type AccessMove } from '../src/server/access-migration/trial.js'
import { applyAccessChange, previewAccessChange, type AccessChange } from '../src/server/admin/access-changes.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { checkInstanceChange, checkRawApiPolicy, checkToolPolicy, decideSshCommand, instanceReadOnly, sshBinding } from '../src/server/policy/policy.js'
import { accessModel, replaceRoleAccess, setPersonRole, type AccessModel, type RoleAccess } from '../src/server/store/role-access.js'

// Proposal section 7.3: for every person, target and kind of call, the old code reading the copy answers the same as the role model or less, after every change, including going back and resuming.
// The oracle below is an independent model of the role model, written from sections 2.1 and 6.2: what each person should be able to do given the levels, locks and limits the test itself chose.
// In the trial the server must answer exactly as the oracle. In a paused trial it may answer less, never more.
// Each run prints its seed. Rerun one with ACCESS_TRIAL_SEED=<seed>.

const people = ['p1', 'p2', 'p3', 'p4'] as const, roles = ['r1', 'r2', 'r3'] as const, environment = {}
type Level = 'none' | 'read' | 'write'
interface Model {
  roles: Record<string, { levels: Record<string, Level>; rawApi: boolean; hosts: Record<string, { sudo: boolean } | undefined> }>
  person: Record<string, { role: string | null; enabled: boolean }>
  locked: Record<string, boolean>; hostLocked: Record<string, boolean>; namedWrites: boolean; rawMode: 'off' | 'read' | 'read-writes'
}
const sudoAccount: Record<string, boolean> = { h1: true, h2: false }

function mulberry32(seed: number) { return () => { seed |= 0; seed = seed + 0x6D2B79F5 | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296 } }

let adapters: Adapter<unknown>[]
beforeAll(async () => { adapters = await accessMigrationAdapters() })
let s: TrialStore | undefined
afterEach(() => { s?.db.close(); if (s) rmSync(s.directory, { recursive: true, force: true }); s = undefined })

/** What the oracle says each call should answer. */
function expected(m: Model, s: TrialStore, person: string): Record<string, boolean> {
  const p = m.person[person]!, role = p.role === null ? undefined : m.roles[p.role], out: Record<string, boolean> = {}
  for (const [name, id] of Object.entries(s.instances)) {
    const level = role?.levels[id] ?? 'none', reach = p.enabled && level !== 'none', write = reach && level === 'write' && !m.locked[id]
    out[`read ${name}`] = reach
    out[`change ${name}`] = write && m.namedWrites
    out[`raw-read ${name}`] = reach && !!role?.rawApi && m.rawMode !== 'off'
    out[`raw-change ${name}`] = write && !!role?.rawApi && m.rawMode === 'read-writes'
  }
  for (const host of s.hosts) {
    const grant = role?.hosts[host], reach = p.enabled && !!grant, sudo = reach && !!grant?.sudo && sudoAccount[host]!
    out[`ssh-list ${host}`] = reach; out[`ssh-connect ${host}`] = reach; out[`ssh-command ${host}`] = reach && !m.hostLocked[host]
    out[`ssh-connect-sudo ${host}`] = sudo; out[`ssh-command-sudo ${host}`] = sudo && !m.hostLocked[host]
  }
  return out
}
const ok = (fn: () => unknown) => { try { fn(); return true } catch (e) { if (e instanceof Error && 'code' in e) return false; throw e } }
/** What the server answers through its real entry points, in whichever model decides now. */
function actual(m: Model, s: TrialStore, person: string): Record<string, boolean> {
  const { db } = s, gitea = adapters.find(a => a.name === 'gitea-axi')!, hosts = keylessSshHosts(db), owner = { user: person, family: `family-${person}` }, out: Record<string, boolean> = {}
  const call = (method: string) => ({ method, path: 'repos/o/r', query: [], bodySha256: '', bodyBytes: 0 })
  for (const [name, id] of Object.entries(s.instances)) {
    const read = ok(() => checkToolPolicy(db, person, 'gitea-axi', id))
    out[`read ${name}`] = read
    out[`change ${name}`] = read && !instanceReadOnly(db, person, 'gitea-axi', { id, readOnly: m.locked[id]! }) && m.namedWrites
    out[`raw-read ${name}`] = read && ok(() => checkRawApiPolicy(db, person, gitea, ['api', 'repos/o/r'], undefined, id, call('GET')))
    out[`raw-change ${name}`] = read && ok(() => checkInstanceChange(db, person, 'gitea-axi', id, m.locked[id]!, () => true)) && ok(() => checkRawApiPolicy(db, person, gitea, ['api', 'repos/o/r', '--method', 'DELETE'], undefined, id, call('DELETE')))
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

function checkRule(m: Model, s: TrialStore, context: string): void {
  const model: AccessModel = accessModel(s.db)
  for (const person of people) {
    const want = expected(m, s, person), got = actual(m, s, person)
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
  const r = m.roles[role]!, instances = Object.fromEntries(Object.values(s.instances).flatMap(id => r.levels[id] && r.levels[id] !== 'none' ? [[id, r.levels[id]]] : [])) as Record<string, 'read' | 'write'>
  return { tools: { 'gitea-axi': { laterLevel: 'none', rawApi: r.rawApi, instances } }, sshHosts: Object.fromEntries(s.hosts.flatMap(h => r.hosts[h] ? [[h, r.hosts[h]!]] : [])) }
}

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
    s = trialStore(); const random = mulberry32(seed), pick = <T>(items: readonly T[]): T => items[Math.floor(random() * items.length)]!, save = contract(s)
    const moves = new AccessMoves(s.db, { adapters, sshHosts: keylessSshHosts(s.db), environment, backup: { databaseFile: s.file, keyProvider: trialKey } })
    await startTrial(s, moves)
    const levels = (): Record<string, Level> => Object.fromEntries(Object.values(s!.instances).map(id => [id, pick(['none', 'read', 'write'] as const)]))
    const hostGrants = () => Object.fromEntries(s!.hosts.map(h => [h, pick([undefined, { sudo: false }, { sudo: true }])]))
    const m: Model = {
      roles: Object.fromEntries(roles.map(r => [r, { levels: levels(), rawApi: random() < 0.5, hosts: hostGrants() }])),
      person: Object.fromEntries(people.map(p => [p, { role: pick([...roles, null]), enabled: true }])),
      locked: Object.fromEntries(Object.entries(s.instances).map(([n, id]) => [id, n === 'c'])), hostLocked: { h1: false, h2: false }, namedWrites: true, rawMode: 'read-writes',
    }
    // Step 0 sets every role and person through the contract, so the oracle knows the whole role model from here on.
    for (const r of roles) save({ kind: 'role-access', people: { role: r } }, () => { replaceRoleAccess(s!.db, r, roleAccess(m, r, s!), 'admin', Date.now()) })
    for (const p of people) save({ kind: 'person-role', people: { ids: [p] } }, () => setPersonRole(s!.db, p, m.person[p]!.role === null ? null : { roleId: m.person[p]!.role!, ruleId: null }))
    const log: string[] = ['start']
    checkRule(m, s, `seed ${seed} after ${log.join(', ')}`)
    for (let step = 0; step < 40; step++) {
      const kind = pick(['role', 'role', 'person', 'lock', 'host-lock', 'named-writes', 'raw-mode', 'enable', 'move', 'move'] as const), db = s.db
      if (kind === 'role') { const r = pick(roles); m.roles[r] = { levels: levels(), rawApi: random() < 0.5, hosts: hostGrants() }; save({ kind: 'role-access', people: { role: r } }, () => { replaceRoleAccess(db, r, roleAccess(m, r, s!), 'admin', Date.now()) }); log.push(`role ${r}`) }
      if (kind === 'person') { const p = pick(people), r = pick([...roles, null]); m.person[p]!.role = r; save({ kind: 'person-role', people: { ids: [p] } }, () => setPersonRole(db, p, r === null ? null : { roleId: r, ruleId: null })); log.push(`person ${p} to ${r}`) }
      if (kind === 'lock') { const id = pick(Object.values(s.instances)); m.locked[id] = !m.locked[id]; save({ kind: 'instance-flags', people: 'everyone', tools: ['gitea-axi'] }, () => db.prepare('UPDATE credentials SET read_only = ? WHERE id = ?').run(Number(m.locked[id]), id)); log.push(`${m.locked[id] ? 'lock' : 'unlock'} ${id}`) }
      if (kind === 'host-lock') { const h = pick(s.hosts); m.hostLocked[h] = !m.hostLocked[h]; save({ kind: 'ssh-host-save', people: 'everyone', tools: ['ssh-axi'] }, () => db.prepare('UPDATE ssh_hosts SET read_only = ? WHERE id = ?').run(Number(m.hostLocked[h]), h)); log.push(`${m.hostLocked[h] ? 'lock' : 'unlock'} ${h}`) }
      if (kind === 'named-writes') { m.namedWrites = !m.namedWrites; save({ kind: 'safety-limits', people: 'everyone', tools: ['gitea-axi'] }, () => db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'gitea-axi'").run(JSON.stringify({ writes: { allowWrites: m.namedWrites, operations: ['issueCreateIssue'] } }))); log.push(`named writes ${m.namedWrites}`) }
      if (kind === 'raw-mode') { m.rawMode = pick(['off', 'read', 'read-writes'] as const); save({ kind: 'raw-api-mode', people: 'everyone', tools: ['gitea-axi'] }, () => db.prepare("UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = 'gitea-axi'").run(m.rawMode, JSON.stringify(giteaRoutes))); log.push(`raw mode ${m.rawMode}`) }
      if (kind === 'enable') { const p = pick(people); m.person[p]!.enabled = !m.person[p]!.enabled; save({ kind: 'person-status', people: { ids: [p] } }, () => db.prepare('UPDATE users SET disabled = ? WHERE id = ?').run(Number(!m.person[p]!.enabled), p)); log.push(`${m.person[p]!.enabled ? 'enable' : 'disable'} ${p}`) }
      if (kind === 'move') { const which = accessModel(db) === 'trial' ? 'pause' : 'resume'; await move(s, moves, which); log.push(which) }
      checkRule(m, s, `seed ${seed} after ${log.join(', ')}`)
    }
  }, 120_000)
})
