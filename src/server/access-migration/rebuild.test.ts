import type Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { accessMigrationAdapters, oldAccessStore, oldRecords } from '../../../test/fixtures/access-migration.js'
import { toolSchema } from '../../shared/cli-api.js'
import type { Adapter } from '../adapters/types.js'
import { createRestAdapter } from '../adapters/rest.js'
import { checkInstanceChange, checkToolPolicy, effectiveAccess, openWriteCommands, rawApiCommand } from '../policy/policy.js'
import { readAccessMismatches } from '../store/access-mismatches.js'
import { readPersonRole, readRoleAccess, type RoleAccess } from '../store/role-access.js'
import { setOperationDecision, writeChosenOperationLists } from './decisions.js'
import { ensureShadowRebuild, forceShadowRebuild, roleWriteGrantTools, scheduleShadowRebuild, startingRuleOrder } from './rebuild.js'

// Expected records are written from the proposal's tables in sections 7.1, 2.4 and 6.1, not computed.

let db: Database.Database, o: ReturnType<typeof oldRecords>
beforeEach(() => { db = oldAccessStore(); o = oldRecords(db) })
afterEach(() => { db.close() })
const role = (id: string) => readRoleAccess(db, id)
const personRole = (id: string) => readPersonRole(db, id)
const generatedRoleOf = (userId: string) => { const r = personRole(userId); expect(r?.roleId).toMatch(/^generated-/); return r!.roleId }
const roleRow = (id: string) => db.prepare('SELECT name, description, needs_review AS needsReview FROM roles WHERE id = ?').get(id) as { name: string; description: string; needsReview: number }
const sources = (id: string) => (db.prepare('SELECT source_role_id AS id FROM generated_role_sources WHERE role_id = ? ORDER BY 1').all(id) as { id: string }[]).map(r => r.id)
const sourceRevision = () => (db.prepare('SELECT source_revision AS n FROM access_migration_state').get() as { n: number }).n
const giteaWrites = { writes: { allowWrites: true, operations: ['issueCreateIssue'] } }

describe('what an existing role carries over', () => {
  test('instance levels follow "changes work today" per tool, and "added later" follows All instances', () => {
    for (const id of ['maya', 'lee']) o.person(id)
    o.role('analyst')
    o.instance('prod', 'gitea-axi'); o.instance('lab', 'gitea-axi', { locked: true }); o.settings('gitea-axi', giteaWrites)
    o.instance('v1', 'vectra-axi'); o.instance('v2', 'vectra-axi'); o.rawApi('vectra-axi', 'read-writes', { get: [], write: ['POST detections/*'] })
    o.instance('az1', 'az-axi')
    o.instance('k1', 'kubernetes-axi'); o.instance('k2', 'kubernetes-axi', { locked: true }); o.settings('kubernetes-axi', { allowWrites: true })
    o.instance('s1', 'shodan-axi'); o.instance('s2', 'shodan-axi', { locked: true }); o.shodanGrants({ scans: { maya: ['OP-009'], lee: ['OP-002'] } })
    o.roleTool('analyst', 'gitea-axi'); o.roleTool('analyst', 'vectra-axi', { instances: ['v1'], rawApi: true }); o.roleTool('analyst', 'az-axi')
    o.roleTool('analyst', 'kubernetes-axi'); o.roleTool('analyst', 'shodan-axi')
    for (const id of ['maya', 'lee']) o.hold(id, 'analyst')
    ensureShadowRebuild(db)
    expect(role('analyst')).toEqual({
      tools: {
        'az-axi': { laterLevel: 'read', rawApi: false, instances: { az1: 'read' } },
        'gitea-axi': { laterLevel: 'read', rawApi: false, instances: { lab: 'read', prod: 'write' } },
        'kubernetes-axi': { laterLevel: 'read', rawApi: false, instances: { k1: 'write', k2: 'read' } },
        'shodan-axi': { laterLevel: 'read', rawApi: false, instances: { s1: 'write', s2: 'read' } },
        'vectra-axi': { laterLevel: 'none', rawApi: true, instances: { v1: 'write' } },
      },
      sshHosts: {},
    } satisfies RoleAccess)
    expect([personRole('maya'), personRole('lee')]).toEqual([{ roleId: 'analyst', ruleId: null }, { roleId: 'analyst', ruleId: null }])
  })

  test('Home Assistant named changes count only where the role has its write grant, as run.ts requires today', () => {
    o.person('maya'); o.role('home'); o.role('home-writer'); o.instance('ha1', 'ha-axi')
    o.settings('ha-axi', { writes: { allowWrites: true, operations: ['actions.call'] } })
    o.roleTool('home', 'ha-axi'); o.roleTool('home-writer', 'ha-axi', { writes: true }); o.hold('maya', 'home')
    ensureShadowRebuild(db)
    expect(role('home').tools['ha-axi']?.instances).toEqual({ ha1: 'read' })
    expect(role('home-writer').tools['ha-axi']?.instances).toEqual({ ha1: 'write' })
  })

  test('Raw API changes alone never make a Home Assistant instance writable, because the new model has no per-role write grant', () => {
    o.person('maya'); o.role('home'); o.instance('ha1', 'ha-axi')
    o.settings('ha-axi', { writes: { allowWrites: true, operations: ['actions.call'] } }); o.rawApi('ha-axi', 'read-writes')
    o.roleTool('home', 'ha-axi', { rawApi: true }); o.hold('maya', 'home')
    ensureShadowRebuild(db)
    expect(role('home').tools['ha-axi']).toEqual({ laterLevel: 'read', rawApi: true, instances: { ha1: 'read' } })
  })

  test('a Safety limits list that names no change the tool has gives no write, as no named change runs today', () => {
    o.person('maya'); o.role('analyst'); o.instance('prod', 'gitea-axi')
    o.settings('gitea-axi', { writes: { allowWrites: true, operations: ['not-a-real-op'] } })
    o.roleTool('analyst', 'gitea-axi'); o.hold('maya', 'analyst')
    ensureShadowRebuild(db)
    expect(role('analyst').tools['gitea-axi']?.instances).toEqual({ prod: 'read' })
  })

  test('the open writes that need no tool write switch match the adapters: open passthroughs that are not Raw API', async () => {
    const adapters: Adapter<unknown>[] = [...await accessMigrationAdapters(), createRestAdapter(db, { listInstances: () => [], readCredential: () => ({}) }, {})]
    const derived = Object.fromEntries(adapters.flatMap(a => { const open = (a.openPassthroughs ?? []).filter(c => !rawApiCommand(a, c)); return open.length ? [[a.name, open]] : [] }))
    expect(openWriteCommands).toEqual(derived)
    // Every instance tool has its adapter here, so a new adapter's open writes cannot slip past the mirror.
    expect(adapters.map(a => a.name).sort()).toEqual(toolSchema.options.filter(t => t !== 'ssh-axi').sort())
  })

  // rest-axi call and Falcon identity graphql writes run today on any unlocked instance the person reaches, with no tool write switch (adapters/rest.ts, falcon prepare).
  test.each([['rest-axi', {}], ['falcon-axi', { writes: { allowWrites: false, operations: [] } }]] as const)('%s open writes work today, so the rebuild gives Read/write on unlocked instances and both models allow the change', (tool, settings) => {
    o.person('maya'); o.role('ops'); o.instance('open', tool); o.instance('shut', tool, { locked: true }); o.settings(tool, settings); o.roleTool('ops', tool); o.hold('maya', 'ops')
    ensureShadowRebuild(db)
    expect(role('ops').tools[tool]?.instances).toEqual({ open: 'write', shut: 'read' })
    expect(effectiveAccess(db, 'maya', tool, 'open')).toMatchObject({ level: 'write', decidedBy: 'role' })
    expect(effectiveAccess(db, 'maya', tool, 'shut')).toMatchObject({ level: 'read', decidedBy: 'role' })
    const change = (id: string, locked: boolean) => { try { checkInstanceChange(db, 'maya', tool, id, locked, () => true); return 'allowed' } catch (e) { return (e as { code: string }).code } }
    expect([change('open', false), change('shut', true)]).toEqual(['allowed', 'FLAG_BLOCKED'])
    expect(readAccessMismatches(db)).toEqual([])
    db.exec("UPDATE access_settings SET access_model = 'trial'")
    expect([change('open', false), change('shut', true)]).toEqual(['allowed', 'READ_ONLY_ACCESS'])
  })

  test('in shadow a call is compared only with a current rebuild, so a stale role model records no mismatch', () => {
    o.person('maya'); o.role('ops'); o.instance('prod', 'gitea-axi'); o.hold('maya', 'ops')
    ensureShadowRebuild(db)
    const check = () => { try { checkToolPolicy(db, 'maya', 'gitea-axi', 'prod') } catch {} }
    o.roleTool('ops', 'gitea-axi')
    check()
    expect(readAccessMismatches(db)).toEqual([])
    ensureShadowRebuild(db); check()
    expect(readAccessMismatches(db)).toEqual([])
    db.prepare("DELETE FROM role_instance_levels WHERE credential_id = 'prod'").run(); check()
    expect(readAccessMismatches(db)).toMatchObject([{ userId: 'maya', tool: 'gitea-axi', targetId: 'prod', oldAnswer: 'allowed' }])
  })

  test('the role-write-grant tools match the adapters', async () => {
    const adapters: Adapter<unknown>[] = await accessMigrationAdapters()
    expect([...roleWriteGrantTools].sort()).toEqual(adapters.filter(a => a.requiresRoleWriteGrant).map(a => a.name).sort())
  })

  test('an admin-only role carries what every enabled or disabled member has, archived members do not count, and members with more get a generated role', () => {
    for (const id of ['maya', 'lee', 'kim']) o.person(id)
    o.person('dis', { disabled: true }); o.person('arc', { archived: true })
    o.role('ops'); o.roleTool('ops', 'ssh-axi'); o.host('h1'); o.host('h2')
    for (const id of ['maya', 'lee', 'kim', 'dis', 'arc']) o.hold(id, 'ops')
    for (const id of ['maya', 'lee', 'kim', 'dis']) o.sshGrant(id, 'h1', id !== 'lee')
    o.sshGrant('kim', 'h2')
    ensureShadowRebuild(db)
    expect(role('ops').sshHosts).toEqual({ h1: { sudo: false } })
    expect(personRole('lee')).toEqual({ roleId: 'ops', ruleId: null })
    expect(role(generatedRoleOf('maya')).sshHosts).toEqual({ h1: { sudo: true } })
    expect(role(generatedRoleOf('dis')).sshHosts).toEqual({ h1: { sudo: true } })
    expect(personRole('dis')).toEqual(personRole('maya'))
    expect(role(generatedRoleOf('kim')).sshHosts).toEqual({ h1: { sudo: true }, h2: { sudo: false } })
    expect(role(generatedRoleOf('arc')).sshHosts).toEqual({})

    o.sshGrant('lee', 'h2'); db.prepare("UPDATE ssh_grants SET shell = 0, sudo = 0 WHERE user_id = 'dis'").run()
    ensureShadowRebuild(db)
    expect(role('ops').sshHosts).toEqual({})
  })

  test('SSH hosts are carried only by a role that has the SSH tool, so a grant held without the tool gives nothing', () => {
    o.person('nora'); o.role('readers'); o.instance('g1', 'gitea-axi'); o.roleTool('readers', 'gitea-axi'); o.hold('nora', 'readers'); o.host('h1'); o.sshGrant('nora', 'h1', true)
    ensureShadowRebuild(db)
    expect(personRole('nora')).toEqual({ roleId: 'readers', ruleId: null })
    expect(role('readers').sshHosts).toEqual({})
  })

  test('a role with an SSO rule and only hand-set members carries nothing per person, and those members keep theirs through a generated role', () => {
    o.person('maya'); o.person('lee'); o.role('responders'); o.rule('r1', 'responders')
    o.instance('s1', 'shodan-axi'); o.roleTool('responders', 'shodan-axi'); o.roleTool('responders', 'ssh-axi'); o.host('h1')
    for (const id of ['maya', 'lee']) { o.hold(id, 'responders'); o.sshGrant(id, 'h1', true) }
    o.shodanGrants({ scans: { maya: ['OP-009'], lee: ['OP-009'] } })
    ensureShadowRebuild(db)
    expect(role('responders')).toEqual({ tools: { 'shodan-axi': { laterLevel: 'read', rawApi: false, instances: { s1: 'read' } } }, sshHosts: {} })
    const generated = generatedRoleOf('maya')
    expect(personRole('lee')).toEqual({ roleId: generated, ruleId: null })
    expect(role(generated)).toEqual({ tools: { 'shodan-axi': { laterLevel: 'read', rawApi: false, instances: { s1: 'write' } } }, sshHosts: { h1: { sudo: true } } })
  })

  test.each(['pending', 'expired'] as const)('a %s invitation makes its roles carry nothing per person', state => {
    o.person('maya'); o.role('ops'); o.roleTool('ops', 'ssh-axi'); o.host('h1'); o.hold('maya', 'ops'); o.sshGrant('maya', 'h1')
    o.invitation('inv', ['ops'], state)
    ensureShadowRebuild(db)
    expect(role('ops').sshHosts).toEqual({})
    expect(role(generatedRoleOf('maya')).sshHosts).toEqual({ h1: { sudo: false } })
  })

  test.each(['claimed', 'revoked'] as const)('a %s invitation does not make its roles open to arrivals', state => {
    o.person('maya'); o.role('ops'); o.roleTool('ops', 'ssh-axi'); o.host('h1'); o.hold('maya', 'ops'); o.sshGrant('maya', 'h1')
    o.invitation('inv', ['ops'], state)
    ensureShadowRebuild(db)
    expect(role('ops').sshHosts).toEqual({ h1: { sudo: false } })
    expect(personRole('maya')).toEqual({ roleId: 'ops', ruleId: null })
  })
})

describe('people with several roles', () => {
  test('get one generated role per identical content, marked Needs review, with Raw API only where every part that reached the tool had it', () => {
    for (const id of ['maya', 'lee', 'kim']) o.person(id)
    o.role('a'); o.role('b'); o.instance('g1', 'gitea-axi'); o.instance('g2', 'gitea-axi'); o.instance('m1', 'mg-axi')
    o.roleTool('a', 'gitea-axi', { rawApi: true }); o.roleTool('a', 'mg-axi', { rawApi: true }); o.roleTool('b', 'gitea-axi', { instances: ['g2'] })
    for (const id of ['maya', 'lee']) { o.hold(id, 'a'); o.hold(id, 'b') }
    o.hold('kim', 'a')
    ensureShadowRebuild(db)
    const generated = generatedRoleOf('maya')
    expect(personRole('lee')).toEqual({ roleId: generated, ruleId: null })
    expect(personRole('kim')).toEqual({ roleId: 'a', ruleId: null })
    expect(role(generated)).toEqual({ tools: {
      'gitea-axi': { laterLevel: 'read', rawApi: false, instances: { g1: 'read', g2: 'read' } },
      'mg-axi': { laterLevel: 'read', rawApi: true, instances: { m1: 'read' } },
    }, sshHosts: {} })
    expect(roleRow(generated)).toMatchObject({ needsReview: 1, name: expect.stringContaining('a + b') })
    expect(sources(generated)).toEqual(['a', 'b'])
  })

  test('"added later" is Read only when any part had All instances', () => {
    o.person('maya'); o.role('a'); o.role('b'); o.instance('g1', 'gitea-axi')
    o.roleTool('a', 'gitea-axi', { instances: ['g1'] }); o.roleTool('b', 'gitea-axi'); o.hold('maya', 'a'); o.hold('maya', 'b')
    ensureShadowRebuild(db)
    expect(role(generatedRoleOf('maya')).tools['gitea-axi']?.laterLevel).toBe('read')
    expect(role('a').tools['gitea-axi']?.laterLevel).toBe('none')
  })

  test('an archived person keeps at most one role by the same rules and cannot gain one', () => {
    o.person('arc', { archived: true }); o.person('none', { archived: true }); o.role('a'); o.role('b'); o.instance('g1', 'gitea-axi')
    o.roleTool('a', 'gitea-axi'); o.roleTool('b', 'gitea-axi'); o.hold('arc', 'a'); o.hold('arc', 'b')
    ensureShadowRebuild(db)
    expect(sources(generatedRoleOf('arc'))).toEqual(['a', 'b'])
    expect(personRole('none')).toBeNull()
  })
})

describe('SSO people and rule order', () => {
  test('get the first of their rule-given roles in the starting order, never a generated role, and the order is the one in which fewest people lose something', () => {
    o.person('ravi', { sso: true }); o.person('sam', { sso: true }); o.person('una', { sso: true })
    o.role('small'); o.role('big'); o.role('direct'); o.instance('g1', 'gitea-axi'); o.instance('g2', 'gitea-axi')
    o.roleTool('small', 'gitea-axi', { instances: ['g1'] }); o.roleTool('big', 'gitea-axi'); o.roleTool('direct', 'gitea-axi')
    o.rule('r-small', 'small'); o.rule('r-big', 'big')
    o.hold('ravi', 'small', 'r-small'); o.hold('ravi', 'big', 'r-big'); o.hold('ravi', 'direct')
    o.hold('sam', 'small', 'r-small')
    o.hold('una', 'direct')
    ensureShadowRebuild(db)
    expect(db.prepare('SELECT id, position FROM role_rules ORDER BY position').all()).toEqual([{ id: 'r-big', position: 1 }, { id: 'r-small', position: 2 }])
    expect(personRole('ravi')).toEqual({ roleId: 'big', ruleId: 'r-big' })
    expect(personRole('sam')).toEqual({ roleId: 'small', ruleId: 'r-small' })
    expect(personRole('una')).toEqual({ roleId: 'direct', ruleId: null })
  })

  test('ties keep insertion order, and duplicate rules for one role do nothing', () => {
    o.person('ravi', { sso: true }); o.role('x'); o.role('y'); o.instance('g1', 'gitea-axi'); o.roleTool('x', 'gitea-axi'); o.roleTool('y', 'gitea-axi')
    o.rule('r2', 'y', 'second'); o.rule('r1', 'x', 'first'); o.rule('r1-duplicate', 'y', 'first')
    o.hold('ravi', 'y', 'r2'); o.hold('ravi', 'x', 'r1'); o.hold('ravi', 'y', 'r1-duplicate')
    ensureShadowRebuild(db)
    expect(db.prepare('SELECT id FROM role_rules ORDER BY position').all()).toEqual([{ id: 'r2' }, { id: 'r1' }, { id: 'r1-duplicate' }])
    expect(personRole('ravi')).toEqual({ roleId: 'y', ruleId: 'r2' })
  })

  test('the exact order minimizes the people who lose something, ties by insertion order', () => {
    // Rules 0, 1, 2. A holds 0 and 1 and keeps everything only under 1, B holds 1 and 2 (only under 2), C holds 0 and 2 (only under 0).
    // Worked by hand over all six orders: 0 2 1, 1 0 2 and 2 1 0 lose one person, the other three lose two. The first by insertion order is 0 2 1.
    expect(startingRuleOrder(3, [{ held: 0b011n, good: 0b010n }, { held: 0b110n, good: 0b100n }, { held: 0b101n, good: 0b001n }])).toEqual([0, 2, 1])
    expect(startingRuleOrder(2, [{ held: 0b11n, good: 0b10n }, { held: 0b11n, good: 0b10n }, { held: 0b01n, good: 0b00n }])).toEqual([1, 0])
    expect(startingRuleOrder(3, [])).toEqual([0, 1, 2])
  })

  test('a provider with more than 32 rules is ordered without the rule sets wrapping', () => {
    o.person('ravi', { sso: true }); o.role('small'); o.role('big'); o.instance('g1', 'gitea-axi'); o.instance('g2', 'gitea-axi')
    o.roleTool('small', 'gitea-axi', { instances: ['g1'] }); o.roleTool('big', 'gitea-axi')
    for (let i = 0; i < 34; i++) o.rule(`r${i}`, i === 33 ? 'big' : 'small', `v${i}`)
    o.hold('ravi', 'small', 'r1'); o.hold('ravi', 'big', 'r33')
    ensureShadowRebuild(db)
    const position = (id: string) => (db.prepare('SELECT position FROM role_rules WHERE id = ?').get(id) as { position: number }).position
    expect(position('r33')).toBeLessThan(position('r1'))
    expect(personRole('ravi')).toEqual({ roleId: 'big', ruleId: 'r33' })
  })
})

describe('invitations', () => {
  test('a pending invitation with several roles points at a generated role built from those roles, whatever anyone holds, and closed invitations keep the names', () => {
    o.person('maya'); o.role('a'); o.role('b'); o.instance('g1', 'gitea-axi'); o.roleTool('a', 'gitea-axi', { rawApi: true }); o.roleTool('b', 'ssh-axi'); o.host('h1')
    o.hold('maya', 'a'); o.sshGrant('maya', 'h1')
    o.invitation('pending', ['a', 'b']); o.invitation('single', ['a']); o.invitation('none', []); o.invitation('claimed', ['a', 'b'], 'claimed'); o.invitation('revoked', ['b'], 'revoked')
    ensureShadowRebuild(db)
    const rows = Object.fromEntries((db.prepare('SELECT id, role_id, role_names FROM invitations').all() as { id: string; role_id: string | null; role_names: string | null }[]).map(r => [r.id, { roleId: r.role_id, roleNames: r.role_names && JSON.parse(r.role_names) }]))
    expect(rows.pending!.roleId).toMatch(/^generated-/)
    expect(role(rows.pending!.roleId!)).toEqual({ tools: { 'gitea-axi': { laterLevel: 'read', rawApi: true, instances: { g1: 'read' } } }, sshHosts: {} })
    expect(sources(rows.pending!.roleId!)).toEqual(['a', 'b'])
    expect(rows).toMatchObject({ single: { roleId: 'a', roleNames: null }, none: { roleId: null, roleNames: null }, claimed: { roleId: null, roleNames: ['a', 'b'] }, revoked: { roleId: null, roleNames: ['b'] } })
  })
})

describe('per-operation cards', () => {
  test('every Kubernetes session kind and Shodan operation held today stays off until an admin turns it on by name, and only the trial start writes the tool-wide lists', () => {
    o.person('maya'); o.kubernetesSessions({ maya: ['exec', 'logs'] }); o.shodanGrants({ streams: { maya: ['OP-046'] }, scans: { maya: ['OP-009'] } })
    const tools = () => db.prepare("SELECT name, native_settings, revision FROM tools WHERE name IN ('kubernetes-axi', 'shodan-axi') ORDER BY name").all() as { native_settings: string; revision: number }[]
    const lists = () => { const [k, s] = tools().map(t => JSON.parse(t.native_settings)); return [k.allowedSessionKinds, s.allowedOperations] }
    ensureShadowRebuild(db)
    const before = tools()
    setOperationDecision(db, 'kubernetes-axi', 'exec', 'on', 'admin', 1, 'exec'); setOperationDecision(db, 'kubernetes-axi', 'logs', 'off', 'admin', 1); setOperationDecision(db, 'shodan-axi', 'scans:OP-009', 'on', 'admin', 1, 'scans:OP-009')
    expect(ensureShadowRebuild(db)).toBe(true)
    expect(tools()).toEqual(before)
    expect(writeChosenOperationLists(db, 'admin', 5)).toEqual(['kubernetes-axi', 'shodan-axi'])
    expect(lists()).toEqual([['exec'], { scans: ['OP-009'] }])
    expect(tools().map(t => t.revision)).toEqual(before.map(t => t.revision + 1))
    expect(writeChosenOperationLists(db, 'admin', 6)).toEqual([])
    setOperationDecision(db, 'kubernetes-axi', 'exec', null, 'admin', 2)
    expect(writeChosenOperationLists(db, 'admin', 7)).toEqual(['kubernetes-axi'])
    expect(lists()).toEqual([undefined, { scans: ['OP-009'] }])
    expect(() => setOperationDecision(db, 'shodan-axi', 'writes:OP-009', 'on', 'admin', 1, 'writes:OP-009')).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  })

  test('a stored Shodan list with the same operations in another key order is unchanged and keeps its revision', () => {
    setOperationDecision(db, 'shodan-axi', 'streams:OP-046', 'on', 'admin', 1, 'streams:OP-046'); setOperationDecision(db, 'shodan-axi', 'scans:OP-009', 'on', 'admin', 1, 'scans:OP-009')
    for (const allowedOperations of [{ scans: ['OP-009'], streams: ['OP-046'] }, { streams: ['OP-046'], scans: ['OP-009'] }]) {
      db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'shodan-axi'").run(JSON.stringify({ allowedOperations }))
      const revision = () => (db.prepare("SELECT revision FROM tools WHERE name = 'shodan-axi'").get() as { revision: number }).revision, before = revision()
      expect(writeChosenOperationLists(db, 'admin', 5)).toEqual([])
      expect(revision()).toBe(before)
    }
  })

  test('writing the chosen Shodan lists keeps a stored "Show secrets" choice, which only its switch changes', () => {
    setOperationDecision(db, 'shodan-axi', 'scans:OP-009', 'on', 'admin', 1, 'scans:OP-009')
    db.prepare("UPDATE tools SET native_settings = '{\"showSecrets\":true}' WHERE name = 'shodan-axi'").run()
    expect(writeChosenOperationLists(db, 'admin', 5)).toEqual(['shodan-axi'])
    expect(JSON.parse((db.prepare("SELECT native_settings AS s FROM tools WHERE name = 'shodan-axi'").get() as { s: string }).s)).toEqual({ showSecrets: true, allowedOperations: { scans: ['OP-009'] } })
  })
})

describe('when the rebuild runs', () => {
  const seed = () => { o.person('maya'); o.person('lee'); o.role('a'); o.role('b'); o.instance('g1', 'gitea-axi'); o.roleTool('a', 'gitea-axi'); o.roleTool('b', 'gitea-axi'); o.hold('maya', 'a'); o.hold('maya', 'b'); o.invitation('inv', ['a', 'b']) }
  const newRecords = () => ['role_tool_access', 'role_instance_levels', 'role_ssh_hosts', 'generated_role_sources'].map(t => db.prepare(`SELECT * FROM ${t} ORDER BY 1, 2`).all()).concat([db.prepare('SELECT id, role_id, role_rule_id FROM users ORDER BY id').all(), db.prepare('SELECT id, name FROM roles ORDER BY id').all()])

  test('after every change to an old record, once, and a repeat writes nothing', () => {
    seed()
    expect(ensureShadowRebuild(db)).toBe(true)
    expect(ensureShadowRebuild(db)).toBe(false)
    const before = newRecords(), revision = sourceRevision()
    expect(forceShadowRebuild(db)).toBe(true)
    expect([newRecords(), sourceRevision()]).toEqual([before, revision])
    expect(db.prepare('SELECT COUNT(*) AS n FROM role_access_versions').get()).toEqual({ n: 0 })
    o.hold('lee', 'a')
    expect(personRole('lee')).toBeNull()
    expect(ensureShadowRebuild(db)).toBe(true)
    expect(personRole('lee')).toEqual({ roleId: 'a', ruleId: null })
  })

  test('the same old records give the same generated role ids in another store', () => {
    seed(); ensureShadowRebuild(db)
    const first = newRecords(), other = oldAccessStore()
    try { db = other; o = oldRecords(other); seed(); ensureShadowRebuild(other); expect(newRecords()).toEqual(first) } finally { other.close() }
  })

  test('a generated role nobody needs any more is removed', () => {
    seed(); ensureShadowRebuild(db)
    const generated = generatedRoleOf('maya')
    db.prepare("DELETE FROM user_roles WHERE user_id = 'maya' AND role_id = 'b'").run(); db.prepare("UPDATE invitations SET revoked_at = 1 WHERE id = 'inv'").run()
    ensureShadowRebuild(db)
    expect(db.prepare('SELECT 1 FROM roles WHERE id = ?').get(generated)).toBeUndefined()
    expect(personRole('maya')).toEqual({ roleId: 'a', ruleId: null })
  })

  test('never outside shadow, where old changes are not counted, and returning to shadow rebuilds', () => {
    seed(); ensureShadowRebuild(db)
    db.prepare("UPDATE access_settings SET access_model = 'trial'").run()
    const before = newRecords(), revision = sourceRevision()
    o.hold('lee', 'a')
    expect([ensureShadowRebuild(db), forceShadowRebuild(db), sourceRevision()]).toEqual([false, false, revision])
    expect(newRecords()).toEqual(before)
    db.prepare("UPDATE access_settings SET access_model = 'shadow'").run()
    expect(ensureShadowRebuild(db)).toBe(true)
    expect(personRole('lee')).toEqual({ roleId: 'a', ruleId: null })
  })

  test('in shadow, old readers do not see generated roles and old records cannot name one, so the rebuild can always remove it', () => {
    seed(); o.rule('r1', 'a'); ensureShadowRebuild(db)
    const generated = generatedRoleOf('maya'), legacy = () => db.prepare('SELECT id FROM legacy_roles ORDER BY id').all()
    expect(legacy()).toEqual([{ id: 'a' }, { id: 'b' }])
    for (const sql of [
      'INSERT INTO user_roles (user_id, role_id) VALUES (\'lee\', ?)', 'UPDATE user_roles SET role_id = ? WHERE user_id = \'maya\' AND role_id = \'a\'',
      'INSERT INTO role_tools (role_id, tool) VALUES (?, \'az-axi\')', 'UPDATE role_tools SET role_id = ? WHERE role_id = \'a\'',
      'INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES (\'r2\', \'idp\', \'groups\', \'x\', ?)', 'UPDATE role_rules SET role_id = ? WHERE id = \'r1\'',
      'INSERT INTO invitation_roles (invitation_id, role_id) VALUES (\'inv\', ?)', 'UPDATE invitation_roles SET role_id = ? WHERE role_id = \'a\'',
      'UPDATE roles SET name = \'renamed\' WHERE id = ?', 'DELETE FROM roles WHERE id = ?',
    ]) expect(() => db.prepare(sql).run(generated), sql).toThrow('GENERATED_ROLE')
    db.prepare("DELETE FROM user_roles WHERE user_id = 'maya' AND role_id = 'b'").run(); db.prepare("UPDATE invitations SET revoked_at = 1 WHERE id = 'inv'").run()
    ensureShadowRebuild(db)
    expect(db.prepare('SELECT 1 FROM roles WHERE id = ?').get(generated)).toBeUndefined()
  })

  test('the old routes can still delete and retarget roles and rules after a rebuild', () => {
    o.person('ravi', { sso: true }); o.role('a'); o.role('b'); o.rule('r1', 'a'); o.rule('r2', 'a', 'other'); o.hold('ravi', 'a', 'r1'); o.invitation('inv', ['b'])
    ensureShadowRebuild(db)
    expect(personRole('ravi')).toEqual({ roleId: 'a', ruleId: 'r1' })
    db.prepare("DELETE FROM user_roles WHERE origin = 'r1'").run(); db.prepare("DELETE FROM role_rules WHERE id = 'r1'").run()
    o.hold('ravi', 'a', 'r2'); ensureShadowRebuild(db)
    db.prepare("DELETE FROM user_roles WHERE origin = 'r2'").run(); db.prepare("UPDATE role_rules SET role_id = 'b' WHERE id = 'r2'").run()
    db.prepare("DELETE FROM role_rules WHERE id = 'r2'").run(); db.prepare("DELETE FROM role_tools WHERE role_id = 'a'").run(); db.prepare("DELETE FROM roles WHERE id = 'a'").run()
    expect(db.prepare("SELECT id FROM roles WHERE id IN ('a', 'b')").all()).toEqual([{ id: 'b' }])
  })
})

test('SSH "added later" is always No access: a new host reaches no role after the rebuild', () => {
  o.person('maya'); o.role('ops'); o.roleTool('ops', 'ssh-axi'); o.host('h1'); o.hold('maya', 'ops'); o.sshGrant('maya', 'h1', true)
  ensureShadowRebuild(db)
  o.host('h2'); ensureShadowRebuild(db)
  expect(db.prepare("SELECT role_id, host_id FROM role_ssh_hosts WHERE host_id = 'h2'").all()).toEqual([])
  expect(effectiveAccess(db, 'maya', 'ssh-axi', 'h2', {})).toMatchObject({ roleLevel: 'none', ordinary: { list: { allowed: false }, connect: { allowed: false } }, sudo: { connect: { allowed: false } } })
  expect(db.prepare("SELECT 1 FROM role_tool_access WHERE tool = 'ssh-axi'").all()).toEqual([])
})

test('a scheduled rebuild that fails is logged once for each distinct failure, and the comparison waits for the next ask', async () => {
  o.person('maya'); o.role('ops'); o.hold('maya', 'ops')
  db.exec('ALTER TABLE role_tools RENAME TO role_tools_gone')
  const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true)
  try {
    for (let i = 0; i < 2; i++) { scheduleShadowRebuild(db); await new Promise(resolve => setImmediate(resolve)) }
    const logged = stderr.mock.calls.map(([line]) => String(line)).filter(l => l.includes('"shadow-rebuild"')).map(l => JSON.parse(l) as { level: string; errorClass: string })
    expect(logged.map(l => [l.level, l.errorClass])).toEqual([['error', 'SqliteError']])
  } finally { stderr.mockRestore() }
  expect(db.prepare('SELECT source_revision = rebuilt_revision AS current FROM access_migration_state').get()).toEqual({ current: 0 })
})
