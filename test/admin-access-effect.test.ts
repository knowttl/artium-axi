import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { previewAccessChange, type AccessEffect } from '../src/server/admin/access-changes.js'
import { rawApiRoutesMeasure, settingsMeasure } from '../src/server/admin/limit-edits.js'
import { createServerAdapters } from '../src/server/adapters/all.js'
import { AzureTokenCache } from '../src/server/adapters/azure-token-cache.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { checkRawApiPolicy, toolWriteCatalogues } from '../src/server/policy/policy.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore, type MutableCredentialStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { replaceRoleAccess } from '../src/server/store/role-access.js'
import type { ToolName } from '../src/server/store/credential-store.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { ArtiumError } from '../src/shared/errors.js'
import { confirmationEffectHtml, nobodyAffectedText } from '../src/views/role-access-changes.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { seedToolUser } from './fixtures/tokens.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'

// Proposal section 6.3: a preview returns the people affected and a fingerprint, and the save is refused if the effect differs.
// Each case here changes which calls are allowed, or what an account can do, while every role level stays the same.
// The expected routes, operations and people are the ones the test puts in the edit and in the roles.

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
const admin = 'synthetic-development-user', password = 'CANARY-local-password'
const falconValue = { clientId: 'synthetic-client', clientSecret: 'CANARY-secret', region: 'us-2' }
type Method = 'POST' | 'PUT' | 'PATCH'
let directory: string, db: Database.Database, store: MutableCredentialStore, app: ReturnType<typeof createAppShell>['app'], reset: () => void, headers: Record<string, string>, adapters: Adapter<unknown>[]

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-effect-'))
  db = openStore(join(directory, 'artium.db'), key); restrictEveryTool(db)
  await seedToolUser(db, { withRole: false })
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; UPDATE tools SET enabled = 1 WHERE name IN ('falcon-axi', 'gh-axi', 'unifi-axi', 'mg-axi')`)
  store = createCredentialStore(db, key); const sshHosts = new SshHosts(db, key)
  adapters = await createServerAdapters({ db, store, sshHosts, source: { getCredential: async () => { throw new ArtiumError('INTERNAL_ERROR', 'A preview never reads a secret.') } }, environment: {}, azureTokens: new AzureTokenCache(),
    toolLog: (tool, file = 'writes.log') => join(directory, tool, file), vectraWriteLog: join(directory, 'vectra.log'), kubernetesRequests: join(directory, 'kubernetes') })
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters, credentialStore: store, sshHosts, resolver: new SharedIdentityResolver(store, db), environment: {} }).app
  await app.ready()
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } }), authorization = `Bearer ${login.json().accessToken as string}`
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
  headers = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  reset = createStoreSnapshot(db)
})
beforeEach(() => { reset() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const send = (method: Method, url: string, payload: unknown, extra: Record<string, string> = {}) => app.inject({ method, url, headers: { ...headers, ...extra }, payload: payload as Record<string, unknown> })
async function preview(method: Method, url: string, payload: unknown): Promise<AccessEffect> {
  const r = await send('POST', `${url}/preview/${method.toLowerCase()}`, payload); expect(r.statusCode, r.body).toBe(200); return r.json()
}
const outcome = (r: { statusCode: number, json: () => { error?: { code: string } } }) => r.json().error?.code ?? r.statusCode
const person = (id: string, roleId: string | null = null, columns: Record<string, number> = {}) => {
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, role_id, must_change) VALUES (?, ?, ?, 'CANARY-hash', ?, 0)").run(id, `${id}.user`, id, roleId)
  for (const [column, value] of Object.entries(columns)) db.prepare(`UPDATE users SET ${column} = ? WHERE id = ?`).run(value, id)
}
const named = (id: string) => ({ id, username: `${id}.user`, displayName: id })
const revision = (table: 'users' | 'tools', key: string) => (db.prepare(`SELECT revision FROM ${table} WHERE ${table === 'tools' ? 'name' : 'id'} = ?`).get(key) as { revision: number }).revision
const words = (effect: AccessEffect) => confirmationEffectHtml(effect, { 'falcon-axi': 'CrowdStrike Falcon' }).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')

type Tool = 'falcon-axi' | 'gh-axi' | 'unifi-axi' | 'mg-axi'
function instance(tool: Tool, name = 'lab', value: Record<string, unknown> = falconValue): string {
  const { id } = store.createInstance(tool, { name, description: '' }, value, admin, 0)
  db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(id); return id
}
function role(id: string, name: string, tool: Tool, credentialId: string, level: 'read' | 'write', rawApi: boolean) {
  db.prepare('INSERT INTO roles (id, name) VALUES (?, ?)').run(id, name)
  replaceRoleAccess(db, id, { tools: { [tool]: { laterLevel: 'none', rawApi, instances: { [credentialId]: level } } }, sshHosts: {} }, null, 0)
}

describe('Raw API routes', () => {
  const routesUrl = '/v1/admin/tools/falcon-axi/raw-api/routes', devices = 'devices/queries/devices/v1', alerts = 'alerts/queries/alerts/v2'
  const routes = (get: string[], write: string[] = []) => ({ get, write, expectedRevision: revision('tools', 'falcon-axi') })
  const stored = (mode: string, get: string[], write: string[] = []) => db.prepare("UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = 'falcon-axi'").run(mode, JSON.stringify({ get, write }))
  const quiet = { depends: [], settingChanges: [], notes: {} }, unmatchedGet = 'any GET call with no path Artium can match', everyWrite = ['POST **', 'PATCH **', 'PUT **', 'DELETE **']
  beforeEach(() => {
    const lab = instance('falcon-axi')
    role('readers', 'Readers', 'falcon-axi', lab, 'read', true); role('writers', 'Writers', 'falcon-axi', lab, 'write', true); role('named', 'Named only', 'falcon-axi', lab, 'write', false)
    person('ana', 'readers'); person('ben', 'named'); person('wes', 'writers'); person('off', 'readers', { disabled: 1 })
  })

  test('a GET route added to a nonempty list names the route and the people who can call it, and nobody without the role\'s raw API checkbox', async () => {
    stored('read', [devices])
    const effect = await preview('PUT', routesUrl, routes([devices, alerts]))
    expect(effect.operations).toEqual([{ tool: 'falcon-axi', rawApi: true, opened: [`GET ${alerts}`], closed: [], ...quiet, holders: [{ level: 'read', roles: ['Readers', 'Writers'], count: 2, people: [named('ana'), named('wes')] }] }])
    expect(effect.peopleAffected).toBe(2)
    const shown = words(effect)
    expect(shown).toContain('Raw API routes on CrowdStrike Falcon'); expect(shown).toContain(`1 route opens GET ${alerts}`)
    expect(shown).toContain('ana ana.user'); expect(shown).not.toContain('ben.user'); expect(shown).not.toContain(nobodyAffectedText)
  })

  test('the save of a GET route is refused once another reader joins, and once one reader replaces another', async () => {
    stored('read', [devices])
    const body = routes([devices, alerts]), save = async (fingerprint: string) => outcome(await send('PUT', routesUrl, { ...body, accessFingerprint: fingerprint }))
    const first = await preview('PUT', routesUrl, body)
    person('cam', 'readers'); expect(await save(first.fingerprint)).toBe('ACCESS_PREVIEW_STALE')
    const second = await preview('PUT', routesUrl, body)
    db.exec("UPDATE users SET role_id = NULL WHERE id = 'cam'"); person('dee', 'readers')
    expect((await preview('PUT', routesUrl, body)).operations[0]!.holders[0]!.count).toBe(second.operations[0]!.holders[0]!.count)
    expect(await save(second.fingerprint)).toBe('ACCESS_PREVIEW_STALE')
    expect(await save((await preview('PUT', routesUrl, body)).fingerprint)).toBe(200)
  })

  test('a write route removed from the list is named with the people whose role gives raw API changes on an unlocked instance', async () => {
    const kept = 'POST devices/entities/devices-actions/v2', removed = 'DELETE alerts/entities/alerts/v1'
    stored('read-writes', [devices], [kept, removed])
    expect((await preview('PUT', routesUrl, routes([devices], [kept]))).operations).toEqual([{ tool: 'falcon-axi', rawApi: true, opened: [], closed: [removed], ...quiet, holders: [{ level: 'write', roles: ['Writers'], count: 1, people: [named('wes')] }] }])
    db.exec('UPDATE credentials SET read_only = 1')
    expect((await preview('PUT', routesUrl, routes([devices], [kept]))).operations[0]!.holders).toEqual([{ level: 'write', roles: [], count: 0, people: [] }])
  })

  test('the first route on an empty list closes every other route, and clearing the list opens them again', async () => {
    stored('read', [])
    expect((await preview('PUT', routesUrl, routes([devices]))).operations).toMatchObject([{ opened: [], closed: ['any other GET route', unmatchedGet] }])
    stored('read', [devices])
    expect((await preview('PUT', routesUrl, routes([]))).operations).toMatchObject([{ opened: ['any other GET route', unmatchedGet], closed: [] }])
  })

  test.each([
    ['GET', 'read', [], [], ['**'], [], unmatchedGet, ['raw', 'get', '--path', '/devices/a:b']],
    ['write', 'read-writes', [devices], [], [devices], everyWrite, 'any write call with no path Artium can match', ['raw', 'write', '--method', 'POST', '--path', '/devices/a:b']],
  ] as const)('an empty %s list and one naming every route differ only in the calls whose path the run cannot match, in both directions', async (_name, mode, get, write, everyGet, everyWrites, unmatched, call) => {
    const runs = () => { try { checkRawApiPolicy(db, 'wes', adapters.find(a => a.name === 'falcon-axi')!, call); return 'allowed' } catch (e) { return (e as ArtiumError).code } }
    stored(mode, [...get], [...write]); expect(runs()).toBe('allowed')
    expect((await preview('PUT', routesUrl, routes([...everyGet], [...everyWrites]))).operations).toMatchObject([{ opened: [], closed: [unmatched] }])
    stored(mode, [...everyGet], [...everyWrites]); expect(runs()).toBe('RAW_API_DENIED')
    expect((await preview('PUT', routesUrl, routes([...get], [...write]))).operations).toMatchObject([{ opened: [unmatched], closed: [] }])
  })

  test('naming three of the four methods still closes every other write route', async () => {
    stored('read-writes', [devices], everyWrite)
    expect((await preview('PUT', routesUrl, routes([devices], everyWrite.slice(0, 3)))).operations).toMatchObject([{ opened: [], closed: ['DELETE **', 'any other write route'] }])
  })

  test('where an empty write list means no raw write, clearing the four method patterns closes them and opens no unmatched call', () => {
    const { openPassthroughs: _open, ...closed } = adapters.find(a => a.name === 'falcon-axi')!
    const run = (path: string) => { try { checkRawApiPolicy(db, 'wes', closed, ['raw', 'write', '--method', 'POST', '--path', path]); return 'allowed' } catch (e) { return (e as ArtiumError).code } }
    const clear = () => { stored('read-writes', [devices]); return [run('/devices/a'), run('/devices/a:b')] }
    stored('read-writes', [devices], everyWrite); expect([run('/devices/a'), run('/devices/a:b')]).toEqual(['allowed', 'RAW_API_DENIED'])
    let after: string[] = []
    const { operations } = previewAccessChange(db, { kind: 'raw-api-routes', people: 'nobody', tools: ['falcon-axi'], operations: rawApiRoutesMeasure(() => closed) }, {}, () => { after = clear() })
    expect(after).toEqual(['RAW_API_DENIED', 'RAW_API_DENIED'])
    expect(operations).toMatchObject([{ opened: [], closed: ['DELETE **', 'PATCH **', 'POST **', 'PUT **', 'any other write route'] }])
  })

  test('the same edit in another order has the same fingerprint', async () => {
    stored('read', [devices]); const other = 'hosts/queries/hosts/v1'
    const first = await preview('PUT', routesUrl, routes([devices, alerts, other])), second = await preview('PUT', routesUrl, routes([other, alerts, devices]))
    expect(second).toEqual(first); expect(first.operations[0]!.opened).toEqual([`GET ${alerts}`, `GET ${other}`])
  })

  test('a tool that is not installed cannot be asked, and says so only when the routes change', () => {
    const change = (next: string[]) => { stored('read', [devices]); return previewAccessChange(db, { kind: 'raw-api-routes', people: 'nobody', tools: ['falcon-axi'], operations: rawApiRoutesMeasure(() => undefined) }, {}, () => stored('read', next)) }
    const effect = change([devices, alerts])
    expect(effect.operations).toMatchObject([{ opened: [], closed: [], unavailable: expect.stringContaining('not installed'), rawApi: true }]); expect(words(effect)).toContain('Raw API routes on CrowdStrike Falcon')
    expect(change([devices]).operations).toEqual([])
  })

  test.each([
    ['every GET route written as one pattern or as two', 'read', ['**'], [], ['*', '*/**'], []],
    ['every write route written as one pattern a method or as two', 'read-writes', [devices], everyWrite, [devices], [...everyWrite.slice(1), 'POST *', 'POST */**']],
    ['a route a listed pattern already covers', 'read', ['devices/**'], [], ['devices/**', devices], []],
    ['two patterns that together say the same as the one they replace', 'read', ['devices/**'], [], ['devices', 'devices/*/**'], []],
    ['the same routes in another order', 'read', [devices, alerts], [], [alerts, devices], []],
    ['a GET route while raw API is off', 'off', [devices], [], [devices, alerts], []],
    ['a write route while raw API allows reads only', 'read', [devices], ['POST a/b'], [devices], ['POST a/b', 'POST a/c']],
  ] as const)('%s changes nothing for anyone and says so', async (_name, mode, get, write, nextGet, nextWrite) => {
    stored(mode, [...get], [...write])
    const effect = await preview('PUT', routesUrl, routes([...nextGet], [...nextWrite]))
    expect([effect.peopleAffected, effect.operations]).toEqual([0, []]); expect(words(effect)).toContain(nobodyAffectedText)
  })
})

describe('named settings', () => {
  const settings = (tool: ToolName, native: unknown) => db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(native), tool)
  const writes = (...operations: string[]) => ({ writes: { allowWrites: true, operations } })
  const writeAccess = (tool: Tool, operations: string[]) => ['PATCH', `/v1/admin/tools/${tool}/write-access`, { enabled: true, operations, expectedRevision: revision('tools', tool) }] as const
  const holders = [{ level: 'write', roles: ['Responders'], count: 1, people: [named('ana')] }]
  const responders = (tool: Tool, value?: Record<string, unknown>) => { role('responders', 'Responders', tool, instance(tool, 'default', value), 'write', false); person('ana', 'responders') }

  test.each([
    ['the write access form', () => writeAccess('falcon-axi', ['search start'])],
    ['the tool settings', () => ['PATCH', '/v1/admin/tools/falcon-axi', { nativeSettings: writes('search start'), expectedRevision: revision('tools', 'falcon-axi') }] as const],
    ['the tool-level credential', () => ['PUT', '/v1/admin/tools/falcon-axi/credential', { value: { ...falconValue, ...writes('search start') }, expectedRevision: 1, expectedToolRevision: revision('tools', 'falcon-axi') }] as const],
  ])('an allow-list edit through %s that leaves one allowed write names the operations it opens and closes, and goes stale when a holder is replaced', async (_name, request) => {
    responders('falcon-axi'); settings('falcon-axi', writes('host usb', 'search stop'))
    const [method, url, body] = request(), effect = await preview(method, url, body)
    expect(effect.operations).toEqual([{ tool: 'falcon-axi', opened: ['search start'], closed: expect.arrayContaining(['host usb', 'search stop']), depends: [], settingChanges: [], notes: {}, holders }])
    expect(effect.operations[0]!.closed).toHaveLength(2); expect(effect.peopleAffected).toBe(1)
    expect(outcome(await send(method, url, body))).toBe('ACCESS_PREVIEW_REQUIRED')
    db.exec("UPDATE users SET role_id = NULL WHERE id = 'ana'"); person('bea', 'responders')
    expect(outcome(await send(method, url, { ...body, accessFingerprint: effect.fingerprint }))).toBe('ACCESS_PREVIEW_STALE')
  })

  test('a GitHub operation is named even though its command also needs the request\'s arguments, and the other commands are left out', async () => {
    responders('gh-axi', { auth: 'pat', token: 'CANARY-token', origin: 'https://github.example' }); settings('gh-axi', writes('issue create', 'issue comment'))
    expect((await preview(...writeAccess('gh-axi', ['issue create', 'pr create']))).operations).toEqual([{ tool: 'gh-axi', opened: ['pr create'], closed: ['issue comment'], depends: [], settingChanges: [], notes: {}, holders }])
  })

  test('an operation that no command name shows on its own is named by its code', async () => {
    responders('unifi-axi', { origin: 'https://unifi.example', apiKey: 'CANARY-key', siteId: 'default' }); settings('unifi-axi', writes('createNetwork:GATEWAY', 'adoptDevice'))
    expect((await preview(...writeAccess('unifi-axi', ['createNetwork:SWITCH', 'adoptDevice']))).operations).toMatchObject([{ opened: ['createNetwork:SWITCH'], closed: ['createNetwork:GATEWAY'], depends: [] }])
  })

  test('the Falcon RTR commands are named when one replaces another, unless rtr run itself is refused', async () => {
    responders('falcon-axi')
    const rtr = (...commands: string[]) => ({ rtr: { enabled: true, commands } }), swap = (operation: string) => preview('PATCH', '/v1/admin/tools/falcon-axi', { nativeSettings: { ...writes(operation), ...rtr('ls') }, expectedRevision: revision('tools', 'falcon-axi') })
    settings('falcon-axi', { ...writes('rtr run'), ...rtr('cat') })
    const [changed] = (await swap('rtr run')).operations
    expect(changed).toMatchObject({ opened: [], closed: [], settingChanges: ['rtr run'], holders }); expect(changed!.notes['rtr run']).toMatch(/cat before.* ls after/)
    settings('falcon-axi', { ...writes('host usb'), ...rtr('cat') })
    expect((await swap('host usb')).operations).toEqual([])
  })

  // Straight through the shared measurement, for tools and settings whose forms need no case of their own.
  const stored = (tool: ToolName) => JSON.parse((db.prepare('SELECT native_settings AS s FROM tools WHERE name = ?').get(tool) as { s: string }).s) as Record<string, unknown>
  const edited = (tool: ToolName, before: unknown, after: unknown) => {
    settings(tool, before); return previewAccessChange(db, { kind: 'tool-settings', people: 'nobody', tools: [tool], operations: settingsMeasure(t => adapters.find(a => a.name === t), stored) }, {}, () => settings(tool, after)).operations
  }

  // The property the finding asks for: whichever allowed write an edit removes or adds back, while others stay allowed, the effect names exactly one side of it.
  test.each(Object.keys(toolWriteCatalogues) as (keyof typeof toolWriteCatalogues)[])('every %s operation taken off or put back on a nonempty allow-list is reported on the right side', tool => {
    const all = toolWriteCatalogues[tool]!.filter(o => !(tool === 'tenable-axi' && o === 'raw-write')), key = tool === 'proxmox-axi' || tool === 'technitium-axi' ? 'hostWrites' : 'writes'
    const only = (operations: readonly string[]) => ({ [key]: { allowWrites: true, operations } })
    for (let i = 0; i < all.length; i += Math.ceil(all.length / 6)) {
      const without = all.filter((_, n) => n !== i), [removed] = edited(tool, only(all), only(without)), [added] = edited(tool, only(without), only(all))
      expect([removed?.opened, removed?.depends, added?.closed, added?.depends], all[i]).toEqual([[], [], [], []])
      expect(removed!.closed.length, all[i]).toBeGreaterThan(0); expect(added!.opened, all[i]).toEqual(removed!.closed)
    }
  })

  test.each<[string, ToolName, unknown, unknown, object]>([
    ['a Check Point event action replaced by another', 'checkpoint-axi', writes('event.action.alpha'), writes('event.action.beta'), { opened: ['event.action.beta'], closed: ['event.action.alpha'] }],
    ['the BeyondTrust delete switch, which its own tool reads', 'beyondtrust-axi', { writes: { ...writes('computer.delete', 'admin-request.create').writes, allowDeletes: false } }, { writes: { ...writes('computer.delete', 'admin-request.create').writes, allowDeletes: true } }, { opened: [], closed: [], notes: { 'computer delete': 'Needs Allow deletes: off before, on after.' } }],
    ['the Kubernetes token switch', 'kubernetes-axi', { allowWrites: true }, { allowWrites: true, acquireCredential: true }, { opened: ['create token'], closed: [] }],
  ])('%s is named', (_name, tool, before, after, expected) => { expect(edited(tool, before, after)).toMatchObject([expected]) })

  // A second switch opens nothing while the write switch or an empty allow-list refuses every change.
  const off = { allowWrites: false, operations: [] }
  test.each<[string, ToolName, object, object]>([
    ['Kubernetes token', 'kubernetes-axi', { allowWrites: false }, { acquireCredential: true }],
    ['Kubernetes bulk delete', 'kubernetes-axi', { allowWrites: false }, { collectionDelete: true }],
    ['AWX delete', 'awx-axi', { allowWrites: false }, { allowDeletes: true }],
    ['AWX security administration', 'awx-axi', { allowWrites: false }, { allowSecurityAdministration: true }],
    ['BeyondTrust delete', 'beyondtrust-axi', { writes: off }, { writes: { ...off, allowDeletes: true } }],
    ['Falcon RTR', 'falcon-axi', { writes: { allowWrites: false, operations: ['rtr run'] } }, { rtr: { enabled: true, commands: ['ls'] } }],
    ['Proxmox tool-enforced list', 'proxmox-axi', { hostWrites: off }, { writes: { operations: toolWriteCatalogues['proxmox-axi']!.slice(0, 3) } }],
    ['Technitium tool-enforced list', 'technitium-axi', { hostWrites: off }, { writes: { allowWrites: true, operations: toolWriteCatalogues['technitium-axi']!.slice(0, 3) } }],
    ['Azure subscription', 'az-axi', { allowWrites: false }, { subscriptions: ['lab'] }],
    ['Check Point event action', 'checkpoint-axi', { writes: { allowWrites: false, operations: ['event.action.alpha'] } }, { writes: { allowWrites: false, operations: ['event.action.beta'] } }],
  ])('the %s setting opens and closes nothing while changes are off', (_name, tool, master, second) => {
    expect(edited(tool, master, { ...master, ...second })).toEqual([]); expect(edited(tool, { ...master, ...second }, master)).toEqual([])
  })

  test('a Microsoft Graph pack opens no change while changes are off', () => {
    const effects = edited('mg-axi', { writes: { allowWrites: false, operations: ['mail.rule.create'] }, enabledPacks: ['entra'] }, { writes: { allowWrites: false, operations: ['mail.rule.create'] }, enabledPacks: ['entra', 'mail'] })
    expect(effects.flatMap(e => e.holders.map(h => h.level))).not.toContain('write')
  })

  const awxDeletes = ['template delete', 'workflow node-delete', 'workflow delete', 'credential delete', 'project delete', 'inventory host-bulk-create', 'inventory host-bulk-delete', 'inventory group-delete', 'inventory source-delete', 'inventory delete', 'inventory host-delete', 'schedule delete', 'execution-environment delete', 'notification-template delete']
  const awxSecurity = ['organization create', 'organization edit', 'organization delete', 'organization user-add', 'organization user-remove', 'organization admin-add', 'organization admin-remove', 'organization team-add', 'organization team-remove', 'user token-create', 'user token-revoke', 'user create', 'user edit', 'user delete', 'team user-add', 'team user-remove', 'team create', 'team edit', 'team delete', 'role grant', 'role revoke']
  const awxLocal = ['auth login', 'auth logout', 'setup', 'config path', 'profile list', 'update']
  const changesOn = { allowWrites: true }, deletesOn = { ...changesOn, allowDeletes: true }, securityOn = { ...deletesOn, allowSecurityAdministration: true }
  const sorted = (list: readonly string[]) => [...list].sort()

  test.each([
    ['deletes, which leaves out the deletes that also need security administration', changesOn, deletesOn, awxDeletes],
    ['security administration', deletesOn, securityOn, awxSecurity],
    ['security administration while deletes are off, which leaves out its deletes', changesOn, { ...changesOn, allowSecurityAdministration: true }, awxSecurity.filter(c => !['organization delete', 'user delete', 'team delete'].includes(c))],
  ])('with AWX changes on, turning on %s opens exactly the commands it unlocks', (_name, before, after, opened) => {
    const [on] = edited('awx-axi', before, after), [off] = edited('awx-axi', after, before)
    expect(on).toMatchObject({ closed: [], depends: [] }); expect(sorted(on!.opened)).toEqual(sorted(opened))
    expect(off).toMatchObject({ opened: [], depends: [] }); expect(sorted(off!.closed)).toEqual(sorted(opened))
  })

  test('turning AWX changes and deletes on in one save opens both kinds, and nothing that needs security administration or that Artium never runs', () => {
    const [both] = edited('awx-axi', {}, deletesOn)
    expect(both).toMatchObject({ closed: [], depends: [] }); expect(both!.opened).toEqual(expect.arrayContaining(['job launch', 'inventory delete']))
    for (const c of [...awxSecurity, ...awxLocal]) expect(both!.opened, c).not.toContain(c)
  })

  test('with Restrict commands off, the AWX security switch still opens the protected commands that keep their stored settings', () => {
    db.exec("UPDATE tools SET restrict_commands = 0 WHERE name = 'awx-axi'")
    const [effect] = edited('awx-axi', deletesOn, securityOn)
    expect(effect).toMatchObject({ closed: [], depends: [] }); expect(sorted(effect!.opened)).toEqual(['user create', 'user edit', 'user token-create'])
  })

  test('turning changes on leaves out the commands whose own switch is still off', () => {
    const [awx] = edited('awx-axi', { allowWrites: false }, changesOn), [kubernetes] = edited('kubernetes-axi', { allowWrites: false }, changesOn)
    expect(awx!.opened).toContain('job launch'); for (const c of [...awxDeletes, ...awxSecurity]) expect(awx!.opened, c).not.toContain(c)
    expect(kubernetes!.opened).toContain('apply'); expect(kubernetes!.opened).not.toContain('create token')
  })

  test('turning Kubernetes changes and the token switch on in one save opens both, and bulk delete is reported once changes are on', () => {
    const [both] = edited('kubernetes-axi', {}, { ...changesOn, acquireCredential: true }), [bulk] = edited('kubernetes-axi', changesOn, { ...changesOn, collectionDelete: true })
    expect(both).toMatchObject({ closed: [], depends: [] }); expect(both!.opened).toEqual(expect.arrayContaining(['apply', 'create token']))
    expect(bulk).toMatchObject({ opened: [], closed: [] }); expect(bulk!.depends).toContain('delete')
  })

  test('with changes on, adding the Microsoft Graph mail pack names the allowed mail change and the people who can make it', () => {
    responders('mg-axi', { auth: 'secret', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', clientSecret: 'CANARY-secret' })
    const packs = (...enabledPacks: string[]) => ({ ...writes('mail.rule.create'), enabledPacks }), [effect] = edited('mg-axi', packs('entra'), packs('entra', 'mail'))
    expect(effect).toMatchObject({ closed: [], depends: [], settingChanges: ['mail rule create'], holders: expect.arrayContaining(holders) })
    expect(effect!.opened).toContain('mail message list'); expect(effect!.notes['mail rule create']).toBe('Needs the mail pack: off before, on after.')
  })

  // With Restrict commands off, an operation that a protected command runs still needs the allow-list, and one that only ordinary commands run does not.
  test.each<[ToolName, string, string, string]>([
    ['gitea-axi', 'updateRepoSecret', 'updateRepoSecret', 'activitypubPersonInbox'],
    ['gitea-axi', 'updateOrgSecret', 'updateOrgSecret', 'activitypubPersonInbox'],
    ['technitium-axi', 'OP-003', 'user create-token', 'OP-005'],
    ['proxmox-axi', 'OP-PUT-58526f2846', 'set /access/password', 'OP-DELETE-5e826ea6b0'],
    ['unifi-axi', 'createWifiBroadcast', 'wifi broadcast create', 'adoptDevice'],
    ['beyondtrust-axi', 'scim.user.create', 'scim user create', 'admin-request.create'],
    ['vectra-axi', 'qux.setting.kafka.set', 'setting kafka set', 'qux.account.assignment.create'],
  ])('with Restrict commands off, taking the protected %s operation %s off the allow-list closes it and putting it back opens it', (tool, operation, shown, ordinary) => {
    db.prepare('UPDATE tools SET restrict_commands = 0, enabled = 1 WHERE name = ?').run(tool)
    db.exec("INSERT INTO roles (id, name) VALUES ('responders', 'Responders')"); person('ana', 'responders')
    replaceRoleAccess(db, 'responders', { tools: { [tool]: { laterLevel: 'write', rawApi: false, instances: {} } }, sshHosts: {} }, null, 0)
    const all = toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues]!, on = (operations: readonly string[]) => ({ allowWrites: true, operations })
    const only = (operations: readonly string[]) => tool === 'proxmox-axi' ? { hostWrites: on(operations) } : tool === 'technitium-axi' ? { writes: on(all), hostWrites: on(operations) } : { writes: on(operations) }
    const without = (o: string) => { expect(all).toContain(o); return only(all.filter(x => x !== o)) }, unchanged = { depends: [], settingChanges: [], holders }
    expect(edited(tool, only(all), without(operation))).toMatchObject([{ opened: [], closed: [shown], ...unchanged }])
    expect(edited(tool, without(operation), only(all))).toMatchObject([{ opened: [shown], closed: [], ...unchanged }])
    expect(edited(tool, only(all), without(ordinary))).toEqual([]); expect(edited(tool, without(ordinary), only(all))).toEqual([])
  })

  test('the same Check Point event actions in another order change nothing, and an edit naming them in another order has the same effect', () => {
    const [a, b, c] = ['event.action.alpha', 'event.action.beta', 'event.action.gamma'] as const
    expect(edited('checkpoint-axi', writes(a, b), writes(b, a))).toEqual([]); expect(edited('checkpoint-axi', writes(a), writes(c, b))).toEqual(edited('checkpoint-axi', writes(a), writes(b, c)))
  })

  test('a measurement reads the tool\'s row once before and once after, however many commands the tool has', () => {
    settings('proxmox-axi', { hostWrites: { allowWrites: true, operations: toolWriteCatalogues['proxmox-axi']!.slice(0, 2) } })
    let reads = 0
    const counted = { prepare: (sql: string) => ({ get: (...args: unknown[]) => { reads++; return db.prepare(sql).get(...args) } }) } as unknown as Database.Database
    const compare = settingsMeasure(t => adapters.find(a => a.name === t), stored)(counted, 'proxmox-axi')
    settings('proxmox-axi', { hostWrites: { allowWrites: true, operations: toolWriteCatalogues['proxmox-axi']!.slice(0, 1) } })
    expect(compare()!.lists.closes).toHaveLength(1); expect(reads).toBe(2)
  })

  test.each<[string, ToolName, unknown, unknown]>([
    ['the Azure description', 'az-axi', { allowWrites: true, description: 'one' }, { allowWrites: true, description: 'two' }],
    ['the Kubernetes session budgets', 'kubernetes-axi', { allowWrites: true, sessions: { lifetimeSeconds: 60, outputBytes: 1024 } }, { allowWrites: true, sessions: { lifetimeSeconds: 90, outputBytes: 1024 } }],
  ])('%s opens and closes nothing', (_name, tool, before, after) => { expect(edited(tool, before, after)).toEqual([]) })

  test('the same operations in another order change nothing for anyone and say so', async () => {
    responders('falcon-axi'); settings('falcon-axi', writes('host usb', 'search start'))
    const effect = await preview(...writeAccess('falcon-axi', ['search start', 'host usb']))
    expect([effect.peopleAffected, effect.operations]).toEqual([0, []]); expect(words(effect)).toContain(nobodyAffectedText)
  })
})

describe('account capabilities', () => {
  const account = (administrator: boolean, canSignIn: boolean, breakGlass = false) => ({ administrator, canSignIn, breakGlass })
  const patch = (input: Record<string, unknown>) => (id: string) => ['PATCH', `/v1/admin/users/${id}`, { ...input, expectedRevision: revision('users', id) }] as const
  const cases: [string, Record<string, number>, (id: string) => readonly [Method, string, Record<string, unknown>], ReturnType<typeof account>, ReturnType<typeof account>, string][] = [
    ['promoting', {}, patch({ administrator: true }), account(false, true), account(true, true), 'gain administrator access'],
    ['demoting', { administrator: 1 }, patch({ administrator: false }), account(true, true), account(false, true), 'lose administrator access'],
    ['disabling', {}, patch({ enabled: false }), account(false, true), account(false, false), 'lose sign-in to Artium'],
    ['enabling', { disabled: 1 }, patch({ enabled: true }), account(false, false), account(false, true), 'gain sign-in to Artium'],
    ['archiving', {}, id => ['POST', `/v1/admin/users/${id}/archive`, { expectedRevision: revision('users', id) }], account(false, true), account(false, false), 'lose sign-in to Artium'],
    ['designating break-glass for', { administrator: 1 }, patch({ breakGlass: true }), account(true, true), account(true, true, true), 'gain break-glass sign-in'],
    ['removing break-glass from', { administrator: 1, break_glass: 1 }, patch({ breakGlass: false }), account(true, true, true), account(true, true), 'lose break-glass sign-in'],
  ]
  test.each(cases)('%s a person with no role reports that person, and its fingerprint does not save the change for another person', async (_name, columns, request, before, after, text) => {
    person('ana', null, columns); person('ben', null, columns)
    const [method, url, body] = request('ana'), effect = await preview(method, url, body)
    expect([effect.peopleAffected, effect.groups]).toEqual([1, [{ count: 1, people: [named('ana')], account: { before, after }, role: { before: null, after: null }, targets: [], later: [] }]])
    expect(words(effect)).toContain(text)
    const other = request('ben'), confirm = (id: string) => ({ 'x-artium-confirm-name': `${id}.user` })
    expect(outcome(await send(other[0], other[1], { ...other[2], accessFingerprint: effect.fingerprint }, confirm('ben')))).toBe('ACCESS_PREVIEW_STALE')
    expect(outcome(await send(method, url, { ...body, accessFingerprint: effect.fingerprint }, confirm('ana')))).toBe(200)
  })

  const create = (administrator: boolean) => ['POST', '/v1/admin/users', { username: 'tess', displayName: 'Tess', temporaryPassword: 'CANARY-temporary-password-1', administrator, roleIds: [] }] as const
  test('creating a person with no role reports nobody, and creating an administrator reports them', async () => {
    const ordinary = await preview(...create(false))
    expect([ordinary.peopleAffected, ordinary.groups]).toEqual([0, []]); expect(words(ordinary)).toContain(nobodyAffectedText)
    const effect = await preview(...create(true))
    expect(effect.groups).toMatchObject([{ count: 1, people: [{ username: 'tess' }], account: { before: null, after: account(true, true) } }])
    expect(words(effect)).toContain('gain a new administrator account')
    expect(outcome(await send('POST', '/v1/admin/users', { ...create(true)[2], accessFingerprint: ordinary.fingerprint }))).toBe('ACCESS_PREVIEW_STALE')
  })

  test('renaming a person changes nothing for them', async () => {
    person('ana'); expect((await preview(...patch({ displayName: 'Ana Renamed' })('ana'))).groups).toEqual([])
  })

  test('people who gain the same access stay one group whether or not they are administrators', async () => {
    const lab = instance('falcon-axi'); role('ops', 'Ops', 'falcon-axi', lab, 'read', false); person('ana', 'ops'); person('boss', 'ops', { administrator: 1 })
    const effect = await preview('PUT', '/v1/admin/roles/ops/access', { access: { tools: { 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { [lab]: 'write' } } }, sshHosts: {} }, expectedRevision: (db.prepare("SELECT revision FROM roles WHERE id = 'ops'").get() as { revision: number }).revision })
    expect(effect.groups).toMatchObject([{ count: 2, account: null }])
  })
})
