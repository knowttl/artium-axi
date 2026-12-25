import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { previewAccessChange, type AccessEffect } from '../src/server/admin/access-changes.js'
import { rawApiRoutesMeasure, restrictCommandsMeasure, settingsMeasure } from '../src/server/admin/limit-edits.js'
import { createServerAdapters } from '../src/server/adapters/all.js'
import { AzureTokenCache } from '../src/server/adapters/azure-token-cache.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { localAuthenticationMethod } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { checkRawApiPolicy, toolWriteCatalogues } from '../src/server/policy/policy.js'
import { settingsKeptTools } from '../src/server/policy/credential-commands.js'
import { protectedCommandsRunning, type ToolSettings } from '../src/server/policy/tool-settings.js'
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
const reached = (role: string, ...names: string[]) => ({ roleId: expect.any(String) as string, role, reaches: names.map(name => ({ id: expect.any(String) as string, name })) })
const revision = (table: 'users' | 'tools', key: string) => (db.prepare(`SELECT revision FROM ${table} WHERE ${table === 'tools' ? 'name' : 'id'} = ?`).get(key) as { revision: number }).revision
const words = (effect: AccessEffect) => confirmationEffectHtml(effect, { 'falcon-axi': 'CrowdStrike Falcon' }).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')

type Tool = 'falcon-axi' | 'gh-axi' | 'unifi-axi' | 'mg-axi' | 'az-axi'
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
    expect(effect.operations).toEqual([{ tool: 'falcon-axi', rawApi: true, opened: [`GET ${alerts}`], closed: [], ...quiet, holders: [{ level: 'read', roles: ['Readers', 'Writers'], targets: [reached('Readers', 'lab'), reached('Writers', 'lab')], later: [], count: 2, people: [named('ana'), named('wes')] }] }])
    expect(effect.peopleAffected).toBe(2)
    const shown = words(effect)
    expect(shown).toContain('Raw API routes on CrowdStrike Falcon'); expect(shown).toContain(`1 route opens GET ${alerts}`); expect(shown).toContain('On 1 instance Readers: lab Writers: lab')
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
    expect((await preview('PUT', routesUrl, routes([devices], [kept]))).operations).toEqual([{ tool: 'falcon-axi', rawApi: true, opened: [], closed: [removed], ...quiet, holders: [{ level: 'write', roles: ['Writers'], targets: [reached('Writers', 'lab')], later: [], count: 1, people: [named('wes')] }] }])
    db.exec('UPDATE credentials SET read_only = 1')
    expect((await preview('PUT', routesUrl, routes([devices], [kept]))).operations[0]!.holders).toEqual([{ level: 'write', roles: [], targets: [], later: [], count: 0, people: [] }])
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

  test('taking one of the four method patterns off names it alone, because it is the whole difference', async () => {
    stored('read-writes', [devices], everyWrite)
    expect((await preview('PUT', routesUrl, routes([devices], everyWrite.slice(0, 3)))).operations).toMatchObject([{ opened: [], closed: ['DELETE **'] }])
  })

  const narrowed = 'Narrowed: the new list still allows some of its paths.', widened = 'Widened: the old list already allowed some of its paths.'
  test.each<[string, string, 'get' | 'write', string[], string[], string[], string[]]>([
    ['a pattern cut to the paths below it', 'part of GET devices/**', 'get', ['devices/**'], ['devices/*/**'], [], ['devices/one', 'devices/one/two']],
    ['a pattern replaced by one of its paths', 'part of GET devices/**', 'get', ['devices/**'], ['devices/one'], ['devices', 'devices/two'], ['devices/one']],
    ['a pattern with a wildcard first replaced by one that overlaps it', 'part of GET */v1', 'get', ['*/v1', 'alerts/v2'], ['devices/*', 'alerts/v2'], ['alerts/v1'], ['devices/v1']],
    ['a write pattern cut to one path', 'part of DELETE **', 'write', ['POST **', 'DELETE **'], ['POST **', 'DELETE alerts/one'], ['DELETE alerts/two'], ['DELETE alerts/one', 'POST a']],
  ])('%s is named as narrowed, and as widened the other way', async (_name, shown, list, wide, narrow, closes, stays) => {
    const both = (patterns: string[]) => list === 'get' ? [patterns, []] as const : [[devices], patterns] as const, mode = list === 'get' ? 'read' : 'read-writes'
    const run = (route: string) => { const [method, path] = list === 'get' ? ['GET', route] : route.split(' '), args = method === 'GET' ? ['raw', 'get', '--path', `/${path}`] : ['raw', 'write', '--method', method!, '--path', `/${path}`]
      try { checkRawApiPolicy(db, 'wes', adapters.find(a => a.name === 'falcon-axi')!, args); return true } catch { return false } }
    const [wideGet, wideWrite] = both(wide), [narrowGet, narrowWrite] = both(narrow)
    stored(mode, [...wideGet], [...wideWrite]); expect([...closes, ...stays].filter(r => !run(r))).toEqual([])
    const [closing] = (await preview('PUT', routesUrl, routes([...narrowGet], [...narrowWrite]))).operations
    expect(closing!.closed).toContain(shown); expect(closing!.notes[shown]).toBe(narrowed); expect(closing!.closed.join()).not.toContain('any other')
    stored(mode, [...narrowGet], [...narrowWrite]); expect([...closes, ...stays].filter(run)).toEqual(stays)
    const [opening] = (await preview('PUT', routesUrl, routes([...wideGet], [...wideWrite]))).operations
    expect(opening!.opened).toContain(shown); expect(opening!.notes[shown]).toBe(widened); expect(opening!.opened.join()).not.toContain('any other')
  })

  test('narrowing a pattern reads as a part of it closing, and a pattern the new list shares no path with closes whole', async () => {
    stored('read', ['devices/**'])
    const part = await preview('PUT', routesUrl, routes(['devices/*/**']))
    expect(part.operations).toMatchObject([{ opened: [], closed: ['part of GET devices/**'] }]); expect(words(part)).toContain(`1 route closes part of GET devices/** ${narrowed}`)
    for (const other of ['alerts/**', 'devicesx', '*x/one']) expect((await preview('PUT', routesUrl, routes([other]))).operations, other).toMatchObject([{ opened: [`GET ${other}`], closed: ['GET devices/**'], notes: {} }])
    stored('read', ['devices/*'])
    expect((await preview('PUT', routesUrl, routes(['devices/*/*', 'devices']))).operations).toMatchObject([{ closed: ['GET devices/*'], notes: {} }])
  })

  test('where an empty write list means no raw write, clearing the four method patterns closes them and opens no unmatched call', () => {
    const { openPassthroughs: _open, ...closed } = adapters.find(a => a.name === 'falcon-axi')!
    const run = (path: string) => { try { checkRawApiPolicy(db, 'wes', closed, ['raw', 'write', '--method', 'POST', '--path', path]); return 'allowed' } catch (e) { return (e as ArtiumError).code } }
    const clear = () => { stored('read-writes', [devices]); return [run('/devices/a'), run('/devices/a:b')] }
    stored('read-writes', [devices], everyWrite); expect([run('/devices/a'), run('/devices/a:b')]).toEqual(['allowed', 'RAW_API_DENIED'])
    let after: string[] = []
    const { operations } = previewAccessChange(db, { kind: 'raw-api-routes', people: 'nobody', tools: ['falcon-axi'], operations: rawApiRoutesMeasure(() => closed) }, {}, () => { after = clear() })
    expect(after).toEqual(['RAW_API_DENIED', 'RAW_API_DENIED'])
    expect(operations).toMatchObject([{ opened: [], closed: ['DELETE **', 'PATCH **', 'POST **', 'PUT **'] }])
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
  const holders = [{ level: 'write', roles: ['Responders'], targets: [reached('Responders', 'default')], later: [], count: 1, people: [named('ana')] }]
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

  // Both lists of Proxmox and Technitium, the BeyondTrust delete switch and the Microsoft Graph mail pack are on, so the allow-list alone decides.
  const allowing = (tool: ToolName, operations: readonly string[]) => {
    const list = { allowWrites: true, operations }
    return tool === 'proxmox-axi' || tool === 'technitium-axi' ? { writes: list, hostWrites: list } : tool === 'mg-axi' ? { writes: list, enabledPacks: ['entra', 'mail'] } : { writes: tool === 'beyondtrust-axi' ? { ...list, allowDeletes: true } : list }
  }
  // The commands each operation runs, from the tool's inventory, or the operation's own code where no command's name shows it.
  const byCode = (...operations: string[]) => Object.fromEntries(operations.map(o => [o, [o]]))
  const sameName = (...commands: string[]) => Object.fromEntries(commands.map(c => [c, [c]]))
  const commandsOf: { [tool in ToolName]?: Record<string, string[]> } = {
    'gitea-axi': byCode('activitypubPersonInbox', 'repoEdit', 'issueCreateIssueCommentAttachment', 'issueAddSubscription', 'repoCreateRelease', 'orgRemoveTeamMember'),
    'unifi-axi': { ...byCode('createNetwork:SWITCH'), adoptDevice: ['device adopt'], deleteFirewallPolicy: ['firewall policy delete'], executeAdoptedDeviceAction: ['device action'], patchFirewallPolicy: ['firewall policy patch'], updateFirewallZone: ['firewall zone update'] },
    'ha-axi': { 'actions.call': ['actions call'], 'dashboards.delete': ['dashboards delete'], 'helpers.create': ['helpers create'], 'registries.delete': ['registries areas delete', 'registries floors delete', 'registries labels delete'], 'scenes.write': ['scenes create', 'scenes update'], 'states.set': ['states set'] },
    'gh-axi': sameName('issue create', 'pr edit', 'label edit', 'release create', 'repo edit', 'issue transfer'),
    'proxmox-axi': { 'OP-DELETE-5e826ea6b0': ['delete /nodes/{node}/qemu/{vmid}'], 'OP-GET-48e0b9a8fa': ['get /nodes/{node}/scan/cifs'], 'OP-POST-45ae134aef': ['create /nodes/{node}/lxc/{vmid}/mtunnel', 'duplex create /nodes/{node}/lxc/{vmid}/mtunnel'], 'OP-POST-9db93dca1d': ['create /nodes/{node}/vncshell', 'duplex create /nodes/{node}/vncshell'], 'OP-POST-f9dce48db7': ['create /nodes/{node}/lxc/{vmid}/status/shutdown'] },
    'technitium-axi': { 'OP-003': ['user create-token'], 'OP-029': ['zone delete'], 'OP-049': ['zone record add'], 'OP-073': ['app update'], 'OP-097': ['dhcp scope delete'], 'OP-122': ['admin cluster primary remove-secondary'], 'OP-077.import': ['dns-client resolve'] },
    'falcon-axi': sameName('host usb', 'search start', 'identity rule create', 'identity traffic-exclusion remove', 'rtr run'),
    'beyondtrust-axi': { ...byCode('policy.delete.force'), 'admin-request.create': ['admin-request create'], 'computer.delete': ['computer delete'], 'domain.update': ['domain update'], 'group.set-default': ['group set-default'], 'policy.discard-draft': ['policy discard-draft'], 'user.assign-roles': ['user assign-roles'], 'user.preferences': ['user preferences set'] },
    'checkpoint-axi': { ...byCode('exception.anomaly.create', 'exception.click-time.update', 'exception.phishing-allow.create', 'exception.phishing-block.update', 'exception.url.update'), 'attachment.download': ['attachment download'], 'exception.click-time.remove-items': ['exception remove-items'] },
    'hybrid-axi': { ...byCode('report-download-dropped-files'), convertQuickScan: ['quick-scan submit'], huntingMatches: ['hunting matches'], submitDroppedFile: ['submit dropped-file'], submitUrl: ['submit url'], yaraDelete: ['hunting yara delete'], 'hash-download-bin': ['hash file'] },
    'tenable-axi': { 'apa-export-attack-path': ['export attack-path start'], 'combinations-delete': ['combination delete'], 'initiatives-update': ['initiative update'], 'tags-create-tag-category': ['tag category create'], 'tags-delete-tag-values-bulk': ['tag value bulk-delete'], 'tags-assign-asset-tags': ['tag assignment add', 'tag assignment remove'] },
    'mg-axi': { ...byCode('mail.attachment.save', 'mail.message.export'), 'entra.conditional-access.policy.update': ['entra conditional-access policy update'], 'mail.message.copy': ['mail message copy'], 'mail.message.move': ['mail message move'], 'mail.rule.delete': ['mail rule delete'], 'mg.entra.group.member.add': ['entra group member add'] },
    'vectra-axi': { ...byCode('qux.account.assignment.create', 'qux.detection.open-bulk', 'qux.host.tag.set', 'rux.account.assignment.resolve', 'rux.detection.open-bulk', 'rux.host.tag.bulk-set'), 'qux.setting.kafka.set': ['setting kafka set'] },
  }
  // Whichever allowed write an edit removes or adds back, while every other one stays allowed, the effect names exactly its commands on one side.
  test('every tool with a list of write operations has its commands pinned', () => { expect(Object.keys(commandsOf).sort()).toEqual(Object.keys(toolWriteCatalogues).sort()) })
  test.each(Object.entries(commandsOf))('a %s operation taken off or put back on a nonempty allow-list names exactly the commands it runs', (name, expected) => {
    const tool = name as keyof typeof toolWriteCatalogues, all = toolWriteCatalogues[tool]!.filter(o => !(tool === 'tenable-axi' && o === 'raw-write')), side = (e: ReturnType<typeof edited>[number] | undefined) => e && [[...e.opened].sort(), [...e.closed].sort(), e.depends]
    for (const [operation, commands] of Object.entries(expected)) {
      expect(all).toContain(operation); const without = all.filter(o => o !== operation)
      expect(side(edited(tool, allowing(tool, all), allowing(tool, without))[0]), operation).toEqual([[], commands, []])
      expect(side(edited(tool, allowing(tool, without), allowing(tool, all))[0]), operation).toEqual([commands, [], []])
    }
  })

  // Turning the switch off opens every operation the vendor decides, so one that a still allowed command also runs must be named.
  const switchedOff = (tool: ToolName, before: unknown, off = 0) => {
    settings(tool, before); db.prepare('UPDATE tools SET restrict_commands = ? WHERE name = ?').run(1 - off, tool)
    return previewAccessChange(db, { kind: 'tool-settings', people: 'nobody', tools: [tool], operations: restrictCommandsMeasure(t => adapters.find(a => a.name === t)) }, {}, () => { db.prepare('UPDATE tools SET restrict_commands = ? WHERE name = ?').run(off, tool) }).operations
  }
  test.each<[string, ToolName, string, string, string[]]>([
    ['a Hybrid Analysis download', 'hybrid-axi', 'report-download-bin', 'report file', ['report-download-dropped-files', 'report-download-memory']],
    ['a forced BeyondTrust policy delete', 'beyondtrust-axi', 'policy.delete', 'policy delete', ['policy.delete.force']],
    ['a Vectra account assignment', 'vectra-axi', 'qux.host.assignment.create', 'assignment set', ['qux.account.assignment.create', 'qux.account.assignment.unassign', 'qux.host.assignment.unassign', 'rux.account.assignment.create']],
    ['a Vectra host assignment behind a command that depends on its arguments', 'vectra-axi', 'qux.account.assignment.create', 'assignment set', ['qux.host.assignment.create', 'qux.account.assignment.unassign']],
    ['a bulk Vectra detection close', 'vectra-axi', 'qux.detection.close', 'detection close', ['qux.detection.close-bulk', 'rux.detection.close-bulk']],
  ])('turning Restrict commands off names %s that opens behind a command that was allowed already', (_name, tool, allowed, command, opened) => {
    const [effect] = switchedOff(tool, allowing(tool, [allowed]))
    expect(effect!.opened).toEqual(expect.arrayContaining(opened)); expect(effect!.opened).not.toContain(allowed); expect(effect!.opened).not.toContain(command)
  })
  // A command named as opening shows its operations. One that depends on the request shows its only operation when its note says what its limit answers before and after.
  test.each(Object.keys(commandsOf).filter(t => !settingsKeptTools[t as ToolName]))('switching Restrict commands on %s names every operation it opens or closes, itself or by a command that says so', name => {
    const tool = name as keyof typeof toolWriteCatalogues, all = toolWriteCatalogues[tool]!.filter(o => !(tool === 'tenable-axi' && o === 'raw-write')), adapter = adapters.find(a => a.name === tool)!
    const runs = (command: string, operation: string) => { try { adapter.authorizeOperation!(command, allowing(tool, [operation]) as unknown as ToolSettings); return true } catch { return false } }
    const kept = new Set(all.filter(o => protectedCommandsRunning(tool, o).length))
    for (const allowed of [[], [all[0]!], [all[Math.floor(all.length / 2)]!], [all.at(-1)!]]) for (const off of [0, 1]) {
      const [effect] = switchedOff(tool, allowing(tool, allowed), off), named = off ? effect!.closed : effect!.opened, other = off ? effect!.opened : effect!.closed
      const says = off ? 'allows it before and refuses it after.' : 'refuses it before and allows it after.'
      const explained = effect!.depends.filter(c => effect!.notes[c]?.includes(says) && all.filter(o => runs(c, o)).length === 1), batched = effect!.depends.filter(c => effect!.notes[c]?.startsWith(off ? 'Closes only inside' : 'Opens only inside'))
      // Proxmox refuses its batch command with only the operation of the batch itself, so the command's note stands for that operation.
      const batch = 'create /nodes/{node}/execute', batchItself = effect!.notes[batch]?.includes(says) ? 'OP-POST-c4fdd6f30b' : undefined
      expect(all.filter(o => o !== batchItself && !allowed.includes(o) && !kept.has(o) && !named.includes(o) && !batched.includes(o) && ![...named, ...explained].some(c => runs(c, o))), `${allowed.join()} allowed, off ${off}`).toEqual([])
      expect(other).toEqual([]); expect(named.filter(c => allowed.includes(c))).toEqual([])
    }
  })

  test('turning Restrict commands off names an operation that opens only inside a Proxmox node execute that was allowed already', () => {
    const [effect] = switchedOff('proxmox-axi', allowing('proxmox-axi', [execute, suspend]))
    expect(effect!.depends).toContain(batchRead); expect(effect!.notes[batchRead]).toBe(`Opens only inside ${executeCommand}, with the other operations the request names.`); expect([...effect!.opened, ...effect!.depends]).not.toContain(execute)
  })

  test.each([[0, 'refuses it before and allows it after.'], [1, 'allows it before and refuses it after.']])('every Home Assistant command that runs only the changed operation says so, with Restrict commands going to %i', (off, says) => {
    const [effect] = switchedOff('ha-axi', allowing('ha-axi', ['states.set']), off)
    for (const c of ['registries entities update', 'registries devices update', 'registries areas create', 'registries areas update', 'registries floors create', 'registries floors update', 'registries labels create', 'registries labels update', 'dashboards create', 'scenes update']) expect(effect!.notes[c], c).toContain(says)
    expect(effect!.notes['states set']).not.toContain(says)
  })

  test('saving Restrict commands as it is affects nobody, also where a command always depends on its request', () => {
    for (const tool of ['mg-axi', 'vectra-axi', 'proxmox-axi', 'gitea-axi'] as const) for (const restrict of [0, 1]) {
      settings(tool, {}); db.prepare('UPDATE tools SET restrict_commands = ? WHERE name = ?').run(restrict, tool)
      expect(previewAccessChange(db, { kind: 'tool-settings', people: 'nobody', tools: [tool], operations: restrictCommandsMeasure(t => adapters.find(a => a.name === t)) }, {}, () => {}).operations, `${tool} ${restrict}`).toEqual([])
    }
  })

  // Every kind's settings object is there, so the lists alone decide.
  const shodan = (lists: Record<string, string[]>) => ({ sessions: {}, scans: {}, writes: {}, exports: {}, allowedOperations: { streams: [], scans: [], writes: [], exports: [], ...lists } })
  test.each([
    ['OP-040', []], ['OP-013', ['alert create (OP-013)']], ['OP-019', ['alert enable (OP-019)']],
  ])('Shodan %s added to or taken off a writes list that has the other two of alert domain names alert domain', (code, own) => {
    const all = ['OP-013', 'OP-019', 'OP-040'], [added] = edited('shodan-axi', shodan({ writes: all.filter(o => o !== code) }), shodan({ writes: all })), [removed] = edited('shodan-axi', shodan({ writes: all }), shodan({ writes: all.filter(o => o !== code) }))
    const names = ['alert domain (OP-040, OP-013, OP-019)', ...own].sort(), imports = code === 'OP-040' ? [] : ['alert import (OP-013)']
    expect([[...added!.opened].sort(), added!.closed, added!.depends]).toEqual([names, [], imports]); expect([removed!.opened, [...removed!.closed].sort(), removed!.depends]).toEqual([[], names, imports])
  })

  test('a Shodan alert import depends on its file until every operation it may need is listed, and an unrelated edit leaves it out', () => {
    const base = ['OP-013', 'OP-019', 'OP-021', 'OP-023'], name = 'alert import (OP-013)', sides = (before: unknown, after: unknown) => edited('shodan-axi', before, after)[0]
    expect(sides(shodan({ writes: base }), shodan({ writes: [...base, 'OP-027'] }))).toMatchObject({ opened: ['notifier create (OP-027)'], depends: [name], notes: { [name]: expect.stringContaining('may also need OP-019, OP-021, OP-023, OP-027') } })
    expect(sides(shodan({ writes: base }), shodan({ writes: [...base, 'OP-037'] }))).toMatchObject({ opened: ['org add (OP-037)'], closed: [], depends: [] })
    expect(sides(shodan({ writes: base }), shodan({ writes: base, exports: ['CLI-005'] }))).toMatchObject({ opened: ['download (CLI-005)'], closed: [], depends: [] })
    expect(sides(shodan({ writes: ['OP-019'] }), shodan({ writes: ['OP-019', 'OP-021'] }))).toMatchObject({ opened: ['alert ignore (OP-021)'], depends: [] })
  })

  test('a Shodan scan that waits for its results needs its stream too, whichever of the two is added last', () => {
    const both = shodan({ streams: ['OP-046'], scans: ['OP-009'] }), waiting = 'scan submit --wait (OP-009, OP-046)'
    for (const [before, own] of [[shodan({ scans: ['OP-009'] }), 'stream (OP-046)'], [shodan({ streams: ['OP-046'] }), 'scan submit (OP-009)']] as const) {
      expect([...edited('shodan-axi', before, both)[0]!.opened].sort()).toEqual([waiting, own].sort()); expect([...edited('shodan-axi', both, before)[0]!.closed].sort()).toEqual([waiting, own].sort())
    }
    const { sessions: _s, ...noSessions } = both
    expect([...edited('shodan-axi', noSessions, both)[0]!.opened].sort()).toEqual([waiting, 'stream (OP-046)'].sort())
  })

  const lists = (host: readonly string[], native: readonly string[]) => ({ hostWrites: { allowWrites: true, operations: host }, writes: { allowWrites: true, operations: native } })
  const both = (tool: ToolName, before: unknown, after: unknown) => [edited(tool, before, after), edited(tool, after, before)]
  const suspend = 'OP-POST-0c0c166e83', suspendCommand = 'create /nodes/{node}/lxc/{vmid}/status/suspend', execute = 'OP-POST-c4fdd6f30b', executeCommand = 'create /nodes/{node}/execute', batchRead = 'OP-GET-2b0a4d1f88'

  test.each<[ToolName, string, string, string]>([
    ['technitium-axi', 'OP-029', 'OP-003', 'user create-token'],
    ['proxmox-axi', 'OP-DELETE-5e826ea6b0', suspend, suspendCommand],
  ])('a %s operation on one of its two write lists opens nothing until the other list has it too', (tool, listed, added, command) => {
    const one = lists([listed, added], [listed]), other = lists([listed], [listed, added]), full = lists([listed, added], [listed, added])
    for (const half of [one, other]) {
      expect(both(tool, lists([listed], [listed]), half)).toEqual([[], []])
      expect(both(tool, half, full)).toMatchObject([[{ opened: [command], closed: [], depends: [] }], [{ opened: [], closed: [command], depends: [] }]])
    }
  })

  test('a Technitium operation on both write lists opens nothing while the tool-enforced list has changes off', () => {
    const native = (allowWrites: boolean, ...operations: string[]) => ({ ...lists(operations, operations), writes: { allowWrites, operations } })
    expect(both('technitium-axi', native(false, 'OP-029'), native(false, 'OP-029', 'OP-003'))).toEqual([[], []])
    expect(both('technitium-axi', native(false, 'OP-003'), native(true, 'OP-003'))).toMatchObject([[{ opened: ['user create-token'], closed: [] }], [{ opened: [], closed: ['user create-token'] }]])
  })

  test('a Proxmox node execute opens nothing alone, and depends on the request once an operation it can run in its batch is allowed too', () => {
    const on = (...operations: string[]) => lists(operations, operations)
    expect(both('proxmox-axi', on('OP-DELETE-5e826ea6b0'), lists(['OP-DELETE-5e826ea6b0', execute], ['OP-DELETE-5e826ea6b0']))).toEqual([[], []])
    expect(both('proxmox-axi', on(suspend), on(suspend, execute))).toMatchObject([[{ opened: [], closed: [], depends: [executeCommand] }], [{ opened: [], closed: [], depends: [executeCommand] }]])
    expect(edited('proxmox-axi', on(execute), on(execute, suspend))).toMatchObject([{ opened: [suspendCommand], closed: [], depends: [executeCommand] }])
    const [read] = edited('proxmox-axi', on(suspend, execute), on(suspend, execute, batchRead))
    expect(read).toMatchObject({ opened: [], closed: [], depends: [batchRead], notes: { [batchRead]: `Opens only inside ${executeCommand}, with the other operations the request names.` } })
    expect(both('proxmox-axi', on(suspend), on(suspend, batchRead))).toEqual([[], []])
  })

  test('a Microsoft Graph mail operation opens nothing while the mail pack is off, and the ones a transfer runs are named by their code', () => {
    const mail = ['mail.attachment.save', 'mail.message.export', 'mail.rule.create'], shown = ['mail rule create', 'mail.attachment.save', 'mail.message.export']
    const on = (operations: string[], ...packs: string[]) => ({ ...writes('mg.entra.group.member.add', ...operations), enabledPacks: ['entra', ...packs] }), sides = ([[a], [b]]: ReturnType<typeof both>) => [[...a!.opened].sort(), a!.closed, b!.opened, [...b!.closed].sort()]
    expect(both('mg-axi', on([]), on(mail))).toEqual([[], []])
    expect(sides(both('mg-axi', on([], 'mail'), on(mail, 'mail')))).toEqual([shown, [], [], shown])
    const [pack] = edited('mg-axi', on(mail), on(mail, 'mail'))
    expect(pack!.opened).toEqual(expect.arrayContaining(shown)); expect(pack!.settingChanges).toEqual([])
  })

  test.each<[string, ToolName, unknown, unknown, object]>([
    ['a Check Point event action replaced by another', 'checkpoint-axi', writes('event.action.alpha'), writes('event.action.beta'), { opened: ['event.action.beta'], closed: ['event.action.alpha'] }],
    ['the BeyondTrust delete switch, which its own tool reads', 'beyondtrust-axi', { writes: { ...writes('computer.delete', 'admin-request.create').writes, allowDeletes: false } }, { writes: { ...writes('computer.delete', 'admin-request.create').writes, allowDeletes: true } }, { opened: ['computer delete'], closed: [], settingChanges: [], notes: { 'computer delete': 'Needs Allow deletes: off before, on after.' } }],
    ['the Kubernetes token switch', 'kubernetes-axi', { allowWrites: true }, { allowWrites: true, acquireCredential: true }, { opened: ['create token'], closed: [] }],
  ])('%s is named', (_name, tool, before, after, expected) => { expect(edited(tool, before, after)).toMatchObject([expected]) })

  // BeyondTrust's own tool counts these as deletes, whatever their names say, and `policy delete --force` needs its own operation besides `policy.delete`.
  const deletesOnly = (operations: string[], allowDeletes: boolean) => ({ writes: { allowWrites: true, allowDeletes, operations: ['admin-request.create', ...operations] } })
  test.each<[string, string, string[]]>([
    ['computer.deactivate', 'computer deactivate', []], ['computer.delete', 'computer delete', []], ['domain.delete', 'domain delete', []], ['group.delete', 'group delete', []],
    ['policy.app.remove', 'policy app remove', []], ['policy.delete', 'policy delete', []], ['policy.discard-draft', 'policy discard-draft', []], ['policy.delete.force', 'policy.delete.force', ['policy.delete']],
  ])('the BeyondTrust operation %s opens only with Allow deletes on', (operation, shown, needs) => {
    const tool = 'beyondtrust-axi', listed = [...needs, operation], base = needs.length ? ['policy delete'] : [], opens = (...opened: string[]) => [[{ opened, closed: [], depends: [], settingChanges: [] }], [{ opened: [], closed: opened, depends: [], settingChanges: [] }]]
    expect(both(tool, deletesOnly(listed, false), deletesOnly(listed, true))).toMatchObject(opens(...base, shown))
    expect(both(tool, deletesOnly(needs, false), deletesOnly(listed, false))).toEqual([[], []])
    expect(both(tool, deletesOnly(needs, true), deletesOnly(listed, true))).toMatchObject(opens(shown))
  })
  test('the BeyondTrust operation group.remove-computers needs no Allow deletes, and policy.delete.force opens nothing without policy.delete', () => {
    const tool = 'beyondtrust-axi', remove = ['group.remove-computers']
    expect(both(tool, deletesOnly(remove, false), deletesOnly(remove, true))).toEqual([[], []])
    for (const on of [false, true]) expect(edited(tool, deletesOnly([], on), deletesOnly(remove, on))).toMatchObject([{ opened: ['group remove-computers'], closed: [], depends: [], notes: {} }])
    expect(both(tool, deletesOnly([], true), deletesOnly(['policy.delete.force'], true))).toEqual([[], []])
  })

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

  test('an empty Azure subscription list closes every call while Restrict commands is off, reads and Raw API calls included, and removing it opens them again', () => {
    responders('az-axi', { auth: 'secret', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', clientSecret: 'CANARY-secret' })
    db.prepare("UPDATE tools SET restrict_commands = 0 WHERE name = 'az-axi'").run()
    const [closes] = edited('az-axi', {}, { subscriptions: [] }), [opens] = edited('az-axi', { subscriptions: [] }, {})
    expect(closes!.closed).toEqual(expect.arrayContaining(['account list', 'api', 'tag update'])); expect(closes).toMatchObject({ opened: [], depends: [] })
    expect(opens!.opened).toEqual(closes!.closed); expect(opens).toMatchObject({ closed: [], depends: [] })
  })

  test.each([['off', [], []], ['read', ['beta GET paths'], [['read', 2]]], ['read-writes', ['beta GET paths', 'beta write paths'], [['read', 2], ['write', 1]]]] as const)('Microsoft Graph beta paths with Raw API %s are routes held by the people who can call Raw API', (mode, routes, holders) => {
    db.prepare("UPDATE tools SET raw_api_mode = ? WHERE name = 'mg-axi'").run(mode)
    const graph = instance('mg-axi', 'graph', { auth: 'secret', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', clientSecret: 'CANARY-secret' })
    for (const [id, level, rawApi] of [['raw-writer', 'write', true], ['raw-reader', 'read', true], ['writer', 'write', false]] as const) { role(id, id, 'mg-axi', graph, level, rawApi); person(`${id}-person`, id) }
    const on = edited('mg-axi', {}, { preview: true }), off = edited('mg-axi', { preview: true }, { preview: false })
    expect(on.map(e => [e.rawApi, e.opened, e.closed, e.holders.map(h => [h.level, h.count])])).toEqual(routes.length ? [[true, routes, [], holders]] : [])
    expect(off.map(e => [e.rawApi, e.opened, e.closed])).toEqual(routes.length ? [[true, [], routes]] : [])
    expect(edited('mg-axi', {}, { preview: false })).toEqual([])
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
    expect(effect).toMatchObject({ closed: [], depends: [] }); expect(sorted(effect!.opened)).toEqual(['user edit', 'user token-create'])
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
    expect(effect).toMatchObject({ closed: [], depends: [], settingChanges: [], holders: expect.arrayContaining(holders) })
    expect(effect!.opened).toEqual(expect.arrayContaining(['mail message list', 'mail rule create'])); expect(effect!.notes['mail rule create']).toBe('Needs the mail pack: off before, on after.')
  })

  // With Restrict commands off, an operation that a protected command runs still needs the allow-list, and one that only ordinary commands run does not.
  test.each<[ToolName, string, string, string]>([
    ['technitium-axi', 'OP-003', 'user create-token', 'OP-005'],
    ['proxmox-axi', 'OP-PUT-58526f2846', 'set /access/password', 'OP-DELETE-5e826ea6b0'],
    ['unifi-axi', 'createVouchers', 'hotspot voucher create', 'adoptDevice'],
    ['vectra-axi', 'rux.notification-destination.create', 'notification destination create', 'qux.account.assignment.create'],
  ])('with Restrict commands off, taking the protected %s operation %s off the allow-list closes it and putting it back opens it', (tool, operation, shown, ordinary) => {
    db.prepare('UPDATE tools SET restrict_commands = 0, enabled = 1 WHERE name = ?').run(tool)
    db.exec("INSERT INTO roles (id, name) VALUES ('responders', 'Responders')"); person('ana', 'responders')
    db.prepare("INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag, read_only) VALUES (?, ?, 'default', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0)").run(`${tool}-default`, tool)
    replaceRoleAccess(db, 'responders', { tools: { [tool]: { laterLevel: 'none', rawApi: false, instances: { [`${tool}-default`]: 'write' } } }, sshHosts: {} }, null, 0)
    const all = toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues]!, only = (operations: readonly string[]) => allowing(tool, operations)
    const without = (o: string) => { expect(all).toContain(o); return only(all.filter(x => x !== o)) }, unchanged = { depends: [], settingChanges: [], holders }
    expect(edited(tool, only(all), without(operation))).toMatchObject([{ opened: [], closed: [shown], ...unchanged }])
    expect(edited(tool, without(operation), only(all))).toMatchObject([{ opened: [shown], closed: [], ...unchanged }])
    expect(edited(tool, only(all), without(ordinary))).toEqual([]); expect(edited(tool, without(ordinary), only(all))).toEqual([])
  })

  test.each<[ToolName, string]>([
    ['gitea-axi', 'updateRepoSecret'], ['unifi-axi', 'createWifiBroadcast'], ['beyondtrust-axi', 'scim.user.create'], ['vectra-axi', 'qux.setting.kafka.set'], ['technitium-axi', 'OP-102'],
  ])('with Restrict commands off, the allow-list decides nothing for the %s operation %s, which only sets a secret', (tool, operation) => {
    db.prepare('UPDATE tools SET restrict_commands = 0, enabled = 1 WHERE name = ?').run(tool)
    const all = toolWriteCatalogues[tool as keyof typeof toolWriteCatalogues]!; expect(all).toContain(operation)
    const without = allowing(tool, all.filter(x => x !== operation))
    expect(edited(tool, allowing(tool, all), without)).toEqual([]); expect(edited(tool, without, allowing(tool, all))).toEqual([])
  })

  test('the same Check Point event actions in another order change nothing, and an edit naming them in another order has the same effect', () => {
    const [a, b, c] = ['event.action.alpha', 'event.action.beta', 'event.action.gamma'] as const
    expect(edited('checkpoint-axi', writes(a, b), writes(b, a))).toEqual([])
    for (const after of [writes(b, c), writes(c, b)]) expect(edited('checkpoint-axi', writes(a), after)).toMatchObject([{ opened: ['event.action.beta', 'event.action.gamma'], closed: ['event.action.alpha'], depends: [], settingChanges: ['event action'] }])
  })

  test('a measurement reads the tool\'s row twice before and twice after, for the stored settings and the ones that apply, however many commands the tool has', () => {
    const [first, second] = toolWriteCatalogues['proxmox-axi']!; settings('proxmox-axi', allowing('proxmox-axi', [first!, second!]))
    let applied = 0, saved = 0
    const counted = { prepare: (sql: string) => ({ get: (...args: unknown[]) => { applied++; return db.prepare(sql).get(...args) }, all: (...args: unknown[]) => { applied++; return db.prepare(sql).all(...args) } }) } as unknown as Database.Database
    const compare = settingsMeasure(t => adapters.find(a => a.name === t), tool => { saved++; return stored(tool) })(counted, 'proxmox-axi')
    expect([applied, saved]).toEqual([1, 1])
    settings('proxmox-axi', allowing('proxmox-axi', [first!]))
    expect([compare()!].flat()[0]!.lists.closes).toHaveLength(1); expect([applied, saved]).toEqual([2, 2])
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

// A change of the tool's limits reaches the instances of the roles that hold the level it needs, so the preview names them and the fingerprint covers them.
describe('the instances an operation change reaches', () => {
  const rev = () => revision('tools', 'falcon-axi'), url = '/v1/admin/tools/falcon-axi', kept = { writes: { allowWrites: true, operations: ['host usb'] } }, added = { writes: { allowWrites: true, operations: ['host usb', 'search start'] } }
  const readRoute = 'devices/queries/devices/v1', writeRoute = 'POST devices/entities/devices-actions/v2'
  const saves: Record<string, () => readonly [Method, string, Record<string, unknown>]> = {
    'Safety limits': () => ['PATCH', `${url}/write-access`, { enabled: true, operations: ['host usb', 'search start'], expectedRevision: rev() }],
    'Raw API read routes': () => ['PUT', `${url}/raw-api/routes`, { get: [readRoute, 'alerts/queries/alerts/v2'], write: [writeRoute], expectedRevision: rev() }],
    'Raw API write routes': () => ['PUT', `${url}/raw-api/routes`, { get: [readRoute], write: [writeRoute, 'DELETE alerts/entities/alerts/v1'], expectedRevision: rev() }],
    'Restrict commands': () => ['PATCH', `${url}/restrict-commands`, { restrict: false, expectedRevision: rev() }],
    'Advanced settings': () => ['PATCH', url, { nativeSettings: added, expectedRevision: rev() }],
    'the tool-level credential': () => ['PUT', `${url}/credential`, { value: { ...falconValue, ...added }, expectedRevision: 1, expectedToolRevision: rev() }],
  }
  // The tool-level credential is saved only while the tool has one instance.
  const oneInstance = 'the tool-level credential', levelOf = (kind: string) => kind === 'Raw API read routes' ? 'read' : 'write'
  let lab: string, production: string
  const reach = (levels: Record<string, 'read' | 'write'>, laterLevel: 'none' | 'write' = 'none') => replaceRoleAccess(db, 'responders', { tools: { 'falcon-axi': { laterLevel, rawApi: true, instances: levels } }, sshHosts: {} }, null, 0)
  const holderOf = (kind: string, effect: AccessEffect) => effect.operations[0]!.holders.find(h => h.level === levelOf(kind))!
  const flag = (id: string, column: string, value: number) => db.prepare(`UPDATE credentials SET ${column} = ? WHERE id = ?`).run(value, id)
  beforeEach(() => {
    db.prepare("UPDATE tools SET native_settings = ?, raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'falcon-axi'").run(JSON.stringify(kept), JSON.stringify({ get: [readRoute], write: [writeRoute] }))
    lab = instance('falcon-axi', 'default'); db.exec("INSERT INTO roles (id, name) VALUES ('responders', 'Responders')"); person('ana', 'responders')
  })

  const between: [string, (id: string, first: Record<string, 'write'>) => void, (id: string, first: Record<string, 'write'>) => void][] = [
    ['the role reaches another instance', (_id, first) => reach(first), (id, first) => reach({ ...first, [id]: 'write' })],
    ['an instance the role reaches is enabled', (id, first) => { reach({ ...first, [id]: 'write' }); flag(id, 'enabled', 0) }, id => flag(id, 'enabled', 1)],
    ['an instance the role reaches is unlocked', (id, first) => { reach({ ...first, [id]: 'write' }); flag(id, 'read_only', 1) }, id => flag(id, 'read_only', 0)],
  ]
  // A lock closes writes alone, so a read route reaches a locked instance already and unlocking it changes nothing for the route.
  test.each(Object.keys(saves).flatMap(kind => between.filter(([event]) => !(kind === 'Raw API read routes' && event.endsWith('unlocked'))).map(b => [kind, ...b] as const)))('a save of %s is refused once %s after the preview', async (kind, _event, before, change) => {
    const single = kind === oneInstance, id = single ? lab : production = instance('falcon-axi', 'production'), first: Record<string, 'write'> = single ? {} : { [lab]: 'write' }, names = single ? [] : ['default']
    before(id, first); const [method, target, body] = saves[kind]!(), previewed = await preview(method, target, body), save = async (accessFingerprint: string) => outcome(await send(method, target, { ...body, accessFingerprint }))
    expect(holderOf(kind, previewed).targets).toEqual(names.length ? [reached('Responders', ...names)] : [])
    change(id, first); expect(saves[kind]!()[2]).toEqual(body); expect(await save(previewed.fingerprint)).toBe('ACCESS_PREVIEW_STALE')
    const next = await preview(method, target, body)
    expect(holderOf(kind, next)).toEqual({ level: levelOf(kind), roles: ['Responders'], targets: [reached('Responders', ...names, single ? 'default' : 'production')], later: [], count: 1, people: [named('ana')] })
    if (!single) expect(holderOf(kind, previewed)).toMatchObject({ roles: ['Responders'], count: 1, people: [named('ana')] })
    expect(await save(next.fingerprint)).toBe(200)
  })

  test('unlocking an instance leaves the preview of a read route as it was', async () => {
    production = instance('falcon-axi', 'production'); reach({ [lab]: 'write', [production]: 'write' }); flag(production, 'read_only', 1)
    const [method, target, body] = saves['Raw API read routes']!(), { fingerprint } = await preview(method, target, body)
    flag(production, 'read_only', 0)
    expect(outcome(await send(method, target, { ...body, accessFingerprint: fingerprint }))).toBe(200)
  })

  test.each(Object.keys(saves))('a role with only a level for instances added later holds nothing for a save of %s, and is named apart', async kind => {
    reach({}, 'write'); const effect = await preview(...saves[kind]!())
    expect(holderOf(kind, effect)).toEqual({ level: levelOf(kind), roles: [], targets: [], later: [{ roleId: 'responders', role: 'Responders' }], count: 0, people: [] }); expect(effect.peopleAffected).toBe(0)
    const shown = words(effect); expect(shown).toContain('It will also apply to instances added later, through the role Responders.')
    expect(shown).toMatch(/no role holds Read(?: only or Read)?\/write(?: with raw API calls allowed)? on any instance now\./); expect(shown).not.toContain('once a role gets it')
  })

  test('the roles for instances added later need the level and, for a Raw API route, the checkbox, and a change of them refuses the save', async () => {
    const later = (laterLevel: 'none' | 'read' | 'write', rawApi: boolean) => replaceRoleAccess(db, 'responders', { tools: { 'falcon-axi': { laterLevel, rawApi, instances: { [lab]: 'write' } } }, sshHosts: {} }, null, 0)
    const named = async (kind: string) => holderOf(kind, await preview(...saves[kind]!())).later.map(l => l.role)
    later('read', false); expect([await named('Safety limits'), await named('Raw API read routes')]).toEqual([[], []])
    later('read', true); expect([await named('Raw API read routes'), await named('Raw API write routes')]).toEqual([['Responders'], []])
    later('none', true); const [method, target, body] = saves['Safety limits']!(), { fingerprint } = await preview(method, target, body)
    later('write', true); expect(await named('Safety limits')).toEqual(['Responders'])
    expect(outcome(await send(method, target, { ...body, accessFingerprint: fingerprint }))).toBe('ACCESS_PREVIEW_STALE')
  })

  // The names, levels and people are the same before and after, so only the ids tell the new row from the previewed one.
  const again: [string, () => void][] = [
    ['an instance', () => { db.prepare('DELETE FROM credentials WHERE id = ?').run(lab); lab = instance('falcon-axi', 'default'); reach({ [lab]: 'write' }) }],
    ['a role', () => { db.exec("UPDATE users SET role_id = NULL WHERE id = 'ana'; DELETE FROM roles WHERE id = 'responders'"); role('responders-2', 'Responders', 'falcon-axi', lab, 'write', true); db.exec("UPDATE users SET role_id = 'responders-2' WHERE id = 'ana'") }],
  ]
  const listing: [string, () => readonly [Method, string, Record<string, unknown>]][] = [['an operation change', saves['Safety limits']!], ['a change that lists the instance for each person', () => ['PATCH', url, { enabled: false, expectedRevision: rev() }]]]
  test.each(listing.flatMap(([kind, request]) => again.map(([row, recreate]) => [kind, row, request, recreate] as const)))('%s is refused once %s is deleted and made again under the same name', async (_kind, _row, request, recreate) => {
    reach({ [lab]: 'write' }); const [method, target, body] = request(), first = await preview(method, target, body); expect(first.peopleAffected).toBe(1)
    recreate(); expect(request()[2]).toEqual(body); const next = await preview(method, target, body)
    expect(words(next)).toBe(words(first))
    expect(outcome(await send(method, target, { ...body, accessFingerprint: first.fingerprint }))).toBe('ACCESS_PREVIEW_STALE')
    expect(outcome(await send(method, target, { ...body, accessFingerprint: next.fingerprint }))).toBe(200)
  })

  test.each<[string, () => readonly [Method, string, Record<string, unknown>]]>([
    ['the first tool-level credential, with Safety limits in it', () => ['PUT', `${url}/credential`, { value: { ...falconValue, ...added }, expectedRevision: 0, expectedToolRevision: rev() }]],
    ['a new instance', () => ['POST', `${url}/instances`, { name: 'lab', value: falconValue, expectedToolRevision: rev() }]],
  ])('%s, which a role gets through its level for instances added later, saves with the fingerprint of its preview', async (_name, request) => {
    db.prepare('DELETE FROM credentials WHERE id = ?').run(lab); reach({}, 'write')
    const [method, target, body] = request(), first = await preview(method, target, body), second = await preview(method, target, body), id = (e: AccessEffect) => e.groups[0]!.targets[0]!.targetId
    expect(first.groups).toMatchObject([{ people: [named('ana')], targets: [{ tool: 'falcon-axi', before: null }] }])
    expect(id(first)).not.toBe(id(second)); expect(first.fingerprint).toBe(second.fingerprint)
    expect(outcome(await send(method, target, { ...body, accessFingerprint: first.fingerprint }))).toBe(200)
  })

  test('the page names the instances under each role, and folds a long list', async () => {
    production = instance('falcon-axi', 'production'); reach({ [lab]: 'write', [production]: 'write' })
    const html = async () => confirmationEffectHtml(await preview(...saves['Safety limits']!()), {})
    expect(words(await preview(...saves['Safety limits']!()))).toContain('On 2 instances Responders: default, production'); expect(await html()).toContain('<details open><summary>On 2 instances</summary>')
    const more = Object.fromEntries(Array.from({ length: 9 }, (_, i) => [instance('falcon-axi', `site-${i}`), 'write' as const])); reach({ [lab]: 'write', [production]: 'write', ...more })
    expect(await html()).toContain('<details><summary>On 11 instances</summary>'); expect(await html()).toContain('site-8')
  })

  test('the page escapes the names of roles, instances and hosts', () => {
    const raw = (id: string) => `<b id="${id}">&`, escaped = (id: string) => `&lt;b id=&quot;${id}&quot;&gt;&amp;`
    const holder = { level: 'write' as const, roles: [raw('r')], targets: [{ roleId: 'r', role: raw('r'), reaches: [{ id: 'h', name: raw('h') }] }], later: [{ roleId: 'l', role: raw('l') }], count: 0, people: [] }
    const html = confirmationEffectHtml({ peopleAffected: 0, groups: [], laterInstances: [], fingerprint: '', operations: [{ tool: 'ssh-axi', opened: ['close'], closed: [], depends: [], notes: {}, holders: [holder] }] }, {})
    expect(html).toContain(`held by the role ${escaped('r')},`); expect(html).toContain(`<li>${escaped('r')}: ${escaped('h')}</li>`)
    expect(html).toContain(`to hosts added later, through the role ${escaped('l')}.`); expect(html).not.toContain('<b ')
  })

  test('an edit whose effect could not be worked out still names who could be reached, and where', () => {
    production = instance('falcon-axi', 'production'); reach({ [lab]: 'read', [production]: 'write' })
    const effect = previewAccessChange(db, { kind: 'tool-settings', people: 'nobody', tools: ['falcon-axi'], operations: rawApiRoutesMeasure(() => undefined) }, {}, () => { db.exec("UPDATE tools SET raw_api_routes = '{\"get\":[],\"write\":[]}' WHERE name = 'falcon-axi'") })
    expect(effect.operations).toMatchObject([{ unavailable: expect.any(String), holders: [{ level: 'read', targets: [reached('Responders', 'default', 'production')], later: [], count: 1 }, { level: 'write', targets: [reached('Responders', 'production')], later: [], count: 1 }] }])
  })
})

describe('account capabilities', () => {
  const account = (administrator: boolean, enabled: boolean, breakGlass = false) => ({ administrator, enabled, breakGlass })
  const patch = (input: Record<string, unknown>) => (id: string) => ['PATCH', `/v1/admin/users/${id}`, { ...input, expectedRevision: revision('users', id) }] as const
  const cases: [string, Record<string, number>, (id: string) => readonly [Method, string, Record<string, unknown>], ReturnType<typeof account>, ReturnType<typeof account>, string][] = [
    ['promoting', {}, patch({ administrator: true }), account(false, true), account(true, true), 'gain administrator access'],
    ['demoting', { administrator: 1 }, patch({ administrator: false }), account(true, true), account(false, true), 'lose administrator access'],
    ['disabling', {}, patch({ enabled: false }), account(false, true), account(false, false), 'their account is turned off'],
    ['enabling', { disabled: 1 }, patch({ enabled: true }), account(false, false), account(false, true), 'their account is turned on'],
    ['enabling the administrator account of', { disabled: 1, administrator: 1 }, patch({ enabled: true }), account(true, false), account(true, true), 'their administrator account is turned on'],
    ['promoting the turned-off account of', { disabled: 1 }, patch({ administrator: true }), account(false, false), account(true, false), 'who has access once their account is turned on'],
    ['archiving', {}, id => ['POST', `/v1/admin/users/${id}/archive`, { expectedRevision: revision('users', id) }], account(false, true), account(false, false), 'their account is turned off'],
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

  test('enabling a local account while an SSO provider is enabled promises no sign-in, because its password is refused', async () => {
    person('ana', null, { disabled: 1 }); const effect = await preview(...patch({ enabled: true })('ana'))
    db.exec("INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test', 1)"); db.exec("UPDATE users SET disabled = 0 WHERE id = 'ana'")
    expect(() => localAuthenticationMethod(db, 'ana')).toThrow(expect.objectContaining({ code: 'SIGN_IN_FAILED' }))
    expect(words(effect)).toContain('their account is turned on'); expect(words(effect)).not.toMatch(/sign[- ]in/)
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
