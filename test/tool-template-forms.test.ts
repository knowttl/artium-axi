import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { createAzAdapter } from '../src/server/adapters/az.js'
import { createBeyondtrustAdapter } from '../src/server/adapters/beyondtrust.js'
import { createCheckpointAdapter } from '../src/server/adapters/checkpoint.js'
import { createFalconAdapter } from '../src/server/adapters/falcon.js'
import { createHybridAdapter } from '../src/server/adapters/hybrid.js'
import { createMgAdapter } from '../src/server/adapters/mg.js'
import { createShodanAdapter } from '../src/server/adapters/shodan.js'
import { createSshAdapter } from '../src/server/adapters/ssh.js'
import { createTechnitiumAdapter } from '../src/server/adapters/technitium.js'
import { createTenableAdapter } from '../src/server/adapters/tenable.js'
import { createVectraAdapter } from '../src/server/adapters/vectra.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { browserCookie } from '../src/server/auth/browser.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { seedToolUser } from './fixtures/tokens.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'
import { protectedCommand } from '../src/server/policy/credential-commands.js'
import { namedWriteAllowed, shodanOperationsAllowed, toolWriteCatalogues } from '../src/server/policy/policy.js'
import { commandSettings, toolSettings } from '../src/server/policy/tool-settings.js'
import { confirmationEffectHtml, nobodyAffectedText, type AccessEffectShape } from '../src/views/role-access-changes.js'

// The tool template (proposal section 2.5 and line 826): every tool page renders its forms on the server, and each form posts to its route as the page script would send it.
// Expected words and levels come from the proposal and from the roles the test gives, not from the code that renders them.

type Element = DefaultTreeAdapterMap['element']
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 11).toString('base64') })
const admin = 'synthetic-development-user', maya = 'synthetic-maya'
const hostKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
let directory: string, db: ReturnType<typeof openStore>, app: ReturnType<typeof createAppShell>['app'], reset: () => void
let ids: Record<'lab' | 'production' | 'restricted', string>
let store: ReturnType<typeof createCredentialStore>

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-tool-template-'))
  db = openStore(join(directory, 'artium.db'), key); await seedToolUser(db, { withRole: false })
  store = createCredentialStore(db, key); const sshHosts = new SshHosts(db, key)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; UPDATE tools SET enabled = 1 WHERE name IN ('hybrid-axi', 'ssh-axi');
    INSERT INTO roles (id, name, description) VALUES ('analyst', 'Analyst', 'Investigates detections.'), ('responder', 'Responder', 'Contains incidents.');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, trust_verification, enabled, read_only) VALUES ('build-host', '192.0.2.10', 22, '["${hostKey}"]', '["192.0.2.10"]', 'synthetic-ticket', 1, 0)`)
  sshHosts.replaceCredential('ssh-key', { privateKey: 'CANARY-ssh-private-key' }, 0, admin)
  sshHosts.replaceCredential('root-key', { privateKey: 'CANARY-ssh-root-key' }, 0, admin)
  db.exec("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('build-host', 'synthetic', 'ssh-key', 0)")
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, 'maya.okafor', 'Maya Okafor', 'CANARY-hash', 0)").run(maya)
  db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify({ writes: { allowWrites: true, operations: ['submitUrl'] } }), 'hybrid-axi')
  const create = (name: string) => store.createInstance('hybrid-axi', { name, description: '' }, { apiKey: `CANARY-hybrid-${name}` }, admin, 1000).id
  ids = { lab: create('lab'), production: create('production'), restricted: create('restricted') }
  db.exec('UPDATE credentials SET read_only = 0')
  restrictEveryTool(db)
  // Hybrid Analysis is the tool the forms post to. The others are installed so the Restrict commands preview can ask them what each command needs.
  const source = new EmbeddedSecretSource(store), log = join(directory, 'writes.log')
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [createAzAdapter(source, log), createHybridAdapter(source, log), createMgAdapter(source, log), createShodanAdapter(source), createVectraAdapter(source, log), createCheckpointAdapter(source, log), createSshAdapter(sshHosts, log),
    createFalconAdapter(source, log), createTenableAdapter(source, log), createTechnitiumAdapter(source, log), createBeyondtrustAdapter(source, log)],
    credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {}, sshHosts }).app
  await app.ready()
  reset = createStoreSnapshot(db)
})
beforeEach(() => {
  reset()
  replaceRoleAccess(db, 'analyst', { tools: { 'hybrid-axi': { laterLevel: 'write', rawApi: false, instances: { [ids.production]: 'write', [ids.lab]: 'read' } } }, sshHosts: { 'build-host': { sudo: true } } }, null, 1000)
  replaceRoleAccess(db, 'responder', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'write', [ids.lab]: 'write' } } }, sshHosts: {} }, null, 1000)
  setPersonRole(db, maya, { roleId: 'analyst', ruleId: null })
})
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const headers = () => ({ host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, admin, 'CANARY-csrf').id}; _csrf=CANARY-csrf` })
const nodes = (node: DefaultTreeAdapterMap['node']): Element[] => [...'tagName' in node ? [node] : [], ...'childNodes' in node ? node.childNodes.flatMap(nodes) : []]
const attribute = (element: Element, name: string) => element.attrs.find(a => a.name === name)?.value
const words = (element: Element): string => element.childNodes.map(c => 'value' in c ? c.value : 'tagName' in c ? words(c) : '').join(' ').replace(/\s+/g, ' ').trim()

async function toolPage(path: string) {
  const h = headers(), r = await app.inject({ url: path, headers: h })
  expect(r.statusCode, r.body).toBe(200)
  const all = nodes(parse(r.body))
  const table = (label: string) => { const t = all.find(e => e.tagName === 'table' && attribute(e, 'aria-label') === label); return t && nodes(t).filter(e => e.tagName === 'tr').map(row => row.childNodes.filter((c): c is Element => 'tagName' in c).map(words)) }
  const form = (action: string, button: string) => all.find(e => e.tagName === 'form' && attribute(e, 'action') === action && nodes(e).some(b => b.tagName === 'button' && words(b) === button))
  const tabNav = all.find(e => e.tagName === 'nav' && attribute(e, 'class') === 'tabs')
  return { all, table, form, headers: h, tabs: (tabNav ? nodes(tabNav) : []).filter(e => e.tagName === 'a').map(t => [words(t), attribute(t, 'aria-current')]) }
}

const csrfOf = (p: { all: Element[] }) => attribute(p.all.find(e => e.tagName === 'input' && attribute(e, 'name') === '_csrf')!, 'value')
let previewed: AccessEffectShape | undefined
/** The body the page script sends for a form: named controls, checked boxes only, each `data-type` decoded, plus the confirmation token and the preview's fingerprint. */
async function post(form: Element, h: Record<string, string>, edit: Record<string, string | boolean> = {}) {
  previewed = undefined
  const controls = nodes(form).filter(e => ['input', 'textarea', 'select'].includes(e.tagName) && attribute(e, 'name') && attribute(e, 'disabled') === undefined)
  const body: Record<string, unknown> = {}
  for (const c of controls) {
    const name = attribute(c, 'name')!, type = attribute(c, 'type'), dataType = attribute(c, 'data-type'), override = edit[name]
    const checked = type === 'checkbox' || type === 'radio' ? (typeof override === 'boolean' ? override : attribute(c, 'checked') !== undefined) : undefined
    const value = typeof override === 'string' ? override : c.tagName === 'textarea' ? c.childNodes.map(n => 'value' in n ? n.value : '').join('').replace(/^\n/, '')
      : c.tagName === 'select' ? attribute(nodes(c).find(o => o.tagName === 'option' && attribute(o, 'selected') !== undefined) ?? nodes(c).find(o => o.tagName === 'option')!, 'value') ?? '' : attribute(c, 'value') ?? (type === 'checkbox' ? 'on' : '')
    if (checked === false && dataType !== 'boolean') continue
    body[name] = dataType === 'boolean' ? checked ?? value === 'true' : dataType === 'number' ? Number(value) : dataType === 'lines' ? value.split(/\r?\n/).map(l => l.trim()).filter(Boolean) : value
  }
  const action = attribute(form, 'action')!, method = (attribute(form, 'data-method') ?? 'POST') as 'POST' | 'PATCH' | 'PUT' | 'DELETE', preview = attribute(form, 'data-access-preview')
  if (preview) {
    const twin = await app.inject({ method: 'POST', url: preview, headers: h, payload: body })
    expect(twin.statusCode, twin.body).toBe(200)
    previewed = twin.json()
    body.accessFingerprint = previewed!.fingerprint
  }
  body._confirm = attribute(form, 'data-confirm-token')
  if (attribute(form, 'data-confirm-name')) body._confirmName = attribute(form, 'data-confirm-name')
  return app.inject({ method, url: action, headers: h, payload: body })
}
const hostRow = () => db.prepare("SELECT port, approved_host_keys AS keys, allowed_addresses AS addresses, enabled, read_only AS readOnly FROM ssh_hosts WHERE id = 'build-host'").get() as { port: number, keys: string, addresses: string, enabled: number, readOnly: number }

describe('an ordinary tool', () => {
  test('every tool page has the same four tabs, and the old Write permissions and Raw API addresses open Safety limits', async () => {
    expect((await toolPage('/admin/tools/hybrid-axi')).tabs.map(([t]) => t)).toEqual(['Instances 3', 'Access 2', 'Safety limits', 'Advanced'])
    expect((await toolPage('/admin/tools/ssh-axi')).tabs.map(([t]) => t)).toEqual(['Hosts 1', 'Access 1', 'Safety limits', 'Advanced'])
    for (const old of ['writes', 'raw-api']) expect((await toolPage(`/admin/tools/hybrid-axi?tab=${old}`)).tabs.find(([, selected]) => selected === 'page')?.[0]).toBe('Safety limits')
    const limits = await toolPage('/admin/tools/hybrid-axi?tab=limits')
    expect(limits.all.some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/hybrid-axi/write-access')).toBe(true)
    expect(limits.all.some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/hybrid-axi/raw-api')).toBe(true)
  })

  test('the instance table lists name, status, lock and how many roles reach each instance', async () => {
    const rows = (await toolPage('/admin/tools/hybrid-axi')).table('Hybrid Analysis instances')!
    expect(rows[0]).toEqual(['Instance', 'Status', 'Lock', 'Roles with access', 'Actions'])
    expect(rows.slice(1).map(r => [r[0]!.split(' ')[0], r[2], r[3]])).toEqual([['lab', 'Not locked', '2'], ['production', 'Not locked', '2'], ['restricted', 'Not locked', '0']])
  })

  test('Disable, Enable and Delete in the More menu ask their question once, in the title, and the consequence only says what happens', async () => {
    db.exec(`UPDATE credentials SET enabled = 0 WHERE id = '${ids.lab}'`)
    const p = await toolPage('/admin/tools/hybrid-axi')
    const asked = ['Disable', 'Enable', 'Delete…'].flatMap(b => p.all.filter(e => e.tagName === 'form' && nodes(e).some(n => n.tagName === 'button' && words(n) === b)).map(f => [attribute(f, 'data-confirm-title'), attribute(f, 'data-confirm')]))
    expect(asked.map(([title]) => title)).toEqual(['Disable production?', 'Disable restricted?', 'Enable lab?', 'Delete lab?', 'Delete production?', 'Delete restricted?'])
    expect(asked.filter(([title, consequence]) => consequence!.includes(title!))).toEqual([])
  })

  test('Lock read only in the More menu asks a question, previews the change and locks the instance, and the Access grid then shows read only with why', async () => {
    const p = await toolPage('/admin/tools/hybrid-axi')
    const lock = p.form(`/v1/admin/tools/hybrid-axi/instances/production`, 'Lock read only')!
    expect(attribute(lock, 'data-confirm-title')).toBe('Lock production read only?')
    expect(attribute(lock, 'data-access-preview')).toBe('/v1/admin/tools/hybrid-axi/instances/production/preview/patch')
    const saved = await post(lock, p.headers)
    expect(saved.statusCode, saved.body).toBe(200)
    expect(db.prepare('SELECT read_only FROM credentials WHERE id = ?').get(ids.production)).toEqual({ read_only: 1 })
    const after = await toolPage('/admin/tools/hybrid-axi')
    expect(after.table('Hybrid Analysis instances')![2]![2]).toBe('Locked read only')
    expect(after.form(`/v1/admin/tools/hybrid-axi/instances/production`, 'Unlock')).toBeDefined()
    const grid = (await toolPage('/admin/tools/hybrid-axi?tab=access')).table('Who can use Hybrid Analysis')!
    expect(grid[0]).toEqual(['Role', 'People', 'lab', 'production', 'restricted', 'Actions'])
    expect(grid.find(r => r[0] === 'Responder')![3]).toBe('Read only Role gives read/write. Locked read only for everyone.')
  })

  test('the Access grid shows what each role really gives, links to the role and offers Check a call for one of its people', async () => {
    const p = await toolPage('/admin/tools/hybrid-axi?tab=access')
    const grid = p.table('Who can use Hybrid Analysis')!
    expect(grid.slice(1).map(r => r.slice(0, 5))).toEqual([['Analyst', '1', 'Read only', 'Read/write', 'No access'], ['Responder', '0', 'Read/write', 'Read/write', 'No access']])
    expect(p.all.filter(e => e.tagName === 'a' && attribute(e, 'class')?.includes('row-link')).map(e => attribute(e, 'href'))).toEqual(['/admin/roles/analyst', '/admin/roles/responder'])
    expect(p.all.filter(e => e.tagName === 'a' && words(e) === 'Check a call').map(e => attribute(e, 'href'))).toEqual(['/admin/tools/hybrid-axi?tab=access&sheet=check-analyst'])
    expect(p.all.filter(e => e.tagName === 'form' && attribute(e, 'action')?.includes('/v1/admin/roles'))).toEqual([])
  })

  test('beyond six instances the Access tab lists each role with only the instances it reaches, and keeps Check a call', async () => {
    for (const n of [1, 2, 3, 4]) store.createInstance('hybrid-axi', { name: `extra-${n}`, description: '' }, { apiKey: `CANARY-hybrid-extra-${n}` }, admin, 1000)
    const p = await toolPage('/admin/tools/hybrid-axi?tab=access')
    expect(p.table('Who can use Hybrid Analysis')).toBeUndefined()
    const list = p.all.find(e => e.tagName === 'ul' && attribute(e, 'aria-label') === 'Who can use Hybrid Analysis')!
    const roles = nodes(list).filter(e => e.tagName === 'li').map(li => [words(nodes(li).find(e => e.tagName === 'strong')!), nodes(li).filter(e => e.tagName === 'dt').map(words), nodes(li).filter(e => e.tagName === 'dd').map(words), words(nodes(li).find(e => e.tagName === 'p') ?? li)])
    expect(roles.map(([role, targets, levels]) => [role, targets, levels])).toEqual([
      ['Analyst', ['extra-1', 'extra-2', 'extra-3', 'extra-4', 'lab', 'production'], [...Array(4).fill('Read only Role gives read/write. Locked read only for everyone.'), 'Read only', 'Read/write']],
      ['Responder', ['lab', 'production'], ['Read/write', 'Read/write']]])
    expect(roles.map(r => r[3])).toEqual(['No access to the other instance.', 'No access to the other 5 instances.'])
    expect(nodes(list).filter(e => e.tagName === 'a' && words(e) === 'Check a call').map(e => attribute(e, 'href'))).toEqual(['/admin/tools/hybrid-axi?tab=access&sheet=check-analyst'])
  })

  test('Check a call links to its role by an encoded id, so a role id with & still opens its own picker', async () => {
    db.exec("INSERT INTO roles (id, name, description) VALUES ('synthetic&tab=limits', 'Odd', '')")
    replaceRoleAccess(db, 'synthetic&tab=limits', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.lab]: 'read' } } }, sshHosts: {} }, null, 1000)
    setPersonRole(db, maya, { roleId: 'synthetic&tab=limits', ruleId: null })
    const href = (await toolPage('/admin/tools/hybrid-axi?tab=access')).all.find(e => e.tagName === 'a' && attribute(e, 'aria-label') === 'Check a call for Odd')!
    const opened = await toolPage(attribute(href, 'href')!)
    expect([opened.tabs.find(([, current]) => current === 'page')?.[0], attribute(opened.all.find(e => attribute(e, 'id') === 'sheet-check-synthetic&tab=limits')!, 'open')]).toEqual(['Access 3', ''])
  })

  test('Check a call opens a picker of the role\'s people and the instances it reaches, which works as a plain GET form and opens that person\'s Check a call', async () => {
    db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES ('synthetic-ari', 'ari.mendes', 'Ari Mendes', 'CANARY-hash', 0)").run()
    setPersonRole(db, 'synthetic-ari', { roleId: 'analyst', ruleId: null })
    const p = await toolPage('/admin/tools/hybrid-axi?tab=access&sheet=check-analyst')
    const sheet = p.all.find(e => attribute(e, 'id') === 'sheet-check-analyst')!
    expect(attribute(sheet, 'open')).toBe('')
    const picker = nodes(sheet).find(e => e.tagName === 'form')!
    expect([attribute(picker, 'method'), attribute(picker, 'action'), nodes(picker).some(e => attribute(e, 'disabled') !== undefined)]).toEqual(['get', '/admin/tools/hybrid-axi', false])
    const options = (name: string) => nodes(nodes(picker).find(e => attribute(e, 'name') === name)!).filter(e => e.tagName === 'option').map(o => [attribute(o, 'value'), words(o)])
    expect(options('checkPerson')).toEqual([['synthetic-ari', 'Ari Mendes (ari.mendes)'], [maya, 'Maya Okafor (maya.okafor)']])
    expect(options('check')).toEqual([[`hybrid-axi:${ids.lab}`, 'lab'], [`hybrid-axi:${ids.production}`, 'production']])
    const query = new URLSearchParams({ tab: 'access', checkPerson: maya, check: `hybrid-axi:${ids.production}` })
    const opened = await app.inject({ url: `/admin/tools/hybrid-axi?${query}`, headers: p.headers })
    expect([opened.statusCode, opened.headers.location]).toEqual([302, `/admin/users/${maya}?check=${encodeURIComponent(`hybrid-axi:${ids.production}`)}#check-a-call`])
    const person = nodes(parse((await app.inject({ url: opened.headers.location as string, headers: p.headers })).body))
    const target = person.find(e => e.tagName === 'select' && attribute(e, 'name') === 'target')!
    expect(attribute(nodes(target).find(o => o.tagName === 'option' && attribute(o, 'selected') !== undefined)!, 'value')).toBe(`hybrid-axi:${ids.production}`)
    for (const bad of [{ checkPerson: 'synthetic-nobody', check: `hybrid-axi:${ids.lab}` }, { checkPerson: maya, check: `falcon-axi:${ids.lab}` }, { checkPerson: maya, check: 'hybrid-axi:synthetic-missing-instance' }])
      expect((await app.inject({ url: `/admin/tools/hybrid-axi?${new URLSearchParams(bad)}`, headers: p.headers })).statusCode).toBe(400)
  })

  test('Check a call from the SSH Access grid opens the person with the host chosen and Run a command as the kind of call', async () => {
    const h = headers(), check = 'ssh-axi:build-host'
    const opened = await app.inject({ url: `/admin/tools/ssh-axi?${new URLSearchParams({ tab: 'access', checkPerson: maya, check })}`, headers: h })
    const person = nodes(parse((await app.inject({ url: opened.headers.location as string, headers: h })).body))
    const chosen = (name: string) => attribute(nodes(person.find(e => e.tagName === 'select' && attribute(e, 'name') === name)!).find(o => o.tagName === 'option' && attribute(o, 'selected') !== undefined)!, 'value')
    expect([chosen('target'), chosen('call')]).toEqual([check, 'command'])
  })

  test('the Add instance sheet names the roles that get the new instance and at what level before saving', async () => {
    const p = await toolPage('/admin/tools/hybrid-axi?sheet=add-instance')
    const list = p.all.find(e => attribute(e, 'data-new-instance-roles') !== undefined)!
    expect(nodes(list).filter(e => e.tagName === 'li').map(words)).toEqual(['Analyst Read/write (starts locked read only)'])
  })
})

describe('Restrict commands', () => {
  // The Hybrid Analysis commands its write operations gate, from its inventory. A transfer runs `hash file` and `report file`.
  const hybridWrites = ['hash file', 'hunting matches', 'hunting yara create', 'hunting yara delete', 'hunting yara update', 'quick-scan submit', 'report file', 'submit dropped-file', 'submit file', 'submit url']
  const sorted = (o: { opened: string[], closed: string[] }) => ({ ...o, opened: [...o.opened].sort(), closed: [...o.closed].sort() })
  const mayaPerson = { id: maya, username: 'maya.okafor', displayName: 'Maya Okafor' }, reached = { count: 1, people: [mayaPerson] }, nobody = { count: 0, people: [] }
  const reaching = (role: string, ...names: string[]) => ({ roleId: expect.any(String) as string, role, reaches: names.map(name => ({ id: expect.any(String) as string, name })) })
  const opening = (opened: string[]) => [{ tool: 'hybrid-axi', opened, closed: [], depends: [], settingChanges: [], notes: {}, holders: [{ level: 'write', roles: ['Analyst', 'Responder'], targets: [reaching('Analyst', 'production'), reaching('Responder', 'lab', 'production')], later: [{ roleId: 'analyst', role: 'Analyst' }], ...reached }] }]
  const restricted = () => db.prepare("SELECT restrict_commands AS restrict, native_settings AS settings FROM tools WHERE name = 'hybrid-axi'").get() as { restrict: number, settings: string }
  const switchForm = (p: Awaited<ReturnType<typeof toolPage>>) => p.form('/v1/admin/tools/hybrid-axi/restrict-commands', 'Restrict commands')
  const writeForm = (p: Awaited<ReturnType<typeof toolPage>>) => p.all.find(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/hybrid-axi/write-access')
  const headerBadges = (all: Element[]) => nodes(all.find(e => e.tagName === 'code' && words(e).startsWith('hybrid-axi ·'))!.parentNode as Element).filter(e => e.tagName === 'span' && attribute(e, 'class')?.includes('badge')).map(words)

  test('Safety limits opens with one Restrict commands switch, and turning it off previews who gains what, hides the limits and keeps their stored values', async () => {
    db.prepare("UPDATE tools SET native_settings = '{}' WHERE name = 'hybrid-axi'").run()
    const on = await toolPage('/admin/tools/hybrid-axi?tab=limits'), toggle = switchForm(on)!
    const panels = on.all.filter(e => e.tagName === 'h2' || e.tagName === 'h3').map(words)
    expect(panels.slice(panels.indexOf('Restrict commands') + 1, panels.indexOf('Restrict commands') + 3)).toEqual(['Show secrets', 'Write access'])
    expect(attribute(nodes(toggle).find(e => e.tagName === 'button')!, 'aria-checked')).toBe('true')
    expect(attribute(toggle, 'data-confirm-title')).toBe('Turn off Restrict commands for Hybrid Analysis?')
    expect(attribute(toggle, 'data-access-preview')).toBe('/v1/admin/tools/hybrid-axi/restrict-commands/preview/patch')
    expect(writeForm(on)).toBeDefined()
    const stored = restricted().settings, off = await post(toggle, on.headers)
    expect(off.statusCode, off.body).toBe(200)
    // Analyst gives Read/write on production, which the stored limits held to read only.
    expect(previewed!.peopleAffected).toBe(1)
    expect(previewed!.operations!.map(sorted)).toEqual(opening(hybridWrites))
    expect(restricted()).toEqual({ restrict: 0, settings: stored })
    expect(db.prepare("SELECT action, tool FROM audit WHERE event = 'admin-change' AND action LIKE 'set-tool-restrict-commands-%'").all()).toEqual([{ action: 'set-tool-restrict-commands-off', tool: 'hybrid-axi' }])

    const after = await toolPage('/admin/tools/hybrid-axi?tab=limits'), text = words(after.all.find(e => e.tagName === 'main')!)
    expect(writeForm(after)).toBeUndefined()
    expect(text).toContain('Off. Hybrid Analysis\'s own permissions decide, and commands that handle credentials stay limited.')
    expect(text).toContain('A command that only sets a password or key, such as creating a user with a password, is allowed for Read/write and follows the vendor\'s permissions.')
    expect(text).not.toContain('Limits apply to everyone')
    expect(headerBadges(after.all)).toContain('Restrict commands off')
    expect((await toolPage('/admin/tools')).table('Tools')!.find(r => r[0]!.includes('hybrid-axi'))![4]).toBe('Restrict commands off')
    expect((await toolPage('/admin/tools/hybrid-axi?tab=access')).table('Who can use Hybrid Analysis')!.find(r => r[0] === 'Analyst')![3]).toBe('Read/write')

    const back = switchForm(after)!
    expect(attribute(back, 'data-confirm-title')).toBe('Turn on Restrict commands for Hybrid Analysis?')
    expect((await post(back, after.headers)).statusCode).toBe(200)
    expect(previewed!.operations!.map(sorted)).toEqual([{ ...opening([])[0], closed: hybridWrites }])
    expect(restricted()).toEqual({ restrict: 1, settings: stored })
    expect(writeForm(await toolPage('/admin/tools/hybrid-axi?tab=limits'))).toBeDefined()
    expect(headerBadges((await toolPage('/admin/tools/hybrid-axi')).all)).not.toContain('Restrict commands off')
  })

  test('with writes partly open, the preview names only the commands that open, says who holds Read/write, and never says nobody changes', async () => {
    const on = await toolPage('/admin/tools/hybrid-axi?tab=limits'), opened = hybridWrites.filter(c => c !== 'submit url')
    expect((await post(switchForm(on)!, on.headers)).statusCode).toBe(200)
    expect(previewed!.operations!.map(sorted)).toEqual(opening(opened))
    const shown = confirmationEffectHtml({ ...previewed!, groups: [], peopleAffected: 0 }, { 'hybrid-axi': 'Hybrid Analysis' })
    expect(shown).not.toContain(nobodyAffectedText)
    expect(shown).toContain(`${opened.length} commands become allowed`)
    expect(shown).toContain('Read/write is held by the roles Analyst, Responder, 1 person.')
    for (const o of opened) expect(shown).toContain(`<code>${o}</code>`)
  })

  test('with Raw API on, the Raw API settings stay shown and editable under Limits that still apply, and the limits with no effect are hidden', async () => {
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', restrict_commands = 0 WHERE name = 'hybrid-axi'").run()
    const p = await toolPage('/admin/tools/hybrid-axi?tab=limits'), still = p.all.find(e => attribute(e, 'data-limits-still-apply') !== undefined)!
    expect(words(nodes(still).find(e => e.tagName === 'h2')!)).toBe('Limits that still apply')
    expect(words(still)).toContain('Raw API calls still follow the Raw API settings below.')
    expect(nodes(still).some(e => e.tagName === 'form' && attribute(e, 'action')?.startsWith('/v1/admin/tools/hybrid-axi/raw-api'))).toBe(true)
    expect(writeForm(p)).toBeUndefined()
    expect(words(p.all.find(e => e.tagName === 'main')!)).not.toContain('Limits apply to everyone')
  })

  test('a tool with commands that handle credentials keeps its write settings editable under Limits that still apply, and lists those commands', async () => {
    db.prepare("UPDATE tools SET restrict_commands = 0 WHERE name = 'vectra-axi'").run()
    const p = await toolPage('/admin/tools/vectra-axi?tab=limits'), still = p.all.find(e => attribute(e, 'data-limits-still-apply') !== undefined)!
    expect(words(still)).toContain('The write settings below still decide the commands that handle credentials')
    const listed = nodes(nodes(still).find(e => e.tagName === 'details' && words(e).startsWith('Commands that handle credentials ('))!).filter(e => e.tagName === 'code').map(words)
    expect(listed.length).toBeGreaterThan(0)
    for (const c of listed) expect(protectedCommand('vectra-axi', c)).toBe(true)
    expect(nodes(still).some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/vectra-axi/write-access')).toBe(true)
  })

  test('unreadable Azure settings refuse Safety limits and survive an Enabled form opened before the damage', async () => {
    const url = '/admin/tools/az-axi?tab=limits'
    db.exec("UPDATE tools SET restrict_commands = 0, enabled = 0 WHERE name = 'az-axi'")
    const page = await toolPage(url), toggle = page.form('/v1/admin/tools/az-axi', 'Enabled')!
    const body = { _csrf: csrfOf(page), enabled: true, expectedRevision: Number(attribute(nodes(toggle).find(e => attribute(e, 'name') === 'expectedRevision')!, 'value')) }
    const preview = () => app.inject({ method: 'POST', url: attribute(toggle, 'data-access-preview')!, headers: page.headers, payload: body })
    const before = await preview()
    expect(before.statusCode, before.body).toBe(200)
    db.exec("UPDATE tools SET native_settings = 'null' WHERE name = 'az-axi'")
    const limits = await app.inject({ url, headers: page.headers }), after = await preview()
    const saved = await app.inject({ method: 'PATCH', url: attribute(toggle, 'action')!, headers: page.headers, payload: { ...body, accessFingerprint: before.json().fingerprint, _confirm: attribute(toggle, 'data-confirm-token') } })
    expect(db.prepare("SELECT native_settings, enabled FROM tools WHERE name = 'az-axi'").get()).toEqual({ native_settings: 'null', enabled: 0 })
    expect(limits.statusCode).toBe(500)
    for (const response of [after, saved]) expect(response.json().error).toMatchObject({ code: 'INTERNAL_ERROR', message: 'The stored tool settings are not a JSON object.' })
  })

  test('the Azure Enabled form preserves the stored settings text when no subscriptions are specified', async () => {
    const stored = '{ "showSecrets": false, "allowWrites": true }'
    db.prepare("UPDATE tools SET restrict_commands = 0, enabled = 0, native_settings = ? WHERE name = 'az-axi'").run(stored)
    const page = await toolPage('/admin/tools/az-axi?tab=limits')
    const saved = await post(page.form('/v1/admin/tools/az-axi', 'Enabled')!, page.headers)
    expect(saved.statusCode, saved.body).toBe(200)
    expect(db.prepare("SELECT native_settings, enabled FROM tools WHERE name = 'az-axi'").get()).toEqual({ native_settings: stored, enabled: 1 })
  })

  test('Azure lists the writes a stored subscription list limits, without a write switch that decides nothing there', async () => {
    const shown = async (settings: Record<string, unknown>) => {
      db.prepare("UPDATE tools SET restrict_commands = 0, native_settings = ? WHERE name = 'az-axi'").run(JSON.stringify(settings))
      const p = await toolPage('/admin/tools/az-axi?tab=limits'), still = p.all.find(e => attribute(e, 'data-limits-still-apply') !== undefined)!
      expect(nodes(still).some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/az-axi/write-access')).toBe(false)
      return words(still)
    }
    const limited = await shown({ subscriptions: ['synthetic'] })
    expect(limited).toContain('The commands that read a stored setting keep it, set in Advanced.')
    expect(limited).toContain('Stored subscriptions: 1, and it may change only that one.')
    const open = await shown({})
    expect(open).not.toContain('Commands that read a stored setting')
    expect(open).toContain('Azure decides which scopes it may change with it off')
    expect(words((await toolPage('/admin/tools/az-axi?tab=advanced')).all.find(e => e.tagName === 'main')!)).toContain('Azure decides which scopes they may change while it is off')
  })

  test('the write settings and the Advanced tab claim to decide every write only while Restrict commands is on', async () => {
    const texts = async () => {
      const limits = await toolPage('/admin/tools/vectra-axi?tab=limits'), advanced = await toolPage('/admin/tools/vectra-axi?tab=advanced')
      const form = limits.all.find(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/vectra-axi/write-access')!
      return { save: attribute(form, 'data-confirm')!, limits: words(limits.all.find(e => e.tagName === 'main')!), advanced: words(advanced.all.find(e => e.tagName === 'main')!) }
    }
    const on = await texts()
    expect(on.save).toContain('Passthrough writes follow their own access rules.')
    expect(on.limits).toContain('No operations are enabled by this setting.')
    expect(on.advanced).toContain('Omitting write settings disables the permissions those settings control.')
    expect(on.advanced).toContain('Current: named write permissions off.')
    db.prepare("UPDATE tools SET restrict_commands = 0 WHERE name = 'vectra-axi'").run()
    const off = await texts()
    expect(off.save).toBe('These settings decide only the commands and operations listed under Limits that still apply. Other native settings stay unchanged. This change is audited.')
    expect(off.limits).not.toContain('No operations are enabled by this setting.')
    expect(off.limits).toContain('Other named commands follow the role\'s level and the vendor\'s permissions, within the budgets and scopes set in Advanced. Raw API calls follow their own settings.')
    expect(off.advanced).toContain('the vendor\'s own permissions decide most named commands. Omitting write settings can still block the commands Safety limits lists under Limits that still apply. Use Safety limits')
    expect(off.advanced).toContain('Current: Restrict commands off.')
  })

  test('with Restrict commands off, a write switch promises no effect, because Allow deletes for BeyondTrust has none', async () => {
    const operations = [...toolWriteCatalogues['beyondtrust-axi']!], stored = (allowDeletes: boolean) => ({ writes: { allowWrites: true, operations, allowDeletes } })
    const deletes = operations.filter(op => op.endsWith('.delete')).map(op => op.replaceAll('.', ' ')); expect(deletes.length).toBeGreaterThan(0)
    const applied = (allowDeletes: boolean, unrestricted: boolean) => new Set(deletes.map(c => (commandSettings('beyondtrust-axi', stored(allowDeletes), unrestricted, [c]).writes as { allowDeletes: boolean }).allowDeletes))
    expect([applied(false, false), applied(true, false)]).toEqual([new Set([false]), new Set([true])])
    expect([applied(false, true), applied(true, true)]).toEqual([new Set([true]), new Set([true])])
    db.prepare("UPDATE tools SET restrict_commands = 0, native_settings = ? WHERE name = 'beyondtrust-axi'").run(JSON.stringify(stored(true)))
    // Its credential commands only set a password, so no stored write setting still applies and the page shows none.
    expect((await toolPage('/admin/tools/beyondtrust-axi?tab=limits')).all.some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/beyondtrust-axi/write-access')).toBe(false)
    db.prepare("UPDATE tools SET restrict_commands = 0, native_settings = ? WHERE name = 'technitium-axi'").run(JSON.stringify(Object.fromEntries(['writes', 'hostWrites'].map(k => [k, { allowWrites: true, operations: [...toolWriteCatalogues['technitium-axi']!] }]))))
    const p = await toolPage('/admin/tools/technitium-axi?tab=limits'), form = p.all.find(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/technitium-axi/write-access')!
    expect(words(nodes(form).find(e => e.tagName === 'label' && words(e).startsWith('Allow writes'))!)).toBe('Allow writes On. While Restrict commands is off, this can only affect the commands and operations listed above.')
  })

  test('the Advanced tab says that a removed Shodan settings object blocks its commands, and it does', async () => {
    const save = (settings: object) => db.prepare("UPDATE tools SET restrict_commands = 0, native_settings = ? WHERE name = 'shodan-axi'").run(JSON.stringify(settings))
    const allowed = () => { const { native } = toolSettings(db, 'shodan-axi'); return [shodanOperationsAllowed(native, 'writes', ['OP-013']), shodanOperationsAllowed(native, 'scans', ['OP-009'])] }
    save({ writes: { maxRequests: 10 }, scans: { maxCredits: 1 } })
    expect(allowed()).toEqual([true, true])
    save({ writes: { maxRequests: 10 } })
    expect(allowed()).toEqual([true, false])
    const advanced = words((await toolPage('/admin/tools/shodan-axi?tab=advanced')).all.find(e => e.tagName === 'main')!)
    expect(advanced).toContain('Omitting the sessions, scans, writes or exports object blocks every command of that kind.')
  })

  test('Check Point event actions run with Allow writes off while Restrict commands is off, and the write settings say so', async () => {
    const event = 'event.action.synthetic', runs = () => namedWriteAllowed('checkpoint-axi', event, toolSettings(db, 'checkpoint-axi', ['event action']).native)
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'checkpoint-axi'").run(JSON.stringify({ writes: { allowWrites: false, operations: [event] } }))
    expect(runs()).toBe(false)
    db.prepare("UPDATE tools SET restrict_commands = 0 WHERE name = 'checkpoint-axi'").run()
    expect(runs()).toBe(true)
    const limits = await toolPage('/admin/tools/checkpoint-axi?tab=limits'), form = limits.all.find(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/checkpoint-axi/write-access')!
    expect(attribute(form, 'data-confirm')).toBe('The selected event actions can run whether Allow writes is on or off. The other write settings decide nothing while Restrict commands is off. Other native settings stay unchanged. This change is audited.')
    expect(words(form)).toContain('Off. Decides nothing while Restrict commands is off. The selected event actions can run either way.')
    expect(words(form)).toContain('Unselected event actions stay blocked.')
    db.prepare("UPDATE tools SET native_settings = '{}' WHERE name = 'checkpoint-axi'").run()
    expect(runs()).toBe(false)
  })

  test('Shodan has no write settings but its allowed operations change, so it gets the switch, and its notifier operations that set secrets stay refused', async () => {
    db.prepare("UPDATE tools SET restrict_commands = 0, native_settings = ? WHERE name = 'shodan-axi'").run(JSON.stringify({ writes: { maxRequests: 10 } }))
    const p = await toolPage('/admin/tools/shodan-axi?tab=limits'), still = p.all.find(e => attribute(e, 'data-limits-still-apply') !== undefined)!
    expect(p.all.some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/shodan-axi/restrict-commands')).toBe(true)
    const refused = nodes(nodes(still).find(e => e.tagName === 'details' && words(e).startsWith('Commands still refused'))!).filter(e => e.tagName === 'code').map(words)
    expect(refused).toEqual(expect.arrayContaining(['notifier create (OP-027)', 'notifier update (OP-030)']))
    expect(refused).not.toContain('alert create (OP-013)')
    expect((await toolPage('/admin/tools/ldap-axi?tab=limits')).all.some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/ldap-axi/restrict-commands')).toBe(false)
  })

  test('commands whose operations are stored under a write switch that is off are named as newly allowed, and Read/write holders count only people not archived', async () => {
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'hybrid-axi'").run(JSON.stringify({ writes: { allowWrites: false, operations: ['submitUrl'] } }))
    db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change, role_id, disabled, archived_at) VALUES ('synthetic-archived', 'archived.person', 'Archived Person', 'CANARY-hash', 0, 'responder', 1, 1)").run()
    const on = await toolPage('/admin/tools/hybrid-axi?tab=limits')
    expect((await post(switchForm(on)!, on.headers)).statusCode).toBe(200)
    expect(previewed!.operations!.map(sorted)).toEqual(opening(hybridWrites))
    expect(confirmationEffectHtml({ ...previewed!, operations: [{ ...previewed!.operations![0]!, opened: ['submit url'] }] }, {})).toContain('1 command becomes allowed')
  })

  test('the holders leave out disabled people, a disabled tool, a disabled or locked instance for writes, and a locked or disabled SSH host', async () => {
    let shown = ''
    const preview = async (tool: string) => {
      const page = await toolPage(`/admin/tools/${tool}`), revision = (await app.inject({ url: `/v1/admin/tools/${tool}`, headers: page.headers })).json().revision as number
      const r = await app.inject({ method: 'POST', url: `/v1/admin/tools/${tool}/restrict-commands/preview/patch`, headers: page.headers, payload: { _csrf: csrfOf(page), restrict: false, expectedRevision: revision } })
      expect(r.statusCode, r.body).toBe(200); shown = confirmationEffectHtml(r.json() as AccessEffectShape, {}); return (r.json() as AccessEffectShape).operations![0]!.holders
    }
    replaceRoleAccess(db, 'analyst', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'write' } } }, sshHosts: { 'build-host': { sudo: true } } }, null, 1000)
    db.prepare("DELETE FROM role_instance_levels WHERE role_id = 'responder'").run(); db.prepare("DELETE FROM role_tool_access WHERE role_id = 'responder'").run()
    expect(await preview('hybrid-axi')).toEqual([{ level: 'write', roles: ['Analyst'], targets: [reaching('Analyst', 'production')], later: [], ...reached }])
    db.prepare('UPDATE users SET disabled = 1 WHERE id = ?').run(maya)
    expect(await preview('hybrid-axi')).toEqual([{ level: 'write', roles: ['Analyst'], targets: [reaching('Analyst', 'production')], later: [], ...nobody }])
    db.prepare('UPDATE users SET disabled = 0 WHERE id = ?').run(maya)
    for (const lock of ['read_only = 1', 'enabled = 0']) {
      db.prepare(`UPDATE credentials SET ${lock} WHERE id = ?`).run(ids.production)
      expect(await preview('hybrid-axi'), lock).toEqual([{ level: 'write', roles: [], targets: [], later: [], ...nobody }])
      db.prepare('UPDATE credentials SET read_only = 0, enabled = 1 WHERE id = ?').run(ids.production)
    }
    const ssh = (...names: string[]) => [{ level: 'write', roles: ['Analyst'], targets: [reaching('Analyst', ...names)], later: [], ...reached }]
    expect(await preview('ssh-axi')).toEqual(ssh('build-host'))
    db.exec("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('build-host', 'root', 'root-key', 1)")
    expect(await preview('ssh-axi')).toEqual(ssh('build-host with and without sudo'))
    expect(shown).toContain('<summary>On 1 host</summary>'); expect(shown).toContain('<li>Analyst: build-host with and without sudo</li>')
    db.exec("UPDATE role_ssh_hosts SET sudo = 0 WHERE role_id = 'analyst'"); expect(await preview('ssh-axi')).toEqual(ssh('build-host'))
    db.exec("DELETE FROM ssh_bindings WHERE host_id = 'build-host' AND sudo = 0"); expect(await preview('ssh-axi')).toEqual([{ level: 'write', roles: [], targets: [], later: [], ...nobody }])
    db.exec("UPDATE role_ssh_hosts SET sudo = 1 WHERE role_id = 'analyst'"); expect(await preview('ssh-axi')).toEqual(ssh('build-host with sudo'))
    for (const lock of ['read_only = 1', 'enabled = 0']) {
      db.prepare(`UPDATE ssh_hosts SET ${lock} WHERE id = 'build-host'`).run()
      expect(await preview('ssh-axi'), lock).toEqual([{ level: 'write', roles: [], targets: [], later: [], ...nobody }])
      db.prepare("UPDATE ssh_hosts SET read_only = 0, enabled = 1 WHERE id = 'build-host'").run()
    }
    db.prepare("UPDATE tools SET enabled = 0 WHERE name = 'hybrid-axi'").run()
    expect(await preview('hybrid-axi')).toEqual([{ level: 'write', roles: [], targets: [], later: [], ...nobody }])
  })

  test('a preview made before a role gains Read/write on the tool is refused, because the holders are part of what was previewed', async () => {
    const on = await toolPage('/admin/tools/hybrid-axi?tab=limits'), toggle = switchForm(on)!
    const body = { _csrf: csrfOf(on), restrict: false, expectedRevision: Number(attribute(nodes(toggle).find(e => attribute(e, 'name') === 'expectedRevision')!, 'value')) }
    const twin = await app.inject({ method: 'POST', url: attribute(toggle, 'data-access-preview')!, headers: on.headers, payload: body })
    expect(twin.statusCode, twin.body).toBe(200)
    db.exec("INSERT INTO roles (id, name, description) VALUES ('auditor', 'Auditor', 'Reviews.')")
    replaceRoleAccess(db, 'auditor', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.lab]: 'write' } } }, sshHosts: {} }, null, 1000)
    const stale = await app.inject({ method: 'PATCH', url: attribute(toggle, 'action')!, headers: on.headers, payload: { ...body, accessFingerprint: twin.json().fingerprint, _confirm: attribute(toggle, 'data-confirm-token') } })
    expect(stale.statusCode, stale.body).toBe(409)
    expect(restricted().restrict).toBe(1)
  })

  test('the preview names Read only holders where an opened command reads, a Microsoft Graph write bound to a pack opens with the pack, and an SSH role reaches through its hosts', async () => {
    const tenant = store.createInstance('mg-axi', { name: 'tenant', description: '' }, { auth: 'secret', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', clientSecret: 'CANARY-secret' }, admin, 1000).id
    replaceRoleAccess(db, 'responder', { tools: { 'mg-axi': { laterLevel: 'none', rawApi: false, instances: { [tenant]: 'read' } } }, sshHosts: {} }, null, 1000)
    db.prepare("UPDATE tools SET enabled = 1 WHERE name = 'mg-axi'").run()
    const preview = async (tool: string) => {
      const page = await toolPage(`/admin/tools/${tool}`), revision = (await app.inject({ url: `/v1/admin/tools/${tool}`, headers: page.headers })).json().revision as number
      const r = await app.inject({ method: 'POST', url: `/v1/admin/tools/${tool}/restrict-commands/preview/patch`, headers: page.headers, payload: { _csrf: csrfOf(page), restrict: false, expectedRevision: revision } })
      expect(r.statusCode, r.body).toBe(200); return (r.json() as AccessEffectShape).operations![0]!
    }
    const mg = await preview('mg-axi')
    expect(mg.opened).toEqual(expect.arrayContaining(['mail message list', 'mail message trash']))
    expect(mg.notes['mail message trash']).toBe('Needs the mail pack: off before, on after.')
    expect(mg.holders).toEqual([{ level: 'read', roles: ['Responder'], targets: [reaching('Responder', 'tenant')], later: [], ...nobody }, { level: 'write', roles: [], targets: [], later: [], ...nobody }])
    expect(confirmationEffectHtml({ ...previewed!, groups: [], peopleAffected: 0, operations: [mg] } as AccessEffectShape, {})).toContain('Reads: Read only or Read/write is held by the role Responder, 0 people.')
    expect((await preview('ssh-axi')).holders).toEqual([{ level: 'write', roles: ['Analyst'], targets: [reaching('Analyst', 'build-host')], later: [], ...reached }])
  })

  test('the preview explains the settings a command also needs: Falcon RTR, Check Point event actions and both Technitium write lists', async () => {
    const preview = async (tool: string, settings: unknown) => {
      db.prepare('UPDATE tools SET native_settings = ?, enabled = 1 WHERE name = ?').run(JSON.stringify(settings), tool)
      const page = await toolPage(`/admin/tools/${tool}`), revision = (await app.inject({ url: `/v1/admin/tools/${tool}`, headers: page.headers })).json().revision as number
      const r = await app.inject({ method: 'POST', url: `/v1/admin/tools/${tool}/restrict-commands/preview/patch`, headers: page.headers, payload: { _csrf: csrfOf(page), restrict: false, expectedRevision: revision } })
      expect(r.statusCode, r.body).toBe(200); return (r.json() as AccessEffectShape).operations![0]!
    }
    // The legacy write switch already allows rtr run, so it does not open. RTR itself is the vendor tool's setting, explained next to it.
    const falcon = await preview('falcon-axi', { allowWrites: true, rtr: { enabled: false } })
    expect(falcon.opened).not.toContain('rtr run')
    expect(falcon.notes['rtr run']).toContain('RTR off, 0 commands before, RTR on, 15 commands after.')
    // A stored event action becomes active once the write switch no longer decides, and which one runs depends on the action named.
    const checkpoint = await preview('checkpoint-axi', { writes: { allowWrites: false, operations: ['event.action.synthetic'] } })
    expect(checkpoint.depends).toContain('event action')
    expect(checkpoint.notes['event action']).toContain('Allowed event actions: none before, event.action.synthetic after.')
    expect(checkpoint.opened).not.toContain('event.action.synthetic')
    const tenable = await preview('tenable-axi', { writes: { allowWrites: false, operations: ['raw-write'] } })
    expect(tenable.opened).not.toContain('raw write')
    expect(tenable.settingChanges).toEqual([])
    expect(tenable.notes['raw write']).toBeUndefined()
    // One write list on its own opens nothing today, and the command is named, not its operation code.
    const technitium = await preview('technitium-axi', { writes: { allowWrites: true, operations: ['OP-003'] }, hostWrites: { allowWrites: false, operations: [] } })
    expect(technitium.depends.length).toBeGreaterThan(0)
    expect([...technitium.opened, ...technitium.depends].every(c => !/^OP-\d{3}$/.test(c) && !c.includes('allowWrites'))).toBe(true)
  })

  test('a tool the switch changes nothing for, such as REST or LDAP, has no switch, no Restrict commands off badge and its usual write panel, and the route refuses it', async () => {
    db.prepare("UPDATE tools SET restrict_commands = 0, enabled = 1 WHERE name IN ('rest-axi', 'ldap-axi')").run()
    for (const tool of ['rest-axi', 'ldap-axi']) {
      const p = await toolPage(`/admin/tools/${tool}?tab=limits`)
      expect(p.all.some(e => e.tagName === 'form' && attribute(e, 'action') === `/v1/admin/tools/${tool}/restrict-commands`)).toBe(false)
      expect(p.all.some(e => attribute(e, 'data-limits-still-apply') !== undefined)).toBe(false)
      expect(words(p.all.find(e => e.tagName === 'main')!)).not.toContain('Restrict commands off')
      const r = await app.inject({ method: 'POST', url: `/v1/admin/tools/${tool}/restrict-commands/preview/patch`, headers: p.headers, payload: { _csrf: csrfOf(p), restrict: true, expectedRevision: 1 } })
      expect(r.statusCode, r.body).toBe(400)
      expect(r.json().error.message).toContain('changes nothing for')
    }
    expect((await toolPage('/admin/tools')).table('Tools')!.find(r => r[0]!.includes('rest-axi'))![4]).not.toBe('Restrict commands off')
  })

  test('Shodan with nothing stored opens nothing with Restrict commands off, so it stays read only with no badge', async () => {
    db.prepare("UPDATE tools SET restrict_commands = 0, enabled = 1, native_settings = '{}' WHERE name = 'shodan-axi'").run()
    expect((await app.inject({ url: '/v1/admin/tools/shodan-axi', headers: headers() })).json()).toMatchObject({ readOnly: true, commandsUnrestricted: false })
    expect((await toolPage('/admin/tools')).table('Tools')!.find(r => r[0]!.includes('shodan-axi'))![4]).not.toBe('Restrict commands off')
  })

  test('Shodan with a writes settings object and Restrict commands off is not called read only on the Tools list, the header or in the API', async () => {
    db.prepare("UPDATE tools SET restrict_commands = 0, enabled = 1, native_settings = ? WHERE name = 'shodan-axi'").run(JSON.stringify({ writes: { maxRequests: 10 } }))
    const api = await app.inject({ url: '/v1/admin/tools/shodan-axi', headers: headers() })
    expect(api.json()).toMatchObject({ readOnly: false, commandsUnrestricted: true })
    expect((await toolPage('/admin/tools')).table('Tools')!.find(r => r[0]!.includes('shodan-axi'))![4]).toBe('Restrict commands off')
    expect(words((await toolPage('/admin/tools/shodan-axi')).all.find(e => e.tagName === 'main')!)).not.toContain('Always read-only')
    db.prepare("UPDATE tools SET restrict_commands = 1 WHERE name = 'shodan-axi'").run()
    expect((await app.inject({ url: '/v1/admin/tools/shodan-axi', headers: headers() })).json().readOnly).toBe(true)
  })

  test('Kubernetes keeps its limits and says why, with no switch to turn them off', async () => {
    const p = await toolPage('/admin/tools/kubernetes-axi?tab=limits')
    expect(p.all.some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/kubernetes-axi/restrict-commands')).toBe(false)
    expect(words(p.all.find(e => e.tagName === 'main')!)).toContain('Kubernetes keeps these limits whatever Restrict commands says')
    const revision = (db.prepare("SELECT revision FROM tools WHERE name = 'kubernetes-axi'").get() as { revision: number }).revision
    const r = await app.inject({ method: 'POST', url: '/v1/admin/tools/kubernetes-axi/restrict-commands/preview/patch', headers: p.headers, payload: { restrict: false, expectedRevision: revision, _csrf: attribute(p.all.find(e => e.tagName === 'input' && attribute(e, 'name') === '_csrf')!, 'value') } })
    expect(r.json()).toMatchObject({ error: { code: 'INVALID_INPUT' } })
  })
})

describe('SSH, on the same template', () => {
  test('the Edit sheet posts one key or address per line as lists and the limits as numbers, and the host is saved with them', async () => {
    const p = await toolPage('/admin/tools/ssh-axi?sheet=edit-build-host')
    const edit = p.form('/v1/admin/ssh/hosts', 'Save host')!
    expect(nodes(edit).find(e => e.tagName === 'details' && attribute(e, 'class')?.includes('connection-details'))).toBeDefined()
    const saved = await post(edit, p.headers, { port: '2222', allowedAddresses: '192.0.2.10\n\n192.0.2.11\n', commandSeconds: '30' })
    expect(saved.statusCode, saved.body).toBe(200)
    const row = hostRow()
    expect([row.port, JSON.parse(row.keys), JSON.parse(row.addresses)]).toEqual([2222, [hostKey], ['192.0.2.10', '192.0.2.11']])
  })

  test('Lock in the More menu blocks commands and keeps the host as it was', async () => {
    const p = await toolPage('/admin/tools/ssh-axi')
    const lock = p.form('/v1/admin/ssh/hosts', 'Lock: block commands')!
    expect(attribute(lock, 'data-confirm-title')).toBe('Lock build-host?')
    const saved = await post(lock, p.headers)
    expect(saved.statusCode, saved.body).toBe(200)
    expect(hostRow()).toEqual({ port: 22, keys: JSON.stringify([hostKey]), addresses: '["192.0.2.10"]', enabled: 1, readOnly: 1 })
    expect((await toolPage('/admin/tools/ssh-axi')).table('SSH hosts')![1]![2]).toBe('Locked: commands blocked')
  })

  test('the Accounts sheet saves a sudo account, and the confirmation previews who gains sudo', async () => {
    const p = await toolPage('/admin/tools/ssh-axi?sheet=accounts-build-host')
    const accounts = p.form('/v1/admin/ssh/binding', 'Save account')!
    expect(attribute(accounts, 'data-confirm-title')).toBe('Save this account on build-host?')
    const saved = await post(accounts, p.headers, { sudo: true, username: 'root', credential: 'root-key' })
    expect(previewed?.peopleAffected).toBe(1)
    expect(saved.statusCode, saved.body).toBe(200)
    expect(db.prepare("SELECT username, credential_id AS credential FROM ssh_bindings WHERE host_id = 'build-host' AND sudo = 1").get()).toEqual({ username: 'root', credential: 'root-key' })
  })

  test('the host row and its Accounts sheet name the encrypted credential each account signs in with, and the sheet its revision', async () => {
    db.exec("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo, revision) VALUES ('build-host', 'root', 'root-key', 1, 3)")
    const p = await toolPage('/admin/tools/ssh-axi?sheet=accounts-build-host')
    expect(p.table('SSH hosts')![1]![0]).toBe('build-host 192.0.2.10:22 · Account synthetic (ssh-key) · Sudo root (root-key)')
    const sheet = p.all.find(e => e.tagName === 'dialog' && attribute(e, 'id') === 'sheet-accounts-build-host')!
    expect(nodes(sheet).filter(e => e.tagName === 'dd').map(words)).toEqual(['synthetic with credential ssh-key, revision 1', 'root with credential root-key, revision 3'])
  })

  test('the Add host sheet starts locked, says no role gets a new host, and adds a host from structured fields', async () => {
    const p = await toolPage('/admin/tools/ssh-axi?sheet=add-host')
    const add = p.form('/v1/admin/ssh/hosts', 'Add host')!
    expect(nodes(add).find(e => attribute(e, 'name') === 'readOnly' && attribute(e, 'checked') !== undefined)).toBeDefined()
    expect(words(nodes(add).find(e => attribute(e, 'data-new-instance-roles') !== undefined)!)).toBe('Roles that get this host No role gives hosts added later, so nobody can use it until a role gives it a level.')
    const saved = await post(add, p.headers, { id: 'new-host', address: '192.0.2.20', approvedHostKeys: hostKey, allowedAddresses: '192.0.2.20', independentVerification: 'synthetic-ticket-2' })
    expect(saved.statusCode, saved.body).toBe(200)
    expect(db.prepare("SELECT port, enabled, read_only AS readOnly, allowed_addresses AS addresses FROM ssh_hosts WHERE id = 'new-host'").get()).toEqual({ port: 22, enabled: 0, readOnly: 1, addresses: '["192.0.2.20"]' })
  })

  test('SSH is never called read only: its header and its Tools row say Changes allowed, with Allow writes off', async () => {
    db.prepare("UPDATE tools SET native_settings = '{}' WHERE name = 'ssh-axi'").run()
    const headerBadges = (all: Element[], tool: string) => nodes(all.find(e => e.tagName === 'code' && words(e).startsWith(`${tool} ·`))!.parentNode as Element).filter(e => e.tagName === 'span' && attribute(e, 'class')?.includes('badge')).map(words)
    const ssh = await toolPage('/admin/tools/ssh-axi')
    expect(headerBadges(ssh.all, 'ssh-axi')).toContain('Changes allowed')
    expect(headerBadges(ssh.all, 'ssh-axi').filter(w => /read.?only/i.test(w))).toEqual([])
    expect(headerBadges((await toolPage('/admin/tools/hybrid-axi')).all, 'hybrid-axi')).toContain('1 operation on')
    const tools = (await toolPage('/admin/tools')).table('Tools')!
    expect(tools.find(r => r[0]!.includes('ssh-axi'))![4]).toBe('Changes allowed')
  })

  test('an SSH host counts the roles given it, which on an ordinary host is who Check a call allows', async () => {
    // The count is the roles given the host, before the host's own state. Both hosts here are on, unlocked and have an ordinary account, so Check a call agrees with it.
    db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, trust_verification, enabled, read_only) VALUES ('spare-host', '192.0.2.11', 22, '["${hostKey}"]', '["192.0.2.11"]', 'synthetic-ticket', 1, 0);
      INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('spare-host', 'synthetic', 'ssh-key', 0)`)
    const counts = (await toolPage('/admin/tools/ssh-axi')).table('SSH hosts')!.slice(1).map(r => [r[0]!.split(' ')[0], r[3]])
    expect(counts).toEqual([['build-host', '1'], ['spare-host', '0']])
    const page = await toolPage(`/admin/users/${maya}`), csrf = attribute(page.all.find(e => e.tagName === 'input' && attribute(e, 'name') === '_csrf')!, 'value')
    const answer = async (host: string) => { const r = await app.inject({ method: 'POST', url: '/v1/admin/access-check', headers: page.headers, payload: { _csrf: csrf, userId: maya, tool: 'ssh-axi', target: host, call: { kind: 'command' } } }); expect(r.statusCode, r.body).toBe(200); return r.json().result.answer as string }
    expect([await answer('build-host'), await answer('spare-host')]).toEqual(['allowed', 'denied'])
  })

  test('the Tools list counts the roles that give each tool an instance or host', async () => {
    const roles = async () => { const rows = (await toolPage('/admin/tools')).table('Tools')!; const col = rows[0]!.indexOf('Roles'); return ['hybrid-axi', 'ssh-axi'].map(t => rows.find(r => r[0]!.includes(t))![col]) }
    expect(await roles()).toEqual(['2', '1'])
    replaceRoleAccess(db, 'responder', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: {} } }, sshHosts: {} }, null, 1000)
    expect(await roles()).toEqual(['1', '1'])
  })

  test('Revoke session and Sign out everywhere say only what happens under their question', async () => {
    createBrowserSession(db, maya, 'CANARY-csrf-maya')
    const consequence = async (path: string, action: (a: string) => boolean) => (await toolPage(path)).all.filter(e => e.tagName === 'form' && action(attribute(e, 'action') ?? '')).map(f => attribute(f, 'data-confirm'))
    const revoke = await consequence(`/admin/users/${maya}`, a => a.endsWith('/revoke'))
    expect(revoke).toEqual(['The one active session ends now.', 'The one active session ends now.', 'The browser session ends now.'])
  })

  test('the old SSH hosts address opens the SSH tool page', async () => {
    const r = await app.inject({ url: '/admin/ssh', headers: headers() })
    expect([r.statusCode, r.headers.location]).toEqual([302, '/admin/tools/ssh-axi'])
  })
})

// Proposal section 2.5, Filters: one row above every list, search left, native selects, count right, Clear while a filter is set, and it filters as a plain GET form before scripts load.
describe('the filter row', () => {
  async function filterRowOf(path: string) {
    const p = await toolPage(path), form = p.all.find(e => e.tagName === 'form' && attribute(e, 'role') === 'search')!
    const parts = nodes(form).filter(e => ['input', 'select', 'a', 'span'].includes(e.tagName) && (e.tagName !== 'input' || !['hidden', 'checkbox'].includes(attribute(e, 'type') ?? '')) && (e.tagName !== 'span' || attribute(e, 'class')?.includes('count-note')))
      .filter(e => e.tagName !== 'a' || attribute(e, 'data-filter-clear') !== undefined)
    return {
      p, form, method: attribute(form, 'method'), gated: nodes(form).some(e => attribute(e, 'disabled') !== undefined && attribute(e, 'type') !== 'hidden'),
      order: parts.map(e => e.tagName === 'input' ? `search:${attribute(e, 'name')}` : e.tagName === 'select' ? `select:${attribute(e, 'name')}` : e.tagName === 'a' ? 'clear' : 'count'),
      selects: nodes(form).filter(e => e.tagName === 'select').map(s => [attribute(s, 'class'), words(nodes(s).find(o => o.tagName === 'option')!)]),
      count: words(parts.at(-1)!), clear: nodes(form).find(e => attribute(e, 'data-filter-clear') !== undefined),
    }
  }

  test('People, Roles, Tools and Audit share one row: search first, native selects starting at Any, Clear only when filtered, count last, and no control waits for scripts', async () => {
    const people = await filterRowOf('/admin/users')
    expect([people.method, people.gated, people.order, people.clear]).toEqual(['get', false, ['search:q', 'select:source', 'select:status', 'select:role', 'count'], undefined])
    expect(people.selects).toEqual([['select', 'Any sign-in'], ['select', 'Any status'], ['select', 'Any role']])
    const roles = await filterRowOf('/admin/roles')
    expect([roles.method, roles.gated, roles.order, roles.count]).toEqual(['get', false, ['search:q', 'count'], '2 roles'])
    const tools = await filterRowOf('/admin/tools')
    expect([tools.gated, tools.order, tools.selects[0]![1]]).toEqual([false, ['search:q', 'select:show', 'count'], expect.stringMatching(/^All tools \d+$/)])
    expect(tools.p.all.filter(e => e.tagName === 'a' && attribute(e, 'href')?.startsWith('/admin/tools?show='))).toEqual([])
    const audit = await filterRowOf('/admin/audit')
    expect([audit.gated, audit.order.slice(0, 3), audit.order.at(-1), audit.selects.slice(0, 2)]).toEqual([false, ['search:requestId', 'search:delegationId', 'select:range'], 'count', [['select', 'Any time'], ['select', 'All runs']]])
    expect(audit.p.all.filter(e => attribute(e, 'class')?.split(' ').includes('filter'))).toEqual([])
  })

  test('the role People tab searches with the same row, and its Clear keeps the tab', async () => {
    const plain = await filterRowOf('/admin/roles/analyst?tab=people')
    expect([plain.method, plain.gated, plain.order, plain.clear]).toEqual(['get', false, ['search:q', 'count'], undefined])
    const searched = await filterRowOf('/admin/roles/analyst?tab=people&q=maya')
    expect([attribute(searched.clear!, 'href'), searched.p.table('People with Analyst')!.slice(1).map(r => r[0])]).toEqual(['/admin/roles/analyst?tab=people', ['MO Maya Okafor maya.okafor']])
  })

  test('each list filters from its address, says how many are shown and offers Clear back to the whole list', async () => {
    const roles = await filterRowOf('/admin/roles?q=resp')
    expect([roles.count, attribute(roles.clear!, 'href')]).toEqual(['1 of 2 roles', '/admin/roles'])
    expect(roles.p.table('Roles and tool grants')!.slice(1).map(r => r[0])).toEqual(['Responder'])
    expect((await filterRowOf('/admin/roles?q=nothing-matches')).p.all.some(e => e.tagName === 'h2' && words(e) === 'No roles match')).toBe(true)
    const people = await filterRowOf('/admin/users?q=maya')
    expect([people.count, attribute(people.clear!, 'href')]).toEqual(['1 person', '/admin/users'])
    db.exec("UPDATE tools SET enabled = 0 WHERE name = 'ssh-axi'")
    const tools = await filterRowOf('/admin/tools?show=enabled')
    expect([tools.count, attribute(tools.clear!, 'href'), tools.p.table('Tools')!.length - 1]).toEqual([expect.stringMatching(/^1 of \d+ tools$/), '/admin/tools', 1])
    const audit = await filterRowOf('/admin/audit?failed=1&range=24h')
    const chosen = (name: string) => attribute(nodes(nodes(audit.form).find(e => attribute(e, 'name') === name)!).find(o => o.tagName === 'option' && attribute(o, 'selected') !== undefined)!, 'value')
    expect([chosen('failed'), chosen('range'), attribute(audit.clear!, 'href')]).toEqual(['1', '24h', '/admin/audit'])
  })

  test('Any time on the audit log drops a custom range still in the form', async () => {
    const custom = await filterRowOf('/admin/audit?range=custom&from=2026-01-01T00:00:00Z')
    expect(nodes(custom.form).some(e => attribute(e, 'name') === 'from')).toBe(true)
    const any = await filterRowOf('/admin/audit?range=any&from=2026-01-01T00:00:00Z')
    expect([nodes(any.form).some(e => attribute(e, 'name') === 'from'), any.clear]).toEqual([false, undefined])
  })

  test('a preset range on the audit log drops a stale From and To from every link it builds', async () => {
    new Audit(db).record({ event: 'denial', userId: maya, tool: 'hybrid-axi', outcome: 'PERMISSION_DENIED', requestId: 'synthetic-denial', clientAddress: '192.0.2.4' })
    const h = headers(), body = (await app.inject({ url: '/admin/audit?range=24h&from=2020-01-01T00:00:00Z&to=2020-01-02T00:00:00Z', headers: h })).body
    const links = nodes(parse(body)).flatMap(e => e.tagName === 'a' && attribute(e, 'href')?.includes('/audit') ? [decodeURIComponent(attribute(e, 'href')!)] : [])
    expect(links.filter(l => l.includes('record=')).length).toBeGreaterThan(0)
    expect(links.filter(l => l.startsWith('/admin/audit') && /[?&](from|to)=/.test(l))).toEqual([])
    expect(links.filter(l => l.includes('2020-') || /[?&]to=/.test(l))).toEqual([])
  })

  test('the role Access tab uses the same row with Only limited by a lock or tool limit, and its Clear shows once a filter is set', async () => {
    const plain = await filterRowOf('/admin/roles/analyst')
    expect([plain.method, plain.order[0], plain.order.at(-1), attribute(plain.clear!, 'hidden')]).toEqual(['get', 'search:q', 'count', ''])
    expect(nodes(plain.form).some(e => e.tagName === 'label' && words(e) === 'Only limited by a lock or tool limit')).toBe(true)
    const filtered = await filterRowOf('/admin/roles/analyst?q=hybrid')
    expect([attribute(filtered.clear!, 'hidden'), filtered.count]).toEqual([undefined, expect.stringMatching(/^1 of \d+ tools shown$/)])
  })
})

describe('Show secrets', () => {
  const vectra = '/v1/admin/tools/vectra-axi'
  const switchForm = (p: Awaited<ReturnType<typeof toolPage>>) => p.form(`${vectra}/show-secrets`, 'Show secrets')
  const stored = () => JSON.parse((db.prepare("SELECT native_settings AS s FROM tools WHERE name = 'vectra-axi'").get() as { s: string }).s) as Record<string, unknown>
  const revision = async (h: Record<string, string>) => (await app.inject({ url: vectra, headers: h })).json().revision as number
  /** Vectra with one RUX instance, where notification destinations exist, and Analyst holding Read/write on it. */
  function vectraFor(restrict: boolean) {
    const id = store.createInstance('vectra-axi', { name: 'respond', description: '' }, { kind: 'rux', apiVersion: '3.4', origin: 'https://vectra.example.test', auth: 'oauth', clientId: 'synthetic-id', clientSecret: 'CANARY-vectra-secret' }, admin, 1000).id
    db.prepare("UPDATE credentials SET read_only = 0 WHERE id = ?").run(id)
    db.prepare("UPDATE tools SET enabled = 1, restrict_commands = ?, native_settings = '{}' WHERE name = 'vectra-axi'").run(Number(restrict))
    replaceRoleAccess(db, 'analyst', { tools: { 'vectra-axi': { laterLevel: 'none', rawApi: false, instances: { [id]: 'write' } } }, sshHosts: {} }, null, 1000)
  }

  test('the switch says it does nothing while Restrict commands is on, and names what opens and what the installed tool still hides', async () => {
    vectraFor(true)
    const p = await toolPage('/admin/tools/vectra-axi?tab=limits'), toggle = switchForm(p)!, text = words(p.all.find(e => e.tagName === 'main')!)
    expect(attribute(toggle, 'data-access-preview')).toBe(`${vectra}/show-secrets/preview/patch`)
    expect(attribute(toggle, 'data-confirm-title')).toBe('Turn on Show secrets for Vectra?')
    expect(text).toContain('It has no effect while Restrict commands is on')
    expect(text).toContain('has no setting for this, so a value it hides stays hidden')
    expect(text).toContain('Opens with Restrict commands off (2) notification destination create notification destination edit')
    expect(text).not.toContain('Off. Vectra\'s own permissions decide')
    const r = await post(toggle, p.headers)
    expect(r.statusCode, r.body).toBe(200)
    expect(previewed!.operations).toEqual([])
    expect(stored()).toEqual({ showSecrets: true })
  })

  test('turning it on with Restrict commands off previews the commands that open and who holds them, counts as more access, and is audited', async () => {
    vectraFor(false)
    const p = await toolPage('/admin/tools/vectra-axi?tab=limits'), toggle = switchForm(p)!
    const body = { _csrf: csrfOf(p), show: true, expectedRevision: await revision(p.headers) }
    expect((await app.inject({ method: 'PATCH', url: `${vectra}/show-secrets`, headers: p.headers, payload: body })).statusCode).toBe(428)
    expect(stored()).toEqual({})
    const r = await post(toggle, p.headers)
    expect(r.statusCode, r.body).toBe(200)
    expect(previewed!.operations).toEqual([{ tool: 'vectra-axi', opened: ['notification destination create', 'notification destination edit'], closed: [], depends: [], settingChanges: [], notes: {}, holders: [expect.objectContaining({ level: 'write', roles: ['Analyst'], count: 1 })] }])
    expect(confirmationEffectHtml(previewed!, { 'vectra-axi': 'Vectra' })).toContain('2 commands become allowed')
    expect(stored()).toEqual({ showSecrets: true })
    expect(db.prepare("SELECT action, tool FROM audit WHERE event = 'admin-change' AND action LIKE 'set-tool-show-secrets-%'").all()).toEqual([{ action: 'set-tool-show-secrets-on', tool: 'vectra-axi' }])
    const again = await toolPage('/admin/tools/vectra-axi?tab=limits'), back = switchForm(again)!
    expect(attribute(back, 'data-confirm-title')).toBe('Turn off Show secrets for Vectra?')
    const off = await post(back, again.headers)
    expect(off.statusCode, off.body).toBe(200)
    expect(previewed!.operations![0]).toMatchObject({ opened: [], closed: ['notification destination create', 'notification destination edit'] })
    expect(stored()).toEqual({ showSecrets: false })
  })

  test('only its switch changes it: the Advanced editor and instance saves refuse it, and every other settings write keeps it', async () => {
    vectraFor(false)
    db.prepare("UPDATE tools SET native_settings = '{\"showSecrets\":true}' WHERE name = 'vectra-axi'").run()
    const p = await toolPage('/admin/tools/vectra-axi?tab=advanced'), h = p.headers, _csrf = csrfOf(p)
    const advanced = await app.inject({ method: 'POST', url: `${vectra}/preview/patch`, headers: h, payload: { _csrf, nativeSettings: { showSecrets: false }, expectedRevision: await revision(h) } })
    expect([advanced.statusCode, advanced.json().error.code, advanced.json().error.message]).toEqual([400, 'INVALID_INPUT', '"Show secrets" is changed only with its switch.'])
    const instance = await app.inject({ method: 'POST', url: `${vectra}/instances/respond/credential/preview/patch`, headers: h, payload: { _csrf, value: { showSecrets: false }, expectedToolRevision: await revision(h), ...db.prepare("SELECT id AS expectedId, revision AS expectedRevision FROM credentials WHERE tool = 'vectra-axi'").get() as object } })
    expect([instance.statusCode, instance.json().error.code, instance.json().error.message]).toEqual([400, 'INVALID_INPUT', '"Show secrets" is changed only with its switch.'])
    expect(stored()).toEqual({ showSecrets: true })
    const limits = await toolPage('/admin/tools/vectra-axi?tab=advanced')
    const saved = await post(limits.form(vectra, 'Save settings') ?? limits.all.find(e => e.tagName === 'form' && attribute(e, 'action') === vectra && attribute(e, 'data-method') === 'PATCH')!, limits.headers, { nativeSettings: '{}' })
    expect(saved.statusCode, saved.body).toBe(200)
    expect(stored()).toEqual({ showSecrets: true })
  })

  test('for commands whose answer depends on the request, it names only those whose settings it changes, on the page and in the held step', async () => {
    const id = store.createInstance('technitium-axi', { name: 'dns', description: '' }, { origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' }, admin, 1000).id
    db.prepare("UPDATE credentials SET read_only = 0 WHERE id = ?").run(id)
    db.prepare("UPDATE tools SET enabled = 1, restrict_commands = 0, native_settings = '{}' WHERE name = 'technitium-axi'").run()
    replaceRoleAccess(db, 'analyst', { tools: { 'technitium-axi': { laterLevel: 'none', rawApi: false, instances: { [id]: 'write' } } }, sshHosts: {} }, null, 1000)
    const changed = ['settings set', 'app config set', 'admin ldap test']
    const p = await toolPage('/admin/tools/technitium-axi?tab=limits'), text = words(p.all.find(e => e.tagName === 'main')!)
    expect(text).toContain(`Opens with Restrict commands off (${changed.length}) ${changed.join(' ')}`)
    const r = await post(p.form('/v1/admin/tools/technitium-axi/show-secrets', 'Show secrets')!, p.headers)
    expect(r.statusCode, r.body).toBe(200)
    expect(previewed!.operations).toEqual([expect.objectContaining({ tool: 'technitium-axi', opened: [], closed: [], depends: changed })])
  })

  // Azure's adapter is not installed here, Microsoft Graph is installed without its credential schema, and Check Point has nothing the switch could open.
  test.each(['az-axi', 'mg-axi', 'checkpoint-axi'])('a stored choice of on can always be turned off, although the switch opens nothing for %s here, and cannot be turned on again', async tool => {
    db.prepare("UPDATE tools SET native_settings = '{\"showSecrets\":true}' WHERE name = ?").run(tool)
    const p = await toolPage(`/admin/tools/${tool}?tab=limits`), toggle = p.form(`/v1/admin/tools/${tool}/show-secrets`, 'Show secrets')!
    expect(words(p.all.find(e => e.tagName === 'main')!)).toContain('Turning it off is always possible.')
    const off = await post(toggle, p.headers)
    expect(off.statusCode, off.body).toBe(200)
    expect(JSON.parse((db.prepare('SELECT native_settings AS s FROM tools WHERE name = ?').get(tool) as { s: string }).s)).toEqual({ showSecrets: false })
    expect(db.prepare("SELECT action, tool FROM audit WHERE action LIKE 'set-tool-show-secrets-%'").all()).toEqual([{ action: 'set-tool-show-secrets-off', tool }])
    const again = await toolPage(`/admin/tools/${tool}?tab=limits`)
    expect(again.form(`/v1/admin/tools/${tool}/show-secrets`, 'Show secrets')).toBeUndefined()
    const on = await app.inject({ method: 'POST', url: `/v1/admin/tools/${tool}/show-secrets/preview/patch`, headers: again.headers, payload: { _csrf: csrfOf(again), show: true, expectedRevision: 2 } })
    expect([on.statusCode, on.json().error.code]).toEqual([400, 'INVALID_INPUT'])
  })

  test('the commands listed as handling credentials are the ones the stored limits still refuse, never a read that runs anyway', async () => {
    db.prepare("UPDATE tools SET restrict_commands = 0, native_settings = '{}' WHERE name = 'technitium-axi'").run()
    const listed = async () => { const p = await toolPage('/admin/tools/technitium-axi?tab=limits'); return nodes(p.all.find(e => e.tagName === 'details' && words(e).startsWith('Commands that handle credentials ('))!).filter(e => e.tagName === 'code').map(words) }
    const off = await listed(), reads = ['user session get', 'settings get', 'settings backup', 'app config get', 'zone export', 'zone record get', 'admin cluster primary transfer-config']
    expect(off).toEqual(expect.arrayContaining(['settings set', 'app config set', 'admin ldap test', 'user create-token', 'admin session create-token']))
    expect(off.filter(c => reads.includes(c))).toEqual([])
    db.prepare("UPDATE tools SET native_settings = '{\"showSecrets\":true}' WHERE name = 'technitium-axi'").run()
    expect(await listed()).toEqual(off.filter(c => !['settings set', 'app config set', 'admin ldap test'].includes(c)))
  })

  test('a tool it changes nothing for gets no switch, and its route refuses', async () => {
    const p = await toolPage('/admin/tools/checkpoint-axi?tab=limits')
    expect(p.all.some(e => e.tagName === 'form' && attribute(e, 'action') === '/v1/admin/tools/checkpoint-axi/show-secrets')).toBe(false)
    const r = await app.inject({ method: 'POST', url: '/v1/admin/tools/checkpoint-axi/show-secrets/preview/patch', headers: p.headers, payload: { _csrf: csrfOf(p), show: true, expectedRevision: 1 } })
    expect([r.statusCode, r.json().error.code]).toEqual([400, 'INVALID_INPUT'])
  })
})
