import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { createHybridAdapter } from '../src/server/adapters/hybrid.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { browserCookie } from '../src/server/auth/browser.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type AccessModel } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { keepShadowRebuildCurrent } from './fixtures/shadow-rebuild.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { seedToolUser } from './fixtures/tokens.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'

// The person page and the Account page, rendered by the server as a browser gets them before scripts load.
// Expected words come from the proposal: section 2.2 (the person page, Check a call, the Account page), 6.2 (SSH is never "Read only") and 7.3 (what each state shows).

type Element = DefaultTreeAdapterMap['element']
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 8).toString('base64') })
const admin = 'synthetic-development-user', maya = 'synthetic-maya', password = 'CANARY-local-password'
const environment: NodeJS.ProcessEnv = {}
let directory: string, db: ReturnType<typeof openStore>, store: ReturnType<typeof createCredentialStore>, app: ReturnType<typeof createAppShell>['app'], bearer: Record<string, string>, reset: () => void
let ids: Record<'lab' | 'production' | 'restricted', string>

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-person-access-page-'))
  db = openStore(join(directory, 'artium.db'), key); await seedToolUser(db); restrictEveryTool(db)
  store = createCredentialStore(db, key)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; UPDATE tools SET enabled = 1 WHERE name IN ('hybrid-axi', 'ssh-axi');
    INSERT INTO roles (id, name, description) VALUES ('analyst', 'Analyst', 'Investigates detections.'), ('responder', 'Responder', 'Contains incidents.');
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('ssh-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('root-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('build-host', '192.0.2.10', 22, '[]', '[]', 1, 0);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('build-host', 'synthetic', 'ssh-key', 0), ('build-host', 'root', 'root-key', 1);
    INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('analyst-rule', 'idp', 'groups', 'analysts', 'analyst')`)
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, 'maya.okafor', 'Maya Okafor', 'CANARY-hash', 0)").run(maya)
  db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify({ writes: { allowWrites: true, operations: ['submitUrl'] } }), 'hybrid-axi')
  const create = (name: string) => store.createInstance('hybrid-axi', { name, description: '' }, { apiKey: `CANARY-hybrid-${name}` }, admin, 1000).id
  ids = { lab: create('lab'), production: create('production'), restricted: create('restricted') }
  db.exec('UPDATE credentials SET read_only = 0')
  keepShadowRebuildCurrent(db)
  const sshHosts = new SshHosts(db, key)
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [createHybridAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))],
    credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment, sshHosts }).app
  await app.ready()
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  const authorization = `Bearer ${login.json().accessToken as string}`
  bearer = { authorization, 'x-artium-reauth-ticket': (await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })).json().ticket as string }
  reset = createStoreSnapshot(db)
})
beforeEach(() => {
  reset()
  replaceRoleAccess(db, 'analyst', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'write', [ids.lab]: 'read' } } }, sshHosts: { 'build-host': { sudo: true } } }, null, 1000)
  replaceRoleAccess(db, 'responder', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'write', [ids.lab]: 'write' } } }, sshHosts: {} }, null, 1000)
  setPersonRole(db, maya, { roleId: 'analyst', ruleId: null }); setModel('trial'); delete environment.SSH_AXI_READ_ONLY
})
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const setModel = (m: AccessModel) => db.prepare('UPDATE access_settings SET access_model = ?').run(m)
const headersFor = (userId: string) => ({ host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, userId, 'CANARY-csrf').id}; _csrf=CANARY-csrf` })
const nodes = (node: DefaultTreeAdapterMap['node']): Element[] => [...'tagName' in node ? [node] : [], ...'childNodes' in node ? node.childNodes.flatMap(nodes) : []]
const attribute = (element: Element, name: string) => element.attrs.find(a => a.name === name)?.value
const words = (element: Element): string => element.childNodes.map(c => 'value' in c ? c.value : 'tagName' in c ? words(c) : '').join(' ').replace(/\s+/g, ' ').trim()
function page(body: string) {
  const all = nodes(parse(body)), byId = (id: string) => all.find(e => attribute(e, 'id') === id)
  const table = (headingId: string) => { const section = all.find(e => e.tagName === 'section' && attribute(e, 'aria-labelledby') === headingId); return section ? nodes(section).filter(e => e.tagName === 'tr' && nodes(e).some(c => c.tagName === 'td')).map(r => nodes(r).filter(c => c.tagName === 'td' || c.tagName === 'th').filter(c => c.parentNode === r).map(words)) : undefined }
  return { all, byId, table, text: words(all[0]!), headings: all.filter(e => e.tagName === 'h2').map(words) }
}
const personPage = async (query = '') => { const r = await app.inject({ url: `/admin/users/${maya}${query}`, headers: headersFor(admin) }); expect(r.statusCode, r.body).toBe(200); return page(r.body) }
async function check(fields: Record<string, string>) {
  const headers = headersFor(admin), form = page((await app.inject({ url: `/admin/users/${maya}`, headers })).body)
  const csrf = attribute(nodes(form.byId('check-a-call')!).find(e => attribute(e, 'name') === '_csrf')!, 'value')!
  const r = await app.inject({ method: 'POST', url: `/admin/users/${maya}/check`, headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' }, payload: new URLSearchParams({ _csrf: csrf, method: 'GET', path: '', command: '', ...fields }).toString() })
  expect(r.statusCode, r.body).toBe(200); const p = page(r.body), answer = p.byId('check-answer')
  return { ...p, answer: answer && words(answer), sentence: answer && attribute(nodes(answer).find(e => e.tagName === 'input')!, 'value') }
}

describe('the person page in the trial', () => {
  test('the Role card names the one role, and the table lists tool, instance, level, Raw API and why, leaving out what the role does not give', async () => {
    const p = await personPage()
    expect(p.headings).toEqual(expect.arrayContaining(['Role', 'What they can use, and why', 'Check a call']))
    expect(p.headings).not.toContain('Roles')
    expect(words(p.byId('change-role-opener')!)).toBe('Change role')
    expect(p.table('effective-access-title')).toEqual([
      ['HA Hybrid Analysis', 'lab', 'Read only', 'No', 'From role Analyst.'],
      ['HA Hybrid Analysis', 'production', 'Read/write', 'No', 'From role Analyst.'],
      ['SH SSH', 'build-host', 'Read/write With sudo', 'Not offered', 'From role Analyst.'],
    ])
    expect(p.text).toContain('Instances not listed are hidden from this person.')
  })

  test('Show denied instances is a link that lists what the role gives no access to, for the admin only', async () => {
    const p = await personPage('?denied=1')
    expect(p.table('effective-access-title')).toContainEqual(['HA Hybrid Analysis', 'restricted', 'No access', 'No', 'Analyst gives no access here.'])
    expect(p.text).toContain('Denied instances are shown to you only.')
  })

  test('a lock gives a lower level than the role, with a lock icon and the reason, and a locked SSH host shows commands blocked, never Read only', async () => {
    db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.production); db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'build-host'")
    const rows = (await personPage()).table('effective-access-title')!
    expect(rows[1]).toEqual(['HA Hybrid Analysis', 'production', 'Read only', 'No', 'Analyst gives read/write, but this instance is locked read only for everyone.'])
    expect(rows[2]![2]).toBe('Commands blocked')
    expect(rows[2]![4]).toMatch(/locked for everyone\. Connections can still open/)
  })

  test('Read/write that only open writes reach says so, where the Safety limits turn named changes off', async () => {
    const sensor = store.createInstance('falcon-axi', { name: 'sensor', description: '' }, { clientId: 'CANARY-falcon-id', clientSecret: 'CANARY-falcon-secret', region: 'us-2', memberCid: 'synthetic-member' }, admin, 1000).id
    db.prepare("UPDATE tools SET enabled = 1, native_settings = ? WHERE name = 'falcon-axi'").run(JSON.stringify({ writes: { allowWrites: false, operations: ['raw write'] } }))
    db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(sensor)
    replaceRoleAccess(db, 'analyst', { tools: { 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { [sensor]: 'write' } } }, sshHosts: {} }, null, 1000)
    expect((await personPage()).table('effective-access-title')).toEqual([
      ['FA CrowdStrike Falcon', 'sensor', 'Read/write', 'No', 'From role Analyst. Only open writes work. The Safety limits turn named changes off for everyone.'],
    ])
  })

  test('Read/write where named changes are off and Raw API changes are allowed says so on both pages, in the role editor\'s words', async () => {
    replaceRoleAccess(db, 'analyst', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: true, instances: { [ids.production]: 'write' } } }, sshHosts: {} }, null, 1000)
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ?, native_settings = ? WHERE name = 'hybrid-axi'").run(JSON.stringify({ get: [], write: ['POST key/current'] }), JSON.stringify({ writes: { allowWrites: false, operations: [] } }))
    const words = "Named changes are off in the tool's Safety limits for everyone. Raw API changes still follow the role's Raw API checkbox and the listed routes."
    expect((await personPage()).table('effective-access-title')).toEqual([['HA Hybrid Analysis', 'production', 'Read only', 'Reads and listed writes', `Analyst gives read/write. ${words}`]])
    expect((await account()).table('your-access-title')![0]!.slice(1, 4)).toEqual(['production', `Read only ${words}`, 'Reads and listed writes'])
  })

  test('Change role shows what changes before saving, and the save with that fingerprint is the one the preview twin measured', async () => {
    const p = await personPage('?sheet=change-role&role=responder')
    const sheet = p.byId('sheet-change-role')!
    expect(attribute(sheet, 'open')).toBe('')
    expect(nodes(p.byId('change-role-preview')!.parentNode as Element).filter(e => e.tagName === 'li').map(words)).toEqual(['Hybrid Analysis lab: Read only → Read/write', 'SSH build-host: Read/write with sudo → No access'])
    const fingerprint = attribute(nodes(sheet).find(e => attribute(e, 'name') === 'accessFingerprint')!, 'value')!
    const twin = await app.inject({ method: 'POST', url: `/v1/admin/users/${maya}/role/preview/put`, headers: bearer, payload: { roleId: 'responder', expectedRevision: 1 } })
    expect(twin.json().fingerprint).toBe(fingerprint)
    const saved = await app.inject({ method: 'PUT', url: `/v1/admin/users/${maya}/role`, headers: bearer, payload: { roleId: 'responder', expectedRevision: 1, accessFingerprint: fingerprint } })
    expect(saved.statusCode, saved.body).toBe(200)
    expect((await personPage()).table('effective-access-title')!.map(r => `${r[1]} ${r[2]}`)).toEqual(['lab Read/write', 'production Read/write'])
  })

  test('a save whose effect changed after the preview is refused, and the sheet reopens with the new effect and says so', async () => {
    const fingerprint = attribute(nodes((await personPage('?sheet=change-role&role=responder')).byId('sheet-change-role')!).find(e => attribute(e, 'name') === 'accessFingerprint')!, 'value')!
    db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.lab)
    const refused = await app.inject({ method: 'PUT', url: `/v1/admin/users/${maya}/role`, headers: bearer, payload: { roleId: 'responder', expectedRevision: 1, accessFingerprint: fingerprint } })
    expect(refused.json().error.code).toBe('ACCESS_PREVIEW_STALE')
    const form = (await personPage()).all.find(e => attribute(e, 'action') === `/v1/admin/users/${maya}/role`)
    expect(form).toBeDefined()
    const reopened = await personPage('?sheet=change-role&role=responder&stale=1')
    expect(words(reopened.byId('sheet-change-role')!)).toContain('What this change does changed since your preview. Nothing was saved.')
    expect(words(reopened.byId('sheet-change-role')!)).toContain('Hybrid Analysis lab: Read only → Read only (locked read only)')
  })

  test('the save of a previewed role names that role, and a stale refusal reopens the sheet at the address the page gives', async () => {
    const p = await personPage('?sheet=change-role&role=responder')
    const sheet = nodes(p.byId('sheet-change-role')!)
    expect(words(sheet.find(e => e.tagName === 'button' && attribute(e, 'type') === 'submit' && words(e).startsWith('Save role'))!)).toBe('Save role: Responder')
    expect(attribute(sheet.find(e => e.tagName === 'form' && attribute(e, 'method') === 'get')!, 'data-preview-match')).toBe('responder')
    expect(attribute(sheet.find(e => attribute(e, 'data-stale-url') !== undefined)!, 'data-stale-url')).toBe(`/admin/users/${maya}?sheet=change-role&role=responder&stale=1`)
  })

  test('the denied toggle is a link that names its state, without a pressed state', async () => {
    for (const [query, label] of [['', 'Show denied instances'], ['?denied=1', 'Hide denied instances']] as const) {
      const link = (await personPage(query)).all.find(e => e.tagName === 'a' && words(e) === label)!
      expect(link).toBeDefined()
      expect(attribute(link, 'aria-pressed')).toBeUndefined()
    }
  })

  test('a host with only a sudo account needs --sudo, and one with no sudo account says commands run without sudo', async () => {
    db.exec("DELETE FROM ssh_bindings WHERE host_id = 'build-host' AND sudo = 0")
    expect((await personPage()).table('effective-access-title')![2]).toEqual(['SH SSH', 'build-host', 'Read/write Only with sudo', 'Not offered', 'From role Analyst.'])
    expect((await account()).table('your-access-title')![2]![4]).toBe('artium-axi ssh-axi exec build-host --sudo --command <text> --confirm')
    reset(); replaceRoleAccess(db, 'analyst', { tools: {}, sshHosts: { 'build-host': { sudo: true } } }, null, 1000); setPersonRole(db, maya, { roleId: 'analyst', ruleId: null }); setModel('trial')
    db.exec("DELETE FROM ssh_bindings WHERE host_id = 'build-host' AND sudo = 1")
    expect((await personPage()).table('effective-access-title')).toEqual([['SH SSH', 'build-host', 'Read/write Without sudo', 'Not offered', 'From role Analyst. Commands run without sudo, because this host has no sudo account.']])
  })

  test('Change role is disabled with the reason when an SSO rule set the role', async () => {
    setPersonRole(db, maya, { roleId: 'analyst', ruleId: 'analyst-rule' })
    const p = await personPage('?sheet=change-role&role=responder')
    const button = p.all.find(e => e.tagName === 'button' && words(e) === 'Change role')!
    expect(attribute(button, 'disabled')).toBe('')
    expect(words(p.byId(attribute(button, 'aria-describedby')!)!)).toBe('An SSO rule sets this role at each sign-in. Change it through the rule in Sign-in & SSO. Rule analyst-rule .')
    expect(p.byId('sheet-change-role')).toBeUndefined()
  })
})

describe('Check a call as a plain form post', () => {
  test('a change on a Read only instance is denied, says the role decided, and gives a sentence to copy', async () => {
    const c = await check({ target: `hybrid-axi:${ids.lab}`, call: 'change' })
    expect(c.answer).toContain('Denied')
    expect(c.answer).toContain('What decided: The role')
    expect(c.sentence).toBe('Maya Okafor, Hybrid Analysis lab, a change: Denied. Your role gives Read only on this instance. Ask an administrator for Read/write on this instance through your role.')
  })

  test('sudo on a host the role gives without the sudo tick is denied by the role, and says the role gives the host without sudo', async () => {
    replaceRoleAccess(db, 'analyst', { tools: {}, sshHosts: { 'build-host': { sudo: false } } }, null, 1000)
    const c = await check({ target: 'ssh-axi:build-host', call: 'sudo-command' })
    expect(c.answer).toContain('What decided: The role')
    expect(c.answer).not.toContain('gives no access here')
    expect(c.sentence).toBe('Maya Okafor, SSH build-host, a command with sudo: Denied. Your role gives this host without sudo. Ask an administrator for sudo on this host through your role.')
  })

  test('sudo on a host with no sudo account names that, and the copied sentence never carries the generic not found text', async () => {
    db.exec("DELETE FROM ssh_bindings WHERE host_id = 'build-host' AND sudo = 1")
    const c = await check({ target: 'ssh-axi:build-host', call: 'sudo-command' })
    expect(c.answer).toContain('What decided: The host has no sudo account')
    expect(c.sentence).toBe('Maya Okafor, SSH build-host, a command with sudo: Denied. This host has no sudo account, so no command can run on it with sudo. Run the command without sudo, or ask an administrator to add a sudo account to this host.')
  })

  test('a kind of change on a Read/write instance is allowed for listed actions, with a link to the Safety limits', async () => {
    const c = await check({ target: `hybrid-axi:${ids.production}`, call: 'change' })
    expect(c.answer).toContain('Allowed for listed actions')
    expect(c.all.find(e => e.tagName === 'a' && words(e) === "Open the tool's Safety limits")).toBeDefined()
  })

  test('an exact command is classified without running, and the copied sentence never carries its arguments', async () => {
    const c = await check({ target: `hybrid-axi:${ids.production}`, call: 'exact-command', command: 'submit url --url https://example.com/CANARY-check-secret --environment-id 160 --execute --confirm synthetic' })
    expect(c.answer).toMatch(/^Allowed|^Depends on the request/)
    expect(c.sentence).not.toContain('CANARY-check-secret')
    expect(c.sentence).toMatch(/^Maya Okafor, Hybrid Analysis production, the command submit url: /)
  })

  test('an exact change without its confirmation is a preview that changes nothing, and the answer says so', async () => {
    const c = await check({ target: `hybrid-axi:${ids.production}`, call: 'exact-command', command: 'submit url --url https://example.com/page --environment-id 160' })
    expect(c.answer).toContain('Allowed')
    expect(c.sentence).toBe('Maya Okafor, Hybrid Analysis production, the command submit url: Allowed. The request submit url would be authorized now, without running it. This request previews the change and makes none. Check the request with its confirmation to see whether the change is allowed.')
  })

  test('the answer names an exact command by its classified name and never repeats an argument, allowed or denied', async () => {
    const allowed = await check({ target: `hybrid-axi:${ids.production}`, call: 'exact-command', command: 'quota CANARY-h1-allowed' })
    const denied = await check({ target: `hybrid-axi:${ids.lab}`, call: 'exact-command', command: 'hash CANARY-h1-denied' })
    for (const c of [allowed, denied]) {
      expect(c.answer).toBeDefined()
      expect(c.answer).not.toContain('CANARY-h1')
      expect(c.sentence).not.toContain('CANARY-h1')
    }
    expect(allowed.sentence).toMatch(/^Maya Okafor, Hybrid Analysis production, the command quota: Allowed\. The read quota would be authorized now/)
    expect(denied.sentence).toMatch(/^Maya Okafor, Hybrid Analysis lab, the command: Denied\. /)
  })

  test('an argument written as --flag=value is withheld in each part, so a refusal that names the flag falls back to the catalogue words', async () => {
    const c = await check({ target: `hybrid-axi:${ids.production}`, call: 'exact-command', command: '--CANARY-h7-flag=CANARY-h7-value' })
    expect(c.answer).toMatch(/^Denied/)
    expect(c.answer).not.toContain('CANARY-h7')
    expect(c.sentence).not.toContain('CANARY-h7')
  })

  test('the answer names a raw request by its method, never its path or query string', async () => {
    replaceRoleAccess(db, 'analyst', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: true, instances: { [ids.production]: 'write' } } }, sshHosts: {} }, null, 1000)
    db.exec("UPDATE tools SET raw_api_mode = 'read' WHERE name = 'hybrid-axi'")
    const c = await check({ target: `hybrid-axi:${ids.production}`, call: 'raw-request', method: 'GET', path: '/key/current?token=CANARY-h1-raw' })
    expect(c.answer).toContain('Allowed')
    expect(c.answer).not.toContain('CANARY-h1-raw')
    expect(c.answer).not.toContain('/key/current')
    expect(c.sentence).toMatch(/^Maya Okafor, Hybrid Analysis production, a raw GET request(?: on the listed route [^:]+)?: Allowed\. This raw GET request/)
    expect(c.sentence).not.toContain('CANARY-h1-raw')
    expect(c.sentence).not.toContain('/key/current')
  })

  test('a locked instance is denied by the lock, which a role change will not fix', async () => {
    db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.production)
    const c = await check({ target: `hybrid-axi:${ids.production}`, call: 'change' })
    expect(c.answer).toContain('What decided: The instance lock, which applies to everyone')
    expect(c.answer).toContain('Ask an administrator. A role change will not help.')
  })
})

describe('what each access model state shows', () => {
  test('in shadow the old controls stay, and the new table is a labelled preview with no Change role', async () => {
    setModel('shadow')
    const p = await personPage()
    expect(p.headings).toEqual(expect.arrayContaining(['Roles', 'What can they use?', 'After the move: what they will use, and why']))
    expect(p.byId('change-role-opener')).toBeUndefined()
    expect(p.text).toContain('Answered by the current access model, which decides until the trial starts.')
  })

  test('in a paused trial each row is what the old model enforces, with what the role gives beside it', async () => {
    setModel('trial-paused')
    const rows = (await personPage()).table('effective-access-title')!
    // The old records give this person nothing, so the old model enforces No access where the role gives more.
    expect(rows[0]).toEqual(['HA Hybrid Analysis', 'lab', 'No access Role gives Read only', 'No', 'Analyst gives read only, but the trial is paused and the old access model, which decides now, gives less.'])
  })

  test('in a paused trial a row the old model gives without the Raw API reads the role gives is the pause, on both pages', async () => {
    setModel('trial-paused')
    replaceRoleAccess(db, 'analyst', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: true, instances: { [ids.lab]: 'read' } } }, sshHosts: {} }, null, 1000)
    db.exec(`UPDATE tools SET raw_api_mode = 'read' WHERE name = 'hybrid-axi'; INSERT INTO user_roles (user_id, role_id) VALUES ('${maya}', 'analyst');
      INSERT INTO role_tools (role_id, tool, all_instances, raw_api) VALUES ('analyst', 'hybrid-axi', 0, 0)`)
    db.prepare("INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES ('analyst', 'hybrid-axi', ?)").run(ids.lab)
    db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.lab)
    const row = (await personPage()).table('effective-access-title')!.find(r => r[1] === 'lab')!
    expect(row.slice(2, 4)).toEqual(['Read only Role gives Read only, Raw API reads only', 'No'])
    expect(row[4]).toContain('the trial is paused')
    expect((await account()).table('your-access-title')!.find(r => r[1] === 'lab')![2]).toContain('Your role gives Read only, Raw API reads only')
  })
})

const account = async () => { const r = await app.inject({ url: '/account', headers: headersFor(maya) }); expect(r.statusCode, r.body).toBe(200); return { ...page(r.body), body: r.body } }

describe('the Account page', () => {
  test('lists tool, instance, level, Raw API and the exact CLI flag, and never names an instance the person cannot use', async () => {
    const a = await account()
    expect(a.table('your-access-title')).toEqual([
      ['HA Hybrid Analysis', 'lab', 'Read only', 'No', 'artium-axi --instance lab hybrid-axi'],
      ['HA Hybrid Analysis', 'production', 'Read/write', 'No', 'artium-axi --instance production hybrid-axi'],
      ['SH SSH', 'build-host', 'Read/write With sudo', 'Not offered', 'artium-axi ssh-axi exec build-host [--sudo] --command <text> --confirm'],
    ])
    expect(a.body).not.toContain('restricted')
    expect(a.body).not.toContain(ids.restricted)
  })

  test('in shadow the list comes from the old model that enforces, and an instance it gives no access to is never named', async () => {
    setModel('shadow')
    db.exec(`INSERT INTO user_roles (user_id, role_id) VALUES ('${maya}', 'analyst'); INSERT INTO role_tools (role_id, tool, all_instances) VALUES ('analyst', 'hybrid-axi', 0)`)
    db.prepare("INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES ('analyst', 'hybrid-axi', ?)").run(ids.lab)
    const a = await account()
    expect(a.table('your-access-title')!.map(r => r[1])).toEqual(['lab'])
    expect(a.body).not.toContain('restricted')
    expect(a.body).not.toContain('production')
  })

  test('a limit, not the role, is named beside the level', async () => {
    db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.production)
    expect((await account()).table('your-access-title')![1]![2]).toBe('Read only Locked read only for everyone')
  })

  test('the token form offers no instance the list leaves out, and the saving guidance follows the role, not the old records', async () => {
    db.prepare('UPDATE credentials SET enabled = 0 WHERE id = ?').run(ids.lab)
    db.exec(`INSERT INTO user_roles (user_id, role_id) VALUES ('${maya}', 'analyst'); INSERT INTO role_tools (role_id, tool) VALUES ('analyst', 'checkpoint-axi')`)
    const a = await account()
    expect(a.table('your-access-title')!.map(r => r[1])).toEqual(['production', 'build-host'])
    expect(a.all.filter(e => e.tagName === 'input' && attribute(e, 'name') === 'instance:hybrid-axi').map(e => attribute(e, 'value'))).toEqual(['production'])
    const saving = a.all.find(e => e.tagName === 'summary' && words(e).startsWith('Saving files from tools'))!
    expect(words(saving)).toContain('Hybrid Analysis')
    expect(words(saving)).not.toContain('Check Point')
  })

  test('the token form offers a change command only on the instances where the person can change', async () => {
    const commands = (await account()).all.filter(e => e.tagName === 'input' && attribute(e, 'name') === 'command:hybrid-axi').map(e => words(e.parentNode as Element))
    expect(commands).toContain('submit url Only on production, where you can make changes')
    expect(commands.find(c => c.startsWith('quota'))).toBe('quota')
  })
})

describe('a host with only a sudo account', () => {
  // Proposal sections 2.1 and 6.2: such a host is used with sudo, a lock blocks its commands for everyone, and every screen says what Check a call says.
  const sudoOnlyHost = (m: AccessModel, locked: boolean) => {
    db.exec(`DELETE FROM ssh_bindings WHERE host_id = 'build-host' AND sudo = 0; UPDATE ssh_hosts SET read_only = ${Number(locked)};
      INSERT INTO user_roles (user_id, role_id) VALUES ('${maya}', 'analyst'); INSERT INTO role_tools (role_id, tool) VALUES ('analyst', 'ssh-axi'); INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('${maya}', 'build-host', 1, 1)`)
    setModel(m)
  }
  const sshRows = async () => ({ person: (await personPage()).table('effective-access-title')!.find(r => r[0] === 'SH SSH'), account: (await account()).table('your-access-title')!.find(r => r[0] === 'SH SSH') })
  const sudoCheck = async () => (await check({ target: 'ssh-axi:build-host', call: 'sudo-command' })).sentence

  test.each(['trial', 'shadow', 'trial-paused'] as const)('in %s it is Read/write only with sudo on both pages, as Check a call allows a sudo command', async m => {
    sudoOnlyHost(m, false)
    expect(await sudoCheck()).toMatch(/^Maya Okafor, SSH build-host, a command with sudo: Allowed\./)
    const { person, account: own } = await sshRows()
    expect(person).toEqual(['SH SSH', 'build-host', 'Read/write Only with sudo', 'Not offered', 'From role Analyst.'])
    expect(own).toEqual(['SH SSH', 'build-host', 'Read/write Only with sudo', 'Not offered', 'artium-axi ssh-axi exec build-host --sudo --command <text> --confirm'])
  })

  test.each(['trial', 'shadow', 'trial-paused'] as const)('in %s a locked one has commands blocked by the lock on both pages, as Check a call says', async m => {
    sudoOnlyHost(m, true)
    expect(await sudoCheck()).toBe('Maya Okafor, SSH build-host, a command with sudo: Denied. This host is locked read only, so commands cannot run on it. Ask an administrator. A role change will not help.')
    const { person, account: own } = await sshRows()
    expect(person!.slice(2)).toEqual(['Commands blocked', 'Not offered', 'Analyst gives read/write, but this host is locked for everyone. Connections can still open and no command runs.'])
    expect(own![2]).toBe('Commands blocked Host locked for everyone. Commands are blocked.')
  })
})

describe('a host with only a sudo account that the person is not given', () => {
  // Proposal sections 2.2 and 6.2: a host the person cannot reach is never named to them as usable, and Check a call tells it apart from a host that does not exist no better than the real call does.
  const blocks = { 'SSH_AXI_READ_ONLY': () => { environment.SSH_AXI_READ_ONLY = '1' }, 'a host lock': () => db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'secret-sudo-host'") }
  const cases = (['trial', 'shadow', 'trial-paused'] as const).flatMap(m => (Object.keys(blocks) as (keyof typeof blocks)[]).map(b => [m, b] as const))
  test.each(cases)('in %s with %s nothing about it shows on either page or in Check a call', async (m, block) => {
    db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('secret-sudo-host', '192.0.2.20', 22, '[]', '[]', 1, 0);
      INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('secret-sudo-host', 'root', 'root-key', 1);
      INSERT INTO user_roles (user_id, role_id) VALUES ('${maya}', 'analyst'); INSERT INTO role_tools (role_id, tool) VALUES ('analyst', 'ssh-axi'); INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('${maya}', 'build-host', 1, 1)`)
    blocks[block](); setModel(m)
    const c = await check({ target: 'ssh-axi:secret-sudo-host', call: 'sudo-command' })
    // A real call in the old model refuses SSH_AXI_READ_ONLY before it looks for the person's account, the same for every host, so that answer names nothing. Everything else is not found.
    const limitFirst = m !== 'trial' && block === 'SSH_AXI_READ_ONLY'
    expect(c.sentence).toBe(limitFirst ? "Maya Okafor, SSH secret-sudo-host, a command with sudo: Denied. The tool's Safety limits do not allow this action. Ask an administrator. The tool does not allow this action for anyone." : 'Maya Okafor, SSH secret-sudo-host, a command with sudo: Denied. The endpoint does not exist. Use a supported API endpoint and tool name.')
    expect((await personPage('?denied=1')).table('effective-access-title')!.find(r => r[1] === 'secret-sudo-host')!.slice(2, 3)).toEqual(['No access'])
    expect((await account()).body).not.toContain('secret-sudo-host')
  })
})

test('in shadow, reading the Account page with SSH_AXI_READ_ONLY records no comparison for a sudo-only host the two models answer differently', async () => {
  // Proposal section 7.2: the comparison log holds real calls where the models disagree, and a page that only reads answers is not a call.
  db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('old-sudo-host', '192.0.2.21', 22, '[]', '[]', 1, 0);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('old-sudo-host', 'root', 'root-key', 1);
    INSERT INTO user_roles (user_id, role_id) VALUES ('${maya}', 'analyst'); INSERT INTO role_tools (role_id, tool) VALUES ('analyst', 'ssh-axi'); INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('${maya}', 'old-sudo-host', 1, 1)`)
  environment.SSH_AXI_READ_ONLY = '1'; setModel('shadow')
  const mismatches = () => (db.prepare('SELECT COUNT(*) AS n FROM access_mismatches').get() as { n: number }).n
  const before = mismatches()
  expect((await account()).table('your-access-title')!.find(r => r[1] === 'old-sudo-host')![2]).toMatch(/^Commands blocked/)
  expect(mismatches()).toBe(before)
})

describe('the CLI line for a host with only a sudo account whose commands are blocked', () => {
  // Proposal section 2.2: the Account page gives the exact flag, and such a host is reached only with --sudo.
  const blocks = { 'SSH_AXI_READ_ONLY': () => { environment.SSH_AXI_READ_ONLY = '1' }, 'a host lock': () => db.exec("UPDATE ssh_hosts SET read_only = 1 WHERE id = 'build-host'") }
  const cases = (['trial', 'shadow', 'trial-paused'] as const).flatMap(m => (Object.keys(blocks) as (keyof typeof blocks)[]).map(b => [m, b] as const))
  test.each(cases)('in %s with %s still names --sudo', async (m, block) => {
    db.exec(`DELETE FROM ssh_bindings WHERE host_id = 'build-host' AND sudo = 0;
      INSERT INTO user_roles (user_id, role_id) VALUES ('${maya}', 'analyst'); INSERT INTO role_tools (role_id, tool) VALUES ('analyst', 'ssh-axi'); INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('${maya}', 'build-host', 1, 1)`)
    blocks[block](); setModel(m)
    const row = (await account()).table('your-access-title')!.find(r => r[0] === 'SH SSH')!
    expect(row[2]).toMatch(/^Commands blocked/)
    expect(row[4]).toBe('artium-axi ssh-axi exec build-host --sudo --command <text> --confirm')
  })
})
