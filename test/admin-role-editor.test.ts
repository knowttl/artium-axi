import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest'
import { createGhAdapter } from '../src/server/adapters/gh.js'
import { createHybridAdapter } from '../src/server/adapters/hybrid.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore, type MutableCredentialStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type RoleAccess } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { effectLines, roleAccessChanges, type AccessNames } from '../src/views/role-access-changes.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { $, $$, attr, byId, contains, follows, has, parseHtml, text, type Node } from './fixtures/html-tree.js'
import { seedToolUser } from './fixtures/tokens.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'

// Expected pages come from the proposal: section 2.2 (the role page rows), 2.5 (reading before scripts load, radio groups named for
// their instance, levels as words) and 6.1 (SSH "added later" is No access).

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 8).toString('base64') })
const admin = 'synthetic-development-user'
let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, app: ReturnType<typeof createAppShell>['app'], cookie: string, reset: () => void
let ids: { production: string; lab: string; euProd: string; scanner: string; falcon: string }
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-role-editor-'))
  db = openStore(join(directory, 'artium.db'), key); store = createCredentialStore(db, key); restrictEveryTool(db)
  await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}'; UPDATE tools SET enabled = 1; INSERT INTO roles (id, name) VALUES ('soc', 'SOC Analyst'), ('platform', 'Platform Engineer'), ('soc-gen', 'SOC Analyst and Platform')`)
  const repo = (name: string) => store.createInstance('gh-axi', { name, description: `Synthetic ${name}` }, { origin: 'https://github.com', auth: 'token', token: `CANARY-github-${name}` }, admin, 1000).id
  ids = { production: repo('production'), lab: repo('lab'), euProd: repo('eu-prod'), scanner: store.createInstance('hybrid-axi', { name: 'scanner', description: '' }, { apiKey: 'CANARY-hybrid' }, admin, 1000).id,
    falcon: store.createInstance('falcon-axi', { name: 'hunt', description: '' }, { clientId: 'synthetic-client', clientSecret: 'CANARY-secret', region: 'us-2' }, admin, 1000).id }
  db.exec(`UPDATE credentials SET read_only = 0; UPDATE credentials SET read_only = 1 WHERE name = 'eu-prod';
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('k1', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('k2', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('bastion-01', '192.0.2.10', 22, '[]', '[]', 1, 0), ('build-02', '192.0.2.11', 22, '[]', '[]', 1, 1);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('bastion-01', 'synthetic', 'k1', 0), ('bastion-01', 'synthetic-root', 'k2', 1), ('build-02', 'synthetic', 'k1', 0);
    INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('rule-soc', 'idp', 'groups', 'soc', 'soc');
    INSERT INTO generated_role_sources (role_id, source_role_id) VALUES ('soc-gen', 'soc'), ('soc-gen', 'platform')`)
  for (const [id, name] of [['maya', 'Maya Okafor'], ['tessa', 'Tessa Brandt'], ['lee', 'Lee Tanaka'], ['noor', 'Noor Haddad']] as const)
    db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, ?, 'CANARY-hash', 0)").run(id, id, name)
  const source = new EmbeddedSecretSource(store)
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {},
    adapters: [createGhAdapter(source), createHybridAdapter(source, join(directory, 'writes.log'))], sshHosts: new SshHosts(db, key) }).app
  await app.ready()
  cookie = `artium-session=${createBrowserSession(db, admin, 'CANARY-csrf').id}`
  reset = createStoreSnapshot(db)
})
beforeEach(() => {
  reset()
  give('soc', { tools: { 'gh-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'read', [ids.lab]: 'read', [ids.euProd]: 'read' } } }, sshHosts: { 'bastion-01': { sudo: true } } })
  for (const id of ['maya', 'tessa']) setPersonRole(db, id, { roleId: 'soc', ruleId: null })
  setPersonRole(db, 'lee', { roleId: 'soc', ruleId: 'rule-soc' }); setPersonRole(db, 'noor', { roleId: 'platform', ruleId: null })
})
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const give = (role: string, access: RoleAccess) => replaceRoleAccess(db, role, access, admin, 2000)
async function page(url: string) {
  const res = await app.inject({ url, headers: { cookie } })
  expect(res.statusCode, res.body.slice(0, 400)).toBe(200)
  return parseHtml(res.body)
}
const tool = (doc: Node, name: string) => $(doc, `[data-tool=${name}]`)!
const groupFor = (doc: Node, legend: string) => $$(doc, 'fieldset.level').find(f => text($(f, 'legend')) === legend)
const target = (scope: Node, name: string) => $$(scope, '[data-target]').find(r => text($(r, 'strong')) === name)!
const checked = (scope: Node, name: string) => attr($(scope, `input[name="${name}"]:checked`), 'value')

describe('the Access tab', () => {
  test('each instance is a radio group named for it with the three levels, the saved level chosen and read as words before scripts load', async () => {
    const doc = await page('/admin/roles/soc')
    expect($$(doc, 'nav.tabs a').map(text)).toEqual(['Access', 'People 3', 'SSO rules 1', 'History'])
    const production = groupFor(doc, 'production level')!
    expect($$(production, 'label').map(text)).toEqual(['No access', 'Read only', 'Read/write'])
    expect(attr($(production, 'input:checked'), 'value')).toBe('read')
    expect(text($(production, '.level-text'))).toBe('Read only')
    const gate = $(doc, 'form[data-role-editor] > fieldset[data-hydration-gate]')!
    expect(has(gate, 'disabled')).toBe(true)
    expect(contains(gate, production)).toBe(true)
    expect(text($(groupFor(doc, 'GitHub instances added later')!, '.level-text'))).toBe('No access')
    expect(has($(doc, '[data-save-bar]'), 'hidden')).toBe(true)
    expect($(doc, 'dialog#sheet-review')).toBeDefined()
    expect($(doc, '[style]')).toBeUndefined()
  })

  test('the tool-wide control covers every instance, and a locked instance says so', async () => {
    give('soc', { tools: { 'gh-axi': { laterLevel: 'read', rawApi: false, instances: { [ids.production]: 'write', [ids.lab]: 'read' } } }, sshHosts: {} })
    const gh = tool(await page('/admin/roles/soc'), 'gh-axi')
    expect(text($(gh, '.tool-all'))).toContain('All 3 instances')
    expect(has($(gh, '[data-per-instance]'), 'hidden')).toBe(false)
    expect($(gh, 'input[name="all.gh-axi"]:checked')).toBeUndefined()
    expect(text($(gh, '[data-tool-summary]'))).toBe('Read/write on 1 · Read only on 1 · No access on 1 · Added later: Read only')
    expect(text(target(gh, 'eu-prod'))).toContain('Locked read only')
  })

  test('Read/write on a tool whose write settings turn no named change on says what it still runs there', async () => {
    give('soc', { tools: { 'gh-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'write', [ids.euProd]: 'write' } }, 'falcon-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.falcon]: 'write' } } }, sshHosts: {} })
    db.prepare("UPDATE tools SET native_settings = ? WHERE name IN ('gh-axi', 'falcon-axi')").run(JSON.stringify({ writes: { allowWrites: false, operations: [] } }))
    const off = await page('/admin/roles/soc'), reason = (t: string, i: string) => text($(target(tool(off, t), i), '.lock-reason'))
    expect(reason('falcon-axi', 'hunt')).toBe('Read/write runs only identity graphql here until the tool’s write settings turn a named change on.')
    expect(reason('gh-axi', 'production')).toBe('Read/write works as Read only here until the tool’s write settings turn a change on.')
    expect(reason('gh-axi', 'eu-prod')).toBe('Read/write works as Read only here until the instance is unlocked.')
    expect(has(tool(off, 'falcon-axi'), 'data-limited')).toBe(true)
    db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'gh-axi'").run(JSON.stringify({ writes: { allowWrites: true, operations: ['issue comment'] } }))
    expect($(target(tool(await page('/admin/roles/soc'), 'gh-axi'), 'production'), '.lock-reason')).toBeUndefined()
  })

  test('a tool whose Raw API mode allows changes says named changes are off and Raw API changes follow the checkbox and routes, as the person page says', async () => {
    give('soc', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: true, instances: { [ids.scanner]: 'write' } } }, sshHosts: {} })
    db.prepare("UPDATE tools SET native_settings = ?, raw_api_mode = 'read-writes' WHERE name = 'hybrid-axi'").run(JSON.stringify({ writes: { allowWrites: false, operations: [] } }))
    expect(text($(target(tool(await page('/admin/roles/soc'), 'hybrid-axi'), 'scanner'), '.lock-reason')))
      .toBe("Named changes are off in the tool's Safety limits for everyone. Raw API changes still follow the role's Raw API checkbox and the listed routes.")
  })

  test('a host with no sudo account keeps the role’s saved sudo, shown ticked and disabled with the reason', async () => {
    give('soc', { tools: {}, sshHosts: { 'build-02': { sudo: true }, 'bastion-01': { sudo: false } } })
    const doc = await page('/admin/roles/soc?show=all'), build = $(doc, 'input[name="sudo.build-02"]')!
    expect([has(build, 'checked'), has(build, 'disabled'), has(build, 'data-sudo-account')]).toEqual([true, true, false])
    expect(text(byId(doc, attr(build, 'aria-describedby')!))).toBe('No sudo account')
    expect(has($(doc, 'input[name="sudo.bastion-01"]'), 'disabled')).toBe(false)
  })

  test('Raw API is a checkbox in the tool row, disabled with the reason while the tool’s Raw API mode is Off', async () => {
    db.prepare("UPDATE tools SET raw_api_mode = 'off' WHERE name = 'gh-axi'").run()
    const doc = await page('/admin/roles/soc'), off = $(tool(doc, 'gh-axi'), 'input[name="raw.gh-axi"]')!
    expect(attr(off, 'type')).toBe('checkbox'); expect(has(off, 'disabled')).toBe(true)
    expect(text(byId(doc, attr(off, 'aria-describedby')!))).toContain('Raw API mode is Off')
    db.prepare("UPDATE tools SET raw_api_mode = 'read' WHERE name = 'gh-axi'").run()
    expect(has($(tool(await page('/admin/roles/soc'), 'gh-axi'), 'input[name="raw.gh-axi"]'), 'disabled')).toBe(false)
  })

  test('an SSH host offers No access and Read/write with a sudo tick after the level, and new hosts stay at No access', async () => {
    const doc = await page('/admin/roles/soc'), ssh = tool(doc, 'ssh-axi'), bastion = target(ssh, 'bastion-01'), build = target(ssh, 'build-02')
    expect($$(bastion, 'fieldset.level label').map(text)).toEqual(['No access', 'Read/write'])
    expect(checked(bastion, 'host.bastion-01')).toBe('write')
    const sudo = $(bastion, 'input[name="sudo.bastion-01"]')!
    expect(has(sudo, 'checked')).toBe(true)
    expect(follows(doc, $(bastion, 'fieldset.level')!, sudo)).toBe(true)
    expect(text(build)).toContain('Locked: commands blocked'); expect(text(build)).toContain('No sudo account')
    const later = $(ssh, '.target-row.later')!
    expect(text(later)).toContain('Hosts added later'); expect($(later, 'input')).toBeUndefined(); expect(text($(later, '.level-text'))).toBe('No access')
  })

  test('a role that generated roles were built from says so with links', async () => {
    const note = $$(await page('/admin/roles/soc'), '.banner').find(b => text(b).includes('generated role'))!
    expect(text(note)).toContain('1 generated role was built from this role and does not follow its changes')
    expect(attr($(note, 'a'), 'href')).toBe('/admin/roles/soc-gen')
  })
})

describe('the role page', () => {

  test('the editor is live, with no banner about the move', async () => {
    const doc = await page('/admin/roles/soc')
    expect($(doc, 'form[data-role-editor]')).toBeDefined()
    expect($$(doc, '.banner-warning').filter(n => !has(n, 'hidden'))).toEqual([])
  })

  test('the SSO rules tab shows only the not-supported notice', async () => {
    const body = $(await page('/admin/roles/soc?tab=sso'), '.role-editor')!
    expect(text(body)).toContain('Role mapping is not yet supported in the new access model')
    expect($(body, 'table, [data-role-editor], [data-add-people], [data-remove-member]')).toBeUndefined()
  })
})

describe('the People tab', () => {
  test('lists the role’s people with a filter, and a person whose role an SSO rule set cannot be removed, with the reason', async () => {
    const doc = await page('/admin/roles/soc?tab=people'), rows = $$(doc, 'tbody tr')
    expect(rows.map(r => text($(r, 'strong')))).toEqual(['Lee Tanaka', 'Maya Okafor', 'Tessa Brandt'])
    const lee = $(rows[0]!, 'button')!
    expect(has(lee, 'disabled')).toBe(true)
    expect(text(byId(doc, attr(lee, 'aria-describedby')!))).toBe('An SSO rule set this role')
    expect($(rows[1]!, 'button[data-remove-member=maya]')).toBeDefined()
    expect($$(await page('/admin/roles/soc?tab=people&q=tes'), 'tbody tr strong').map(text)).toEqual(['Tessa Brandt'])
    const search = $(doc, 'form[data-filter-form]')!
    expect($(search, 'fieldset[disabled], input[disabled], button[disabled]')).toBeUndefined()
    expect([attr(search, 'method'), attr(search, 'action'), attr($(search, 'input[type=search]'), 'name')]).toEqual(['get', '/admin/roles/soc', 'q'])
  })

  test('pages through more people than fit on one page', async () => {
    const insert = db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change, role_id) VALUES (?, ?, ?, 'CANARY-hash', 0, 'soc')")
    for (let i = 0; i < 30; i++) insert.run(`member-${i}`, `member-${i}`, `Member ${String(i).padStart(2, '0')}`)
    const first = await page('/admin/roles/soc?tab=people')
    expect($$(first, 'tbody tr')).toHaveLength(25)
    const next = attr($$(first, 'a').find(a => text(a) === 'Next'), 'href')!
    expect(next).toBe('/admin/roles/soc?tab=people&page=2')
    expect($$(await page(next), 'tbody tr')).toHaveLength(8)
  })

  test('Add people opens a searchable sheet that names the role each person leaves', async () => {
    const sheet = $(await page('/admin/roles/soc?tab=people&sheet=add-people'), 'dialog#sheet-add-people')!
    expect(has(sheet, 'open')).toBe(true)
    expect(text($(sheet, '[data-candidate=noor]'))).toContain('Leaves Platform Engineer')
    expect($(sheet, '[data-candidate=maya]')).toBeUndefined()
    expect($(sheet, 'input[type=search][data-candidate-filter]')).toBeDefined()
  })
})

describe('the History tab', () => {
  test('lists each saved version with who, when and what changed, and restores an older one as a draft', async () => {
    give('soc', { tools: { 'gh-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'write', [ids.lab]: 'read' } } }, sshHosts: { 'bastion-01': { sudo: true } } })
    const [latest, earlier] = $$(await page('/admin/roles/soc?tab=history'), '.versions > li')
    expect(text($(latest!, 'h2'))).toBe('Version 2 Current')
    expect(text(latest)).toContain('Saved by Synthetic User')
    expect($$(latest!, '.change-list li').map(li => $$(li, 'span').filter(n => !$(n, 'span') && !has(n, 'aria-hidden')).map(text).join(' '))).toEqual(['GitHub eu-prod Read only to No access', 'GitHub production Read only to Read/write'])
    expect($(latest!, 'a')).toBeUndefined()
    const restore = attr($$(earlier!, 'a').find(a => text(a) === 'Restore this version'), 'href')!
    expect(restore).toBe('/admin/roles/soc?restore=1&show=all')
    const draft = await page(restore)
    expect(JSON.parse(text($(draft, '[data-role-restore]')))).toMatchObject({ tools: { 'gh-axi': { instances: { [ids.euProd]: 'read', [ids.production]: 'read' } } } })
    expect(text($(draft, '[data-restore-banner]'))).toContain('Version 1 is loaded as a draft')
    expect($$(draft, 'section[data-tool]').filter(t => has(t, 'hidden'))).toEqual([])
    expect((await app.inject({ url: '/admin/roles/soc?restore=9', headers: { cookie } })).statusCode).toBe(404)
  })
})

describe('the change and effect wording', () => {
  const names: AccessNames = { tools: { 'gh-axi': 'GitHub', 'ssh-axi': 'SSH' }, instances: { a: 'production', b: 'lab' }, hosts: { h: 'bastion-01' } }
  test('lists each level, added-later, Raw API, host and sudo change once, with what gives more', () => {
    const before: RoleAccess = { tools: { 'gh-axi': { laterLevel: 'none', rawApi: false, instances: { a: 'read', b: 'write' } } }, sshHosts: { h: { sudo: true } } }
    const after: RoleAccess = { tools: { 'gh-axi': { laterLevel: 'read', rawApi: true, instances: { a: 'write' } } }, sshHosts: {} }
    expect(roleAccessChanges(before, after, names).map(c => [c.subject, c.before, c.after, c.gives])).toEqual([
      ['GitHub lab', 'Read/write', 'No access', false], ['GitHub production', 'Read only', 'Read/write', true],
      ['GitHub instances added later', 'No access', 'Read only', true], ['GitHub raw API calls', 'Not allowed', 'Allowed', true], ['SSH bastion-01', 'Read/write', 'No access', false],
    ])
    expect(roleAccessChanges(after, after, names)).toEqual([])
  })
  test('says what people gain and lose from the levels the server measured', () => {
    const answer = (level: 'none' | 'read' | 'write', roleLevel = level, decidedBy = 'role') => ({ level, roleLevel, decidedBy, rawApi: { level: 'none' as const } })
    expect(effectLines({ targets: [
      { tool: 'gh-axi', targetName: 'production', before: answer('read'), after: answer('write') },
      { tool: 'gh-axi', targetName: 'eu-prod', before: answer('read'), after: null },
      { tool: 'gh-axi', targetName: 'lab', before: answer('read'), after: answer('read', 'write', 'instance-lock') },
    ], later: [] }, names.tools).map(l => [l.kind, l.text])).toEqual([
      ['gain', 'gain read/write on GitHub production'], ['lose', 'lose access to GitHub eu-prod'], ['note', 'the role gives Read/write on GitHub lab, still Read only because of the lock'],
    ])
    const write = (namedChanges: boolean) => ({ level: 'write' as const, roleLevel: 'write' as const, decidedBy: 'role', namedChanges })
    expect(effectLines({ targets: [
      { tool: 'falcon-axi', targetName: 'hunt', before: write(false), after: write(true) },
      { tool: 'falcon-axi', targetName: 'lab', before: write(true), after: write(false) },
    ], later: [] }, { 'falcon-axi': 'Falcon' }).map(l => [l.kind, l.text, l.write])).toEqual([
      ['gain', 'gain named changes on Falcon hunt', true], ['lose', 'lose named changes on Falcon lab, only open writes still run', false],
    ])
  })
  test('says gaining Read/write runs only open writes when named changes stay off, and lists a Raw API change made with a level change', () => {
    const lines = effectLines({ targets: [
      { tool: 'falcon-axi', targetName: 'hunt', before: { level: 'read', roleLevel: 'read', decidedBy: 'role', namedChanges: false, rawApi: { level: 'none' } }, after: { level: 'write', roleLevel: 'write', decidedBy: 'role', namedChanges: false, rawApi: { level: 'write' } } },
    ], later: [] }, { 'falcon-axi': 'Falcon' })
    expect(lines.map(l => [l.kind, l.text, l.write])).toEqual([['gain', 'gain read/write on Falcon hunt, only open writes run', true], ['gain', 'gain raw API reads and changes on Falcon hunt', true]])
  })
  test('says only changes are gained when raw API reads were already allowed', () => {
    const at = (rawApi: 'read' | 'write') => ({ level: 'write' as const, roleLevel: 'write' as const, decidedBy: 'role', namedChanges: true, rawApi: { level: rawApi } })
    expect(effectLines({ targets: [{ tool: 'falcon-axi', targetName: 'hunt', before: at('read'), after: at('write') }], later: [] }, { 'falcon-axi': 'Falcon' }).map(l => [l.kind, l.text, l.write]))
      .toEqual([['gain', 'gain raw API changes on Falcon hunt', true]])
  })
  test('granting or removing a host with only a sudo account reads as gaining or losing the host with sudo, locked or not', () => {
    // The shape effectiveAccess gives such a host (proposal section 6.2): no ordinary account, so it is never listed and is reached with sudo.
    const answer = (decidedBy: string) => ({ roleLevel: 'write' as const, roleSudo: true, ordinary: { list: { allowed: false, decidedBy: 'no-ordinary-account' }, connect: { allowed: false, decidedBy: 'no-ordinary-account' }, command: { allowed: false, decidedBy: 'no-ordinary-account' } },
      sudo: { list: { allowed: false, decidedBy: 'no-ordinary-account' }, connect: { allowed: true, decidedBy: 'role' }, command: { allowed: decidedBy === 'role', decidedBy } } })
    const lines = (before: ReturnType<typeof answer> | null, after: ReturnType<typeof answer> | null) => effectLines({ targets: [{ tool: 'ssh-axi', targetName: 'vault-01', before, after }], later: [] }, names.tools).map(l => [l.kind, l.text, l.write])
    for (const decidedBy of ['role', 'instance-lock']) {
      expect(lines(null, answer(decidedBy)), decidedBy).toEqual([['gain', 'gain SSH vault-01 with sudo', true]])
      expect(lines(answer(decidedBy), null), decidedBy).toEqual([['lose', 'lose SSH vault-01', false]])
    }
  })

  test('names the limit on an SSH host from its command answer, and says what changes on instances added later', () => {
    const host = (allowed: boolean, decidedBy: string) => ({ ordinary: { list: { allowed: true, decidedBy: 'role' }, command: { allowed, decidedBy } }, sudo: { command: { allowed: false, decidedBy: 'role' } } })
    expect(effectLines({ targets: [{ tool: 'ssh-axi', targetName: 'bastion-01', before: host(true, 'role'), after: host(false, 'instance-lock') }], later: [] }, names.tools).map(l => l.text))
      .toEqual(['SSH bastion-01: what can run there changes, limited by the lock'])
    expect(effectLines({ targets: [], later: [{ tool: 'gh-axi', before: 'none', after: 'read' }, { tool: 'gh-axi', before: 'write', after: 'read' }] }, names.tools).map(l => [l.kind, l.text]))
      .toEqual([['gain', 'gain read access to GitHub instances added later'], ['lose', 'drop to read only on GitHub instances added later']])
  })

  test('names what changes when a disabled person or turned-off target loses a role level, instance or SSH host, without altering other fallbacks', () => {
    const blocked = (roleLevel: 'read' | 'write', decidedBy: string) => ({ level: 'none' as const, roleLevel, decidedBy, rawApi: { level: 'none' as const } })
    const unreachedHost = (decidedBy: string) => ({ roleLevel: 'write' as const, roleSudo: false, ordinary: { list: { allowed: false, decidedBy }, command: { allowed: false, decidedBy } }, sudo: { command: { allowed: false, decidedBy } } })
    const unlockedHost = (allowed: boolean, decidedBy: string) => ({ ordinary: { list: { allowed: true, decidedBy: 'role' }, command: { allowed, decidedBy } }, sudo: { command: { allowed: false, decidedBy: 'role' } } })
    const sameLevel = { level: 'write' as const, roleLevel: 'write' as const, decidedBy: 'role', rawApi: { level: 'none' as const } }
    expect(effectLines({ targets: [
      { tool: 'gh-axi', targetName: 'production', before: blocked('write', 'person-disabled'), after: null },
      { tool: 'gh-axi', targetName: 'eu-prod', before: blocked('read', 'tool-off'), after: null },
      { tool: 'gh-axi', targetName: 'lab', before: blocked('read', 'instance-off'), after: null },
      { tool: 'gh-axi', targetName: 'production', before: null, after: blocked('write', 'person-disabled') },
      { tool: 'ssh-axi', targetName: 'bastion-01', before: unreachedHost('person-disabled'), after: null },
      { tool: 'ssh-axi', targetName: 'bastion-01', before: unreachedHost('role'), after: null },
      { tool: 'gh-axi', targetName: 'production', before: sameLevel, after: sameLevel },
      { tool: 'ssh-axi', targetName: 'bastion-01', before: unlockedHost(false, 'instance-lock'), after: unlockedHost(true, 'role') },
    ], later: [] }, names.tools).map(l => [l.kind, l.text])).toEqual([
      ['note', 'the role no longer gives access on GitHub production, which was already No access because of the person being disabled'],
      ['note', 'the role no longer gives access on GitHub eu-prod, which was already No access because of the tool being turned off'],
      ['note', 'the role no longer gives access on GitHub lab, which was already No access because of the instance being turned off'],
      ['note', 'the role gives Read/write on GitHub production, still No access because of the person being disabled'],
      ['note', 'the role no longer gives SSH bastion-01, which was already No access because of the person being disabled'],
      ['note', 'the role no longer gives SSH bastion-01'],
      ['note', 'what GitHub production allows changes'],
      ['note', 'SSH bastion-01: what can run there changes'],
    ])
  })
})
