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
import { replaceRoleAccess, setPersonRole, type AccessModel, type RoleAccess } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { effectLines, roleAccessChanges, type AccessNames } from '../src/views/role-access-changes.js'
import { keepShadowRebuildCurrent } from './fixtures/shadow-rebuild.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { $, $$, attr, byId, contains, follows, has, parseHtml, text, type Node } from './fixtures/html-tree.js'
import { seedToolUser } from './fixtures/tokens.js'

// Expected pages come from the proposal: section 2.2 (the role page rows), 2.5 (reading before scripts load, radio groups named for
// their instance, levels as words), 6.1 (SSH "added later" is No access) and 7.3 (who sees what in each access_model state).

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 8).toString('base64') })
const admin = 'synthetic-development-user'
let directory: string, release: () => void, db: ReturnType<typeof openStore>, store: MutableCredentialStore, app: ReturnType<typeof createAppShell>['app'], cookie: string, reset: () => void
let ids: { production: string; lab: string; euProd: string; scanner: string; falcon: string }
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-role-editor-'))
  db = openStore(join(directory, 'artium.db'), key); store = createCredentialStore(db, key)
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
  release = keepShadowRebuildCurrent(db)
  const source = new EmbeddedSecretSource(store)
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {},
    adapters: [createGhAdapter(source), createHybridAdapter(source, join(directory, 'writes.log'))], sshHosts: new SshHosts(db, key) }).app
  await app.ready()
  cookie = `artium-session=${createBrowserSession(db, admin, 'CANARY-csrf').id}`
  reset = createStoreSnapshot(db)
})
beforeEach(() => {
  reset(); model('trial')
  give('soc', { tools: { 'gh-axi': { laterLevel: 'none', rawApi: false, instances: { [ids.production]: 'read', [ids.lab]: 'read', [ids.euProd]: 'read' } } }, sshHosts: { 'bastion-01': { sudo: true } } })
  for (const id of ['maya', 'tessa']) setPersonRole(db, id, { roleId: 'soc', ruleId: null })
  setPersonRole(db, 'lee', { roleId: 'soc', ruleId: 'rule-soc' }); setPersonRole(db, 'noor', { roleId: 'platform', ruleId: null })
})
afterAll(async () => { release(); await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const model = (m: AccessModel) => db.prepare('UPDATE access_settings SET access_model = ?').run(m)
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

describe('the Access tab in the trial', () => {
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

describe('each access model state', () => {
  test('in shadow today’s role page stays, and the new screens are a read-only preview labelled After the move', async () => {
    model('shadow')
    const today = await page('/admin/roles/soc')
    expect($(today, 'form[action="/v1/admin/roles/soc/tools"]')).toBeDefined()
    expect($(today, 'form[data-role-editor]')).toBeUndefined()
    const link = $$(today, 'a').find(a => text(a) === 'After the move')!
    expect(attr(link, 'href')).toBe('/admin/roles/soc?view=after-move')
    const preview = await page(attr(link, 'href')!)
    expect(text($(preview, '.banner'))).toContain('After the move')
    expect($(preview, 'form[data-role-editor], #sheet-review, [data-save-bar], input[type=radio], input[name^="sudo."]')).toBeUndefined()
    expect($$(preview, 'nav.tabs a').every(a => attr(a, 'href')!.includes('view=after-move'))).toBe(true)
    const people = await page('/admin/roles/soc?view=after-move&tab=people')
    expect($$(people, 'a, button').some(b => /^(Add people|Remove)$/.test(text(b)))).toBe(false)
  })

  test('in trial and final the editor is live, and in a paused trial it says that the old model decides from its copy', async () => {
    for (const m of ['trial', 'final'] as const) { model(m); const doc = await page('/admin/roles/soc'); expect($(doc, 'form[data-role-editor]')).toBeDefined(); expect(text(doc)).not.toContain('The trial is paused') }
    model('trial-paused')
    const paused = await page('/admin/roles/soc')
    expect($(paused, 'form[data-role-editor]')).toBeDefined()
    expect(text($(paused, '.banner-warning'))).toContain('The old access model decides each call from its copy')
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
    expect(text(byId(doc, attr(lee, 'aria-describedby')!))).toBe('An SSO rule sets this role')
    expect($(rows[1]!, 'button[data-remove-member=maya]')).toBeDefined()
    expect($$(await page('/admin/roles/soc?tab=people&q=tes'), 'tbody tr strong').map(text)).toEqual(['Tessa Brandt'])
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
    expect(restore).toBe('/admin/roles/soc?restore=1')
    const draft = await page(restore)
    expect(JSON.parse(text($(draft, '[data-role-restore]')))).toMatchObject({ tools: { 'gh-axi': { instances: { [ids.euProd]: 'read', [ids.production]: 'read' } } } })
    expect($$(draft, '.banner-info').map(text).some(t => t.includes('Version 1 is loaded as a draft'))).toBe(true)
    expect((await app.inject({ url: '/admin/roles/soc?restore=9', headers: { cookie } })).statusCode).toBe(404)
  })
})

describe('the change and effect wording', () => {
  const names: AccessNames = { tools: { 'gh-axi': 'GitHub' }, instances: { a: 'production', b: 'lab' }, hosts: { h: 'bastion-01' } }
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
    ] }, names.tools).map(l => [l.kind, l.text])).toEqual([
      ['gain', 'gain read/write on GitHub production'], ['lose', 'lose access to GitHub eu-prod'], ['note', 'the role gives Read/write on GitHub lab, still Read only because of the lock'],
    ])
    const write = (namedChanges: boolean) => ({ level: 'write' as const, roleLevel: 'write' as const, decidedBy: 'role', namedChanges })
    expect(effectLines({ targets: [
      { tool: 'falcon-axi', targetName: 'hunt', before: write(false), after: write(true) },
      { tool: 'falcon-axi', targetName: 'lab', before: write(true), after: write(false) },
    ] }, { 'falcon-axi': 'Falcon' }).map(l => [l.kind, l.text, l.write])).toEqual([
      ['gain', 'gain named changes on Falcon hunt', true], ['lose', 'lose named changes on Falcon lab, only open writes still run', false],
    ])
  })
})
