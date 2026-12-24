import { rmSync } from 'node:fs'
import { join } from 'node:path'
import argon2 from 'argon2'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterEach, beforeAll, describe, expect, test } from 'vitest'
import { accessAdapters, accessRecords } from './fixtures/access-records.js'
import { storeKey, accessStore, type AccessStore } from './fixtures/access-store.js'
import { buildAccessExport, openRestoreReview } from '../src/server/access-migration/restore-review.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { browserCookie } from '../src/server/auth/browser.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore } from '../src/server/store/db.js'
import { readRoleAccess, replaceRoleAccess, setPersonRole } from '../src/server/store/role-access.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'

// Needs review and the restore review of proposal section 2.2 as an administrator's browser receives them, before any script runs.

type Element = DefaultTreeAdapterMap['element']
type Node = DefaultTreeAdapterMap['node']
const password = 'CANARY-local-password'
let adapters: Adapter<unknown>[], s: AccessStore | undefined, close: (() => Promise<void>) | undefined
beforeAll(async () => { adapters = await accessAdapters() })
afterEach(async () => { await close?.(); s?.db.close(); if (s) rmSync(s.directory, { recursive: true, force: true }); s = undefined; close = undefined })

const nodes = (node: Node): Element[] => [...'tagName' in node ? [node as Element] : [], ...'childNodes' in node ? (node as Element).childNodes.flatMap(nodes) : []]
const attr = (e: Element, name: string) => e.attrs.find(a => a.name === name)?.value
const text = (node: Node): string => 'value' in node && node.nodeName === '#text' ? (node as { value: string }).value : 'childNodes' in node ? (node as Element).childNodes.map(text).join('') : ''
const words = (node: Node) => text(node).replace(/\s+/g, ' ').trim()
const page = (html: string) => {
  const all = nodes(parse(html)), main = all.find(e => e.tagName === 'main')!, within = nodes(main)
  const byText = (tag: string, t: string) => within.filter(e => e.tagName === tag && words(e).includes(t))
  return { all, main, within, byText, heading: (t: string) => within.find(e => /^h[1-3]$/.test(e.tagName) && words(e) === t), form: (action: string) => within.filter(e => e.tagName === 'form' && attr(e, 'action') === action) }
}

async function migrationApp() {
  s = accessStore('artium-needs-review-'); const { db } = s, store = createCredentialStore(db, storeKey)
  db.prepare("UPDATE users SET password_hash = ? WHERE id = 'admin'").run(await argon2.hash(password, { type: argon2.argon2id, memoryCost: 1024, timeCost: 1, parallelism: 1 }))
  const { app } = createAppShell({ db, runner: await Runner.create(join(s.directory, 'calls')), audit: new Audit(db), adapters, credentialStore: store, resolver: new SharedIdentityResolver(store, db),
    environment: {}, sshHosts: new SshHosts(db, storeKey) })
  await app.ready(); close = () => app.close()
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'admin', password } }), authorization = `Bearer ${login.json().accessToken as string}`
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
  const admin = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  const call = (method: 'GET' | 'POST' | 'PUT', url: string, payload?: unknown) => app.inject({ method, url, headers: admin, payload: payload as Record<string, unknown> | undefined })
  const browser = { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, 'admin', 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
  const view = async (url: string) => { const r = await app.inject({ url, headers: browser }); expect(r.statusCode, r.body).toBe(200); return page(r.body) }
  // A role the move built for p3 from r1 and r2, as an upgraded store keeps it.
  db.exec(`INSERT INTO roles (id, name) VALUES ('built', 'Built for p3');
    INSERT INTO access_migration_generated_roles (role_id) VALUES ('built');
    INSERT INTO generated_role_sources (role_id, source_role_id) VALUES ('built', 'r1'), ('built', 'r2');
    INSERT INTO role_tool_access (role_id, tool) VALUES ('built', 'gitea-axi');
    UPDATE users SET role_id = 'built' WHERE id = 'p3'`)
  for (const [id, level] of [[s.instances.a, 'write'], [s.instances.b, 'write'], [s.instances.c, 'read']]) db.prepare("INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('built', 'gitea-axi', ?, ?)").run(id, level)
  return { db, s, app, call, view }
}
/** The restore review line a form sends. The parser gives the value as a browser reads it, and the form's script parses a JSON field. */
const sentLine = (within: Element) => { const e = nodes(within).find(e => attr(e, 'name') === 'line')!, value = attr(e, 'value')!; return attr(e, 'data-type') === 'json' ? JSON.parse(value) as string : value }
const fingerprintIn = (form: Element) => attr(nodes(form).find(e => attr(e, 'name') === 'accessFingerprint')!, 'value')

describe('Needs review', () => {
  test('lists each generated role with its source roles and people, and moves its people onto a role', async () => {
    const t = await migrationApp(), roleId = 'built'
    const listed = (await t.view('/admin/access-migration/needs-review')).within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))
    expect(listed).toHaveLength(1)
    expect(words(listed[0]!)).toContain('p3')
    expect(attr(nodes(listed[0]!).find(e => e.tagName === 'a' && words(e).includes('Move'))!, 'href')).toContain('sheet=move')
    // An archived person on the same generated role is neither shown nor moved, because an archived person cannot gain a role.
    setPersonRole(t.db, 'p1', { roleId, ruleId: null }); t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'p1'").run()
    const again = (await t.view('/admin/access-migration/needs-review')).within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))
    expect(words(again[0]!)).not.toContain('p1')
    const sheet = await t.view(`/admin/access-migration/needs-review?sheet=move&role=${roleId}&to=r1`), form = sheet.form('/v1/admin/roles/r1/members')[0]!
    expect(words(nodes(form).find(e => attr(e, 'aria-label') === 'What changes')!)).toContain('p3')
    const add = nodes(form).find(e => attr(e, 'name') === 'add')!
    expect(JSON.parse(attr(add, 'value')!)).toEqual(['p3'])
    const saved = await t.call('PUT', '/v1/admin/roles/r1/members', { add: ['p3'], remove: [], expectedRevision: Number(attr(nodes(form).find(e => attr(e, 'name') === 'expectedRevision')!, 'value')), accessFingerprint: fingerprintIn(form) })
    expect(saved.statusCode, saved.body).toBe(200)
    const after = await t.view('/admin/access-migration/needs-review')
    expect(after.within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))).toEqual([])
    expect(words(after.main)).toContain('Nothing needs review')
  })
})

// Proposal section 6.3: a save whose effect changed since its preview saves nothing, and the screen shows the new effect to save again.
test('moving people after what the move does changed is refused, and the form names the sheet that previews the move again', async () => {
  const t = await migrationApp(), roleId = 'built'
  const sheetUrl = `/admin/access-migration/needs-review?sheet=move&role=${roleId}&to=r1`
  const form = (await t.view(sheetUrl)).form('/v1/admin/roles/r1/members')[0]!, input = (name: string) => attr(nodes(form).find(e => attr(e, 'name') === name)!, 'value')!
  replaceRoleAccess(t.db, 'r1', { tools: {}, sshHosts: {} }, null, Date.now())
  const refused = await t.call('PUT', '/v1/admin/roles/r1/members', { add: JSON.parse(input('add')), remove: [], expectedRevision: Number(input('expectedRevision')), accessFingerprint: fingerprintIn(form) })
  expect([refused.statusCode, refused.json().error.code], refused.body).toEqual([409, 'ACCESS_PREVIEW_STALE'])
  const staleUrl = attr(form, 'data-stale-url')!
  expect(new URL(staleUrl, 'http://localhost').searchParams.get('to')).toBe('r1')
  const again = await t.view(staleUrl), fresh = again.form('/v1/admin/roles/r1/members')[0]!
  expect(words(again.main)).toContain('What this change does changed since your preview. Nothing was saved.')
  expect(fingerprintIn(fresh)).not.toBe(fingerprintIn(form))
  const saved = await t.call('PUT', '/v1/admin/roles/r1/members', { add: JSON.parse(input('add')), remove: [], expectedRevision: Number(attr(nodes(fresh).find(e => attr(e, 'name') === 'expectedRevision')!, 'value')), accessFingerprint: fingerprintIn(fresh) })
  expect(saved.statusCode, saved.body).toBe(200)
})

// Proposal section 6.3: a preview says every change in what each person can do, in the words the confirmation uses, not only the level.
test('the move preview names a Raw API change that leaves each level as it is', async () => {
  const t = await migrationApp(), roleId = 'built'
  const generated = readRoleAccess(t.db, roleId), gitea = generated.tools['gitea-axi']!
  expect(gitea.rawApi).toBe(false)
  replaceRoleAccess(t.db, 'r1', { ...generated, tools: { ...generated.tools, 'gitea-axi': { ...gitea, rawApi: true } } }, null, Date.now())
  const sheet = await t.view(`/admin/access-migration/needs-review?sheet=move&role=${roleId}&to=r1`), form = sheet.form('/v1/admin/roles/r1/members')[0]!
  const changes = words(nodes(form).find(e => attr(e, 'aria-label') === 'What changes')!)
  expect(changes).toContain('p3')
  // Proposal section 2.4: Raw API gives raw reads on Read only and raw reads and changes on Read/write.
  expect(changes).toContain('gain raw API reads and changes on Gitea ga')
  expect(changes).toContain('gain raw API reads on Gitea gc')
  expect(changes).not.toContain('Read/write to Read/write')
})

test('a generated role held only by archived people leaves Needs review', async () => {
  const t = await migrationApp()
  const built = async () => (await t.view('/admin/access-migration/needs-review')).within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))
  expect(words((await built())[0]!)).toContain('p3')
  t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'p3'").run()
  expect(await built()).toEqual([])
})

test('a claimed or revoked invitation does not keep a generated role on Needs review, and an expired unclaimed one does', async () => {
  const t = await migrationApp()
  const built = async () => (await t.view('/admin/access-migration/needs-review')).within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))
  const roleId = 'built'
  t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'p3'").run()
  const invite = t.db.prepare('INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, user_id, created_at, created_by, expires_at, claimed_at, revoked_at, role_id) VALUES (?, ?, \'idp\', ?, ?, ?, 1, \'p1\', 2, ?, ?, ?)')
  t.db.exec("INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example')")
  invite.run('claimed', 'CANARY-claimed', 'claimed', 'Claimed', 'p1', 2, null, roleId)
  invite.run('revoked', 'CANARY-revoked', 'revoked', 'Revoked', null, null, 2, roleId)
  expect(await built()).toEqual([])
  invite.run('expired', 'CANARY-expired', 'expired', 'Expired', null, null, null, roleId)
  expect(await built()).toHaveLength(1)
})

test('Needs review is in the navigation only while a generated role is on it, and Restore review only while a review is open', async () => {
  const t = await migrationApp()
  const linked = async () => (await t.view('/admin')).all.filter(e => e.tagName === 'a' && ['/admin/access-migration/needs-review', '/admin/access-restore'].includes(attr(e, 'href')!)).map(e => attr(e, 'href')).filter((h, i, all) => all.indexOf(h) === i)
  expect(await linked()).toEqual(['/admin/access-migration/needs-review'])
  t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'p3'").run()
  expect(await linked()).toEqual([])
  openRestoreReview(t.db, null)
  expect(await linked()).toEqual(['/admin/access-restore'])
})

describe('the restore review', () => {
  test('lists each role to confirm by its typed name while the store is in restore review', async () => {
    const t = await migrationApp(); openRestoreReview(t.db, null)
    const p = await t.view('/admin/access-restore'), rows = p.within.filter(e => e.tagName === 'tr').slice(1)
    expect(rows.map(r => words(nodes(r).find(e => e.tagName === 'strong')!))).toEqual(['People on Built for p3', 'People on r1', 'People on r2'])
    const typed = nodes(rows[0]!).find(e => attr(e, 'name') === 'confirmName')!
    expect([attr(typed, 'required'), attr(typed, 'pattern')]).toEqual(['', 'Built for p3'])
    expect(nodes(rows[0]!).filter(e => attr(e, 'name') === 'action').map(e => attr(e, 'value'))).toEqual(['confirm'])
    const resolved = await t.call('POST', '/v1/admin/access-restore/review/resolve', { line: sentLine(rows[0]!), action: 'confirm', confirmName: 'Built for p3' })
    expect(resolved.statusCode, resolved.body).toBe(200)
    expect((await t.view('/admin/access-restore')).within.filter(e => e.tagName === 'tr').slice(1)).toHaveLength(2)
  })

  test('a review that starts empty stays open on view until an administrator closes it', async () => {
    const t = await migrationApp(); openRestoreReview(t.db, buildAccessExport(t.db, {}))
    for (let i = 0; i < 2; i++) expect((await t.view('/admin/access-restore')).form('/v1/admin/access-restore/review/close')).toHaveLength(1)
    expect((await t.call('GET', '/v1/admin/access-restore/review')).json()).toMatchObject({ open: true, lines: [] })
    expect((await t.call('POST', '/v1/admin/access-restore/review/close', {})).statusCode).toBe(200)
    expect(words((await t.view('/admin/access-restore')).main)).toContain('No restore review is open')
  })

  test('a tool with other limits shows each difference in words, and an export without limits says so', async () => {
    const t = await migrationApp(), save = (tool: string, native: unknown, restrict: number, mode: string, routes: unknown) => t.db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = ?, raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(JSON.stringify(native), restrict, mode, JSON.stringify(routes), tool)
    const shown = async (name: string) => { const [row] = (await t.view('/admin/access-restore')).within.filter(e => e.tagName === 'tr' && words(e).includes(name)); return nodes(row!).filter(e => e.tagName === 'strong' || (e.tagName === 'span' && attr(e, 'class') === 'supporting')).map(words) }
    save('beyondtrust-axi', { writes: { allowWrites: true, operations: ['group.create', 'group.update'] } }, 1, 'off', { get: [], write: [] })
    save('gh-axi', {}, 1, 'read', { get: ['*'], write: [] }); save('az-axi', { description: 'plain' }, 1, 'off', { get: [], write: [] })
    const exported = buildAccessExport(t.db, {})
    save('beyondtrust-axi', { writes: { allowWrites: true, operations: ['group.create', 'group.delete'], allowDeletes: true } }, 0, 'off', { get: [], write: [] })
    save('gh-axi', {}, 1, 'read-writes', { get: [], write: ['POST repos/*'] }); save('az-axi', { description: '<b>CANARY</b>' }, 1, 'off', { get: [], write: [] })
    openRestoreReview(t.db, exported)
    const differ = 'These settings differ from the replaced store.'
    expect(await shown('BeyondTrust')).toEqual(['BeyondTrust PM Cloud has other limits', differ, 'Restrict commands: on before, off now', 'writes / operations: adds group.delete and removes group.update', 'Allow deletes: not set before, on now'])
    expect(await shown('GitHub')).toEqual(['GitHub has other limits', differ, 'Raw API mode: read before, read-writes now', 'Raw API GET routes: * before, any path now', 'Raw API write routes: none before, POST repos/* now'])
    expect(await shown('Azure has other limits')).toContain('description: plain before, <b>CANARY</b> now')
    openRestoreReview(t.db, { ...exported, tools: exported.tools.map(({ name, enabled }) => ({ name, enabled })) })
    expect(await shown('GitHub')).toEqual(['The export does not record the limits of GitHub', 'It may allow more than the replaced store did. Check its Safety limits and Advanced tabs before you accept it.'])
    // Settings Artium never writes, whose members have no text of their own, are shown as JSON.
    const odd = (x: number) => ({ toString: null, valueOf: null, x }), foreign = (now: unknown) => { openRestoreReview(t.db, JSON.parse(JSON.stringify({ ...exported, tools: exported.tools.map(e => e.name === 'gh-axi' ? { ...e, limits: { ...e.limits, nativeSettings: { extra: [odd(1), odd(2)] } } } : e) })) as typeof exported); save('gh-axi', now, 1, 'read', { get: ['*'], write: [] }) }
    foreign({ extra: [odd(2), 'b'] }); expect(await shown('GitHub')).toContain('extra: adds b and removes {"toString":null,"valueOf":null,"x":1}')
    foreign({}); expect(await shown('GitHub')).toContain('extra: {"toString":null,"valueOf":null,"x":1}, {"toString":null,"valueOf":null,"x":2} before, not set now')
  })

  test('a setting named like an object method shows its own name and values', async () => {
    const t = await migrationApp(), save = (native: unknown) => t.db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'az-axi'").run(JSON.stringify(native))
    save({}); const exported = buildAccessExport(t.db, {})
    save({ constructor: 'one', toString: true, writes: { valueOf: 'two' } }); openRestoreReview(t.db, exported)
    const [row] = (await t.view('/admin/access-restore')).within.filter(e => e.tagName === 'tr' && words(e).includes('Azure has other limits'))
    expect(nodes(row!).filter(e => attr(e, 'class') === 'supporting').map(words).slice(1)).toEqual(['constructor: not set before, one now', 'toString: not set before, on now', 'writes / valueOf: not set before, two now'])
  })

  test('raw API access without named routes says that the tool decides the paths, and the page says what its lines are', async () => {
    const t = await migrationApp(), records = accessRecords(t.db); records.role('raw'); records.rawApi('ha-axi', 'read-writes')
    const exported = buildAccessExport(t.db, {})
    records.give('raw', 'ha-axi', { [t.s.more['ha-axi'].x]: 'write' }, { rawApi: true }); records.hold('p4', 'raw'); openRestoreReview(t.db, exported)
    const { within, main } = await t.view('/admin/access-restore'), titles = within.filter(e => e.tagName === 'strong').map(words)
    expect(titles).toEqual(expect.arrayContaining(['p4 has raw API reads on the paths the tool allows on Home Assistant hax', 'p4 has raw API changes on the paths the tool allows on Home Assistant hax']))
    expect(words(main)).toContain('or a tool whose limits differ from it or are not recorded in it.')
  })

  test.each(['reduce', 'accept'] as const)('every kind of line is resolved by what its %s form sends', async action => {
    const t = await migrationApp(), exported = buildAccessExport(t.db, {}), people = exported.people.map(p => ({ ...p, state: p.id === 'p1' ? 'disabled' as const : p.state }))
    const replaced = { ...exported, people, access: [], tools: exported.tools.map(e => e.name === 'gh-axi' ? { ...e, enabled: false } : e.name === 'gitea-axi' ? { ...e, limits: { ...e.limits!, rawApiMode: 'read' as const } } : e), targets: exported.targets.map(e => e.id === t.s.instances.a ? { ...e, enabled: false } : e.id === t.s.instances.b ? { ...e, locked: true } : e) }
    openRestoreReview(t.db, replaced)
    const lines = async () => ((await t.call('GET', '/v1/admin/access-restore/review')).json() as { lines: { key: string; kind: string; confirmName: string }[] }).lines
    const kinds = new Set((await lines()).map(l => l.kind)); expect([...kinds].sort()).toEqual(['access', 'person-enabled', 'target-on', 'target-unlocked', 'tool-limits', 'tool-on'])
    for (const kind of kinds) {
      const before = await lines(), at = before.findIndex(l => l.kind === kind); expect(at, kind).toBeGreaterThanOrEqual(0)
      const row = (await t.view('/admin/access-restore')).within.filter(e => e.tagName === 'tr').slice(1)[at]!, form = nodes(row).find(e => e.tagName === 'form' && nodes(e).some(i => attr(i, 'name') === 'action' && attr(i, 'value') === action))!
      const sent = await t.call('POST', '/v1/admin/access-restore/review/resolve', { line: sentLine(form), action, ...action === 'accept' ? { confirmName: before[at]!.confirmName } : {} })
      expect(sent.statusCode, `${kind}: ${sent.body}`).toBe(200); expect((await lines()).map(l => l.key)).not.toContain(before[at]!.key)
    }
  })

  describe('says that the review closes exactly where the action closes it', () => {
    type Exported = ReturnType<typeof buildAccessExport>
    const closes = 'No line is left after this, so the review closes and people who are not administrators are let in again.'
    /** The review of the store against its edited export, where p3 is not an administrator and signs in with a real password. */
    async function reviewed(edit: ((e: Exported) => Exported) | null) {
      const t = await migrationApp()
      t.db.exec("UPDATE users SET password_hash = (SELECT password_hash FROM users WHERE id = 'admin') WHERE id = 'p3'")
      openRestoreReview(t.db, edit && edit(buildAccessExport(t.db, {})))
      const forms = async (action: string) => (await t.view('/admin/access-restore')).form('/v1/admin/access-restore/review/resolve').filter(f => nodes(f).some(e => attr(e, 'name') === 'action' && attr(e, 'value') === action))
      const promised = async (action: string) => (await forms(action)).map(f => attr(f, 'data-confirm')!.includes(closes))
      const letIn = async () => { const r = await t.app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'p3', password } }); return r.statusCode === 200 ? true : r.json().error.code as string }
      /** Sends the first form of the action, and answers whether its text promised to close the review. */
      const resolveFirst = async (action: string) => {
        const [form] = await forms(action), typed = nodes(form!).find(e => attr(e, 'name') === 'confirmName')
        const lines = (await t.call('GET', '/v1/admin/access-restore/review')).json().lines as { key: string, confirmName: string }[], line = sentLine(form!)
        const r = await t.call('POST', '/v1/admin/access-restore/review/resolve', { line, action, ...typed ? { confirmName: lines.find(l => l.key === line)!.confirmName } : {} }); expect(r.statusCode, r.body).toBe(200)
        return attr(form!, 'data-confirm')!.includes(closes)
      }
      return { t, promised, letIn, resolveFirst }
    }
    const disabled = (...ids: string[]) => (e: Exported): Exported => ({ ...e, people: e.people.map(p => ids.includes(p.id) ? { ...p, state: 'disabled' as const } : p) })

    test.each(['reduce', 'accept'])('%s with two lines and with one line left', async action => {
      const r = await reviewed(disabled('p1', 'p2'))
      expect([await r.promised('reduce'), await r.promised('accept')]).toEqual([[false, false], [false, false]])
      expect([await r.resolveFirst(action), await r.letIn()]).toEqual([false, 'ACCESS_RESTORE_REVIEW'])
      expect([await r.promised('reduce'), await r.promised('accept')]).toEqual([[true], [true]])
      expect([await r.resolveFirst(action), await r.letIn()]).toEqual([true, true])
    })

    test('confirm with several roles and with one role left', async () => {
      const r = await reviewed(null)
      expect(await r.promised('confirm')).toEqual([false, false, false])
      expect([await r.resolveFirst('confirm'), await r.letIn()]).toEqual([false, 'ACCESS_RESTORE_REVIEW'])
      expect([await r.resolveFirst('confirm'), await r.letIn()]).toEqual([false, 'ACCESS_RESTORE_REVIEW'])
      expect([await r.resolveFirst('confirm'), await r.letIn()]).toEqual([true, true])
    })

    test('one reduction that resolves both lines left says so, while accepting one of them does not', async () => {
      const r = await reviewed(e => ({ ...e, tools: e.tools.map(x => x.name === 'falcon-axi' ? { ...x, enabled: false, limits: { ...x.limits!, rawApiMode: 'read' as const } } : x) }))
      expect([await r.promised('reduce'), await r.promised('accept')]).toEqual([[true, true], [false, false]])
      expect(await r.letIn()).toBe('ACCESS_RESTORE_REVIEW')
      expect([await r.resolveFirst('reduce'), await r.letIn()]).toEqual([true, true])
    })

    test('two lines of one instance that need two reductions promise nothing until one is left', async () => {
      const r = await reviewed(e => ({ ...e, targets: e.targets.map(x => x.id === s!.more['falcon-axi'].x ? { ...x, enabled: false, locked: true } : x) }))
      expect(await r.promised('reduce')).toEqual([false, false])
      expect([await r.resolveFirst('reduce'), await r.letIn()]).toEqual([false, 'ACCESS_RESTORE_REVIEW'])
      expect([await r.resolveFirst('reduce'), await r.letIn()]).toEqual([true, true])
    })

    test('a reduction that would be refused promises nothing, and showing the page changes nothing', async () => {
      const r = await reviewed(e => ({ ...e, people: e.people.map(p => p.id === 'admin' ? { ...p, administrator: false } : p) }))
      const users = () => r.t.db.prepare('SELECT * FROM users ORDER BY id').all(), before = users()
      expect([await r.promised('reduce'), await r.promised('accept')]).toEqual([[false], [true]])
      expect(users()).toEqual(before)
    })
  })

  test('a new administrator is offered the demotion, and reducing the last line closes the review', async () => {
    const t = await migrationApp(); openRestoreReview(t.db, buildAccessExport(t.db, {}))
    t.db.prepare("UPDATE users SET administrator = 1 WHERE id = 'p1'").run()
    const row = (await t.view('/admin/access-restore')).within.filter(e => e.tagName === 'tr' && words(e).includes('p1 is an administrator'))
    expect(row).toHaveLength(1)
    const reduce = nodes(row[0]!).find(e => e.tagName === 'form' && nodes(e).some(i => attr(i, 'name') === 'action' && attr(i, 'value') === 'reduce'))!
    expect(words(reduce)).toContain('Remove administrator from p1')
    const line = sentLine(reduce)
    expect((await t.call('POST', '/v1/admin/access-restore/review/resolve', { line, action: 'reduce' })).statusCode).toBe(200)
    expect(t.db.prepare("SELECT administrator FROM users WHERE id = 'p1'").get()).toEqual({ administrator: 0 })
    expect(words((await t.view('/admin/access-restore')).main)).toContain('No restore review is open')
  })
})
