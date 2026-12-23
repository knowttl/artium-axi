import { rmSync, statSync, utimesSync } from 'node:fs'
import { join } from 'node:path'
import argon2 from 'argon2'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterEach, beforeAll, describe, expect, test } from 'vitest'
import { accessMigrationAdapters, oldRecords } from './fixtures/access-migration.js'
import { trialKey, trialStore, type TrialStore } from './fixtures/access-trial.js'
import { writeOldModelCopy } from '../src/server/access-migration/copy.js'
import { buildAccessExport, openRestoreReview } from '../src/server/access-migration/restore-review.js'
import { previewPath } from '../src/server/admin/access-changes.js'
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
import { adminAccessMigrationRoutes as routes } from '../src/shared/api.js'

// The migration screens of proposal section 2.2 as an administrator's browser receives them, before any script runs.

type Element = DefaultTreeAdapterMap['element']
type Node = DefaultTreeAdapterMap['node']
const password = 'CANARY-local-password'
let adapters: Adapter<unknown>[], s: TrialStore | undefined, close: (() => Promise<void>) | undefined
beforeAll(async () => { adapters = await accessMigrationAdapters() })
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
const section = (heading: Element, all: Element[]) => all.filter(e => (e.tagName === 'section' || e.tagName === 'dialog') && nodes(e).includes(heading)).at(-1)!

async function migrationApp() {
  s = trialStore('artium-migration-pages-'); const { db } = s, store = createCredentialStore(db, trialKey)
  db.prepare("UPDATE users SET password_hash = ? WHERE id = 'admin'").run(await argon2.hash(password, { type: argon2.argon2id, memoryCost: 1024, timeCost: 1, parallelism: 1 }))
  const { app } = createAppShell({ db, runner: await Runner.create(join(s.directory, 'calls')), audit: new Audit(db), adapters, credentialStore: store, resolver: new SharedIdentityResolver(store, db),
    environment: {}, sshHosts: new SshHosts(db, trialKey), accessBackup: { databaseFile: s.file, keyProvider: trialKey } })
  await app.ready(); close = () => app.close()
  const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'admin', password } }), authorization = `Bearer ${login.json().accessToken as string}`
  const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
  const admin = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  const call = (method: 'GET' | 'POST' | 'PUT', url: string, payload?: unknown) => app.inject({ method, url, headers: admin, payload: payload as Record<string, unknown> | undefined })
  const browser = { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, 'admin', 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
  const view = async (url: string) => { const r = await app.inject({ url, headers: browser }); expect(r.statusCode, r.body).toBe(200); return page(r.body) }
  const preview = async (move: 'trial' | 'pause' | 'resume' | 'finish') => (await call('POST', previewPath(routes[move]), {})).json()
  const move = async (move: 'trial' | 'pause' | 'resume' | 'finish', fingerprint: string) => { const r = await call('POST', routes[move].path, { accessFingerprint: fingerprint }); expect(r.statusCode, r.body).toBe(200) }
  const ready = async () => {
    expect((await call('PUT', routes.decision.path, { tool: 'kubernetes-axi', operation: 'logs', choice: 'off' })).statusCode).toBe(200)
    expect((await call('PUT', routes.backupDirectory.path, { directory: s!.backups, expectedRevision: (await call('GET', routes.state.path)).json().revision })).statusCode).toBe(200)
  }
  return { db, s, app, call, view, preview, move, ready }
}
const fingerprintIn = (form: Element) => attr(nodes(form).find(e => attr(e, 'name') === 'accessFingerprint')!, 'value')

describe('the migration review in shadow', () => {
  test('shows the three counts, a card per decision with nothing chosen, the losses and the report export', async () => {
    const t = await migrationApp(); oldRecords(t.db).kubernetesSessions({ p1: ['logs'] })
    const p = await t.view('/admin/access-migration')
    expect(p.byText('span', 'Gains').length && p.byText('span', 'Losses').length && p.byText('span', 'Later only').length).toBeTruthy()
    const card = section(p.heading('Kubernetes logs sessions')!, p.within)
    expect(words(card)).toContain('Needs your decision')
    expect(words(card)).toContain('p1 can use it today')
    expect(nodes(card).filter(e => attr(e, 'class')?.split(' ').includes('chosen'))).toEqual([])
    const [off, on] = p.form(routes.decision.path).filter(f => nodes(card).includes(f))
    expect(Object.fromEntries(nodes(off!).filter(e => e.tagName === 'input' && attr(e, 'type') === 'hidden' && !attr(e, 'name')?.startsWith('_')).map(e => [attr(e, 'name'), attr(e, 'value')]))).toEqual({ tool: 'kubernetes-axi', operation: 'logs', choice: 'off' })
    const typed = nodes(on!).find(e => e.tagName === 'input' && attr(e, 'type') === 'text')!
    expect([attr(typed, 'name'), attr(typed, 'required'), attr(typed, 'pattern')]).toEqual(['confirmName', '', 'logs'])
    expect(attr(on!, 'data-confirm-title')).toBe('Turn Kubernetes logs sessions on for everyone?')
    expect(p.within.filter(e => e.tagName === 'a').map(e => attr(e, 'href'))).toEqual(expect.arrayContaining(['/v1/admin/access-migration/report?format=csv', '/v1/admin/access-migration/report?format=json']))
    const losers = [...new Set(((await t.call('GET', '/v1/admin/access-migration/report?format=json')).json().rows as { category: string; subject: { username: string } }[]).filter(r => r.category === 'loss').map(r => r.subject.username))]
    const losses = section(p.heading(losers.length === 1 ? '1 person loses something' : `${losers.length} people lose something`)!, p.within)
    for (const person of losers) expect(words(losses)).toContain(person)
  })

  test('Start the trial is disabled with each blocker beside it until the cards are decided and a backup directory outside the data volume is set', async () => {
    const t = await migrationApp(); oldRecords(t.db).kubernetesSessions({ p1: ['logs'] })
    const before = await t.view('/admin/access-migration'), start = before.byText('button', 'Sign off this report and start the trial')[0]!
    expect(attr(start, 'disabled')).toBe('')
    const reason = before.within.find(e => attr(e, 'id') === attr(start, 'aria-describedby'))!
    expect(words(reason)).toContain('1 operation card needs a decision: kubernetes-axi logs.')
    expect(words(reason)).toContain('No backup directory is set.')
    expect(words(before.main)).toContain('writable mount outside the data volume')

    await t.ready()
    const after = await t.view('/admin/access-migration'), link = after.byText('a', 'Sign off this report and start the trial')[0]!
    expect(attr(link, 'href')).toBe('/admin/access-migration?sheet=start-trial')
    const sheet = await t.view('/admin/access-migration?sheet=start-trial'), dialog = sheet.within.find(e => attr(e, 'id') === 'sheet-start-trial')!
    expect(attr(dialog, 'open')).toBe('')
    expect(words(dialog)).toContain(t.s.backups)
    const form = sheet.form(routes.trial.path)[0]!
    expect(fingerprintIn(form)).toBe((await t.preview('trial')).fingerprint)
    await t.move('trial', fingerprintIn(form)!)
    expect((await t.call('GET', routes.state.path)).json().accessModel).toBe('trial')
  })

  test('the decisions route turns an operation on for everyone only with its name typed', async () => {
    const t = await migrationApp(); oldRecords(t.db).kubernetesSessions({ p1: ['logs'] })
    const decide = (extra: object) => t.call('PUT', routes.decision.path, { tool: 'kubernetes-axi', operation: 'logs', choice: 'on', ...extra })
    for (const extra of [{}, { confirmName: 'exec' }]) {
      const refused = await decide(extra)
      expect([refused.statusCode, refused.json().error.code]).toEqual([428, 'CONFIRMATION_REQUIRED'])
    }
    expect(t.db.prepare('SELECT COUNT(*) AS n FROM access_migration_decisions').get()).toEqual({ n: 0 })
    expect((await decide({ confirmName: 'logs' })).statusCode).toBe(200)
    expect(t.db.prepare('SELECT choice FROM access_migration_decisions').all()).toEqual([{ choice: 'on' }])
  })

  test('viewing the migration page and its sheets writes nothing in the backup directory, and the POST preview still probes it', async () => {
    const t = await migrationApp(); oldRecords(t.db).kubernetesSessions({ p1: ['logs'] }); await t.ready()
    utimesSync(t.s.backups, 0, 0)
    await Promise.all(['/admin/access-migration', '/admin/access-migration?sheet=start-trial', '/admin/access-migration'].map(url => t.view(url)))
    expect(statSync(t.s.backups).mtimeMs).toBe(0)
    expect((await t.preview('trial')).allowed).toBe(true)
    expect(statSync(t.s.backups).mtimeMs).toBeGreaterThan(0)
  })

  test('where an SSO rule gives a role, the cards SSO would need are replaced by the not-supported notice', async () => {
    const t = await migrationApp(); t.db.exec("INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test')"); oldRecords(t.db).rule('rule-1', 'r1')
    const p = await t.view('/admin/access-migration')
    expect(words(p.main)).toContain('Role mapping is not yet supported in the new access model')
    expect(p.heading('One person is matched by two SSO rules')).toBeUndefined()
  })
})

describe('the trial', () => {
  async function inTrial() {
    const t = await migrationApp(); await t.ready(); await t.move('trial', (await t.preview('trial')).fingerprint)
    return t
  }
  const lowerP1 = (t: Awaited<ReturnType<typeof migrationApp>>) => {
    const r1 = readRoleAccess(t.db, 'r1'), gitea = r1.tools['gitea-axi']!
    replaceRoleAccess(t.db, 'r1', { ...r1, tools: { ...r1.tools, 'gitea-axi': { ...gitea, instances: { ...gitea.instances, [t.s.instances.a]: 'read' } } } }, 'admin', Date.now()); writeOldModelCopy(t.db)
  }

  test('a bar on every admin page states the mode and links to the migration page, with no action of its own', async () => {
    const t = await inTrial()
    for (const url of ['/admin', '/admin/users', '/admin/roles', '/admin/access-migration']) {
      const bar = (await t.view(url)).within.find(e => attr(e, 'data-access-trial') === 'trial')!
      expect(words(bar)).toContain('Trial of the new access model')
      expect(nodes(bar).filter(e => e.tagName === 'form' || e.tagName === 'button')).toEqual([])
      expect(nodes(bar).filter(e => e.tagName === 'a').map(e => attr(e, 'href'))).toEqual(['/admin/access-migration'])
    }
  })

  test('Go back lists everyone the pause preview takes access from, and Finish says it cannot be undone and what a restore costs', async () => {
    const t = await inTrial(); lowerP1(t)
    const p = await t.view('/admin/access-migration')
    expect(p.byText('a', 'Go back').map(e => attr(e, 'href'))).toEqual(['/admin/access-migration?sheet=go-back'])
    const back = await t.view('/admin/access-migration?sheet=go-back'), dialog = back.within.find(e => attr(e, 'id') === 'sheet-go-back')!
    expect(words(nodes(dialog).find(e => e.tagName === 'h2')!)).toBe('Go back to the old access model?')
    const people = nodes(dialog).find(e => attr(e, 'aria-label') === 'Who loses access')!
    expect(words(people)).toContain('p1')
    expect(words(people)).toMatch(/loses read\b.* on Gitea ga/)
    expect(fingerprintIn(back.form(routes.pause.path)[0]!)).toBe((await t.preview('pause')).fingerprint)

    const finish = (await t.view('/admin/access-migration?sheet=finish')).within.find(e => attr(e, 'id') === 'sheet-finish')!
    expect(words(finish)).toContain('This cannot be undone.')
    expect(words(finish)).toContain('needs an empty volume, ends every session, revokes every delegated token')
  })

  test('paused, the page says who has less than their role gives, and Resume lists who gets access back', async () => {
    const t = await inTrial(); lowerP1(t); await t.move('pause', (await t.preview('pause')).fingerprint)
    const p = await t.view('/admin/access-migration'), paused = section(p.heading('The old model is deciding again')!, p.within)
    expect(words(paused)).toContain('1 person has less than their role gives until you resume.')
    expect((await t.view('/admin/users')).within.find(e => attr(e, 'data-access-trial') === 'trial-paused')).toBeDefined()
    const resume = await t.view('/admin/access-migration?sheet=resume'), dialog = resume.within.find(e => attr(e, 'id') === 'sheet-resume')!
    expect(words(nodes(dialog).find(e => attr(e, 'aria-label') === 'Who gets access back')!)).toMatch(/gets back read\b.* on Gitea ga/)
    expect(resume.within.find(e => attr(e, 'id') === 'sheet-go-back')).toBeUndefined()
  })
})

describe('Needs review', () => {
  test('lists each generated role with its source roles and people, and offers the move only once the trial runs', async () => {
    const t = await migrationApp()
    const shadow = await t.view('/admin/access-migration/needs-review'), generated = shadow.within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))
    expect(generated).toHaveLength(1)
    expect(words(generated[0]!)).toContain('Built from r1, r2.')
    expect(words(generated[0]!)).toContain('p3')
    expect(attr(nodes(generated[0]!).find(e => e.tagName === 'button')!, 'disabled')).toBe('')
    expect(words(shadow.main)).toContain('people can be moved off a generated role only once the trial runs')

    await t.ready(); await t.move('trial', (await t.preview('trial')).fingerprint)
    const roleId = (t.db.prepare("SELECT g.role_id FROM access_migration_generated_roles g JOIN users u ON u.role_id = g.role_id WHERE u.id = 'p3'").get() as { role_id: string }).role_id
    // An archived person on the same generated role is neither shown nor moved, because an archived person cannot gain a role.
    setPersonRole(t.db, 'p1', { roleId, ruleId: null }); t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'p1'").run()
    const listed = (await t.view('/admin/access-migration/needs-review')).within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))
    expect(words(listed[0]!)).not.toContain('p1')
    const sheet = await t.view(`/admin/access-migration/needs-review?sheet=move&role=${roleId}&to=r1`), form = sheet.form('/v1/admin/roles/r1/members')[0]!
    expect(words(nodes(form).find(e => attr(e, 'aria-label') === 'What changes')!)).toContain('p3')
    const add = nodes(form).find(e => attr(e, 'name') === 'add')!
    expect(JSON.parse(attr(add, 'value')!)).toEqual(['p3'])
    const saved = await t.call('PUT', '/v1/admin/roles/r1/members', { add: ['p3'], remove: [], expectedRevision: Number(attr(nodes(form).find(e => attr(e, 'name') === 'expectedRevision')!, 'value')), accessFingerprint: fingerprintIn(form) })
    expect(saved.statusCode, saved.body).toBe(200)
    const after = await t.view('/admin/access-migration/needs-review')
    expect(after.within.filter(e => e.tagName === 'section' && words(e).includes('Built from r1, r2.'))).toEqual([])
    expect(words(after.main)).not.toContain('Nothing needs review')
  })
})

// Proposal section 6.3: a save whose effect changed since its preview saves nothing, and the screen shows the new effect to save again.
test('moving people after what the move does changed is refused, and the form names the sheet that previews the move again', async () => {
  const t = await migrationApp(); await t.ready(); await t.move('trial', (await t.preview('trial')).fingerprint)
  const roleId = (t.db.prepare("SELECT g.role_id FROM access_migration_generated_roles g JOIN users u ON u.role_id = g.role_id WHERE u.id = 'p3'").get() as { role_id: string }).role_id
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
  const t = await migrationApp(); await t.ready(); await t.move('trial', (await t.preview('trial')).fingerprint)
  const roleId = (t.db.prepare("SELECT g.role_id FROM access_migration_generated_roles g JOIN users u ON u.role_id = g.role_id WHERE u.id = 'p3'").get() as { role_id: string }).role_id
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
  const builtFromR2 = async () => (await t.view('/admin/access-migration/needs-review')).within.filter(e => e.tagName === 'section' && words(e).includes('Built from r2.'))
  expect(words((await builtFromR2())[0]!)).toContain('p2')
  t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'p2'").run()
  expect(await builtFromR2()).toEqual([])
})

test('a claimed or revoked invitation does not keep a generated role on Needs review, and an expired unclaimed one does', async () => {
  const t = await migrationApp()
  const builtFromR2 = async () => (await t.view('/admin/access-migration/needs-review')).within.filter(e => e.tagName === 'section' && words(e).includes('Built from r2.'))
  const roleId = (t.db.prepare("SELECT g.role_id FROM access_migration_generated_roles g JOIN users u ON u.role_id = g.role_id WHERE u.id = 'p2'").get() as { role_id: string }).role_id
  t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id = 'p2'").run()
  const invite = t.db.prepare('INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, user_id, created_at, created_by, expires_at, claimed_at, revoked_at, role_id) VALUES (?, ?, \'idp\', ?, ?, ?, 1, \'p1\', 2, ?, ?, ?)')
  t.db.exec("INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example')")
  invite.run('claimed', 'CANARY-claimed', 'claimed', 'Claimed', 'p1', 2, null, roleId)
  invite.run('revoked', 'CANARY-revoked', 'revoked', 'Revoked', null, null, 2, roleId)
  expect(await builtFromR2()).toEqual([])
  invite.run('expired', 'CANARY-expired', 'expired', 'Expired', null, null, null, roleId)
  expect(await builtFromR2()).toHaveLength(1)
})

test('once the move is final, Access migration leaves the navigation when Needs review is empty and no restore review is open', async () => {
  const t = await migrationApp(); t.db.prepare("UPDATE access_settings SET access_model = 'final'").run()
  const linked = async () => (await t.view('/admin')).all.some(e => e.tagName === 'a' && attr(e, 'href') === '/admin/access-migration')
  expect(await linked()).toBe(true)
  t.db.prepare("UPDATE users SET disabled = 1, archived_at = 1 WHERE id IN ('p2', 'p3')").run()
  expect(await linked()).toBe(false)
  openRestoreReview(t.db, null)
  expect(await linked()).toBe(true)
})

describe('the restore review', () => {
  test('lists each role to confirm by its typed name while the store is in restore review', async () => {
    const t = await migrationApp(); openRestoreReview(t.db, null)
    const p = await t.view('/admin/access-restore'), rows = p.within.filter(e => e.tagName === 'tr').slice(1)
    expect(rows.map(r => words(nodes(r).find(e => e.tagName === 'strong')!))).toEqual(['People on r1', 'People on r2'])
    const typed = nodes(rows[0]!).find(e => attr(e, 'name') === 'confirmName')!
    expect([attr(typed, 'required'), attr(typed, 'pattern')]).toEqual(['', 'r1'])
    expect(nodes(rows[0]!).filter(e => attr(e, 'name') === 'action').map(e => attr(e, 'value'))).toEqual(['confirm'])
    const resolved = await t.call('POST', '/v1/admin/access-restore/review/resolve', { line: attr(nodes(rows[0]!).find(e => attr(e, 'name') === 'line')!, 'value'), action: 'confirm', confirmName: 'r1' })
    expect(resolved.statusCode, resolved.body).toBe(200)
    expect((await t.view('/admin/access-restore')).within.filter(e => e.tagName === 'tr').slice(1)).toHaveLength(1)
  })

  test('a review that starts empty stays open on view until an administrator closes it', async () => {
    const t = await migrationApp(); openRestoreReview(t.db, buildAccessExport(t.db, { adapters, sshHosts: new SshHosts(t.db, trialKey), environment: {} }))
    for (let i = 0; i < 2; i++) expect((await t.view('/admin/access-restore')).form('/v1/admin/access-restore/review/close')).toHaveLength(1)
    expect((await t.call('GET', '/v1/admin/access-restore/review')).json()).toMatchObject({ open: true, lines: [] })
    expect((await t.call('POST', '/v1/admin/access-restore/review/close', {})).statusCode).toBe(200)
    expect(words((await t.view('/admin/access-restore')).main)).toContain('No restore review is open')
  })

  test('a new administrator is offered the demotion, and reducing the last line closes the review', async () => {
    const t = await migrationApp(); openRestoreReview(t.db, buildAccessExport(t.db, { adapters, sshHosts: new SshHosts(t.db, trialKey), environment: {} }))
    t.db.prepare("UPDATE users SET administrator = 1 WHERE id = 'p1'").run()
    const row = (await t.view('/admin/access-restore')).within.filter(e => e.tagName === 'tr' && words(e).includes('p1 is an administrator'))
    expect(row).toHaveLength(1)
    const reduce = nodes(row[0]!).find(e => e.tagName === 'form' && nodes(e).some(i => attr(i, 'name') === 'action' && attr(i, 'value') === 'reduce'))!
    expect(words(reduce)).toContain('Remove administrator from p1')
    const line = attr(nodes(reduce).find(e => attr(e, 'name') === 'line')!, 'value')
    expect((await t.call('POST', '/v1/admin/access-restore/review/resolve', { line, action: 'reduce' })).statusCode).toBe(200)
    expect(t.db.prepare("SELECT administrator FROM users WHERE id = 'p1'").get()).toEqual({ administrator: 0 })
    expect(words((await t.view('/admin/access-restore')).main)).toContain('No restore review is open')
  })
})
