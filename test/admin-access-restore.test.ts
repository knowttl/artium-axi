import { randomBytes } from 'node:crypto'
import { readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import argon2 from 'argon2'
import { afterEach, beforeAll, describe, expect, test } from 'vitest'
import { accessAdapters, accessRecords } from './fixtures/access-records.js'
import { storeKey, accessStore, type AccessStore } from './fixtures/access-store.js'
import { readAccessExport, writeAccessExport } from '../src/server/access-migration/access-export.js'
import { openRestoreReview, type AccessExport } from '../src/server/access-migration/restore-review.js'
import { hashToken } from '../src/server/auth/tokens.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { checkToolPolicy } from '../src/server/policy/policy.js'
import { Runner } from '../src/server/runner/runner.js'
import { backupStore, restoreStore } from '../src/server/store/backup.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { adminAccessRestoreRoutes as routes, adminToolRoutes } from '../src/shared/api.js'

// Proposal section 7.3, restore: a restored store lets in administrators only until its review list is empty.
// With an export of the store being replaced, the list is everything the backup reaches that the export did not. Without one, open invitations are revoked and administrators confirm the people on each role.

const password = 'CANARY-local-password'
interface Line { key: string; kind: string; reduction: string | null; confirmName: string; subject: string; members?: string[]; changes?: { setting: string; before?: unknown; now?: unknown }[] }
let adapters: Adapter<unknown>[], s: AccessStore | undefined, restored: Database.Database | undefined, close: (() => Promise<void>) | undefined
beforeAll(async () => { adapters = await accessAdapters() })
afterEach(async () => { await close?.(); restored?.close(); s?.db.close(); if (s) rmSync(s.directory, { recursive: true, force: true }); s = restored = close = undefined })

/** Backs up the fixture store, lets `after` change it, then restores the backup into a new volume as the maintenance command does, with or without an export of the changed store. `edit` changes the export file first. */
async function restoredApp(after: (s: AccessStore) => void, withExport: boolean, before: (s: AccessStore) => void = () => {}, edit?: (exported: AccessExport) => void) {
  s = accessStore(); const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 1024, timeCost: 1, parallelism: 1 })
  s.db.prepare("UPDATE users SET password_hash = ? WHERE source = 'local'").run(hash)
  s.db.exec("INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test')"); accessRecords(s.db).invitation('inv', 'r1'); before(s)
  const backup = join(s.backups, 'before.db'); await backupStore(s.file, backup, storeKey)
  after(s)
  const exported = join(s.backups, 'access-export.json')
  if (withExport) { expect(await writeAccessExport(s.file, exported, storeKey)).toBe(5); expect(statSync(exported).mode & 0o777).toBe(0o600) }
  if (edit) { const read = JSON.parse(readFileSync(exported, 'utf8')) as AccessExport; edit(read); writeFileSync(exported, JSON.stringify(read)) }
  const file = join(s.directory, 'restored', 'artium.db')
  restoreStore(backup, file, storeKey, db => openRestoreReview(db, readAccessExport(withExport ? exported : undefined)))
  const db = restored = openStore(file, storeKey), store = createCredentialStore(db, storeKey)
  const { app } = createAppShell({ db, runner: await Runner.create(join(s.directory, 'calls')), audit: new Audit(db), adapters, credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {}, sshHosts: new SshHosts(db, storeKey) })
  await app.ready(); close = () => app.close()
  const login = (username: string) => app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username, password } })
  const signed = await login('admin'); expect(signed.statusCode, signed.body).toBe(200)
  const authorization = `Bearer ${signed.json().accessToken as string}`, reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
  const headers = { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  const review = async () => { const r = await app.inject({ method: 'GET', url: routes.review.path, headers }); expect(r.statusCode, r.body).toBe(200); return r.json() as { open: boolean; mode: string | null; lines: Line[] } }
  const resolve = (line: string, action: 'reduce' | 'accept' | 'confirm', confirmName?: string) => app.inject({ method: 'POST', url: routes.resolve.path, headers, payload: { line, action, ...(confirmName === undefined ? {} : { confirmName }) } })
  const post = (url: string) => app.inject({ method: 'POST', url, headers, payload: {} })
  /** Changes a tool as an administrator does: a preview, then the save with its fingerprint. */
  const patchTool = async (tool: string, change: { enabled?: boolean; nativeSettings?: Record<string, unknown> }) => {
    const url = adminToolRoutes.patch.path.replace(':tool', tool), { revision } = db.prepare('SELECT revision FROM tools WHERE name = ?').get(tool) as { revision: number }
    const payload = { ...change, expectedRevision: revision }, preview = await app.inject({ method: 'POST', url: `${url}/preview/patch`, headers, payload }); expect(preview.statusCode, preview.body).toBe(200)
    const r = await app.inject({ method: 'PATCH', url, headers, payload: { ...payload, accessFingerprint: preview.json().fingerprint as string } }); expect(r.statusCode, r.body).toBe(200)
  }
  return { db, app, login, review, resolve, post, patchTool }
}
const code = (r: { statusCode: number, json: () => { error: { code: string } } }) => [r.statusCode, r.json().error.code]

describe('restoring a backup', () => {
  describe('with "Restrict commands" off', () => {
    const settings = (s: AccessStore, tool: string, native: Record<string, unknown>) => s.db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = 0 WHERE name = ?').run(JSON.stringify(native), tool)
    const gained = (lines: Line[]) => lines.filter(l => l.kind === 'access').map(l => l.key.replace(/^access:/, '').split('\0'))

    test('a protected change the replaced store had removed from its settings is listed for the person who gets it back, and one that only sets a secret is not, because both stores allow it', async () => {
      const writes = { maxRequests: 1 }, notifier = (...operations: string[]) => ({ writes, allowedOperations: { writes: operations } }), secrets = (...operations: string[]) => ({ writes: { allowWrites: true, operations } })
      const t = await restoredApp(s => { settings(s, 'shodan-axi', notifier()); settings(s, 'gitea-axi', secrets('issueCreateIssue')) }, true, s => {
        settings(s, 'shodan-axi', notifier('OP-027')); settings(s, 'gitea-axi', secrets('issueCreateIssue', 'updateRepoSecret', 'updateOrgSecret'))
        accessRecords(s.db).give('r2', 'shodan-axi', { [s.more['shodan-axi'].x]: 'write' })
        s.db.prepare("UPDATE role_instance_levels SET level = 'write' WHERE role_id = 'r2' AND credential_id = ?").run(s.instances.a)
      })
      expect(gained((await t.review()).lines)).toEqual([['p2', 'shodan-axi', s!.more['shodan-axi'].x, 'shodan-write', 'OP-027']])
    })

    test('Shodan operations whose settings block the replaced store had removed are listed', async () => {
      const exports = { maxQueryCredits: 1, maxRequests: 1, maxRecords: 1, maxBytes: 1, retentionSeconds: 1 }, allowedOperations = { exports: ['CLI-005'] }
      const t = await restoredApp(s => settings(s, 'shodan-axi', { allowedOperations }), true, s => {
        settings(s, 'shodan-axi', { allowedOperations, exports })
        accessRecords(s.db).give('r2', 'shodan-axi', { [s.more['shodan-axi'].x]: 'write' })
      })
      expect(gained((await t.review()).lines).sort()).toEqual([['shodan-export', 'CLI-005'], ['shodan-export', 'CLI-020']].map(call => ['p2', 'shodan-axi', s!.more['shodan-axi'].x, ...call]))
    })
  })

  test('a tool whose limits differ has a line with both values, whichever store allowed more, and turning the tool off removes it', async () => {
    const save = (s: AccessStore, allowDeletes: boolean) => s.db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'awx-axi'").run(JSON.stringify({ allowWrites: true, allowDeletes }))
    for (const backup of [true, false]) {
      const t = await restoredApp(s => save(s, !backup), true, s => save(s, backup)), { lines } = await t.review()
      expect(lines).toEqual([expect.objectContaining({ kind: 'tool-limits', tool: 'awx-axi', confirmName: 'awx-axi', reduction: 'turn-off-tool', changes: [{ setting: 'allowDeletes', before: !backup, now: backup }] })])
      expect((await t.resolve(lines[0]!.key, 'reduce')).json()).toMatchObject({ open: false, lines: [] })
      expect(t.db.prepare("SELECT enabled FROM tools WHERE name = 'awx-axi'").pluck().get()).toBe(0)
      await close?.(); restored?.close(); s?.db.close(); rmSync(s!.directory, { recursive: true, force: true }); s = restored = close = undefined
    }
  })

  test('a tool missing from the export has a line for being on and one for its limits', async () => {
    const t = await restoredApp(() => {}, true, () => {}, x => { x.tools = x.tools.filter(tool => tool.name !== 'awx-axi') })
    expect((await t.review()).lines.map(l => [l.kind, l.subject, l.changes])).toEqual([['tool-on', 'awx-axi', undefined], ['tool-limits', 'awx-axi', undefined]])
  })

  describe('changing a tool while its limits line is open', () => {
    const limits = (native: Record<string, unknown>) => (s: AccessStore) => s.db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'awx-axi'").run(JSON.stringify(native))
    /** A review with the AWX line and one more, so resolving the AWX line leaves the review open. */
    const opened = async () => { const t = await restoredApp(s => { limits({ allowWrites: true })(s); s.db.exec("UPDATE users SET administrator = 0 WHERE id = 'p4'") }, true, s => { limits({ allowWrites: true, allowDeletes: true })(s); s.db.exec("UPDATE users SET administrator = 1 WHERE id = 'p4'") }); return { ...t, awx: async () => (await t.review()).lines.filter(l => l.kind === 'tool-limits') } }

    test('turned off and on again, an unaccepted line returns and an accepted one stays gone', async () => {
      const t = await opened(), [line] = await t.awx(); expect(line).toMatchObject({ subject: 'awx-axi' })
      await t.patchTool('awx-axi', { enabled: false }); expect(await t.awx()).toEqual([])
      await t.patchTool('awx-axi', { enabled: true }); expect(await t.awx()).toEqual([line])
      expect((await t.resolve(line!.key, 'accept', 'awx-axi')).statusCode).toBe(200); expect(await t.awx()).toEqual([])
      await t.patchTool('awx-axi', { enabled: false }); await t.patchTool('awx-axi', { enabled: true }); expect(await t.awx()).toEqual([])
    })

    test('accepting a line whose limits changed in the meantime is refused, and the review stays open', async () => {
      const t = await opened(), [line] = await t.awx(), administrator = (await t.review()).lines.find(l => l.kind === 'administrator')!
      await t.patchTool('awx-axi', { nativeSettings: { allowWrites: true, allowDeletes: true, allowSecurityAdministration: true } })
      expect(code(await t.resolve(line!.key, 'accept', 'awx-axi'))).toEqual([404, 'NOT_FOUND'])
      expect((await t.resolve(administrator.key, 'accept', 'p4')).statusCode).toBe(200)
      expect(code(await t.post(routes.close.path))).toEqual([400, 'INVALID_INPUT']); expect(code(await t.login('p1'))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
      const { open, lines } = await t.review(); expect(open).toBe(true)
      expect(lines.map(l => [l.kind, l.changes?.map(c => c.setting)])).toEqual([['tool-limits', ['allowDeletes', 'allowSecurityAdministration']]])
    })
  })

  // Names the current schema does not have, stored by another release or by hand. Three of them mean something to JavaScript or to the limits block.
  test.each(['retiredSetting', 'constructor', '__proto__', 'rawApiMode'])('a stored setting named %s, which the schema does not know, still has a line, whichever store has it', async setting => {
    const stored = JSON.parse(`{ "${setting}": { "on": true } }`) as unknown
    const save = (native: unknown) => (s: AccessStore) => { s.db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'awx-axi'").run(JSON.stringify(native)) }
    for (const [replaced, backup] of [[{}, stored], [stored, {}], [stored, stored]]) {
      const t = await restoredApp(save(replaced), true, save(backup))
      const side = replaced === stored ? { before: { on: true } } : { now: { on: true } }
      expect((await t.review()).lines.map(l => [l.kind, l.subject, l.changes])).toEqual(replaced === backup ? [] : [['tool-limits', 'awx-axi', [{ setting, ...side }]]])
      await close?.(); restored?.close(); s?.db.close(); rmSync(s!.directory, { recursive: true, force: true }); s = restored = close = undefined
    }
  })

  test('with an export, only administrators sign in until every line the export did not have is reduced or accepted by name', async () => {
    const t = await restoredApp(s => { s.db.exec("UPDATE users SET role_id = NULL WHERE id = 'p1'; UPDATE users SET disabled = 1 WHERE id = 'p2'") }, true)
    expect(code(await t.login('p1'))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
    expect(code(await t.login('p4'))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
    const first = await t.review()
    expect(first.mode).toBe('export')
    expect([...new Set(first.lines.map(l => `${l.kind} ${l.subject}`))]).toEqual(['person-enabled p2', 'access p1', 'access p2'])

    const p1 = first.lines.find(l => l.kind === 'access')!
    expect((await t.resolve(p1.key, 'reduce')).statusCode).toBe(200)
    expect(t.db.prepare("SELECT role_id FROM users WHERE id = 'p1'").get()).toEqual({ role_id: null })
    expect(checkToolPolicy.bind(null, t.db, 'p1', 'gitea-axi', s!.instances.a)).toThrow()
    const p2 = (await t.review()).lines.find(l => l.kind === 'person-enabled')!
    expect(code(await t.resolve(p2.key, 'accept', 'p1'))).toEqual([428, 'CONFIRMATION_REQUIRED'])
    expect(code(await t.login('p1'))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
    expect((await t.resolve(p2.key, 'accept', 'p2')).statusCode).toBe(200)
    const left = (await t.review()).lines
    expect(left.length).toBeGreaterThan(0); expect(left.every(l => l.kind === 'access' && l.subject === 'p2')).toBe(true)
    for (const line of left) expect((await t.resolve(line.key, 'accept', 'p2')).statusCode).toBe(200)
    expect(await t.review()).toMatchObject({ open: false, lines: [] })

    expect((await t.login('p1')).statusCode).toBe(200); expect((await t.login('p2')).statusCode).toBe(200)
    expect(t.db.prepare("SELECT outcome FROM audit WHERE action = 'resolve-access-restore-line' ORDER BY rowid").pluck().all()).toEqual(['success', 'success', ...left.map(() => 'success')])
  })

  test('without an export, open invitations are revoked and only administrators sign in until each role is confirmed by its name', async () => {
    const t = await restoredApp(() => {}, false)
    expect(t.db.prepare("SELECT revoked_at IS NOT NULL FROM invitations WHERE id = 'inv'").pluck().get()).toBe(1)
    expect(code(await t.login('p1'))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
    const first = await t.review()
    expect(first.lines.map(l => [l.kind, l.subject, l.members])).toEqual([['role-members', 'r1', ['p1']], ['role-members', 'r2', ['p2']], ['role-members', 'r3', ['p3']]])
    expect(code(await t.resolve(first.lines[0]!.key, 'reduce'))).toEqual([400, 'INVALID_INPUT'])
    expect(code(await t.resolve(first.lines[0]!.key, 'confirm', 'r2'))).toEqual([428, 'CONFIRMATION_REQUIRED'])
    for (const line of first.lines) expect((await t.resolve(line.key, 'confirm', line.confirmName)).statusCode).toBe(200)
    expect(await t.review()).toMatchObject({ open: false, lines: [] })
    expect((await t.login('p1')).statusCode).toBe(200)
    expect(t.db.prepare("SELECT administrator FROM users WHERE id = 'admin'").pluck().get()).toBe(1)
  })

  test('a person who is an administrator in the backup but not in the export gets a line that demotes them or is accepted by name', async () => {
    const t = await restoredApp(s => { s.db.exec("UPDATE users SET administrator = 0 WHERE id = 'p4'") }, true, s => { s.db.exec("UPDATE users SET administrator = 1 WHERE id = 'p4'") })
    const lines = (await t.review()).lines.filter(l => l.kind === 'administrator')
    expect(lines.map(l => [l.subject, l.reduction])).toEqual([['p4', 'demote-administrator']])
    expect((await t.login('p4')).statusCode).toBe(200)
    expect(code(await t.resolve(lines[0]!.key, 'accept', 'p1'))).toEqual([428, 'CONFIRMATION_REQUIRED'])
    expect((await t.resolve(lines[0]!.key, 'reduce')).statusCode).toBe(200)
    expect(t.db.prepare("SELECT administrator FROM users WHERE id = 'p4'").pluck().get()).toBe(0)
    // That was the only line, so resolving it closed the review and p4 signs in again as an ordinary person.
    expect(await t.review()).toMatchObject({ open: false, lines: [] })
    expect((await t.login('p4')).statusCode).toBe(200)
  })

  test('a reduction never disables the last enabled administrator', async () => {
    const t = await restoredApp(s => { s.db.exec("UPDATE users SET administrator = 1 WHERE id = 'p4'; UPDATE users SET disabled = 1 WHERE id = 'admin'") }, true)
    const line = (await t.review()).lines.find(l => l.kind === 'person-enabled' && l.subject === 'admin')!
    expect(code(await t.resolve(line.key, 'reduce'))).toEqual([409, 'LAST_ADMINISTRATOR'])
    expect(t.db.prepare("SELECT disabled, administrator FROM users WHERE id = 'admin'").get()).toEqual({ disabled: 0, administrator: 1 })
  })

  test('a refresh token is not rotated for a non-administrator while the review is open', async () => {
    const t = await restoredApp(() => {}, true)
    const token = randomBytes(32).toString('base64url'), now = Date.now()
    t.db.prepare("INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('restored-family', 'p1', ?, ?)").run(now, now + 3_600_000)
    t.db.prepare("INSERT INTO tokens (hash, type, family_id, user_id, expires_at) VALUES (?, 'refresh', 'restored-family', 'p1', ?)").run(hashToken(token), now + 3_600_000)
    expect(code(await t.app.inject({ method: 'POST', url: '/v1/auth/refresh', payload: { refreshToken: token } }))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
    expect(t.db.prepare('SELECT consumed_at FROM tokens WHERE hash = ?').pluck().get(hashToken(token))).toBeNull()
  })

  test('a review that starts empty stays open when it is read, and an administrator closes it through its previewed route', async () => {
    const t = await restoredApp(() => {}, true)
    expect(await t.review()).toMatchObject({ open: true, mode: 'export', lines: [] })
    expect(await t.review()).toMatchObject({ open: true, lines: [] })
    expect(code(await t.login('p1'))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
    expect((await t.post(`${routes.close.path}/preview/post`)).json()).toMatchObject({ open: true, lines: [] })
    expect(code(await t.login('p1'))).toEqual([503, 'ACCESS_RESTORE_REVIEW'])
    expect((await t.post(routes.close.path)).json()).toMatchObject({ open: false, lines: [] })
    expect((await t.login('p1')).statusCode).toBe(200)
    expect(t.db.prepare("SELECT outcome FROM audit WHERE action = 'close-access-restore-review'").pluck().all()).toEqual(['success'])
  })

  test('closing is refused while lines are left', async () => {
    const t = await restoredApp(() => {}, false)
    expect(code(await t.post(routes.close.path))).toEqual([400, 'INVALID_INPUT'])
    expect((await t.review()).open).toBe(true)
  })
})

describe('reading an export for a restore', () => {
  type Edit = (x: { [list: string]: { [field: string]: unknown }[] }) => void
  /** Whether the export of the fixture store is read after the edit, or the code it is refused with. */
  const readAfter = (edit: Edit) => {
    s ??= accessStore(); const file = join(s.backups, 'access-export.json'); writeAccessExport(s.file, file, storeKey)
    const x = JSON.parse(readFileSync(file, 'utf8')) as Parameters<Edit>[0]; edit(x); writeFileSync(file, JSON.stringify(x))
    try { return readAccessExport(file) ? 'read' : 'none' } catch (e) { return (e as { code?: string }).code } finally { rmSync(file) }
  }
  const good = { nativeSettings: {}, restrictCommands: true, rawApiMode: 'read', rawApiRoutes: { get: [], write: [] } }

  test('it is read as written, and with limits that differ only in value', () => {
    expect(readAfter(() => {})).toBe('read'); expect(readAfter(x => { x.tools![0]!.limits = good })).toBe('read'); expect(readAfter(x => { delete x.tools![0]!.limits })).toBe('read')
  })

  test.each<[string, unknown]>([
    ['that are null', null], ['that are empty', {}], ['that are a list', []], ['with another key', { ...good, extra: true }],
    ['without the settings', { ...good, nativeSettings: undefined }], ['with null settings', { ...good, nativeSettings: null }], ['with a list of settings', { ...good, nativeSettings: [] }], ['with settings as text', { ...good, nativeSettings: '{}' }],
    ['with Restrict commands as a number', { ...good, restrictCommands: 1 }], ['with an unknown Raw API mode', { ...good, rawApiMode: 'everything' }],
    ['without the write routes', { ...good, rawApiRoutes: { get: [] } }], ['with routes as text', { ...good, rawApiRoutes: { get: '*', write: [] } }],
  ])('limits %s are refused', (_name, limits) => { expect(readAfter(x => { x.tools![0]!.limits = limits })).toBe('RESTORE_FAILED') })

  test.each(['tools', 'people', 'invitations', 'targets'])('the same entry twice in %s is refused', list => {
    s = accessStore(); s.db.exec("INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test')"); accessRecords(s.db).invitation('inv', 'r1')
    expect(readAfter(() => {})).toBe('read'); expect(readAfter(x => { x[list]!.push(x[list]![0]!) })).toBe('RESTORE_FAILED')
  })
})
