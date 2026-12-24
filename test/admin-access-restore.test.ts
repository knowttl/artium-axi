import { randomBytes } from 'node:crypto'
import { rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import argon2 from 'argon2'
import { afterEach, beforeAll, describe, expect, test } from 'vitest'
import { accessAdapters, accessRecords } from './fixtures/access-records.js'
import { storeKey, accessStore, type AccessStore } from './fixtures/access-store.js'
import { readAccessExport, writeAccessExport } from '../src/server/access-migration/access-export.js'
import { openRestoreReview } from '../src/server/access-migration/restore-review.js'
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
import { adminAccessRestoreRoutes as routes } from '../src/shared/api.js'

// Proposal section 7.3, restore: a restored store lets in administrators only until its review list is empty.
// With an export of the store being replaced, the list is everything the backup reaches that the export did not. Without one, open invitations are revoked and administrators confirm the people on each role.

const password = 'CANARY-local-password'
interface Line { key: string; kind: string; reduction: string | null; confirmName: string; subject: string; members?: string[] }
let adapters: Adapter<unknown>[], s: AccessStore | undefined, restored: Database.Database | undefined, close: (() => Promise<void>) | undefined
beforeAll(async () => { adapters = await accessAdapters() })
afterEach(async () => { await close?.(); restored?.close(); s?.db.close(); if (s) rmSync(s.directory, { recursive: true, force: true }); s = restored = close = undefined })

/** Backs up the fixture store, lets `after` change it, then restores the backup into a new volume as the maintenance command does, with or without an export of the changed store. */
async function restoredApp(after: (s: AccessStore) => void, withExport: boolean, before: (s: AccessStore) => void = () => {}) {
  s = accessStore(); const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 1024, timeCost: 1, parallelism: 1 })
  s.db.prepare("UPDATE users SET password_hash = ? WHERE source = 'local'").run(hash)
  s.db.exec("INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test')"); accessRecords(s.db).invitation('inv', 'r1'); before(s)
  const backup = join(s.backups, 'before.db'); await backupStore(s.file, backup, storeKey)
  after(s)
  const exported = join(s.backups, 'access-export.json')
  if (withExport) { expect(await writeAccessExport(s.file, exported, storeKey)).toBe(5); expect(statSync(exported).mode & 0o777).toBe(0o600) }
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
  return { db, app, login, review, resolve, post }
}
const code = (r: { statusCode: number, json: () => { error: { code: string } } }) => [r.statusCode, r.json().error.code]

describe('restoring a backup', () => {
  describe('with "Restrict commands" off', () => {
    const settings = (s: AccessStore, tool: string, native: Record<string, unknown>) => s.db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = 0 WHERE name = ?').run(JSON.stringify(native), tool)
    const gained = (lines: Line[]) => lines.map(l => l.key.replace(/^access:/, '').split('\0'))

    test('a protected change the replaced store had removed from its settings is listed for the person who gets it back', async () => {
      const operations = ['issueCreateIssue', 'updateRepoSecret', 'updateOrgSecret']
      const t = await restoredApp(s => settings(s, 'gitea-axi', { writes: { allowWrites: true, operations: ['issueCreateIssue'] } }), true, s => {
        settings(s, 'gitea-axi', { writes: { allowWrites: true, operations } })
        s.db.prepare("UPDATE role_instance_levels SET level = 'write' WHERE role_id = 'r2' AND credential_id = ?").run(s.instances.a)
      })
      expect(gained((await t.review()).lines).sort()).toEqual(['switch:credential-commands', 'updateOrgSecret', 'updateRepoSecret'].map(op => ['p2', 'gitea-axi', s!.instances.a, 'change', op]))
    })

    test('Shodan operations whose settings block the replaced store had removed are listed', async () => {
      const exports = { maxQueryCredits: 1, maxRequests: 1, maxRecords: 1, maxBytes: 1, retentionSeconds: 1 }, allowedOperations = { exports: ['CLI-005'] }
      const t = await restoredApp(s => settings(s, 'shodan-axi', { allowedOperations }), true, s => {
        settings(s, 'shodan-axi', { allowedOperations, exports })
        accessRecords(s.db).give('r2', 'shodan-axi', { [s.more['shodan-axi'].x]: 'write' })
      })
      expect(gained((await t.review()).lines).sort()).toEqual([['change', 'switch:exports'], ['shodan-export', 'CLI-005'], ['shodan-export', 'CLI-020']].map(call => ['p2', 'shodan-axi', s!.more['shodan-axi'].x, ...call]))
    })
  })

  describe('with "Restrict commands" on', () => {
    const writes = (operations: string[], extra = {}) => ({ writes: { allowWrites: true, operations, ...extra } }), rtr = (enabled: boolean, commands?: string[]) => ({ ...writes(['rtr run']), rtr: { enabled, ...(commands ? { commands } : {}) } })
    const awx = { origin: 'https://awx.example.test', token: 'CANARY-awx' }, beyondtrust = { host: 'https://bt.example.test', clientId: 'synthetic', clientSecret: 'CANARY-bt' }
    const everyRtr = ['cat', 'cd', 'csrutil', 'env', 'eventlog', 'filehash', 'getsid', 'ifconfig', 'ipconfig', 'ls', 'mount', 'netstat', 'ps', 'reg query', 'users']
    test.each([
      ['AWX deletes', 'awx-axi', awx, { allowWrites: true }, { allowWrites: true, allowDeletes: true }, ['switch:deletes']],
      ['AWX security administration', 'awx-axi', awx, { allowWrites: true }, { allowWrites: true, allowSecurityAdministration: true }, ['switch:credential-commands-security-administration', 'switch:security-administration']],
      ['BeyondTrust deletes', 'beyondtrust-axi', beyondtrust, writes(['computer.delete', 'group.create']), writes(['computer.delete', 'group.create'], { allowDeletes: true }), ['computer.delete', 'switch:deletes']],
      ['Falcon RTR', 'falcon-axi', undefined, rtr(false, ['ps']), rtr(true, ['ps']), ['rtr run ps']],
      ['one more Falcon RTR command', 'falcon-axi', undefined, rtr(true, ['ps']), rtr(true, ['ps', 'cat']), ['rtr run cat']],
      ['Falcon RTR with no command list, which allows them all', 'falcon-axi', undefined, rtr(true, ['ps']), rtr(true), everyRtr.filter(c => c !== 'ps').map(c => `rtr run ${c}`)],
      ['Kubernetes token acquisition', 'kubernetes-axi', undefined, { allowWrites: true }, { allowWrites: true, acquireCredential: true }, ['switch:token-acquisition']],
      ['Kubernetes bulk deletion', 'kubernetes-axi', undefined, { allowWrites: true }, { allowWrites: true, collectionDelete: true }, ['switch:bulk-deletion']],
    ] as const)('%s on only in the backup is listed, and on only in the replaced store is not', async (_name, tool, credential, off, on, gained) => {
      const save = (s: AccessStore, native: unknown) => s.db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(native), tool)
      let id = ''
      const reviewed = async (backup: unknown, replaced: unknown) => {
        const t = await restoredApp(s => save(s, replaced), true, s => {
          save(s, backup); id = credential ? createCredentialStore(s.db, storeKey).createInstance(tool, { name: 'target', description: '' }, credential, 'admin', 1000).id : s.more[tool as 'falcon-axi' | 'kubernetes-axi'].x
          s.db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(id); accessRecords(s.db).give('r2', tool, { [id]: 'write' })
        })
        const { lines } = await t.review(); await close?.(); restored?.close(); s?.db.close(); rmSync(s!.directory, { recursive: true, force: true }); s = restored = close = undefined
        return lines.map(l => l.key)
      }
      expect(await reviewed(off, on)).toEqual([])
      expect(await reviewed(on, off)).toEqual(gained.map(detail => `access:${['p2', tool, id, 'change', detail].join('\0')}`))
    })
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
