import { createHash } from 'node:crypto'
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, utimesSync } from 'node:fs'
import { dirname, join } from 'node:path'
import argon2 from 'argon2'
import { afterEach, beforeAll, describe, expect, test } from 'vitest'
import { accessMigrationAdapters, keylessSshHosts, oldRecords } from './fixtures/access-migration.js'
import { giteaRoutes, trialKey, trialStore, type TrialStore } from './fixtures/access-trial.js'
import { keepShadowRebuildCurrent } from './fixtures/shadow-rebuild.js'
import { accessChangeCount, heldStep, holdAccessChanges } from '../src/server/access-migration/hold.js'
import { applyAccessChange, previewAccessChange, previewPath, type AccessChangeKind } from '../src/server/admin/access-changes.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { checkRawApiPolicy, checkToolPolicy, decideSshCommand, instanceReadOnly, sshBinding } from '../src/server/policy/policy.js'
import { Runner } from '../src/server/runner/runner.js'
import { verifyBackup } from '../src/server/store/backup.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider, type KeyProvider } from '../src/server/store/key-provider.js'
import { accessModel, readRoleAccess, replaceRoleAccess } from '../src/server/store/role-access.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { adminAccessMigrationRoutes as routes } from '../src/shared/api.js'
import { giteaWriteOperations } from '../src/shared/gitea-writes.js'

// Proposal section 7.3 through the admin API: starting the trial, going back, resuming and finishing, with their previews, backups and the hold on access changes.

const password = 'CANARY-local-password'
type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
type Move = 'trial' | 'pause' | 'resume' | 'finish'
let adapters: Adapter<unknown>[], s: TrialStore | undefined, close: (() => Promise<void>) | undefined
beforeAll(async () => { adapters = await accessMigrationAdapters() })
afterEach(async () => { await close?.(); s?.db.close(); if (s) rmSync(s.directory, { recursive: true, force: true }); s = undefined; close = undefined })

async function trialApp(options: { keyProvider?: KeyProvider; holdLimitMs?: number } = {}) {
  s = trialStore(); const { db } = s, store = createCredentialStore(db, trialKey)
  const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 1024, timeCost: 1, parallelism: 1 })
  db.prepare("UPDATE users SET password_hash = ? WHERE id IN ('admin', 'p1', 'p4')").run(hash)
  const { app } = createAppShell({ db, runner: await Runner.create(join(s.directory, 'calls')), audit: new Audit(db), adapters, credentialStore: store, resolver: new SharedIdentityResolver(store, db),
    environment: {}, sshHosts: new SshHosts(db, trialKey), accessBackup: { databaseFile: s.file, keyProvider: options.keyProvider ?? trialKey }, ...(options.holdLimitMs ? { accessHoldLimitMs: options.holdLimitMs } : {}) })
  await app.ready(); close = () => app.close()
  const login = async (username: string) => {
    const r = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username, password } }); expect(r.statusCode, r.body).toBe(200)
    const authorization = `Bearer ${r.json().accessToken as string}`, reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })
    return { authorization, 'x-artium-reauth-ticket': reauth.json().ticket as string }
  }
  const admin = await login('admin')
  const call = (method: Method, url: string, payload?: unknown, headers = admin) => app.inject({ method, url, headers, payload: payload as Record<string, unknown> | undefined })
  const state = async () => (await call('GET', routes.state.path)).json()
  const preview = async (move: Move) => { const r = await call('POST', previewPath(routes[move]), {}); expect(r.statusCode, r.body).toBe(200); return r.json() }
  const run = async (move: Move) => call('POST', routes[move].path, { accessFingerprint: (await preview(move)).fingerprint })
  const setBackupDirectory = async (directory: string | null) => call('PUT', routes.backupDirectory.path, { directory, expectedRevision: (await state()).revision })
  return { db, s, app, login, call, state, preview, run, setBackupDirectory }
}
const failure = (r: { statusCode: number, json: () => { error: { code: string } } }) => [r.statusCode, r.json().error.code]
const ok = (fn: () => unknown) => { try { fn(); return true } catch (e) { if (e instanceof Error && 'code' in e) return false; throw e } }
const rawRead = (s: TrialStore, person: string, id: string) => ok(() => checkRawApiPolicy(s.db, person, adapters.find(a => a.name === 'gitea-axi')!, ['api', 'repos/o/r'], undefined, id, { method: 'GET', path: 'repos/o/r', query: [], bodySha256: '', bodyBytes: 0 }))
const sudoCommand = (s: TrialStore, person: string, host: string) => ok(() => decideSshCommand(s.db, person, host, true, {}, () => sshBinding(s.db, keylessSshHosts(s.db), { user: person, family: `family-${person}` }, host, true)))
const oldTables = (s: TrialStore) => Object.fromEntries(['user_roles', 'role_tools', 'role_tool_instances', 'ssh_grants', 'invitation_roles'].map(t => [t, s.db.prepare(`SELECT * FROM ${t} ORDER BY 1, 2`).all()]))
const backups = (s: TrialStore) => readdirSync(s.backups).sort()
const failedMoves = (s: TrialStore, action: string) => s.db.prepare("SELECT outcome FROM audit WHERE event = 'admin-change' AND action = ? AND outcome != 'success'").pluck().all(action)

describe('starting the trial', () => {
  test('is refused until every card is decided, nobody gains and a backup directory outside the data volume is set', async () => {
    const t = await trialApp(); oldRecords(t.db).kubernetesSessions({ p1: ['logs'] })
    expect((await t.preview('trial')).blockers.map((b: { code: string }) => b.code)).toEqual(['decisions', 'backup-directory'])
    expect(failure(await t.run('trial'))).toEqual([409, 'ACCESS_MOVE_BLOCKED'])

    const inside = join(dirname(t.s.file), 'backups'); mkdirSync(inside)
    const refused = await t.setBackupDirectory(inside)
    expect(failure(refused)).toEqual([400, 'ACCESS_BACKUP_DIRECTORY_INVALID'])
    expect(refused.json().error.message).toContain('inside the data volume')
    expect(failure(await t.setBackupDirectory('relative/backups'))).toEqual([400, 'ACCESS_BACKUP_DIRECTORY_INVALID'])
    expect((await t.setBackupDirectory(t.s.backups)).statusCode).toBe(200)
    expect((await t.call('PUT', routes.decision.path, { tool: 'kubernetes-axi', operation: 'logs', choice: 'off' })).statusCode).toBe(200)

    keepShadowRebuildCurrent(t.db)
    const r1 = readRoleAccess(t.db, 'r1'); replaceRoleAccess(t.db, 'r1', { ...r1, sshHosts: { h2: { sudo: false } } }, 'admin', Date.now())
    expect((await t.preview('trial')).blockers.map((b: { code: string }) => b.code)).toEqual(['gains'])
    // The step rebuilds the role model from the old records first, which drops the hand-written gain, so the confirmed preview no longer matches.
    expect(failure(await t.run('trial'))).toEqual([409, 'ACCESS_PREVIEW_STALE'])

    expect(accessModel(t.db)).toBe('shadow'); expect(backups(t.s)).toEqual([]); expect(heldStep(t.db)).toBeUndefined()
    expect(failedMoves(t.s, 'access-trial-start')).toEqual(['ACCESS_MOVE_BLOCKED', 'ACCESS_PREVIEW_STALE'])
    expect((await t.preview('trial')).allowed).toBe(true)
  })

  test('with an accepted loss and going back at once, the loss stays and nobody regains it', async () => {
    const t = await trialApp(), { a } = t.s.instances
    expect([rawRead(t.s, 'p3', a), rawRead(t.s, 'p1', a), sudoCommand(t.s, 'p2', 'h1')]).toEqual([true, true, true])
    await t.setBackupDirectory(t.s.backups)
    const start = await t.preview('trial')
    expect(start.effect.people.map((p: { id: string }) => p.id)).toEqual(['p3'])
    expect(start.effect.people[0].changes).toContainEqual(expect.objectContaining({ tool: 'gitea-axi', target: a, call: 'raw-read' }))
    const started = await t.run('trial'); expect(started.statusCode, started.body).toBe(200)
    expect(started.json()).toMatchObject({ accessModel: 'trial', copyChecked: true, backup: { accessModel: 'shadow' } })
    expect(rawRead(t.s, 'p3', a)).toBe(false)

    const pause = await t.preview('pause')
    expect(pause).toMatchObject({ allowed: true, backupRequired: false, effect: { direction: 'lose', peopleAffected: 0 } })
    expect((await t.run('pause')).json()).toMatchObject({ accessModel: 'trial-paused', backup: null })
    expect([rawRead(t.s, 'p3', a), rawRead(t.s, 'p1', a), sudoCommand(t.s, 'p2', 'h1')]).toEqual([false, true, true])
    expect((await t.preview('resume')).effect).toEqual({ direction: 'regain', peopleAffected: 0, people: [] })
    expect((await t.run('resume')).json()).toMatchObject({ accessModel: 'trial' })
    expect(t.db.prepare("SELECT action FROM audit WHERE event = 'admin-change' AND target_id = 'access_model' AND outcome = 'success' ORDER BY rowid").pluck().all()).toEqual(['access-trial-start', 'access-trial-pause', 'access-trial-resume'])
  })

  test('when the old model copy fails while it is written, the server stays in shadow with the old records as they were', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups)
    const before = oldTables(t.s), settings = t.db.prepare('SELECT name, native_settings FROM tools ORDER BY name').all()
    t.db.exec("CREATE TEMP TRIGGER fail_copy BEFORE INSERT ON user_roles BEGIN SELECT RAISE(ABORT, 'CANARY copy failure'); END")
    expect((await t.run('trial')).statusCode).toBe(500)
    expect(backups(t.s)).toEqual([])
    t.db.exec("DROP TRIGGER fail_copy; CREATE TEMP TRIGGER widen_copy AFTER INSERT ON user_roles WHEN NEW.user_id = 'p1' BEGIN INSERT INTO user_roles (user_id, role_id) VALUES ('p4', 'r1'); END")
    expect(failure(await t.run('trial'))).toEqual([500, 'ACCESS_COPY_INVALID'])
    expect(backups(t.s)).toEqual([])
    expect(accessModel(t.db)).toBe('shadow'); expect(oldTables(t.s)).toEqual(before)
    expect(t.db.prepare('SELECT name, native_settings FROM tools ORDER BY name').all()).toEqual(settings)
    expect(heldStep(t.db)).toBeUndefined(); expect((await t.state()).held).toBeNull()
  })

  test('reading the state never writes a probe file, and the move preview checks the directory can be written', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups)
    utimesSync(t.s.backups, 0, 0)
    expect((await t.state()).backupDirectoryProblem).toBeNull()
    expect(statSync(t.s.backups).mtimeMs).toBe(0)
    expect((await t.preview('trial')).allowed).toBe(true)
    expect(statSync(t.s.backups).mtimeMs).toBeGreaterThan(0)
  })

  test('a backup that cannot be written and verified stops the step and leaves no file behind', async () => {
    const t = await trialApp({ keyProvider: new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 99).toString('base64') }) })
    await t.setBackupDirectory(t.s.backups)
    expect(failure(await t.run('trial'))).toEqual([500, 'BACKUP_FAILED'])
    expect(accessModel(t.db)).toBe('shadow'); expect(backups(t.s)).toEqual([]); expect(heldStep(t.db)).toBeUndefined()
    expect(failedMoves(t.s, 'access-trial-start')).toEqual(['BACKUP_FAILED'])
  })

  test('a hold that reaches its time limit stops the step with nothing switched', async () => {
    const t = await trialApp({ holdLimitMs: 1 }); await t.setBackupDirectory(t.s.backups)
    expect(failure(await t.run('trial'))).toEqual([409, 'ACCESS_MOVE_BLOCKED'])
    expect(accessModel(t.db)).toBe('shadow'); expect(backups(t.s)).toEqual([]); expect(heldStep(t.db)).toBeUndefined()
  })
})

describe('the hold on access changes', () => {
  test('refuses saves that could give access and old access routes, and lets saves that only take access away through', async () => {
    const t = await trialApp(), hold = holdAccessChanges(t.db, 'trial', 60_000)
    try {
      expect(failure(await t.call('PUT', '/v1/admin/users/p4/roles', { roleIds: ['r1'], expectedRevision: 1 }))).toEqual([503, 'ACCESS_CHANGE_HELD'])
      hold.release(); await t.setBackupDirectory(t.s.backups); expect((await t.run('trial')).statusCode).toBe(200)
      const finish = holdAccessChanges(t.db, 'finish', 60_000)
      try {
        const save = async (id: string, roleId: string | null) => {
          const body = { roleId, expectedRevision: (t.db.prepare('SELECT revision FROM users WHERE id = ?').get(id) as { revision: number }).revision }
          const effect = await t.call('POST', `/v1/admin/users/${id}/role/preview/put`, body); expect(effect.statusCode, effect.body).toBe(200)
          return t.call('PUT', `/v1/admin/users/${id}/role`, { ...body, accessFingerprint: effect.json().fingerprint })
        }
        expect(failure(await save('p4', 'r1'))).toEqual([503, 'ACCESS_CHANGE_HELD'])
        expect((await save('p1', null)).statusCode).toBe(200)
        expect(ok(() => checkToolPolicy(t.db, 'p1', 'gitea-axi', t.s.instances.a))).toBe(false)
      } finally { finish.release() }
    } finally { hold.release() }
  })

  test('in the trial, widening a Safety limit or a Raw API route is held even where no answer changes, and dropping one of several routes is not', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups); expect((await t.run('trial')).statusCode).toBe(200)
    const save = (kind: AccessChangeKind, sql: string, ...args: unknown[]) => {
      const change = { kind, people: 'everyone' as const, tools: ['gitea-axi' as const] }, write = () => { t.db.prepare(sql).run(...args) }
      const fingerprint = previewAccessChange(t.db, change, {}, write).fingerprint
      try { t.db.transaction(() => applyAccessChange(t.db, change, fingerprint, {}, write)).immediate(); return 'saved' } catch (e) { return (e as { code: string }).code }
    }
    const settings = (operations: string[]) => JSON.stringify({ writes: { allowWrites: true, operations } }), wider = giteaWriteOperations.find(op => op !== 'issueCreateIssue')!
    const routes = (write: string[]) => JSON.stringify({ get: giteaRoutes.get, write })
    const held = (fn: () => void) => { const hold = holdAccessChanges(t.db, 'finish', 60_000); try { fn() } finally { hold.release() } }
    const both = [...giteaRoutes.write, 'POST repos/*/*']
    held(() => {
      expect(save('safety-limits', "UPDATE tools SET native_settings = ? WHERE name = 'gitea-axi'", settings(['issueCreateIssue', wider]))).toBe('ACCESS_CHANGE_HELD')
      expect(save('raw-api-routes', "UPDATE tools SET raw_api_routes = ? WHERE name = 'gitea-axi'", routes(both))).toBe('ACCESS_CHANGE_HELD')
    })
    expect(save('safety-limits', "UPDATE tools SET native_settings = ? WHERE name = 'gitea-axi'", settings(['issueCreateIssue', wider]))).toBe('saved')
    expect(save('raw-api-routes', "UPDATE tools SET raw_api_routes = ? WHERE name = 'gitea-axi'", routes(both))).toBe('saved')
    held(() => {
      expect(save('raw-api-routes', "UPDATE tools SET raw_api_routes = ? WHERE name = 'gitea-axi'", routes(giteaRoutes.write))).toBe('saved')
      // An empty list lets every route of the open passthrough through, so it is the widest.
      expect(save('raw-api-routes', "UPDATE tools SET raw_api_routes = ? WHERE name = 'gitea-axi'", routes([]))).toBe('ACCESS_CHANGE_HELD')
    })
  })

  test('in the trial, a tool with "Restrict commands" off still has a save held that widens its stored settings or turns the setting off', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups); expect((await t.run('trial')).statusCode).toBe(200)
    const save = (sql: string, ...args: unknown[]) => {
      const change = { kind: 'safety-limits' as const, people: 'everyone' as const, tools: ['gitea-axi' as const] }, write = () => { t.db.prepare(sql).run(...args) }
      const fingerprint = previewAccessChange(t.db, change, {}, write).fingerprint
      try { t.db.transaction(() => applyAccessChange(t.db, change, fingerprint, {}, write)).immediate(); return 'saved' } catch (e) { return (e as { code: string }).code }
    }
    const held = (fn: () => void) => { const hold = holdAccessChanges(t.db, 'finish', 60_000); try { fn() } finally { hold.release() } }
    const every = JSON.stringify({ writes: { allowWrites: true, operations: [...giteaWriteOperations] } })
    // The settings that apply already name every operation, and a protected command keeps the stored ones, so only the stored settings show the widening.
    t.db.prepare("UPDATE tools SET restrict_commands = 0 WHERE name = 'gitea-axi'").run()
    held(() => expect(save("UPDATE tools SET native_settings = ? WHERE name = 'gitea-axi'", every)).toBe('ACCESS_CHANGE_HELD'))
    // With every operation stored, turning the setting off leaves the settings that apply the same.
    t.db.prepare("UPDATE tools SET restrict_commands = 1, native_settings = ? WHERE name = 'gitea-axi'").run(every)
    held(() => expect(save("UPDATE tools SET restrict_commands = 0 WHERE name = 'gitea-axi'")).toBe('ACCESS_CHANGE_HELD'))
    expect(save("UPDATE tools SET restrict_commands = 0 WHERE name = 'gitea-axi'")).toBe('saved')
    held(() => expect(save("UPDATE tools SET restrict_commands = 1 WHERE name = 'gitea-axi'")).toBe('saved'))
  })

  test.each([
    ['awx-axi', ['allowDeletes'], true], ['awx-axi', ['allowSecurityAdministration'], true], ['beyondtrust-axi', ['writes', 'allowDeletes'], true],
    ['kubernetes-axi', ['acquireCredential'], true], ['kubernetes-axi', ['collectionDelete'], true],
    ['shodan-axi', ['queries', 'maxQueryCredits'], 20], ['shodan-axi', ['queries', 'maxQueryCredits'], undefined],
  ] as const)('in the trial, a save that widens %s %j to %j is held', async (tool, path, value) => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups); expect((await t.run('trial')).statusCode).toBe(200)
    const read = () => JSON.parse((t.db.prepare('SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings) as Record<string, Record<string, unknown>>
    const set = (settings: unknown) => {
      const change = { kind: 'safety-limits' as const, people: 'everyone' as const, tools: [tool] }, write = () => { t.db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(settings), tool) }
      const fingerprint = previewAccessChange(t.db, change, {}, write).fingerprint
      try { t.db.transaction(() => applyAccessChange(t.db, change, fingerprint, {}, write)).immediate(); return 'saved' } catch (e) { return (e as { code: string }).code }
    }
    const withValue = (v: unknown) => { const s = read(), [first, second] = path as readonly string[]; if (second === undefined) { if (v === undefined) delete s[first!]; else s[first!] = v as never } else { s[first!] = { ...s[first!] }; if (v === undefined) delete s[first!]![second]; else s[first!]![second] = v } return s }
    expect(set(withValue(typeof value === 'boolean' ? false : 10))).toBe('saved')
    const before = read(), hold = holdAccessChanges(t.db, 'finish', 60_000)
    try { expect(set(withValue(value))).toBe('ACCESS_CHANGE_HELD') } finally { hold.release() }
    expect(read()).toEqual(before)
  })

  test('in the trial, a save whose old model copy would give more than the role model is refused with nothing saved', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups); expect((await t.run('trial')).statusCode).toBe(200)
    t.db.exec("CREATE TEMP TRIGGER widen_copy AFTER INSERT ON user_roles WHEN NEW.user_id = 'p1' BEGIN INSERT INTO user_roles (user_id, role_id) VALUES ('p4', 'r1'); END")
    const body = { roleId: 'r1', expectedRevision: (t.db.prepare("SELECT revision FROM users WHERE id = 'p2'").get() as { revision: number }).revision }
    const effect = await t.call('POST', '/v1/admin/users/p2/role/preview/put', body); expect(effect.statusCode, effect.body).toBe(200)
    const counted = accessChangeCount(t.db)
    expect(failure(await t.call('PUT', '/v1/admin/users/p2/role', { ...body, accessFingerprint: effect.json().fingerprint }))).toEqual([500, 'ACCESS_COPY_INVALID'])
    // A held move starts over when the count moves, so a refused save must not count.
    expect(accessChangeCount(t.db)).toBe(counted)
    expect(t.db.prepare("SELECT role_id FROM users WHERE id = 'p2'").pluck().get()).not.toBe('r1')
    expect(t.db.prepare("SELECT COUNT(*) FROM user_roles WHERE user_id = 'p4'").pluck().get()).toBe(0)
  })

  test('lives in server memory only, so a crash while it is held leaves no hold after restart', async () => {
    const t = await trialApp(); holdAccessChanges(t.db, 'trial', 60_000)
    await close!(); close = undefined; t.db.close()
    const reopened = openStore(t.s.file, trialKey)
    try { expect(heldStep(reopened)).toBeUndefined(); expect(accessModel(reopened)).toBe('shadow') } finally { reopened.close() }
    s = { ...t.s, db: openStore(t.s.file, trialKey) }
  })
})

describe('in the trial and after it', () => {
  test('old access routes are refused once the trial has started', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups); await t.run('trial')
    for (const [method, url] of [['PUT', '/v1/admin/users/p1/roles'], ['POST', '/v1/admin/ssh/grant'], ['PUT', '/v1/admin/roles/r1/tools']] as const)
      expect(failure(await t.call(method, url, {})), `${method} ${url}`).toEqual([410, 'ACCESS_ROUTE_REPLACED'])
  })

  test('finish writes a second verified backup, and afterwards going back, resuming or starting again is refused', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups)
    await t.run('trial'); const finished = await t.run('finish'); expect(finished.statusCode, finished.body).toBe(200)
    expect(finished.json()).toMatchObject({ accessModel: 'final', backup: { accessModel: 'trial' } })
    const files = backups(t.s); expect(files).toHaveLength(4)
    for (const name of files.filter(f => f.endsWith('.db'))) {
      const file = join(t.s.backups, name), manifest = JSON.parse(readFileSync(`${file}.json`, 'utf8'))
      expect(manifest).toMatchObject({ format: 'artium-access-backup', version: 1, file: name, sha256: createHash('sha256').update(readFileSync(file)).digest('hex'), keyId: trialKey.getKey().id })
      expect(verifyBackup(file, trialKey).access_model).toBe(manifest.step === 'trial-start' ? 'shadow' : 'trial')
    }
    expect(files.filter(f => f.endsWith('.json')).map(f => JSON.parse(readFileSync(join(t.s.backups, f), 'utf8')).step).sort()).toEqual(['finish', 'trial-start'])
    for (const move of ['pause', 'resume', 'trial', 'finish'] as const) {
      const preview = await t.call('POST', previewPath(routes[move]), {})
      expect(failure(preview), move).toEqual([409, 'ACCESS_MOVE_REFUSED'])
      expect(failure(await t.call('POST', routes[move].path, { accessFingerprint: 'A'.repeat(43) })), move).toEqual([409, 'ACCESS_MOVE_REFUSED'])
    }
    expect((await t.call('POST', previewPath(routes.pause), {})).json().error.message).toContain('final')
    expect(accessModel(t.db)).toBe('final'); expect((await t.state()).moves).toEqual([])
  })

  test('while paused nobody gains: local sign-in and unlocking an instance give nothing the role model does not', async () => {
    const t = await trialApp(), { c } = t.s.instances; await t.setBackupDirectory(t.s.backups)
    await t.run('trial'); await t.run('pause')
    const reach = (person: string) => [person, Object.values(t.s.instances).map(id => [ok(() => checkToolPolicy(t.db, person, 'gitea-axi', id)), ok(() => checkToolPolicy(t.db, person, 'gitea-axi', id)) && !instanceReadOnly(t.db, person, 'gitea-axi', { id, readOnly: id === c })])]
    const before = ['p1', 'p4'].map(reach)
    await t.login('p1'); await t.login('p4')
    expect(['p1', 'p4'].map(reach)).toEqual(before)
    expect(t.db.prepare("SELECT id, role_id AS roleId FROM users WHERE id IN ('p1', 'p4') ORDER BY id").all()).toEqual([{ id: 'p1', roleId: 'r1' }, { id: 'p4', roleId: null }])

    const level = readRoleAccess(t.db, 'r1').tools['gitea-axi']!.instances[c]
    const current = (await t.call('GET', '/v1/admin/tools/gitea-axi/instances/gc')).json()
    const body = { expectedId: current.id, expectedRevision: current.revision, readOnly: false }
    const effect = await t.call('POST', '/v1/admin/tools/gitea-axi/instances/gc/preview/patch', body); expect(effect.statusCode, effect.body).toBe(200)
    expect((await t.call('PATCH', '/v1/admin/tools/gitea-axi/instances/gc', { ...body, accessFingerprint: effect.json().fingerprint })).statusCode).toBe(200)
    const changeOnC = ok(() => checkToolPolicy(t.db, 'p1', 'gitea-axi', c)) && !instanceReadOnly(t.db, 'p1', 'gitea-axi', { id: c, readOnly: false })
    expect(changeOnC).toBe(level === 'write')
  })
})

describe('lockout', () => {
  test('an administrator keeps sign-in and admin through every move, and a non-administrator cannot make one', async () => {
    const t = await trialApp(); await t.setBackupDirectory(t.s.backups)
    const p1 = await t.login('p1')
    for (const move of ['trial', 'pause', 'resume', 'finish'] as const) {
      expect(failure(await t.call('POST', previewPath(routes[move]), {}, p1))[0], move).toBe(403)
      expect((await t.run(move)).statusCode, move).toBe(200)
      expect((await t.call('GET', routes.state.path)).statusCode, move).toBe(200)
      expect((await t.call('GET', routes.state.path, undefined, await t.login('admin'))).statusCode, move).toBe(200)
      expect(t.db.prepare("SELECT administrator, disabled FROM users WHERE id = 'admin'").get(), move).toEqual({ administrator: 1, disabled: 0 })
    }
  })
})
