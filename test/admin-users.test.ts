import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { adminCommand } from '../src/cli/admin/index.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { exchangeDelegation, issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { ArtiumError, errors } from '../src/shared/errors.js'
import { seedToolUser } from './fixtures/tokens.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'
import { previewThenSave } from './fixtures/admin-cli.js'

/** The admin arguments of a printed `artium-axi admin ...` line, as a POSIX shell splits them. */
const nextStepArgs = (line: string) => {
  const words = execFileSync('sh', ['-c', `printf '%s\\0' ${line}`], { encoding: 'utf8' }).split('\0').slice(0, -1)
  expect(words.slice(0, 2)).toEqual(['artium-axi', 'admin'])
  return words.slice(2)
}

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let seenRequests: { url: string, body: string }[]
let nonAdminEnv: NodeJS.ProcessEnv
let delegatedEnv: NodeJS.ProcessEnv

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 6).toString('base64') })

function setupClientEnv(name: string, accessToken: string, refreshToken: string, ticket?: string): NodeJS.ProcessEnv {
  const cfg = join(directory, `cfg-${name}`)
  const env: NodeJS.ProcessEnv = { ...process.env, XDG_CONFIG_HOME: cfg, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  const session = new SessionStore(url, join(cfg, 'artium-axi', 'session.json')).write({
    status: 'authenticated',
    accessToken,
    refreshToken,
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  if (ticket) {
    writeReauthTicket({ ticket, expiresAt: Date.now() + 900_000, serverUrl: url, loginGeneration: session.loginGeneration }, env)
  }
  return env
}

async function runAdmin(args: string[], env = adminEnv): Promise<{ stdout: string, stderr: string }> {
  let stdout = ''
  let stderr = ''
  await adminCommand(args, (stream, text) => {
    if (stream === 'stdout') stdout += text
    else stderr += text
  }, undefined, env)
  return { stdout, stderr }
}

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-users-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  new FakeCredentialStore([{ reference: { tool: 'falcon-axi', id: 'synthetic-falcon' }, value: {} }]).seed(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
    INSERT INTO roles (id, name, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000021', 'viewer', 0, 'synthetic-development-user');
    INSERT INTO roles (id, name, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000022', 'soc-analyst', 0, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  seenRequests = []
  server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    seenRequests.push({ url: req.url!, body: Buffer.concat(chunks).toString('utf8') })
    const response = await app.inject({
      method: req.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url: req.url!,
      headers: req.headers,
      payload: chunks.length ? Buffer.concat(chunks) : undefined,
    })
    res.writeHead(response.statusCode, response.headers as Record<string, string | string[]>)
    res.end(response.rawPayload)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  const adminLogin = issueLoginTokens(db, 'synthetic-development-user')
  if (adminLogin.status !== 'authenticated') throw new Error('expected authenticated')
  const ticket = issueRecentAuthTicket(db, adminLogin.accessToken).ticket
  adminEnv = setupClientEnv('admin', adminLogin.accessToken, adminLogin.refreshToken, ticket)

  const nonAdminLogin = issueLoginTokens(db, '00000000-0000-4000-8000-000000000010')
  if (nonAdminLogin.status !== 'authenticated') throw new Error('expected authenticated')
  nonAdminEnv = setupClientEnv('nonadmin', nonAdminLogin.accessToken, nonAdminLogin.refreshToken, 'CANARY-nonadmin-ticket')

  const created = createDelegation(db, 'synthetic-development-user', {
    label: 'Delegated',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  const delLogin = exchangeDelegation(db, created.token)
  delegatedEnv = setupClientEnv('delegated', delLogin.accessToken, delLogin.refreshToken, ticket)
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('admin users covers create, list, show, update with no-op, the removed roles command, unlock, reset-password, sessions, and Tier-3 archive', async () => {
  const canaryPw1 = 'CANARY-user-temp-pass-111'
  const canaryPw2 = 'CANARY-user-reset-pass-222'
  const pwFile1 = join(directory, 'pw1.txt')
  const pwFile2 = join(directory, 'pw2.txt')
  writeFileSync(pwFile1, `${canaryPw1}\n`, { mode: 0o600 })
  chmodSync(pwFile1, 0o600)
  writeFileSync(pwFile2, `${canaryPw2}\n`, { mode: 0o600 })
  chmodSync(pwFile2, 0o600)

  const usersBefore = (db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n
  const dryCreate = await runAdmin([
    'users', 'create', '--username', 'alice', '--display-name', 'Alice Analyst',
    '--role', 'viewer', '--secret-file', `temporaryPassword=${pwFile1}`, '--dry-run',
  ])
  expect(dryCreate.stdout).toContain('status: dry-run')
  expect(dryCreate.stdout).toContain('accessFingerprint:')
  expect(dryCreate.stdout).not.toContain(canaryPw1)
  expect((db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n).toBe(usersBefore)

  const created = await previewThenSave(runAdmin, [
    'users', 'create', '--username', 'alice', '--display-name', 'Alice Analyst',
    '--role', 'viewer', '--secret-file', `temporaryPassword=${pwFile1}`, '--json',
  ])
  const createdJson = JSON.parse(created.stdout)
  expect(createdJson.status).toBe('created')
  expect(createdJson.user.username).toBe('alice')
  expect(created.stdout).not.toContain(canaryPw1)

  const listed = await runAdmin(['users', 'list', '--q', 'alice'])
  expect(listed.stdout).toContain('count: 1 of 1 total')
  expect(listed.stdout).toContain('alice')

  const shown = await runAdmin(['users', 'show', 'alice', '--json'])
  expect(JSON.parse(shown.stdout).username).toBe('alice')

  const updated = await previewThenSave(runAdmin, ['users', 'update', 'alice', '--display-name', 'Alice Updated'])
  expect(updated.stdout).toContain('status: updated')
  const updatedNoOp = await previewThenSave(runAdmin, ['users', 'update', 'alice', '--display-name', 'Alice Updated'])
  expect(updatedNoOp.stdout).toContain('status: no-op')

  await expect(runAdmin(['users', 'roles', 'alice', '--add', 'soc-analyst'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })

  const unlocked = await runAdmin(['users', 'unlock', 'alice'])
  expect(unlocked.stdout).toContain('status: unlocked')

  const reset = await runAdmin(['users', 'reset-password', 'alice', '--secret-file', `temporaryPassword=${pwFile2}`])
  expect(reset.stdout).toContain('status: reset')
  expect(reset.stdout).not.toContain(canaryPw2)

  db.prepare('UPDATE users SET must_change = 0 WHERE username = ?').run('alice')
  const aliceRow = db.prepare('SELECT id FROM users WHERE username = ?').get('alice') as { id: string }
  issueLoginTokens(db, aliceRow.id)
  const sessionsRes = await runAdmin(['users', 'sessions', 'alice', '--json'])
  const sessions = JSON.parse(sessionsRes.stdout).sessions as { id: string }[]
  expect(sessions).toHaveLength(1)
  await runAdmin(['users', 'revoke-session', 'alice', sessions[0]!.id])
  await runAdmin(['users', 'revoke-sessions', 'alice'])

  await expect(previewThenSave(runAdmin, ['users', 'archive', 'alice'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(previewThenSave(runAdmin, ['users', 'archive', 'alice', '--confirm', 'wrong'])).rejects.toMatchObject({ code: 'CONFIRMATION_REQUIRED' })
  const archived = await previewThenSave(runAdmin, ['users', 'archive', 'alice', '--confirm', 'alice'])
  expect(archived.stdout).toContain('status: archived')

  const auditDump = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  expect(auditDump).not.toContain(canaryPw1)
  expect(auditDump).not.toContain(canaryPw2)
})

test('non-admin, delegated callers, and unknown flags are rejected cleanly on admin users', async () => {
  await expect(runAdmin(['users', 'list'], nonAdminEnv)).rejects.toMatchObject({ code: 'ADMIN_REQUIRED' })
  await expect(runAdmin(['users', 'list'], delegatedEnv)).rejects.toMatchObject({ code: 'DELEGATED_SCOPE_DENIED' })

  let caught: unknown
  try { await runAdmin(['users', 'list', '--bogus']) }
  catch (error) { caught = error }
  expect(caught).toBeInstanceOf(ArtiumError)
  expect((caught as ArtiumError).code).toBe('INVALID_INPUT')
  expect(errors[(caught as ArtiumError).code].exitCode).toBe(2)
  expect((caught as ArtiumError).next).toContain('--q')
})

test('a users create dry run reads and sends no password, quotes its next step, and its fingerprint saves with the password', async () => {
  const password = 'CANARY-user-dry-run-pass-333', passwordFile = join(directory, 'written-after-dry-run.txt')
  const create = ['users', 'create', '--username', 'alice', '--display-name', "Alice O'Brien $1", '--role', 'viewer']
  const dry = JSON.parse((await runAdmin([...create, '--secret-file', `temporaryPassword=${passwordFile}`, '--dry-run', '--json'])).stdout) as { status: string, changes: unknown[], accessFingerprint: string, next: string }
  expect(dry.status).toBe('dry-run')
  expect(dry.changes).toContainEqual({ field: 'temporaryPassword', before: '[redacted]', after: '[provided]' })
  expect(dry.next).toBe(`artium-axi admin users create --username alice --display-name 'Alice O'\\''Brien $1' --role viewer --secret-file temporaryPassword=${passwordFile} --json --access-fingerprint ${dry.accessFingerprint}`)
  expect(nextStepArgs(dry.next)).toEqual([...create, '--secret-file', `temporaryPassword=${passwordFile}`, '--json', '--access-fingerprint', dry.accessFingerprint])
  const previews = seenRequests.filter(r => r.url.endsWith('/preview/post')).map(r => JSON.parse(r.body) as Record<string, unknown>)
  expect(previews).toEqual([{ username: 'alice', displayName: "Alice O'Brien $1", administrator: false, roleIds: ['00000000-0000-4000-8000-000000000021'] }])
  expect(db.prepare("SELECT 1 FROM users WHERE username = 'alice'").get()).toBeUndefined()
  const missing = JSON.parse((await runAdmin([...create, '--dry-run', '--json'])).stdout) as { changes: unknown[] }
  expect(missing.changes).toContainEqual({ field: 'temporaryPassword', before: '[redacted]', after: '[required]' })

  writeFileSync(passwordFile, `${password}\n`, { mode: 0o600 })
  const saved = JSON.parse((await runAdmin(nextStepArgs(dry.next))).stdout)
  expect(saved).toMatchObject({ status: 'created', user: { username: 'alice', displayName: "Alice O'Brien $1" } })
})

// Both names hold the one temporary password, and a prompt asks for temporaryPassword.
test.each([
  ['users create', ['--username', 'alice', '--display-name', 'Alice']],
  ['users reset-password', ['nonadmin']],
])('a dry run and a save of %s refuse a temporary password given under both names the same way, before any request', async (command, args) => {
  const file = join(directory, 'temporary.txt'), json = join(directory, 'both.json')
  writeFileSync(file, 'CANARY-temporary\n', { mode: 0o600 }); writeFileSync(json, '{"password":"CANARY-temporary"}', { mode: 0o600 })
  const refusal = { code: 'INVALID_INPUT', message: 'Supply only one of temporaryPassword or password.' }, run = (...flags: string[]) => runAdmin([...command.split(' '), ...args, ...flags])
  for (const first of [['--secret-file', `temporaryPassword=${file}`], ['--prompt-secrets']]) for (const mode of [['--dry-run'], []]) await expect(run(...first, '--secret-file', `password=${file}`, ...mode)).rejects.toMatchObject(refusal)
  for (const first of [['--secret-file', `temporaryPassword=${file}`], ['--prompt-secrets']]) await expect(run(...first, '--secrets-json-file', json)).rejects.toMatchObject(refusal)
  expect(seenRequests).toEqual([])
})

// The next step a dry run prints holds the placeholder, which is also a valid file name.
test('a password reset refuses the placeholder of its printed next step before any request', async () => {
  const { next } = JSON.parse((await runAdmin(['users', 'reset-password', 'nonadmin', '--dry-run', '--json'])).stdout) as { next: string }
  expect(next).toContain('--secret-file temporaryPassword=<path>')
  seenRequests.length = 0
  for (const mode of [[], ['--dry-run']]) await expect(runAdmin([...next.split(' ').slice(2), ...mode])).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('<path>') })
  expect(seenRequests).toEqual([])
})

test('users create takes one role and refuses a second before any request', async () => {
  const create = ['users', 'create', '--username', 'alice', '--display-name', 'Alice', '--role', 'viewer', '--secret-file', `temporaryPassword=${join(directory, 'unread.txt')}`]
  for (const second of ['viewer', 'soc-analyst']) for (const mode of [['--dry-run'], ['--access-fingerprint', 'A'.repeat(43)]]) {
    await expect(runAdmin([...create, '--role', second, ...mode])).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('--role') })
  }
  expect(seenRequests).toEqual([])
})

test('an archive dry run needs no --confirm and saves nothing, and its next step names the confirmation and archives', async () => {
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, updated_at, updated_by) VALUES ('00000000-0000-4000-8000-000000000030', 'alice', 'Alice', 'x', 0, 'synthetic-development-user')").run()
  const archive = JSON.parse((await runAdmin(['users', 'archive', 'alice', '--dry-run', '--json'])).stdout) as { status: string, accessFingerprint: string, next: string }
  expect(archive.next).toBe(`artium-axi admin users archive alice --json --confirm=alice --access-fingerprint ${archive.accessFingerprint}`)
  expect(seenRequests.some(r => r.url.endsWith('/archive'))).toBe(false)
  expect((db.prepare("SELECT archived_at FROM users WHERE username = 'alice'").get() as { archived_at: number | null }).archived_at).toBeNull()
  expect(JSON.parse((await runAdmin(nextStepArgs(archive.next))).stdout)).toMatchObject({ status: 'archived' })
})

test('the next step of a dry run confirms a name that starts with a dash or holds a quote', async () => {
  for (const [n, name] of ['-alice', "al'ice"].entries()) {
    const id = `00000000-0000-4000-8000-00000000004${n}`
    db.prepare("INSERT INTO users (id, username, display_name, password_hash, updated_at, updated_by) VALUES (?, ?, 'Alice', 'x', 0, 'synthetic-development-user')").run(id, name)
    const { next } = JSON.parse((await runAdmin(['users', 'archive', id, '--dry-run', '--json'])).stdout) as { next: string }
    expect(JSON.parse((await runAdmin(nextStepArgs(next))).stdout), name).toMatchObject({ status: 'archived' })
  }
})

// The person has no role, so the account itself is all that changes (proposal section 6.3).
test('the dry run of promoting a person with no role prints that person and what their account gains', async () => {
  const dry = JSON.parse((await runAdmin(['users', 'update', 'nonadmin', '--admin', '--dry-run', '--json'])).stdout)
  expect(dry).toMatchObject({ status: 'dry-run', peopleAffected: 1, operations: [], groups: [{ people: [{ username: 'nonadmin' }], account: { before: { administrator: false, enabled: true }, after: { administrator: true, enabled: true } } }] })
  expect(JSON.parse((await runAdmin(nextStepArgs(dry.next))).stdout)).toMatchObject({ status: 'updated' })
})
