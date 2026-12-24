import { once } from 'node:events'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { adminCommand } from '../src/cli/admin/index.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore, sessionPath } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { ProviderCredentials } from '../src/server/store/provider-credentials.js'
import { ArtiumError } from '../src/shared/errors.js'
import { accessRecords } from './fixtures/access-records.js'
import { seedToolUser } from './fixtures/tokens.js'
import { previewThenSave } from './fixtures/admin-cli.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let requestCount = 0

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 21).toString('base64') })
const roleId = '00000000-0000-4000-8000-000000000201'
const ssoUserId = '00000000-0000-4000-8000-000000000202'

beforeEach(async () => {
  requestCount = 0
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-sso-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1, break_glass = 1 WHERE id = 'synthetic-development-user';
    INSERT INTO roles (id, name, updated_at, updated_by) VALUES ('${roleId}', 'soc-analyst', 1000, 'synthetic-development-user');
    INSERT INTO users (id, username, display_name, source, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('${ssoUserId}', 'sso-bob', 'SSO Bob', 'sso', NULL, 0, 0, 1000, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  const providerCredentials = new ProviderCredentials(db, key)
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    providerCredentials,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  server = createServer(async (req, res) => {
    requestCount++
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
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

  const login = issueLoginTokens(db, 'synthetic-development-user')
  if (login.status !== 'authenticated') throw new Error('expected authenticated')
  const ticket = issueRecentAuthTicket(db, login.accessToken)
  adminEnv = {
    XDG_CONFIG_HOME: join(directory, 'cfg'),
    ARTIUM_AXI_URL: url,
    ARTIUM_AXI_TEST_HTTP: '1',
  }
  const sessions = new SessionStore(url, sessionPath(process.platform, adminEnv))
  const stored = sessions.write(login)
  writeReauthTicket(
    { ticket: ticket.ticket, expiresAt: ticket.expiresAt, serverUrl: url, loginGeneration: stored.loginGeneration },
    adminEnv,
  )
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((res, rej) => server.close(err => err ? rej(err) : res()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

async function runAdmin(args: string[]): Promise<{ stdout: string, stderr: string }> {
  let stdout = ''
  let stderr = ''
  await adminCommand(args, (stream, text) => {
    if (stream === 'stdout') stdout += text
    else stderr += text
  }, undefined, adminEnv)
  return { stdout, stderr }
}

test('sso providers create, credential --secret-file, enable, rules create/matches/delete, and invitations create/resend/revoke work end to end with zero canary leaks', async () => {
  const canarySecret = 'CANARY-oidc-provider-secret-999111'
  const secretFile = join(directory, 'oidc-secret.txt')
  writeFileSync(secretFile, `${canarySecret}\n`, { mode: 0o600 })
  chmodSync(secretFile, 0o600)

  const insertUser = db.prepare("INSERT INTO users (id, username, display_name, source, password_hash, administrator, must_change, updated_at, updated_by) VALUES (?, ?, ?, 'sso', NULL, 0, 0, 1000, 'synthetic-development-user')")
  for (let i = 0; i < 101; i++) insertUser.run(`00000000-0000-4000-8000-${String(i + 1000).padStart(12, '0')}`, `aaa-user-${String(i).padStart(3, '0')}`, 'Synthetic User')

  const targetId = 'ffffffff-ffff-4fff-8fff-ffffffffffff'
  db.prepare("INSERT INTO users (id, username, display_name, source, password_hash, administrator, must_change, updated_at, updated_by) SELECT ?, 'zzz-target', 'Target User', 'local', password_hash, 0, 0, 1000, id FROM users WHERE id = 'synthetic-development-user'").run(targetId)

  const captured: string[] = []
  const run = async (args: string[]) => {
    const out = await runAdmin(args)
    captured.push(out.stdout, out.stderr)
    return out
  }

  const dryCreate = await run(['sso', 'providers', 'create', '--name', 'Acme OIDC', '--kind', 'oidc', '--issuer', 'https://idp.example.test', '--dry-run'])
  expect(dryCreate.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT COUNT(*) AS n FROM sso_providers').get() as { n: number }).n).toBe(0)

  const created = await run(['sso', 'providers', 'create', '--name', 'Acme OIDC', '--kind', 'oidc', '--issuer', 'https://idp.example.test', '--json'])
  const providerId = JSON.parse(created.stdout).provider.id as string

  for (const [name, value] of [['clientSecrt', 'CANARY-mistyped'], ['CANARY-mistyped', 'x']]) for (const mode of [['--dry-run'], []]) {
    const refused = await runAdmin(['sso', 'providers', 'credential', 'Acme OIDC', '--field', `${name}=${value}`, ...mode]).catch((error: unknown) => error) as ArtiumError
    expect(refused).toMatchObject({ code: 'INVALID_INPUT', next: expect.stringContaining('clientId') }); expect(`${refused.message} ${refused.next}`).not.toMatch(/CANARY-mistyped|clientSecrt/)
  }

  for (const name of ['clientId', 'auth']) for (const value of [{ token: 'CANARY-object' }, null]) for (const mode of [['--dry-run'], []]) {
    const refused = await runAdmin(['sso', 'providers', 'credential', 'Acme OIDC', '--config-json', JSON.stringify({ [name]: value }), ...mode]).catch((error: unknown) => error) as ArtiumError
    expect(refused).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining(name) }); expect(`${refused.message} ${refused.next}`).not.toContain('CANARY')
  }

  const dryCred = await run(['sso', 'providers', 'credential', 'Acme OIDC', '--field', 'auth=secret', '--field', 'clientId=acme-client', '--secret-file', `clientSecret=${secretFile}`, '--dry-run'])
  expect(dryCred.stdout).toContain('status: dry-run')
  expect(dryCred.stdout).toContain('[provided]')
  expect(dryCred.stdout).not.toContain(canarySecret)

  const savedCred = await run(['sso', 'providers', 'credential', 'Acme OIDC', '--field', 'auth=secret', '--field', 'clientId=acme-client', '--secret-file', `clientSecret=${secretFile}`])
  expect(savedCred.stdout).toContain('status: saved')
  expect(savedCred.stdout).not.toContain(canarySecret)

  const enabled = await run(['sso', 'providers', 'enable', 'Acme OIDC'])
  expect(enabled.stdout).toContain('status: enabled')
  const enableNoop = await run(['sso', 'providers', 'enable', 'Acme OIDC'])
  expect(enableNoop.stdout).toContain('status: no-op')

  db.prepare('INSERT INTO identities (provider_id, issuer, subject, user_id, claim_values, claims_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(providerId, 'https://idp.example.test', 'sub-bob', ssoUserId, '{"groups":["soc-team"]}', 1700000000000, 1700000000000)

  const ruleCreated = await previewThenSave(run, ['sso', 'rules', 'create', '--provider', 'Acme OIDC', '--claim', 'groups', '--value', 'soc-team', '--role', 'soc-analyst', '--json'])
  const ruleId = JSON.parse(ruleCreated.stdout).rule.id as string

  const matches = await run(['sso', 'rules', 'matches', ruleId, '--json'])
  expect(JSON.parse(matches.stdout).matches).toEqual([{ id: ssoUserId, username: 'sso-bob', claimsAt: new Date(1700000000000).toISOString() }])

  const claimFile = join(directory, 'invite-claim.txt')
  const invCreated = await previewThenSave(run, [
    'sso', 'invitations', 'create',
    '--provider', 'Acme OIDC',
    '--user', targetId,
    '--username', 'new-sso-user',
    '--display-name', 'New SSO User',
    '--role', 'soc-analyst',
    '--claim-url-file', claimFile,
    '--json',
  ])
  const invParsed = JSON.parse(invCreated.stdout)
  expect(invParsed.invitation.userId).toBe(targetId)
  const invId = invParsed.invitation.id as string
  expect(invParsed.claimUrl).toBeUndefined()
  expect(invParsed.claimUrlDestination).toBe(`file:${claimFile}`)
  const claimUrlText = readFileSync(claimFile, 'utf8').trim()
  expect(claimUrlText).toContain(`${url}/auth/sso/${providerId}/start?invitation=`)
  expect(statSync(claimFile).mode & 0o777).toBe(0o600)
  expect(invCreated.stdout).not.toContain(claimUrlText)

  const resendFile = join(directory, 'invite-resend.txt')
  const resent = await previewThenSave(run, ['sso', 'invitations', 'resend', invId, '--expires-in-days', '14', '--claim-url-file', resendFile, '--json'])
  expect(JSON.parse(resent.stdout).status).toBe('resent')
  expect(statSync(resendFile).mode & 0o777).toBe(0o600)

  const dryRevoke = await run(['sso', 'invitations', 'revoke', invId, '--dry-run'])
  expect(dryRevoke.stdout).toContain('status: dry-run')
  const revoked = await run(['sso', 'invitations', 'revoke', invId])
  expect(revoked.stdout).toContain('status: revoked')

  await expect(previewThenSave(runAdmin, ['sso', 'rules', 'delete', ruleId])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  const dryDelRule = await run(['sso', 'rules', 'delete', ruleId, '--confirm', 'soc-team', '--dry-run'])
  expect(dryDelRule.stdout).toContain('status: dry-run')
  const delRule = await previewThenSave(run, ['sso', 'rules', 'delete', ruleId, '--confirm', 'soc-team'])
  expect(delRule.stdout).toContain('status: deleted')

  const auditRows = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  expect(auditRows).toContain('create-provider')
  expect(auditRows).toContain('replace-provider-credential')
  expect(auditRows).toContain('update-local-policy')
  expect(auditRows).toContain('create-role-rule')
  expect(auditRows).toContain('invite-create')
  expect(auditRows).not.toContain(canarySecret)
  expect(captured.join('\n')).not.toContain(canarySecret)
})

test.each(['create', 'update'])('sso providers %s refuses an issuer that holds a login before any request and never repeats it', async command => {
  const name = command === 'create' ? ['--name', 'Acme OIDC', '--kind', 'oidc'] : ['Acme OIDC']
  if (command === 'update') await runAdmin(['sso', 'providers', 'create', '--name', 'Acme OIDC', '--kind', 'oidc', '--issuer', 'https://idp.example.test'])
  requestCount = 0
  for (const issuer of ['https://CANARY-user:CANARY-password@idp.example.test', 'https://idp.example.test/?key=CANARY-query', 'https://idp.example.test/#CANARY-fragment']) for (const mode of [['--dry-run'], []]) {
    const refused = await runAdmin(['sso', 'providers', command, ...name, '--issuer', issuer, ...mode]).catch((error: unknown) => error) as ArtiumError
    expect(refused).toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('--issuer') })
    expect(`${refused.message} ${refused.next}`).not.toContain('CANARY')
  }
  expect(requestCount).toBe(0)
})

test('an invitation takes one role, and its help says a claim gives none', async () => {
  await runAdmin(['sso', 'providers', 'create', '--name', 'Acme OIDC', '--kind', 'oidc', '--issuer', 'https://idp.example.test'])
  const create = ['sso', 'invitations', 'create', '--provider', 'Acme OIDC', '--username', 'new-sso-user', '--display-name', 'New SSO User', '--role', 'soc-analyst']
  requestCount = 0
  for (const mode of [['--dry-run'], ['--access-fingerprint', 'A'.repeat(43), '--print-claim-url']]) for (const second of ['soc-analyst', 'another-role']) {
    await expect(runAdmin([...create, '--role', second, ...mode])).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('--role') })
  }
  expect(requestCount).toBe(0)
  expect((await runAdmin(['sso', 'invitations', '--help'])).stdout).toContain('needs a role from an administrator')
  expect((await runAdmin(['sso', 'rules', '--help'])).stdout).toContain('gives nothing yet')
})

describe('invitation claim URL destinations without a terminal', () => {
  const commands = [
    ['create', ['sso', 'invitations', 'create', '--provider', 'Synthetic IdP', '--username', 'alice', '--display-name', 'Alice']],
    ['resend', ['sso', 'invitations', 'resend', 'open-invitation']],
  ] as const
  let destinations: [string, string[]][], existing: string
  beforeEach(() => {
    db.exec("INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test', 1)"); const records = accessRecords(db); records.person('admin'); records.invitation('open-invitation', roleId)
    existing = join(directory, 'existing-claim.txt'); const link = join(directory, 'symlink-claim.txt')
    writeFileSync(existing, 'taken', { mode: 0o600 }); symlinkSync(existing, link)
    destinations = [['none', []], ['an existing file', ['--claim-url-file', existing]], ['a symbolic link', ['--claim-url-file', link]], ['a file under a file', ['--claim-url-file', join(existing, 'claim.txt')]]]
    requestCount = 0
  })

  test.each(commands)('%s saves nothing and sends no request without a usable destination', async (_name, args) => {
    for (const [name, destination] of destinations) await expect(runAdmin([...args, ...destination, '--access-fingerprint', 'A'.repeat(43)]), name).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringMatching(/claim URL/i) })
    expect(requestCount).toBe(0)
  })

  test.each(commands)('a dry run of %s needs no destination and leaves an existing file alone', async (_name, args) => {
    const invitations = () => db.prepare('SELECT * FROM invitations ORDER BY id').all(), before = invitations()
    for (const [name, destination] of destinations) {
      const dry = JSON.parse((await runAdmin([...args, ...destination, '--dry-run', '--json'])).stdout)
      expect(dry, name).toMatchObject({ status: 'dry-run', accessFingerprint: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) })
    }
    expect(readFileSync(existing, 'utf8')).toBe('taken'); expect(invitations()).toEqual(before)
  })

  test.each(commands)('the next step of a dry run of %s names a destination, which it adds when none was given', async (_name, args) => {
    const file = join(directory, 'claim.txt'), next = async (...destination: string[]) => { const { next, accessFingerprint } = JSON.parse((await runAdmin([...args, ...destination, '--dry-run', '--json'])).stdout) as { next: string; accessFingerprint: string }; return { next, accessFingerprint } }
    const bare = await next()
    expect(bare.next.endsWith(` --json --claim-url-file '<path>' --access-fingerprint ${bare.accessFingerprint}`), bare.next).toBe(true)
    for (const given of [['--claim-url-file', file], ['--claim-url-fd', '3'], ['--print-claim-url']]) expect((await next(...given)).next.match(/--(claim-url|print-claim)\S*/g)).toEqual([given[0]])
    await runAdmin([...args, '--json', '--claim-url-file', file, '--access-fingerprint', bare.accessFingerprint])
    expect(readFileSync(file, 'utf8')).toContain('invitation=')
  })

  test.each(commands)('the next step of a dry run of %s is refused until its placeholder is replaced, before any request', async (_name, args) => {
    const { accessFingerprint } = JSON.parse((await runAdmin([...args, '--dry-run', '--json'])).stdout) as { accessFingerprint: string }
    requestCount = 0
    for (const flag of [['--claim-url-file', '<path>'], ['--claim-url-file=<path>']]) for (const mode of [['--access-fingerprint', accessFingerprint], ['--dry-run']]) {
      await expect(runAdmin([...args, ...flag, ...mode])).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining('<path>') })
    }
    expect(requestCount).toBe(0); expect(existsSync('<path>')).toBe(false)
  })

  test.each(commands)('a dry run of %s still refuses claim URL flags that are wrong in themselves', async (_name, args) => {
    for (const flags of [['--claim-url-file', join(directory, 'new.txt'), '--claim-url-fd', '3'], ['--claim-url-fd', '1'], ['--claim-url-fd', 'three']]) await expect(runAdmin([...args, ...flags, '--dry-run'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
    expect(requestCount).toBe(0)
  })
})

test('sso commands refuse unknown flags offline', async () => {
  requestCount = 0
  await expect(runAdmin(['sso', 'providers', 'list', '--bogus-flag'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['sso', 'rules', 'list', '--bogus-flag'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['sso', 'invitations', 'list', '--bogus-flag'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(requestCount).toBe(0)

  try {
    await runAdmin(['sso', 'providers', 'credential', 'Acme', '--field', 'clientSecret=CANARY-never-echo'])
    expect.unreachable()
  } catch (err) {
    expect(err).toBeInstanceOf(ArtiumError)
    expect((err as ArtiumError).code).toBe('INVALID_INPUT')
    expect((err as ArtiumError).message).not.toContain('CANARY-never-echo')
  }
  expect(requestCount).toBe(0)
})
