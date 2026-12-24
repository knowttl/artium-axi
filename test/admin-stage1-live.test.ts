import { execFile, execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { reauthPath } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { exchangeDelegation, issueLoginTokens } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { seedToolUser } from './fixtures/tokens.js'

const execute = promisify(execFile)

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let bundle: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 11).toString('base64') })

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-stage1-live-'))
  bundle = join(directory, 'artium-axi.mjs')
  execFileSync(process.execPath, [resolve('scripts/build-cli.mjs'), bundle], { stdio: 'inherit' })

  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
    INSERT INTO roles (id, name, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000021', 'viewer', 0, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-client', clientSecret: 'CANARY-falcon-secret', region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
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

  server = createServer(async (req, res) => {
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
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

const fingerprintOf = (dryRun: string) => /--access-fingerprint (\S+)/.exec(dryRun)?.[1] ?? ''

async function runCliSubprocess(args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number, stdout: string, stderr: string }> {
  try {
    const result = await execute(process.execPath, [bundle, ...args], { cwd: directory, env, timeout: 15_000 })
    return { code: 0, stdout: result.stdout, stderr: result.stderr }
  } catch (error) {
    const failed = error as { code?: number, stdout?: string, stderr?: string }
    return { code: typeof failed.code === 'number' ? failed.code : 1, stdout: failed.stdout ?? '', stderr: failed.stderr ?? '' }
  }
}

test('Stage 1 end-to-end live workflow passes with zero canary secret leaks in stdout, stderr, or SQLite audit', async () => {
  const adminPassword = 'CANARY-local-password'
  const alicePassword = 'CANARY-alice-temp-password-987654'
  const adminPwFile = join(directory, 'admin-pw.txt')
  const alicePwFile = join(directory, 'alice-pw.txt')
  writeFileSync(adminPwFile, `${adminPassword}\n`, { mode: 0o600 })
  chmodSync(adminPwFile, 0o600)
  writeFileSync(alicePwFile, `${alicePassword}\n`, { mode: 0o600 })
  chmodSync(alicePwFile, 0o600)

  const captured: string[] = []
  const run = async (args: string[], env: NodeJS.ProcessEnv) => {
    const res = await runCliSubprocess(args, env)
    captured.push(res.stdout, res.stderr)
    return res
  }

  const adminConfig = join(directory, 'cfg-admin')
  const adminEnv: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: directory,
    XDG_CONFIG_HOME: adminConfig,
    ARTIUM_AXI_URL: url,
    ARTIUM_AXI_TEST_HTTP: '1',
  }

  const loginRes = await run(['login', '--username', 'synthetic-user', '--password-file', adminPwFile], adminEnv)
  expect(loginRes.code).toBe(0)
  expect(loginRes.stdout).toContain('status: authenticated')

  const reauthRes = await run(['admin', 'reauth', '--password-file', adminPwFile], adminEnv)
  expect(reauthRes.code).toBe(0)
  expect(reauthRes.stdout).toContain('status: authenticated')
  const cachedTicket = JSON.parse(readFileSync(reauthPath(process.platform, adminEnv), 'utf8')).ticket as string

  const overviewRes = await run(['admin'], adminEnv)
  expect(overviewRes.code).toBe(0)
  expect(overviewRes.stdout).toContain('serving 1 enabled tool')

  const roleCreateRes = await run(['admin', 'roles', 'create', 'soc-analyst'], adminEnv)
  expect(roleCreateRes.code).toBe(0)
  const roleShowRes = await run(['admin', 'roles', 'show', 'soc-analyst'], adminEnv)
  expect(roleShowRes.code).toBe(0)
  expect(roleShowRes.stdout).toContain('soc-analyst')

  const userDryRes = await run([
    'admin', 'users', 'create', '--username', 'alice', '--display-name', 'Alice',
    '--role', 'viewer', '--secret-file', `temporaryPassword=${alicePwFile}`, '--dry-run',
  ], adminEnv)
  expect(userDryRes.code).toBe(0)
  expect(userDryRes.stdout).toContain('status: dry-run')

  const userCreateRes = await run([
    'admin', 'users', 'create', '--username', 'alice', '--display-name', 'Alice',
    '--role', 'viewer', '--secret-file', `temporaryPassword=${alicePwFile}`, '--access-fingerprint', fingerprintOf(userDryRes.stdout),
  ], adminEnv)
  expect(userCreateRes.code).toBe(0)
  expect(userCreateRes.stdout).toContain('status: created')

  const renameDry = await run(['admin', 'users', 'update', 'alice', '--display-name', 'Alice Example', '--dry-run'], adminEnv)
  expect(renameDry.code, renameDry.stdout).toBe(0)
  const rename1 = await run(['admin', 'users', 'update', 'alice', '--display-name', 'Alice Example', '--access-fingerprint', fingerprintOf(renameDry.stdout)], adminEnv)
  expect(rename1.code, rename1.stdout).toBe(0)
  expect(rename1.stdout).toContain('status: updated')

  const rename2 = await run(['admin', 'users', 'update', 'alice', '--display-name', 'Alice Example', '--dry-run'], adminEnv)
  expect(rename2.code, rename2.stdout).toBe(0)
  expect(rename2.stdout).toContain('status: no-op')

  const archiveNoConfirm = await run(['admin', 'users', 'archive', 'alice'], adminEnv)
  expect(archiveNoConfirm.code).toBe(2)

  const archiveDry = await run(['admin', 'users', 'archive', 'alice', '--dry-run'], adminEnv)
  expect(archiveDry.code).toBe(0)
  const archiveConfirm = await run(['admin', 'users', 'archive', 'alice', '--confirm', 'alice', '--access-fingerprint', fingerprintOf(archiveDry.stdout)], adminEnv)
  expect(archiveConfirm.code).toBe(0)
  expect(archiveConfirm.stdout).toContain('status: archived')

  const inlineSecret = await run(['admin', 'users', 'create', `--password=${alicePassword}`], adminEnv)
  expect(inlineSecret.code).toBe(2)
  expect(inlineSecret.stdout).toContain('INVALID_INPUT')

  const sessionsList = await run(['account', 'sessions', 'list', '--json'], adminEnv)
  expect(sessionsList.code).toBe(0)
  const sessions = JSON.parse(sessionsList.stdout).sessions as { id: string }[]
  expect(sessions.length).toBeGreaterThanOrEqual(1)

  const clearRes = await run(['admin', 'reauth', '--clear'], adminEnv)
  expect(clearRes.code).toBe(0)

  const afterClearOverview = await run(['admin'], adminEnv)
  expect(afterClearOverview.code).toBe(1)
  expect(afterClearOverview.stdout).toContain('REAUTH_REQUIRED')

  const nonAdminCfg = join(directory, 'cfg-nonadmin')
  const nonAdminEnv: NodeJS.ProcessEnv = { ...adminEnv, XDG_CONFIG_HOME: nonAdminCfg }
  const nonAdminTokens = issueLoginTokens(db, '00000000-0000-4000-8000-000000000010')
  if (nonAdminTokens.status !== 'authenticated') throw new Error('expected authenticated')
  new SessionStore(url, join(nonAdminCfg, 'artium-axi', 'session.json')).write(nonAdminTokens)
  const nonAdminSessions = await run(['account', 'sessions', 'list'], nonAdminEnv)
  expect(nonAdminSessions.code).toBe(0)

  const delCfg = join(directory, 'cfg-del')
  const delEnv: NodeJS.ProcessEnv = { ...adminEnv, XDG_CONFIG_HOME: delCfg }
  const createdDel = createDelegation(db, 'synthetic-development-user', {
    label: 'Delegated',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  const delTokens = exchangeDelegation(db, createdDel.token)
  new SessionStore(url, join(delCfg, 'artium-axi', 'session.json')).write(delTokens, undefined, true)
  const delSessions = await run(['account', 'sessions', 'list'], delEnv)
  expect(delSessions.code).toBe(1)
  expect(delSessions.stdout).toContain('DELEGATED_SCOPE_DENIED')

  const managedAdmin = await run(['--managed-session', 'admin'], adminEnv)
  expect(managedAdmin.code).toBe(2)

  const allOutput = captured.join('\n')
  const allAudit = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  for (const canary of [adminPassword, alicePassword, cachedTicket, createdDel.token]) {
    expect(allOutput).not.toContain(canary)
    expect(allAudit).not.toContain(canary)
  }
})
