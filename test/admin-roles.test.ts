import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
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

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let nonAdminEnv: NodeJS.ProcessEnv
let delegatedEnv: NodeJS.ProcessEnv

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })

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
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-roles-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-id', clientSecret: 'CANARY-secret', region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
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

test('admin roles covers create, list, show, members, rename, tools, instances, dry-run, no-op, and Tier-3 delete', async () => {
  const beforeCount = (db.prepare('SELECT COUNT(*) AS n FROM roles').get() as { n: number }).n
  const dryCreate = await runAdmin(['roles', 'create', 'soc-analyst', '--dry-run'])
  expect(dryCreate.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT COUNT(*) AS n FROM roles').get() as { n: number }).n).toBe(beforeCount)

  const created = await runAdmin(['roles', 'create', 'soc-analyst', '--json'])
  expect(JSON.parse(created.stdout).role.name).toBe('soc-analyst')

  const listed = await runAdmin(['roles', 'list'])
  expect(listed.stdout).toContain('soc-analyst')

  const shown = await runAdmin(['roles', 'show', 'soc-analyst', '--json'])
  expect(JSON.parse(shown.stdout).name).toBe('soc-analyst')

  const members = await runAdmin(['roles', 'members', 'soc-analyst'])
  expect(members.stdout).toContain('0 matching members found')

  const addTools = await runAdmin(['roles', 'tools', 'soc-analyst', '--add', 'falcon-axi', '--json'])
  expect(JSON.parse(addTools.stdout).role.tools).toEqual(['falcon-axi'])
  const repeatTools = await runAdmin(['roles', 'tools', 'soc-analyst', '--add', 'falcon-axi'])
  expect(repeatTools.stdout).toContain('status: no-op')

  const setInst = await runAdmin(['roles', 'instances', 'soc-analyst', 'falcon-axi', '--set', 'default', '--json'])
  expect(JSON.parse(setInst.stdout).role.instanceGrants).toEqual([{ tool: 'falcon-axi', instances: ['default'] }])
  const repeatInst = await runAdmin(['roles', 'instances', 'soc-analyst', 'falcon-axi', '--add', 'default'])
  expect(repeatInst.stdout).toContain('status: no-op')
  const allInst = await runAdmin(['roles', 'instances', 'soc-analyst', 'falcon-axi', '--all', '--json'])
  expect(JSON.parse(allInst.stdout).role.instanceGrants).toEqual([])

  const renamed = await runAdmin(['roles', 'rename', 'soc-analyst', '--name', 'soc-tier2'])
  expect(renamed.stdout).toContain('status: updated')
  const renameNoOp = await runAdmin(['roles', 'rename', 'soc-tier2', '--name', 'soc-tier2'])
  expect(renameNoOp.stdout).toContain('status: no-op')

  await expect(runAdmin(['roles', 'delete', 'soc-tier2'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['roles', 'delete', 'soc-tier2', '--confirm', 'wrong'])).rejects.toMatchObject({ code: 'CONFIRMATION_REQUIRED' })
  const deleted = await runAdmin(['roles', 'delete', 'soc-tier2', '--confirm', 'soc-tier2'])
  expect(deleted.stdout).toContain('status: deleted')
})

test('non-admin, delegated callers, and unknown flags are rejected cleanly on admin roles', async () => {
  await expect(runAdmin(['roles', 'list'], nonAdminEnv)).rejects.toMatchObject({ code: 'ADMIN_REQUIRED' })
  await expect(runAdmin(['roles', 'list'], delegatedEnv)).rejects.toMatchObject({ code: 'DELEGATED_SCOPE_DENIED' })

  let caught: unknown
  try { await runAdmin(['roles', 'create', 'bad', '--bogus']) }
  catch (error) { caught = error }
  expect(caught).toBeInstanceOf(ArtiumError)
  expect((caught as ArtiumError).code).toBe('INVALID_INPUT')
  expect(errors[(caught as ArtiumError).code].exitCode).toBe(2)
})
