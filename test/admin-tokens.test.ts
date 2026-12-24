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
import { SessionStore, sessionPath } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { seedToolUser } from './fixtures/tokens.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let requestCount = 0

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 22).toString('base64') })

beforeEach(async () => {
  requestCount = 0
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-tokens-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  new FakeCredentialStore([{ reference: { tool: 'falcon-axi', id: 'synthetic-falcon' }, value: {} }]).seed(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1, max_lifetime_ms = 3600000, sso_window_ms = 86400000 WHERE id = 1;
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

test('admin tokens settings reads, dry-runs, updates idempotently, and lists/revokes/revokes-all delegated tokens', async () => {
  const initial = await runAdmin(['tokens', 'settings', '--json'])
  expect(JSON.parse(initial.stdout)).toEqual({
    mintingEnabled: true,
    maxLifetimeMs: 3_600_000,
    ssoWindowMs: 86_400_000,
  })

  const dryUpdate = await runAdmin(['tokens', 'settings', '--max-lifetime-hours', '4', '--dry-run'])
  expect(dryUpdate.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT max_lifetime_ms FROM delegation_settings WHERE id = 1').get() as { max_lifetime_ms: number }).max_lifetime_ms).toBe(3_600_000)

  const updated = await runAdmin(['tokens', 'settings', '--max-lifetime-hours', '4', '--sso-window-days', '2', '--json'])
  expect(JSON.parse(updated.stdout)).toEqual({
    status: 'updated',
    mintingEnabled: true,
    maxLifetimeMs: 14_400_000,
    ssoWindowMs: 172_800_000,
  })

  const noop = await runAdmin(['tokens', 'settings', '--max-lifetime-ms', '14400000'])
  expect(noop.stdout).toContain('status: no-op')

  const del1 = createDelegation(db, 'synthetic-development-user', {
    label: 'Token 1',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  const del2 = createDelegation(db, 'synthetic-development-user', {
    label: 'Token 2',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])

  const listed = await runAdmin(['tokens', 'list', '--json'])
  expect(JSON.parse(listed.stdout).tokens).toHaveLength(2)

  const dryRevoke = await runAdmin(['tokens', 'revoke', del1.id, '--dry-run'])
  expect(dryRevoke.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT revoked_at FROM delegations WHERE id = ?').get(del1.id) as { revoked_at: number | null }).revoked_at).toBeNull()

  const revoked = await runAdmin(['tokens', 'revoke', del1.id])
  expect(revoked.stdout).toContain('status: revoked')
  expect((db.prepare('SELECT revoked_at FROM delegations WHERE id = ?').get(del1.id) as { revoked_at: number | null }).revoked_at).not.toBeNull()

  requestCount = 0
  await expect(runAdmin(['tokens', 'revoke-all'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(requestCount).toBe(0)

  const dryRevokeAll = await runAdmin(['tokens', 'revoke-all', '--dry-run'])
  expect(dryRevokeAll.stdout).toContain('status: dry-run')
  expect((db.prepare('SELECT revoked_at FROM delegations WHERE id = ?').get(del2.id) as { revoked_at: number | null }).revoked_at).toBeNull()

  await expect(runAdmin(['tokens', 'revoke-all', '--confirm', 'wrong-name'])).rejects.toMatchObject({ code: 'CONFIRMATION_REQUIRED' })

  const revokedAll = await runAdmin(['tokens', 'revoke-all', '--confirm', 'revoke-all'])
  expect(revokedAll.stdout).toContain('status: revoked-all')
  expect((db.prepare('SELECT revoked_at FROM delegations WHERE id = ?').get(del2.id) as { revoked_at: number | null }).revoked_at).not.toBeNull()
})

test('unknown tokens flags fail offline with exit 2', async () => {
  requestCount = 0
  await expect(runAdmin(['tokens', 'settings', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['tokens', 'list', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['tokens', 'revoke', 'id1', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['tokens', 'revoke-all', '--bogus'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(requestCount).toBe(0)
})
