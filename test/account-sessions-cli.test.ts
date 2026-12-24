import { once } from 'node:events'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { accountCommand } from '../src/cli/account.js'
import { reauthPath, writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore, sessionPath } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { exchangeDelegation, issueLoginTokens } from '../src/server/auth/tokens.js'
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

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 8).toString('base64') })
const aliceId = '00000000-0000-4000-8000-000000000010'

function setupEnv(name: string, accessToken: string, refreshToken: string): NodeJS.ProcessEnv {
  const cfg = join(directory, `cfg-${name}`)
  const env: NodeJS.ProcessEnv = { ...process.env, XDG_CONFIG_HOME: cfg, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  const session = new SessionStore(url, join(cfg, 'artium-axi', 'session.json')).write({
    status: 'authenticated',
    accessToken,
    refreshToken,
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  writeReauthTicket({
    ticket: 'CANARY-account-reauth',
    expiresAt: Date.now() + 900_000,
    serverUrl: url,
    loginGeneration: session.loginGeneration,
  }, env)
  return env
}

async function runAccount(args: string[], env: NodeJS.ProcessEnv): Promise<{ stdout: string, stderr: string }> {
  let stdout = ''
  let stderr = ''
  await accountCommand(args, (stream, text) => {
    if (stream === 'stdout') stdout += text
    else stderr += text
  }, undefined, env)
  return { stdout, stderr }
}

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-account-cli-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('${aliceId}', 'alice', 'Alice', 'x', 0, 0, 0, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  // A role reaches a tool only through an instance, so the falcon tokens below need one.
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

test('non-admin user lists, revokes other session, and revokes current/all sessions clearing local session.json and reauth.json', async () => {
  const s1 = issueLoginTokens(db, aliceId)
  const s2 = issueLoginTokens(db, aliceId)
  if (s1.status !== 'authenticated' || s2.status !== 'authenticated') throw new Error('expected authenticated')
  const env = setupEnv('alice', s1.accessToken, s1.refreshToken)

  const listed = await runAccount(['sessions', 'list', '--json'], env)
  const sessions = JSON.parse(listed.stdout).sessions as { id: string, current: boolean }[]
  expect(sessions).toHaveLength(2)
  const other = sessions.find(s => !s.current)!
  const current = sessions.find(s => s.current)!

  const revokedOther = await runAccount(['sessions', 'revoke', other.id, '--json'], env)
  expect(JSON.parse(revokedOther.stdout)).toEqual({ status: 'revoked', sessionId: other.id })
  expect(existsSync(sessionPath(process.platform, env))).toBe(true)

  const revokedCurrent = await runAccount(['sessions', 'revoke', current.id, '--json'], env)
  expect(JSON.parse(revokedCurrent.stdout).localSessionCleared).toBe(true)
  expect(existsSync(sessionPath(process.platform, env))).toBe(false)
  expect(existsSync(reauthPath(process.platform, env))).toBe(false)

  const s3 = issueLoginTokens(db, aliceId)
  if (s3.status !== 'authenticated') throw new Error('expected authenticated')
  const env2 = setupEnv('alice2', s3.accessToken, s3.refreshToken)
  const revokedAll = await runAccount(['sessions', 'revoke-all', '--json'], env2)
  expect(JSON.parse(revokedAll.stdout).localSessionCleared).toBe(true)
  expect(existsSync(sessionPath(process.platform, env2))).toBe(false)
  expect(existsSync(reauthPath(process.platform, env2))).toBe(false)
})

test('delegated tokens are denied and unknown flags fail offline with exit 2', async () => {
  const created = createDelegation(db, 'synthetic-development-user', {
    label: 'Delegated',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  const delLogin = exchangeDelegation(db, created.token)
  const delEnv = setupEnv('del', delLogin.accessToken, delLogin.refreshToken)

  await expect(runAccount(['sessions', 'list'], delEnv)).rejects.toMatchObject({ code: 'DELEGATED_SCOPE_DENIED' })

  let caught: unknown
  try { await runAccount(['sessions', 'list', '--bogus'], delEnv) }
  catch (error) { caught = error }
  expect(caught).toBeInstanceOf(ArtiumError)
  expect((caught as ArtiumError).code).toBe('INVALID_INPUT')
  expect(errors[(caught as ArtiumError).code].exitCode).toBe(2)
})
