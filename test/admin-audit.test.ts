import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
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
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let requestCount = 0

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 24).toString('base64') })

beforeEach(async () => {
  requestCount = 0
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-audit-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';")
  const audit = new Audit(db)
  audit.record({ event: 'run-terminal', userId: 'synthetic-development-user', tool: 'falcon-axi', outcome: 'completed', exitCode: 0, durationMs: 5, outputBytes: { stdout: 10, stderr: 0 }, checkedAt: null, credentialRevision: null, errorCode: null, requestId: '00000000-0000-4000-8000-000000000301', clientAddress: '127.0.0.1' })
  audit.record({ event: 'run-terminal', userId: 'synthetic-development-user', tool: 'awx-axi', outcome: 'TOOL_NOT_GRANTED', exitCode: 1, durationMs: 10, outputBytes: { stdout: 0, stderr: 12 }, checkedAt: null, credentialRevision: null, errorCode: 'TOOL_NOT_GRANTED', requestId: '00000000-0000-4000-8000-000000000302', clientAddress: '127.0.0.1' })

  const store = createCredentialStore(db, key)
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit,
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

test('admin audit list filters records and audit export streams jsonl and csv to new 0600 files', async () => {
  const filtered = await runAdmin(['audit', 'list', '--tool', 'falcon-axi', '--json'])
  const parsed = JSON.parse(filtered.stdout)
  expect(parsed.records).toHaveLength(1)
  expect(parsed.records[0].tool).toBe('falcon-axi')

  const failed = await runAdmin(['audit', 'list', '--failed', '--json'])
  expect(JSON.parse(failed.stdout).records).toHaveLength(1)
  expect(JSON.parse(failed.stdout).records[0].outcome).toBe('TOOL_NOT_GRANTED')

  const jsonlPath = join(directory, 'audit.jsonl')
  const expJsonl = await runAdmin(['audit', 'export', '--format', 'jsonl', '--tool', 'falcon-axi', '--output', jsonlPath, '--json'])
  expect(JSON.parse(expJsonl.stdout).status).toBe('exported')
  expect(statSync(jsonlPath).mode & 0o777).toBe(0o600)
  const lines = readFileSync(jsonlPath, 'utf8').trim().split('\n').map(l => JSON.parse(l))
  expect(lines).toHaveLength(1)
  expect(lines[0].tool).toBe('falcon-axi')

  const csvPath = join(directory, 'audit.csv')
  const expCsv = await runAdmin(['audit', 'export', '--format', 'csv', '--output', csvPath])
  expect(expCsv.stdout).toContain('status: exported')
  expect(statSync(csvPath).mode & 0o777).toBe(0o600)
  const csvContent = readFileSync(csvPath, 'utf8')
  expect(csvContent.split('\r\n')[0]).toContain('occurred_at')
  expect(csvContent).toContain('falcon-axi')
})

test('audit export refuses existing path and symlink offline, and unknown flags fail offline with exit 2', async () => {
  const existing = join(directory, 'already-exists.jsonl')
  writeFileSync(existing, 'old\n', { mode: 0o600 })
  const linkPath = join(directory, 'symlink.jsonl')
  symlinkSync(existing, linkPath)

  requestCount = 0
  await expect(runAdmin(['audit', 'export', '--format', 'jsonl', '--output', existing])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['audit', 'export', '--format', 'jsonl', '--output', linkPath])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['audit', 'list', '--bogus-flag'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(runAdmin(['audit', 'export', '--format', 'xml', '--output', join(directory, 'bad.xml')])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(requestCount).toBe(0)
})
