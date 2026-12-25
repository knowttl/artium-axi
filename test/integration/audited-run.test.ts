import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { createRunnerTestAdapter, fakeTool } from '../fake-tool/tool.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let audit: Audit
let runner: Runner
let store: ReturnType<typeof createCredentialStore>
let resolver: SharedIdentityResolver
let resetStore: () => void
let token: string
let lines: string[]
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-audited-run-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'")
  store = createCredentialStore(db, provider)
  store.replaceCredential('falcon-axi', { clientId: 'synthetic-client', clientSecret: 'CANARY-secret-value', region: 'us-2' }, 0, actor, Date.now())
  lines = []
  audit = new Audit(db, Date.now, line => lines.push(line))
  runner = await Runner.create(join(directory, 'calls'))
  resolver = new SharedIdentityResolver(store, db)
  token = issueTestAccessToken(db, actor)
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore(); lines.length = 0 })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

function makeAdapter(fakeArgs: string[], limits: { timeoutMs?: number, outputBytesPerStream?: number } = {}) {
  const base = createRunnerTestAdapter(new EmbeddedSecretSource(store), false)
  const prepare = base.prepare.bind(base)
  return {
    ...base,
    async prepare(args: readonly string[], ref: Parameters<typeof base.prepare>[1], input?: Parameters<typeof base.prepare>[2]) {
      const call = await prepare(args, ref, input)
      return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, ...fakeArgs], limits: { ...call.limits, ...limits } }
    },
  }
}

test('audited execution records start and terminal events and redacts sensitive CLI flags', async () => {
  const adapter = makeAdapter(['print', 'synthetic-ok'])
  const result = await runTool(db, audit, runner, token, { args: ['detection', 'list', '--client-secret', 'CANARY-arg-secret'] },
    adapter, resolver, { requestId: 'req-1', clientAddress: '127.0.0.1' })
  expect(result).toMatchObject({ exitCode: 0, stdout: 'synthetic-ok' })
  const rows = db.prepare("SELECT event, outcome, arguments FROM audit WHERE request_id = 'req-1' ORDER BY id").all() as { event: string, outcome: string, arguments: string | null }[]
  expect(rows.map(r => [r.event, r.outcome])).toEqual([['run-start', 'started'], ['run-terminal', 'completed']])
  expect(JSON.stringify(rows)).not.toContain('CANARY-arg-secret')
  expect(JSON.stringify(rows)).not.toContain('CANARY-secret-value')
})

test('secret leakage in tool stdout is blocked with SECRET_IN_OUTPUT and audited', async () => {
  const adapter = makeAdapter(['print', 'leaked CANARY-secret-value here'])
  await expect(runTool(db, audit, runner, token, { args: ['detection', 'list'] }, adapter, resolver, { requestId: 'req-leak', clientAddress: '127.0.0.1' }))
    .rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  expect(db.prepare("SELECT outcome FROM audit WHERE request_id = 'req-leak' ORDER BY id").all())
    .toEqual([{ outcome: 'started' }, { outcome: 'SECRET_IN_OUTPUT' }])
})

test('oversized stdout is truncated and recorded cleanly', async () => {
  const adapter = makeAdapter(['print', 'x'.repeat(2048)], { outputBytesPerStream: 128 })
  const result = await runTool(db, audit, runner, token, { args: ['detection', 'list'] }, adapter, resolver, { requestId: 'req-trunc', clientAddress: '127.0.0.1' })
  expect(result.exitCode).toBe(0)
  expect(result.truncated.stdout).toBe(true)
  expect(Buffer.byteLength(result.stdout)).toBeLessThanOrEqual(128)
})

test('timed-out child process is terminated with TIMEOUT and audited', async () => {
  const adapter = makeAdapter(['sleep', '10000'], { timeoutMs: 120 })
  await expect(runTool(db, audit, runner, token, { args: ['detection', 'list'] }, adapter, resolver, { requestId: 'req-timeout', clientAddress: '127.0.0.1' }))
    .rejects.toMatchObject({ code: 'TIMEOUT' })
  expect(db.prepare("SELECT outcome FROM audit WHERE request_id = 'req-timeout' AND event = 'run-terminal'").get())
    .toEqual({ outcome: 'TIMEOUT' })
})

test('a write the tool reports as uncertain or partly applied is audited as an unknown outcome', async () => {
  const outcomes: Record<string, unknown> = {}
  for (const code of ['WRITE_OUTCOME_UNKNOWN', 'WRITE_INCOMPLETE', 'PERMISSION_DENIED']) {
    await runTool(db, audit, runner, token, { args: ['detection', 'list'] }, makeAdapter(['tool-failure', code]), resolver, { requestId: `req-${code}`, clientAddress: '127.0.0.1' })
    outcomes[code] = db.prepare("SELECT outcome, error_code FROM audit WHERE request_id = ? AND event = 'run-terminal'").get(`req-${code}`)
  }
  expect(outcomes).toEqual({
    WRITE_OUTCOME_UNKNOWN: { outcome: 'UNKNOWN_OUTCOME', error_code: 'WRITE_OUTCOME_UNKNOWN' },
    WRITE_INCOMPLETE: { outcome: 'UNKNOWN_OUTCOME', error_code: 'WRITE_INCOMPLETE' },
    PERMISSION_DENIED: { outcome: 'completed', error_code: 'PERMISSION_DENIED' },
  })
})

test('audit failure before spawn aborts execution without running child process', async () => {
  db.exec("CREATE TRIGGER fail_start BEFORE INSERT ON audit WHEN NEW.event = 'run-start' BEGIN SELECT RAISE(ABORT, 'disk full'); END")
  const adapter = makeAdapter(['print', 'should-not-run'])
  await expect(runTool(db, audit, runner, token, { args: ['detection', 'list'] }, adapter, resolver, { requestId: 'req-audit-fail', clientAddress: '127.0.0.1' }))
    .rejects.toMatchObject({ code: 'AUDIT_UNAVAILABLE' })
})
