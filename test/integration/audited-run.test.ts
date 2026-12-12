import * as childProcess from 'node:child_process'
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as filesystem from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import type { MockInstance } from 'vitest'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { createGhAdapter } from '../../src/server/adapters/gh.js'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createAdoAdapter } from '../../src/server/adapters/ado.js'
import { createAzAdapter } from '../../src/server/adapters/az.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { createGiteaAdapter } from '../../src/server/adapters/gitea.js'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { createUnifiAdapter } from '../../src/server/adapters/unifi.js'
import { createTechnitiumAdapter } from '../../src/server/adapters/technitium.js'
import awxInventory from '../../tools/inventories/awx-axi.json' with { type: 'json' }
import { createMgAdapter } from '../../src/server/adapters/mg.js'
import { loadCredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { decode, encode } from '@toon-format/toon'
import { errorResponse } from '../../src/shared/errors.js'
import { errorResponseSchema } from '../../src/shared/api.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import type { AuditRecord } from '../../src/server/audit/audit.js'
import { LocalAuthProvider } from '../../src/server/auth/local.js'
import { issueLoginTokens } from '../../src/server/auth/tokens.js'
import { tokenDefaults } from '../../src/server/config.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { ProtectedResults } from '../../src/server/protected-results.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, RunnerError } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { azureTestTenant, FakeTokenTransport } from '../fixtures/azure-token-transport.js'
import { allowRawApi, issueTestAccessToken } from '../fixtures/tokens.js'
import { fakeTool, createRunnerTestAdapter } from '../fake-tool/tool.js'

vi.mock('node:fs/promises', { spy: true })
vi.mock('node:child_process', { spy: true })

const actualFilesystem = await vi.importActual<typeof filesystem>('node:fs/promises')
const actualChildProcess = await vi.importActual<typeof childProcess>('node:child_process')

let directory: string
let db: Database.Database
let audit: Audit
let runner: Runner
let token: string
let lines: string[]
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const getCredential = vi.fn(async () => ({ clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }))
const adapter = createRunnerTestAdapter({ getCredential })
let resolver: SharedIdentityResolver
const context = { requestId: 'synthetic-run', clientAddress: '192.0.2.1' }
const grantWrites = (tool: string, operations: string[]) => db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?')
  .run(JSON.stringify({ writes: { allowWrites: true, operations } }), tool)

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-audited-run-'))
  db = openStore(join(directory, 'artium.db'), provider)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
    UPDATE tools SET enabled = 1, pinned_version = '0.6.0' WHERE name = 'falcon-axi';
    INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
    INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role');
    INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'falcon-axi');`)
  resolver = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-credential', tool: 'falcon-axi' }, value: {} },
  ]).seed(db), db)
  token = issueTestAccessToken(db, 'synthetic-user')
  lines = []
  audit = new Audit(db, Date.now, line => { lines.push(line) })
  runner = await Runner.create(join(directory, 'calls'))
  getCredential.mockClear()
  // Substitute only the external executable boundary, retaining real adapter credential preparation.
  const prepare = adapter.prepare.bind(adapter)
  vi.spyOn(adapter, 'prepare').mockImplementation(async (args, reference) => {
    const call = await prepare(args, reference)
    return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, ...args],
      limits: { timeoutMs: 5000 }, environment: { ...call.environment, ARTIUM_TEST_CANARY: 'CANARY-secret' } }
  })
})
afterEach(async () => {
  vi.restoreAllMocks()
  vi.mocked(filesystem.open).mockImplementation(actualFilesystem.open)
  vi.mocked(filesystem.rm).mockImplementation(actualFilesystem.rm)
  vi.mocked(childProcess.spawn).mockImplementation(actualChildProcess.spawn)
  vi.useRealTimers()
  await runner.shutdown()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('a run persists a start before secret retrieval and a paired terminal before returning', async () => {
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  getCredential.mockImplementationOnce(async () => {
    expect(db.prepare('SELECT event FROM audit').all()).toEqual([{ event: 'run-start' }])
    return { clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }
  })
  const result = await runTool(db, audit, runner, token, { args: ['exit', '7'],
    stdin: 'CANARY-body' }, adapter, resolver, context)
  expect(result).toMatchObject({ stdout: '', stderr: '', exitCode: 7 })
  db.close()
  db = openStore(join(directory, 'artium.db'), provider)
  const records = db.prepare('SELECT * FROM audit ORDER BY id').all() as AuditRecord[]
  expect(records).toEqual([
    expect.objectContaining({ event: 'run-start', user_id: 'synthetic-user', tool: 'falcon-axi', request_id: context.requestId, outcome: 'started', client_address: context.clientAddress }),
    expect.objectContaining({ event: 'run-terminal', request_id: context.requestId, action: 'read', outcome: 'completed', exit_code: 7, stdout_bytes: result.outputBytes.stdout, stderr_bytes: result.outputBytes.stderr }),
  ])
  expect(lines.map(line => JSON.parse(line))).toEqual(records)
  expect(lines.join('')).not.toMatch(/CANARY-body|CANARY-file|CANARY-secret|CANARY-client/)
  expect(records[1].arguments).toBeNull()
  expect(stderr.mock.calls).toHaveLength(1)
  expect(JSON.parse(String(stderr.mock.calls[0][0]))).toEqual({
    ts: expect.any(String), level: 'warn', event: 'run', requestId: context.requestId,
    tool: 'falcon-axi', outcome: 'completed', exitCode: 7, errorCode: null,
    durationMs: result.durationMs, stdoutBytes: 0, stderrBytes: 0, truncated: false,
  })
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY')
})

test('successful calls emit one correlated operational line without tool output', async () => {
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  await runTool(db, audit, runner, token, { args: ['print', 'CANARY-private-output'] }, adapter, resolver, context)
  expect(stderr.mock.calls).toHaveLength(1)
  expect(JSON.parse(String(stderr.mock.calls[0][0]))).toMatchObject({
    level: 'info', event: 'run', requestId: context.requestId, outcome: 'completed', exitCode: 0,
  })
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY')
})

test('unexpected preparation failure emits one safe operational line', async () => {
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  getCredential.mockRejectedValueOnce(new Error('CANARY-private-error'))
  await expect(runTool(db, audit, runner, token, { args: ['print', 'CANARY-argument'] }, adapter, resolver, context))
    .rejects.toThrow('CANARY-private-error')
  expect(stderr.mock.calls).toHaveLength(1)
  expect(JSON.parse(String(stderr.mock.calls[0][0]))).toMatchObject({
    event: 'run', requestId: context.requestId, outcome: 'INTERNAL_ERROR', exitCode: null,
  })
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY')
})

test('a failed run records only the bounded tool failure code', async () => {
  const result = await runTool(db, audit, runner, token, { args: ['tool-failure', 'PERMISSION_DENIED'] }, adapter, resolver, context)
  expect(result).toMatchObject({ exitCode: 1 })
  expect(db.prepare("SELECT * FROM audit WHERE event = 'run-terminal'").get())
    .toMatchObject({ outcome: 'completed', exit_code: 1, error_code: 'PERMISSION_DENIED' })
  const persisted = JSON.stringify(db.prepare('SELECT * FROM audit').all())
  expect(persisted).not.toContain('CANARY-')
  expect(lines.join('')).not.toContain('CANARY-')
  expect(lines.join('')).toContain('PERMISSION_DENIED')
})

test('a failed run without a recognizable code records no error code but keeps the exit code', async () => {
  const result = await runTool(db, audit, runner, token, { args: ['tool-failure'] }, adapter, resolver, context)
  expect(result).toMatchObject({ exitCode: 1 })
  expect(db.prepare("SELECT * FROM audit WHERE event = 'run-terminal'").get())
    .toMatchObject({ outcome: 'completed', exit_code: 1, error_code: null })
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain('CANARY-')
  expect(lines.join('')).not.toContain('CANARY-')
})

test('a successful run leaves error_code empty', async () => {
  await runTool(db, audit, runner, token, { args: ['exit', '0'] }, adapter, resolver, context)
  expect(db.prepare("SELECT * FROM audit WHERE event = 'run-terminal'").get())
    .toMatchObject({ exit_code: 0, error_code: null })
  expect(db.prepare('SELECT * FROM run_diagnostics').all()).toEqual([])
})

test('a failed run retains its safe diagnostic separately from audit and logs', async () => {
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  const result = await runTool(db, audit, runner, token, { args: ['tool-failure', 'PERMISSION_DENIED'] }, adapter, resolver, context)
  const row = db.prepare('SELECT * FROM run_diagnostics').get() as { request_id: string, diagnostic: string }
  expect(row.request_id).toBe(context.requestId)
  expect(JSON.parse(row.diagnostic)).toEqual({ stage: 'authentication', message: 'Details unavailable.', toolCode: 'PERMISSION_DENIED' })
  expect(lines.join('')).not.toContain('CANARY-failure-message')
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY-failure-message')
})

test('security: a planted secret in a failed result never reaches diagnostics, audit or logs', async () => {
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  vi.spyOn(runner, 'run').mockResolvedValueOnce({ stdout: '', stderr: 'CANARY-secret', exitCode: 1,
    durationMs: 1, outputBytes: { stdout: 0, stderr: 13 }, timedOut: false, truncated: { stdout: false, stderr: false } })
  await runTool(db, audit, runner, token, { args: ['exit', '1'] }, adapter, resolver, context)
  expect(db.prepare('SELECT * FROM run_diagnostics').all()).toEqual([])
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain('CANARY-secret')
  expect(lines.join('')).not.toContain('CANARY-secret')
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY-secret')
})

test.each([
  ['AZ_AXI_WRITE_LOG', 'write', 'write', 'read'],
  ['MG_AXI_WRITE_LOG', 'write', 'write', 'read'],
  ['VECTRA_AXI_WRITE_LOG', 'write', 'write', 'read'],
  ['VECTRA_AXI_WRITE_LOG', 'read', 'read', 'read'],
  ['FALCON_AXI_WRITE_LOG', 'read', 'read', 'read'],
])('run action follows its own %s journal for %s activity', async (variable, activity, action, readAction) => {
  const execution = { ...adapter, async prepare(...input: Parameters<typeof adapter.prepare>) {
    const prepared = await adapter.prepare(...input)
    return { ...prepared, args: [...fakeTool.args, 'native-journal', input[0][0]],
      environment: { ...prepared.environment, [variable]: join(directory, 'writes.log') } }
  } }
  await Promise.all([
    runTool(db, audit, runner, token, { args: [activity] }, execution, resolver, context),
    runTool(db, audit, runner, token, { args: ['read'] }, execution, resolver, { ...context, requestId: 'concurrent-read' }),
  ])
  expect(db.prepare("SELECT action FROM audit WHERE event = 'run-terminal' AND request_id = ?").get(context.requestId)).toEqual({ action })
  expect(db.prepare("SELECT action FROM audit WHERE event = 'run-terminal' AND request_id = 'concurrent-read'").get())
    .toEqual({ action: readAction })
})

test.each([
  ['UPDATE users SET disabled = 1', 'USER_DISABLED'],
  ['UPDATE tools SET enabled = 0', 'TOOL_DISABLED'],
  ['DELETE FROM role_tools', 'TOOL_NOT_GRANTED'],
  ['UPDATE tokens SET revoked_at = 1', 'TOKEN_INVALID'],
])('a denial is audited before any credential retrieval: %s', async (sql, code) => {
  db.exec(sql)
  await expect(runTool(db, audit, runner, token, { args: ['print', 'unused'] }, adapter, resolver, context)).rejects.toMatchObject({ code })
  expect(getCredential).not.toHaveBeenCalled()
  expect(db.prepare('SELECT event, outcome, request_id FROM audit').all()).toEqual([{ event: 'denial', outcome: code, request_id: context.requestId }])
})

test.each([
  ['valid', (): string => token, 'TOOL_DISABLED', 'synthetic-user'],
  ['invalid', (): string => 'CANARY-invalid-token', 'TOKEN_INVALID', null],
] as const)('an unconfigured supported tool records the denial for a %s token', async (_kind, requestToken, code, userId) => {
  db.exec("DELETE FROM role_tools; DELETE FROM credentials WHERE tool = 'falcon-axi'; DELETE FROM tools WHERE name = 'falcon-axi'")
  db.close()
  db = openStore(join(directory, 'artium.db'), provider)
  audit = new Audit(db, Date.now, line => { lines.push(line) })
  const run = vi.spyOn(runner, 'run')
  await expect(runTool(db, audit, runner, requestToken(),
    { args: ['exit', '0'] }, adapter, resolver, context)).rejects.toMatchObject({ code })
  expect(getCredential).not.toHaveBeenCalled()
  expect(run).not.toHaveBeenCalled()
  expect(db.prepare('SELECT event, outcome, user_id, tool, request_id FROM audit').all()).toEqual([
    { event: 'denial', outcome: code, user_id: userId, tool: 'falcon-axi', request_id: context.requestId },
  ])
  expect(lines.map(line => JSON.parse(line))).toEqual(db.prepare('SELECT * FROM audit').all())
})

test.each([
  [{ args: ['--region=CANARY-override'] }, 'FLAG_BLOCKED'],
  [{ args: ['print'], stdin: 'CANARY-input', extra: true }, 'INVALID_INPUT'],
])('invalid or blocked input has a safe denial without a stored body', async (request, code) => {
  await expect(runTool(db, audit, runner, token, request, adapter, resolver, context)).rejects.toMatchObject({ code })
  expect(getCredential).not.toHaveBeenCalled()
  expect(db.prepare('SELECT event, outcome, arguments FROM audit').all()).toEqual([{ event: 'denial', outcome: code, arguments: null }])
  expect(lines.join('')).not.toContain('CANARY-')
})

test('SQLite disk-full failure prevents admission, secret retrieval and child creation', async () => {
  const run = vi.spyOn(runner, 'run')
  const pages = db.pragma('page_count', { simple: true }) as number
  db.pragma(`max_page_count = ${pages}`)
  expect(() => db.prepare("INSERT INTO audit (occurred_at, event, arguments, outcome) VALUES (1, 'sign-in', ?, 'failure')")
    .run('x'.repeat(100_000))).toThrow(expect.objectContaining({ code: 'SQLITE_FULL' }))
  await expect(runTool(db, audit, runner, token, { args: Array<string>(64).fill('x'.repeat(4096)) }, adapter, resolver, context))
    .rejects.toMatchObject({ code: 'AUDIT_UNAVAILABLE' })
  expect(getCredential).not.toHaveBeenCalled()
  expect(run).not.toHaveBeenCalled()
  expect(db.prepare('SELECT COUNT(*) AS count FROM audit').get()).toEqual({ count: 0 })
  expect(lines).toEqual([])
})

test('terminal persistence failure withholds completed output and leaves an interrupted start', async () => {
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  const run = vi.spyOn(runner, 'run')
  db.exec("CREATE TRIGGER fail_terminal BEFORE INSERT ON audit WHEN NEW.event = 'run-terminal' BEGIN SELECT RAISE(ABORT, 'synthetic full storage'); END")
  await expect(runTool(db, audit, runner, token, { args: ['print', 'synthetic-output'] }, adapter, resolver, context))
    .rejects.toMatchObject({ code: 'AUDIT_UNAVAILABLE' })
  expect(getCredential).toHaveBeenCalledOnce()
  const execution = await run.mock.results[0].value
  expect(stderr.mock.calls.map(call => JSON.parse(String(call[0])))).toEqual([
    expect.objectContaining({ event: 'run', outcome: 'AUDIT_UNAVAILABLE', exitCode: execution.exitCode,
      durationMs: execution.durationMs, stdoutBytes: execution.outputBytes.stdout, stderrBytes: execution.outputBytes.stderr,
      truncated: false }),
  ])
  expect(db.prepare('SELECT event FROM audit').all()).toEqual([{ event: 'run-start' }])
  db.exec('DROP TRIGGER fail_terminal')
  expect(audit.recoverInterrupted()).toBe(1)
  expect(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'interrupted' })
})

test.each([
  { tool: 'gh-axi' as const, code: 'CREDENTIAL_EXPIRED', truncated: false,
    invocation: { command: 'issue view', help: false, credentialAuth: 'device' as const, nativeGh: true } },
  { tool: 'falcon-axi' as const, code: 'INVALID_RESPONSE', truncated: true,
    invocation: { command: 'home', help: false } },
])('$code preserves observed execution metadata in one run summary', async ({ tool, code, truncated, invocation }) => {
  db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool)
  db.prepare('INSERT OR IGNORE INTO role_tools (role_id, tool) VALUES (?, ?)').run('synthetic-role', tool)
  const executionAdapter = { ...adapter, name: tool, async prepare(...input: Parameters<typeof adapter.prepare>) {
    return { ...await adapter.prepare(input[0], { ...input[1], tool: 'falcon-axi' }), effect: 'read' as const, invocation }
  } }
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-credential', tool, revision: 1 }, value: {} },
  ]).seed(db), db)
  vi.spyOn(runner, 'run').mockResolvedValueOnce({ stdout: 'CANARY-private-output', stderr: 'Bad credentials (HTTP 401)',
    exitCode: 7, durationMs: 17.25, outputBytes: { stdout: 12, stderr: 34 }, timedOut: false,
    truncated: { stdout: truncated, stderr: false } })
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  await expect(runTool(db, audit, runner, token, { args: ['exit', '7'] }, executionAdapter, identities, context))
    .rejects.toMatchObject({ code })
  expect(stderr.mock.calls.map(call => JSON.parse(String(call[0])))).toEqual([
    expect.objectContaining({ event: 'run', requestId: context.requestId, outcome: code, exitCode: 7,
      durationMs: 17.25, stdoutBytes: 12, stderrBytes: 34, truncated }),
  ])
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY')
})

test.each(['nonzero', 'output-limit'] as const)('unknown write response preserves %s execution metadata in one run summary', async interruption => {
  const tool = 'beyondtrust-axi' as const
  db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool)
  db.prepare('INSERT INTO role_tools (role_id, tool) VALUES (?, ?)').run('synthetic-role', tool)
  const executionAdapter = { ...adapter, name: tool, async prepare(...input: Parameters<typeof adapter.prepare>) {
    const prepared = await adapter.prepare(input[0], { ...input[1], tool: 'falcon-axi' })
    return { ...prepared, effect: 'write' as const,
      write: { operation: 'synthetic-write', target: 'synthetic-target', checkArgs: ['print', 'synthetic-state'] },
      environment: { ...prepared.environment, BEYONDTRUST_AXI_WRITE_LOG: join(directory, 'writes.log') } }
  } }
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-credential', tool, revision: 1 }, value: {} },
  ]).seed(db), db)
  const run = vi.spyOn(runner, 'run')
  if (interruption === 'nonzero') run.mockResolvedValueOnce({ stdout: 'CANARY-private-output', stderr: '',
    exitCode: 7, durationMs: 17.25, outputBytes: { stdout: 12, stderr: 34 }, timedOut: false,
    truncated: { stdout: false, stderr: true } })
  else run.mockRejectedValueOnce(Object.assign(new RunnerError('OUTPUT_LIMIT', 'CANARY-private-error'),
    { processStarted: true, durationMs: 17.25, outputBytes: { stdout: 12, stderr: 34 }, truncated: { stdout: true, stderr: false } }))
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  const result = await runTool(db, audit, runner, token, { args: ['exit', '7'] }, executionAdapter, identities, context)
  expect(result).toMatchObject({ exitCode: 1, truncated: { stdout: false, stderr: false } })
  expect(stderr.mock.calls.map(call => JSON.parse(String(call[0])))).toEqual([
    expect.objectContaining({ event: 'run', requestId: context.requestId, exitCode: interruption === 'nonzero' ? 7 : null,
      durationMs: 17.25, stdoutBytes: 12, stderrBytes: 34, truncated: true }),
  ])
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY')
})

test('sensitive flag and positional values are redacted in persisted run arguments', async () => {
  vi.spyOn(adapter, 'sensitiveArguments').mockReturnValue({ flags: ['--password'], positions: [5] })
  await runTool(db, audit, runner, token, { args: ['exit', '0', '--password', 'CANARY-separate', '--password=CANARY-equals', 'CANARY-positional'] }, adapter, resolver, context)
  expect(db.prepare("SELECT arguments FROM audit WHERE event = 'run-start'").get()).toEqual({
    arguments: JSON.stringify(['exit', '0', '--password', '[redacted]', '--password=[redacted]', '[redacted]']),
  })
  expect(lines.join('')).not.toContain('CANARY-')
})

test.each([
  ['move', ['--destination', 'CANARY-private-folder'], ['--destination', '[redacted]']],
  ['move', ['--destination=CANARY-private-folder'], ['--destination=[redacted]']],
  ['copy', ['--destination', 'CANARY-private-folder'], ['--destination', '[redacted]']],
  ['copy', ['--destination=CANARY-private-folder'], ['--destination=[redacted]']],
] as const)('mail message %s redacts destination IDs in persisted and streamed audits: %j', async (command, destination, safeDestination) => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'mg-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'mg-axi')")
  grantWrites('mg-axi', [`mail.message.${command}`])
  const graph = createMgAdapter({ getCredential: async () => ({
    mode: 'application', auth: 'client-secret', clientSecret: 'CANARY-graph-secret',
    tenantId: '00000000-0000-0000-0000-000000000001', clientId: '00000000-0000-0000-0000-000000000002',
    enabledPacks: ['entra', 'mail'], writes: { allowWrites: true, operations: [`mail.message.${command}`] },
  }) }, join(directory, 'writes.log'), loadCredentialProfile('mg-axi',
    join(process.cwd(), 'tools/node_modules/@knowttl/mg-axi/axi-credential.schema.json'))!)
  const prepare = graph.prepare.bind(graph)
  vi.spyOn(graph, 'prepare').mockImplementation(async (...input) => {
    const call = await prepare(...input)
    return { ...call, executable: process.execPath,
      args: [join(process.cwd(), 'test/fake-tool/mg-adapter-child.mjs'), ...call.args] }
  })
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-graph', tool: 'mg-axi', revision: 1 }, value: {} },
  ]).seed(db), db)
  const args = ['mail', 'message', command, '--mailbox', 'mailbox@contoso.example',
    '--ids', 'synthetic-message', ...destination, '--execute', '--confirm', 'synthetic-message']
  const result = await runTool(db, audit, runner, token, { args }, graph, identities, context)
  expect(result.exitCode, result.stdout + result.stderr).toBe(0)
  expect(decode(result.stdout)).toMatchObject({ complete: true, fakeSends: 1, results: [{ status: 'success' }] })
  expect(db.prepare("SELECT arguments FROM audit WHERE event = 'run-start'").get()).toEqual({
    arguments: JSON.stringify(['mail', 'message', command, '--mailbox', '[redacted]', '--ids', '[redacted]',
      ...safeDestination, '--execute', '--confirm', '[redacted]']),
  })
  const records = db.prepare('SELECT * FROM audit ORDER BY id').all()
  expect(lines.map(line => JSON.parse(line))).toEqual(records)
  expect(JSON.stringify(records)).not.toContain('CANARY-')
  expect(JSON.stringify(records)).not.toContain('mailbox@contoso.example')
  expect(lines.join('')).not.toContain('CANARY-')
})

test('a role change denies the next run with the same token before credential retrieval', async () => {
  await runTool(db, audit, runner, token, { args: ['exit', '0'] }, adapter, resolver, context)
  db.exec('DELETE FROM role_tools')
  getCredential.mockClear()
  await expect(runTool(db, audit, runner, token, { args: ['exit', '0'] }, adapter, resolver, { ...context, requestId: 'next-run' }))
    .rejects.toMatchObject({ code: 'TOOL_NOT_GRANTED' })
  expect(getCredential).not.toHaveBeenCalled()
  expect(db.prepare("SELECT outcome FROM audit WHERE request_id = 'next-run'").get()).toEqual({ outcome: 'TOOL_NOT_GRANTED' })
})

test('known-secret output produces a safe terminal with observed byte counts', async () => {
  await expect(runTool(db, audit, runner, token, { args: ['leak'] }, adapter, resolver, context))
    .rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  expect(db.prepare("SELECT * FROM audit WHERE event = 'run-terminal'").get()).toMatchObject({ outcome: 'SECRET_IN_OUTPUT', exit_code: null, stdout_bytes: 13, stderr_bytes: 0 })
  expect(lines.join('')).not.toContain('CANARY-secret')
})

test.each([
  { upload: false, inline: false }, { upload: true, inline: false },
  { upload: false, inline: true }, { upload: true, inline: true },
])('UniFi interrupted execution retains request reconciliation with upload=$upload inline=$inline (R2)', async ({ upload, inline }) => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'unifi-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'unifi-axi')")
  grantWrites('unifi-axi', ['createNetwork'])
  const unifi = createUnifiAdapter({
    getCredential: async () => ({ origin: 'https://synthetic.invalid', apiKey: 'CANARY-unifi-key' }),
    getSettings: () => ({ writes: { allowWrites: true, operations: ['createNetwork'] } }),
  }, join(directory, 'unifi-writes'))
  const store = createCredentialStore(db, provider)
  store.replaceCredential('unifi-axi', { origin: 'https://synthetic.invalid', apiKey: 'CANARY-unifi-key' },
    0, 'synthetic-user', Date.now())
  const identities = new SharedIdentityResolver(store, db)
  const execution = { ...unifi, async prepare(...input: Parameters<typeof unifi.prepare>) {
    return { ...await unifi.prepare(...input), executable: fakeTool.executable,
      args: [...fakeTool.args, 'signal'], fileArguments: [] }
  } }
  const args = ['network', 'create', '--site', 'CANARY-private-site', '--execute',
    ...(inline ? [`--confirm=${'a'.repeat(64)}`, '--request-id=synthetic-request']
      : ['--confirm', 'a'.repeat(64), '--request-id', 'synthetic-request']),
    ...(upload ? ['--body-file', 'body.json'] : [])]
  const files = upload ? [{ name: 'body.json', contentBase64: Buffer.from('{"name":"CANARY-private-body"}').toString('base64') }] : undefined
  const failure = await runTool(db, audit, runner, token, { args, files }, execution, identities, context).catch(error => error)
  expect(failure).toMatchObject({ code: 'UNKNOWN_OUTCOME',
    message: 'Unknown outcome for network create managed UniFi resource.',
    next: expect.stringContaining('artium-axi unifi-axi write reconcile --request-id synthetic-request') })
  const recovery = await unifi.prepare(['write', 'reconcile', '--request-id', 'synthetic-request'],
    { id: 'synthetic-unifi', tool: 'unifi-axi', revision: 1 })
  expect(recovery.effect).toBe('read')
  expect(recovery.write).toBeUndefined()
  expect(db.prepare("SELECT outcome, action FROM audit WHERE event = 'run-terminal'").get())
    .toEqual({ outcome: 'UNKNOWN_OUTCOME', action: 'unknown' })
  expect(JSON.stringify(failure) + lines.join('')).not.toMatch(/CANARY-private-site|CANARY-private-body|CANARY-unifi-key/)
})


test('Technitium executes empty operation secrets without disabling nonempty secret scanning (R3)', async () => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'technitium-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'technitium-axi')")
  const credential = { origin: 'https://synthetic.invalid', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' }
  const store = createCredentialStore(db, provider)
  store.replaceCredential('technitium-axi', credential, 0, 'synthetic-user', Date.now())
  const grants = { allowWrites: true, operations: ['OP-080'] }
  db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify({ writes: grants, hostWrites: grants }), 'technitium-axi')
  const technitium = createTechnitiumAdapter({ getCredential: async () => credential,
    getSettings: () => ({ writes: grants, hostWrites: grants }) }, join(directory, 'technitium-writes'))
  const execution = { ...technitium, async prepare(...input: Parameters<typeof technitium.prepare>) {
    return { ...await technitium.prepare(...input), executable: process.execPath,
      args: ['-e', `require('node:fs').writeFileSync(process.argv[2], JSON.stringify({empty:process.env.TECHNITIUM_INPUT_EMPTY,
        baseline:process.env.TECHNITIUM_INPUT_BASELINE}), {mode:0o600}); console.log('{}');`, '--'], fileArguments: [] }
  } }
  const files = [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({
    parameters: { proxyPassword: { env: 'TECHNITIUM_INPUT_EMPTY' } },
    baseline: { proxyPassword: { env: 'TECHNITIUM_INPUT_BASELINE' } },
    secrets: { TECHNITIUM_INPUT_EMPTY: '', TECHNITIUM_INPUT_BASELINE: '' },
  })).toString('base64') }]
  const identities = new SharedIdentityResolver(store, db)
  const results = new ProtectedResults()
  const result = await runTool(db, audit, runner, token, { args: ['settings', 'set', '--input-file', 'input.json', '--execute',
    '--confirm', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.' + 'a'.repeat(64)], files }, execution, identities,
    { ...context, protectedResults: results })
  expect(result).toMatchObject({ exitCode: 0 })
  const published = JSON.parse(result.stdout).result
  expect(JSON.parse(results.take(published.id, { userId: 'synthetic-user', credential: store.findCredential('technitium-axi')!,
    operation: 'OP-080' }).toString('utf8'))).toEqual({ empty: '', baseline: '' })
  expect(db.prepare("SELECT outcome, action FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'completed', action: 'write' })
  const leaking = { ...execution, async prepare(...input: Parameters<typeof execution.prepare>) {
    return { ...await execution.prepare(...input), args: ['-e', 'console.log(process.env.TECHNITIUM_INPUT_EMPTY)'] }
  } }
  const nonempty = [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({
    parameters: { proxyPassword: { env: 'TECHNITIUM_INPUT_EMPTY' } }, secrets: { TECHNITIUM_INPUT_EMPTY: 'CANARY-private-operation' },
  })).toString('base64') }]
  await expect(runTool(db, audit, runner, token, { args: ['settings', 'set', '--input-file', 'input.json'], files: nonempty },
    leaking, identities, { ...context, requestId: 'nonempty' })).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
})

const nativeReceipt = {
  status: 'ok', operation: 'OP-132', auditId: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', credential: 'consumed',
  cluster: {
    scope: 'selected node', completion: 'selected-node state only',
    effects: 'Promote selected secondary and remove old primary membership; force skips old primary synchronization and deletion',
    uncertainty: 'Remote nodes may retain cluster configuration; verify them with explicit trusted profiles',
  },
}

test.each([
  { failure: 'result open', code: 'UNKNOWN_OUTCOME', fileFailure: 'open' as const, cause: { cause: { code: 'EIO' } }, format: 'json' },
  { failure: 'result read', code: 'UNKNOWN_OUTCOME', fileFailure: 'readFile' as const, cause: { cause: { code: 'EIO' } }, format: 'toon' },
  { failure: 'result size', code: 'UNKNOWN_OUTCOME', size: 5 * 1024 * 1024, cause: { code: 'OUTPUT_LIMIT' }, format: 'json' },
  { failure: 'call cleanup', code: 'UNKNOWN_OUTCOME', cleanup: 'call', cause: { cause: { errors: [{ code: 'EROFS' }] } }, format: 'toon' },
  { failure: 'profile temporary cleanup', code: 'UNKNOWN_OUTCOME', cleanup: 'profile-tmp', cause: { cause: { errors: [{ code: 'EROFS' }] } }, format: 'json' },
  { failure: 'read and cleanup', code: 'UNKNOWN_OUTCOME', fileFailure: 'readFile' as const, cleanup: 'call', cause: { cause: { code: 'EIO', cleanupFailure: { errors: [{ code: 'EROFS' }] } } }, format: 'json' },
  { failure: 'terminal audit', code: 'AUDIT_UNAVAILABLE', terminalAudit: true, audit: [], published: [{ outcome: 'success' }],
    cause: { code: 'AUDIT_UNAVAILABLE', cause: { code: 'SQLITE_CONSTRAINT_TRIGGER' } }, format: 'toon' },
  { failure: 'read and terminal audit', code: 'UNKNOWN_OUTCOME', fileFailure: 'readFile' as const, terminalAudit: true, audit: [], secondaryAuditCode: 'AUDIT_UNAVAILABLE',
    cause: { cause: { code: 'EIO' } }, format: 'json' },
  { failure: 'token revocation', code: 'TOKEN_INVALID', revoke: () => { db.exec('UPDATE tokens SET revoked_at = 1') }, cause: { code: 'TOKEN_INVALID' }, format: 'json' },
  { failure: 'token expiry', code: 'TOKEN_EXPIRED', revoke: () => { vi.useFakeTimers({ toFake: ['Date'] }); vi.setSystemTime(Date.now() + tokenDefaults.accessMs) }, cause: { code: 'TOKEN_EXPIRED' }, format: 'toon' },
  { failure: 'tool revocation', code: 'TOOL_DISABLED', revoke: () => { db.exec("UPDATE tools SET enabled = 0 WHERE name = 'technitium-axi'") }, cause: { code: 'TOOL_DISABLED' }, format: 'json' },
  { failure: 'role revocation', code: 'TOOL_NOT_GRANTED', revoke: () => { db.exec("DELETE FROM role_tools WHERE tool = 'technitium-axi'") }, cause: { code: 'TOOL_NOT_GRANTED' }, format: 'json' },
  { failure: 'user revocation', code: 'USER_DISABLED', revoke: () => { db.exec("UPDATE users SET disabled = 1 WHERE id = 'synthetic-user'") }, cause: { code: 'USER_DISABLED' }, format: 'toon' },
  { failure: 'credential rotation', code: 'NOT_FOUND', revoke: () => { db.exec("UPDATE credentials SET revision = revision + 1 WHERE tool = 'technitium-axi'") }, cause: { code: 'NOT_FOUND' }, format: 'toon' },
  { failure: 'credential removal', code: 'CREDENTIAL_INVALID', revoke: () => { db.exec("DELETE FROM credentials WHERE tool = 'technitium-axi'") }, cause: { code: 'CREDENTIAL_INVALID' }, format: 'json' },
  { failure: 'reservation invalidation', code: 'NOT_FOUND', revoke: (results: ProtectedResults) => { results.clear() }, cause: { code: 'NOT_FOUND' }, format: 'json' },
])(
  'Technitium retains one safe completed outcome after $failure ($format, R4/R5/R6)', async point => {
    db.exec("UPDATE tools SET enabled = 1 WHERE name = 'technitium-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'technitium-axi')")
    const credential = { origin: 'https://synthetic.invalid', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' }
    const store = createCredentialStore(db, provider)
    const reference = store.replaceCredential('technitium-axi', credential, 0, 'synthetic-user', Date.now())
    const grants = { allowWrites: true, operations: ['OP-132'] }
    db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify({ writes: grants, hostWrites: grants }), 'technitium-axi')
    const technitium = createTechnitiumAdapter({ getCredential: async () => credential,
      getSettings: () => ({ writes: grants, hostWrites: grants }) }, join(directory, 'technitium-writes'))
    const mutation = join(directory, 'synthetic-mutation')
    const workflows = join(directory, 'requests')
    const document = { ...nativeReceipt, result: { path: '/private/CANARY-private-path', bytes: 20, sha256: 'a'.repeat(64) },
      response: { token: 'CANARY-private-response' }, cluster: { ...nativeReceipt.cluster,
        affectedNodes: [{ id: 1, name: 'CANARY-private-node', type: 'Secondary' }] } }
    const stdout = (point.format === 'json' ? JSON.stringify(document) : encode(document)) + '\n'
    const execution = { ...technitium, async prepare(...input: Parameters<typeof technitium.prepare>) {
      const prepared = await technitium.prepare(...input)
      const script = [
        "const fs=require('node:fs');",
        'fs.writeFileSync(' + JSON.stringify(mutation) + ", 'applied');",
        'fs.writeFileSync(process.argv[2], Buffer.alloc(' + String(point.size ?? 20) + "), {mode:0o600});",
        "fs.writeFileSync(process.env.KUBERNETES_AXI_CONFIG+'.tmp', 'private', {mode:0o600});",
        'process.stdout.write(' + JSON.stringify(stdout) + ');',
      ].join('\n')
      return { ...prepared, executable: process.execPath, args: ['-e', script, '--'], fileArguments: [],
        kubernetesWorkflowRoot: workflows, files: [...prepared.files, { name: 'kubernetes-axi/config.json', content: '{}' }] }
    } }
    const results = new ProtectedResults()
    if (point.terminalAudit) db.exec("CREATE TRIGGER fail_terminal BEFORE INSERT ON audit WHEN NEW.event = 'run-terminal' BEGIN SELECT RAISE(ABORT, 'synthetic full storage'); END")
    const storageError = Object.assign(new Error('synthetic result failure'), { code: 'EIO' })
    const cleanupError = Object.assign(new Error('synthetic cleanup failure'), { code: 'EROFS' })
    vi.spyOn(filesystem, 'open').mockImplementation(async (...input) => {
      const resultFile = String(input[0]).endsWith('/technitium-result.bin')
      if (resultFile && point.fileFailure === 'open') throw storageError
      const handle = await actualFilesystem.open(...input)
      if (resultFile) {
        point.revoke?.(results)
        if (point.fileFailure && point.fileFailure !== 'open') {
          vi.spyOn(handle, point.fileFailure).mockImplementation(async () => {
            throw storageError
          })
        }
      }
      return handle
    })
    vi.spyOn(filesystem, 'rm').mockImplementation(async (...input) => {
      const path = String(input[0])
      if (point.cleanup === 'call' && path.includes('/calls/artium-call-')
        || point.cleanup === 'profile' && path.startsWith(workflows) && path.endsWith('.json')
        || point.cleanup === 'profile-tmp' && path.startsWith(workflows) && path.endsWith('.json.tmp')) throw cleanupError
      return actualFilesystem.rm(...input)
    })
    const args = ['admin', 'cluster', 'secondary', 'promote', '--input-file', 'input.json', '--execute',
      '--confirm', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.' + 'a'.repeat(64)]
    const files = [{ name: 'input.json', contentBase64: Buffer.from('{"parameters":{}}').toString('base64') }]
    const failure = await runTool(db, audit, runner, token, { args, files }, execution, new SharedIdentityResolver(store, db),
      { ...context, protectedResults: results }).catch(error => error)
    expect(failure).toMatchObject({ code: point.code, processStarted: true, recovery: {
      receipt: nativeReceipt, exitCode: 0, outputBytes: { stdout: Buffer.byteLength(stdout), stderr: 0 },
    }, next: expect.stringContaining(nativeReceipt.auditId) })
    expect(failure.cause).toMatchObject(point.cause)
    expect(failure.auditFailure?.code).toBe(point.secondaryAuditCode)
    const response = errorResponse(failure, context.requestId)
    expect(response.error.recovery).toBe(failure.recovery)
    expect(errorResponseSchema.parse(JSON.parse(JSON.stringify(response))).error.recovery).toEqual(failure.recovery)
    expect(readFileSync(mutation, 'utf8')).toBe('applied')
    const records = db.prepare("SELECT outcome, action, native_audit_id, native_journal_result, exit_code FROM audit WHERE event = 'run-terminal'").all() as {
      outcome: string, action: string, native_audit_id: string, native_journal_result: string, exit_code: number,
    }[]
    expect(records.map(record => ({ ...record, native_journal_result: JSON.parse(record.native_journal_result) })))
      .toEqual(point.audit ?? [{ outcome: 'UNKNOWN_OUTCOME', action: 'unknown', native_audit_id: nativeReceipt.auditId,
        native_journal_result: failure.recovery, exit_code: 0 }])
    expect(db.prepare("SELECT outcome FROM audit WHERE event = 'protected-result'").all()).toEqual(point.published ?? [])
    expect(JSON.stringify(response) + lines.join('')).not.toContain('CANARY-private')
    const scope = { userId: 'synthetic-user', credential: reference, operation: 'OP-132' }
    results.reserve(scope)
    results.reserve(scope)
    results.reserve(scope)
    results.reserve(scope)
    expect(() => results.reserve(scope)).toThrow(expect.objectContaining({ code: 'TOO_MANY_CALLS' }))
    results.clear()
  },
)

test.each([
  { interruption: 'TIMEOUT', cleanup: 'call', interrupt: async (_controller: AbortController) => { await vi.advanceTimersByTimeAsync(1000) } },
  { interruption: 'TIMEOUT', cleanup: 'profile', interrupt: async (_controller: AbortController) => { await vi.advanceTimersByTimeAsync(1000) } },
  { interruption: 'CANCELLED', cleanup: 'profile-tmp', interrupt: async (controller: AbortController) => { controller.abort() } },
])(
  '$interruption stays primary when $cleanup cleanup fails (R6/R8)', async point => {
    const store = createCredentialStore(db, provider)
    db.exec("DELETE FROM credentials WHERE tool = 'falcon-axi'")
    store.replaceCredential('falcon-axi', {}, 0, 'synthetic-user', Date.now())
    const workflows = join(directory, 'requests')
    const execution = { ...adapter, async prepare(...input: Parameters<typeof adapter.prepare>) {
      const prepared = await adapter.prepare(...input)
      return { ...prepared, executable: process.execPath,
        args: ['-e', "require('node:fs').writeFileSync(process.env.KUBERNETES_AXI_CONFIG+'.tmp', 'private'); console.log('ready'); setInterval(() => {}, 1000)"],
        environment: { ...prepared.environment, VECTRA_AXI_WRITE_LOG: join(directory, 'writes.log') },
        effect: 'write' as const, write: { operation: 'synthetic-write', target: 'synthetic-target', checkArgs: ['print', 'synthetic-state'] },
        limits: { timeoutMs: 1000 }, kubernetesWorkflowRoot: workflows,
        files: [...prepared.files, { name: 'kubernetes-axi/config.json', content: '{}' }] }
    } }
    let started!: () => void
    const ready = new Promise<void>(resolve => { started = resolve })
    vi.spyOn(childProcess, 'spawn').mockImplementation((executable, args, options) => {
      const child = actualChildProcess.spawn(executable, args ?? [], options)
      child.stdout?.once('data', started)
      return child
    })
    const cleanupError = Object.assign(new Error('synthetic cleanup failure'), { code: 'EROFS' })
    vi.spyOn(filesystem, 'rm').mockImplementation(async (...input) => {
      const path = String(input[0])
      if (point.cleanup === 'call' && path.includes('/calls/artium-call-')
        || point.cleanup === 'profile' && path.startsWith(workflows) && path.endsWith('.json')
        || point.cleanup === 'profile-tmp' && path.startsWith(workflows) && path.endsWith('.json.tmp')) throw cleanupError
      return actualFilesystem.rm(...input)
    })
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const controller = new AbortController()
    const pending = runTool(db, audit, runner, token, { args: ['print'] }, execution, new SharedIdentityResolver(store, db),
      { ...context, signal: controller.signal }).catch(error => error)
    await ready
    await point.interrupt(controller)
    const failure = await pending
    expect(failure).toMatchObject({ code: 'UNKNOWN_OUTCOME', processStarted: true,
      next: expect.stringContaining('artium-axi falcon-axi print synthetic-state'),
      cause: { code: point.interruption, processStarted: true, cleanupFailure: { errors: [cleanupError] } } })
    expect(db.prepare("SELECT outcome, action FROM audit WHERE event = 'run-terminal'").get())
      .toEqual({ outcome: 'UNKNOWN_OUTCOME', action: 'unknown' })
  },
)

test('a classified write ending on a signal records an unknown outcome', async () => {
  const execution = { ...adapter, async prepare(...input: Parameters<typeof adapter.prepare>) {
    const prepared = await adapter.prepare(...input)
    return { ...prepared, args: [...fakeTool.args, 'native-journal', 'signal'],
      environment: { ...prepared.environment, VECTRA_AXI_WRITE_LOG: join(directory, 'writes.log') },
      write: { operation: 'synthetic-write', target: 'synthetic-target',
      checkArgs: ['print', 'synthetic-state'] } }
  } }
  await expect(runTool(db, audit, runner, token, { args: ['signal'] }, execution, resolver, context))
    .rejects.toMatchObject({ code: 'UNKNOWN_OUTCOME', message: 'Unknown outcome for synthetic-write synthetic-target.',
      next: expect.stringContaining('artium-axi falcon-axi print synthetic-state') })
  expect(db.prepare("SELECT outcome, action FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'UNKNOWN_OUTCOME', action: 'write' })
})

function runWithFakeChild(tool: Adapter<unknown>, args: string[], childArgs: string[]) {
  db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool.name)
  db.prepare('INSERT OR IGNORE INTO role_tools (role_id, tool) VALUES (?, ?)').run('synthetic-role', tool.name)
  allowRawApi(db, tool.name, 'read-writes', [])
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-raw-credential', tool: tool.name }, name: 'raw', value: {} },
  ]).seed(db), db)
  const prepare = tool.prepare.bind(tool)
  tool.prepare = async (...input) => ({ ...await prepare(...input), executable: fakeTool.executable, args: [...fakeTool.args, ...childArgs] })
  return runTool(db, audit, runner, token, { args }, tool, identities, context)
}

test('an open passthrough write ending on a signal reports an unknown outcome without replay guidance', async () => {
  const falcon = createFalconAdapter({ getCredential }, join(directory, 'writes.log'))
  await expect(runWithFakeChild(falcon, ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1'], ['signal']))
    .rejects.toMatchObject({ code: 'UNKNOWN_OUTCOME', message: 'Unknown outcome for falcon-axi raw write.',
      next: expect.stringContaining('Check current remote state with a read before sending it again') })
  expect(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'UNKNOWN_OUTCOME' })
})

test.each([
  ['gitea-axi', 'WRITE_OUTCOME_UNKNOWN', 'write', 'UNKNOWN_OUTCOME'],
  ['az-axi', 'UNKNOWN_OUTCOME', 'write', 'UNKNOWN_OUTCOME'],
  ['vectra-axi', 'OUTCOME_UNKNOWN', 'write', 'UNKNOWN_OUTCOME'],
  ['hybrid-axi', 'TIMEOUT', 'write', 'UNKNOWN_OUTCOME'],
  ['hybrid-axi', 'NETWORK_ERROR', 'write', 'UNKNOWN_OUTCOME'],
  ['hybrid-axi', 'NETWORK_ERROR', 'read', 'completed'],
  ['ado-axi', 'NETWORK_ERROR', 'write', 'UNKNOWN_OUTCOME'],
  ['ado-axi', 'NETWORK_ERROR', 'read', 'completed'],
  ['az-axi', 'NETWORK_ERROR', 'write', 'completed'],
] as const)('%s preserves native %s and records %s as %s', async (tool, code, effect, outcome) => {
  const writeLog = join(directory, 'writes.log')
  const read = effect === 'read'
  const origin = 'https://service.example'
  const fixtures = {
    'gitea-axi': () => ({
      adapter: createGiteaAdapter({ getCredential: async () => ({ origin, tokenOrigin: origin, token: 'CANARY-gitea-token' }) }, writeLog),
      args: ['api', 'PATCH', 'repos/synthetic/project/issues/42', '--raw-field', 'title=Synthetic'],
    }),
    'az-axi': () => ({
      adapter: createAzAdapter({ getCredential: async () => ({ auth: 'secret', tenantId: azureTestTenant,
        clientId: '22222222-2222-4222-8222-222222222222', clientSecret: 'CANARY-azure-secret' }) },
      writeLog, new AzureTokenCache(new FakeTokenTransport())),
      args: ['api', 'PATCH', '/subscriptions/synthetic/resourceGroups/synthetic', '--body', '{}'],
    }),
    'vectra-axi': () => ({
      adapter: createVectraAdapter({ getCredential: async () => ({ origin, kind: 'qux', apiVersion: '2.5', auth: 'token', token: 'CANARY-vectra-token' }) }, writeLog),
      args: ['api', 'patch', 'tagging/detection/42', '--body', '{"tags":["synthetic"]}'],
    }),
    'hybrid-axi': () => ({
      adapter: createHybridAdapter({ getCredential: async () => ({ apiKey: 'CANARY-hybrid-key' }) }, writeLog),
      args: read ? ['api', 'get', 'report'] : ['api', 'delete', 'hunting/yara-rules/synthetic-rule', '--labs'],
    }),
    'ado-axi': () => ({
      adapter: createAdoAdapter({ getCredential: async () => ({ org: 'synthetic-org', auth: 'pat', token: 'CANARY-ado-pat' }) }),
      args: read ? ['api', 'GET', '_apis/projects'] : ['api', 'PATCH', '_apis/wit/workitems/42', '--body', '{}'],
    }),
  }
  const scenario = fixtures[tool]()
  const result = await runWithFakeChild(scenario.adapter, scenario.args, ['tool-failure', code])
  expect(result).toMatchObject({ exitCode: 1, stderr: expect.stringContaining(`code: ${code}`) })
  expect(db.prepare("SELECT outcome, error_code, exit_code FROM audit WHERE event = 'run-terminal'").get())
    .toEqual({ outcome, error_code: code, exit_code: 1 })
})

describe('AWX native write failure recovery (R1)', () => {
  function execution(code: string) {
    db.exec(`UPDATE tools SET enabled = 1, raw_api_mode = 'read-writes', raw_api_routes = '{"get":[],"write":["POST **","PUT **","PATCH **","DELETE **"]}' WHERE name = 'awx-axi';
      INSERT INTO role_tools (role_id, tool, raw_api) VALUES ('synthetic-role', 'awx-axi', 1)`)
    const awx = createAwxAdapter({ getCredential: async () => ({ origin: 'https://controller.example',
      token: 'CANARY-awx-token', allowWrites: true, allowDeletes: true, allowSecurityAdministration: true, allowConfigurationWrites: true }) })
    const prepare = awx.prepare.bind(awx)
    awx.prepare = async (...input) => ({ ...await prepare(...input), executable: fakeTool.executable,
      args: [...fakeTool.args, ...(input[0].includes('--dry-run') ? ['print', 'synthetic preview'] : ['tool-failure', code])] })
    const identities = new SharedIdentityResolver(new FakeCredentialStore([
      { reference: { id: 'synthetic-awx', tool: 'awx-axi', revision: 1 }, value: {} },
    ]).seed(db), db)
    return (args: string[]) => runTool(db, audit, runner, token, { args }, awx, identities,
      { ...context, requestId: args.includes('--dry-run') ? 'synthetic-preview' : context.requestId, protectedResults: new ProtectedResults() })
  }

  test.each(awxInventory.commands.filter(route => ['job launch', 'workflow copy', 'inventory host-create', 'credential create'].includes(route.command)))(
    '$command returns read-back guidance after a lost response', async route => {
      const run = execution('CONTROLLER_UNREACHABLE')
      const args = [...route.command.split(' '), ...route.positionals.names.slice(0, route.positionals.required).map(() => '42'), '--confirm']
      expect(await run([...args.slice(0, -1), '--dry-run'])).toMatchObject({ exitCode: 0 })
      await expect(run(args)).rejects.toMatchObject({ code: 'UNKNOWN_OUTCOME',
        next: expect.stringContaining('Check current state before trying again: artium-axi awx-axi ') })
      expect(db.prepare("SELECT outcome, action, error_code FROM audit WHERE event = 'run-terminal' ORDER BY id DESC").get())
        .toEqual({ outcome: 'UNKNOWN_OUTCOME', action: 'unknown', error_code: 'CONTROLLER_UNREACHABLE' })
      expect(readdirSync(join(directory, 'calls'))).toEqual([])
    })

  test.each([
    { method: 'post', code: 'CONTROLLER_UNREACHABLE' },
    { method: 'put', code: 'SERVER_BUSY' },
    { method: 'patch', code: 'CONTROLLER_UNREACHABLE' },
    { method: 'delete', code: 'SERVER_BUSY' },
  ])('api $method preserves $code in the audit and advises read-back', async ({ method, code }) => {
    await expect(execution(code)(['api', method, 'jobs/42/'])).rejects.toMatchObject({
      code: 'UNKNOWN_OUTCOME', next: expect.stringContaining('Inspect the resource targeted or created by the request before retrying'),
    })
    expect(db.prepare("SELECT outcome, error_code, exit_code FROM audit WHERE event = 'run-terminal'").get())
      .toEqual({ outcome: 'UNKNOWN_OUTCOME', error_code: code, exit_code: 1 })
  })

  test('a gateway timeout on workflow copy warns against replay', async () => {
    await expect(execution('SERVER_BUSY')(['workflow', 'copy', '42', '--confirm'])).rejects.toMatchObject({
      code: 'UNKNOWN_OUTCOME', next: expect.stringContaining('artium-axi awx-axi workflow list --limit 100'),
    })
  })

  test.each(['FORBIDDEN', 'VALIDATION_ERROR'])('%s remains a definite refusal', async code => {
    const result = await execution(code)(['workflow', 'copy', '42', '--confirm'])
    expect(result).toMatchObject({ exitCode: 1, stderr: expect.stringContaining(`code: ${code}`) })
    expect(db.prepare("SELECT outcome, error_code FROM audit WHERE event = 'run-terminal'").get())
      .toEqual({ outcome: 'completed', error_code: code })
  })

  test('an unreachable controller on a read remains an ordinary failure', async () => {
    const result = await execution('CONTROLLER_UNREACHABLE')(['workflow', 'list'])
    expect(result).toMatchObject({ exitCode: 1, stderr: expect.stringContaining('code: CONTROLLER_UNREACHABLE') })
  })
})

test('read-only GitHub instance permits an unconfirmed preview', async () => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'gh-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'gh-axi')")
  const github = createGhAdapter({ getCredential: async () => ({ origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }),
    getSettings: () => ({ writes: { allowWrites: true, operations: ['issue comment'] } }) })
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-github', tool: 'gh-axi', revision: 1 }, value: {}, readOnly: true },
  ]).seed(db), db)
  const result = await runTool(db, audit, runner, token, { args: ['issue', 'comment', '42', '-R', 'canary/repo', '--body=synthetic'] }, github, identities, context)
  expect(decode(result.stdout)).toMatchObject({ preview: { operation: 'issue comment' } })
})

test.each(['TIMEOUT', 'SECRET_IN_OUTPUT', 'UNKNOWN_OUTCOME'] as const)('GitHub preview sends nothing and interrupted %s execution returns read-back guidance', async code => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'gh-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'gh-axi')")
  grantWrites('gh-axi', ['issue comment'])
  const github = createGhAdapter({ getCredential: async () => ({ origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }),
    getSettings: () => ({ writes: { allowWrites: true, operations: ['issue comment'] } }) })
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-github', tool: 'gh-axi', revision: 1 }, value: {} },
  ]).seed(db), db)
  const run = vi.spyOn(runner, 'run').mockRejectedValue(Object.assign(new RunnerError(code, 'CANARY-private-error'),
    { processStarted: true, durationMs: 17.25, outputBytes: { stdout: 12, stderr: 34 }, truncated: { stdout: true, stderr: false } }))
  const args = ['issue', 'comment', '42', '-R', 'canary/repo', '--body=CANARY-private-comment']
  const preview = await runTool(db, audit, runner, token, { args }, github, identities, context)
  const document = decode(preview.stdout) as { preview: { confirm: string } }
  expect(run).not.toHaveBeenCalled()
  expect(db.prepare("SELECT action FROM audit WHERE event = 'run-terminal'").get()).toEqual({ action: 'read' })
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  await expect(runTool(db, audit, runner, token, { args: [...args, '--confirm', document.preview.confirm] }, github, identities,
    { ...context, requestId: 'synthetic-execute' })).rejects.toMatchObject({ code: 'UNKNOWN_OUTCOME',
    next: expect.stringContaining('artium-axi gh-axi issue view 42 --comments -R canary/repo') })
  expect(run).toHaveBeenCalledOnce()
  expect(stderr.mock.calls.map(call => JSON.parse(String(call[0])))).toEqual([
    expect.objectContaining({ event: 'run', requestId: 'synthetic-execute', tool: 'gh-axi',
      outcome: 'UNKNOWN_OUTCOME', exitCode: null, durationMs: 17.25, stdoutBytes: 12, stderrBytes: 34, truncated: true }),
  ])
  expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY')
  expect(db.prepare("SELECT action, outcome FROM audit WHERE event = 'run-terminal' AND request_id = 'synthetic-execute'").get())
    .toEqual({ action: 'unknown', outcome: 'UNKNOWN_OUTCOME' })
  expect(lines.join('')).not.toMatch(/CANARY-github-token|CANARY-private-comment/)
  expect(lines.join('')).not.toContain(document.preview.confirm)
})

test.each([
  { interruption: 'secret detection', script: 'process.stdout.write(process.env.GH_TOKEN)' },
  { interruption: 'output flooding', script: "process.stderr.write('x'.repeat(64 * 1024 * 1024))" },
])('a real GitHub write stopped by $interruption suppresses output and returns recovery guidance', async ({ script }) => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'gh-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'gh-axi')")
  grantWrites('gh-axi', ['issue comment'])
  const github = createGhAdapter({ getCredential: async () => ({ origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }),
    getSettings: () => ({ writes: { allowWrites: true, operations: ['issue comment'] } }) })
  const prepare = github.prepare.bind(github)
  vi.spyOn(github, 'prepare').mockImplementation(async (...input) => {
    const call = await prepare(...input)
    return { ...call, executable: process.execPath, args: ['-e', script] }
  })
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-github', tool: 'gh-axi', revision: 1 }, value: {} },
  ]).seed(db), db)
  const run = vi.spyOn(runner, 'run')
  const args = ['issue', 'comment', '42', '-R', 'canary/repo', '--body=CANARY-private-comment']
  const preview = await runTool(db, audit, runner, token, { args }, github, identities, context)
  const document = decode(preview.stdout) as { preview: { confirm: string } }
  expect(run).not.toHaveBeenCalled()
  const failure = await runTool(db, audit, runner, token, { args: [...args, '--confirm', document.preview.confirm] }, github, identities,
    { ...context, requestId: 'synthetic-execute' }).catch(error => error)
  expect(failure).toMatchObject({ code: 'UNKNOWN_OUTCOME',
    next: expect.stringContaining('artium-axi gh-axi issue view 42 --comments -R canary/repo') })
  expect(failure).not.toHaveProperty('stdout')
  expect(failure).not.toHaveProperty('stderr')
  expect(JSON.stringify(failure)).not.toMatch(/CANARY-github-token|CANARY-private-comment|xxxxxxxx/)
  expect(run).toHaveBeenCalledOnce()
  expect(db.prepare("SELECT action, outcome FROM audit WHERE event = 'run-terminal' AND request_id = 'synthetic-execute'").get())
    .toEqual({ action: 'unknown', outcome: 'UNKNOWN_OUTCOME' })
  expect(lines.join('')).not.toMatch(/CANARY-github-token|CANARY-private-comment|xxxxxxxx/)
})

test.each([
  { operation: 'issue comment', scenario: 'mutation-response-lost', auth: 'token',
    args: ['issue', 'comment', '42', '-R', 'canary/repo', '--body=CANARY-private-comment'],
    calls: [['issue', 'comment', '42', '--repo=canary/repo', '--body=CANARY-private-comment']],
    recovery: 'artium-axi gh-axi issue view 42 --comments -R canary/repo' },
  { operation: 'pr revert', scenario: 'mutation-response-lost', auth: 'token',
    args: ['pr', 'revert', '42', '-R', 'canary/repo'],
    calls: [['pr', 'revert', '42', '--repo=canary/repo']],
    recovery: 'artium-axi gh-axi pr list --state all --limit 100 -R canary/repo' },
  { operation: 'issue create', scenario: 'followup-read-failed', auth: 'token',
    args: ['issue', 'create', '-R', 'canary/repo', '--title=synthetic', '--body=CANARY-private-comment'],
    calls: [['issue', 'create', '--title', 'synthetic', '--body', 'CANARY-private-comment', '--repo', 'canary/repo'],
      ['issue', 'view', '1', '--json', 'number,title,state,url,id', '--repo', 'canary/repo']],
    recovery: 'artium-axi gh-axi issue list --limit 100 --state all -R canary/repo' },
  { operation: 'issue create', scenario: 'followup-read-failed', auth: 'device',
    args: ['issue', 'create', '-R', 'canary/repo', '--title=synthetic', '--body=CANARY-private-comment'],
    calls: [['issue', 'create', '--title', 'synthetic', '--body', 'CANARY-private-comment', '--repo', 'canary/repo'],
      ['issue', 'view', '1', '--json', 'number,title,state,url,id', '--repo', 'canary/repo']],
    recovery: 'artium-axi gh-axi issue list --limit 100 --state all -R canary/repo' },
])('a nonzero $operation result after $scenario with $auth auth returns recovery without retry', async ({ operation, scenario, auth, args, calls, recovery }) => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'gh-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'gh-axi')")
  grantWrites('gh-axi', [operation])
  const fake = join(directory, 'gh.ts')
  const log = join(directory, 'gh-calls.jsonl')
  writeFileSync(fake, readFileSync('test/fixtures/fake-gh.ts', 'utf8').replace('#!/usr/bin/env node', `#!${process.execPath}`))
  chmodSync(fake, 0o755)
  const github = createGhAdapter({ getCredential: async () => auth === 'device'
    ? { origin: 'https://github.com', auth: 'device', accessToken: 'CANARY-github-token', login: 'synthetic' }
    : { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' },
  getSettings: () => ({ writes: { allowWrites: true, operations: [operation] } }) })
  const prepare = github.prepare.bind(github)
  vi.spyOn(github, 'prepare').mockImplementation(async (...input) => {
    const call = await prepare(...input)
    return { ...call, executable: process.execPath,
      args: [call.invocation?.nativeGh ? fake : resolve('tools/node_modules/gh-axi/dist/bin/gh-axi.js'), ...call.args],
      environment: { ...call.environment, GH_BIN: fake, ARTIUM_TEST_GH_WRITES: '1', ARTIUM_TEST_GH_LOG: log, ARTIUM_TEST_GH_FAILURE: scenario } }
  })
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-github', tool: 'gh-axi', revision: 1 }, value: {} },
  ]).seed(db), db)
  const run = vi.spyOn(runner, 'run')
  const preview = await runTool(db, audit, runner, token, { args }, github, identities, context)
  const document = decode(preview.stdout) as { preview: { confirm: string } }
  expect(run).not.toHaveBeenCalled()
  const failure = await runTool(db, audit, runner, token, { args: [...args, '--confirm', document.preview.confirm] }, github, identities,
    { ...context, requestId: 'synthetic-execute' }).catch(error => error)
  expect(failure).toMatchObject({ code: 'UNKNOWN_OUTCOME', next: expect.stringContaining(recovery) })
  expect(run).toHaveBeenCalledOnce()
  expect(readFileSync(log, 'utf8').trim().split('\n').map(line => JSON.parse(line))).toEqual(calls)
  expect(JSON.stringify(failure)).not.toMatch(/CANARY-github-token|CANARY-private-comment|unexpected EOF|Bad credentials/)
  expect(db.prepare("SELECT action, outcome FROM audit WHERE event = 'run-terminal' AND request_id = 'synthetic-execute'").get())
    .toEqual({ action: 'unknown', outcome: 'UNKNOWN_OUTCOME' })
  expect(lines.join('')).not.toMatch(/CANARY-github-token|CANARY-private-comment/)
})

describe('native write journal missing evidence', () => {
  const withJournalEnv = (variable: string) => ({ ...adapter, async prepare(...input: Parameters<typeof adapter.prepare>) {
    const prepared = await adapter.prepare(...input)
    return { ...prepared, args: [...fakeTool.args, 'native-journal', ...input[0]],
      environment: { ...prepared.environment, [variable]: join(directory, 'writes.log') } }
  } })
  test.each([
    { variable: 'AZ_AXI_WRITE_LOG', activity: 'missing', flags: ['--execute'], exitCode: 0, action: 'read' },
    { variable: 'AZ_AXI_WRITE_LOG', activity: 'empty', flags: ['--execute'], exitCode: 0, action: 'read' },
    { variable: 'AZ_AXI_WRITE_LOG', activity: 'missing', flags: ['--execute=false'], exitCode: 0, action: 'read' },
    { variable: 'AZ_AXI_WRITE_LOG', activity: 'missing', flags: ['--execute', 'false'], exitCode: 0, action: 'read' },
    { variable: 'AZ_AXI_WRITE_LOG', activity: 'failed', flags: [], exitCode: 1, action: 'unknown' },
    { variable: 'AZ_AXI_WRITE_LOG', activity: 'read', flags: [], exitCode: 0, action: 'read' },
    { variable: 'MG_AXI_WRITE_LOG', activity: 'missing', flags: ['--execute'], exitCode: 0, action: 'read' },
    { variable: 'VECTRA_AXI_WRITE_LOG', activity: 'failed', flags: [], exitCode: 1, action: 'unknown' },
  ])('$variable $activity with $flags records $action', async ({ variable, activity, flags, exitCode, action }) => {
    await expect(runTool(db, audit, runner, token, { args: [activity, ...flags] }, withJournalEnv(variable), resolver, context))
      .resolves.toMatchObject({ exitCode })
    expect(db.prepare("SELECT action FROM audit WHERE event = 'run-terminal'").get()).toEqual({ action })
  })
  test('termination before journal append cannot establish a read', async () => {
    await expect(runTool(db, audit, runner, token, { args: ['signal-before-journal', '--execute'] }, withJournalEnv('AZ_AXI_WRITE_LOG'), resolver, context))
      .rejects.toMatchObject({ code: 'PROCESS_SIGNAL' })
    expect(db.prepare("SELECT action FROM audit WHERE event = 'run-terminal'").get()).toEqual({ action: 'unknown' })
  })
})

test('a classified write cancelled before execution retains cancellation', async () => {
  const execution = { ...adapter, async prepare(...input: Parameters<typeof adapter.prepare>) {
    return { ...await adapter.prepare(...input), write: { operation: 'synthetic-write', target: 'synthetic-target',
      checkArgs: ['print', 'synthetic-state'] } }
  } }
  const controller = new AbortController()
  controller.abort()
  await expect(runTool(db, audit, runner, token, { args: ['print'] }, execution, resolver, { ...context, signal: controller.signal }))
    .rejects.toMatchObject({ code: 'CANCELLED' })
})

test('a classified write cancelled after child start records an unknown outcome', async () => {
  const execution = { ...adapter, async prepare(...input: Parameters<typeof adapter.prepare>) {
    return { ...await adapter.prepare(...input), write: { operation: 'synthetic-write', target: 'synthetic-target',
      checkArgs: ['print', 'synthetic-state'] } }
  } }
  const controller = new AbortController()
  const actual = await vi.importActual<typeof childProcess>('node:child_process')
  vi.spyOn(childProcess, 'spawn').mockImplementation((...args: Parameters<typeof childProcess.spawn>) => {
    const child = actual.spawn(...args)
    child.once('spawn', () => controller.abort())
    return child
  })
  await expect(runTool(db, audit, runner, token, { args: ['sleep'] }, execution, resolver, { ...context, signal: controller.signal }))
    .rejects.toMatchObject({ code: 'UNKNOWN_OUTCOME' })
  expect(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'UNKNOWN_OUTCOME' })
})

test('read-only Vectra allows help but denies execution before preparation', async () => {
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'vectra-axi'; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'vectra-axi')")
  const credential = vi.fn(async () => ({ kind: 'qux' as const, apiVersion: '2.5' as const, auth: 'token' as const,
    token: 'CANARY-vectra-token', origin: 'https://synthetic.invalid' }))
  const vectra = createVectraAdapter({ getCredential: credential }, join(directory, 'vectra-writes.log'))
  const identities = new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-vectra', tool: 'vectra-axi', revision: 1 }, value: {}, readOnly: true },
  ]).seed(db), db)
  vi.spyOn(childProcess, 'spawn').mockImplementation((...spawnArgs: Parameters<typeof childProcess.spawn>) =>
    actualChildProcess.spawn(process.execPath, ['-e', 'console.log("synthetic help")'], spawnArgs[2]))
  const args = ['detection', 'triage', 'set', '--execute']
  await expect(runTool(db, audit, runner, token, { args }, vectra, identities, context)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(credential).not.toHaveBeenCalled()
  const result = await runTool(db, audit, runner, token, { args: [...args, '--help'] }, vectra, identities,
    { ...context, requestId: 'synthetic-help' })
  expect(result).toMatchObject({ exitCode: 0, stdout: 'synthetic help\n' })
  expect(db.prepare("SELECT event, outcome FROM audit WHERE tool = 'vectra-axi' ORDER BY id").all()).toEqual([
    { event: 'denial', outcome: 'FLAG_BLOCKED' }, { event: 'run-start', outcome: 'started' },
    { event: 'run-terminal', outcome: 'completed' },
  ])
})

test('credential preparation failure completes its start with a safe code', async () => {
  getCredential.mockRejectedValueOnce(new Error('CANARY-private-diagnostic'))
  await expect(runTool(db, audit, runner, token, { args: ['print'] }, adapter, resolver, context)).rejects.toThrow('CANARY-private-diagnostic')
  expect(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'INTERNAL_ERROR' })
  expect(lines.join('')).not.toContain('CANARY-private-diagnostic')
})

describe.each([
  { tool: 'falcon-axi', create: () => createRunnerTestAdapter({ getCredential }) },
  { tool: 'vectra-axi', create: () => createVectraAdapter({ getCredential: async () => ({
    kind: 'qux', apiVersion: '2.5', auth: 'token', token: 'CANARY-vectra-token', origin: 'https://synthetic.invalid',
  }) }, join(directory, 'vectra-writes.log')) },
] as const)('$tool authentication at child creation', ({ tool, create }) => {
  let executionAdapter: Adapter<unknown>
  let release: () => void
  let setup: Promise<void>
  let spawn: MockInstance<typeof childProcess.spawn>

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-01-01T00:00:00Z') })
    token = issueTestAccessToken(db, 'synthetic-user')
    db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool)
    db.prepare('INSERT OR IGNORE INTO role_tools (role_id, tool) VALUES (?, ?)').run('synthetic-role', tool)
    executionAdapter = create()
    const prepare = executionAdapter.prepare.bind(executionAdapter)
    vi.spyOn(executionAdapter, 'prepare').mockImplementation(async (...args) => {
      const call = await prepare(...args)
      return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, ...call.args],
        limits: { timeoutMs: 5000 } }
    })
    let ready!: () => void
    setup = new Promise<void>(resolve => { ready = resolve })
    const resume = new Promise<void>(resolve => { release = resolve })
    const mkdir = actualFilesystem.mkdir
    vi.spyOn(filesystem, 'mkdir').mockImplementation(async (...args) => {
      const result = await mkdir(...args)
      if (String(args[0]).endsWith('/runtime')) {
        ready()
        await resume
      }
      return result
    })
    spawn = vi.spyOn(childProcess, 'spawn').mockClear()
  })
  afterEach(() => { release() })

  const start = () => runTool(db, audit, runner, token, { args: ['exit', '0'] },
  executionAdapter, new SharedIdentityResolver(new FakeCredentialStore([
    { reference: { id: 'synthetic-credential', tool }, value: {} },
  ]).seed(db), db), context)

  test('a still-valid token executes after filesystem setup and cleans prepared files', async () => {
    const result = start()
    await setup
    release()
    await expect(result).resolves.toMatchObject({ exitCode: 0 })
    expect(spawn).toHaveBeenCalledOnce()
    expect(readdirSync(join(directory, 'calls'))).toEqual([])
  })

  test('expiry during filesystem setup prevents child creation and cleans prepared files', async () => {
    const result = start()
    const rejected = expect(result).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' })
    await setup
    const [call] = readdirSync(join(directory, 'calls'))
    expect(readdirSync(join(directory, 'calls', call))).toContain('runtime')
    vi.setSystemTime(Date.now() + tokenDefaults.accessMs)
    release()
    await rejected
    expect(spawn).not.toHaveBeenCalled()
    expect(readdirSync(join(directory, 'calls'))).toEqual([])
    expect(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'TOKEN_EXPIRED' })
  })

  test('password change during filesystem setup prevents child creation and cleans prepared files', async () => {
    db.exec('UPDATE users SET must_change = 1')
    const login = issueLoginTokens(db, 'synthetic-user')
    expect(login.status).toBe('password-change-required')
    const result = start()
    const rejected = expect(result).rejects.toMatchObject({ code: 'TOKEN_INVALID' })
    await setup
    await new LocalAuthProvider(db).changePassword('synthetic-user', undefined, 'CANARY-new-password', audit,
      { ...context, requestId: 'synthetic-password-change' }, Date.now(),
      (login as Extract<typeof login, { status: 'password-change-required' }>).passwordChangeToken)
    release()
    await rejected
    expect(spawn).not.toHaveBeenCalled()
    expect(readdirSync(join(directory, 'calls'))).toEqual([])
    expect(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal'").get()).toEqual({ outcome: 'TOKEN_INVALID' })
  })
})
