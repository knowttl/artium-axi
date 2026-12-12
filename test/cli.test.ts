import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { cpSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'
import { SessionStore } from '../src/cli/session.js'
import { ArtiumError, errorResponse } from '../src/shared/errors.js'
import { cliVersion } from '../src/shared/version.js'
import { createTestCertificates } from './fake-service/certificates.js'
import { copyClientInput } from './fixtures/client-inputs.js'
import { runInProcessCli } from './fixtures/in-process-cli.js'

const execute = promisify(execFile)
const directory = mkdtempSync(join(tmpdir(), 'artium-cli-'))
const certDir = join(directory, 'certs')
const bundle = join(directory, 'artium-axi.mjs')
let url: string
let caFile: string
let requests: { path: string, token?: string, body: unknown, version?: string }[] = []
let handler: (path: string, token: string | undefined, body: unknown) => { status: number, body: unknown }
const server = createServer()

beforeAll(async () => {
  copyClientInput('bundle', bundle)
  if (process.env.ARTIUM_TEST_PREBUILT_CERTS) cpSync(process.env.ARTIUM_TEST_PREBUILT_CERTS, certDir, { recursive: true })
  else { mkdtempSync(certDir); createTestCertificates(certDir, ['localhost']) }
  caFile = join(certDir, 'ca.crt')
  server.setSecureContext({ key: readFileSync(join(certDir, 'server.key')), cert: readFileSync(join(certDir, 'server.crt')) })
  server.on('request', async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += chunk
    const body = raw ? JSON.parse(raw) : undefined
    requests.push({ path: req.url!, token: req.headers.authorization, body, version: req.headers['x-artium-cli-version'] as string | undefined })
    const reply = handler(req.url!, req.headers.authorization, body)
    res.writeHead(reply.status, { 'content-type': 'application/json' }).end(JSON.stringify(reply.body))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  url = `https://localhost:${(server.address() as { port: number }).port}`
})

beforeEach(() => {
  requests = []
  handler = () => ({ status: 200, body: { ok: true } })
})

afterAll(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
  rmSync(directory, { recursive: true, force: true })
})

const cliEnv = (cfg: string, extra: Record<string, string | undefined> = {}) => ({
  PATH: process.env.PATH,
  HOME: directory,
  XDG_CONFIG_HOME: join(directory, cfg),
  ARTIUM_AXI_URL: url,
  ARTIUM_AXI_CA_FILE: caFile,
  ...extra,
})

test('real bundled artium-axi.mjs executable smoke test (--version and --help)', async () => {
  const ver = await execute(process.execPath, [bundle, '--version'], { env: cliEnv('smoke') })
  expect(ver.stdout.trim()).toContain(cliVersion)
  const help = await execute(process.execPath, [bundle, '--help'], { env: cliEnv('smoke') })
  expect(help.stdout).toContain('usage: artium-axi')
})

test('TLS verification rejects untrusted HTTPS server without CA file and succeeds with ARTIUM_AXI_CA_FILE', async () => {
  const cfg = 'tls-check'
  const store = new SessionStore(url, join(directory, cfg, 'artium-axi', 'session.json'))
  store.write({ status: 'authenticated', accessToken: 'CANARY-access', refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 600_000, familyExpiresAt: Date.now() + 3_600_000 })
  handler = () => ({ status: 200, body: { tools: [] } })

  const untrusted = await runInProcessCli(['tools'], { env: cliEnv(cfg, { ARTIUM_AXI_CA_FILE: undefined }) })
  expect(untrusted.code).not.toBe(0)

  const trusted = await runInProcessCli(['tools'], { env: cliEnv(cfg) })
  expect(trusted.code, trusted.stdout + trusted.stderr).toBe(0)
  expect(requests[0]?.version).toBe(cliVersion)
})

test('SessionStore writes private 0600 session files and logout clears stored tokens', async () => {
  const cfg = 'session-test'
  const sessionFile = join(directory, cfg, 'artium-axi', 'session.json')
  const store = new SessionStore(url, sessionFile)
  store.write({ status: 'authenticated', accessToken: 'CANARY-access', refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 600_000, familyExpiresAt: Date.now() + 3_600_000 })
  expect(statSync(sessionFile).mode & 0o777).toBe(0o600)

  handler = () => ({ status: 200, body: { ok: true } })
  const out = await runInProcessCli(['logout'], { env: cliEnv(cfg) })
  expect(out.code, out.stderr).toBe(0)
  expect(store.read()).toBeUndefined()
})

test('passthrough tool execution forwards args, propagates exit code, and surfaces structured server errors without leaking tokens', async () => {
  const cfg = 'passthrough'
  const store = new SessionStore(url, join(directory, cfg, 'artium-axi', 'session.json'))
  store.write({ status: 'authenticated', accessToken: 'CANARY-bearer-secret', refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 600_000, familyExpiresAt: Date.now() + 3_600_000 })

  handler = () => ({ status: 200, body: { source: 'falcon-axi', instance: 'default', stdout: 'device-1\n', stderr: '', exitCode: 0, durationMs: 5, outputBytes: { stdout: 9, stderr: 0 }, truncated: { stdout: false, stderr: false } } })
  const ok = await runInProcessCli(['falcon-axi', 'auth', 'status'], { env: cliEnv(cfg) })
  expect(ok.code, ok.stdout + ok.stderr).toBe(0)
  expect(ok.stdout).toContain('device-1')
  expect(requests.at(-1)).toMatchObject({ path: '/v1/tools/falcon-axi/run', token: 'Bearer CANARY-bearer-secret', body: { args: ['auth', 'status'] } })

  handler = () => ({ status: 200, body: { source: 'falcon-axi', instance: 'default', stdout: '', stderr: 'not found\n', exitCode: 3, durationMs: 5, outputBytes: { stdout: 0, stderr: 10 }, truncated: { stdout: false, stderr: false } } })
  const nonZero = await runInProcessCli(['falcon-axi', 'auth', 'status'], { env: cliEnv(cfg) })
  expect(nonZero.code).toBe(3)
  expect(nonZero.stderr).toContain('not found')

  handler = () => ({ status: 403, body: errorResponse(new ArtiumError('TOOL_DISABLED'), 'req-1') })
  const denied = await runInProcessCli(['falcon-axi', 'auth', 'status'], { env: cliEnv(cfg) })
  expect(denied.code).not.toBe(0)
  expect(denied.stdout + denied.stderr).toContain('TOOL_DISABLED')
  expect(denied.stdout + denied.stderr).not.toContain('CANARY-bearer-secret')
})
