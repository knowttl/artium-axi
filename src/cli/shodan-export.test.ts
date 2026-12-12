import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { runCli } from './commands.js'
import { Client } from './http.js'
import type { ManagedSession } from './managed-session.js'
import { SessionStore } from './session.js'
import { shodanExport } from './shodan.js'

const id = '00000000-0000-4000-8000-000000000001', confirm = id
const gzip = gzipSync('{"ip_str":"192.0.2.1"}\n{"ip_str":"192.0.2.2"}\n')
const digest = (b: Buffer) => createHash('sha256').update(b).digest('hex')
const preview = { confirm, instance: 'lab', command: 'download', operation: 'CLI-005', total: 2, queryCredits: 1,
  limit: 2, maxBytes: 4096, queryCreditBudget: 1, maxRequests: 1, retentionSeconds: 600, expiresAt: 2000000000000 }
type Scenario = 'complete' | 'partial' | 'digest' | 'header-digest' | 'completeness' | 'failed' | 'destination-created' | 'waiting'
let directory: string, saves: string, scenario: Scenario, requests: { path: string, body: unknown }[]
let server: ReturnType<typeof createServer>, url: string, releaseStatus: (() => void) | undefined, statusStarted: (() => void) | undefined

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'artium-export-')); saves = join(directory, 'saves')
  await mkdir(saves, { mode: 0o700 }); scenario = 'complete'; requests = []; releaseStatus = undefined; statusStarted = undefined
  server = createServer(async (req, res) => {
    let body = ''; for await (const c of req) body += c
    requests.push({ path: req.url!, body: body ? JSON.parse(body) : undefined })
    const complete = scenario !== 'partial'
    if (req.url!.endsWith('/retrieve')) {
      res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': gzip.length,
        'x-artium-export-sha256': scenario === 'header-digest' ? 'a'.repeat(64) : digest(gzip),
        'x-artium-export-complete': String(scenario === 'completeness' ? !complete : complete) })
      res.end(scenario === 'digest' ? Buffer.alloc(gzip.length, 7) : gzip)
    } else if (req.url!.includes(`/exports/${id}`)) {
      if (scenario === 'waiting') await new Promise<void>(r => { releaseStatus = r; statusStarted?.() })
      if (scenario === 'destination-created') await writeFile(join(saves, 'export.json.gz'), 'sentinel')
      res.end(JSON.stringify(scenario === 'failed' ? { id, instance: 'lab', state: 'failed', result: { error: 'INTERNAL_ERROR' } }
        : { id, instance: 'lab', state: complete ? 'completed' : 'partial', result: { count: 2, total: complete ? 2 : 5, complete, bytes: gzip.length, sha256: digest(gzip), requests: 1, retainedUntil: Date.now() + 60000 } }))
    } else if (req.url!.endsWith('/start')) res.end(JSON.stringify({ id, state: 'running' }))
    else if (req.url!.endsWith('/preview')) res.end(JSON.stringify(preview))
    else if (req.url === '/v1/me') res.end(JSON.stringify({ username: 'c', displayName: 'C', administrator: false, roles: ['reader'], accessExpiresAt: 2e12, sessionExpiresAt: 2e12 }))
    else { res.statusCode = 404; res.end() }
  })
  server.listen(0, '127.0.0.1'); await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  new SessionStore(url, join(directory, 'artium-axi/session.json')).write({ status: 'authenticated', accessToken: 'CANARY-token',
    refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 3600000, familyExpiresAt: Date.now() + 7200000 })
})
afterEach(async () => {
  releaseStatus?.(); server.closeAllConnections()
  await new Promise<void>((r, j) => server.close(e => e ? j(e) : r()))
  await rm(directory, { recursive: true, force: true })
})

async function run(args: string[]) {
  let stdout = '', stderr = ''
  const outSpy = vi.spyOn(process.stdout, 'write').mockImplementation((c: string | Uint8Array) => { stdout += String(c); return true })
  const errSpy = vi.spyOn(process.stderr, 'write').mockImplementation((c: string | Uint8Array) => { stderr += String(c); return true })
  const saved = { XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME, ARTIUM_AXI_URL: process.env.ARTIUM_AXI_URL, ARTIUM_AXI_TEST_HTTP: process.env.ARTIUM_AXI_TEST_HTTP }
  const prev = process.exitCode
  Object.assign(process.env, { XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }); process.exitCode = 0
  try { await runCli(args); return { code: Number(process.exitCode ?? 0), stdout, stderr } }
  finally {
    outSpy.mockRestore(); errSpy.mockRestore(); process.exitCode = prev
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
  }
}
const bounds = ['--limit', '2', '--max-bytes', '4096', '--query-credit-budget', '1', '--max-requests', '1']
const execFlags = ['--execute', '--confirm', confirm]

test('announces export id before waiting, saves verified complete/alert exports with mode 0600, and keeps .partial on incomplete', async () => {
  scenario = 'waiting'
  const waiting = new Promise<void>(r => { statusStarted = r })
  let stdout = '', onNotice!: () => void
  const notices: { text: string, stream: string }[] = [], noticed = new Promise<void>(r => { onNotice = r })
  const fakeManaged = { checkServer() {}, once: <T>(f: (t: string) => Promise<T>) => f('CANARY-token'), authenticated: (f: (t: string) => Promise<unknown>) => f('CANARY-token'),
    notice(text: string, stream = 'stdout') { notices.push({ text, stream }); onNotice() } } as unknown as ManagedSession
  const out1 = join(saves, 'w.json.gz')
  const done = shodanExport(['download', 'port:22', ...bounds, ...execFlags, '--output', out1, '--json'],
    () => new Client({ ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }, fakeManaged), (s, t) => { if (s === 'stdout') stdout += t }, undefined, fakeManaged)
  await Promise.all([noticed, waiting])
  expect(notices).toEqual([{ text: `export: ${id}\n`, stream: 'stderr' }])
  releaseStatus!(); await done
  expect(JSON.parse(stdout)).toMatchObject({ saved: out1, complete: true })
  expect((await stat(out1)).mode & 0o777).toBe(0o600)

  scenario = 'complete'
  const out2 = join(saves, 'alert.json.gz')
  await writeFile(out2 + '.partial', 'stale')
  expect((await run(['shodan-axi', 'alert', 'download', '--alert-id', 'AL-1', ...bounds, ...execFlags, '--output', out2, '--json'])).code).toBe(0)
  expect(await readFile(out2)).toEqual(gzip)
  expect(await readFile(out2 + '.partial', 'utf8')).toBe('stale')

  scenario = 'partial'
  const out3 = join(saves, 'p.json.gz')
  expect(await run(['shodan-axi', 'download', 'port:22', ...bounds, ...execFlags, '--output', out3, '--json'])).toMatchObject({ code: 1, stdout: expect.stringContaining(`"saved":${JSON.stringify(out3 + '.partial')}`) })
  expect(await readFile(out3 + '.partial')).toEqual(gzip)
})

test('refuses symlinks, raced destinations, digest/completeness mismatches, failed exports, unsafe paths, and invalid local args', async () => {
  const out = join(saves, 'export.json.gz')
  scenario = 'partial'; await symlink('elsewhere', out + '.partial')
  expect((await run(['shodan-axi', 'download', 'port:22', ...bounds, ...execFlags, '--output', out])).code).toBe(1)
  expect(requests.some(r => r.path.endsWith('/retrieve'))).toBe(false)
  await rm(out + '.partial')

  for (const sc of ['digest', 'header-digest', 'completeness', 'failed'] as const) {
    scenario = sc
    const r = await run(['shodan-axi', 'download', 'port:22', ...bounds, ...execFlags, '--output', out])
    expect(r).toMatchObject({ code: 1, stdout: expect.stringContaining(sc === 'failed' ? 'TOOL_FAILED' : 'INVALID_RESPONSE') })
    expect(await readdir(saves)).toEqual([])
  }

  scenario = 'destination-created'
  expect((await run(['shodan-axi', 'download', 'port:22', ...bounds, ...execFlags, '--output', out])).code).toBe(1)
  expect(await readFile(out, 'utf8')).toBe('sentinel')

  requests = []; scenario = 'complete'
  await mkdir(join(saves, 'shared'), { mode: 0o755 })
  for (const bad of [out, 'relative.json.gz', join(saves, 'shared/export.json.gz')]) {
    expect(await run(['shodan-axi', 'download', 'port:22', ...bounds, ...execFlags, '--output', bad])).toMatchObject({ code: 1, stdout: expect.stringContaining('ARTIFACT_SAVE_FAILED') })
  }
  for (const args of [['download', 'port:22', ...bounds], ['download', 'port:22', ...bounds, '--execute', '--output', '/x'], ['alert', 'download', 'port:22', ...bounds, '--output', '/x']]) {
    expect(await run(['shodan-axi', ...args])).toMatchObject({ code: 2, stdout: expect.stringContaining('INVALID_INPUT') })
  }
  expect(await run(['shodan-axi', 'download', '--help'])).toMatchObject({ code: 0, stdout: expect.stringContaining('usage: artium-axi shodan-axi download') })
  expect(requests).toEqual([])

  const prevOut = join(saves, 'prev.json.gz')
  expect(await run(['--instance', 'lab', 'shodan-axi', 'download', 'port:22', ...bounds, '--fields', 'ip_str,port', '--output', prevOut, '--json']))
    .toEqual({ code: 0, stderr: '', stdout: JSON.stringify(preview) + '\n' })
})
