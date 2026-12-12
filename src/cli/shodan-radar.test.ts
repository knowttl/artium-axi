import { once } from 'node:events'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test, vi } from 'vitest'
import { runCli } from './commands.js'
import { SessionStore } from './session.js'

async function runInProcess(args: string[], directory: string, url: string) {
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

test.each([
  { name: 'consumes retained pages', state: 'closed', empty: false, expires: '', code: 0, events: 2, error: '' },
  { name: 'refreshes auth on read', state: 'closed', empty: false, expires: 'read', code: 0, events: 2, error: '' },
  { name: 'refreshes auth on DELETE', state: 'closed', empty: false, expires: 'DELETE', code: 0, events: 2, error: '' },
  { name: 'saves retained pages on worker failure', state: 'failed', empty: false, expires: '', code: 1, events: 2, error: 'TOOL_FAILED' },
  { name: 'reports worker failure before events', state: 'failed', empty: true, expires: '', code: 1, events: 0, error: 'TOOL_FAILED' },
  { name: 'saves consumed events on network failure', state: 'closed', empty: false, expires: 'network', code: 1, events: 1, error: 'SERVER_UNAVAILABLE' },
  { name: 'saves consumed events on invalid response', state: 'closed', empty: false, expires: 'invalid', code: 1, events: 1, error: 'INVALID_RESPONSE' },
  { name: 'stops at loss limit', state: 'closed', empty: false, expires: 'loss', code: 1, events: 2, error: 'OUTPUT_LIMIT' },
])('radar $name', async ({ state, empty, expires, code, events, error }) => {
  const dir = await mkdtemp(join(tmpdir(), 'artium-radar-'))
  let stopped = false
  const server = createServer(async (req, res) => {
    let body = ''; for await (const c of req) body += c
    if (req.url === '/v1/auth/refresh') res.end(JSON.stringify({ status: 'authenticated', accessToken: 'CANARY-fresh', refreshToken: 'CANARY-next', accessExpiresAt: Date.now() + 3600000, familyExpiresAt: Date.now() + 7200000 }))
    else if (req.headers.authorization !== 'Bearer CANARY-fresh' && (expires === 'read' && req.url?.endsWith('/read') && JSON.parse(body).continuation || expires === 'DELETE' && req.method === 'DELETE')) {
      res.statusCode = 401; res.end(JSON.stringify({ error: { code: 'TOKEN_EXPIRED', source: 'artium-axi', message: 'Expired.', next: 'Refresh.', requestId: '00000000-0000-4000-8000-000000000002' } }))
    } else if (req.url?.endsWith('/read')) {
      const cont = JSON.parse(body).continuation
      if (cont && expires === 'network') { req.socket.destroy(); return }
      if (cont && expires === 'invalid') { res.end('{}'); return }
      res.end(JSON.stringify({ items: empty ? [] : [{ sequence: cont ? 2 : 1, value: { location: cont ? { latitude: -10, longitude: 20 } : { latitude: 10, longitude: -20 } } }],
        lost: cont && expires === 'loss' ? Array.from({ length: 1025 }, (_, i) => ({ from: i + 3, to: i + 3, reason: 'retention' })) : [],
        upstreamLoss: {}, continuation: cont ? 'second' : 'first', cleaned: true, hasMore: !empty && !cont, state }))
    } else { if (req.method === 'DELETE') stopped = true; res.end('{}') }
  })
  try {
    server.listen(0, '127.0.0.1'); await once(server, 'listening')
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    new SessionStore(url, join(dir, 'artium-axi/session.json')).write({ status: 'authenticated', accessToken: 'CANARY-token', refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 45000, familyExpiresAt: Date.now() + 7200000 })
    const out = join(dir, 'radar.json')
    const res = await runInProcess(['shodan-axi', 'radar', '--session', '00000000-0000-4000-8000-000000000001', '--max-events', '10', '--output', out], dir, url)
    expect(res).toEqual({ code, stdout: expect.stringContaining(error || 'saved:'), stderr: '' })
    expect(JSON.parse(await readFile(out, 'utf8'))).toMatchObject({ events, plottedPoints: events, ignoredPoints: 0, state })
    expect(stopped).toBe(true)
  } finally {
    server.closeAllConnections()
    await new Promise<void>((r, j) => server.close(e => e ? j(e) : r()))
    await rm(dir, { recursive: true, force: true })
  }
})

test('radar help stays local and SIGINT/SIGTERM save consumed events and stop session', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'artium-radar-sig-'))
  try {
    new SessionStore('http://127.0.0.1:1', join(dir, 'artium-axi/session.json')).write({ status: 'authenticated', accessToken: 'CANARY-token', refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 3600000, familyExpiresAt: Date.now() + 7200000 }, undefined, true)
    for (const args of [['shodan-axi', 'radar', '--help'], ['--managed-session', 'shodan-axi', 'radar', '-h']]) {
      expect(await runInProcess(args, dir, 'http://127.0.0.1:1')).toMatchObject({ stdout: expect.stringContaining('usage: artium-axi shodan-axi radar --session <id>'), stderr: '' })
    }
    for (const signal of ['SIGINT', 'SIGTERM'] as const) {
      let stopped = false
      const server = createServer(async (req, res) => {
        let body = ''; for await (const c of req) body += c
        if (req.url?.endsWith('/read')) {
          if (JSON.parse(body).continuation) { process.emit(signal); return }
          res.end(JSON.stringify({ items: [{ sequence: 1, value: { location: { latitude: 10, longitude: -20 } } }], lost: [], upstreamLoss: {}, continuation: 'first', cleaned: false, hasMore: false, state: 'running' }))
        } else { if (req.method === 'DELETE') stopped = true; res.end('{}') }
      })
      try {
        server.listen(0, '127.0.0.1'); await once(server, 'listening')
        const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
        new SessionStore(url, join(dir, 'artium-axi/session.json')).write({ status: 'authenticated', accessToken: 'CANARY-token', refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 3600000, familyExpiresAt: Date.now() + 7200000 })
        const out = join(dir, `radar-${signal}.json`)
        expect(await runInProcess(['shodan-axi', 'radar', '--session', '00000000-0000-4000-8000-000000000001', '--max-events', '10', '--output', out], dir, url)).toEqual({ code: 0, stdout: expect.stringContaining('saved:'), stderr: '' })
        expect(JSON.parse(await readFile(out, 'utf8'))).toMatchObject({ events: 1, plottedPoints: 1, state: 'running' })
        expect(stopped).toBe(true)
      } finally { server.closeAllConnections(); await new Promise<void>((r, j) => server.close(e => e ? j(e) : r())) }
    }
  } finally { await rm(dir, { recursive: true, force: true }) }
})
