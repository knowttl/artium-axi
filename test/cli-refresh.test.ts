import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'
import { Client } from '../src/cli/http.js'
import { SessionStore } from '../src/cli/session.js'
import { ArtiumError, errorResponse } from '../src/shared/errors.js'
import { runInProcessCli } from './fixtures/in-process-cli.js'

const directory = mkdtempSync(join(tmpdir(), 'artium-cli-refresh-'))
let url: string
let requests: { path: string, authorization?: string, body: unknown }[] = []
let mode: 'refresh' | 'invalid' = 'refresh'
const server = createServer(async (req, res) => {
  let raw = ''
  for await (const c of req) raw += c
  const body = raw ? JSON.parse(raw) : undefined
  requests.push({ path: req.url!, authorization: req.headers.authorization, body })
  res.setHeader('content-type', 'application/json')
  if (req.url === '/v1/auth/refresh') {
    if (mode === 'invalid') { res.writeHead(401).end(JSON.stringify(errorResponse(new ArtiumError('TOKEN_INVALID'), 'req-r'))); return }
    res.writeHead(200).end(JSON.stringify({ status: 'authenticated', accessToken: 'CANARY-new', refreshToken: 'CANARY-refresh-2',
      accessExpiresAt: Date.now() + 3600_000, familyExpiresAt: Date.now() + 43200_000 }))
    return
  }
  if (req.headers.authorization === 'Bearer CANARY-old') {
    res.writeHead(401).end(JSON.stringify(errorResponse(new ArtiumError('TOKEN_EXPIRED'), 'req-1')))
    return
  }
  res.writeHead(200).end(JSON.stringify({ tools: [] }))
})

beforeAll(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
})
beforeEach(() => { requests = []; mode = 'refresh' })
afterAll(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
  rmSync(directory, { recursive: true, force: true })
})

test('CLI transparently refreshes expired access token on 401 and retries request once', async () => {
  const cfg = join(directory, 'cfg-ok')
  const store = new SessionStore(url, join(cfg, 'artium-axi', 'session.json'))
  store.write({ status: 'authenticated', accessToken: 'CANARY-old', refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 3600_000, familyExpiresAt: Date.now() + 43200_000 })

  const res = await runInProcessCli(['tools'], {
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: cfg, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' },
  })
  expect(res.code, res.stdout + res.stderr).toBe(0)
  expect(requests.map(r => r.path)).toEqual(['/v1/tools', '/v1/auth/refresh', '/v1/tools'])
  const saved = store.read()
  expect(saved && 'accessToken' in saved ? saved.accessToken : undefined).toBe('CANARY-new')
})

test('failed refresh clears stale session and surfaces TOKEN_INVALID', async () => {
  mode = 'invalid'
  const cfg = join(directory, 'cfg-bad')
  const store = new SessionStore(url, join(cfg, 'artium-axi', 'session.json'))
  store.write({ status: 'authenticated', accessToken: 'CANARY-old', refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 3600_000, familyExpiresAt: Date.now() + 43200_000 })

  const client = new Client({ ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1', XDG_CONFIG_HOME: cfg })
  await expect(client.authenticated('/v1/tools', 'GET')).rejects.toMatchObject({ code: 'TOKEN_INVALID' })
  expect(requests.map(r => r.path)).toEqual(['/v1/tools', '/v1/auth/refresh'])
})
