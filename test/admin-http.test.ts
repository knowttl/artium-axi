import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { Client } from '../src/cli/http.js'
import { SessionStore } from '../src/cli/session.js'
import { ArtiumError, errorResponse } from '../src/shared/errors.js'

let directory: string
let server: ReturnType<typeof createServer>
let url: string
let env: NodeJS.ProcessEnv
let handler: (request: IncomingMessage, body: string, response: ServerResponse) => void

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-http-'))
  handler = (_req, _body, res) => { res.writeHead(404).end() }
  server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf8'), res))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  env = { ...process.env, XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  new SessionStore(url, join(directory, 'artium-axi', 'session.json')).write({
    status: 'authenticated',
    accessToken: 'CANARY-access-1',
    refreshToken: 'CANARY-refresh-1',
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  rmSync(directory, { recursive: true, force: true })
})

test('Client.request accepts PATCH and HTTP 201 Created', async () => {
  let seenMethod: string | undefined
  let seenBody: string | undefined
  handler = (req, body, res) => {
    seenMethod = req.method
    seenBody = body
    res.writeHead(201, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ id: 'created-1' }))
  }
  const client = new Client(env)
  const result = await client.request('/v1/admin/users', 'PATCH', { displayName: 'Alice' }, 'CANARY-access-1')
  expect(seenMethod).toBe('PATCH')
  expect(JSON.parse(seenBody!)).toEqual({ displayName: 'Alice' })
  expect(result).toEqual({ id: 'created-1' })
})

test('Client.authenticated sends PUT and PATCH with custom reauth and confirm headers', async () => {
  const seen: { method?: string, ticket?: string | string[], confirm?: string | string[], auth?: string }[] = []
  handler = (req, body, res) => {
    seen.push({
      method: req.method,
      ticket: req.headers['x-artium-reauth-ticket'],
      confirm: req.headers['x-artium-confirm-name'],
      auth: req.headers.authorization,
    })
    res.writeHead(req.method === 'POST' ? 201 : 200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true, echo: body ? JSON.parse(body) : null }))
  }
  const client = new Client(env)
  const headers = { 'x-artium-reauth-ticket': 'CANARY-ticket', 'x-artium-confirm-name': 'alice' }
  const putResult = await client.authenticated('/v1/admin/users/u1/roles', 'PUT', { roleIds: [] }, undefined, headers)
  const patchResult = await client.authenticated('/v1/admin/users/u1', 'PATCH', { enabled: false }, undefined, headers)
  const postResult = await client.authenticated('/v1/admin/users', 'POST', { username: 'alice' }, undefined, headers)
  expect(putResult).toEqual({ ok: true, echo: { roleIds: [] } })
  expect(patchResult).toEqual({ ok: true, echo: { enabled: false } })
  expect(postResult).toEqual({ ok: true, echo: { username: 'alice' } })
  expect(seen).toEqual([
    { method: 'PUT', ticket: 'CANARY-ticket', confirm: 'alice', auth: 'Bearer CANARY-access-1' },
    { method: 'PATCH', ticket: 'CANARY-ticket', confirm: 'alice', auth: 'Bearer CANARY-access-1' },
    { method: 'POST', ticket: 'CANARY-ticket', confirm: 'alice', auth: 'Bearer CANARY-access-1' },
  ])
})

test('Client.authenticated preserves custom headers after TOKEN_EXPIRED refresh retry', async () => {
  const tickets: (string | string[] | undefined)[] = []
  handler = (req, _body, res) => {
    if (req.url === '/v1/auth/refresh') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({
        status: 'authenticated',
        accessToken: 'CANARY-access-2',
        refreshToken: 'CANARY-refresh-2',
        accessExpiresAt: Date.now() + 3_600_000,
        familyExpiresAt: Date.now() + 43_200_000,
      }))
      return
    }
    tickets.push(req.headers['x-artium-reauth-ticket'])
    if (req.headers.authorization === 'Bearer CANARY-access-1') {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(JSON.stringify(errorResponse(new ArtiumError('TOKEN_EXPIRED'), '00000000-0000-4000-8000-000000000001')))
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ retried: true }))
  }
  const client = new Client(env)
  const result = await client.authenticated('/v1/admin/roles/r1', 'PATCH', { name: 'new' }, undefined, { 'x-artium-reauth-ticket': 'CANARY-ticket-2' })
  expect(result).toEqual({ retried: true })
  expect(tickets).toEqual(['CANARY-ticket-2', 'CANARY-ticket-2'])
})

test('Client.request rejects unexpected status codes like 202', async () => {
  handler = (_req, _body, res) => {
    res.writeHead(202, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ accepted: true }))
  }
  const client = new Client(env)
  await expect(client.request('/v1/admin/overview', 'GET', undefined, 'CANARY-access-1')).rejects.toMatchObject({
    code: 'INVALID_RESPONSE',
  } satisfies Partial<ArtiumError>)
})
