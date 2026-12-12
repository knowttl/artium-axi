import { once } from 'node:events'
import { chmodSync, existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { PassThrough } from 'node:stream'
import type { AddressInfo } from 'node:net'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { Client } from '../src/cli/http.js'
import {
  adminReauthCommand,
  clearReauthTicket,
  readCachedReauthTicket,
  reauthPath,
  requireCachedReauthTicket,
  writeReauthTicket,
} from '../src/cli/reauth.js'
import { createAdminOutputGuard } from '../src/cli/secrets.js'
import { SessionStore } from '../src/cli/session.js'
import { ArtiumError, errors } from '../src/shared/errors.js'

let directory: string
let server: ReturnType<typeof createServer>
let url: string
let env: NodeJS.ProcessEnv
let handler: (req: IncomingMessage, body: string, res: ServerResponse) => void
let loginGen: string

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-reauth-'))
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
  const stored = new SessionStore(url, join(directory, 'artium-axi', 'session.json')).write({
    status: 'authenticated',
    accessToken: 'CANARY-access-token',
    refreshToken: 'CANARY-refresh-token',
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  loginGen = stored.loginGeneration
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  rmSync(directory, { recursive: true, force: true })
})

test('admin reauth caches 0600 ticket in 0700 dir via --password-file, --status hides ticket, and --clear deletes it', async () => {
  const canaryPassword = 'CANARY-admin-password-001'
  const canaryTicket = 'CANARY-reauth-ticket-001'
  const expiresAt = Date.now() + 900_000
  const pwFile = join(directory, 'pw.txt')
  writeFileSync(pwFile, `${canaryPassword}\n`, { mode: 0o600 })
  chmodSync(pwFile, 0o600)

  handler = (req, body, res) => {
    if (req.url === '/v1/auth/reauth' && req.method === 'POST') {
      expect(JSON.parse(body)).toEqual({ password: canaryPassword })
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ticket: canaryTicket, expiresAt }))
      return
    }
    res.writeHead(404).end()
  }

  const client = new Client(env)
  let out = ''
  const guard = createAdminOutputGuard([], (_s, text) => { out += text })
  await adminReauthCommand(['--password-file', pwFile], client, guard, { environment: env })

  const file = reauthPath(process.platform, env)
  expect(existsSync(file)).toBe(true)
  expect(statSync(file).mode & 0o777).toBe(0o600)
  expect(statSync(dirname(file)).mode & 0o777).toBe(0o700)
  expect(out).toContain('status: authenticated')
  expect(out).not.toContain(canaryPassword)
  expect(out).not.toContain(canaryTicket)

  let statusOut = ''
  const statusGuard = createAdminOutputGuard([], (_s, text) => { statusOut += text })
  await adminReauthCommand(['--status'], client, statusGuard, { environment: env })
  expect(statusOut).toContain('status: active')
  expect(statusOut).not.toContain(canaryTicket)

  let clearOut = ''
  const clearGuard = createAdminOutputGuard([], (_s, text) => { clearOut += text })
  await adminReauthCommand(['--clear'], client, clearGuard, { environment: env })
  expect(clearOut).toContain('status: cleared')
  expect(existsSync(file)).toBe(false)
})

test('admin reauth --sso prints code under --json, polls until approved, and caches ticket', async () => {
  const canaryTicket = 'CANARY-sso-ticket-002'
  const expiresAt = Date.now() + 900_000
  let polls = 0
  handler = (req, body, res) => {
    if (req.url === '/v1/auth/reauth' && req.method === 'POST') {
      const parsed = JSON.parse(body)
      res.writeHead(200, { 'content-type': 'application/json' })
      if (!parsed.deviceCode) {
        res.end(JSON.stringify({
          deviceCode: 'CANARY-device-code',
          userCode: 'ABCD-EFGH',
          verificationUri: `${url}/device`,
          expiresAt: Date.now() + 60_000,
          intervalMs: 1000,
        }))
        return
      }
      polls++
      if (polls === 1) {
        res.end(JSON.stringify({ status: 'pending' }))
      } else {
        res.end(JSON.stringify({ ticket: canaryTicket, expiresAt }))
      }
      return
    }
    res.writeHead(404).end()
  }

  const client = new Client(env)
  const lines: string[] = []
  const guard = createAdminOutputGuard([], (_s, text) => lines.push(text))
  await adminReauthCommand(['--sso', '--json'], client, guard, {
    environment: env,
    pollDelay: async () => {},
  })

  const first = JSON.parse(lines[0]!)
  expect(first.status).toBe('approval-required')
  expect(first.open).toBe(`${url}/device`)
  expect(first.code).toBe('ABCD-EFGH')
  const second = JSON.parse(lines[1]!)
  expect(second.status).toBe('authenticated')
  expect(lines.join('')).not.toContain(canaryTicket)
  expect(lines.join('')).not.toContain('CANARY-device-code')
  expect(requireCachedReauthTicket(client, guard, { environment: env })).toBe(canaryTicket)
})

test('reauth.json is deleted on logout, passwd, new login, expiry, mismatched serverUrl, mismatched loginGeneration, or corrupt file', async () => {
  const client = new Client(env)
  const file = reauthPath(process.platform, env)

  const seed = (overrides: Partial<{ ticket: string, expiresAt: number, serverUrl: string, loginGeneration: string }> = {}) => {
    writeReauthTicket({
      ticket: overrides.ticket ?? 'CANARY-ticket',
      expiresAt: overrides.expiresAt ?? Date.now() + 60_000,
      serverUrl: overrides.serverUrl ?? url,
      loginGeneration: overrides.loginGeneration ?? loginGen,
    }, env)
  }

  seed({ expiresAt: Date.now() - 1000 })
  expect(readCachedReauthTicket(client, { environment: env })).toBeUndefined()
  expect(existsSync(file)).toBe(false)

  seed({ serverUrl: 'https://other.example.invalid' })
  expect(readCachedReauthTicket(client, { environment: env })).toBeUndefined()
  expect(existsSync(file)).toBe(false)

  seed({ loginGeneration: '00000000-0000-4000-8000-000000000099' })
  expect(readCachedReauthTicket(client, { environment: env })).toBeUndefined()
  expect(existsSync(file)).toBe(false)

  writeFileSync(file, '{"partial":', { mode: 0o600 })
  expect(readCachedReauthTicket(client, { environment: env })).toBeUndefined()
  expect(existsSync(file)).toBe(false)

  seed()
  expect(() => requireCachedReauthTicket(client, undefined, { environment: env })).not.toThrow()
  client.sessions.remove()
  expect(existsSync(file)).toBe(false)

  const newSession = client.sessions.write({
    status: 'authenticated',
    accessToken: 'CANARY-access-2',
    refreshToken: 'CANARY-refresh-2',
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  writeReauthTicket({ ticket: 'CANARY-ticket-2', expiresAt: Date.now() + 60_000, serverUrl: url, loginGeneration: newSession.loginGeneration }, env)
  expect(existsSync(file)).toBe(true)

  client.sessions.write({
    status: 'authenticated',
    accessToken: 'CANARY-access-3',
    refreshToken: 'CANARY-refresh-3',
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  expect(existsSync(file)).toBe(false)

  expect(() => requireCachedReauthTicket(client, undefined, { environment: env })).toThrowError(ArtiumError)
  clearReauthTicket(env)
})

test('concurrent writes to reauth.json leave one valid 0600 file and unknown flags fail offline with exit 2', async () => {
  const client = new Client(env)
  await Promise.all([
    Promise.resolve().then(() => writeReauthTicket({ ticket: 'CANARY-t1', expiresAt: Date.now() + 60_000, serverUrl: url, loginGeneration: loginGen }, env)),
    Promise.resolve().then(() => writeReauthTicket({ ticket: 'CANARY-t2', expiresAt: Date.now() + 60_000, serverUrl: url, loginGeneration: loginGen }, env)),
  ])
  const ticket = readCachedReauthTicket(client, { environment: env })
  expect(ticket).toBeDefined()
  expect(['CANARY-t1', 'CANARY-t2']).toContain(ticket!.ticket)

  let requests = 0
  handler = (_req, _body, res) => { requests++; res.writeHead(500).end() }
  const guard = createAdminOutputGuard([], () => {})

  let caught: unknown
  try { await adminReauthCommand(['--bogus'], client, guard, { environment: env }) }
  catch (error) { caught = error }
  expect(caught).toBeInstanceOf(ArtiumError)
  expect((caught as ArtiumError).code).toBe('INVALID_INPUT')
  expect(errors[(caught as ArtiumError).code].exitCode).toBe(2)
  expect((caught as ArtiumError).next).toContain('--sso')
  expect(requests).toBe(0)

  const stdin = new PassThrough()
  stdin.end('CANARY-pw-stdin\n')
  handler = (req, body, res) => {
    expect(req.url).toBe('/v1/auth/reauth')
    expect(JSON.parse(body)).toEqual({ password: 'CANARY-pw-stdin' })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ticket: 'CANARY-stdin-ticket', expiresAt: Date.now() + 60_000 }))
  }
  await adminReauthCommand(['--password-stdin'], client, guard, { environment: env, stdin })
  expect(readCachedReauthTicket(client, { environment: env })?.ticket).toBe('CANARY-stdin-ticket')
})
