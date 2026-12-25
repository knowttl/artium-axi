import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { adminCommand } from '../src/cli/admin/index.js'
import { accountCommand } from '../src/cli/account.js'
import type { ManagedSession } from '../src/cli/managed-session.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { ArtiumError, errors } from '../src/shared/errors.js'

let directory: string
let server: ReturnType<typeof createServer>
let url: string
let env: NodeJS.ProcessEnv
let requestCount: number

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-cli-skeleton-'))
  requestCount = 0
  server = createServer((req, res) => {
    requestCount++
    if (req.url === '/v1/admin/overview' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({
        summary: 'Artium is serving 1 enabled tool to 2 people. Nothing needs you right now.',
        counts: { toolsTotal: 5, toolsEnabled: 1, usersTotal: 2 },
        attention: [],
        attentionEmpty: 'Every enabled tool has a credential and its last check passed.',
        setupSummary: '3 of 5 done',
      }))
      return
    }
    res.writeHead(500).end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  env = { ...process.env, XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  const session = new SessionStore(url, join(directory, 'artium-axi', 'session.json')).write({
    status: 'authenticated',
    accessToken: 'CANARY-skeleton-access',
    refreshToken: 'CANARY-skeleton-refresh',
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  writeReauthTicket({
    ticket: 'CANARY-skeleton-ticket',
    expiresAt: Date.now() + 900_000,
    serverUrl: url,
    loginGeneration: session.loginGeneration,
  }, env)
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  rmSync(directory, { recursive: true, force: true })
  process.exitCode = undefined
})

test('admin and admin overview emit TOON and --json with counts, attention, and next commands', async () => {
  let toonOut = ''
  await adminCommand([], (_s, text) => { toonOut += text }, undefined, env)
  expect(toonOut).toContain('Artium is serving 1 enabled tool')
  expect(toonOut).toContain('artium-axi admin users list')
  expect(toonOut).not.toContain('CANARY-skeleton-access')
  expect(toonOut).not.toContain('CANARY-skeleton-ticket')

  let jsonOut = ''
  await adminCommand(['overview', '--json'], (_s, text) => { jsonOut += text }, undefined, env)
  const parsed = JSON.parse(jsonOut)
  expect(parsed.counts.toolsEnabled).toBe(1)
  expect(parsed.next).toContain('artium-axi admin roles list')
})

test('unknown flags, duplicate flags, and inline secret flags fail offline with exit 2 and zero HTTP requests', async () => {
  const canary = 'CANARY-inline-secret-999'
  const badCases = [
    ['--unknown-flag'],
    ['overview', '--bogus'],
    ['overview', '--json', '--json'],
    ['users', 'create', `--password=${canary}`],
    ['users', 'create', '--field', `clientSecret=${canary}`],
    ['unknown-subcommand'],
  ]
  for (const argv of badCases) {
    let caught: unknown
    try { await adminCommand(argv, () => {}, undefined, env) }
    catch (error) { caught = error }
    expect(caught, argv.join(' ')).toBeInstanceOf(ArtiumError)
    const err = caught as ArtiumError
    expect(err.code, argv.join(' ')).toBe('INVALID_INPUT')
    expect(errors[err.code].exitCode, argv.join(' ')).toBe(2)
    expect(err.message, argv.join(' ')).not.toContain(canary)
    expect(err.next, argv.join(' ')).not.toContain(canary)
  }
  expect(requestCount).toBe(0)
})

test('admin and account are refused in --managed-session mode with exit 2', async () => {
  const fakeManaged = {} as ManagedSession
  await expect(adminCommand(['overview'], () => {}, fakeManaged, env)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(accountCommand(['sessions', 'list'], () => {}, fakeManaged, env)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(requestCount).toBe(0)
})

test('group --help rejects trailing unknown flags and extra arguments with exit 2 listing valid flags', async () => {
  const adminBadHelpCases = [
    ['--help', '--bogus'],
    ['users', '--help', '--bogus'],
    ['users', '-h', '--bogus'],
    ['users', '--help', 'extra'],
    ['roles', '--help', '--bogus'],
    ['roles', '-h', 'extra'],
  ]
  for (const argv of adminBadHelpCases) {
    let output = ''
    let caught: unknown
    try { await adminCommand(argv, (_s, text) => { output += text }, undefined, env) }
    catch (error) { caught = error }
    expect(output, argv.join(' ')).toBe('')
    expect(caught, argv.join(' ')).toBeInstanceOf(ArtiumError)
    const err = caught as ArtiumError
    expect(err.code, argv.join(' ')).toBe('INVALID_INPUT')
    expect(errors[err.code].exitCode, argv.join(' ')).toBe(2)
    expect(err.next, argv.join(' ')).toContain('Valid flags:')
  }

  const accountBadHelpCases = [
    ['--help', '--bogus'],
    ['-h', 'extra'],
    ['sessions', '--help', '--bogus'],
    ['sessions', '-h', '--bogus'],
    ['sessions', '--help', 'extra'],
  ]
  for (const argv of accountBadHelpCases) {
    let output = ''
    let caught: unknown
    try { await accountCommand(argv, (_s, text) => { output += text }, undefined, env) }
    catch (error) { caught = error }
    expect(output, argv.join(' ')).toBe('')
    expect(caught, argv.join(' ')).toBeInstanceOf(ArtiumError)
    const err = caught as ArtiumError
    expect(err.code, argv.join(' ')).toBe('INVALID_INPUT')
    expect(errors[err.code].exitCode, argv.join(' ')).toBe(2)
    expect(err.next, argv.join(' ')).toContain('Valid flags:')
  }

  let usersHelp = ''
  await adminCommand(['users', '--help'], (_s, text) => { usersHelp += text }, undefined, env)
  expect(usersHelp).toContain('usage: artium-axi admin users')

  let rolesHelp = ''
  await adminCommand(['roles', '--help'], (_s, text) => { rolesHelp += text }, undefined, env)
  expect(rolesHelp).toContain('usage: artium-axi admin roles')

  let accountHelp = ''
  await accountCommand(['sessions', '--help'], (_s, text) => { accountHelp += text }, undefined, env)
  expect(accountHelp).toContain('usage: artium-axi account sessions')

  expect(requestCount).toBe(0)
})

test('admin subcommands reject missing flag values followed by another flag offline with empty config', async () => {
  const emptyConfig = mkdtempSync(join(tmpdir(), 'artium-empty-config-'))
  try {
    const emptyEnv: NodeJS.ProcessEnv = { XDG_CONFIG_HOME: emptyConfig }
    for (const argv of [
      ['users', 'list', '--q', '--bogus'],
      ['users', 'update', 'alice', '--display-name', '--bogus'],
      ['reauth', '--password-file', '--bogus'],
    ]) {
      let caught: unknown
      try { await adminCommand(argv, () => {}, undefined, emptyEnv) }
      catch (error) { caught = error }
      expect(caught, argv.join(' ')).toBeInstanceOf(ArtiumError)
      const err = caught as ArtiumError
      expect(err.code, argv.join(' ')).toBe('INVALID_INPUT')
      expect(errors[err.code].exitCode, argv.join(' ')).toBe(2)
      expect(err.next, argv.join(' ')).toContain('Valid flags:')
    }
  } finally {
    rmSync(emptyConfig, { recursive: true, force: true })
  }
  expect(requestCount).toBe(0)
})
