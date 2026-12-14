import { mkdirSync, mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { setup } from '../src/cli/setup.js'
import { SessionStore } from '../src/cli/session.js'
import type { ToolName } from '../src/server/store/credential-store.js'
import { copyClientInput } from './fixtures/client-inputs.js'
import { runInProcessCli } from './fixtures/in-process-cli.js'

vi.mock('../skill/artium-axi-admin/SKILL.md', () => ({ default: readFileSync('skill/artium-axi-admin/SKILL.md', 'utf8') }))
vi.mock('../skill/artium-axi/SKILL.md', () => ({ default: readFileSync('skill/artium-axi/SKILL.md', 'utf8') }))

const directory = mkdtempSync(join(tmpdir(), 'artium-setup-'))
const bundle = join(directory, 'artium-axi.mjs')
let granted: ToolName[] = []
let administrator = false
let url: string
const server = createServer((req, res) => {
  if (!['/v1/skills', '/v1/me'].includes(req.url ?? '') || req.headers.authorization !== 'Bearer CANARY-access') {
    res.writeHead(401).end()
    return
  }
  res.setHeader('content-type', 'application/json')
  if (req.url === '/v1/me') { res.end(JSON.stringify({ username: 'test', displayName: 'Test', administrator, roles: [], accessExpiresAt: 2000000000000, sessionExpiresAt: 2000000000000 })); return }
  res.end(JSON.stringify({ skills: granted.map(name => ({ name, content: `---\nname: ${name}\ndescription: Synthetic skill\n---\n\n# ${name}\n` })) }))
})

beforeAll(async () => {
  copyClientInput('bundle', bundle)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
})
beforeEach(() => { granted = []; administrator = false })
afterAll(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
  rmSync(directory, { recursive: true, force: true })
})

test('setup installs base skill and granted tool skills, and reports retained skills on re-run', async () => {
  const home = join(directory, 'home-1')
  const config = join(directory, 'cfg-1')
  mkdirSync(home, { recursive: true })
  const store = new SessionStore(url, join(config, 'artium-axi', 'session.json'))
  store.write({ status: 'authenticated', accessToken: 'CANARY-access', refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 600_000, familyExpiresAt: Date.now() + 3_600_000 })

  granted = ['falcon-axi']
  const opts = { cwd: home, executable: bundle, env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: config, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' } }
  const first = await runInProcessCli(['setup', '--host', 'claude'], opts)
  expect(first.code, first.stdout + first.stderr).toBe(0)
  expect(existsSync(join(home, '.claude', 'skills', 'artium-axi', 'SKILL.md'))).toBe(true)
  expect(existsSync(join(home, '.claude', 'skills', 'falcon-axi', 'SKILL.md'))).toBe(true)

  granted = []
  const second = await runInProcessCli(['setup', '--host', 'claude'], opts)
  expect(second.code, second.stdout + second.stderr).toBe(0)
  expect(second.stdout).toContain('retained (no longer granted)')
  expect(existsSync(join(home, '.claude', 'skills', 'falcon-axi', 'SKILL.md'))).toBe(true)
})

test('setup rejects unknown host names without modifying disk', async () => {
  await expect(setup(['--host', 'unknown-agent'])).rejects.toThrow()
})


test.each(['claude', 'codex', 'opencode', 'pi'])('setup installs admin skill only for administrators on %s and retains it after demotion', async host => {
  const home = join(directory, `admin-${host}`), config = join(home, '.config')
  mkdirSync(home, { recursive: true })
  new SessionStore(url, join(config, 'artium-axi', 'session.json')).write({ status: 'authenticated', accessToken: 'CANARY-access', refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 600_000, familyExpiresAt: Date.now() + 3_600_000 })
  const opts = { cwd: home, executable: bundle, env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: config, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' } }
  const path = join(home, ...(host === 'claude' ? ['.claude'] : host === 'codex' ? ['.agents'] : host === 'opencode' ? ['.config', 'opencode'] : ['.pi', 'agent']), 'skills', 'artium-axi-admin', 'SKILL.md')
  const first = await runInProcessCli(['setup', '--host', host], opts)
  expect(first.code, first.stderr).toBe(0)
  expect(existsSync(path)).toBe(false)
  administrator = true
  const second = await runInProcessCli(['setup', '--host', host], opts)
  expect(second.code, second.stderr).toBe(0)
  expect(readFileSync(path, 'utf8')).toContain('artium-axi admin reauth --clear')
  administrator = false
  const third = await runInProcessCli(['setup', '--host', host], opts)
  expect(third.code, third.stderr).toBe(0)
  expect(third.stdout).toMatch(/artium-axi-admin.*retained/)
  expect(existsSync(path)).toBe(true)
})
