import { execFileSync } from 'node:child_process'
import { closeSync, constants, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createWatchedInProcessCli } from '../fixtures/in-process-cli.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { Runner } from '../../src/server/runner/runner.js'
import { openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { createLdapAdapter } from '../../src/server/adapters/ldap.js'
import { FakeCredentialStore } from '../fixtures/credential-store.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'
import * as toolSkills from '../../src/server/tool-skills.js'
import { skillsResponseSchema } from '../../src/shared/api.js'
import { ArtiumError } from '../../src/shared/errors.js'
import { SessionStore } from '../../src/cli/session.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let headers: { authorization: string }
const loadToolSkill = toolSkills.loadToolSkill
const watchedCli = createWatchedInProcessCli({ fixtureMarker: 'tool-skills' })
beforeAll(async () => {
  await watchedCli.warm()
})
afterAll(async () => {
  await watchedCli.close()
})
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-skills-api-'))
  db = openStore(join(directory, 'artium.db'), new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') }))
  await seedToolUser(db)
  db.exec("DELETE FROM role_tools WHERE tool NOT IN ('falcon-axi', 'ldap-axi')")
  db.exec('UPDATE tools SET enabled = 1')
  const runner = await Runner.create(join(directory, 'calls'))
  app = createApp({ db, runner, audit: new Audit(db), environment: {},
    adapters: [createFalconAdapter({ getCredential: async () => ({}) }), createLdapAdapter({ getCredential: async () => ({}) })],
    resolver: new SharedIdentityResolver(new FakeCredentialStore([]), db) })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }
  vi.spyOn(toolSkills, 'loadToolSkill').mockImplementation(tool => loadToolSkill(tool,
    `tools/node_modules/@knowttl/${tool}/skills/${tool}/SKILL.md`))
})
afterEach(async () => {
  await app.close()
  db.close()
  vi.restoreAllMocks()
  rmSync(directory, { recursive: true, force: true })
})

test('the authenticated skill snapshot follows current grants independently of tool enablement', async () => {
  const first = await app.inject({ url: '/v1/skills', headers })
  expect(first.statusCode).toBe(200)
  expect(first.headers['cache-control']).toBe('no-store')
  expect(skillsResponseSchema.parse(first.json()).skills.map(skill => skill.name)).toEqual(['falcon-axi', 'ldap-axi'])
  db.exec("DELETE FROM role_tools WHERE tool = 'ldap-axi'; UPDATE tools SET enabled = 0 WHERE name = 'falcon-axi'")
  expect(skillsResponseSchema.parse((await app.inject({ url: '/v1/skills', headers })).json()).skills.map(skill => skill.name)).toEqual(['falcon-axi'])
  expect((await app.inject({ url: '/v1/tools', headers })).json()).toEqual({ tools: [] })
  expect((await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers,
    payload: { args: ['detection', 'list'] } })).json().error.code).toBe('TOOL_DISABLED')
  db.exec("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'ldap-axi')")
  expect((await app.inject({ url: '/v1/skills', headers })).json().skills).toEqual([
    { name: 'falcon-axi', content: expect.stringContaining('artium-axi falcon-axi') },
    { name: 'ldap-axi', content: expect.stringContaining('artium-axi ldap-axi user list') },
  ])
})

test('granted tools without runtime adapters still receive skills', async () => {
  db.exec("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'az-axi')")
  const response = await app.inject({ url: '/v1/skills', headers })
  expect(response.statusCode).toBe(200)
  expect(skillsResponseSchema.parse(response.json()).skills.map(skill => skill.name)).toEqual(['az-axi', 'falcon-axi', 'ldap-axi'])
})

test('overlapping role grants produce one skill per tool', async () => {
  db.exec(`INSERT INTO roles (id, name) VALUES ('overlapping-role', 'Overlapping Role');
    INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-development-user', 'overlapping-role');
    INSERT INTO role_tools (role_id, tool) VALUES ('overlapping-role', 'falcon-axi')`)
  const response = await app.inject({ url: '/v1/skills', headers })
  expect(skillsResponseSchema.parse(response.json()).skills.map(skill => skill.name)).toEqual(['falcon-axi', 'ldap-axi'])
})

test('skill snapshots exclude grants belonging only to another account', async () => {
  db.exec(`INSERT INTO users (id, username, display_name, source, must_change)
    VALUES ('ungranted-user', 'ungranted-user', 'Ungranted User', 'sso', 0)`)
  const response = await app.inject({ url: '/v1/skills',
    headers: { authorization: `Bearer ${issueTestAccessToken(db, 'ungranted-user')}` } })
  expect(response.statusCode).toBe(200)
  expect(response.json()).toEqual({ skills: [] })
})

test('skill downloads require an active signed-in account', async () => {
  expect((await app.inject('/v1/skills')).json().error.code).toBe('TOKEN_INVALID')
  db.exec('UPDATE users SET disabled = 1')
  expect((await app.inject({ url: '/v1/skills', headers })).json().error.code).toBe('USER_DISABLED')
})

test('one unavailable granted skill fails the whole snapshot', async () => {
  vi.mocked(toolSkills.loadToolSkill).mockImplementation(tool => {
    if (tool === 'ldap-axi') throw new ArtiumError('INTERNAL_ERROR')
    return loadToolSkill(tool, 'tools/node_modules/@knowttl/falcon-axi/skills/falcon-axi/SKILL.md')
  })
  const response = await app.inject({ url: '/v1/skills', headers })
  expect(response.statusCode).toBe(500)
  expect(response.json().skills).toBeUndefined()
})

test('the standalone CLI adds a new role grant using the same signed-in session', async () => {
  const url = await app.listen({ host: '127.0.0.1', port: 0 })
  const bundle = join(directory, 'standalone.mjs')
  new SessionStore(url, join(directory, 'artium-axi/session.json')).write({ status: 'authenticated',
    accessToken: headers.authorization.slice('Bearer '.length), refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 3_600_000, familyExpiresAt: Date.now() + 43_200_000 })
  const options = { executable: bundle, timeout: 10_000, env: { PATH: process.env.PATH, HOME: directory, USERPROFILE: directory, XDG_CONFIG_HOME: directory,
    ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' } }
  db.exec("DELETE FROM role_tools WHERE tool = 'ldap-axi'")
  const first = await watchedCli.run(['setup', '--host', 'codex'], options)
  expect(first.code, first.stdout + first.stderr).toBe(0)
  expect(first.stdout).toContain('falcon-axi,installed')
  expect(first.stdout).not.toContain('ldap-axi')
  db.exec("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'ldap-axi')")
  const second = await watchedCli.run(['setup', '--host', 'codex'], options)
  expect(second.code, second.stdout + second.stderr).toBe(0)
  expect(second.stderr).toBe('')
  expect(second.stdout).toContain('falcon-axi,unchanged')
  expect(second.stdout).toContain('ldap-axi,installed')
  expect(readFileSync(join(directory, '.agents/skills/ldap-axi/SKILL.md'), 'utf8')).toContain('artium-axi ldap-axi user list')
})

test.skipIf(process.platform === 'win32')('the parent-watched setup runner stops the second role-grant invocation when an installed skill blocks on a FIFO', async () => {
  const url = await app.listen({ host: '127.0.0.1', port: 0 })
  const bundle = join(directory, 'standalone.mjs')
  new SessionStore(url, join(directory, 'artium-axi/session.json')).write({ status: 'authenticated',
    accessToken: headers.authorization.slice('Bearer '.length), refreshToken: 'CANARY-refresh',
    accessExpiresAt: Date.now() + 3_600_000, familyExpiresAt: Date.now() + 43_200_000 })
  const options = { executable: bundle, timeout: 10_000, env: { PATH: process.env.PATH, HOME: directory, USERPROFILE: directory, XDG_CONFIG_HOME: directory,
    ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' } }
  db.exec("DELETE FROM role_tools WHERE tool = 'ldap-axi'")
  const first = await watchedCli.run(['setup', '--host', 'codex'], options)
  expect(first.code, first.stdout + first.stderr).toBe(0)
  const blockedSkill = join(directory, '.agents/skills/falcon-axi/SKILL.md')
  rmSync(blockedSkill)
  execFileSync('mkfifo', [blockedSkill])
  let secondSnapshotLoaded = false
  let fifoOpened = false
  let writerFd: number | undefined
  const rendezvous = new AbortController()
  const fifoReady = new Promise<void>((resolve, reject) => {
    const probe = () => {
      if (rendezvous.signal.aborted) {
        clearInterval(interval)
        resolve()
        return
      }
      try {
        writerFd = openSync(blockedSkill, constants.O_WRONLY | constants.O_NONBLOCK)
        fifoOpened = true
        clearInterval(interval)
        resolve()
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENXIO') {
          clearInterval(interval)
          reject(error)
        }
      }
    }
    const interval = setInterval(probe, 10)
    rendezvous.signal.addEventListener('abort', () => {
      clearInterval(interval)
      resolve()
    }, { once: true })
  })
  fifoReady.catch(() => {})
  vi.mocked(toolSkills.loadToolSkill).mockImplementation(tool => {
    const content = loadToolSkill(tool, `tools/node_modules/@knowttl/${tool}/skills/${tool}/SKILL.md`)
    if (tool === 'ldap-axi') secondSnapshotLoaded = true
    return content
  })
  db.exec("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'ldap-axi')")
  try {
    await expect(watchedCli.run(['setup', '--host', 'codex'], {
      ...options,
      timeout: 500,
      startDeadlineAfter: fifoReady,
    })).rejects.toMatchObject({
      code: 'ETIMEDOUT',
      killed: true,
      deadline: 'post-response',
      timeoutMs: 500,
    })
    expect(secondSnapshotLoaded).toBe(true)
    expect(fifoOpened).toBe(true)
    expect(watchedCli.activeCount()).toBe(0)
  } finally {
    rendezvous.abort()
    await fifoReady.catch(() => {})
    if (writerFd !== undefined) {
      try { closeSync(writerFd) } catch {}
    }
  }
})
