import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createAzAdapter } from '../../src/server/adapters/az.js'
import { createGiteaAdapter } from '../../src/server/adapters/gitea.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let headers: { authorization: string }
let store: ReturnType<typeof createCredentialStore>
type Effect = { command: string, readOnly: boolean, destructive?: true }

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-command-effects-'))
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec('UPDATE tools SET enabled = 1')
  const source = { getCredential: async () => ({}) } as never, log = join(directory, 'writes.log')
  app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), environment: {},
    adapters: [createGiteaAdapter(source, log), createAzAdapter(source, log)], resolver: new SharedIdentityResolver(store = createCredentialStore(db, provider), db) })
  for (const tool of ['gitea-axi', 'az-axi'] as const) store.createInstance(tool, { name: 'default', description: '' }, {}, 'synthetic-development-user', 1000)
  headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }
})

afterEach(async () => {
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

const effects = async (tool: string, caller = headers) => { const r = await app.inject({ url: `/v1/tools/${tool}/commands`, headers: caller }); return { status: r.statusCode, body: r.json() } }
const find = (list: Effect[], command: string) => list.find(c => c.command === command)

test('a full session gets an effect for every command, with argument-dependent and passthrough commands not read-only', async () => {
  const { status, body } = await effects('gitea-axi')
  expect(status).toBe(200)
  expect(body.tool).toBe('gitea-axi')
  expect(find(body.commands, 'repo list')).toEqual({ command: 'repo list', readOnly: true })
  expect(find(body.commands, 'api')).toEqual({ command: 'api', readOnly: false })
  expect(body.commands.some((c: Effect) => !c.readOnly && c.command !== 'api')).toBe(true)
  expect(body.commands.some((c: Effect) => c.destructive)).toBe(false)
})

test('destructive appears only where the route effect states it, and such commands are never read-only', async () => {
  const { body } = await effects('az-axi')
  const destructive = body.commands.filter((c: Effect) => c.destructive)
  expect(destructive.length).toBeGreaterThan(0)
  expect(destructive.every((c: Effect) => !c.readOnly)).toBe(true)
})

test('a delegated session gets effects only for its delegated commands', async () => {
  const origin = 'https://gitea.example.test'
  store.createInstance('gitea-axi', { name: 'lab', description: '' }, { origin, tokenOrigin: origin, token: 'CANARY-gitea-lab' }, 'synthetic-development-user', 1000)
  const grant = createDelegation(db, 'synthetic-development-user', { label: 'Synthetic', scope: { tools: [{ tool: 'gitea-axi' }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600000 }, [])
  const caller = { authorization: `Bearer ${exchangeDelegation(db, grant.token).accessToken}` }
  const listed = (await app.inject({ url: '/v1/tools', headers: caller })).json().tools[0].commands as string[]
  const { status, body } = await effects('gitea-axi', caller)
  expect(status).toBe(200)
  expect(body.commands.map((c: Effect) => c.command)).toEqual(listed)
  expect((await effects('az-axi', caller)).body.error.code).toBe('TOOL_NOT_GRANTED')
})

test('an ungranted, disabled or unknown tool is not disclosed', async () => {
  db.exec("DELETE FROM role_instance_levels WHERE tool = 'az-axi'")
  expect((await effects('az-axi')).body.error.code).toBe('TOOL_NOT_GRANTED')
  db.exec("UPDATE tools SET enabled = 0 WHERE name = 'gitea-axi'")
  expect((await effects('gitea-axi')).body.error.code).toBe('TOOL_NOT_GRANTED')
  expect((await effects('missing-axi')).body.error.code).toBe('TOOL_NOT_GRANTED')
  expect((await app.inject({ url: '/v1/tools/gitea-axi/commands' })).statusCode).toBe(401)
})
