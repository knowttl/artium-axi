import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { createAppShell, productionPluginNames, productionRoutePrefixes } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { issueLoginTokens } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createServerShell, matchesRoutePrefix, type RoutePlugin } from '../src/server/shell.js'
import { openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'
import { createRunnerTestAdapter } from './fake-tool/tool.js'

let dir: string
let db: ReturnType<typeof openStore>
let audit: Audit
let runner: Runner
let resolver: SharedIdentityResolver
let adminToken: string
let userToken: string

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'artium-contract-'))
  const keys = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
  db = openStore(join(dir, 'artium.sqlite'), keys)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES
    ('admin-1', 'admin', 'Admin', 'hash', 1, 0), ('user-1', 'operator', 'Operator', 'hash', 0, 0);
    INSERT INTO roles (id, name) VALUES ('role-1', 'ops');
    INSERT INTO user_roles (user_id, role_id) VALUES ('admin-1', 'role-1'), ('user-1', 'role-1');
    INSERT INTO role_tools (role_id, tool) VALUES ('role-1', 'falcon-axi');
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'`)
  const store = new FakeCredentialStore([]).seed(db)
  resolver = new SharedIdentityResolver(store, db)
  audit = new Audit(db, Date.now, () => {})
  runner = await Runner.create(join(dir, 'calls'))
  const a = issueLoginTokens(db, 'admin-1'), u = issueLoginTokens(db, 'user-1')
  adminToken = 'accessToken' in a ? a.accessToken : ''
  userToken = 'accessToken' in u ? u.accessToken : ''
})
afterAll(async () => { await runner.shutdown(); db.close(); rmSync(dir, { recursive: true, force: true }) })

test('matchesRoutePrefix enforces exact segment boundaries and rejects prefix confusion', () => {
  expect(matchesRoutePrefix('/v1/admin/tools', '/v1/admin/')).toBe(true)
  expect(matchesRoutePrefix('/v1/admin', '/v1/admin')).toBe(true)
  expect(matchesRoutePrefix('/v1/administrator', '/v1/admin')).toBe(false)
  expect(matchesRoutePrefix('/v1/other', '/v1/admin/')).toBe(false)
  expect(productionPluginNames.length).toBeGreaterThan(0)
  expect(productionRoutePrefixes.length).toBeGreaterThan(0)
})

test('server shell rejects plugins registering routes outside declared prefixes or duplicate plugin names', async () => {
  const rogueShell = createServerShell({ db, audit, environment: {} })
  const rogue: RoutePlugin = {
    name: 'rogue',
    prefixes: ['/v1/allowed/'],
    register(s) { s.app.get('/v1/forbidden', async () => ({ ok: true })) },
  }
  rogueShell.mount(rogue)
  await expect(rogueShell.app.ready()).rejects.toThrow()
  await rogueShell.app.close()

  const shell = createServerShell({ db, audit, environment: {} })
  const valid: RoutePlugin = {
    name: 'ok-plugin',
    prefixes: ['/v1/ok/'],
    register(s) { s.app.get('/v1/ok/ping', async () => ({ ok: true })) },
  }
  shell.mount(valid)
  expect(() => shell.mount(valid)).toThrow()
  await shell.app.close()
})

test('production app shell enforces auth and admin boundaries across mounted plugins', async () => {
  const source = { getCredential: async () => ({ clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }) }
  const shell = createAppShell({ db, audit, runner, resolver, adapters: [createRunnerTestAdapter(source)], environment: {} })
  try {
    // Anonymous caller rejected on protected API and redirected on admin pages
    expect((await shell.app.inject({ url: '/v1/admin/tools' })).statusCode).toBe(401)
    expect((await shell.app.inject({ url: '/admin/tools', headers: { host: 'localhost' } })).statusCode).toBe(303)

    // Ordinary user rejected on admin API even with valid bearer token
    expect((await shell.app.inject({ url: '/v1/admin/tools', headers: { authorization: `Bearer ${userToken}` } })).statusCode).toBe(403)

    // Admin without reauth ticket rejected on admin API
    expect((await shell.app.inject({ url: '/v1/admin/tools', headers: { authorization: `Bearer ${adminToken}` } })).statusCode).toBe(401)

    // Browser session cookie without CSRF rejected on admin mutation
    const session = createBrowserSession(db, 'admin-1', 'CANARY-csrf')
    const noCsrf = await shell.app.inject({ method: 'PATCH', url: '/v1/admin/tools/falcon-axi',
      headers: { host: 'localhost', origin: 'http://localhost', cookie: `artium-session=${session.id}` },
      payload: { enabled: false, expectedRevision: 1 } })
    expect(noCsrf.statusCode).toBe(403)
  } finally {
    await shell.app.close()
  }
})
