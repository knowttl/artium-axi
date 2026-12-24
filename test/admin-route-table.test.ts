import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { exchangeDelegation, issueLoginTokens } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let registeredRoutes: { method: string, url: string }[]
let adminToken: string
let nonAdminToken: string
let delegatedToken: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 3).toString('base64') })

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-route-table-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
  `)
  registeredRoutes = []
  const store = createCredentialStore(db, key)
  // A role reaches a tool only through an instance, so the falcon tokens below need one.
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-client', clientSecret: 'CANARY-falcon-secret', region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
    onRoute: (method, url) => {
      for (const m of [method].flat()) {
        if (m !== 'HEAD' && m !== 'OPTIONS') registeredRoutes.push({ method: m, url })
      }
    },
  })
  app = shell.app
  await app.ready()

  const adminLogin = issueLoginTokens(db, 'synthetic-development-user')
  if (adminLogin.status !== 'authenticated') throw new Error('expected authenticated')
  adminToken = adminLogin.accessToken

  const userLogin = issueLoginTokens(db, '00000000-0000-4000-8000-000000000010')
  if (userLogin.status !== 'authenticated') throw new Error('expected authenticated')
  nonAdminToken = userLogin.accessToken

  const created = createDelegation(db, 'synthetic-development-user', {
    label: 'Delegated',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  delegatedToken = exchangeDelegation(db, created.token).accessToken
})

afterEach(async () => {
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

function concreteUrl(pattern: string): string {
  return pattern
    .replace(/:id\b/g, '00000000-0000-4000-8000-000000000099')
    .replace(/:sessionId\b/g, '00000000-0000-4000-8000-000000000098')
    .replace(/:tool\b/g, 'falcon-axi')
    .replace(/:name\b/g, 'default')
}

test('every /v1/admin/* route enforces administrator, undelegated session, and reauth ticket with denial audit rows', async () => {
  const adminRoutes = registeredRoutes.filter(route => route.url.startsWith('/v1/admin/'))
  expect(adminRoutes.length).toBeGreaterThan(20)
  expect(adminRoutes.some(route => route.method === 'GET' && route.url === '/v1/admin/overview')).toBe(true)
  expect(adminRoutes.some(route => route.method === 'GET' && route.url === '/v1/admin/tools/:tool/schema')).toBe(true)
  expect(adminRoutes.some(route => route.method === 'GET' && route.url === '/v1/admin/token-settings')).toBe(true)
  expect(adminRoutes.some(route => route.method === 'GET' && route.url === '/v1/admin/sso/providers/schema')).toBe(true)
  expect(adminRoutes.some(route => route.method === 'GET' && route.url === '/v1/admin/sso/role-rules/:id/matches')).toBe(true)

  for (const url of ['/v1/admin/secret-intake', '/v1/admin/secret-intake/poll', '/v1/admin/secret-intake/cancel']) {
    expect(adminRoutes.some(route => route.method === 'POST' && route.url === url), url).toBe(true)
  }

  // The access moves of proposal section 7.3 set where their own verified backup goes, and the restore review works on a store already restored. Neither runs the backup or restore command, and neither does the page that shows the review.
  const accessMoveRoutes = new Set(['/v1/admin/access-migration/backup-directory', '/v1/admin/access-restore/review', '/v1/admin/access-restore/review/resolve', '/v1/admin/access-restore/review/close', '/v1/admin/access-restore/review/close/preview/post', '/admin/access-restore'])
  for (const forbidden of ['backup', 'restore', 'rotate-key', 'recover-admin']) {
    expect(registeredRoutes.some(route => route.url.includes(forbidden) && !accessMoveRoutes.has(route.url)), forbidden).toBe(false)
  }

  for (const route of adminRoutes) {
    const url = concreteUrl(route.url)
    const payload = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(route.method) ? {} : undefined

    const nonAdminBefore = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = 'ADMIN_REQUIRED'").get() as { n: number }).n
    const nonAdminRes = await app.inject({
      method: route.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url,
      headers: { authorization: `Bearer ${nonAdminToken}` },
      payload,
    })
    expect([nonAdminRes.statusCode, nonAdminRes.json().error.code], `non-admin ${route.method} ${route.url}`).toEqual([403, 'ADMIN_REQUIRED'])
    const nonAdminAfter = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = 'ADMIN_REQUIRED'").get() as { n: number }).n
    expect(nonAdminAfter, `non-admin denial audit ${route.method} ${route.url}`).toBeGreaterThan(nonAdminBefore)

    const delegatedBefore = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = 'DELEGATED_SCOPE_DENIED'").get() as { n: number }).n
    const delegatedRes = await app.inject({
      method: route.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url,
      headers: { authorization: `Bearer ${delegatedToken}` },
      payload,
    })
    expect([delegatedRes.statusCode, delegatedRes.json().error.code], `delegated ${route.method} ${route.url}`).toEqual([403, 'DELEGATED_SCOPE_DENIED'])
    const delegatedAfter = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = 'DELEGATED_SCOPE_DENIED'").get() as { n: number }).n
    expect(delegatedAfter, `delegated denial audit ${route.method} ${route.url}`).toBeGreaterThan(delegatedBefore)

    const ticketlessRes = await app.inject({
      method: route.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url,
      headers: { authorization: `Bearer ${adminToken}` },
      payload,
    })
    expect([ticketlessRes.statusCode, ticketlessRes.json().error.code], `ticketless ${route.method} ${route.url}`).toEqual([401, 'REAUTH_REQUIRED'])
  }
})

test('the browser secret intake routes require a signed-in browser and a CSRF token', async () => {
  expect(registeredRoutes.filter(route => route.url === '/admin/secret-intake').map(route => route.method).sort()).toEqual(['GET', 'POST'])

  const page = await app.inject({ url: '/admin/secret-intake?code=AAAA-AAAA', headers: { authorization: `Bearer ${adminToken}` } })
  expect([page.statusCode, page.headers.location]).toEqual([303, `/login?returnTo=${encodeURIComponent('/admin/secret-intake?code=AAAA-AAAA')}`])

  const submitted = await app.inject({ method: 'POST', url: '/admin/secret-intake', headers: { authorization: `Bearer ${adminToken}` }, payload: { code: 'AAAA-AAAA' } })
  expect(submitted.statusCode).toBe(403)
  expect(submitted.body).toContain('form token or request origin is invalid')
})
