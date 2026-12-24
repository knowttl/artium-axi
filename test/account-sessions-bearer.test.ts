import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { browserCookie } from '../src/server/auth/browser.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { exchangeDelegation, issueLoginTokens } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 4).toString('base64') })
const aliceId = '00000000-0000-4000-8000-000000000010'
const bobId = '00000000-0000-4000-8000-000000000011'

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-account-bearer-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('${aliceId}', 'alice', 'Alice', 'x', 0, 0, 0, 'synthetic-development-user');
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('${bobId}', 'bob', 'Bob', 'x', 0, 0, 0, 'synthetic-development-user');
  `)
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
  })
  app = shell.app
  await app.ready()
})

afterEach(async () => {
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('non-admin Bearer token lists, revokes one, and revokes all own sessions without CSRF_INVALID, leaving other users untouched', async () => {
  const alice1 = issueLoginTokens(db, aliceId)
  const alice2 = issueLoginTokens(db, aliceId)
  const bob1 = issueLoginTokens(db, bobId)
  if (alice1.status !== 'authenticated' || alice2.status !== 'authenticated' || bob1.status !== 'authenticated') {
    throw new Error('expected authenticated')
  }

  const listRes = await app.inject({
    method: 'GET',
    url: '/v1/account/sessions',
    headers: { authorization: `Bearer ${alice1.accessToken}` },
  })
  expect(listRes.statusCode).toBe(200)
  const sessions = listRes.json().sessions as { id: string, current: boolean }[]
  expect(sessions).toHaveLength(2)
  const otherSession = sessions.find(s => !s.current)!
  expect(otherSession).toBeDefined()

  const revokeOne = await app.inject({
    method: 'POST',
    url: `/v1/account/sessions/${otherSession.id}/revoke`,
    headers: { authorization: `Bearer ${alice1.accessToken}` },
    payload: {},
  })
  expect(revokeOne.statusCode).toBe(200)
  expect(revokeOne.json()).toEqual({ revoked: true })

  const listAfterOne = await app.inject({
    method: 'GET',
    url: '/v1/account/sessions',
    headers: { authorization: `Bearer ${alice1.accessToken}` },
  })
  expect(listAfterOne.json().sessions).toHaveLength(1)

  const revokeAll = await app.inject({
    method: 'POST',
    url: '/v1/account/sessions/revoke',
    headers: { authorization: `Bearer ${alice1.accessToken}` },
    payload: {},
  })
  expect(revokeAll.statusCode).toBe(200)
  expect(revokeAll.json()).toEqual({ revoked: true })

  const aliceAfterAll = await app.inject({
    method: 'GET',
    url: '/v1/account/sessions',
    headers: { authorization: `Bearer ${alice1.accessToken}` },
  })
  expect(aliceAfterAll.statusCode).toBe(401)

  const bobList = await app.inject({
    method: 'GET',
    url: '/v1/account/sessions',
    headers: { authorization: `Bearer ${bob1.accessToken}` },
  })
  expect(bobList.statusCode).toBe(200)
  expect(bobList.json().sessions).toHaveLength(1)
})

test('delegated tokens are denied with DELEGATED_SCOPE_DENIED and denial audit, while cookie sessions keep strict Origin/CSRF checks', async () => {
  const created = createDelegation(db, 'synthetic-development-user', {
    label: 'Delegated',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  const delegatedToken = exchangeDelegation(db, created.token).accessToken

  const beforeDenials = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = 'DELEGATED_SCOPE_DENIED'").get() as { n: number }).n
  const delList = await app.inject({
    method: 'GET',
    url: '/v1/account/sessions',
    headers: { authorization: `Bearer ${delegatedToken}` },
  })
  expect(delList.statusCode).toBe(403)
  expect(delList.json().error.code).toBe('DELEGATED_SCOPE_DENIED')
  const afterDenials = (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'denial' AND outcome = 'DELEGATED_SCOPE_DENIED'").get() as { n: number }).n
  expect(afterDenials).toBeGreaterThan(beforeDenials)

  const browserSession = createBrowserSession(db, aliceId, 'CANARY-csrf-token')
  const cookieWithoutOrigin = await app.inject({
    method: 'POST',
    url: '/v1/account/sessions/revoke',
    headers: {
      host: 'localhost',
      cookie: `${browserCookie}=${browserSession.id}; _csrf=CANARY-csrf-token`,
    },
    payload: {},
  })
  expect(cookieWithoutOrigin.statusCode).toBe(403)
  expect(cookieWithoutOrigin.json().error.code).toBe('CSRF_INVALID')
})
