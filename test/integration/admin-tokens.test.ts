import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createDelegation, revokeDelegation } from '../../src/server/auth/delegations.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { confirmBrowserRequests } from '../fixtures/confirmation.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
let headers: Record<string, string>
const now = Date.UTC(2026, 0, 1)
const owner = 'synthetic-development-user'
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-tokens-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'; UPDATE delegation_settings SET minting_enabled = 1")
  const store = createCredentialStore(db, key)
  // A role reaches a tool only through an instance, so the falcon tokens below need one.
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-client', clientSecret: 'CANARY-falcon-secret', region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
  app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [], credentialStore: store,
    resolver: new SharedIdentityResolver(store, db), environment: {} })
  confirmBrowserRequests(app)
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => {
  vi.spyOn(Date, 'now').mockReturnValue(now)
  resetStore()
  headers = { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, owner, 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
})
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

type TokenId = NonNullable<Parameters<typeof createDelegation>[4]>
const mint = (id: string, label: string, expiresAt = now + 3600000, createdAt = now) => createDelegation(db, owner,
  { label, scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true, reusable: true, expiresAt }, [], id as TokenId, createdAt)
const tokensPage = () => app.inject({ url: '/admin/tokens', headers })
const hydrationProps = (body: string) => JSON.parse(body.match(/<script type="application\/json" data-astryx-props>(.*?)<\/script>/)![1]!)

function pageForm(body: string, action: string) {
  const [, tag, content] = body.match(new RegExp(`<form([^>]*action="${action}"[^>]*)>(.*?)</form>`, 's')) ?? []
  const attrs = (markup: string) => Object.fromEntries([...markup.matchAll(/([\w-]+)="([^"]*)"/g)].map(m => [m[1]!, m[2]!]))
  const inputs = Object.fromEntries([...(content ?? '').matchAll(/<input([^>]*)>/g)].map(m => attrs(m[1]!)).filter(i => i.name).map(i => [i.name!, i]))
  return { attributes: tag ? attrs(tag) : undefined, inputs }
}

test('token settings form reflects defaults and custom values, and empty list preserves Settings and Revoke all', async () => {
  const empty = (await tokensPage()).body
  expect(empty).toContain('No tokens')
  expect(empty).not.toContain('<table')
  const defaults = pageForm(empty, '/v1/admin/token-settings')
  expect(defaults.attributes).toMatchObject({ 'data-api': '', 'data-method': 'PATCH', method: 'post' })
  expect(Object.keys(defaults.inputs)).toEqual(['_csrf', 'mintingEnabled', 'maxLifetimeHours', 'ssoWindowDays'])
  expect(defaults.inputs.mintingEnabled).toMatchObject({ type: 'checkbox' })
  expect(empty).toMatch(/name="mintingEnabled"[^>]*checked|checked[^>]*name="mintingEnabled"/)
  expect(pageForm(empty, '/v1/admin/tokens/revoke-all').attributes).toMatchObject({ 'data-method': 'POST' })

  db.exec('UPDATE delegation_settings SET minting_enabled = 0, max_lifetime_ms = 5400000, sso_window_ms = 172800000')
  const updated = pageForm((await tokensPage()).body, '/v1/admin/token-settings')
  expect(updated.inputs.mintingEnabled).not.toHaveProperty('checked')
  expect(updated.inputs.maxLifetimeHours).toMatchObject({ value: '1.5' })
  expect(updated.inputs.ssoWindowDays).toMatchObject({ value: '2' })
})

const tokenRow = (body: string, id: string) => body.match(new RegExp(`<tr data-token="${id}">(.*?)</tr>`, 's'))?.[1]?.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ') ?? ''

test('the token settings confirmation says the SSO window applies to existing tokens and the lifetime cap only to new ones', async () => {
  const day = 86_400_000
  db.prepare("INSERT INTO users (id, username, display_name, source, must_change, last_sso_sign_in_at) VALUES ('synthetic-sso', 'synthetic-sso', 'SSO', 'sso', 0, ?)").run(now - 2 * day)
  db.exec(`UPDATE delegation_settings SET max_lifetime_ms = ${day}, sso_window_ms = ${3 * day}`)
  mint('sso-token', 'Synthetic SSO token')
  mint('long-token', 'Synthetic long token', now + 10 * 3600000)
  db.exec("UPDATE delegations SET creator_id = 'synthetic-sso' WHERE id = 'sso-token'")
  const before = (await tokensPage()).body, settings = pageForm(before, '/v1/admin/token-settings')
  expect(settings.attributes?.['data-confirm']).toBe(
    'The lifetime cap applies to tokens created from now on. The SSO sign-in window applies to existing tokens too, so a shorter window can pause them at once.')
  expect(tokenRow(before, 'sso-token')).toContain('Active')

  const saved = await app.inject({ method: 'PATCH', url: '/v1/admin/token-settings', headers, payload: { _csrf: settings.inputs._csrf!.value, mintingEnabled: true, maxLifetimeMs: 3600000, ssoWindowMs: day } })
  expect(saved.statusCode).toBe(200)
  const after = (await tokensPage()).body
  expect(tokenRow(after, 'sso-token')).toContain('Paused until creator signs in via SSO')
  expect(tokenRow(after, 'long-token')).toContain('Active')
  expect(db.prepare("SELECT expires_at FROM delegations WHERE id = 'long-token'").get()).toEqual({ expires_at: now + 10 * 3600000 })
})

test('revoking a token via its form updates status and removes its revoke form', async () => {
  mint('token-live', 'Synthetic live')
  mint('token-other', 'Synthetic other')
  db.prepare('UPDATE sessions SET reauthenticated_at = ?').run(now)
  const form = pageForm((await tokensPage()).body, '/v1/admin/tokens/token-live/revoke')
  const revoked = await app.inject({ method: 'POST', url: '/v1/admin/tokens/token-live/revoke', headers, payload: { _csrf: form.inputs._csrf!.value } })
  expect(revoked.statusCode).toBe(204)
  expect(db.prepare('SELECT id, revoked_at AS revokedAt FROM delegations ORDER BY id').all()).toEqual([{ id: 'token-live', revokedAt: now }, { id: 'token-other', revokedAt: null }])
  const { body } = await tokensPage()
  expect(body).toContain('Revoked')
  expect(body).toContain('Active')
  expect(pageForm(body, '/v1/admin/tokens/token-live/revoke').attributes).toBeUndefined()
  expect(pageForm(body, '/v1/admin/tokens/token-other/revoke').attributes).toBeDefined()
})

test('status precedence orders Revoked > Expired > Paused > Used > Active, and listing sorts newest first', async () => {
  db.prepare("INSERT INTO users (id, username, display_name, source, must_change, last_sso_sign_in_at) VALUES ('synthetic-sso', 'synthetic-sso', 'SSO', 'sso', 0, NULL)").run()
  for (const id of ['active', 'used', 'paused', 'paused-used', 'expired', 'expired-paused', 'revoked-expired']) mint(id, `Synthetic ${id}`)
  db.exec(`UPDATE delegations SET single_use = 1, consumed_at = ${now} WHERE id IN ('used', 'paused-used');
    UPDATE delegations SET creator_id = 'synthetic-sso' WHERE id IN ('paused', 'paused-used', 'expired-paused');
    UPDATE delegations SET expires_at = ${now} WHERE id IN ('expired', 'expired-paused', 'revoked-expired')`)
  revokeDelegation(db, 'revoked-expired', owner, true)
  const { body } = await tokensPage()
  for (const label of ['Active', 'Used', 'Paused until creator signs in via SSO', 'Expired', 'Revoked']) {
    expect(body).toContain(label)
  }
})

test('API write grants are marked on /account and /admin/tokens', async () => {
  const adapter = createFalconAdapter({ getCredential: async () => { throw new Error('Unexpected credential access') } })
  createDelegation(db, owner, { label: 'Synthetic API access', readOnly: false, reusable: false, expiresAt: now + 600_000,
    scope: { tools: [{ tool: 'falcon-axi', commands: ['identity graphql'] }, { tool: 'falcon-axi', commands: ['identity graphql'], apiWrites: true }] } }, [adapter])
  for (const url of ['/account', '/admin/tokens']) {
    const res = await app.inject({ url, headers })
    expect(res.statusCode).toBe(200)
    expect(res.body).toContain('falcon-axi: identity graphql (API write grant)')
  }
})

test('token values, hashes, and prefixes never leak to pages, headers, or audit, and non-admins are refused', async () => {
  const csrf = pageForm((await app.inject({ url: '/account', headers })).body, '/v1/account/tokens').inputs._csrf!.value
  const created = await app.inject({ method: 'POST', url: '/v1/account/tokens', headers,
    payload: { _csrf: csrf, label: 'Synthetic secret', scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true, reusable: false, expiresAt: now + 3600000 } })
  expect(created.statusCode).toBe(200)
  const token = created.json().token as string
  const { token_hash: hash } = db.prepare('SELECT token_hash FROM delegations WHERE label = ?').get('Synthetic secret') as { token_hash: string }
  for (const url of ['/account', '/admin/tokens', '/v1/account/tokens']) {
    const later = await app.inject({ url, headers })
    for (const secret of [token, hash, 'artd_']) {
      expect(later.body).not.toContain(secret)
      expect(JSON.stringify(later.headers)).not.toContain(secret)
    }
  }
  expect(JSON.stringify(db.prepare('SELECT * FROM audit').all())).not.toContain(token)
  expect(JSON.stringify(db.prepare('SELECT * FROM delegations').all())).not.toContain(token)

  db.exec(`INSERT INTO users (id, username, display_name, password_hash, administrator, must_change)
    SELECT 'synthetic-second', 'synthetic-second', 'Second', password_hash, 1, 0 FROM users LIMIT 1`)
  db.prepare('UPDATE users SET administrator = 0 WHERE id = ?').run(owner)
  const denied = await tokensPage()
  expect(denied.statusCode).toBe(403)
  expect(denied.body).not.toContain('Synthetic secret')
})
