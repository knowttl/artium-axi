import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { browserCookie } from '../src/server/auth/browser.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { seedToolUser } from './fixtures/tokens.js'

// What the pages say about a local password, next to what the real sign-in route does with that password, with an SSO provider on and off.

type Element = DefaultTreeAdapterMap['element']
type Person = { id: string, revision: number }
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
const admin = 'synthetic-development-user', temporary = 'CANARY-temporary-password-1', replaced = 'CANARY-temporary-password-2'
const users = '/v1/admin/users', addUser = '/admin/users?sheet=add-user', needsBreakGlass = 'While an SSO provider is enabled, this password signs them in only after they become a break-glass admin.'
let directory: string, db: ReturnType<typeof openStore>, app: ReturnType<typeof createAppShell>['app'], bearer: Record<string, string>, reset: () => void

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-local-user-texts-'))
  db = openStore(join(directory, 'artium.db'), key); await seedToolUser(db)
  db.exec(`UPDATE users SET administrator = 1, break_glass = 1 WHERE id = '${admin}'; INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('idp', 'Synthetic IdP', 'oidc', 'https://idp.example.test', 0)`)
  const store = createCredentialStore(db, key)
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [], credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {}, sshHosts: new SshHosts(db, key) }).app
  await app.ready()
  const password = 'CANARY-local-password', login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password } })
  const authorization = `Bearer ${login.json().accessToken as string}`
  bearer = { authorization, 'x-artium-reauth-ticket': (await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers: { authorization }, payload: { password } })).json().ticket as string }
  reset = createStoreSnapshot(db)
})
beforeEach(() => reset())
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const setSso = (enabled: boolean) => db.prepare("UPDATE sso_providers SET enabled = ? WHERE id = 'idp'").run(Number(enabled))
async function send(method: 'POST' | 'PATCH', url: string, payload: Record<string, unknown>, extra: Record<string, string> = {}) {
  const r = await app.inject({ method, url, headers: { ...bearer, ...extra }, payload }); expect(r.statusCode, r.body).toBeLessThan(300); return r.json()
}
/** Saves a change of a person the way the page does: the effect first, then the change with its fingerprint. */
async function save(method: 'POST' | 'PATCH', url: string, body: Record<string, unknown>, extra = {}): Promise<Person> {
  return send(method, url, { ...body, accessFingerprint: (await send('POST', `${url}/preview/${method.toLowerCase()}`, body)).fingerprint }, extra)
}
const create = (administrator = false) => save('POST', users, { username: 'tess', displayName: 'Tess', temporaryPassword: temporary, administrator, roleIds: [] })
async function signIn(password: string): Promise<string> {
  const r = (await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'tess', password } })).json()
  return r.error?.code ?? r.status
}

const nodes = (node: DefaultTreeAdapterMap['node']): Element[] => [...'tagName' in node ? [node] : [], ...'childNodes' in node ? node.childNodes.flatMap(nodes) : []]
const attribute = (element: Element, name: string) => element.attrs.find(a => a.name === name)?.value
const words = (element: Element): string => element.childNodes.map(c => 'value' in c ? c.value : 'tagName' in c ? words(c) : '').join(' ').replace(/\s+/g, ' ').trim()
async function dialog(url: string, title: string) {
  const r = await app.inject({ url, headers: { host: 'localhost', cookie: `${browserCookie}=${createBrowserSession(db, admin, 'CANARY-csrf').id}; _csrf=CANARY-csrf` } }); expect(r.statusCode, r.body).toBe(200)
  const form = nodes(parse(r.body)).find(e => attribute(e, 'data-confirm-title') === title)!
  return { consequence: attribute(form, 'data-confirm')!, form: words(form) }
}

test('Add user promises the temporary password works only while the sign-in route takes it', async () => {
  setSso(false); await create()
  expect((await dialog(addUser, 'Add this local user?')).consequence).toContain('They can sign in with the temporary password and must replace it first.')
  expect(await signIn(temporary)).toBe('password-change-required')

  setSso(true)
  const { consequence } = await dialog(addUser, 'Add this local user?')
  expect(consequence).toContain(needsBreakGlass); expect(consequence).not.toContain('can sign in')
  expect(await signIn(temporary)).toBe('SIGN_IN_FAILED')
})

test('a new administrator is refused with SSO on until they are a break-glass admin, as the text says', async () => {
  setSso(true); const { id, revision } = await create(true)
  expect(await signIn(temporary)).toBe('SIGN_IN_FAILED')
  await save('PATCH', `${users}/${id}`, { breakGlass: true, expectedRevision: revision }, { 'x-artium-confirm-name': 'tess' })
  expect(await signIn(temporary)).toBe('password-change-required')
  const { consequence, form } = await dialog(`/admin/users/${id}`, 'Reset tess’s password?')
  expect([consequence, form].join(' ')).not.toContain(needsBreakGlass)
  expect(consequence).toContain('they must change the temporary password on next sign-in')
})

test('Reset password says when the new password is refused', async () => {
  const { id } = await create(), page = `/admin/users/${id}`, title = 'Reset tess’s password?'
  await send('POST', `${users}/${id}/password-reset`, { temporaryPassword: replaced })
  const off = await dialog(page, title)
  expect([off.consequence, off.form].join(' ')).not.toContain(needsBreakGlass)
  expect(await signIn(replaced)).toBe('password-change-required')

  setSso(true); const on = await dialog(page, title)
  for (const text of [on.consequence, on.form]) { expect(text).toContain(needsBreakGlass); expect(text).not.toContain('next sign-in') }
  expect(await signIn(replaced)).toBe('SIGN_IN_FAILED')
})

test('Enable access promises no sign-in that is still refused', async () => {
  const created = await create(), page = `/admin/users/${created.id}`, enable = 'Enable tess?'
  const { revision } = await save('PATCH', `${users}/${created.id}`, { enabled: false, expectedRevision: created.revision }, { 'x-artium-confirm-name': 'tess' })
  expect(await signIn(temporary)).toBe('SIGN_IN_FAILED')
  expect((await dialog(page, enable)).consequence).toBe('Their account is no longer disabled. Revoked sessions stay signed out.')
  setSso(true)
  expect((await dialog(page, enable)).consequence).toContain(needsBreakGlass)
  await save('PATCH', `${users}/${created.id}`, { enabled: true, expectedRevision: revision })
  expect(await signIn(temporary)).toBe('SIGN_IN_FAILED')
  setSso(false); expect(await signIn(temporary)).toBe('password-change-required')
})

test('Enable access says only that the account is no longer disabled, because a lockout still refuses the sign-in', async () => {
  const created = await create(), page = `/admin/users/${created.id}`
  const { revision } = await save('PATCH', `${users}/${created.id}`, { enabled: false, expectedRevision: created.revision }, { 'x-artium-confirm-name': 'tess' })
  db.prepare('UPDATE users SET locked_until = ? WHERE id = ?').run(Date.now() + 3_600_000, created.id)
  const r = await app.inject({ url: page, headers: { host: 'localhost', cookie: `${browserCookie}=${createBrowserSession(db, admin, 'CANARY-csrf').id}; _csrf=CANARY-csrf` } })
  expect(words(nodes(parse(r.body)).find(e => e.tagName === 'main')!)).toContain('Their account is no longer disabled. Revoked sessions stay signed out.')
  expect((await dialog(page, 'Enable tess?')).consequence).toBe('Their account is no longer disabled. Revoked sessions stay signed out.')
  await save('PATCH', `${users}/${created.id}`, { enabled: true, expectedRevision: revision })
  expect(await signIn(temporary)).toBe('ACCOUNT_LOCKED')
})
