import { generateKeyPairSync } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { replaceRoleAccess, setPersonRole } from '../src/server/store/role-access.js'
import { accessFingerprintOf, adminId, auditRows, Browser, cliHeaders, createIntakeServer, csrfOf, falconCreate, otherAdminId, pollIntake, startIntake, type IntakeServer } from './fixtures/secret-intake.js'
import { seedBrowserSso } from './fixtures/sso.js'

let server: IntakeServer
beforeEach(async () => { server = await createIntakeServer() })
afterEach(async () => { vi.useRealTimers(); await server.close() })

const secret = 'CANARY-intake-client-secret'
const instances = () => server.store.listInstances('falcon-axi')
const stored = () => server.store.readCredential(instances()[0]!) as Record<string, unknown>
const writes = () => auditRows(server).filter(r => r.event === 'admin-change' && r.action === 'create-instance')
const signedIn = () => new Browser(server).signIn()

function databaseBytes(): string {
  server.db.pragma('wal_checkpoint(TRUNCATE)')
  return readFileSync(server.databasePath).toString('latin1')
}

test('the same administrator submits the secret, it is stored encrypted and only public metadata comes back', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
  const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
  expect(page.statusCode).toBe(200)
  expect(page.headers['cache-control']).toBe('no-store')
  expect(page.body).toContain('192.0.2.44')
  expect(page.body).toContain('falcon-axi/prod')
  expect([...page.body.matchAll(/ name="([^"]+)"/g)].map(m => m[1]!).filter(n => n.startsWith('secret.') || n === 'clientId')).toEqual(['secret.clientSecret'])
  const submitted = await browser.submit(started.userCode, { clientSecret: secret })
  expect(submitted.statusCode, submitted.body).toBe(200)
  expect(submitted.body).toContain('Secrets saved')
  expect(stored()).toMatchObject({ clientId: 'synthetic-client', clientSecret: secret })
  const polled = await pollIntake(server, headers, started.intakeToken)
  expect(polled.json()).toMatchObject({ status: 'completed', result: { tool: 'falcon-axi', name: 'prod', configured: true, metadata: { clientId: 'synthetic-client' } } })
  expect(writes()).toEqual([expect.objectContaining({ user_id: adminId, client_address: '198.51.100.7' })])
  expect(auditRows(server)).toContainEqual(expect.objectContaining({ action: 'secret-intake-complete', arguments: JSON.stringify({ requestingAddress: '192.0.2.44' }) }))
  for (const text of [submitted.body, page.body, polled.body, JSON.stringify(auditRows(server)), databaseBytes()]) expect(text).not.toContain(secret)
})

test('a replayed submit or reused code reports completion without writing again', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
  const csrf = csrfOf(await browser.get(`/admin/secret-intake?code=${started.userCode}`))
  const fields = { _csrf: csrf, code: started.userCode, 'secret.clientSecret': secret }
  expect((await browser.confirmAccess(started.userCode, await browser.post('/admin/secret-intake', fields))).statusCode).toBe(200)
  const revision = instances()[0]!.revision
  const replay = await browser.post('/admin/secret-intake', { ...fields, 'secret.clientSecret': 'CANARY-replayed' })
  expect(replay.statusCode).toBe(200)
  expect(replay.body).toContain('Secrets saved')
  const reused = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
  expect(reused.body).not.toContain('secret.clientSecret')
  expect(instances()[0]!.revision).toBe(revision)
  expect(writes()).toHaveLength(1)
  for (let index = 0; index < 2; index++) {
    expect((await pollIntake(server, headers, started.intakeToken)).json()).toMatchObject(index === 0 ? { status: 'completed' } : { error: { code: 'INTAKE_POLL_LIMITED' } })
  }
})

test('two simultaneous submits for one code perform exactly one write', async () => {
  const headers = cliHeaders(server), browser = await signedIn()
  const started = await startIntake(server, headers, { target: { kind: 'user-create' }, nonSecretFields: { username: 'intake-user', displayName: 'Intake User', administrator: false, roleIds: [] } })
  const csrf = csrfOf(await browser.get(`/admin/secret-intake?code=${started.userCode}`))
  const fields = { _csrf: csrf, code: started.userCode, 'secret.temporaryPassword': 'CANARY-temporary-password' }
  const responses = await Promise.all([browser.post('/admin/secret-intake', fields), browser.post('/admin/secret-intake', fields)])
  expect(responses.map(r => r.statusCode).sort()).toEqual([200, 409])
  expect(responses.find(r => r.statusCode === 409)!.body).toContain('already being submitted')
  expect(auditRows(server).filter(r => r.action === 'create-user')).toHaveLength(1)
  expect(server.db.prepare("SELECT COUNT(*) AS n FROM users WHERE username = 'intake-user'").get()).toEqual({ n: 1 })
})

test('a revision conflict fails the intake with no partial write', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
  server.db.exec("UPDATE tools SET revision = revision + 1 WHERE name = 'falcon-axi'")
  const submitted = await browser.submit(started.userCode, { clientSecret: secret })
  expect(submitted.statusCode).toBe(409)
  expect(submitted.body).toContain('Nothing was saved')
  expect(submitted.body).not.toContain(secret)
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'failed', errorCode: 'REVISION_CONFLICT' })
  expect(instances()).toEqual([])
  expect(writes()).toEqual([])
})

test('validation errors keep the intake pending for five attempts without echoing the secret', async () => {
  const headers = cliHeaders(server), browser = await signedIn()
  const started = await startIntake(server, headers, { target: { kind: 'user-create' }, nonSecretFields: { username: 'long-user', displayName: 'Long', administrator: false, roleIds: [] } })
  const tooLong = 'CANARY-too-long'.repeat(60)
  for (let attempt = 1; attempt <= 5; attempt++) {
    const submitted = await browser.submit(started.userCode, { temporaryPassword: tooLong })
    expect(submitted.statusCode, `attempt ${attempt}`).toBe(400)
    expect(submitted.body).not.toContain('CANARY')
    expect(submitted.body.includes('secret.temporaryPassword')).toBe(attempt < 5)
  }
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'failed', errorCode: 'PASSWORD_INVALID' })
  expect(server.db.prepare("SELECT COUNT(*) AS n FROM users WHERE username = 'long-user'").get()).toEqual({ n: 0 })
})

test('an empty submission is a validation error and keeps the intake pending', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
  const empty = await browser.submit(started.userCode, {})
  expect(empty.statusCode).toBe(400)
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'pending' })
  expect((await browser.submit(started.userCode, { clientSecret: secret })).statusCode).toBe(200)
})

test('a different administrator gets 403 with a denial audit row and cannot write', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server))
  const other = await new Browser(server, '203.0.113.9').signIn('other-admin')
  const page = await other.get(`/admin/secret-intake?code=${started.userCode}`)
  expect(page.statusCode).toBe(403)
  expect(page.body).not.toContain('secret.clientSecret')
  const csrf = csrfOf(await other.get('/account'))
  const submitted = await other.post('/admin/secret-intake', { _csrf: csrf, code: started.userCode, 'secret.clientSecret': secret })
  expect(submitted.statusCode).toBe(403)
  expect(auditRows(server).filter(r => r.event === 'denial' && r.user_id === otherAdminId && r.outcome === 'ADMIN_REQUIRED')).toHaveLength(2)
  expect(instances()).toEqual([])
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'pending' })
})

test('submit requires the CSRF token and the same origin', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
  const csrf = csrfOf(await browser.get(`/admin/secret-intake?code=${started.userCode}`))
  const fields = { code: started.userCode, 'secret.clientSecret': secret }
  for (const [body, extra] of [[fields, {}], [{ ...fields, _csrf: 'forged' }, {}], [{ ...fields, _csrf: csrf }, { origin: 'http://attacker.example' }]] as const) {
    const submitted = await browser.post('/admin/secret-intake', body, extra)
    expect(submitted.statusCode).toBe(403)
    expect(submitted.body).toContain('form token or request origin is invalid')
  }
  expect(instances()).toEqual([])
})

test('code entry and submit are rate limited per IP without consuming the intake', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
  const csrf = csrfOf(await browser.get(`/admin/secret-intake?code=${started.userCode}`))
  for (let index = 1; index < 30; index++) expect((await browser.get('/admin/secret-intake?code=AAAA-AAAA')).statusCode).toBe(400)
  const entry = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
  expect(entry.statusCode).toBe(429)
  const submitted = await browser.post('/admin/secret-intake', { _csrf: csrf, code: started.userCode, 'secret.clientSecret': secret })
  expect(submitted.statusCode).toBe(429)
  expect(instances()).toEqual([])
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'pending' })
})

test('signed-out and stale browsers go through login and reauth back to the same code', async () => {
  const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server))
  const browser = new Browser(server), target = `/admin/secret-intake?code=${started.userCode}`
  const redirected = await browser.get(target)
  expect([redirected.statusCode, redirected.headers.location]).toEqual([303, `/login?returnTo=${encodeURIComponent(target)}`])
  const login = await browser.get(String(redirected.headers.location))
  expect(login.body).toContain(`name="returnTo" value="${target}"`)
  const signedInResponse = await browser.post('/login', { _csrf: csrfOf(login), username: 'synthetic-user', password: 'CANARY-local-password', returnTo: target })
  expect([signedInResponse.statusCode, signedInResponse.headers.location]).toEqual([303, target])
  server.db.exec('UPDATE sessions SET reauthenticated_at = 0')
  const stale = await browser.get(target)
  expect([stale.statusCode, stale.headers.location]).toEqual([303, `/reauth?returnTo=${encodeURIComponent(target)}`])
  const reauth = await browser.get(String(stale.headers.location))
  const confirmed = await browser.post('/reauth', { _csrf: csrfOf(reauth), password: 'CANARY-local-password', returnTo: target })
  expect([confirmed.statusCode, confirmed.headers.location]).toEqual([303, target])
  expect((await browser.get(target)).body).toContain('secret.clientSecret')
})

test('returnTo accepts only the intake page on this server', async () => {
  const browser = new Browser(server)
  for (const returnTo of ['https://attacker.example/', '//attacker.example/', '/admin/users', '/admin/secret-intake?code=AAAA-AAAA&next=//x']) {
    expect((await browser.get(`/login?returnTo=${encodeURIComponent(returnTo)}`)).statusCode, returnTo).toBe(400)
  }
})

test('the page without a code asks for one and discloses nothing', async () => {
  const page = await new Browser(server).get('/admin/secret-intake')
  expect(page.statusCode).toBe(200)
  expect(page.body).toContain('name="code"')
})

test('every supported target is written through its existing admin route', async () => {
  const headers = cliHeaders(server), browser = await signedIn()
  const complete = async (payload: Record<string, unknown>, secrets: Record<string, string>) => {
    const started = await startIntake(server, headers, payload)
    const submitted = await browser.submit(started.userCode, secrets)
    expect(submitted.statusCode, `${JSON.stringify(payload.target)} ${submitted.body}`).toBe(200)
    const polled = (await pollIntake(server, headers, started.intakeToken)).json()
    expect(polled.status).toBe('completed')
    for (const value of Object.values(secrets)) expect(JSON.stringify(polled)).not.toContain(value)
    return polled.result as Record<string, unknown>
  }
  const toolRevision = () => (server.db.prepare("SELECT revision FROM tools WHERE name = 'falcon-axi'").get() as { revision: number }).revision
  await complete(falconCreate(server), { clientSecret: secret })
  const current = () => ({ expectedId: instances()[0]!.id, expectedRevision: instances()[0]!.revision, expectedToolRevision: toolRevision() })
  await complete({ target: { kind: 'tool-instance-save', tool: 'falcon-axi', name: 'prod' }, nonSecretFields: { clientId: 'synthetic-client', region: 'us-1' }, ...current() }, { clientSecret: 'CANARY-saved-secret' })
  expect(stored().clientSecret).toBe('CANARY-saved-secret')
  await complete({ target: { kind: 'tool-instance-replace', tool: 'falcon-axi', name: 'prod' }, nonSecretFields: { clientId: 'replaced-client', region: 'us-2' }, ...current() }, { clientSecret: 'CANARY-replaced-secret' })
  expect(stored()).toMatchObject({ clientId: 'replaced-client', clientSecret: 'CANARY-replaced-secret' })
  const { revision: expectedToolRevision } = server.db.prepare("SELECT revision FROM tools WHERE name = 'proxmox-axi'").get() as { revision: number }, pin = { sha256: 'a'.repeat(64), origin: 'https://pve.example.test' }
  await complete({ target: { kind: 'tool-instance-create', tool: 'proxmox-axi', name: 'lab' }, nonSecretFields: { auth: 'api-token', origin: pin.origin, tokenId: 'reader@pve!artium', certificatePin: pin }, expectedToolRevision }, { token: 'CANARY-proxmox-token' })
  expect(server.store.readCredential(server.store.listInstances('proxmox-axi')[0]!)).toMatchObject({ certificatePin: pin, token: 'CANARY-proxmox-token' })

  const created = await server.app.inject({ method: 'POST', url: '/v1/admin/sso/providers', headers, payload: { name: 'Intake OIDC', kind: 'oidc', issuer: 'https://identity.example' } })
  const provider = created.json() as { id: string, revision: number }
  await complete({ target: { kind: 'sso-provider-credential', provider: provider.id }, nonSecretFields: { clientId: 'synthetic-web-client', auth: 'secret' }, expectedRevision: 0, expectedProviderRevision: provider.revision }, { clientSecret: 'CANARY-oidc-secret' })
  expect(server.providerCredentials.read(provider.id)?.value).toMatchObject({ clientSecret: 'CANARY-oidc-secret' })

  const privateKey = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const ssh = await complete({ target: { kind: 'ssh-credential', id: 'intake-key' }, nonSecretFields: {}, expectedRevision: 0 }, { privateKey: privateKey.replaceAll('\n', '\r\n') })
  expect(ssh).toEqual({ id: 'intake-key', revision: 1 })

  const user = await complete({ target: { kind: 'user-create' }, nonSecretFields: { username: 'intake-user', displayName: 'Intake User', administrator: false, roleIds: [] } }, { temporaryPassword: 'CANARY-temporary-password' })
  await complete({ target: { kind: 'user-reset', userId: user.id as string }, nonSecretFields: {} }, { temporaryPassword: 'CANARY-reset-password' })
  const login = await server.app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'intake-user', password: 'CANARY-reset-password' } })
  expect(login.statusCode, login.body).toBe(200)
  expect(databaseBytes()).not.toMatch(/CANARY-(intake|saved|replaced|oidc|temporary|reset)/)
})

test('SSO sign-in and confirmation lead back to the same intake', async () => {
  let fake: Awaited<ReturnType<typeof seedBrowserSso>> | undefined
  await server.close()
  server = await createIntakeServer({ ssoFetch: (url, options) => fake!.fetch(url, options), environment: { ARTIUM_AXI_TRUSTED_PROXIES: '127.0.0.1' } })
  fake = await seedBrowserSso(server.db, server.providerCredentials, 'https://localhost/auth/sso/synthetic-entra/callback')
  try {
    server.db.exec("UPDATE users SET administrator = 1 WHERE id = 'synthetic-browser-sso'")
    const headers = cliHeaders(server, 'synthetic-browser-sso'), started = await startIntake(server, headers, falconCreate(server))
    const target = `/admin/secret-intake?code=${started.userCode}`, encoded = encodeURIComponent(target), https = { host: 'localhost', 'x-forwarded-proto': 'https' }
    const cookies = new Map<string, string>()
    const visit = async (url: string) => {
      const response = await server.app.inject({ url, headers: { ...https, cookie: [...cookies].map(([k, v]) => `${k}=${v}`).join('; ') } })
      for (const raw of [response.headers['set-cookie'] ?? []].flat()) {
        const [name, value] = String(raw).split(';')[0]!.split('=')
        if (value) cookies.set(name!, value)
      }
      return response
    }
    const roundTrip = async (url: string) => {
      const started = await visit(url)
      expect(started.statusCode, started.body).toBe(302)
      const authorize = await fake!.fetch(String(started.headers.location), { method: 'GET', headers: {}, body: undefined, redirect: 'manual' } as never)
      const callback = new URL(authorize.headers.get('location')!)
      return visit(callback.pathname + callback.search)
    }
    const link = `/auth/sso/synthetic-entra/start?returnTo=${encoded}`
    expect((await visit(`/login?returnTo=${encoded}`)).body).toContain(link)
    expect((await roundTrip(link)).body).toContain(`href="${target}"`)
    expect((await visit(target)).headers.location).toBe(`/reauth?returnTo=${encoded}`)
    const confirm = `/auth/sso/synthetic-entra/start?reauth=1&returnTo=${encoded}`
    expect((await visit(`/reauth?returnTo=${encoded}`)).body).toContain(confirm.replace('&', '&amp;'))
    fake.configuration.claims = { ...fake.configuration.claims, auth_time: Math.floor(Date.now() / 1000) }
    const confirmed = await roundTrip(confirm)
    expect(confirmed.body).toContain(`href="${target}"`)
    const form = await visit(target)
    const submitted = await server.app.inject({
      method: 'POST', url: '/admin/secret-intake', payload: new URLSearchParams({ _csrf: csrfOf(form), code: started.userCode, 'secret.clientSecret': secret }).toString(),
      headers: { ...https, origin: 'https://localhost', 'x-forwarded-for': '203.0.113.50', 'content-type': 'application/x-www-form-urlencoded', cookie: [...cookies].map(([k, v]) => `${k}=${v}`).join('; ') },
    })
    expect(submitted.statusCode, submitted.body).toBe(200)
    const saved = await server.app.inject({
      method: 'POST', url: '/admin/secret-intake', payload: new URLSearchParams({ _csrf: csrfOf(submitted), code: started.userCode, accessFingerprint: accessFingerprintOf(submitted)! }).toString(),
      headers: { ...https, origin: 'https://localhost', 'x-forwarded-for': '203.0.113.50', 'content-type': 'application/x-www-form-urlencoded', cookie: [...cookies].map(([k, v]) => `${k}=${v}`).join('; ') },
    })
    expect(saved.statusCode, saved.body).toBe(200)
    expect(writes()).toEqual([expect.objectContaining({ client_address: '203.0.113.50' })])
  } finally { await fake.close() }
})

// Proposal section 6.3: every change that can alter access is saved with its preview's fingerprint, and the save shows who it affects before it is confirmed.
describe('access changes', () => {
  beforeEach(() => {
    server.db.exec(`UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'; INSERT INTO roles (id, name) VALUES ('night-shift', 'Night Shift');
      INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES ('synthetic-noor', 'noor.haddad', 'Noor Haddad', 'CANARY-hash', 0), ('synthetic-lee', 'lee.tanaka', 'Lee Tanaka', 'CANARY-hash', 0)`)
    replaceRoleAccess(server.db, 'night-shift', { tools: { 'falcon-axi': { laterLevel: 'read', rawApi: false, instances: {} } }, sshHosts: {} }, null, 1000)
    setPersonRole(server.db, 'synthetic-noor', { roleId: 'night-shift', ruleId: null })
  })
  const text = (body: string) => body.replace(/<[^>]+>/g, ' ').replace(/&#39;|&rsquo;|’/g, "'").replace(/\s+/g, ' ')

  test('a new user, who no role reaches, is saved at once with the preview fingerprint', async () => {
    const headers = cliHeaders(server), browser = await signedIn()
    const started = await startIntake(server, headers, { target: { kind: 'user-create' }, nonSecretFields: { username: 'intake-user', displayName: 'Intake User', administrator: false, roleIds: [] } })
    const submitted = await browser.submit(started.userCode, { temporaryPassword: 'CANARY-temporary-password' })
    expect(submitted.statusCode, submitted.body).toBe(200)
    expect(submitted.body).toContain('Secrets saved')
    expect(server.db.prepare("SELECT COUNT(*) AS n FROM users WHERE username = 'intake-user'").get()).toEqual({ n: 1 })
  })

  test('a new administrator with no role goes to the review step, and is created only once confirmed', async () => {
    const headers = cliHeaders(server), browser = await signedIn(), created = () => server.db.prepare("SELECT administrator FROM users WHERE username = 'intake-admin'").all()
    const started = await startIntake(server, headers, { target: { kind: 'user-create' }, nonSecretFields: { username: 'intake-admin', displayName: 'Intake Admin', administrator: true, roleIds: [] } })
    const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
    const review = await browser.post('/admin/secret-intake', { _csrf: csrfOf(page), code: started.userCode, 'secret.temporaryPassword': 'CANARY-temporary-password' })
    expect(text(review.body)).toContain('Check what this change does to access')
    expect(text(review.body)).toContain('1 person affected gain a new administrator account')
    expect(created()).toEqual([])
    expect((await browser.confirmAccess(started.userCode, review)).body).toContain('Secrets saved')
    expect(created()).toEqual([{ administrator: 1 }])
  })

  test('an instance that a role gives on instances added later shows the people it reaches, and saves only once confirmed', async () => {
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
    const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
    const review = await browser.post('/admin/secret-intake', { _csrf: csrfOf(page), code: started.userCode, 'secret.clientSecret': secret })
    expect(review.statusCode, review.body).toBe(200)
    expect(text(review.body)).toContain('Check what this change does to access')
    expect(text(review.body)).toContain('Noor Haddad noor.haddad')
    expect(text(review.body)).toMatch(/CrowdStrike Falcon prod/)
    expect(review.body).not.toContain(secret)
    expect(instances()).toEqual([])
    expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'pending' })
    expect((await browser.get(`/admin/secret-intake?code=${started.userCode}`)).body).toContain(accessFingerprintOf(review)!)

    const saved = await browser.confirmAccess(started.userCode, review)
    expect(saved.statusCode, saved.body).toBe(200)
    expect(saved.body).toContain('Secrets saved')
    expect(stored()).toMatchObject({ clientSecret: secret })
  })

  test('when who it reaches changes before the confirmation, nothing is saved and the page shows the new effect to confirm again', async () => {
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
    const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
    const review = await browser.post('/admin/secret-intake', { _csrf: csrfOf(page), code: started.userCode, 'secret.clientSecret': secret })
    expect(text(review.body)).not.toContain('Lee Tanaka')
    setPersonRole(server.db, 'synthetic-lee', { roleId: 'night-shift', ruleId: null })
    const stale = await browser.confirmAccess(started.userCode, review)
    expect(stale.statusCode).toBe(409)
    expect(text(stale.body)).toContain('changed since you looked. Nothing was saved.')
    expect(text(stale.body)).toContain('Lee Tanaka lee.tanaka')
    expect(accessFingerprintOf(stale)).not.toBe(accessFingerprintOf(review))
    expect(instances()).toEqual([])
    expect(writes()).toEqual([])
    expect((await browser.confirmAccess(started.userCode, stale)).body).toContain('Secrets saved')
    expect(instances()).toHaveLength(1)
  })

  const review = async (browser: Browser, code: string) => {
    const page = await browser.get(`/admin/secret-intake?code=${code}`)
    return browser.post('/admin/secret-intake', { _csrf: csrfOf(page), code, 'secret.clientSecret': secret })
  }
  const cancel = (headers: Record<string, string>, intakeToken: string) => server.app.inject({ method: 'POST', url: '/v1/admin/secret-intake/cancel', headers, payload: { intakeToken } })

  test('a CLI cancel while the administrator reviews the effect closes the request, so the review can no longer be confirmed', async () => {
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
    const shown = await review(browser, started.userCode)
    expect(text(shown.body)).toContain('Check what this change does to access')
    expect((await cancel(headers, started.intakeToken)).json()).toEqual({ status: 'cancelled' })
    const confirmed = await browser.confirmAccess(started.userCode, shown)
    expect(confirmed.body).not.toContain('Secrets saved')
    expect(instances()).toEqual([])
    expect((await browser.get(`/admin/secret-intake?code=${started.userCode}`)).body).toContain('This request is closed')
    expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'cancelled' })
  })

  test('a request waiting on its review counts toward the 50 open requests', async () => {
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server))
    await review(await signedIn(), started.userCode)
    const create = (index: number) => server.app.inject({ method: 'POST', url: '/v1/admin/secret-intake', headers, payload: falconCreate(server, `lab-${index}`), remoteAddress: `192.0.2.${100 + Math.floor(index / 20)}` })
    for (let index = 0; index < 49; index++) expect((await create(index)).statusCode).toBe(200)
    const capped = await create(49)
    expect([capped.statusCode, capped.json().error.code]).toEqual([429, 'AUTH_RATE_LIMITED'])
  })

  test('a review left past the request lifetime reports expired to the CLI and the browser, and its confirmation saves nothing', async () => {
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
    const shown = await review(browser, started.userCode)
    vi.useFakeTimers({ toFake: ['Date'], now: started.expiresAt })
    expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'expired' })
    expect((await cancel(headers, started.intakeToken)).json()).toEqual({ status: 'expired' })
    const confirmed = await browser.confirmAccess(started.userCode, shown)
    expect(confirmed.statusCode).toBe(400)
    expect(confirmed.body).toContain('secret intake request expired')
    expect(instances()).toEqual([])
  })

  test('an abandoned review is swept from memory without any further request', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] })
    await server.restart()
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
    await review(browser, started.userCode)
    vi.advanceTimersByTime(2 * (started.expiresAt - Date.now()) + 60_000)
    const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
    expect(page.statusCode).toBe(400)
    expect(page.body).toContain('secret intake code is invalid')
  })

  test('the review lists the people a change reaches as the shared confirmation does, folded away past ten people', async () => {
    for (let n = 0; n < 11; n++) {
      server.db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, ?, 'CANARY-hash', 0)").run(`synthetic-${n}`, `person.${n}`, `Person ${n}`)
      setPersonRole(server.db, `synthetic-${n}`, { roleId: 'night-shift', ruleId: null })
    }
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server))
    const shown = await review(await signedIn(), started.userCode)
    expect(text(shown.body)).toContain('13 people affected')
    expect(shown.body).toMatch(/<details><summary>13 people<\/summary><ul class="effect-people">/)
    expect(shown.body).toContain('<li>Noor Haddad <span class="supporting">noor.haddad</span></li>')
  })

  test('cancelling the review saves nothing and closes the request', async () => {
    const headers = cliHeaders(server), started = await startIntake(server, headers, falconCreate(server)), browser = await signedIn()
    const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
    const review = await browser.post('/admin/secret-intake', { _csrf: csrfOf(page), code: started.userCode, 'secret.clientSecret': secret })
    const cancelled = await browser.post('/admin/secret-intake', { _csrf: csrfOf(review), code: started.userCode, cancel: '1' })
    expect(cancelled.body).toContain('Nothing was saved')
    expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'cancelled' })
    expect(instances()).toEqual([])
  })
})
