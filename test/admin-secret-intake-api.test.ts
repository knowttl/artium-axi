import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { adminId, auditRows, Browser, cliHeaders, createIntakeServer, falconCreate, otherAdminId, pollIntake, startIntake, type IntakeServer } from './fixtures/secret-intake.js'

let server: IntakeServer
beforeEach(async () => { server = await createIntakeServer() })
afterEach(async () => { vi.useRealTimers(); await server.close() })

const credentialCount = () => (server.db.prepare('SELECT COUNT(*) AS n FROM credentials').get() as { n: number }).n
const create = (headers: Record<string, string>, payload: Record<string, unknown>, remoteAddress = '192.0.2.44') =>
  server.app.inject({ method: 'POST', url: '/v1/admin/secret-intake', headers, payload, remoteAddress })

test('create returns a single-use code and token, audits the requesting address and keeps the token out of URLs', async () => {
  const headers = cliHeaders(server)
  const before = Date.now()
  const response = await create(headers, falconCreate(server))
  expect(response.statusCode, response.body).toBe(200)
  expect(response.headers['cache-control']).toBe('no-store')
  const started = response.json()
  expect(started.userCode).toMatch(/^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/)
  expect(Buffer.from(started.intakeToken, 'base64url')).toHaveLength(32)
  expect(started.verificationUri).toMatch(/\/admin\/secret-intake$/)
  expect(started.expiresAt - before).toBeGreaterThanOrEqual(300_000)
  expect(started.expiresAt - before).toBeLessThan(310_000)
  const rows = auditRows(server)
  expect(rows).toContainEqual(expect.objectContaining({ action: 'secret-intake-create', user_id: adminId, target_id: 'falcon-axi/prod', arguments: JSON.stringify({ requestingAddress: '192.0.2.44' }) }))
  expect(JSON.stringify(rows)).not.toContain(started.intakeToken)
  expect((await server.app.inject({ url: `/v1/admin/secret-intake/poll?intakeToken=${started.intakeToken}`, headers })).statusCode).toBe(404)
})

test('poll and cancel are bound to the creating user and session family with a denial audit row', async () => {
  const headers = cliHeaders(server)
  const started = await startIntake(server, headers, falconCreate(server))
  for (const [other, userId] of [[cliHeaders(server, otherAdminId), otherAdminId], [cliHeaders(server), adminId]] as const) {
    for (const path of ['poll', 'cancel']) {
      const before = auditRows(server).filter(r => r.event === 'denial' && r.user_id === userId).length
      const response = await server.app.inject({ method: 'POST', url: `/v1/admin/secret-intake/${path}`, headers: other, payload: { intakeToken: started.intakeToken } })
      expect([response.statusCode, response.json().error.code]).toEqual([403, 'ADMIN_REQUIRED'])
      expect(auditRows(server).filter(r => r.event === 'denial' && r.user_id === userId).length).toBe(before + 1)
    }
  }
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'pending' })
})

test('polling faster than the interval is rate limited, and cancel closes the intake', async () => {
  const headers = cliHeaders(server)
  const started = await startIntake(server, headers, falconCreate(server))
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'pending' })
  const fast = await pollIntake(server, headers, started.intakeToken)
  expect([fast.statusCode, fast.json().error.code]).toEqual([429, 'INTAKE_POLL_LIMITED'])
  const cancelled = await server.app.inject({ method: 'POST', url: '/v1/admin/secret-intake/cancel', headers, payload: { intakeToken: started.intakeToken } })
  expect(cancelled.json()).toEqual({ status: 'cancelled' })
  const browser = await new Browser(server).signIn()
  const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
  expect(page.body).toContain('This request is closed')
  expect(page.body).not.toContain('secret.clientSecret')
})

test('a server restart drops pending intakes, poll reports expired and nothing is written', async () => {
  const headers = cliHeaders(server)
  const started = await startIntake(server, headers, falconCreate(server))
  await server.restart()
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'expired' })
  const browser = await new Browser(server).signIn()
  const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
  expect(page.statusCode).toBe(400)
  expect(page.body).toContain('secret intake code is invalid')
  expect(credentialCount()).toBe(0)
  const again = await startIntake(server, headers, falconCreate(server))
  expect(again.intakeToken).not.toBe(started.intakeToken)
})

test('an intake expires after five minutes and submit writes nothing', async () => {
  const headers = cliHeaders(server)
  const started = await startIntake(server, headers, falconCreate(server))
  const browser = await new Browser(server).signIn()
  const page = await browser.get(`/admin/secret-intake?code=${started.userCode}`)
  const csrf = /name="_csrf" value="([^"]+)"/.exec(page.body)![1]!
  vi.useFakeTimers({ toFake: ['Date'], now: started.expiresAt })
  expect((await pollIntake(server, headers, started.intakeToken)).json()).toEqual({ status: 'expired' })
  const submitted = await browser.post('/admin/secret-intake', { _csrf: csrf, code: started.userCode, 'secret.clientSecret': 'CANARY-expired-secret' })
  expect(submitted.statusCode).toBe(400)
  expect(submitted.body).toContain('secret intake request expired')
  expect(submitted.body).not.toContain('CANARY')
  expect(credentialCount()).toBe(0)
})

test('create rejects secrets, stale revisions, unknown targets and existing names before storing anything', async () => {
  const headers = cliHeaders(server)
  const base = falconCreate(server)
  const cases: [Record<string, unknown>, number, string][] = [
    [{ ...base, nonSecretFields: { clientSecret: 'CANARY-inline' } }, 400, 'INVALID_INPUT'],
    [{ ...base, expectedToolRevision: base.expectedToolRevision + 7 }, 409, 'REVISION_CONFLICT'],
    [{ ...base, target: { kind: 'tool-instance-create', tool: 'ssh-axi', name: 'prod' } }, 400, 'INVALID_INPUT'],
    [{ target: { kind: 'user-reset', userId: 'missing-user' }, nonSecretFields: {} }, 404, 'NOT_FOUND'],
    [{ target: { kind: 'user-create' }, nonSecretFields: { username: 'synthetic-user', displayName: 'Dup', administrator: false, roleIds: [] } }, 400, 'INVALID_INPUT'],
    [{ target: { kind: 'sso-provider-credential', provider: 'missing' }, nonSecretFields: {}, expectedRevision: 0, expectedProviderRevision: 1 }, 404, 'NOT_FOUND'],
    [{ target: { kind: 'ssh-credential', id: 'deploy' }, nonSecretFields: {}, expectedRevision: 3 }, 409, 'REVISION_CONFLICT'],
  ]
  for (const [index, [payload, status, code]] of cases.entries()) {
    const response = await create(headers, payload, `192.0.2.${index + 1}`)
    expect([response.statusCode, response.json().error.code], `case ${index}`).toEqual([status, code])
    expect(response.body).not.toContain('CANARY')
  }
  expect(auditRows(server).filter(r => r.action === 'secret-intake-create')).toEqual([])
})

test('create is rate limited per IP and capped at 50 pending intakes', async () => {
  const headers = cliHeaders(server)
  for (let index = 0; index < 30; index++) expect((await create(headers, falconCreate(server))).statusCode).toBe(200)
  const limited = await create(headers, falconCreate(server))
  expect([limited.statusCode, limited.json().error.code]).toEqual([429, 'AUTH_RATE_LIMITED'])
  for (let index = 0; index < 20; index++) expect((await create(headers, falconCreate(server), '192.0.2.90')).statusCode).toBe(200)
  const capped = await create(headers, falconCreate(server), '192.0.2.91')
  expect([capped.statusCode, capped.json().error.code]).toEqual([429, 'AUTH_RATE_LIMITED'])
})
