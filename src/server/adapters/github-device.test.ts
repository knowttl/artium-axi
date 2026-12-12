import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, expect, test, vi } from 'vitest'
import { GithubDeviceFlow, githubClientId, githubScopes } from './github-device.js'
import { createGhAdapter, ghProfile } from './gh.js'
import { hostedGhOutput } from './gh-output.js'
import { withFakeService } from '../../../test/fake-service/fixture.js'
import type { credentialFetch } from '../credential-tls.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'

const input = { origin: 'https://github.example', expectedRevision: 0, expectedToolRevision: 1 }
const code = { device_code: 'CANARY-device-code', user_code: 'ABCD-EFGH', verification_uri: input.origin + '/login/device', expires_in: 900, interval: 5 }
const token = 'gho_CANARY-device-token'
const json = (body: unknown) => new Response(JSON.stringify(body))
const device = { origin: input.origin, auth: 'device', accessToken: token, login: 'synthetic-machine' }
const reference = { id: 'synthetic-device', tool: 'gh-axi' as const, revision: 1 }
afterEach(() => vi.useRealTimers())

test('device flow enforces scopes, actor binding, interval, slow_down, single-flight polls, and secret privacy', async () => {
  vi.useFakeTimers({ toFake: ['Date'] })
  const request = vi.fn<typeof credentialFetch>()
    .mockResolvedValueOnce(json(code)).mockResolvedValueOnce(json({ error: 'authorization_pending' }))
    .mockResolvedValueOnce(json({ error: 'slow_down' })).mockResolvedValueOnce(json({ access_token: token, token_type: 'bearer' }))
    .mockResolvedValueOnce(json({ login: device.login }))
  const flow = new GithubDeviceFlow(request)
  const started = await flow.start('synthetic-admin', input, [])
  expect(started).toMatchObject({ userCode: code.user_code, verificationUri: code.verification_uri, interval: 5 })
  expect(JSON.stringify(started)).not.toContain(code.device_code)
  expect(new URLSearchParams(request.mock.calls[0][1].body)).toEqual(new URLSearchParams({ client_id: githubClientId, scope: githubScopes }))
  await expect(flow.poll('other-admin', started.connectionId)).rejects.toMatchObject({ code: 'NOT_FOUND' })
  expect(await flow.poll('synthetic-admin', started.connectionId)).toEqual({ status: 'pending', interval: 5 })
  vi.setSystemTime(Date.now() + 5000)
  expect(await Promise.all([flow.poll('synthetic-admin', started.connectionId), flow.poll('synthetic-admin', started.connectionId)]))
    .toEqual([{ status: 'pending', interval: 5 }, { status: 'pending', interval: 5 }])
  vi.setSystemTime(Date.now() + 5000)
  expect(await flow.poll('synthetic-admin', started.connectionId)).toEqual({ status: 'pending', interval: 10 })
  vi.setSystemTime(Date.now() + 10_000)
  expect(await flow.poll('synthetic-admin', started.connectionId)).toEqual({ status: 'connected', value: device })
  await expect(flow.poll('synthetic-admin', started.connectionId)).rejects.toMatchObject({ code: 'NOT_FOUND' })
})

test('cancellation, expiry, obsolete in-flight polls, and invalid responses are rejected safely', async () => {
  vi.useFakeTimers({ toFake: ['Date'] })
  let release!: (r: Response) => void
  const request = vi.fn().mockResolvedValueOnce(json(code)).mockImplementationOnce(() => new Promise<Response>(r => { release = r })).mockResolvedValueOnce(json(code))
  const flow = new GithubDeviceFlow(request)
  const first = await flow.start('synthetic-admin', input, [])
  vi.setSystemTime(Date.now() + 5000)
  const pending = flow.poll('synthetic-admin', first.connectionId)
  const second = await flow.start('synthetic-admin', input, [])
  release(json({ error: 'access_denied' }))
  await expect(pending).rejects.toMatchObject({ code: 'NOT_FOUND' })
  flow.cancel('synthetic-admin', second.connectionId)
  await expect(flow.poll('synthetic-admin', second.connectionId)).rejects.toMatchObject({ code: 'NOT_FOUND' })

  for (const err of ['access_denied', 'expired_token'] as const) {
    const f = new GithubDeviceFlow(vi.fn().mockResolvedValueOnce(json(code)).mockResolvedValueOnce(json({ error: err, error_description: token })))
    const { connectionId } = await f.start('synthetic-admin', input, [])
    vi.setSystemTime(Date.now() + 5000)
    await expect(f.poll('synthetic-admin', connectionId)).rejects.toMatchObject({ code: err === 'expired_token' ? 'CREDENTIAL_EXPIRED' : 'UPSTREAM_AUTH_FAILED' })
  }
  for (const bad of [{}, { ...code, verification_uri: 'https://other.example/login/device' }]) {
    await expect(new GithubDeviceFlow(async () => json(bad)).start('synthetic-admin', input, [])).rejects.toMatchObject({ code: 'UPSTREAM_AUTH_FAILED' })
  }
})

test('device token injection, expiry refusal, revoked token mapping, and loopback TLS flow', async () => {
  const prepared = await createGhAdapter({ getCredential: async () => device }).prepare(['api', '/rate_limit'], reference)
  expect(prepared.environment.GH_ENTERPRISE_TOKEN).toBe(token)
  expect(prepared.secrets).toEqual([token])
  expect(JSON.stringify([prepared.args, prepared.files, ghProfile.metadata(device)])).not.toContain(token)
  await expect(createGhAdapter({ getCredential: async () => ({ ...device, accessTokenExpiresAt: Date.now() - 1 }) })
    .prepare(['api', '/rate_limit'], reference)).rejects.toMatchObject({ code: 'CREDENTIAL_EXPIRED' })
  expect(() => hostedGhOutput({ command: 'api', help: false, credentialAuth: 'device' },
    { stdout: 'code: UNKNOWN\nerror: Bad credentials (HTTP 401)', stderr: '', exitCode: 1, timedOut: false, durationMs: 1, outputBytes: { stdout: 40, stderr: 0 }, truncated: { stdout: false, stderr: false } }))
    .toThrow(expect.objectContaining({ code: 'CREDENTIAL_EXPIRED' }))

  vi.useFakeTimers({ toFake: ['Date'] })
  await withFakeService(async ({ directory, port, send }) => {
    await send('/__github/device?scenario=expiring')
    const origin = `https://localhost:${port}`
    const trust: CredentialTrust[] = [{ endpoint: origin, pem: readFileSync(join(directory, 'ca.crt'), 'utf8'), fingerprint: 's', leafFingerprint: 's', mode: 'ca' }]
    const flow = new GithubDeviceFlow()
    const { connectionId } = await flow.start('synthetic-admin', { ...input, origin }, trust)
    vi.setSystemTime(Date.now() + 5000)
    expect(await flow.poll('synthetic-admin', connectionId)).toEqual({ status: 'pending', interval: 5 })
    vi.setSystemTime(Date.now() + 5000)
    expect(await flow.poll('synthetic-admin', connectionId)).toEqual({ status: 'pending', interval: 10 })
    vi.setSystemTime(Date.now() + 10_000)
    expect(await flow.poll('synthetic-admin', connectionId)).toEqual({ status: 'connected', value: { ...device, origin, accessTokenExpiresAt: Date.now() + 3_600_000 } })
  })
})
