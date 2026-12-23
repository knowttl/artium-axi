import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import { credentialFetch } from '../credential-tls.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { toolEndpoints } from '../tool-endpoints.js'

export const githubClientId = '178c6fc778ccc68e1d6a', githubScopes = 'repo read:org gist workflow project'
const sec = z.number().int().positive().max(86400)
const deviceRes = z.object({ device_code: z.string().min(1), user_code: z.string().regex(/^[A-Z0-9]{4}-[A-Z0-9]{4}$/), verification_uri: z.string(), expires_in: sec, interval: sec.default(5) })
const tokenRes = z.object({ access_token: z.string().min(1).regex(/^\S+$/), token_type: z.literal('bearer'), expires_in: z.number().int().positive().optional() })
interface Connection { id: string, actor: string, origin: string, deviceCode: string, expiresAt: number, interval: number, nextAt: number, expectedRevision: number, expectedToolRevision: number, expectedCredentialId?: string, instance?: string, accessFingerprint?: string, trust: readonly CredentialTrust[], busy: boolean }

export class GithubDeviceFlow {
  private connection?: Connection
  private generation = 0
  constructor(private readonly request: typeof credentialFetch = credentialFetch) {}
  private async json(url: string, init: Parameters<typeof credentialFetch>[1], trust: readonly CredentialTrust[]) {
    try { const r = await this.request(url, { ...init, signal: AbortSignal.timeout(10_000) }, trust); if (!r.ok) throw new Error(); return await r.json() as Record<string, unknown> }
    catch { throw new ArtiumError('UPSTREAM_AUTH_FAILED', 'GitHub connection could not complete.', 'Try connecting again, or use a personal access token or GitHub App. Check the origin, network and CA trust for Enterprise Server.') }
  }
  private post(origin: string, path: string, fields: Record<string, string>, trust: readonly CredentialTrust[]) {
    return this.json(origin + path, { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: githubClientId, ...fields }).toString() }, trust)
  }
  async start(actor: string, input: { origin: string, expectedRevision: number, expectedToolRevision: number, expectedCredentialId?: string, instance?: string, accessFingerprint?: string }, trust: readonly CredentialTrust[]) {
    const gen = ++this.generation; this.connection = undefined
    const p = deviceRes.safeParse(await this.post(input.origin, '/login/device/code', { scope: githubScopes }, trust))
    if (gen !== this.generation) throw new ArtiumError('REVISION_CONFLICT')
    if (!p.success || p.data.verification_uri !== input.origin + '/login/device') throw new ArtiumError('UPSTREAM_AUTH_FAILED', 'GitHub device flow is unavailable for this origin.', 'Use a personal access token or GitHub App, or check that GitHub CLI device flow is enabled on this host.')
    const now = Date.now(), d = p.data
    this.connection = { ...input, actor, id: randomUUID(), deviceCode: d.device_code, expiresAt: now + Math.min(d.expires_in, 900) * 1000, interval: d.interval, nextAt: now + d.interval * 1000, trust, busy: false }
    return { connectionId: this.connection.id, userCode: d.user_code, verificationUri: d.verification_uri, expiresAt: this.connection.expiresAt, interval: this.connection.interval }
  }
  cancel(actor: string, id: string): void { this.current(actor, id); this.connection = undefined }
  current(actor: string, id: string): Connection {
    const c = this.connection; if (!c || c.actor !== actor || c.id !== id) throw new ArtiumError('NOT_FOUND')
    if (c.expiresAt <= Date.now()) { this.connection = undefined; throw new ArtiumError('CREDENTIAL_EXPIRED', 'The GitHub connection code expired.', 'Start Connect with GitHub again.') }
    return c
  }
  async poll(actor: string, id: string) {
    const c = this.current(actor, id), pending = () => ({ status: 'pending' as const, interval: Math.max(1, Math.ceil((c.nextAt - Date.now()) / 1000)) })
    if (c.busy || c.nextAt > Date.now()) return pending()
    c.busy = true; c.nextAt = Date.now() + c.interval * 1000
    try {
      const body = await this.post(c.origin, '/login/oauth/access_token', { device_code: c.deviceCode, grant_type: 'urn:ietf:params:oauth:grant-type:device_code' }, c.trust)
      if (this.current(actor, id) !== c) throw new ArtiumError('REVISION_CONFLICT')
      if (body.error === 'authorization_pending') return pending()
      if (body.error === 'slow_down') { c.interval += 5; c.nextAt = Date.now() + c.interval * 1000; return pending() }
      if (body.error) { this.connection = undefined; if (body.error === 'expired_token') throw new ArtiumError('CREDENTIAL_EXPIRED', 'The GitHub connection code expired.', 'Start Connect with GitHub again.'); throw new ArtiumError('UPSTREAM_AUTH_FAILED', 'GitHub authorization was denied or device flow is unavailable.', 'Start a new connection, or use a personal access token or GitHub App.') }
      const tok = tokenRes.safeParse(body); if (!tok.success) throw new ArtiumError('UPSTREAM_AUTH_FAILED')
      const acquiredAt = Date.now(), api = toolEndpoints('gh-axi', { origin: c.origin })[1].href.replace(/\/$/, '')
      const iden = z.object({ login: z.string().regex(/^[A-Za-z0-9_-]+$/).max(100) }).safeParse(await this.json(api + '/user', { method: 'GET', headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${tok.data.access_token}`, 'User-Agent': 'artium-axi' } }, c.trust))
      if (!iden.success) throw new ArtiumError('UPSTREAM_AUTH_FAILED')
      if (this.current(actor, id) !== c) throw new ArtiumError('REVISION_CONFLICT')
      this.connection = undefined
      return { status: 'connected' as const, value: { origin: c.origin, auth: 'device', accessToken: tok.data.access_token, login: iden.data.login, ...(tok.data.expires_in === undefined ? {} : { accessTokenExpiresAt: acquiredAt + tok.data.expires_in * 1000 }) } }
    } finally { c.busy = false }
  }
}
