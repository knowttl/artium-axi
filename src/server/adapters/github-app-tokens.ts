import { createPrivateKey, sign } from 'node:crypto'
import { ArtiumError } from '../../shared/errors.js'
import { credentialFetch } from '../credential-tls.js'
import type { CredentialReference } from '../store/credential-store.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { toolEndpoints } from '../tool-endpoints.js'

interface Token { token: string, expiresAt: number }

export class GithubAppTokenCache {
  private readonly identities = new Map<string, { revision: number, entries: Map<string, { token?: Token, pending?: Promise<Token> }> }>()
  constructor(private readonly request: typeof credentialFetch = credentialFetch) {}
  replace(id: string, revision: number): void { const cur = this.identities.get(id); if (!cur || revision > cur.revision) this.identities.set(id, { revision, entries: new Map() }) }
  async acquire(reference: CredentialReference, credential: Record<string, unknown>, trust: readonly CredentialTrust[] = []): Promise<string> {
    const rev = reference.revision ?? 0; this.replace(reference.id, rev); const cur = this.identities.get(reference.id)!
    if (cur.revision !== rev) throw new ArtiumError('REVISION_CONFLICT')
    const key = JSON.stringify([credential.origin, credential.appId, credential.installationId, credential.repositories, credential.permissions, trust]); let entry = cur.entries.get(key)
    if (!entry) cur.entries.set(key, entry = {})
    if (!entry.token || entry.token.expiresAt - Date.now() <= 300_000) {
      entry.pending ??= this.mint(credential, trust).then(t => { if (this.identities.get(reference.id) !== cur) throw new ArtiumError('REVISION_CONFLICT'); return entry!.token = t }).finally(() => { entry!.pending = undefined })
      await entry.pending
    }
    if (this.identities.get(reference.id) !== cur) throw new ArtiumError('REVISION_CONFLICT')
    return entry.token!.token
  }
  private async mint(cred: Record<string, unknown>, trust: readonly CredentialTrust[]): Promise<Token> {
    const now = Date.now(); let jwt: string
    try {
      const key = createPrivateKey(cred.privateKey as string); if (key.asymmetricKeyType !== 'rsa') throw new Error()
      const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
      const payload = `${enc({ alg: 'RS256', typ: 'JWT' })}.${enc({ iat: Math.floor(now / 1000) - 60, exp: Math.floor(now / 1000) + 540, iss: cred.appId })}`
      jwt = `${payload}.${sign('RSA-SHA256', Buffer.from(payload), key).toString('base64url')}`
    } catch { throw new ArtiumError('CREDENTIAL_INVALID') }
    try {
      const api = toolEndpoints('gh-axi', cred)[1]
      const res = await this.request(`${api.origin}${api.pathname.replace(/\/$/, '')}/app/installations/${cred.installationId}/access_tokens`, { method: 'POST', headers: { Authorization: `Bearer ${jwt}`, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json', 'User-Agent': 'artium-axi', 'X-GitHub-Api-Version': '2022-11-28' }, body: JSON.stringify({ ...(cred.repositories ? { repositories: cred.repositories } : {}), ...(cred.permissions ? { permissions: cred.permissions } : {}) }), signal: AbortSignal.timeout(10_000) }, trust)
      if (!res.ok) throw new ArtiumError([401, 403, 404, 422].includes(res.status) ? 'UPSTREAM_AUTH_FAILED' : 'UPSTREAM_NETWORK_FAILED')
      const r = await res.json() as { token?: unknown, expires_at?: unknown }, exp = typeof r.expires_at === 'string' ? Date.parse(r.expires_at) : NaN
      if (typeof r.token !== 'string' || !r.token || /\s/.test(r.token) || !Number.isFinite(exp) || exp <= Date.now()) throw new ArtiumError('UPSTREAM_AUTH_FAILED')
      return { token: r.token, expiresAt: Math.min(exp, now + 3_600_000) }
    } catch (e) { if (e instanceof ArtiumError) throw e; throw new ArtiumError('UPSTREAM_NETWORK_FAILED') }
  }
}
