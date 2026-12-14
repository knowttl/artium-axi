import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import { oauthBasicCredential, restAxiDefaults, type RestAuth } from '../../shared/rest-axi.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import type { CredentialInstance } from '../store/credential-store.js'
import { boundedFetch } from './transport.js'

type OAuthAuth = Extract<RestAuth, { type: 'oauth2-client-credentials' }>
interface OAuthToken { value: string; refreshAt: number; cached: boolean }
interface TokenSlot { revision: number; trustRevision: number; token?: OAuthToken; flight?: Promise<OAuthToken>; expiry?: ReturnType<typeof setTimeout> }
const tokenSchema = z.object({ access_token: z.string().regex(/^[A-Za-z0-9._~+/-]+=*$/), token_type: z.string().regex(/^bearer$/i).optional(), expires_in: z.number().optional() })

export async function acquireOAuthToken(auth: OAuthAuth, trust: readonly CredentialTrust[], timeoutMs: number, signal?: AbortSignal): Promise<OAuthToken> {
  const form = new URLSearchParams({ grant_type: 'client_credentials', ...(auth.scope !== undefined ? { scope: auth.scope } : {}), ...(auth.audience !== undefined ? { audience: auth.audience } : {}) })
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }
  if (auth.clientAuth === 'basic') headers.authorization = `Basic ${oauthBasicCredential(auth)}`
  else { form.set('client_id', auth.clientId); form.set('client_secret', auth.clientSecret) }
  try {
    const started = Date.now(), res = await boundedFetch(new URL(auth.tokenUrl), { method: 'POST', headers, body: form.toString(), timeoutMs, maxResponseBytes: restAxiDefaults.maxResponseBytes, signal, trust })
    if (res.status < 200 || res.status >= 300 || res.truncated) throw new ArtiumError('UPSTREAM_AUTH_ERROR')
    const token = tokenSchema.parse(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(res.rawBytes))), s = token.expires_in ?? 0
    return { value: token.access_token, refreshAt: started + (s > 0 ? s - Math.min(60, Math.floor(s / 2)) : 0) * 1000, cached: false }
  } catch (e) { if (e instanceof ArtiumError && e.code === 'CANCELLED') throw e; throw new ArtiumError('UPSTREAM_AUTH_ERROR') }
}

async function waitForToken(flight: Promise<OAuthToken>, timeoutMs: number, signal?: AbortSignal): Promise<OAuthToken> {
  if (signal?.aborted) throw new ArtiumError('CANCELLED')
  let timer: ReturnType<typeof setTimeout> | undefined, abort: (() => void) | undefined
  try { return await Promise.race([flight, new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new ArtiumError('UPSTREAM_AUTH_ERROR')), timeoutMs); abort = () => rej(new ArtiumError('CANCELLED')); signal?.addEventListener('abort', abort, { once: true }) })]) }
  finally { clearTimeout(timer); if (abort) signal?.removeEventListener('abort', abort) }
}

export class OAuthTokenCache {
  private readonly slots = new Map<string, TokenSlot>()
  forInstance(instance: CredentialInstance, trustRevision: number, auth: OAuthAuth, trust: readonly CredentialTrust[]) {
    const prev = this.slots.get(instance.id), slot = prev?.revision === instance.revision && prev.trustRevision === trustRevision ? prev : { revision: instance.revision, trustRevision }
    if (slot !== prev) { clearTimeout(prev?.expiry); if (prev) prev.token = undefined; this.slots.set(instance.id, slot) }
    const evict = (t: OAuthToken) => { if (slot.token === t) { clearTimeout(slot.expiry); slot.token = undefined } }
    return { evict, get: (timeoutMs: number, signal?: AbortSignal) => {
      if (signal?.aborted) throw new ArtiumError('CANCELLED')
      if (slot.token && slot.token.refreshAt > Date.now()) return Promise.resolve(slot.token)
      slot.flight ??= acquireOAuthToken(auth, trust, timeoutMs).then(t => {
        if (t.refreshAt > Date.now() && this.slots.get(instance.id) === slot) {
          clearTimeout(slot.expiry); t.cached = true; slot.token = t
          const exp = () => { const d = t.refreshAt - Date.now(); if (d <= 0) evict(t); else slot.expiry = setTimeout(exp, Math.min(d, 2_147_483_647)).unref() }
          exp()
        }
        return t
      }).finally(() => { slot.flight = undefined })
      return waitForToken(slot.flight, timeoutMs, signal)
    } }
  }
}
