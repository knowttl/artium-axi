import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import { oauthBasicCredential, restAxiDefaults, type RestAuth } from '../../shared/rest-axi.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import type { CredentialInstance } from '../store/credential-store.js'
import { boundedFetch } from './transport.js'

type OAuthAuth = Extract<RestAuth, { type: 'oauth2-client-credentials' }>
interface OAuthToken { value: string; refreshAt: number; cached: boolean }
interface TokenSlot {
  revision: number
  trustRevision: number
  token?: OAuthToken
  flight?: Promise<OAuthToken>
  expiry?: ReturnType<typeof setTimeout>
}

const tokenSchema = z.object({
  access_token: z.string().regex(/^[A-Za-z0-9._~+/-]+=*$/),
  token_type: z.string().regex(/^bearer$/i).optional(),
  expires_in: z.number().optional(),
})

export async function acquireOAuthToken(auth: OAuthAuth, trust: readonly CredentialTrust[], timeoutMs: number, signal?: AbortSignal): Promise<OAuthToken> {
  const form = new URLSearchParams({ grant_type: 'client_credentials' })
  if (auth.scope !== undefined) form.set('scope', auth.scope)
  if (auth.audience !== undefined) form.set('audience', auth.audience)
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }
  if (auth.clientAuth === 'basic') headers.authorization = `Basic ${oauthBasicCredential(auth)}`
  else {
    form.set('client_id', auth.clientId)
    form.set('client_secret', auth.clientSecret)
  }

  try {
    const started = Date.now()
    const response = await boundedFetch(new URL(auth.tokenUrl), {
      method: 'POST', headers, body: form.toString(), timeoutMs, maxResponseBytes: restAxiDefaults.maxResponseBytes, signal, trust,
    })
    if (response.status < 200 || response.status >= 300 || response.truncated) throw new ArtiumError('UPSTREAM_AUTH_ERROR')
    const raw: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(response.rawBytes))
    const token = tokenSchema.parse(raw)
    const seconds = token.expires_in ?? 0
    const usableSeconds = seconds > 0 ? seconds - Math.min(60, Math.floor(seconds / 2)) : 0
    return { value: token.access_token, refreshAt: started + usableSeconds * 1000, cached: false }
  } catch (error) {
    if (error instanceof ArtiumError && error.code === 'CANCELLED') throw error
    throw new ArtiumError('UPSTREAM_AUTH_ERROR')
  }
}

async function waitForToken(flight: Promise<OAuthToken>, timeoutMs: number, signal?: AbortSignal): Promise<OAuthToken> {
  if (signal?.aborted) throw new ArtiumError('CANCELLED')
  let timer: ReturnType<typeof setTimeout> | undefined
  let abort: (() => void) | undefined
  try {
    const interrupted = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new ArtiumError('UPSTREAM_AUTH_ERROR')), timeoutMs)
      abort = () => reject(new ArtiumError('CANCELLED'))
      signal?.addEventListener('abort', abort, { once: true })
    })
    return await Promise.race([flight, interrupted])
  } finally {
    clearTimeout(timer)
    if (abort) signal?.removeEventListener('abort', abort)
  }
}

export class OAuthTokenCache {
  private readonly slots = new Map<string, TokenSlot>()

  forInstance(instance: CredentialInstance, trustRevision: number, auth: OAuthAuth, trust: readonly CredentialTrust[]) {
    const existing = this.slots.get(instance.id)
    const slot = existing?.revision === instance.revision && existing.trustRevision === trustRevision
      ? existing : { revision: instance.revision, trustRevision }
    if (slot !== existing) {
      clearTimeout(existing?.expiry)
      if (existing) existing.token = undefined
      this.slots.set(instance.id, slot)
    }

    const evict = (token: OAuthToken) => {
      if (slot.token !== token) return
      clearTimeout(slot.expiry)
      slot.token = undefined
    }
    return {
      evict,
      get: (timeoutMs: number, signal?: AbortSignal) => {
        if (signal?.aborted) throw new ArtiumError('CANCELLED')
        if (slot.token && slot.token.refreshAt > Date.now()) return Promise.resolve(slot.token)
        slot.flight ??= acquireOAuthToken(auth, trust, timeoutMs).then(token => {
          const remaining = token.refreshAt - Date.now()
          if (remaining > 0 && this.slots.get(instance.id) === slot) {
            clearTimeout(slot.expiry)
            token.cached = true
            slot.token = token
            const expire = () => {
              const delay = token.refreshAt - Date.now()
              if (delay <= 0) evict(token)
              else slot.expiry = setTimeout(expire, Math.min(delay, 2_147_483_647)).unref()
            }
            expire()
          }
          return token
        }).finally(() => { slot.flight = undefined })
        return waitForToken(slot.flight, timeoutMs, signal)
      },
    }
  }
}
