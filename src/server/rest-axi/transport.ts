import { connect as connectTcp } from 'node:net'
import { Readable } from 'node:stream'
import { ArtiumError } from '../../shared/errors.js'
import { connectCredentialTls, credentialTrustForEndpoint, requestCredentialHttps } from '../credential-tls.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'

function fetchTrusted(url: URL, init: { method: string, headers: Record<string, string>, body?: string | Buffer, signal: AbortSignal }, trust: readonly CredentialTrust[]) {
  const headers = new Headers(init.headers); headers.set('accept-encoding', 'identity')
  if (init.body !== undefined) headers.set('content-length', String(Buffer.byteLength(init.body)))
  return new Promise<{ body: ReadableStream<Uint8Array>, headers: Headers, status: number }>((resolve, reject) => {
    const out = requestCredentialHttps(url, { method: init.method, headers: Object.fromEntries(headers), signal: init.signal }, trust, inc => {
      const rh = new Headers(); for (const [k, v] of Object.entries(inc.headers)) for (const e of [v ?? []].flat()) rh.append(k, e)
      resolve({ status: inc.statusCode!, headers: rh, body: Readable.toWeb(inc, { strategy: { highWaterMark: inc.readableHighWaterMark, size: (c: Uint8Array) => c.byteLength } }) as ReadableStream<Uint8Array> })
    })
    out.once('error', reject); out.once('close', () => reject(new Error('HTTPS request closed without a response'))); out.end(init.body)
  })
}

export async function probeRestEndpoint(url: URL, trust: readonly CredentialTrust[], timeoutMs: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw new ArtiumError('CANCELLED')
  const https = url.protocol === 'https:'
  await new Promise<void>((resolve, reject) => {
    const sock = https ? connectCredentialTls(url, trust) : connectTcp({ host: url.hostname.replace(/^\[|\]$/g, ''), port: Number(url.port || 80) })
    const done = (err?: ArtiumError) => { clearTimeout(timer); signal?.removeEventListener('abort', abort); sock.destroy(); err ? reject(err) : resolve() }
    const timer = setTimeout(() => done(new ArtiumError('UPSTREAM_TIMEOUT')), timeoutMs), abort = () => done(new ArtiumError('CANCELLED'))
    signal?.addEventListener('abort', abort, { once: true }); sock.once(https ? 'secureConnect' : 'connect', () => done()); sock.once('error', () => done(new ArtiumError('UPSTREAM_UNREACHABLE')))
  })
}

export interface BoundedFetchResult { status: number; headers: Headers; rawBytes: Buffer; bytesRead: number; truncated: boolean }

export async function boundedFetch(url: URL, init: { method: string, headers: Record<string, string>, body?: string | Uint8Array, timeoutMs: number, maxResponseBytes: number, signal?: AbortSignal, trust?: readonly CredentialTrust[] }): Promise<BoundedFetchResult> {
  if (init.signal?.aborted) throw new ArtiumError('CANCELLED')
  const ctrl = new AbortController(); let timedOut = false
  const timer = setTimeout(() => { timedOut = true; ctrl.abort() }, init.timeoutMs), onAbort = () => ctrl.abort()
  init.signal?.addEventListener('abort', onAbort, { once: true })
  try {
    const body = typeof init.body === 'string' || init.body === undefined ? init.body : Buffer.from(init.body)
    const trust = url.protocol === 'https:' ? credentialTrustForEndpoint(url, init.trust ?? []) : []
    const res = trust.length ? await fetchTrusted(url, { method: init.method, headers: init.headers, body, signal: ctrl.signal }, trust)
      : await fetch(url, { method: init.method, headers: init.headers, body, redirect: 'manual', signal: ctrl.signal })
    if (!res.body || init.method === 'HEAD' || res.status === 204) { await res.body?.cancel().catch(() => {}); return { status: res.status, headers: res.headers, rawBytes: Buffer.alloc(0), bytesRead: 0, truncated: false } }
    const reader = res.body.getReader(), chunks: Buffer[] = []; let bytesRead = 0, truncated = false
    try {
      for (;;) {
        const { done, value } = await reader.read(); if (done) break; if (!value?.byteLength) continue
        const rem = init.maxResponseBytes - bytesRead
        if (value.byteLength > rem) { if (rem > 0) { chunks.push(Buffer.from(value.subarray(0, rem))); bytesRead += rem } truncated = true; await reader.cancel().catch(() => {}); break }
        chunks.push(Buffer.from(value)); bytesRead += value.byteLength
      }
    } finally { reader.releaseLock() }
    return { status: res.status, headers: res.headers, rawBytes: Buffer.concat(chunks, bytesRead), bytesRead, truncated }
  } catch (e) { if (e instanceof ArtiumError) throw e; throw new ArtiumError(timedOut ? 'UPSTREAM_TIMEOUT' : init.signal?.aborted ? 'CANCELLED' : 'UPSTREAM_UNREACHABLE') }
  finally { clearTimeout(timer); init.signal?.removeEventListener('abort', onAbort) }
}
