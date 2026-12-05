import { connect as connectTcp } from 'node:net'
import { Readable } from 'node:stream'
import { ArtiumError } from '../../shared/errors.js'
import { connectCredentialTls, credentialTrustForEndpoint, requestCredentialHttps } from '../credential-tls.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'

function fetchTrusted(url: URL, init: { method: string, headers: Record<string, string>, body?: string | Buffer, signal: AbortSignal },
  trust: readonly CredentialTrust[]): Promise<{ body: ReadableStream<Uint8Array>, headers: Headers, status: number }> {
  const headers = new Headers(init.headers)
  headers.set('accept-encoding', 'identity')
  if (init.body !== undefined) headers.set('content-length', String(Buffer.byteLength(init.body)))
  return new Promise((resolve, reject) => {
    const outgoing = requestCredentialHttps(url, { method: init.method, headers: Object.fromEntries(headers), signal: init.signal }, trust, incoming => {
      const responseHeaders = new Headers()
      for (const [name, value] of Object.entries(incoming.headers)) {
        for (const entry of [value ?? []].flat()) responseHeaders.append(name, entry)
      }
      const body = Readable.toWeb(incoming, { strategy: { highWaterMark: incoming.readableHighWaterMark,
        size: (chunk: Uint8Array) => chunk.byteLength } }) as ReadableStream<Uint8Array>
      resolve({ status: incoming.statusCode!, headers: responseHeaders, body })
    })
    outgoing.once('error', reject)
    outgoing.once('close', () => reject(new Error('HTTPS request closed without a response')))
    outgoing.end(init.body)
  })
}

export async function probeRestEndpoint(url: URL, trust: readonly CredentialTrust[], timeoutMs: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw new ArtiumError('CANCELLED')
  const host = url.hostname.replace(/^\[|\]$/g, '')
  const https = url.protocol === 'https:'
  const port = Number(url.port || (https ? 443 : 80))
  await new Promise<void>((resolve, reject) => {
    const socket = https
      ? connectCredentialTls(url, trust)
      : connectTcp({ host, port })
    const timer = setTimeout(() => done(new ArtiumError('UPSTREAM_TIMEOUT')), timeoutMs)
    const abort = () => done(new ArtiumError('CANCELLED'))
    const done = (error?: ArtiumError) => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
      socket.destroy()
      if (error) reject(error)
      else resolve()
    }
    signal?.addEventListener('abort', abort, { once: true })
    socket.once(https ? 'secureConnect' : 'connect', () => done())
    socket.once('error', () => done(new ArtiumError('UPSTREAM_UNREACHABLE')))
  })
}

export interface BoundedFetchResult {
  status: number; headers: Headers; rawBytes: Buffer; bytesRead: number; truncated: boolean
}

export async function boundedFetch(
  url: URL,
  init: { method: string, headers: Record<string, string>, body?: string | Uint8Array, timeoutMs: number, maxResponseBytes: number, signal?: AbortSignal, trust?: readonly CredentialTrust[] },
): Promise<BoundedFetchResult> {
  if (init.signal?.aborted) throw new ArtiumError('CANCELLED')
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => { timedOut = true; controller.abort() }, init.timeoutMs)
  const onCallerAbort = () => controller.abort()
  init.signal?.addEventListener('abort', onCallerAbort, { once: true })
  try {
    const { method, headers } = init
    const body = typeof init.body === 'string' || init.body === undefined ? init.body : Buffer.from(init.body)
    const trust = url.protocol === 'https:' ? credentialTrustForEndpoint(url, init.trust ?? []) : []
    const response = trust.length
      ? await fetchTrusted(url, { method, headers, body, signal: controller.signal }, trust)
      : await fetch(url, { method, headers, body, redirect: 'manual', signal: controller.signal })
    if (!response.body || init.method === 'HEAD' || response.status === 204) {
      await response.body?.cancel().catch(() => {})
      return { status: response.status, headers: response.headers, rawBytes: Buffer.alloc(0), bytesRead: 0, truncated: false }
    }
    const reader = response.body.getReader()
    const chunks: Buffer[] = []
    let bytesRead = 0
    let truncated = false
    try {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (!value || value.byteLength === 0) continue
        const remaining = init.maxResponseBytes - bytesRead
        if (value.byteLength > remaining) {
          if (remaining > 0) { chunks.push(Buffer.from(value.subarray(0, remaining))); bytesRead += remaining }
          truncated = true
          await reader.cancel().catch(() => {})
          break
        }
        chunks.push(Buffer.from(value))
        bytesRead += value.byteLength
      }
    } finally { reader.releaseLock() }
    return { status: response.status, headers: response.headers, rawBytes: Buffer.concat(chunks, bytesRead), bytesRead, truncated }
  } catch (error) {
    if (error instanceof ArtiumError) throw error
    if (timedOut) throw new ArtiumError('UPSTREAM_TIMEOUT')
    if (init.signal?.aborted) throw new ArtiumError('CANCELLED')
    throw new ArtiumError('UPSTREAM_UNREACHABLE')
  } finally {
    clearTimeout(timer)
    init.signal?.removeEventListener('abort', onCallerAbort)
  }
}
