import { createServer, type ClientRequest } from 'node:http'
import { Agent, request } from 'node:https'
import type { Socket } from 'node:net'
import { certificateEndpoint, credentialTlsOptions } from '../credential-tls.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'

export interface PinnedHttpUpstream { endpoint: string; clientIdentity?: { certificate: string; privateKey: string }; serverName?: string }

export async function pinnedHttp(socketPath: string, trust: readonly CredentialTrust[], ca?: string, options?: PinnedHttpUpstream) {
  const endpoint = options && certificateEndpoint(options.endpoint).href
  const outgoing = new Set<ClientRequest>(), sockets = new Set<Socket>(), agents = new Map<string, Agent>()
  const server = createServer((req, res) => {
    if (!req.headers.host || !req.url?.startsWith('/') || req.url.startsWith('//')) { res.writeHead(400).end(); return }
    const target = new URL(req.url, `https://${req.headers.host}`), targetKey = certificateEndpoint(target).href
    const fail = (err: NodeJS.ErrnoException) => res.headersSent ? res.destroy()
      : res.writeHead(502, { 'content-type': 'application/json' }).end(JSON.stringify({ message: err.code === 'CERTIFICATE_PIN_MISMATCH' ? 'CERTIFICATE_PIN_MISMATCH' : 'Upstream TLS connection failed' }))
    let upstream: ClientRequest
    try {
      let agent = agents.get(targetKey)
      if (!agent) {
        const scoped = trust.filter(i => certificateEndpoint(i.endpoint).href === targetKey), up = endpoint === targetKey ? options : undefined
        agent = new Agent({ ...(up?.clientIdentity ? { cert: up.clientIdentity.certificate, key: up.clientIdentity.privateKey } : {}), ...(up?.serverName ? { servername: up.serverName } : {}), ...credentialTlsOptions(scoped, ca), keepAlive: true, maxCachedSessions: 0 })
        agents.set(targetKey, agent)
      }
      upstream = request(target, { method: req.method, headers: req.headers, agent }, r => { res.writeHead(r.statusCode!, r.headers); r.pipe(res); r.once('error', () => res.destroy()) })
    } catch (err) { fail(err as NodeJS.ErrnoException); return }
    outgoing.add(upstream); upstream.once('close', () => outgoing.delete(upstream)).on('error', fail)
    res.once('close', () => upstream.destroy()).on('error', () => upstream.destroy()); req.once('error', () => upstream.destroy()); req.pipe(upstream)
  })
  server.on('connection', s => { sockets.add(s); s.once('close', () => sockets.delete(s)) }).on('connect', (_r, s) => s.destroy()).on('upgrade', (_r, s) => s.destroy())
  await new Promise<void>((res, rej) => { server.once('error', rej); server.listen(socketPath, res) })
  return { async close() { for (const r of outgoing) r.destroy(); for (const a of agents.values()) a.destroy(); agents.clear(); for (const s of sockets) s.destroy(); await new Promise<void>((res, rej) => server.close(e => e ? rej(e) : res())) } }
}
