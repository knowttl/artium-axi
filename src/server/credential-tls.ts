import type { IncomingMessage, OutgoingHttpHeaders } from 'node:http'
import { request } from 'node:https'
import { connect as connectTcp, isIP } from 'node:net'
import { checkServerIdentity, connect, getCACertificates } from 'node:tls'
import type { ConnectionOptions, TLSSocket } from 'node:tls'
import type { CredentialTrust } from './store/trusted-certificates.js'
import { certificateEndpoint } from './certificate-endpoint.js'
import { startLdapTls } from './ldap-starttls.js'

export const certificatePinMismatchMessage = 'The stored certificate fingerprint differs from the presented one. Ask an administrator to re-inspect the certificate on the tool page.'

export function certificatePinError(trust: readonly Pick<CredentialTrust, 'mode' | 'leafFingerprint'>[], fingerprint?: string): Error | undefined {
  const pins = trust.filter(certificate => certificate.mode === 'pin')
  if (fingerprint && pins.length
    && !pins.some(pin => pin.leafFingerprint === fingerprint)) {
    return Object.assign(new Error(certificatePinMismatchMessage), { code: 'CERTIFICATE_PIN_MISMATCH' })
  }
}

export async function classifyCertificateFailure(error: Error,
  trust: readonly Pick<CredentialTrust, 'mode' | 'leafFingerprint'>[], fingerprint: string | undefined,
  observe?: () => Promise<string | undefined>): Promise<Error> {
  if (!trust.some(certificate => certificate.mode === 'pin')) return error
  if (!fingerprint && observe) {
    try { fingerprint = await observe() } catch { return error }
  }
  return certificatePinError(trust, fingerprint) ?? error
}

// Diagnostic only: when a failed handshake loses its leaf, observe it without
// sending credentials or application requests (LDAP uses an anonymous StartTLS
// upgrade). This never establishes trust or makes the rejected connection usable.
export function observeCertificate(connectTls: typeof connect, options: ConnectionOptions, protocol = 'https:'): Promise<string | undefined> {
  return new Promise(resolve => {
    let secure: TLSSocket | undefined
    const plain = protocol === 'ldap:' ? connectTcp({ host: options.host, port: options.port! }) : undefined
    const finish = (fingerprint?: string) => { clearTimeout(timer); secure?.destroy(); plain?.destroy(); resolve(fingerprint) }
    const timer = setTimeout(() => finish(), 3000)
    const handshake = () => {
      secure = connectTls({ host: options.host, port: options.port, servername: options.servername,
        minVersion: options.minVersion, maxVersion: options.maxVersion, rejectUnauthorized: false,
        ...(plain ? { socket: plain } : {}) })
      secure.once('secureConnect', () => finish(secure?.getPeerCertificate().fingerprint256))
      secure.once('error', () => finish())
      secure.once('close', () => finish())
    }
    if (plain) {
      plain.once('error', () => finish())
      plain.once('close', () => finish())
      plain.once('connect', () => {
        void startLdapTls(plain).then(() => { if (!plain.destroyed) handshake() }, () => finish())
      })
    } else handshake()
  })
}

let cachedDefaultCaCertificates = getCACertificates('default')

function defaultCaCertificates(): string[] {
  const current = getCACertificates('default')
  if (current !== cachedDefaultCaCertificates) cachedDefaultCaCertificates = current
  return cachedDefaultCaCertificates
}

const defaultCredentialTls = { checkServerIdentity, getCACertificates: defaultCaCertificates }

export function credentialTlsOptions(trust: readonly CredentialTrust[], ca?: string, verifyHostname = true): ConnectionOptions {
  return buildCredentialTlsOptions(defaultCredentialTls, trust,
    ca && trust.length === 0 ? [...defaultCaCertificates(), ca] : undefined, verifyHostname)
}

// Serialized with its mismatch message so runner Node injection uses the server's TLS policy.
export function buildCredentialTlsOptions(tls: Pick<typeof import('node:tls'), 'checkServerIdentity' | 'getCACertificates'>,
  trust: readonly Pick<CredentialTrust, 'mode' | 'pem' | 'leafFingerprint'>[], ca?: ConnectionOptions['ca'], verifyHostname = true): ConnectionOptions {
  const anchored = trust.length > 0
  const roots = anchored ? [] : ca === undefined ? tls.getCACertificates('default') : [ca].flat()
  return { rejectUnauthorized: true,
    ca: [...roots, ...trust.map(certificate => certificate.pem)],
    allowPartialTrustChain: anchored,
    checkServerIdentity: (hostname, certificate) => {
      const error = verifyHostname ? tls.checkServerIdentity(hostname, certificate) : undefined
      if (error) return error
      return certificatePinError(trust, certificate.fingerprint256)
    } }
}

export function credentialTrustForEndpoint(endpoint: URL, trust: readonly CredentialTrust[]): CredentialTrust[] {
  const href = certificateEndpoint(endpoint).href
  return trust.filter(certificate => certificateEndpoint(certificate.endpoint).href === href)
}

export function requestCredentialHttps(endpoint: URL, init: { method: string, headers?: OutgoingHttpHeaders, signal?: AbortSignal },
  trust: readonly CredentialTrust[], onResponse: (message: IncomingMessage) => void) {
  return request(endpoint, { ...init, ...credentialTlsOptions(credentialTrustForEndpoint(endpoint, trust)), agent: false }, onResponse)
}

export function connectCredentialTls(endpoint: URL, trust: readonly CredentialTrust[]): TLSSocket {
  const { hostname: host, port } = certificateEndpoint(endpoint)
  return connect({ host, port, servername: isIP(host) ? undefined : host,
    ...credentialTlsOptions(credentialTrustForEndpoint(endpoint, trust)) })
}

// Server-side token acquisition uses the same credential trust as runner children.
// Requests never follow redirects or reuse TLS sessions across trust changes.
export function credentialFetch(url: string, init: { method: string, headers?: Record<string, string>, body?: string, signal?: AbortSignal },
  trust: readonly CredentialTrust[]): Promise<Response> {
  const endpoint = new URL(url)
  if (endpoint.protocol !== 'https:') return Promise.reject(new Error('TLS is required'))
  const scoped = credentialTrustForEndpoint(endpoint, trust)
  return new Promise((resolve, reject) => {
    const outgoing = request(endpoint, { ...init, ...credentialTlsOptions(scoped), agent: false }, incoming => {
      const chunks: Buffer[] = []
      let bytes = 0
      incoming.on('data', (chunk: Buffer) => {
        bytes += chunk.length
        if (bytes > 2 * 1024 * 1024) outgoing.destroy(new Error('Identity provider response is too large'))
        else chunks.push(chunk)
      })
      incoming.once('error', reject)
      incoming.once('end', () => {
        try {
          resolve(new Response(Buffer.concat(chunks).toString('utf8'), {
            status: incoming.statusCode,
            headers: Object.fromEntries(Object.entries(incoming.headers).filter((entry): entry is [string, string] => typeof entry[1] === 'string')),
          }))
        } catch (error) { reject(error) }
      })
    })
    outgoing.once('error', error => {
      void classifyCertificateFailure(error, scoped, (outgoing.socket as TLSSocket | null)?.getPeerCertificate()?.fingerprint256, () => observeCertificate(connect, {
        host: endpoint.hostname.replace(/^\[|\]$/g, ''), port: Number(endpoint.port || 443),
        servername: isIP(endpoint.hostname.replace(/^\[|\]$/g, '')) ? undefined : endpoint.hostname,
      })).then(reject)
    })
    outgoing.end(init.body)
  })
}
