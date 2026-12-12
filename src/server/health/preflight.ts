import { X509Certificate } from 'node:crypto'
import type { LookupAddress } from 'node:dns'
import { lookup } from 'node:dns/promises'
import { connect, isIP } from 'node:net'
import { checkServerIdentity, connect as connectTls } from 'node:tls'
import { ArtiumError, runtimeTlsDiagnostic } from '../../shared/errors.js'
import { certificateEndpoint, certificatePinError, certificatePinMismatchMessage, classifyCertificateFailure, credentialTlsOptions, startLdapTls } from '../credential-tls.js'
import type { ToolName } from '../store/credential-store.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { certificateErrorCodePattern, diagnosticError } from './diagnostic.js'

const vcode = (e: unknown) => { const c = (e as NodeJS.ErrnoException)?.code; return typeof c === 'string' && /^[A-Za-z][A-Za-z0-9_]{0,79}$/.test(c) ? c : 'CONNECTION_FAILED' }
type NativeTls = { connectAddress?: string; serverName?: string; peerFingerprintSha256?: string; certificatePin?: { sha256: string; origin: string; replaceHostname?: boolean } }

export async function inspectEndpoint(endpoint: URL, ca?: string, timeoutMs = 5000, maxVersion?: 'TLSv1.2', trust: readonly CredentialTrust[] = [], native: NativeTls = {}): Promise<{ chain: X509Certificate[]; verificationError?: string }> {
  const { hostname: host, port } = certificateEndpoint(endpoint); let addresses: LookupAddress[], timer: NodeJS.Timeout | undefined
  try { addresses = await Promise.race([lookup(native.connectAddress ?? host, { all: true }), new Promise<never>((_, rej) => { timer = setTimeout(() => rej(Object.assign(new Error(), { code: 'ETIMEDOUT' })), timeoutMs) })]) }
  catch (e) { throw diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: 'DNS', host, toolCode: vcode(e), message: `DNS lookup failed for ${host}: ${vcode(e)}.` }) } finally { clearTimeout(timer) }
  const socket = connect({ host: native.connectAddress ?? host, port, autoSelectFamily: true, lookup: (_h, _o, cb) => cb(null, addresses) })
  try { await new Promise<void>((res, rej) => { socket.setTimeout(timeoutMs, () => socket.destroy(Object.assign(new Error(), { code: 'ETIMEDOUT' }))); socket.once('connect', res).once('error', rej).once('close', () => rej(Object.assign(new Error(), { code: 'ECONNRESET' }))) }) }
  catch (e) { socket.destroy(); throw diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: 'TCP', host, toolCode: vcode(e), message: `TCP connection failed for ${host}:${port}: ${vcode(e)}.` }) }
  if (endpoint.protocol === 'ldap:') {
    try { await startLdapTls(socket) } catch (e) {
      socket.destroy(); const c = vcode(e)
      if (c !== 'CONNECTION_FAILED') throw diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: 'TLS', host, toolCode: c, message: `LDAP StartTLS connection failed for ${host}: ${c}.` })
      throw diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, message: `LDAP StartTLS negotiation failed for ${host}.`, hint: 'Check that the directory supports StartTLS on this port.' })
    }
  }
  const secure = connectTls({ ...credentialTlsOptions(trust, ca, !native.certificatePin?.replaceHostname), socket, host, servername: native.serverName ?? (isIP(host) ? undefined : host), rejectUnauthorized: false, ...(maxVersion ? { maxVersion } : {}) })
  try {
    await new Promise<void>((res, rej) => { secure.setTimeout(timeoutMs, () => secure.destroy(Object.assign(new Error(), { code: 'ETIMEDOUT' }))); secure.once('secureConnect', res).once('error', rej).once('close', () => rej(Object.assign(new Error(), { code: 'ECONNRESET' }))) })
    const chain: X509Certificate[] = [], seen = new Set<string>()
    for (let peer = secure.getPeerCertificate(true); peer?.raw && !seen.has(peer.fingerprint256); peer = peer.issuerCertificate) { seen.add(peer.fingerprint256); chain.push(new X509Certificate(peer.raw)) }
    let failure = !secure.authorized ? await classifyCertificateFailure(Object.assign(new Error(), { code: String(secure.authorizationError) }), trust, chain[0]?.fingerprint256) : undefined
    const pin = native.certificatePin, fp = chain[0]?.fingerprint256.replaceAll(':', '').toLowerCase()
    if (pin) {
      const cert = chain[0], idErr = !pin.replaceHostname ? checkServerIdentity(host, secure.getPeerCertificate()) : undefined
      failure = pin.origin !== endpoint.origin || fp !== pin.sha256.toLowerCase() ? Object.assign(new Error(), { code: 'CERTIFICATE_PIN_MISMATCH' })
        : !cert || Date.now() < Date.parse(cert.validFrom) || Date.now() > Date.parse(cert.validTo) ? Object.assign(new Error(), { code: 'CERT_HAS_EXPIRED' }) : idErr
    } else if (native.peerFingerprintSha256 && fp !== native.peerFingerprintSha256.toLowerCase()) failure = Object.assign(new Error(), { code: 'CERTIFICATE_PIN_MISMATCH' })
    failure = certificatePinError(trust, chain[0]?.fingerprint256) ?? failure
    return { chain, ...(failure ? { verificationError: (failure as NodeJS.ErrnoException).code } : {}) }
  } catch (e) {
    const cert = secure.getPeerCertificate(), c = vcode(await classifyCertificateFailure(e as Error, trust, cert?.fingerprint256))
    if (!secure.authorizationError && !certificateErrorCodePattern.test(c)) throw diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: 'TLS', host, toolCode: c, [runtimeTlsDiagnostic]: true, message: `TLS connection failed for ${host}: ${c}.` })
    const issuer = cert?.issuer ? Object.entries(cert.issuer).map(([k, v]) => `${k}=${v}`).join(', ') : undefined
    throw diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, [runtimeTlsDiagnostic]: true, message: c === 'CERTIFICATE_PIN_MISMATCH' ? certificatePinMismatchMessage : `TLS verification failed for ${host}: ${c}.`, toolCode: c, ...(issuer && c !== 'CERTIFICATE_PIN_MISMATCH' ? { issuer } : {}), trust: /SELF_SIGNED/.test(c) ? 'self-signed' : 'untrusted', hint: 'Check the presented chain and the upstream trusted-CA configuration (see docs/runbook.md; trusted-CA support is tracked in issue #99).' })
  } finally { secure.destroy(); socket.destroy() }
}

export async function preflightEndpoint(endpoint: URL, ca?: string, timeoutMs = 5000, maxVersion?: 'TLSv1.2', trust: readonly CredentialTrust[] = [], native: NativeTls = {}): Promise<void> {
  const res = await inspectEndpoint(endpoint, ca, timeoutMs, maxVersion, trust, native)
  if (!res.verificationError) return
  const host = endpoint.hostname.replace(/^\[|\]$/g, ''), c = res.verificationError
  throw diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, [runtimeTlsDiagnostic]: true, message: c === 'CERTIFICATE_PIN_MISMATCH' ? certificatePinMismatchMessage : `TLS verification failed for ${host}: ${c}.`, toolCode: c, ...(res.chain[0] && c !== 'CERTIFICATE_PIN_MISMATCH' ? { issuer: res.chain[0].issuer.replaceAll('\n', ', ') } : {}), trust: /SELF_SIGNED/.test(c) ? 'self-signed' : 'untrusted', hint: 'Ask an administrator to inspect the presented certificate on the tool page.' })
}

export async function preflight(tool: ToolName, credential: Record<string, unknown>, trust: readonly CredentialTrust[] = []): Promise<void> {
  if (tool === 'kubernetes-axi' && credential.tlsServerName && !trust.some(c => c.mode === 'pin' && certificateEndpoint(c.endpoint).href === certificateEndpoint(String(credential.origin)).href))
    throw new ArtiumError('INVALID_INPUT', 'A managed Kubernetes certificate name requires an exact certificate pin for the saved endpoint.')
  const tls = tool === 'unifi-axi' ? credential.tls as (NativeTls & { trustedCertificatePem?: string }) | undefined : undefined
  const native: NativeTls = tool === 'proxmox-axi' ? { certificatePin: credential.certificatePin as NativeTls['certificatePin'] } : ['technitium-axi', 'kubernetes-axi'].includes(tool) ? { serverName: credential.tlsServerName as string | undefined } : tls ?? {}
  const ca = credential.caBundle ?? credential.caFile ?? credential.certificateAuthority ?? tls?.trustedCertificatePem
  for (const ep of toolEndpoints(tool, credential)) await preflightEndpoint(ep, typeof ca === 'string' ? ca : undefined, undefined, tool === 'ldap-axi' && credential.tlsMaxVersion === '1.2' ? 'TLSv1.2' : undefined, trust.filter(c => certificateEndpoint(c.endpoint).href === certificateEndpoint(ep).href), native)
}
