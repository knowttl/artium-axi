import type { LookupAddress } from 'node:dns'
import { X509Certificate } from 'node:crypto'
import { lookup } from 'node:dns/promises'
import { connect, isIP } from 'node:net'
import { checkServerIdentity, connect as connectTls } from 'node:tls'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { certificatePinError, certificatePinMismatchMessage, classifyCertificateFailure, credentialTlsOptions } from '../credential-tls.js'
import { certificateEndpoint } from '../certificate-endpoint.js'
import { startLdapTls } from '../ldap-starttls.js'
import type { ToolName } from '../store/credential-store.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { certificateErrorCodePattern, diagnosticError } from './diagnostic.js'
import { ArtiumError, runtimeTlsDiagnostic } from '../../shared/errors.js'

function verificationCode(error: unknown): string {
  const code = (error as NodeJS.ErrnoException)?.code
  return typeof code === 'string' && /^[A-Za-z][A-Za-z0-9_]{0,79}$/.test(code) ? code : 'CONNECTION_FAILED'
}

type NativeTls = { connectAddress?: string, serverName?: string, peerFingerprintSha256?: string,
  certificatePin?: { sha256: string, origin: string, replaceHostname?: boolean } }

// The handshake sends no application data or credentials. Each stage has a deadline.
export async function inspectEndpoint(endpoint: URL, ca?: string, timeoutMs = 5000, maxVersion?: 'TLSv1.2',
  trust: readonly CredentialTrust[] = [], native: NativeTls = {}):
Promise<{ chain: X509Certificate[], verificationError?: string }> {
  const { hostname: host, port } = certificateEndpoint(endpoint)
  let addresses: LookupAddress[]
  let timer: NodeJS.Timeout | undefined
  try {
    addresses = await Promise.race([lookup(native.connectAddress ?? host, { all: true }), new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(), { code: 'ETIMEDOUT' })), timeoutMs)
    })])
  } catch (error) {
    throw diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: 'DNS', host, toolCode: verificationCode(error), message: `DNS lookup failed for ${host}: ${verificationCode(error)}.` })
  } finally { clearTimeout(timer) }
  const socket = connect({ host: native.connectAddress ?? host, port, autoSelectFamily: true,
    lookup: (_hostname, _options, callback) => callback(null, addresses) })
  try {
    await new Promise<void>((resolve, reject) => {
      socket.setTimeout(timeoutMs, () => socket.destroy(Object.assign(new Error(), { code: 'ETIMEDOUT' })))
      socket.once('connect', resolve)
      socket.once('error', reject)
      socket.once('close', () => reject(Object.assign(new Error(), { code: 'ECONNRESET' })))
    })
  } catch (error) {
    socket.destroy()
    throw diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: 'TCP', host, toolCode: verificationCode(error), message: `TCP connection failed for ${host}:${port}: ${verificationCode(error)}.` })
  }
  if (endpoint.protocol === 'ldap:') {
    try {
      await startLdapTls(socket)
    } catch (error) {
      socket.destroy()
      const code = verificationCode(error)
      if (code !== 'CONNECTION_FAILED') throw diagnosticError('UPSTREAM_NETWORK_FAILED', {
        stage: 'TLS', host, toolCode: code, message: `LDAP StartTLS connection failed for ${host}: ${code}.` })
      throw diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, message: `LDAP StartTLS negotiation failed for ${host}.`, hint: 'Check that the directory supports StartTLS on this port.' })
    }
  }
  // Node verifies chain and hostname even with rejectUnauthorized=false. Retain the
  // peer certificate for the diagnostic, then require authorized before success.
  // No application bytes or credentials are sent on this socket.
  const secure = connectTls({ ...credentialTlsOptions(trust, ca, !native.certificatePin?.replaceHostname), socket, host,
    servername: native.serverName ?? (isIP(host) ? undefined : host), rejectUnauthorized: false, ...(maxVersion ? { maxVersion } : {}) })
  try {
    await new Promise<void>((resolve, reject) => {
      secure.setTimeout(timeoutMs, () => secure.destroy(Object.assign(new Error(), { code: 'ETIMEDOUT' })))
      secure.once('secureConnect', resolve)
      secure.once('error', reject)
      secure.once('close', () => reject(Object.assign(new Error(), { code: 'ECONNRESET' })))
    })
    const chain: X509Certificate[] = []
    let peer = secure.getPeerCertificate(true)
    const seen = new Set<string>()
    while (peer?.raw && !seen.has(peer.fingerprint256)) {
      seen.add(peer.fingerprint256)
      chain.push(new X509Certificate(peer.raw))
      peer = peer.issuerCertificate
    }
    let failure = !secure.authorized ? await classifyCertificateFailure(
      Object.assign(new Error(), { code: String(secure.authorizationError) }), trust, chain[0]?.fingerprint256) : undefined
    const pin = native.certificatePin
    const fingerprint = chain[0]?.fingerprint256.replaceAll(':', '').toLowerCase()
    if (pin) {
      const certificate = chain[0]
      const identityError = !pin.replaceHostname ? checkServerIdentity(host, secure.getPeerCertificate()) : undefined
      failure = pin.origin !== endpoint.origin || fingerprint !== pin.sha256.toLowerCase()
        ? Object.assign(new Error(), { code: 'CERTIFICATE_PIN_MISMATCH' })
        : !certificate || Date.now() < Date.parse(certificate.validFrom) || Date.now() > Date.parse(certificate.validTo)
          ? Object.assign(new Error(), { code: 'CERT_HAS_EXPIRED' }) : identityError
    } else if (native.peerFingerprintSha256 && fingerprint !== native.peerFingerprintSha256.toLowerCase()) {
      failure = Object.assign(new Error(), { code: 'CERTIFICATE_PIN_MISMATCH' })
    }
    failure = certificatePinError(trust, chain[0]?.fingerprint256) ?? failure
    return { chain, ...(failure ? { verificationError: (failure as NodeJS.ErrnoException).code } : {}) }
  } catch (error) {
    const certificate = secure.getPeerCertificate()
    const code = verificationCode(await classifyCertificateFailure(error as Error, trust, certificate?.fingerprint256))
    if (!secure.authorizationError && !certificateErrorCodePattern.test(code)) {
      throw diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: 'TLS', host, toolCode: code, [runtimeTlsDiagnostic]: true,
        message: `TLS connection failed for ${host}: ${code}.` })
    }
    const issuer = certificate?.issuer ? Object.entries(certificate.issuer).map(([key, value]) => `${key}=${value}`).join(', ') : undefined
    throw diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, [runtimeTlsDiagnostic]: true,
      message: code === 'CERTIFICATE_PIN_MISMATCH' ? certificatePinMismatchMessage : `TLS verification failed for ${host}: ${code}.`, toolCode: code,
      ...(issuer && code !== 'CERTIFICATE_PIN_MISMATCH' ? { issuer } : {}), trust: /SELF_SIGNED/.test(code) ? 'self-signed' : 'untrusted',
      hint: 'Check the presented chain and the upstream trusted-CA configuration (see docs/runbook.md; trusted-CA support is tracked in issue #99).' })
  } finally { secure.destroy(); socket.destroy() }
}

export async function preflightEndpoint(endpoint: URL, ca?: string, timeoutMs = 5000, maxVersion?: 'TLSv1.2',
  trust: readonly CredentialTrust[] = [], native: NativeTls = {}): Promise<void> {
  const result = await inspectEndpoint(endpoint, ca, timeoutMs, maxVersion, trust, native)
  if (!result.verificationError) return
  const host = endpoint.hostname.replace(/^\[|\]$/g, '')
  const code = result.verificationError
  throw diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, [runtimeTlsDiagnostic]: true,
    message: code === 'CERTIFICATE_PIN_MISMATCH' ? certificatePinMismatchMessage : `TLS verification failed for ${host}: ${code}.`, toolCode: code,
    ...(result.chain[0] && code !== 'CERTIFICATE_PIN_MISMATCH' ? { issuer: result.chain[0].issuer.replaceAll('\n', ', ') } : {}),
    trust: /SELF_SIGNED/.test(code) ? 'self-signed' : 'untrusted',
    hint: 'Ask an administrator to inspect the presented certificate on the tool page.' })
}

export async function preflight(tool: ToolName, credential: Record<string, unknown>, trust: readonly CredentialTrust[] = []): Promise<void> {
  if (tool === 'kubernetes-axi' && credential.tlsServerName
    && !trust.some(certificate => certificate.mode === 'pin'
      && certificateEndpoint(certificate.endpoint).href === certificateEndpoint(String(credential.origin)).href)) {
    throw new ArtiumError('INVALID_INPUT', 'A managed Kubernetes certificate name requires an exact certificate pin for the saved endpoint.')
  }
  const tls = tool === 'unifi-axi' ? credential.tls as NativeTls & { trustedCertificatePem?: string } | undefined : undefined
  const native: NativeTls = tool === 'proxmox-axi' ? { certificatePin: credential.certificatePin as NativeTls['certificatePin'] }
    : ['technitium-axi', 'kubernetes-axi'].includes(tool) ? { serverName: credential.tlsServerName as string | undefined } : tls ?? {}
  const ca = credential.caBundle ?? credential.caFile ?? credential.certificateAuthority
    ?? tls?.trustedCertificatePem
  for (const endpoint of toolEndpoints(tool, credential)) {
    await preflightEndpoint(endpoint, typeof ca === 'string' ? ca : undefined, undefined,
      tool === 'ldap-axi' && credential.tlsMaxVersion === '1.2' ? 'TLSv1.2' : undefined,
      trust.filter(certificate => certificateEndpoint(certificate.endpoint).href === certificateEndpoint(endpoint).href), native)
  }
}
