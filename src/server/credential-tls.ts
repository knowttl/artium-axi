import { X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { get as httpGet, type IncomingMessage, type OutgoingHttpHeaders } from 'node:http'
import { get as httpsGet, request } from 'node:https'
import { connect as connectTcp, isIP, type Socket } from 'node:net'
import { checkServerIdentity, connect, getCACertificates, setDefaultCACertificates, type ConnectionOptions, type TLSSocket } from 'node:tls'
import { domainToASCII } from 'node:url'
import { ArtiumError } from '../shared/errors.js'
import { inspectEndpoint } from './health/preflight.js'
import { log } from './log.js'
import type { ToolName } from './store/credential-store.js'
import type { CredentialTrust } from './store/trusted-certificates.js'

export function certificateEndpoint(value: string | URL) {
  const e = new URL(value), h = e.hostname.toLowerCase(), port = Number(e.port || (e.protocol === 'ldaps:' ? 636 : e.protocol === 'ldap:' ? 389 : 443))
  return { hostname: h.replace(/^\[|\]$/g, ''), port, href: new URL(`${e.protocol}//${h}:${port}/`).href }
}
export const certificateSubject = (c: X509Certificate) => c.subject?.trim() ? c.subject : c.subjectAltName?.match(/^(?:[^",]|"(?:[^"\\]|\\.)*")+/)?.[0].trim() || '(no subject)'
export const ldapStartTlsRequest = '301d02010177188016312e332e362e312e342e312e313436362e3230303337'
export function startLdapTls(socket: Socket): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let rec = Buffer.alloc(0)
    const cleanup = () => { socket.off('data', onData); socket.off('error', onErr); socket.off('close', onClose) }
    const onErr = (e: Error) => { cleanup(); reject(e) }, onClose = () => onErr(Object.assign(new Error('StartTLS connection closed'), { code: 'ECONNRESET' }))
    const onData = (chunk: Buffer) => {
      rec = Buffer.concat([rec, chunk]); if (rec.length < 2) return
      const lb = rec[1] < 128 ? 0 : rec[1] & 127
      if (rec[0] !== 0x30 || lb > 2 || rec.length > 4096 || rec[1] === 128) return onErr(new Error('Invalid StartTLS response'))
      if (rec.length < 2 + lb) return
      const len = lb ? rec.readUIntBE(2, lb) : rec[1], off = 2 + lb
      if (len > 4096) return onErr(new Error('Invalid StartTLS response'))
      if (rec.length < off + len) return
      cleanup()
      const alb = rec[off + 4] < 128 ? 0 : rec[off + 4] & 127, res = off + 5 + alb
      if (rec.subarray(off, off + 4).equals(Buffer.from([2, 1, 1, 0x78])) && alb <= 2 && rec.subarray(res, res + 3).equals(Buffer.from([0x0a, 1, 0]))) resolve()
      else reject(new Error('StartTLS was rejected'))
    }
    socket.on('data', onData).once('error', onErr).once('close', onClose); socket.write(Buffer.from(ldapStartTlsRequest, 'hex'))
  })
}

export interface TrustedCertificate { subject: string; issuer: string; expiresAt: string; fingerprint: string }
export interface TrustedCaBundle { pem: string; certificates: readonly TrustedCertificate[] }
const certPemRe = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g

export function loadTrustedCa(env: NodeJS.ProcessEnv = process.env,
  warn: (code: 'CA_EXPIRED' | 'CA_EXPIRING', fp: string) => void = (code, fingerprint) => log('warn', 'trusted-ca', { code, fingerprint }), now = Date.now()): TrustedCaBundle | undefined {
  const file = env.ARTIUM_AXI_EXTRA_CA_FILE; if (file === undefined) return
  const refuse = (reason: string): never => { throw new ArtiumError('INVALID_INPUT', `ARTIUM_AXI_EXTRA_CA_FILE ${reason}.`, 'Mount a readable PEM bundle containing only public certificates, then restart the server.') }
  let contents: string; try { contents = readFileSync(file, 'utf8') } catch { return refuse('must be a readable PEM bundle') }
  if (/-----BEGIN [^-]*PRIVATE KEY-----/.test(contents)) refuse('must not contain a private key')
  const blocks = contents.match(certPemRe); if (!blocks?.length) return refuse('must contain at least one certificate')
  if (contents.replace(certPemRe, '').trim()) refuse('contains malformed PEM or non-certificate data')
  const certificates = blocks.map(block => {
    let cert: X509Certificate; try { cert = new X509Certificate(block) } catch { return refuse('contains a malformed certificate') }
    const exp = Date.parse(cert.validTo); if (exp <= now + 30 * 86400000) warn(exp <= now ? 'CA_EXPIRED' : 'CA_EXPIRING', cert.fingerprint256)
    return { subject: certificateSubject(cert), issuer: cert.issuer ?? '(no issuer)', expiresAt: new Date(exp).toISOString(), fingerprint: cert.fingerprint256 }
  })
  return { pem: blocks.join('\n') + '\n', certificates }
}
export const installTrustedCa = (b: TrustedCaBundle | undefined) => { if (b) setDefaultCACertificates([...getCACertificates('default'), ...b.pem.match(certPemRe)!]) }
export const certificatePinMismatchMessage = 'The stored certificate fingerprint differs from the presented one. Ask an administrator to re-inspect the certificate on the tool page.'
export function certificatePinError(trust: readonly Pick<CredentialTrust, 'mode' | 'leafFingerprint'>[], fp?: string): Error | undefined {
  const pins = trust.filter(c => c.mode === 'pin')
  if (fp && pins.length && !pins.some(p => p.leafFingerprint === fp)) return Object.assign(new Error(certificatePinMismatchMessage), { code: 'CERTIFICATE_PIN_MISMATCH' })
}
export async function classifyCertificateFailure(error: Error, trust: readonly Pick<CredentialTrust, 'mode' | 'leafFingerprint'>[], fp: string | undefined, observe?: () => Promise<string | undefined>): Promise<Error> {
  if (!trust.some(c => c.mode === 'pin')) return error
  if (!fp && observe) { try { fp = await observe() } catch { return error } }
  return certificatePinError(trust, fp) ?? error
}
export function observeCertificate(connectTls: typeof connect, options: ConnectionOptions, protocol = 'https:'): Promise<string | undefined> {
  return new Promise(resolve => {
    let secure: TLSSocket | undefined; const plain = protocol === 'ldap:' ? connectTcp({ host: options.host, port: options.port! }) : undefined
    const finish = (fp?: string) => { clearTimeout(timer); secure?.destroy(); plain?.destroy(); resolve(fp) }, timer = setTimeout(() => finish(), 3000)
    const handshake = () => {
      secure = connectTls({ host: options.host, port: options.port, servername: options.servername, minVersion: options.minVersion, maxVersion: options.maxVersion, rejectUnauthorized: false, ...(plain ? { socket: plain } : {}) })
      secure.once('secureConnect', () => finish(secure?.getPeerCertificate().fingerprint256)).once('error', () => finish()).once('close', () => finish())
    }
    if (plain) plain.once('error', () => finish()).once('close', () => finish()).once('connect', () => { void startLdapTls(plain).then(() => { if (!plain.destroyed) handshake() }, () => finish()) })
    else handshake()
  })
}

let cachedDefaultCas: readonly string[] | undefined
export function clearDefaultCaCache(): void { cachedDefaultCas = undefined }
const defaultCas = (): readonly string[] => process.env.VITEST ? getCACertificates('default') : (cachedDefaultCas ??= getCACertificates('default'))
export const credentialTlsOptions = (trust: readonly CredentialTrust[], ca?: string, verifyHostname = true): ConnectionOptions =>
  buildCredentialTlsOptions({ checkServerIdentity, getCACertificates }, trust, trust.length > 0 ? undefined : ca ? [...defaultCas(), ca] : [...defaultCas()], verifyHostname)
export function buildCredentialTlsOptions(tls: Pick<typeof import('node:tls'), 'checkServerIdentity' | 'getCACertificates'>,
  trust: readonly Pick<CredentialTrust, 'mode' | 'pem' | 'leafFingerprint'>[], ca?: ConnectionOptions['ca'], verifyHostname = true): ConnectionOptions {
  const anchored = trust.length > 0, roots = anchored ? [] : ca === undefined ? tls.getCACertificates('default') : [ca].flat()
  return { rejectUnauthorized: true, ca: [...roots, ...trust.map(c => c.pem)], allowPartialTrustChain: anchored, checkServerIdentity: (h, c) => (verifyHostname ? tls.checkServerIdentity(h, c) : undefined) ?? certificatePinError(trust, c.fingerprint256) }
}
export const credentialTrustForEndpoint = (endpoint: URL, trust: readonly CredentialTrust[]) => { const href = certificateEndpoint(endpoint).href; return trust.filter(c => certificateEndpoint(c.endpoint).href === href) }
export const requestCredentialHttps = (endpoint: URL, init: { method: string, headers?: OutgoingHttpHeaders, signal?: AbortSignal }, trust: readonly CredentialTrust[], onResponse: (m: IncomingMessage) => void) =>
  request(endpoint, { ...init, ...credentialTlsOptions(credentialTrustForEndpoint(endpoint, trust)), agent: false }, onResponse)
export const connectCredentialTls = (endpoint: URL, trust: readonly CredentialTrust[]): TLSSocket => { const { hostname: host, port } = certificateEndpoint(endpoint); return connect({ host, port, servername: isIP(host) ? undefined : host, ...credentialTlsOptions(credentialTrustForEndpoint(endpoint, trust)) }) }

export function credentialFetch(url: string, init: { method: string, headers?: Record<string, string>, body?: string, signal?: AbortSignal }, trust: readonly CredentialTrust[]): Promise<Response> {
  const endpoint = new URL(url); if (endpoint.protocol !== 'https:') return Promise.reject(new Error('TLS is required'))
  const scoped = credentialTrustForEndpoint(endpoint, trust)
  return new Promise((resolve, reject) => {
    const out = request(endpoint, { ...init, ...credentialTlsOptions(scoped), agent: false }, inc => {
      const chunks: Buffer[] = []; let bytes = 0
      inc.on('data', (c: Buffer) => { bytes += c.length; if (bytes > 2 * 1024 * 1024) out.destroy(new Error('Identity provider response is too large')); else chunks.push(c) })
      inc.once('error', reject).once('end', () => { try { resolve(new Response(Buffer.concat(chunks).toString('utf8'), { status: inc.statusCode, headers: Object.fromEntries(Object.entries(inc.headers).filter((e): e is [string, string] => typeof e[1] === 'string')) })) } catch (e) { reject(e) } })
    })
    out.once('error', e => {
      const host = endpoint.hostname.replace(/^\[|\]$/g, '')
      void classifyCertificateFailure(e, scoped, (out.socket as TLSSocket | null)?.getPeerCertificate()?.fingerprint256, () => observeCertificate(connect, { host, port: Number(endpoint.port || 443), servername: isIP(host) ? undefined : endpoint.hostname })).then(reject)
    })
    out.end(init.body)
  })
}

export function certificateDetails(c: X509Certificate, hostname: string, now = Date.now()) {
  const key = c.publicKey, cb = key.asymmetricKeyDetails?.namedCurve?.match(/\d+/)?.[0]
  const bits = key.asymmetricKeyDetails?.modulusLength ?? (cb ? Number(cb) : key.asymmetricKeyType === 'ed25519' ? 256 : key.asymmetricKeyType === 'ed448' ? 448 : null)
  return {
    subject: certificateSubject(c), issuer: c.issuer ?? '(no issuer)', subjectAlternativeNames: c.subjectAltName ?? '',
    validFrom: new Date(c.validFrom).toISOString(), expiresAt: new Date(c.validTo).toISOString(), fingerprint: c.fingerprint256,
    matchesHostname: Boolean(isIP(hostname) ? c.checkIP(hostname) : c.checkHost(hostname)), expired: Date.parse(c.validTo) <= now, notYetValid: Date.parse(c.validFrom) > now,
    weakKey: bits !== null && (['rsa', 'rsa-pss', 'dsa'].includes(key.asymmetricKeyType ?? '') ? bits < 2048 : bits < 224),
    keyType: key.asymmetricKeyType ?? 'unknown', keyBits: bits, signatureAlgorithm: (c as X509Certificate & { signatureAlgorithm: string }).signatureAlgorithm,
    selfSigned: Boolean(c.subject?.trim() && c.issuer?.trim() && c.subject === c.issuer && c.verify(key)), ca: c.ca,
  }
}

async function fetchIssuer(leaf: X509Certificate): Promise<X509Certificate | undefined> {
  const entry = leaf.infoAccess?.split('\n').find(l => l.startsWith('CA Issuers - URI:')); if (!entry) return
  try {
    const val = entry.slice('CA Issuers - URI:'.length), url = new URL(val.startsWith('"') ? JSON.parse(val) : val)
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return
    const contents = await new Promise<Buffer>((resolve, reject) => {
      const req = (url.protocol === 'https:' ? httpsGet : httpGet)(url, res => {
        if (res.statusCode !== 200) { reject(new Error('Issuer retrieval requires a direct successful response')); res.destroy(); req.destroy(); return }
        let bytes = 0; const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => { bytes += c.length; if (bytes > 128 * 1024) { reject(new Error('Issuer certificate exceeds the size limit')); res.destroy(); req.destroy() } else chunks.push(c) })
        res.once('error', reject).once('aborted', () => reject(new Error('Issuer retrieval was interrupted'))).once('end', () => resolve(Buffer.concat(chunks)))
      })
      const timer = setTimeout(() => req.destroy(new Error('Issuer retrieval timed out')), 3000)
      req.once('error', reject).once('close', () => clearTimeout(timer))
    })
    if (contents.includes(Buffer.from('-----BEGIN')) && !/^\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(contents.toString('utf8'))) return
    const issuer = new X509Certificate(contents); if (issuer.ca && leaf.checkIssued(issuer) && leaf.verify(issuer.publicKey)) return issuer
  } catch {}
}

export async function inspectCertificate(endpoint: URL, ca?: string, maxVersion?: 'TLSv1.2', connectAddress?: string, serverName?: string, trust: readonly CredentialTrust[] = []) {
  const { hostname: host, href } = certificateEndpoint(endpoint), presented = await inspectEndpoint(endpoint, ca, undefined, maxVersion, trust, { connectAddress, serverName })
  if (!presented.chain.length) throw new Error('The endpoint presented no certificate')
  const leaf = presented.chain[0], intermediate = presented.chain.length === 1 && ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY'].includes(presented.verificationError ?? '') ? await fetchIssuer(leaf) : undefined
  const chain = [...presented.chain, ...(intermediate ? [intermediate] : [])].map(c => certificateDetails(c, serverName ?? host)), warnings: string[] = []
  if (!chain[0].matchesHostname) warnings.push('The hostname does not match the certificate names.')
  for (const c of chain) { if (c.expired) warnings.push('A certificate has expired.'); if (c.notYetValid) warnings.push('A certificate is not yet valid.'); if (c.weakKey) warnings.push('A certificate uses a weak public key.') }
  if (!chain[0].matchesHostname || chain.some(c => c.expired || c.notYetValid)) warnings.push('Trust does not bypass hostname or validity checks. Renew the certificate or use its matching hostname to fix these failures.')
  const reason = !presented.verificationError ? 'No trust is needed. The certificate verifies with this server’s existing trust.'
    : intermediate ? 'The server sent no intermediate. Its fetched issuer requires administrator confirmation for CA trust.'
    : chain[0].selfSigned ? 'The server presents a self-signed certificate.' : chain.some(c => c.expired) ? 'A certificate has expired.' : chain.some(c => c.notYetValid) ? 'A certificate is not yet valid.'
    : !chain[0].matchesHostname ? 'The hostname does not match the certificate names.' : presented.verificationError === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ? 'The server sent no intermediate and its issuer could not be verified.'
    : 'The certificate was issued by a CA this server does not trust.'
  const anchor = intermediate ?? presented.chain.find((c, i) => i > 0 && c.ca) ?? leaf, anchorDetails = certificateDetails(anchor, host), now = Date.now()
  for (const [role, c] of [['Leaf', chain[0]], ['Trust anchor', anchorDetails]] as const) {
    const rem = Date.parse(c.expiresAt) - now
    if (rem > 0 && rem <= 7 * 86400000) { warnings.push(`${role} expires within seven days (${c.expiresAt}).`); if (role === 'Trust anchor' && c.ca && !c.selfSigned) warnings.push('This short-lived intermediate trust anchor will rotate. Trust the long-lived root through the server-wide bundle to avoid confirming trust again after rotation.') }
  }
  return { hostname: host, endpoint: href, chain, warnings, reason, verificationError: presented.verificationError ?? null, anchor: anchorDetails, pem: anchor.toString(), leafPem: leaf.toString() }
}

type TlsSettings = { certificate?: string, fingerprint?: string, pin?: string, connectAddress?: string, serverName?: string }
export const credentialTlsSettings: Record<ToolName, TlsSettings> = {
  'unifi-axi': { certificate: 'tls.trustedCertificatePem', fingerprint: 'tls.peerFingerprintSha256', connectAddress: 'tls.connectAddress' },
  'proxmox-axi': { certificate: 'caBundle', fingerprint: 'certificatePin.sha256', pin: 'certificatePin' }, 'technitium-axi': { certificate: 'caFile', serverName: 'tlsServerName' },
  'ldap-axi': { certificate: 'caFile' }, 'vectra-axi': { certificate: 'caBundle' }, 'kubernetes-axi': { certificate: 'certificateAuthority', serverName: 'tlsServerName' },
  'gh-axi': {}, 'ado-axi': {}, 'az-axi': {}, 'mg-axi': {}, 'awx-axi': {}, 'beyondtrust-axi': {}, 'checkpoint-axi': {}, 'falcon-axi': {}, 'gitea-axi': {}, 'hybrid-axi': {}, 'shodan-axi': {}, 'tenable-axi': {}, 'ssh-axi': {}, 'ha-axi': {}, 'rest-axi': {},
}
export const tlsFieldDefinitions = {
  connectAddress: { label: 'Connect via IP address', help: 'Connect to this IP while verifying the certificate identity. Leave blank to use the saved URL.', unsupported: 'This tool does not support a separate connection IP address. The connection uses its saved endpoint.' },
  serverName: { label: 'Certificate name to verify', help: 'Verify this DNS name in the certificate. Chain, validity and fingerprint checks still apply. Leave blank to verify the saved URL.', unsupported: 'This tool does not support a separate certificate name. The certificate must match its saved endpoint.' },
  certificate: { label: 'Trusted certificate', help: 'Paste PEM certificate contents or upload a PEM file. Leave blank to keep saved trust for the same endpoint.' },
  fingerprint: { label: 'SHA-256 fingerprint', help: 'Enter the 64 hexadecimal characters shown by the appliance. Compare through an independent trusted route.' },
}
const readPath = (v: Record<string, unknown>, path?: string) => path?.split('.').reduce<unknown>((p, k) => p && typeof p === 'object' ? (p as Record<string, unknown>)[k] : undefined, v)
export function savedCertificateTrust(tool: ToolName, value: Record<string, unknown>, records: readonly { mode: 'ca' | 'pin' }[] = []) {
  const s = credentialTlsSettings[tool], pem = readPath(value, s.certificate) as string | undefined, fingerprint = readPath(value, s.fingerprint) as string | undefined
  let certificate: X509Certificate | undefined; if (pem) { try { certificate = new X509Certificate(pem) } catch { certificate = undefined } }
  const selfSignedPin = certificate && certificate.issuer === certificate.subject && certificate.verify(certificate.publicKey) && fingerprint?.replaceAll(':', '').toLowerCase() === certificate.fingerprint256.replaceAll(':', '').toLowerCase()
  const explicitCa = records.some(r => r.mode === 'ca'), isCa = Boolean(certificate?.ca && (explicitCa || !selfSignedPin))
  return { pem, fingerprint, certificate, isCa, mode: (explicitCa ? 'ca' : records.length ? 'pin' : certificate ? isCa ? 'ca' : 'pin' : fingerprint ? 'pin' : null) as 'pin' | 'ca' | null }
}
export function certificateTrustFields(tool: ToolName, value: Record<string, unknown>, pem: string, fingerprint: string, mode: 'ca' | 'pin', replace = false) {
  const s = credentialTlsSettings[tool]
  if (!s.certificate) throw new ArtiumError('INVALID_INPUT', 'This tool does not support a shared trusted certificate field. Use endpoint trust instead.')
  if (!replace && (readPath(value, s.certificate) || (s.fingerprint && readPath(value, s.fingerprint)))) throw new ArtiumError('INVALID_INPUT', 'An existing certificate or fingerprint must be replaced manually in Certificate verification.')
  const norm = fingerprint.replaceAll(':', '').toLowerCase(), next = { ...value }
  const write = (p: string, c: string) => { const [r, k] = p.split('.') as [string, string?]; next[r] = k ? { ...(next[r] as object), [k]: c } : c }
  if (!(replace && (mode === 'ca' || s.pin && !readPath(value, s.certificate)))) write(s.certificate, pem)
  if (s.fingerprint && !s.pin) write(s.fingerprint, norm)
  if (s.pin && (mode === 'pin' || value[s.pin])) { write(s.fingerprint!, norm); next[s.pin] = value[s.pin] ? { ...(next[s.pin] as object), sha256: norm } : { ...(next[s.pin] as object), origin: value.origin, replaceHostname: false } }
  return next
}
export function certificateNameChange(tool: ToolName, value: Record<string, unknown>, endpoint: URL, leafPem: string) {
  const s = credentialTlsSettings[tool], cert = new X509Certificate(leafPem), host = endpoint.hostname.replace(/^\[|\]$/g, ''), id = s.serverName ? String(value[s.serverName] || host) : host
  if (isIP(id) ? cert.checkIP(id) : cert.checkHost(id)) return null
  const names = [...(cert.subjectAltName ?? '').matchAll(/DNS:("(?:[^"\\]|\\.)*"|[^,]+)/g)].map(m => m[1]!.startsWith('"') ? JSON.parse(m[1]!) as string : m[1]!.trim())
  if (!names.length) names.push(...[cert.toLegacyObject().subject.CN ?? ''].flat())
  const certificateName = names.map(n => domainToASCII(n).toLowerCase()).find(n => /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(n) && !isIP(n) && cert.checkHost(n))
  const connectAddress = s.connectAddress ? String(readPath(value, s.connectAddress) || host) : host
  const refusalReason = !certificateName ? 'The certificate has no concrete DNS name to use. Configure a matching certificate name manually.'
    : !s.connectAddress && !s.serverName ? (tool === 'proxmox-axi' ? 'This tool cannot keep connecting to the IP with separate hostname verification. Its fingerprint replacement option bypasses hostname verification.' : tlsFieldDefinitions.connectAddress.unsupported)
    : s.connectAddress && !isIP(connectAddress) ? 'This tool requires an IP connection address and cannot preserve a DNS connection address.'
    : s.connectAddress && s.certificate && s.fingerprint && (!readPath(value, s.certificate) || !readPath(value, s.fingerprint)) ? 'Save the trusted certificate and SHA-256 fingerprint in Certificate verification first, then inspect again to use this name.' : null
  return { certificateName: certificateName ?? null, connectAddress, refusalReason }
}
export function useCertificateName(tool: ToolName, value: Record<string, unknown>, endpoint: URL, leafPem: string) {
  const ch = certificateNameChange(tool, value, endpoint, leafPem); if (!ch || ch.refusalReason || !ch.certificateName) throw new ArtiumError('INVALID_INPUT', ch?.refusalReason ?? undefined)
  const s = credentialTlsSettings[tool]; if (s.serverName) return { ...value, [s.serverName]: ch.certificateName }
  const origin = new URL(String(value.origin)); origin.hostname = ch.certificateName; return { ...value, origin: origin.origin, tls: { ...(value.tls as object), connectAddress: ch.connectAddress } }
}
export const tlsCredentialRoots = (tool: ToolName) => [...new Set(Object.values(credentialTlsSettings[tool]).filter((v): v is string => typeof v === 'string').map(p => p.split('.')[0]!))]
export function retainCredentialTls(tool: ToolName, stored: Record<string, unknown>, value: Record<string, unknown>): Record<string, unknown> {
  const next = { ...value }, tlsObj = value.tls && typeof value.tls === 'object' && !Array.isArray(value.tls) ? value.tls as Record<string, unknown> : undefined
  if (tool === 'unifi-axi' && tlsObj && Object.hasOwn(tlsObj, 'trustedCertificatePem') !== Object.hasOwn(tlsObj, 'peerFingerprintSha256')) throw new ArtiumError('INVALID_INPUT', 'Enter the trusted certificate and SHA-256 fingerprint together.')
  if (stored.origin === value.origin && stored.url === value.url) {
    for (const root of tlsCredentialRoots(tool)) if (!Object.hasOwn(next, root) && Object.hasOwn(stored, root)) next[root] = stored[root]
    if (tool === 'unifi-axi' && tlsObj) next.tls = { ...(stored.tls as object), ...tlsObj }
  }
  const s = credentialTlsSettings[tool]
  if (s.pin && value[s.pin] && typeof value[s.pin] === 'object' && !Array.isArray(value[s.pin])) {
    const pin = value[s.pin] as Record<string, unknown>
    if (Object.keys(pin).length > 0 && Object.keys(pin).every(k => k === 'sha256' || k === 'replaceHostname')) { const prev = stored.origin === value.origin ? stored[s.pin] : undefined; next[s.pin] = { ...(prev && typeof prev === 'object' ? prev : {}), origin: value.origin, ...pin } }
  }
  for (const root of tlsCredentialRoots(tool)) if (next[root] === null) delete next[root]
  if (s.serverName && next[s.serverName] === null) delete next[s.serverName]
  if (s.connectAddress && next.tls && typeof next.tls === 'object' && !Array.isArray(next.tls)) {
    const tls = { ...next.tls } as Record<string, unknown>; if (tls.connectAddress === null) delete tls.connectAddress; if (Object.keys(tls).length) next.tls = tls; else delete next.tls
  }
  return next
}
