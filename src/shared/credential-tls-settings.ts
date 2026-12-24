import type { toolSchema } from './api.js'
import { ArtiumError } from './errors.js'

type ToolName = typeof toolSchema.options[number]
type TlsSettings = { certificate?: string, fingerprint?: string, pin?: string, connectAddress?: string, serverName?: string }
export const credentialTlsSettings: Record<ToolName, TlsSettings> = {
  'unifi-axi': { certificate: 'tls.trustedCertificatePem', fingerprint: 'tls.peerFingerprintSha256', connectAddress: 'tls.connectAddress' },
  'proxmox-axi': { certificate: 'caBundle', fingerprint: 'certificatePin.sha256', pin: 'certificatePin' }, 'technitium-axi': { certificate: 'caFile', serverName: 'tlsServerName' },
  'ldap-axi': { certificate: 'caFile' }, 'vectra-axi': { certificate: 'caBundle' }, 'kubernetes-axi': { certificate: 'certificateAuthority', serverName: 'tlsServerName' },
  'gh-axi': {}, 'ado-axi': {}, 'az-axi': {}, 'mg-axi': {}, 'awx-axi': {}, 'beyondtrust-axi': {}, 'checkpoint-axi': {}, 'falcon-axi': {}, 'gitea-axi': {}, 'hybrid-axi': {}, 'shodan-axi': {}, 'tenable-axi': {}, 'ssh-axi': {}, 'ha-axi': {}, 'rest-axi': {},
}
export const tlsCredentialRoots = (tool: ToolName) => [...new Set(Object.values(credentialTlsSettings[tool]).filter((v): v is string => typeof v === 'string').map(p => p.split('.')[0]!))]
/** The value a save stores: it keeps the saved certificate settings while the address stays the same, completes a partial one and removes one set to null. */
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
