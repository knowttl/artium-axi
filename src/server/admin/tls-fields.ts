import { X509Certificate } from 'node:crypto'
import type { TlsField, TlsRemoval, TlsSection } from '../../views/certificate-verification.js'
import { credentialTlsSettings, tlsFieldDefinitions } from '../credential-tls-settings.js'
import type { ToolName } from '../store/credential-store.js'

export function tlsSection(tool: ToolName, metadata: Record<string, unknown>): TlsSection | null {
  if (tool === 'ssh-axi') return null
  const settings = credentialTlsSettings[tool], read = (path?: string): unknown => path?.split('.').reduce<any>((v, k) => v?.[k], metadata)
  const field = (kind: keyof typeof tlsFieldDefinitions, path: string, value = '', required = false): TlsField => {
    const def = tlsFieldDefinitions[kind]
    return { path, id: `tls-${tool}-${kind}`, label: def.label, help: def.help + (tool === 'kubernetes-axi' && kind === 'serverName' ? ' Requires a saved exact certificate pin for this endpoint. Calls and credential tests refuse a name without that pin.' : ''), value, required, clearable: kind === 'connectAddress' || kind === 'serverName', upload: kind === 'certificate' ? 'Upload PEM certificate' : undefined }
  }
  const removal = (path: string, label: string): TlsRemoval => ({ path, label: `Remove ${label} on save` }), pem = String(read(settings.certificate) ?? '')
  const fingerprints = (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []).map(c => { try { return new X509Certificate(c).fingerprint256 } catch { return 'Certificate fingerprint unavailable. Inspect the certificate before replacing trust.' } })
  const fp = read(settings.fingerprint), unifi = tool === 'unifi-axi', k8s = tool === 'kubernetes-axi'
  return {
    legend: 'Certificate verification', intro: 'Certificate identity, chain or pin, validity and fingerprint verification remain required. Manage endpoint trust in Trusted certificates after saving.',
    connection: (['connectAddress', 'serverName'] as const).map(k => settings[k] ? { field: field(k, settings[k], String(read(settings[k]) ?? '')) } : { label: tlsFieldDefinitions[k].label, unsupported: tlsFieldDefinitions[k].unsupported }),
    saved: { certificateLabel: `${tlsFieldDefinitions.certificate.label} (saved, read-only)`, certificate: pem || 'No certificate stored in this credential. See Trusted certificates below for instance trust.', fingerprintLabel: tlsFieldDefinitions.fingerprint.label, fingerprint: String(fp || fingerprints.join('\n') || 'No fingerprint stored in this credential.') },
    certificate: settings.certificate ? { summary: `${pem ? 'Replace' : 'Enter'} trusted certificate`, open: !pem && k8s, note: unifi ? 'Supply the certificate and fingerprint together when entering or replacing trust. UniFi requires both for a connection IP override.' : '', fields: [field('certificate', settings.certificate, '', k8s && !pem), ...(unifi ? [field('fingerprint', settings.fingerprint!)] : [])] } : null,
    certificateRemoval: pem && !k8s ? removal(unifi ? 'tls' : settings.certificate!, unifi ? 'certificate, fingerprint and connection IP' : 'trusted certificate') : null,
    pin: settings.pin ? { summary: `${fp ? 'Replace' : 'Enter'} fingerprint pin`, fingerprint: field('fingerprint', settings.fingerprint!), hostname: { id: `tls-${tool}-replace-hostname`, path: `${settings.pin}.replaceHostname`, label: 'Use fingerprint instead of hostname verification', emptyLabel: fp ? 'Keep saved setting' : 'Use hostname verification', help: 'Only enable this when the pinned certificate cannot match the endpoint hostname.' } } : null,
    pinRemoval: settings.pin && fp ? removal(settings.pin, 'fingerprint pin') : null,
    note: k8s ? 'A trusted certificate is required and can only be replaced.' : '',
  }
}
