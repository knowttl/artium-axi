import { X509Certificate } from 'node:crypto'
import type Database from 'better-sqlite3'
import { certificateDetails, certificateEndpoint } from '../credential-tls.js'
import type { CredentialReference } from './credential-store.js'
import { stmt } from './db.js'

export interface CredentialTrust { endpoint: string; pem: string; fingerprint: string; leafFingerprint: string; mode: 'ca' | 'pin' }

export function readCredentialTrust(db: Database.Database, reference: CredentialReference): CredentialTrust[] {
  const rows = stmt(db, 'SELECT endpoint, pem, leaf_pem AS leafPem, fingerprint, leaf_fingerprint AS leafFingerprint, mode FROM trusted_certificates WHERE credential_id = ?').all(reference.id) as (CredentialTrust & { leafPem: string })[]
  const caEndpoints = new Set(rows.filter(r => r.mode === 'ca').map(r => certificateEndpoint(r.endpoint).href))
  return rows.map(({ leafPem, ...row }) => ({ ...row, pem: row.mode === 'pin' && caEndpoints.has(certificateEndpoint(row.endpoint).href) ? leafPem : row.pem }))
}

const readConfirmedLeaves = (db: Database.Database, credentialId: string) =>
  (stmt(db, 'SELECT endpoint, confirmed_leaf_pem AS pem, confirmed_leaf_fingerprint AS fingerprint FROM certificate_endpoint_state WHERE credential_id = ? AND (confirmed_leaf_fingerprint IS NOT NULL OR confirmed_leaf_pem IS NOT NULL)').all(credentialId) as { endpoint: string; pem: string | null; fingerprint: string | null }[])
    .map(r => ({ endpoint: certificateEndpoint(r.endpoint).href, leaf: r.fingerprint === '' ? null : { fingerprint: r.fingerprint ?? new X509Certificate(r.pem!).fingerprint256, pem: r.pem } }))

export function credentialCertificates(db: Database.Database, credentialId: string) {
  const rows = stmt(db, 'SELECT id, endpoint, pem, leaf_pem, mode, created_at FROM trusted_certificates WHERE credential_id = ? ORDER BY created_at, id').all(credentialId) as { id: string; endpoint: string; pem: string; leaf_pem: string; mode: CredentialTrust['mode']; created_at: number }[]
  const confirmed = new Map(readConfirmedLeaves(db, credentialId).map(i => [i.endpoint, i.leaf] as const))
  return rows.map(row => {
    const { hostname, href } = certificateEndpoint(row.endpoint), state = row.mode === 'ca' ? confirmed.get(href) : undefined
    const leafPem = state === undefined ? row.leaf_pem : state?.pem ?? null, leaf = leafPem === null ? null : certificateDetails(new X509Certificate(leafPem), hostname)
    return { id: row.id, endpoint: href, mode: row.mode, createdAt: row.created_at, certificate: certificateDetails(new X509Certificate(row.pem), hostname), leaf, leafFingerprint: state === undefined ? leaf!.fingerprint : state?.fingerprint ?? null }
  })
}

export const readConfirmedLeaf = (db: Database.Database, credentialId: string, endpoint: string) => readConfirmedLeaves(db, credentialId).find(i => i.endpoint === certificateEndpoint(endpoint).href)?.leaf
export const endpointRevision = (db: Database.Database, credentialId: string, endpoint: string) => (stmt(db, 'SELECT revision FROM certificate_endpoint_state WHERE credential_id = ? AND endpoint = ?').get(credentialId, certificateEndpoint(endpoint).href) as { revision: number } | undefined)?.revision ?? 0

const writeConfirmedLeaf = (db: Database.Database, credentialId: string, endpoint: string, leaf: { fingerprint: string; pem: string | null } | null | undefined, rev: number) =>
  stmt(db, 'INSERT INTO certificate_endpoint_state (credential_id, endpoint, revision, confirmed_leaf_pem, confirmed_leaf_fingerprint) VALUES (?, ?, 1, ?, ?) ON CONFLICT(credential_id, endpoint) DO UPDATE SET revision = revision + ?, confirmed_leaf_pem = excluded.confirmed_leaf_pem, confirmed_leaf_fingerprint = excluded.confirmed_leaf_fingerprint')
    .run(credentialId, endpoint, leaf?.pem ?? null, leaf === null ? '' : leaf?.fingerprint ?? null, rev)

export function syncConfirmedLeaf(db: Database.Database, credentialId: string, endpoint: string, savedFingerprint: string | null | undefined, options: { candidates?: (string | null | undefined)[]; inspectionOnly?: boolean } = {}) {
  const href = certificateEndpoint(endpoint).href
  const records = (stmt(db, 'SELECT endpoint, leaf_pem FROM trusted_certificates WHERE credential_id = ? AND mode = ?').all(credentialId, 'ca') as { endpoint: string; leaf_pem: string }[]).filter(r => certificateEndpoint(r.endpoint).href === href)
  const normalized = savedFingerprint?.replaceAll(':', '').toLowerCase()
  if (!records.length || !normalized) { writeConfirmedLeaf(db, credentialId, href, savedFingerprint === undefined ? undefined : null, 1); return }
  const pem = [...options.candidates ?? [], readConfirmedLeaf(db, credentialId, href)?.pem, ...records.map(r => r.leaf_pem)].find(c => c && new X509Certificate(c).fingerprint256.replaceAll(':', '').toLowerCase() === normalized)
  writeConfirmedLeaf(db, credentialId, href, { fingerprint: normalized.replace(/(..)(?=.)/g, '$1:').toUpperCase(), pem: pem ?? null }, options.inspectionOnly ? 0 : 1)
}
