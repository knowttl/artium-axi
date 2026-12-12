import { randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { adminCertificateRoutes, adminInstanceRoutes, adminToolParamsSchema, certificateInspectionSchema, instanceNameSchema, nativeSettingsSchemas } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit } from '../audit/audit.js'
import { certificateDetails, inspectCertificate } from '../certificate-inspection.js'
import { certificateEndpoint } from '../certificate-endpoint.js'
import { toolEndpoints } from '../tool-endpoints.js'
import type { CredentialReference, MutableCredentialStore } from '../store/credential-store.js'
import type { ToolHealth } from '../health/health.js'
import { credentialCertificates, endpointRevision, readConfirmedLeaf, readCredentialTrust, syncConfirmedLeaf } from '../store/trusted-certificates.js'
import { certificateNameChange, certificateTrustFields, savedCertificateTrust, useCertificateName } from '../credential-tls-settings.js'
import { certificatePinError } from '../credential-tls.js'
import { auditAdminChange, parseBody, requireExpectedRevision, stmt } from './forms.js'

const normFp = (fp: string | undefined) => fp?.replaceAll(':', '').toLowerCase(), stripSettings = (tool: CredentialReference['tool'], value: Record<string, unknown>) => Object.fromEntries(Object.entries(value).filter(([k]) => !Object.hasOwn(nativeSettingsSchemas[tool].shape, k)))

export function registerCertificateAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string, store?: MutableCredentialStore, health?: ToolHealth): void {
  const { app } = shell, pending = new Map<string, { actor: string, reference: CredentialReference, expiresAt: number, inspection: Awaited<ReturnType<typeof inspectCertificate>>, caVerified: boolean, trustRevision: number }>()
  const credential = (req: FastifyRequest) => { const { tool, name } = parseBody(adminToolParamsSchema.extend({ name: instanceNameSchema.optional() }), req.params), ref = name === undefined ? store?.findCredential(tool) : store?.findInstance(tool, name); if (!ref) throw new ArtiumError(name === undefined ? 'CREDENTIAL_NOT_CONFIGURED' : 'NOT_FOUND'); return ref }
  const observed = (ref: CredentialReference) => store?.listInstances(ref.tool).find(i => i.id === ref.id)
  const checkCurrent = (ref: CredentialReference, ep?: string, trustRev?: number) => { if (observed(ref)?.revision !== ref.revision) throw new ArtiumError('REVISION_CONFLICT'); if (ep !== undefined && trustRev !== undefined) requireExpectedRevision(endpointRevision(db, ref.id, ep), trustRev, 'Endpoint trust changed. Inspect the certificate again.') }
  const requirePending = (id: string, actor: string, ref: CredentialReference) => { const item = pending.get(id); if (!item || item.actor !== actor || item.reference.id !== ref.id || item.expiresAt <= Date.now()) throw new ArtiumError('INVALID_INPUT'); checkCurrent(item.reference, item.inspection.endpoint, item.trustRevision); return item }
  const endpointTrust = (ref: CredentialReference, ep: string) => { const certificates = credentialCertificates(db, ref.id).filter(i => i.endpoint === certificateEndpoint(ep).href), value = store!.readCredential(ref) as Record<string, unknown>, saved = savedCertificateTrust(ref.tool, value, certificates), managedName = ref.tool === 'kubernetes-axi' && Boolean(value.tlsServerName), mode = managedName && certificates.some(c => c.mode === 'pin') ? 'pin' : saved.mode; return { certificates, value, saved, mode, pinRequired: managedName && mode === 'ca', managedName } }

  const handlers: Record<keyof typeof adminCertificateRoutes, (req: FastifyRequest) => Promise<unknown>> = {
    list: async req => { authorize(req); parseBody(adminCertificateRoutes.list.input, req.query); return { certificates: credentialCertificates(db, credential(req).id) } },
    inspect: async req => {
      const actor = authorize(req), { endpointIndex } = parseBody(adminCertificateRoutes.inspect.input, req.body ?? {}), ref = credential(req), value = store!.readCredential(ref) as Record<string, unknown> | undefined; if (!value) throw new ArtiumError('REVISION_CONFLICT')
      const ep = toolEndpoints(ref.tool, value)[endpointIndex]; if (!ep) throw new ArtiumError('INVALID_INPUT')
      const trustRev = endpointRevision(db, ref.id, ep.href), epHref = certificateEndpoint(ep).href, epTrustRecs = readCredentialTrust(db, ref).filter(i => i.mode === 'ca' && certificateEndpoint(i.endpoint).href === epHref)
      const { pem: savedCa, isCa } = savedCertificateTrust(ref.tool, value, epTrustRecs), maxVer = ref.tool === 'ldap-axi' && value.tlsMaxVersion === '1.2' ? 'TLSv1.2' : undefined, connAddr = ref.tool === 'unifi-axi' ? (value.tls as { connectAddress?: string } | undefined)?.connectAddress : undefined, srvName = ref.tool === 'technitium-axi' || ref.tool === 'kubernetes-axi' ? value.tlsServerName as string | undefined : undefined
      const savedCaTrust = isCa && savedCa ? [{ endpoint: epHref, pem: savedCa, fingerprint: '', leafFingerprint: '', mode: 'ca' as const }] : [], inspection = await inspectCertificate(ep, savedCa, maxVer, connAddr, srvName, epTrustRecs.length ? epTrustRecs : savedCaTrust)
      const savedInsp = savedCaTrust.length && epTrustRecs[0]?.pem && epTrustRecs[0].pem !== savedCa ? await inspectCertificate(ep, savedCa, maxVer, connAddr, srvName, savedCaTrust) : inspection
      authorize(req); checkCurrent(ref, ep.href, trustRev)
      const { certificates, saved, mode: trustMode, pinRequired, managedName } = endpointTrust(ref, inspection.endpoint), confirmed = readConfirmedLeaf(db, ref.id, inspection.endpoint), presentedFp = normFp(inspection.chain[0].fingerprint)
      if (confirmed?.pem === null && normFp(confirmed.fingerprint) === presentedFp && normFp(saved.fingerprint) === presentedFp) syncConfirmedLeaf(db, ref.id, inspection.endpoint, saved.fingerprint!, { candidates: [inspection.leafPem], inspectionOnly: true })
      const chainErr = inspection.verificationError, caVerified = !chainErr && !savedInsp.verificationError && inspection.chain[0].fingerprint === savedInsp.chain[0].fingerprint
      if (saved.certificate && saved.isCa && caVerified) { inspection.anchor = certificateDetails(saved.certificate, inspection.hostname); inspection.pem = saved.pem! }
      const fpMismatch = Boolean(saved.fingerprint && normFp(saved.fingerprint) !== presentedFp)
      if (fpMismatch || certificatePinError(certificates.map(p => ({ mode: p.mode, leafFingerprint: p.leafFingerprint ?? '' })), inspection.chain[0].fingerprint)) { inspection.verificationError = 'CERTIFICATE_PIN_MISMATCH'; inspection.reason = 'The saved SHA-256 fingerprint does not match the presented certificate.' }
      const previousFingerprints = (managedName && trustMode === 'pin' ? certificates.filter(c => c.mode === 'pin') : certificates).flatMap(p => p.leafFingerprint && p.leafFingerprint !== inspection.chain[0].fingerprint ? [p.leafFingerprint] : [])
      const savedMismatch = Boolean(saved.certificate && (saved.isCa ? chainErr && saved.certificate.fingerprint256 !== inspection.anchor.fingerprint : saved.certificate.fingerprint256 !== inspection.chain[0].fingerprint))
      const rotation = !pinRequired && (trustMode === 'ca' ? Boolean(caVerified && fpMismatch) : Boolean(trustMode && (fpMismatch || previousFingerprints.length || savedMismatch)))
      if (trustMode === 'ca' && !caVerified) inspection.reason = 'The issuing CA changed; update the CA manually.'
      if (previousFingerprints.length) inspection.warnings.push('This endpoint was previously trusted with a different fingerprint. This may be rotation or interception.')
      const now = Date.now(); for (const [id, item] of pending) if (item.expiresAt <= now) pending.delete(id); if (pending.size >= 100) pending.delete(pending.keys().next().value!)
      const inspectionId = randomUUID(); pending.set(inspectionId, { actor, reference: ref, inspection, caVerified, trustRevision: trustRev, expiresAt: now + 300_000 })
      const { pem: _p, leafPem: _l, ...details } = inspection; return certificateInspectionSchema.parse({ ...details, inspectionId, credentialRevision: ref.revision, previousFingerprints, trustMode, rotation, pinRequired, nameChange: certificateNameChange(ref.tool, value, ep, inspection.leafPem) })
    },
    useName: async req => {
      const actor = authorize(req), { inspectionId } = parseBody(adminCertificateRoutes.useName.input, req.body), ref = credential(req), item = requirePending(inspectionId, actor, ref)
      const value = store!.readCredential(item.reference) as Record<string, unknown> | undefined; if (!value) throw new ArtiumError('REVISION_CONFLICT')
      const next = useCertificateName(ref.tool, value, new URL(item.inspection.endpoint), item.inspection.leafPem)
      auditAdminChange(audit, authorize, req, 'use-certificate-name', ref.id, (who, now) => {
        checkCurrent(item.reference, item.inspection.endpoint, item.trustRevision)
        const oldEp = certificateEndpoint(item.inspection.endpoint).href, newEp = certificateEndpoint(toolEndpoints(ref.tool, next)[0]!).href
        if (oldEp !== newEp) {
          const certs = credentialCertificates(db, ref.id), existing = certs.filter(c => c.endpoint === oldEp)
          if (existing.length && certs.some(c => c.endpoint === newEp)) throw new ArtiumError('INVALID_INPUT', 'Cannot move certificate trust because the new endpoint already has trust records. Remove the conflicting records first.')
          const upd = stmt(db, 'UPDATE trusted_certificates SET endpoint = ? WHERE id = ?'); for (const c of existing) upd.run(newEp, c.id)
          const prevPem = readConfirmedLeaf(db, ref.id, oldEp)?.pem; syncConfirmedLeaf(db, ref.id, oldEp, null); syncConfirmedLeaf(db, ref.id, newEp, savedCertificateTrust(ref.tool, next).fingerprint, { candidates: [item.inspection.leafPem, prevPem] })
        }
        const inst = observed(item.reference)!; store!.replaceInstance(ref.tool, inst.name, stripSettings(ref.tool, next), ref.id, inst.revision, who, now); stmt(db, 'DELETE FROM tool_health WHERE credential_id = ?').run(ref.id)
      }, { tool: ref.tool, credentialId: ref.id })
      pending.delete(inspectionId); return { updated: true as const }
    },
    trust: async req => {
      const actor = authorize(req), { inspectionId, mode, confirmedFingerprint, fillFields, replace } = parseBody(adminCertificateRoutes.trust.input, req.body), ref = credential(req), item = requirePending(inspectionId, actor, ref), { anchor, chain } = item.inspection
      if (confirmedFingerprint !== chain[0].fingerprint) throw new ArtiumError('INVALID_INPUT', 'Confirm the displayed SHA-256 fingerprint before trusting this certificate.')
      const { mode: existingMode, pinRequired } = endpointTrust(ref, item.inspection.endpoint)
      if (!item.inspection.verificationError && !replace && !pinRequired) throw new ArtiumError('INVALID_INPUT', item.inspection.reason)
      if (pinRequired ? mode !== 'pin' || replace : existingMode && existingMode !== mode) throw new ArtiumError('INVALID_INPUT', 'Certificate trust must retain the existing trust mode.')
      if (mode === 'ca' && !(anchor.ca && anchor.fingerprint !== chain[0].fingerprint) && !(replace && item.caVerified) && !chain[0].selfSigned) throw new ArtiumError('INVALID_INPUT', 'CA trust is unavailable because no issuing CA was obtained. Choose strict leaf pinning explicitly.')
      const finalMode = mode === 'ca' && chain[0].selfSigned ? 'pin' : mode
      auditAdminChange(audit, authorize, req, 'trust-certificate', anchor.fingerprint, (who, now) => {
        checkCurrent(item.reference, item.inspection.endpoint, item.trustRevision)
        const { certificates: existing, value, saved, mode: curMode, pinRequired: curPinReq, managedName } = endpointTrust(item.reference, item.inspection.endpoint)
        if (!replace && !curPinReq && (existing.length || saved.pem || saved.fingerprint)) throw new ArtiumError('INVALID_INPUT', 'Existing trust must be replaced explicitly.')
        if (replace && curMode !== finalMode) throw new ArtiumError('INVALID_INPUT', 'Certificate trust must retain the existing trust mode.')
        if (replace && finalMode === 'ca' && (!item.caVerified || !saved.fingerprint)) throw new ArtiumError('INVALID_INPUT', 'The issuing CA changed; update the CA manually.')
        let fp = saved.fingerprint
        if (!(item.reference.tool === 'kubernetes-axi' && finalMode === 'pin' && saved.isCa) && ((!replace && fillFields) || (replace && (finalMode === 'ca' ? saved.fingerprint : saved.pem || saved.fingerprint)))) {
          const next = certificateTrustFields(item.reference.tool, value, finalMode === 'pin' ? item.inspection.leafPem : item.inspection.pem, chain[0].fingerprint, finalMode, replace), inst = observed(item.reference)!
          store!.replaceInstance(item.reference.tool, inst.name, stripSettings(item.reference.tool, next), item.reference.id, inst.revision, who, now); fp = savedCertificateTrust(item.reference.tool, next).fingerprint
        }
        if (!replace || finalMode === 'pin') {
          const del = stmt(db, 'DELETE FROM trusted_certificates WHERE id = ?'); for (const c of existing) if (!(managedName && finalMode === 'pin' && c.mode === 'ca')) del.run(c.id)
          stmt(db, 'INSERT INTO trusted_certificates (id, credential_id, endpoint, fingerprint, leaf_fingerprint, pem, leaf_pem, mode, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(credential_id, endpoint, leaf_fingerprint, mode) DO UPDATE SET fingerprint = excluded.fingerprint, pem = excluded.pem, leaf_pem = excluded.leaf_pem, created_at = excluded.created_at, created_by = excluded.created_by').run(randomUUID(), item.reference.id, item.inspection.endpoint, anchor.fingerprint, chain[0].fingerprint, item.inspection.pem, item.inspection.leafPem, finalMode, now, who)
        }
        syncConfirmedLeaf(db, item.reference.id, item.inspection.endpoint, fp, { candidates: [item.inspection.leafPem] }); stmt(db, 'DELETE FROM tool_health WHERE credential_id = ?').run(item.reference.id)
      }, { subject: anchor.subject, tool: item.reference.tool, credentialId: item.reference.id, instance: observed(item.reference)?.name })
      pending.delete(inspectionId); return { trusted: true as const }
    },
    remove: async req => {
      authorize(req); const ref = credential(req), { id } = parseBody(adminCertificateRoutes.remove.input, req.body), pin = credentialCertificates(db, ref.id).find(p => p.id === id); if (!pin) throw new ArtiumError('NOT_FOUND')
      auditAdminChange(audit, authorize, req, 'remove-trusted-certificate', pin.certificate.fingerprint, () => {
        checkCurrent(ref); stmt(db, 'DELETE FROM trusted_certificates WHERE id = ? AND credential_id = ?').run(id, ref.id)
        const value = store!.readCredential(ref) as Record<string, unknown>; let ep: string | undefined; try { ep = certificateEndpoint(toolEndpoints(ref.tool, value)[0]!).href } catch { req.log.warn('Credential endpoint is invalid; clearing certificate display state.') }
        syncConfirmedLeaf(db, ref.id, pin.endpoint, (ep === pin.endpoint ? savedCertificateTrust(ref.tool, value).fingerprint : undefined) ?? null); stmt(db, 'DELETE FROM tool_health WHERE credential_id = ?').run(ref.id)
      }, { subject: pin.certificate.subject, tool: ref.tool, credentialId: ref.id, instance: observed(ref)?.name })
      await health?.refresh(ref.tool, true, ref.id); return { removed: true as const }
    },
  }
  for (const routes of [adminCertificateRoutes, adminInstanceRoutes.certificates]) for (const [name, handler] of Object.entries(handlers)) { const r = routes[name as keyof typeof routes]; app.route({ method: r.method, url: r.path, handler }) }
}
