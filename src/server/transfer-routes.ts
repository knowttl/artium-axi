import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { transferExecuteSchema, transferPrepareRequestSchema, transferReceiptSchema, transferRetrieveSchema, transferRoutesFor, transferStatusSchema, transferTool, transferWarningFor } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import type { Adapter } from './adapters/types.js'
import { ArtifactStore, type ArtifactArchive, type ArtifactReservation } from './artifacts.js'
import type { Audit } from './audit/audit.js'
import { hashToken, requireRecentAuth, verifyPrincipal } from './auth/tokens.js'
import { checkInstanceChange, checkToolPolicy, type IdentityResolver } from './policy/policy.js'
import { executeNativeArtifact, previewNativeArtifact } from './runner/artifact.js'
import type { Runner } from './runner/runner.js'
import { singleEnabledCandidate } from './session-leases.js'
import { bearerToken, registerReconciler, stmt, verifiedPrincipal, type PluginApp } from './shell.js'
import type { CredentialReference } from './store/credential-store.js'
import { readCredentialTrust } from './store/trusted-certificates.js'
import { checkTransferAccess, checkTransferScope, createTransferScope, transferAuditSelector, type TransferOwner } from './transfer.js'
import { toolSettings, withCallSettings } from './policy/tool-settings.js'

interface Entry { reservation: ArtifactReservation; credential: CredentialReference; identity: { credentialId: string; instance: string }; confirm?: string; archive?: ArtifactArchive; executing: boolean; delivered: boolean; receipt: boolean; delivery?: Promise<unknown>; timer: ReturnType<typeof setTimeout> }

export function registerTransfers(app: PluginApp, db: Database.Database, audit: Audit, runner: Runner, resolver: IdentityResolver, adapters: readonly Adapter<unknown>[], providedStore?: ArtifactStore) {
  const entries = new Map<string, Entry>(), admitted = new WeakMap<FastifyRequest, { credentialId: string; instance: string }>()
  let store: Promise<ArtifactStore> | undefined = providedStore ? Promise.resolve(providedStore) : undefined
  audit.recoverInterruptedTransfers()
  app.addHook('onReady', async () => { if (store || !adapters.some(a => a.prepareArtifact)) return; store = ArtifactStore.create(audit); try { await store } catch (e) { store = undefined; if (!(e instanceof ArtiumError) || e.code !== 'TEMP_UNAVAILABLE') throw e } })
  const tokenFor = (req: FastifyRequest) => bearerToken(req.headers.authorization)
  const ownerFor = (req: FastifyRequest, live = false): TransferOwner => {
    const token = tokenFor(req), p = live ? verifyPrincipal(db, token) : verifiedPrincipal(db, req, token)
    if (!p.delegation && p.source === 'sso') { const t = req.headers['x-artium-reauth-ticket']; requireRecentAuth(db, token, typeof t === 'string' ? t : '') }
    return { userId: p.userId, sessionFamilyId: p.familyId, reauthenticatedAt: Date.now() }
  }
  const revision = (c: CredentialReference): number => { const r = stmt(db, 'SELECT revision FROM credentials WHERE tool = ? AND id = ?').get(c.tool, c.id) as { revision: number } | undefined; if (!r) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED'); return r.revision }
  const access = (e: Entry) => {
    const s = e.reservation.scope
    checkTransferAccess(db, { userId: s.userId, sessionFamilyId: s.sessionFamilyId, reauthenticatedAt: Date.now() }, s.selection.operation, Date.now(), e.credential.id)
    checkToolPolicy(db, s.userId, e.credential.tool, e.credential.id)
    checkInstanceChange(db, s.userId, e.credential.tool, e.credential.id, !!(stmt(db, 'SELECT read_only FROM credentials WHERE id = ? AND tool = ?').get(e.credential.id, e.credential.tool) as { read_only: number } | undefined)?.read_only, () => e.executing)
    if (revision(e.credential) !== s.credentialRevision) throw new ArtiumError('REVISION_CONFLICT')
    if (s.expiresAt <= Date.now()) throw new ArtiumError('TOKEN_EXPIRED')
  }
  const discard = async (e: Entry) => { clearTimeout(e.timer); entries.delete(e.reservation.scope.transferId); await e.reservation.cancel() }
  async function selected(req: FastifyRequest, input: { transferId: string } & Parameters<typeof checkTransferScope>[3]) {
    const id = stmt(db, 'SELECT user_id, family_id FROM tokens WHERE hash = ?').get(hashToken(tokenFor(req))) as { user_id: string; family_id: string } | undefined, e = entries.get(input.transferId)
    if (!e || id?.user_id !== e.reservation.scope.userId || id.family_id !== e.reservation.scope.sessionFamilyId) { verifiedPrincipal(db, req); throw new ArtiumError('TOKEN_INVALID') }
    admitted.set(req, e.identity)
    try { checkTransferScope(e.reservation.scope, ownerFor(req), revision(e.credential), { selection: input.selection, targetDigest: input.targetDigest }); access(e) } catch (err) { await discard(e); throw err }
    return e
  }
  async function native(e: Entry) {
    const tool = transferTool(e.reservation.scope.selection.operation), adapter = adapters.find(a => a.name === tool); if (!adapter?.prepareArtifact) throw new ArtiumError('FLAG_BLOCKED')
    const inst = stmt(db, 'SELECT name FROM credentials WHERE tool = ? AND id = ?').get(tool, e.credential.id) as { name: string } | undefined; if (!inst) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    const ref = await resolver.resolve(e.reservation.scope.userId, tool, inst.name); if (ref.id !== e.reservation.scope.credentialId || ref.revision !== e.reservation.scope.credentialRevision) throw new ArtiumError('REVISION_CONFLICT')
    return async (args: string[]) => { const p = await withCallSettings(tool, toolSettings(db, tool, [e.reservation.scope.selection.operation]), () => adapter.prepareArtifact!(args, ref, e.reservation.scope)); return { ...p, limits: { ...p.limits, credentialTrust: readCredentialTrust(db, ref) } } }
  }
  const ctx = (req: FastifyRequest, signal: AbortSignal) => ({ requestId: req.id, clientAddress: req.ip, signal })
  const transferTools = ['hybrid-axi', 'checkpoint-axi', 'mg-axi', 'beyondtrust-axi', 'gitea-axi'] as const, retrievePaths = new Set(transferTools.map(t => transferRoutesFor(t).retrieve.path))
  const reconciler = registerReconciler(app, { hasActive: () => entries.size > 0, skipOnSend: req => retrievePaths.has(req.routeOptions.url ?? ''), async reconcile() { for (const e of entries.values()) try { access(e) } catch { await discard(e) } } })
  for (const { tool, routes, route } of transferTools.flatMap(t => { const r = transferRoutesFor(t); return Object.values(r).map(route => ({ tool: t, routes: r, route })) })) {
    app.post(route.path, async (req, reply) => {
      reply.header('cache-control', 'no-store'); const controller = new AbortController(); let entry: Entry | undefined
      const disconnect = () => { if (!reply.raw.writableFinished) { controller.abort(); if (entry && !entry.delivered) void discard(entry).catch(() => {}) } }
      reply.raw.once('close', disconnect); reply.raw.once('finish', () => reply.raw.off('close', disconnect))
      try {
        const parsed = route.input.safeParse(req.body); if (!parsed.success || transferTool(parsed.data.selection.operation) !== tool) throw new ArtiumError('INVALID_INPUT')
        if (route === routes.prepare) {
          const { instance, ...input } = transferPrepareRequestSchema.parse(parsed.data), owner = ownerFor(req); checkTransferAccess(db, owner, input.selection.operation)
          const delegation = verifyPrincipal(db, tokenFor(req)).delegation, cred = await resolver.resolve(owner.userId, tool, instance, delegation, input.selection.operation)
          checkTransferAccess(db, owner, input.selection.operation, Date.now(), cred.id); checkToolPolicy(db, owner.userId, tool, cred.id)
          const ident = { credentialId: cred.id, instance: (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(cred.id) as { name: string }).name }; admitted.set(req, ident)
          const scope = createTransferScope(owner, { id: cred.id, revision: revision(cred) }, input); store ??= ArtifactStore.create(audit).catch(e => { store = undefined; throw e })
          const reservation = await (await store).reserve(scope, { ...ctx(req, controller.signal), delegationId: delegation?.id })
          entry = { reservation, credential: cred, identity: ident, executing: false, delivered: false, receipt: false, timer: setTimeout(() => { void discard(entry!).catch(() => {}) }, Math.max(0, scope.expiresAt - Date.now())).unref() }
          entries.set(scope.transferId, entry); reconciler.touch()
          const cur = entry, preview = await previewNativeArtifact(reservation, runner, await native(entry), () => { ownerFor(req, true); access(cur) }, ctx(req, controller.signal))
          entry.confirm = preview.confirm; return { ...preview, warnings: [...new Set([transferWarningFor(scope.selection.operation), ...preview.warnings])] }
        }
        if (!('transferId' in parsed.data)) throw new ArtiumError('INVALID_INPUT')
        entry = await selected(req, transferRetrieveSchema.parse({ transferId: parsed.data.transferId, selection: parsed.data.selection, targetDigest: parsed.data.targetDigest }))
        const scope = entry.reservation.scope
        if (route === routes.status) { await entry.delivery; return transferStatusSchema.parse({ transferId: scope.transferId, expiresAt: scope.expiresAt, outcome: entry.delivered ? 'delivery-completed' : entry.archive ? 'ready' : 'preview', archive: entry.archive ?? null, saveOutcome: 'unconfirmed' }) }
        if (route === routes.cancel) { await discard(entry); return reply.code(204).send() }
        if (route === routes.execute) {
          const exec = transferExecuteSchema.parse(parsed.data); if (exec.confirm !== entry.confirm) throw new ArtiumError('INVALID_INPUT')
          entry.executing = true; access(entry)
          const cur = entry, arch = await executeNativeArtifact(entry.reservation, runner, await native(entry), exec.confirm, () => { ownerFor(req, true); access(cur) }, ctx(req, controller.signal))
          entry.archive = { archiveBytes: arch.archiveBytes, archiveSha256: arch.archiveSha256 }
          return transferStatusSchema.parse({ transferId: scope.transferId, expiresAt: scope.expiresAt, outcome: 'ready', archive: entry.archive, saveOutcome: 'unconfirmed' })
        }
        if (route === routes.receipt) {
          const rec = transferReceiptSchema.parse(parsed.data); await entry.delivery
          if (!entry.delivered || entry.receipt || !entry.archive || rec.archive.archiveBytes !== entry.archive.archiveBytes || rec.archive.archiveSha256 !== entry.archive.archiveSha256) throw new ArtiumError('INVALID_INPUT')
          const prior = stmt(db, "SELECT * FROM audit WHERE transfer_id = ? AND outcome = 'delivery-completed' ORDER BY id DESC LIMIT 1").get(scope.transferId) as Record<string, unknown>
          audit.record({ event: 'transfer', userId: scope.userId, delegationId: verifyPrincipal(db, tokenFor(req)).delegation?.id, tool, requestId: req.id, clientAddress: req.ip, credentialRevision: scope.credentialRevision, outcome: 'delivery-completed',
            transfer: { transfer_id: scope.transferId, session_family_id: scope.sessionFamilyId, transfer_operation: scope.selection.operation, artifact_type: scope.selection.type, artifact_selector: transferAuditSelector(scope), requested_target_digest: scope.targetDigest, archive_bytes: entry.archive.archiveBytes, archive_sha256: entry.archive.archiveSha256, native_audit_id: prior.native_audit_id as string | null, native_journal_result: prior.native_journal_result as 'SUCCESS' | null, client_save_outcome: rec.saveOutcome } })
          entry.receipt = true; await discard(entry); return reply.code(204).send()
        }
        if (req.headers.range || req.headers['if-range'] || (req.headers['accept-encoding'] && req.headers['accept-encoding'] !== 'identity')) throw new ArtiumError('INVALID_INPUT')
        if (entry.delivery) { await entry.delivery; throw new ArtiumError('INVALID_INPUT') }
        const delivering = entry
        entry.delivery = entry.reservation.consume(async (path, arch, sig) => {
          ownerFor(req, true); access(delivering)
          const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
          try {
            const info = await file.stat(); if (!info.isFile() || info.size !== arch.archiveBytes) throw new ArtiumError('INVALID_RESPONSE')
            reply.headers({ 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="artium-archive.bin"', 'content-length': arch.archiveBytes, 'x-artium-archive-sha256': arch.archiveSha256, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store, no-transform' })
            let bytes = 0
            const source = Readable.from((async function* () { for await (const chunk of file.createReadStream({ autoClose: false, highWaterMark: 64 * 1024 })) { ownerFor(req, true); access(delivering); bytes += chunk.length; yield chunk } })(), { objectMode: false, highWaterMark: 64 * 1024, signal: sig })
            const completion = finished(reply.raw, { cleanup: true, signal: sig }); reply.send(source)
            try { await completion; if (reply.raw.statusCode !== 200 || bytes !== arch.archiveBytes) throw new ArtiumError('CANCELLED') } finally { source.destroy() }
          } finally { await file.close() }
        }, controller.signal).then(() => { delivering.delivered = true })
        await entry.delivery; return reply
      } catch (e) {
        if (entry && !entry.delivered) await discard(entry)
        if (reply.raw.headersSent) { reply.raw.destroy(); return reply }
        if (e instanceof ArtiumError) {
          let p: ReturnType<typeof verifyPrincipal> | undefined; try { p = verifyPrincipal(db, tokenFor(req)) } catch {}
          const tid = req.body && typeof req.body === 'object' && 'transferId' in req.body && typeof req.body.transferId === 'string' ? req.body.transferId : undefined
          const own = tid ? entries.get(tid) : undefined, s = own?.reservation.scope
          const ident = admitted.get(req) ?? (s && transferTool(s.selection.operation) === tool && p?.userId === s.userId && p.familyId === s.sessionFamilyId ? own?.identity : (p && route === routes.prepare ? singleEnabledCandidate(db, tool) : undefined))
          audit.record({ ...ident, event: 'denial', userId: p?.userId ?? null, delegationId: p?.delegation?.id, tool, requestId: req.id, clientAddress: req.ip, outcome: e.code })
        }
        throw e
      }
    })
  }
  app.addHook('preClose', async () => { reconciler.unregister(); await Promise.all([...entries.values()].map(discard)); await (await store)?.shutdown() })
}
