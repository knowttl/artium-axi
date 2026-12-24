import { createHash, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { createReadStream } from 'node:fs'
import { mkdir, rm, stat } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { Readable } from 'node:stream'
import { pathToFileURL } from 'node:url'
import type Database from 'better-sqlite3'
import { withAppliedSettings } from './policy/tool-settings.js'
import type { FastifyRequest } from 'fastify'
import { z } from 'zod'
import { instanceNameSchema } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import { shodanCollectionStream } from '../shared/shodan-operations.js'
import { shodanExportInput, shodanScanInput, shodanStreamConfirm, shodanStreamExtendPreview, shodanStreamRead, shodanStreamStart, shodanWriteInput } from '../shared/shodan-stream.js'
import { verifyShodanPackage } from './adapters/shodan-package.js'
import { inspectShodanStream } from './adapters/shodan-stream.js'
import type { Adapter } from './adapters/types.js'
import type { Audit } from './audit/audit.js'
import { toolPaths } from './config.js'
import { log } from './log.js'
import { shodanBinding, shodanExportBinding, shodanOwner, shodanScanBinding, shodanWriteBinding, type IdentityResolver, type ShodanOwner, type auditShodanDenials } from './policy/policy.js'
import type { Runner } from './runner/runner.js'
import { initScratchDir, parseInput, registerReconciler, waitEvent, type PluginApp } from './shell.js'
import { ShodanCapacity, ShodanSpool, ShodanWorker, clearProfile, collectShodanEvents, executeShodanWrite, inspectShodanScan, previewShodanWrite, runShodanNative, shodanMutation, shodanNativePreview, shodanWriteOperation } from './shodan-stream.js'
import type { CredentialReference } from './store/credential-store.js'

const parseWaitMs = (raw?: string) => { const w = raw === undefined ? 0 : Number(raw); if (!Number.isSafeInteger(w) || w < 0 || w > 30000) throw new ArtiumError('INVALID_INPUT'); return w }
const sameOwner = (a: ShodanOwner, b: ShodanOwner) => a.user === b.user && a.family === b.family
const rmDir = (d: string) => rm(d, { recursive: true, force: true })
const defer = (fn: () => void, ms: number) => setTimeout(fn, Math.max(0, ms)).unref()
const auditBase = (owner: ShodanOwner, requestId: string, clientAddress: string | null, credential: CredentialReference, instance: string) => ({ userId: owner.user, tool: 'shodan-axi' as const, requestId, clientAddress, credentialId: credential.id, instance })
const auditStart = (audit: Audit, base: ReturnType<typeof auditBase>, args: string[]) => audit.record({ ...base, event: 'run-start', outcome: 'started', args, sensitive: { positions: [], flags: [] } })
const auditEnd = (audit: Audit, base: ReturnType<typeof auditBase>, ok: boolean, action: 'read' | 'write', startedAt: number) => audit.record({ ...base, event: 'run-terminal', outcome: ok ? 'completed' : 'interrupted', action: ok ? action : 'unknown', exitCode: ok ? 0 : null, durationMs: Date.now() - startedAt, outputBytes: { stdout: null, stderr: null } })

type StreamInput = z.infer<typeof shodanStreamStart>
const streamPreviewSchema = shodanStreamStart.extend({ instance: instanceNameSchema.optional() }), streamStartSchema = shodanStreamStart.extend({ confirm: z.uuid(), instance: instanceNameSchema.optional() })
type Limits = ReturnType<ShodanCapacity['reserve']>
interface Reservation { id: string; user: string; credential: CredentialReference; operation: string; limits: Limits }
interface StreamPlan { id: string; owner: ShodanOwner; credential: CredentialReference; instance: string; binding: string; input: StreamInput; limits: Limits; directory: string; nativeToken: string; expiresAt: number; timer: NodeJS.Timeout }
interface StreamPending extends Pick<StreamPlan, 'owner' | 'credential' | 'binding' | 'input'> { controller: AbortController; job: Promise<unknown> }
interface StreamSession extends Omit<StreamPlan, 'nativeToken' | 'timer'> {
  state: 'starting' | 'running' | 'stopping' | 'closed' | 'failed' | 'expired'; controller: AbortController; spool: ShodanSpool; timer: NodeJS.Timeout; job: Promise<void>; changed: EventEmitter
  retainedUntil?: number; cleaning?: Promise<void>; stopping?: Promise<void>; discard?: boolean; summary?: { stopReason: string; count: number; bytes: number; partialRecordCount: number; debugDiscarded: number; error?: string }
  worker?: ShodanWorker; cleaned: boolean; extending?: boolean; extension?: { confirm: string; deadline: number; previous: number; expiresAt: number }
}

export function registerShodanSessions(app: PluginApp, db: Database.Database, resolver: IdentityResolver, adapter: Adapter<unknown>, runner: Runner, audit: Audit, denials: ReturnType<typeof auditShodanDenials>) {
  adapter = withAppliedSettings(db, adapter)
  const root = join(dirname(db.name), 'tool-logs', 'shodan-axi', 'sessions'), prefix = '/v1/tools/shodan-axi/sessions'
  const plans = new Map<string, StreamPlan>(), sessions = new Map<string, StreamSession>(), pending = new Map<string, StreamPending>()
  const capacity = new ShodanCapacity(), shutdown: Array<() => Promise<void>> = [], reservedPlans = new Set<string>()
  denials.registerPrefix(prefix, plans, sessions)
  const initialized = initScratchDir(app, root, 'session-')
  const authorize = (s: Pick<StreamPlan, 'owner' | 'credential' | 'binding' | 'input'>) => { if (shodanBinding(db, s.owner, s.credential, s.input.operation).hash !== s.binding) throw new ArtiumError('REVISION_CONFLICT') }
  const discardPlan = async (p: StreamPlan) => { plans.delete(p.id); reservedPlans.delete(p.id); clearTimeout(p.timer); capacity.release(p.id); await rmDir(p.directory) }
  const clear = (s: StreamSession) => { clearTimeout(s.timer); s.spool.clear(); sessions.delete(s.id); capacity.release(s.id) }
  const finish = (s: StreamSession, state: 'closed' | 'failed' | 'expired') => {
    if (s.state === 'stopping') return
    return s.cleaning ??= (async () => {
      clearTimeout(s.timer); s.worker = undefined; s.state = state; await rmDir(s.directory); s.cleaned = true; capacity.stopped(s.id)
      s.retainedUntil = Date.now() + s.limits.retentionSeconds * 1000; s.timer = defer(() => clear(s), s.limits.retentionSeconds * 1000)
      s.changed.emit('change'); s.changed.emit('closed')
    })()
  }
  const stop = async (s: StreamSession, state: 'closed' | 'failed' | 'expired', discard = false) => {
    s.discard ||= discard
    if (!s.stopping) s.stopping = (async () => {
      if (!s.cleaned) { s.state = 'stopping'; if (s.worker) await s.worker.stop().catch(() => {}); else s.controller.abort(); await s.job.catch(() => {}); s.state = state; await finish(s, state) }
    })()
    await s.stopping; if (s.discard) clear(s)
  }
  const ownSession = (owner: ShodanOwner, id: string) => { const s = sessions.get(id); if (!s || !sameOwner(s.owner, owner)) throw new ArtiumError('NOT_FOUND'); return s }
  const select = (req: FastifyRequest, id: string, recheck = true) => { const s = ownSession(shodanOwner(db, req), id); denials.mark(req, s); if (recheck) authorize(s); return s }
  const arm = (s: StreamSession) => { clearTimeout(s.timer); s.timer = defer(() => { void stop(s, 'expired').catch(() => {}) }, s.expiresAt - Date.now()) }
  const view = (s: StreamSession) => ({ id: s.id, instance: s.instance, state: s.state, operation: s.input.operation, selector: s.input.selector, bounds: s.input.bounds, limits: s.limits, expiresAt: s.expiresAt, cleaned: s.cleaned, ...(s.retainedUntil ? { retainedUntil: s.retainedUntil } : {}), ...(s.summary ? { summary: s.summary } : {}) })

  const preview = async (owner: ShodanOwner, input: StreamInput, controller: AbortController, reserved?: Reservation, instance?: string, req?: FastifyRequest) => {
    const args = await inspectShodanStream(input), credential = reserved ? reserved.credential : await resolver.resolve(owner.user, 'shodan-axi', instance)
    if (req) denials.markCredential(req, credential)
    const binding = shodanBinding(db, owner, credential, input.operation); await initialized
    const id = reserved?.id ?? randomUUID(), directory = join(root, `session-${id}`)
    if (reserved && (reserved.user !== owner.user || reserved.operation !== input.operation)) throw new ArtiumError('INVALID_INPUT')
    const limits = reserved?.limits ?? capacity.reserve(id, owner.user, credential.id, binding.settings, input.limits)
    if (input.bounds.limit > limits.events || input.bounds.maxBytes > limits.bytes || input.bounds.timeout > limits.leaseSeconds * 1000) { capacity.release(id); throw new ArtiumError('INVALID_INPUT') }
    const pend: StreamPending = { owner, credential, binding: binding.hash, input, controller, job: Promise.resolve() }
    const job = (async () => {
      try {
        const nativeToken = await runner.runManaged(owner.user, controller.signal, async signal => {
          const p = { owner, credential, binding: binding.hash, input }; authorize(p); const prepared = await adapter.prepare(['version'], credential)
          try { authorize(p); return await shodanNativePreview(directory, args, input.operation, input.bounds, prepared, signal, () => authorize(p), runner.configuredCaPem) } finally { clearProfile(prepared) }
        })
        authorize(pend)
        const plan: StreamPlan = { id, owner, credential, instance: binding.instance, binding: binding.hash, input, limits, directory, nativeToken, expiresAt: Date.now() + 900_000, timer: defer(() => { void discardPlan(plan).catch(() => {}) }, 900_000) }
        await Promise.all([...plans.values()].filter(p => p.owner.family === owner.family).map(discardPlan))
        plans.set(id, plan); reconciler.touch(); if (reserved) reservedPlans.add(id); else capacity.release(id)
        return { confirm: id, instance: plan.instance, operation: input.operation, selector: input.selector, bounds: input.bounds, limits, origin: 'https://stream.shodan.io', cost: 'unknown', status: 'preview', expiresAt: plan.expiresAt }
      } catch (e) { capacity.release(id); await rmDir(directory); throw e } finally { pending.delete(id) }
    })()
    pend.job = job; pending.set(id, pend); reconciler.touch(); return job
  }
  app.post(prefix + '/preview', async (req, reply) => {
    const c = new AbortController(), off = () => { if (!reply.raw.writableFinished) c.abort() }; reply.raw.once('close', off)
    try { const { instance, ...input } = parseInput(streamPreviewSchema, req.body); return await preview(shodanOwner(db, req), input, c, undefined, instance, req) } finally { reply.raw.off('close', off) }
  })

  const start = async (owner: ShodanOwner, body: StreamInput & { confirm: string; instance?: string }, clientAddress: string | null, req?: FastifyRequest) => {
    const plan = plans.get(body.confirm); if (!plan || !sameOwner(plan.owner, owner)) throw new ArtiumError('NOT_FOUND')
    if (req) denials.mark(req, plan); plans.delete(plan.id); clearTimeout(plan.timer)
    try {
      const { confirm: _c, instance, ...input } = body
      if (plan.expiresAt <= Date.now() || (instance !== undefined && instance !== plan.instance) || JSON.stringify(input) !== JSON.stringify(plan.input)) throw new ArtiumError('INVALID_INPUT')
      authorize(plan)
      if (!reservedPlans.delete(plan.id)) capacity.reserve(plan.id, owner.user, plan.credential.id, shodanBinding(db, owner, plan.credential, input.operation).settings, input.limits)
      const controller = new AbortController(), { nativeToken, ...sessionPlan } = plan
      const session: StreamSession = { ...sessionPlan, state: 'starting', controller, spool: new ShodanSpool(plan.limits.events, plan.limits.bytes, plan.limits.retentionSeconds * 1000),
        expiresAt: Date.now() + Math.min(input.bounds.timeout, plan.limits.leaseSeconds * 1000), cleaned: false, changed: new EventEmitter(), job: Promise.resolve(), timer: setTimeout(() => {}, 0) }
      clearTimeout(session.timer)
      const startedAt = Date.now(), base = auditBase(owner, session.id, clientAddress, session.credential, session.instance)
      auditStart(audit, base, ['stream', 'session', input.operation]); sessions.set(plan.id, session); arm(session); reconciler.touch()
      session.job = runner.runManaged(owner.user, controller.signal, async signal => {
        authorize(session); const prepared = await adapter.prepare(['version'], session.credential)
        try {
          authorize(session)
          const worker = new ShodanWorker({ directory: session.directory, input: session.input, confirmation: nativeToken, profile: prepared, signal, configuredCaPem: runner.configuredCaPem,
            authorize: () => authorize(session), onReady: () => { if (session.state === 'starting') session.state = 'running'; session.changed.emit('ready') },
            onEvent: ev => { if (!['running', 'stopping'].includes(session.state)) throw new ArtiumError('CANCELLED'); session.spool.append(ev); session.changed.emit('change') },
            onLoss: (n, r) => { if (!['running', 'stopping'].includes(session.state)) throw new ArtiumError('CANCELLED'); session.spool.upstreamLoss(n, r); session.changed.emit('change') },
            onClosed: sum => { session.summary = sum } })
          session.worker = worker; await worker.start()
        } finally { clearProfile(prepared) }
      }).then(async () => { await finish(session, 'closed'); auditEnd(audit, base, true, 'read', startedAt) }, async () => { await finish(session, 'failed'); auditEnd(audit, base, false, 'read', startedAt) })
        .catch(e => log('error', 'shodan-session-terminal', { requestId: session.id, code: e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR' }))
      return view(session)
    } catch (e) { capacity.release(plan.id); await rmDir(plan.directory); throw e }
  }
  app.post(prefix + '/start', req => { if (!req.body || typeof req.body !== 'object' || !('confirm' in req.body)) throw new ArtiumError('NOT_FOUND'); return start(shodanOwner(db, req), parseInput(streamStartSchema, req.body), req.ip, req) })
  app.get<{ Params: { id: string }; Querystring: { waitMs?: string } }>(prefix + '/:id', async req => {
    const s = select(req, req.params.id, false), wait = parseWaitMs(req.query.waitMs); if (wait && !s.cleaned) await waitEvent(s.changed, 'closed', wait); select(req, req.params.id, false); return view(s)
  })
  app.post<{ Params: { id: string } }>(prefix + '/:id/read', async req => {
    const s = select(req, req.params.id), input = parseInput(shodanStreamRead, req.body)
    if (input.waitMs && !s.spool.available(input.continuation) && !s.cleaned) { await waitEvent(s.changed, 'change', input.waitMs); authorize(s) }
    const page = s.spool.read(input.continuation, input.limit, s.cleaned && ['closed', 'expired'].includes(s.state))
    return { ...page, hasMore: s.spool.available(page.continuation), complete: false, upstreamCompleteness: 'unverified', state: s.state, cleaned: s.cleaned }
  })
  app.post<{ Params: { id: string } }>(prefix + '/:id/extend/preview', req => {
    const s = select(req, req.params.id), input = parseInput(shodanStreamExtendPreview, req.body), deadline = s.expiresAt + input.seconds * 1000
    if (s.extending || s.state !== 'running' || s.expiresAt <= Date.now() || deadline > Date.now() + s.limits.leaseSeconds * 1000) throw new ArtiumError('INVALID_INPUT')
    return { ...(s.extension = { confirm: randomUUID(), deadline, previous: s.expiresAt, expiresAt: Date.now() + 900_000 }) }
  })
  app.post<{ Params: { id: string } }>(prefix + '/:id/extend', async req => {
    const s = select(req, req.params.id), input = parseInput(shodanStreamConfirm, req.body), ext = s.extension
    if (s.extending) throw new ArtiumError('INVALID_INPUT'); s.extension = undefined
    if (!ext || ext.confirm !== input.confirm || ext.expiresAt <= Date.now() || ext.previous !== s.expiresAt || s.expiresAt <= Date.now() || s.state !== 'running' || !s.worker) throw new ArtiumError('INVALID_INPUT')
    s.extending = true
    try {
      try { await s.worker.extend(ext.deadline) } catch (e) { if (!(e instanceof ArtiumError && ['INVALID_INPUT', 'CANCELLED'].includes(e.code))) await stop(s, 'failed'); throw e }
      try { authorize(s) } catch (e) { await stop(s, 'failed', true); throw e }
      if (s.state !== 'running' || s.expiresAt <= Date.now()) throw new ArtiumError('INVALID_INPUT')
      s.expiresAt = ext.deadline; arm(s); return view(s)
    } finally { s.extending = false }
  })
  app.delete<{ Params: { id: string } }>(prefix + '/:id', async (req, reply) => { const s = select(req, req.params.id, false); await stop(s, 'closed'); return reply.send(view(s)) })
  const reconciler = registerReconciler(app, {
    hasActive: () => pending.size > 0 || plans.size > 0 || [...sessions.values()].some(s => !s.cleaned),
    async reconcile() {
      await Promise.all([...pending.values()].map(async p => { try { authorize(p) } catch { p.controller.abort(); await p.job.catch(() => {}) } }))
      await Promise.all([...sessions.values()].map(async s => { if (s.cleaned) return; if (s.expiresAt <= Date.now()) { await stop(s, 'expired'); return }; try { authorize(s) } catch { await stop(s, 'failed', true) } }))
      await Promise.all([...plans.values()].map(async p => { try { authorize(p) } catch { await discardPlan(p) } }))
    },
  })
  app.addHook('preClose', async () => {
    reconciler.unregister(); await Promise.all(shutdown.map(fn => fn()))
    await Promise.all([...pending.values()].map(async p => { p.controller.abort(); await p.job.catch(() => {}) }))
    await Promise.all([...plans.values()].map(discardPlan)); await Promise.all([...sessions.values()].map(s => stop(s, 'closed', true)))
  })
  return {
    preview: (owner: ShodanOwner, input: StreamInput, reserved?: Reservation) => preview(owner, input, new AbortController(), reserved),
    start, onShutdown: (close: () => Promise<void>) => { shutdown.push(close) },
    reserve(owner: ShodanOwner, credential: CredentialReference, operation: string, input: StreamInput): Reservation {
      const binding = shodanBinding(db, owner, credential, operation), id = randomUUID(), limits = capacity.reserve(id, owner.user, credential.id, binding.settings, input.limits)
      if (input.bounds.limit > limits.events || input.bounds.maxBytes > limits.bytes || input.bounds.timeout > limits.leaseSeconds * 1000) { capacity.release(id); throw new ArtiumError('INVALID_INPUT') }
      return { id, user: owner.user, credential: { ...credential }, operation, limits }
    },
    release: (r: Reservation) => { capacity.release(r.id) },
    async waitReady(owner: ShodanOwner, id: string) {
      const s = ownSession(owner, id)
      if (s.state === 'starting') await new Promise<void>(res => { const done = () => { s.changed.removeListener('ready', done); s.changed.removeListener('change', done); res() }; s.changed.once('ready', done).once('change', done) })
      authorize(s); if (s.state !== 'running') throw new ArtiumError('TOOL_FAILED')
    },
    assertRunning(owner: ShodanOwner, id: string) { const s = ownSession(owner, id); authorize(s); if (s.state !== 'running') throw new ArtiumError('TOOL_FAILED') },
    async waitFinished(owner: ShodanOwner, id: string) {
      const s = ownSession(owner, id); await s.job; if (s.stopping) await s.stopping; authorize(s)
      if (!['closed', 'expired'].includes(s.state) || !s.cleaned || !s.summary || s.summary.error || s.summary.partialRecordCount > 0 || (s.summary.stopReason === 'cancelled' && s.state !== 'expired')) throw new ArtiumError('TOOL_FAILED')
    },
    read(owner: ShodanOwner, id: string, continuation: string | undefined, limit: number) {
      const s = ownSession(owner, id); authorize(s); const page = s.spool.read(continuation, limit, s.cleaned && ['closed', 'expired'].includes(s.state)); return { ...page, hasMore: s.spool.available(page.continuation) }
    },
    async stop(owner: ShodanOwner, id: string) { const s = ownSession(owner, id); await stop(s, 'closed'); return view(s) },
  }
}

type Sessions = ReturnType<typeof registerShodanSessions>

export function registerShodanCollections(app: PluginApp, db: Database.Database, resolver: IdentityResolver, adapter: Adapter<unknown>, runner: Runner, audit: Audit, sessions: Sessions, denials: ReturnType<typeof auditShodanDenials>) {
  adapter = withAppliedSettings(db, adapter)
  type ScanInput = z.infer<typeof shodanScanInput>; type Inspection = Awaited<ReturnType<typeof inspectShodanScan>>
  interface Plan { id: string; owner: ShodanOwner; credential: CredentialReference; instance: string; input: ScanInput; inspection: Inspection; binding: string; operations: string[]; streamOperation?: string; expiresAt: number; timer: NodeJS.Timeout }
  interface Collection extends Omit<Plan, 'timer'> { state: 'running' | 'completed' | 'partial'; controller: AbortController; result?: Record<string, unknown>; job: Promise<void>; timer: NodeJS.Timeout; sessionId?: string; changed: EventEmitter }
  const prefix = '/v1/tools/shodan-axi/scan-collections', root = join(dirname(db.name), 'tool-logs', 'shodan-axi', 'collections')
  const plans = new Map<string, Plan>(), collections = new Map<string, Collection>()
  const scanPrev = shodanScanInput.extend({ instance: instanceNameSchema.optional() }), scanStart = shodanScanInput.extend({ confirm: z.uuid(), instance: instanceNameSchema.optional() })
  denials.registerPrefix(prefix, plans, collections); const initialized = initScratchDir(app, root, 'scan-')
  const authorize = (p: Pick<Plan, 'owner' | 'credential' | 'binding' | 'operations' | 'streamOperation'>) => { if (shodanScanBinding(db, p.owner, p.credential, p.operations, p.streamOperation).hash !== p.binding) throw new ArtiumError('REVISION_CONFLICT') }
  const streamInput = (i: ScanInput): StreamInput => ({ operation: shodanCollectionStream, selector: {}, bounds: { limit: i.limit, maxBytes: i.maxBytes, timeout: i.waitSeconds * 1000, idleTimeout: i.idleTimeout }, limits: { events: i.limit, bytes: i.maxBytes, leaseSeconds: i.waitSeconds }, acceptUnknownCost: true })

  app.post(prefix + '/preview', async req => {
    const owner = shodanOwner(db, req), { instance, ...input } = parseInput(scanPrev, req.body), inspection = await inspectShodanScan(input), collecting = input.waitSeconds > 0
    if (collecting && !input.acceptUnknownCost) throw new ArtiumError('INVALID_INPUT')
    const operations = [inspection.operation], streamOperation = collecting ? shodanCollectionStream : undefined
    const credential = await resolver.resolve(owner.user, 'shodan-axi', instance); denials.markCredential(req, credential)
    const binding = shodanScanBinding(db, owner, credential, operations, streamOperation)
    if (input.scanCreditBudget > binding.settings.maxScanCredits || input.maxRequests > binding.settings.maxRequests) throw new ArtiumError('INVALID_INPUT')
    if (plans.size >= 128 || [...plans.values()].filter(p => p.owner.user === owner.user).length >= 8) throw new ArtiumError('TOO_MANY_CALLS')
    await initialized
    const id = randomUUID(), plan: Plan = { id, owner, credential, instance: binding.instance, input, inspection, binding: binding.hash, operations, streamOperation, expiresAt: Date.now() + 900_000, timer: defer(() => plans.delete(id), 900_000) }
    plans.set(id, plan); reconciler.touch()
    return { confirm: id, instance: plan.instance, operations: collecting ? [shodanCollectionStream, inspection.operation] : operations, scope: input.scope, bounds: { waitSeconds: input.waitSeconds, limit: input.limit, maxBytes: input.maxBytes, idleTimeout: input.idleTimeout }, scanCreditBudget: input.scanCreditBudget, maxRequests: input.maxRequests, cost: 'unknown', expiresAt: plan.expiresAt }
  })
  app.post(prefix + '/start', async req => {
    const owner = shodanOwner(db, req), body = parseInput(scanStart, req.body), plan = plans.get(body.confirm)
    if (!plan || !sameOwner(plan.owner, owner)) throw new ArtiumError('NOT_FOUND')
    denials.mark(req, plan); plans.delete(plan.id); clearTimeout(plan.timer)
    const { confirm: _c, instance, ...input } = body
    if (plan.expiresAt <= Date.now() || (instance !== undefined && instance !== plan.instance) || JSON.stringify(input) !== JSON.stringify(plan.input)) throw new ArtiumError('INVALID_INPUT')
    authorize(plan)
    const stream = input.waitSeconds ? streamInput(input) : undefined, reservation = stream ? sessions.reserve(owner, plan.credential, plan.streamOperation!, stream) : undefined
    const retentionMs = (reservation?.limits.retentionSeconds ?? 900) * 1000, controller = new AbortController(), directory = join(root, `scan-${plan.id}`)
    const base = auditBase(owner, plan.id, req.ip, plan.credential, plan.instance)
    const col: Collection = { ...plan, state: 'running', controller, job: Promise.resolve(), timer: setTimeout(() => {}, 0), changed: new EventEmitter() }; clearTimeout(col.timer)
    try { auditStart(audit, base, ['scan', 'collection', ...plan.operations]) } catch (e) { if (reservation) sessions.release(reservation); throw e }
    collections.set(plan.id, col); reconciler.touch(); const startedAt = Date.now()
    col.job = (async () => {
      let sessionId: string | undefined, scanId: string | undefined, cleanup = 'completed', failure: string | undefined, events: unknown[] = [], lost: unknown[] = [], upstreamLoss: Record<string, number> = {}, streamResult: Record<string, unknown> | undefined, duplicates = 0, outOfScope = 0, reserved = reservation
      const check = () => { if (controller.signal.aborted) throw new ArtiumError('CANCELLED'); authorize(plan) }
      try {
        check()
        if (stream) { const pv = await sessions.preview(owner, stream, reserved); reserved = undefined; check(); sessionId = (await sessions.start(owner, { ...stream, confirm: pv.confirm }, req.ip)).id; col.sessionId = sessionId; await sessions.waitReady(owner, sessionId); check() }
        check()
        const mutBase = { ...base, requestId: randomUUID() }, began = Date.now(); auditStart(audit, mutBase, ['scan-action', plan.inspection.operation])
        let res: Awaited<ReturnType<typeof shodanMutation>>
        try { res = await runner.runManaged(owner.user, controller.signal, sig => shodanMutation(directory, adapter, plan.credential, plan.inspection.words, plan.inspection.operation, input.scanCreditBudget, sig, check, () => { if (sessionId) sessions.assertRunning(owner, sessionId) }, input.scope.force ? ['--force'] : [], runner.configuredCaPem)); auditEnd(audit, mutBase, res.status === 'submitted', 'write', began) }
        catch (e) { auditEnd(audit, mutBase, false, 'write', began); throw e }
        if (res.status !== 'submitted' || !res.scanId) throw new ArtiumError('UNKNOWN_OUTCOME')
        scanId = res.scanId; if (sessionId) await sessions.waitFinished(owner, sessionId)
      } catch { failure = 'OUTCOME_UNKNOWN' }
      finally {
        if (sessionId) { try { streamResult = await sessions.stop(owner, sessionId) } catch { cleanup = 'failed'; failure ??= 'OUTCOME_UNKNOWN' } }
        if (reserved) sessions.release(reserved)
        if (sessionId) {
          try {
            let cont: string | undefined
            for (;;) { const b = sessions.read(owner, sessionId, cont, 1000); cont = b.continuation; events.push(...b.items.map(i => i.value)); lost.push(...b.lost); upstreamLoss = b.upstreamLoss; if (!b.hasMore) { if (!b.complete) failure ??= 'OUTCOME_UNKNOWN'; break } }
            const collected = await collectShodanEvents({ kind: 'targets', networks: plan.inspection.targets }, events); events = collected.events; duplicates = collected.duplicates; outOfScope = collected.outOfScope
          } catch { failure ??= 'OUTCOME_UNKNOWN' }
        }
        try { await rmDir(directory) } catch { cleanup = 'failed'; failure ??= 'OUTCOME_UNKNOWN' }
        col.state = failure || cleanup === 'failed' ? 'partial' : 'completed'
        col.result = { status: col.state, ...(failure ? { error: failure } : {}), ...(scanId ? { scanId } : {}), vendorCompletion: 'unknown', vendorCancellation: 'not-requested', events, duplicates, outOfScope, lost, upstreamLoss, ...(streamResult ? { stream: streamResult } : {}), cleanup, attribution: 'Matching stream records are not proof of scan ownership' }
        col.changed.emit('change'); col.timer = defer(() => { col.result = undefined; collections.delete(plan.id) }, (typeof streamResult?.retainedUntil === 'number' ? streamResult.retainedUntil : Date.now() + retentionMs) - Date.now())
        auditEnd(audit, base, col.state === 'completed', 'write', startedAt)
      }
    })()
    return { id: plan.id, state: col.state }
  })
  app.get<{ Params: { id: string }; Querystring: { waitMs?: string } }>(prefix + '/:id', async req => {
    const owner = shodanOwner(db, req), col = collections.get(req.params.id); if (!col || !sameOwner(col.owner, owner)) throw new ArtiumError('NOT_FOUND')
    denials.mark(req, col); authorize(col); const wait = parseWaitMs(req.query.waitMs); if (wait && col.state === 'running') await waitEvent(col.changed, 'change', wait)
    authorize(col); return { id: col.id, state: col.state, ...(col.result ? { result: col.result } : {}) }
  })
  const reconciler = registerReconciler(app, {
    hasActive: () => plans.size > 0 || collections.size > 0,
    async reconcile() {
      for (const p of plans.values()) try { authorize(p) } catch { clearTimeout(p.timer); plans.delete(p.id) }
      await Promise.all([...collections.values()].map(async c => { try { authorize(c) } catch { c.controller.abort(); if (c.sessionId) await sessions.stop(c.owner, c.sessionId).catch(() => {}); await c.job; clearTimeout(c.timer); c.result = undefined; collections.delete(c.id) } }))
    },
  })
  sessions.onShutdown(async () => {
    reconciler.unregister(); for (const p of plans.values()) clearTimeout(p.timer); plans.clear()
    await Promise.all([...collections.values()].map(async c => { c.controller.abort(); if (c.sessionId) await sessions.stop(c.owner, c.sessionId).catch(() => {}); await c.job; clearTimeout(c.timer); c.result = undefined })); collections.clear()
  })
}

const exportNativePreview = z.object({ status: z.literal('preview'), token: z.uuid(), operation: z.literal('OP-003'), total: z.number().int().nonnegative(), queryCredits: z.number().nonnegative() }).passthrough()
const exportNativeResult = z.object({ path: z.string(), count: z.number().int().nonnegative(), total: z.number().int().nonnegative().nullable(), requests: z.number().int().nonnegative(), complete: z.boolean(), bytes: z.number().int().nonnegative(), sha256: z.string().regex(/^[a-f0-9]{64}$/) }).passthrough()
const exportReqFields = z.looseObject({ instance: instanceNameSchema.optional(), confirm: z.uuid().optional() })

async function exportBoundsSufficient(input: z.infer<typeof shodanExportInput>) {
  verifyShodanPackage()
  const flags = new Map<string, string | boolean>([['--allow-operation', 'OP-003'], ['--filename', '/export'], ['--limit', String(input.limit)], ['--max-bytes', String(input.maxBytes)], ['--query-credit-budget', String(input.queryCreditBudget)]])
  try {
    const native = await import(pathToFileURL(resolve(dirname(toolPaths['shodan-axi']), '../dist/hosted-writes.js')).href) as { hostedWriteBudget: (w: string[], f: Map<string, string | boolean>, c: () => Promise<never>) => Promise<{ minimumCredit: number; minimumRequests: number }> }
    const rules = await native.hostedWriteBudget(['download', input.command === 'download' ? input.query : 'selected-alert-networks'], flags, async () => { throw new Error() })
    return input.queryCreditBudget >= rules.minimumCredit && input.maxRequests >= rules.minimumRequests
  } catch { return false }
}

export function registerShodanExports(app: PluginApp, db: Database.Database, resolver: IdentityResolver, adapter: Adapter<unknown>, runner: Runner, audit: Audit, sessions: Sessions, denials: ReturnType<typeof auditShodanDenials>) {
  adapter = withAppliedSettings(db, adapter)
  type ExpInput = z.infer<typeof shodanExportInput>
  interface Plan { id: string; owner: ShodanOwner; credential: CredentialReference; instance: string; input: ExpInput; operation: string; binding: string; retentionMs: number; directory: string; token: string; expiresAt: number; timer: NodeJS.Timeout }
  interface Export extends Omit<Plan, 'token' | 'timer' | 'expiresAt'> { state: 'running' | 'completed' | 'partial' | 'failed'; controller: AbortController; job: Promise<void>; timer: NodeJS.Timeout; changed: EventEmitter; retrieving: boolean; stream?: Readable; result?: Record<string, unknown> }
  const prefix = '/v1/tools/shodan-axi/exports', root = join(dirname(db.name), 'tool-logs', 'shodan-axi', 'exports')
  const plans = new Map<string, Plan>(), jobs = new Map<string, Export>(), pending = new Map<string, Pick<Plan, 'owner' | 'credential' | 'operation' | 'binding'> & { controller: AbortController; job: Promise<unknown> }>()
  let closing = false; denials.registerPrefix(prefix, plans, jobs); const initialized = initScratchDir(app, root, 'export-')
  const parseReq = (body: unknown) => { const { instance, confirm, ...rest } = parseInput(exportReqFields, body); return { instance, confirm, input: parseInput(shodanExportInput, rest) } }
  const authorize = (r: Pick<Plan, 'owner' | 'credential' | 'operation' | 'binding'>) => { if (shodanExportBinding(db, r.owner, r.credential, r.operation).hash !== r.binding) throw new ArtiumError('REVISION_CONFLICT') }
  const nativeCall = async (r: Pick<Plan, 'credential' | 'directory' | 'input' | 'owner' | 'operation' | 'binding'>, extra: string[], signal: AbortSignal, timeoutMs?: number) => {
    const check = () => authorize(r); check(); const profile = await adapter.prepare(['version'], r.credential); profile.environment.SHODAN_AXI_READ_ONLY = 'false'
    const i = r.input, args = [...(i.command === 'download' ? ['download', i.query] : ['alert', 'download']), ...(i.command === 'alert download' && i.alertId ? ['--alert-id', i.alertId] : []),
      '--json', '--allow-operation', 'OP-003', '--filename', join(r.directory, 'files', 'export'), '--limit', String(i.limit), '--max-bytes', String(i.maxBytes), '--max-requests', String(i.maxRequests), '--query-credit-budget', String(i.queryCreditBudget), ...(i.fields.length ? ['--fields', i.fields.join(',')] : []), ...extra]
    return runShodanNative(r.directory, args, profile, signal, check, runner.configuredCaPem, undefined, timeoutMs)
  }
  const discardExport = async (j: Export) => { clearTimeout(j.timer); jobs.delete(j.id); j.stream?.destroy(); await rmDir(j.directory) }
  const discardPlan = async (p: Plan) => { clearTimeout(p.timer); plans.delete(p.id); await rmDir(p.directory) }

  app.post(prefix + '/preview', async req => {
    const owner = shodanOwner(db, req), { instance, confirm, input } = parseReq(req.body); if (confirm !== undefined) throw new ArtiumError('INVALID_INPUT')
    const operation = input.command === 'download' ? 'CLI-005' : 'CLI-020', credential = await resolver.resolve(owner.user, 'shodan-axi', instance); denials.markCredential(req, credential)
    const binding = shodanExportBinding(db, owner, credential, operation), policy = binding.settings
    if (input.queryCreditBudget > policy.maxQueryCredits || input.maxRequests > policy.maxRequests || input.limit > policy.maxRecords || input.maxBytes > policy.maxBytes || !await exportBoundsSufficient(input)) throw new ArtiumError('INVALID_INPUT')
    if (closing) throw new ArtiumError('CANCELLED')
    if (plans.size + pending.size >= 128 || [...plans.values()].filter(p => p.owner.user === owner.user).length + [...pending.values()].filter(p => p.owner.user === owner.user).length >= 8) throw new ArtiumError('TOO_MANY_CALLS')
    const id = randomUUID(), directory = join(root, `export-${id}`), res = { owner, credential, input, operation, binding: binding.hash, directory }, controller = new AbortController()
    const job = Promise.resolve().then(async () => {
      try {
        await initialized; if (controller.signal.aborted) throw new ArtiumError('CANCELLED')
        await mkdir(join(directory, 'files'), { recursive: true, mode: 0o700 })
        const parsed = exportNativePreview.safeParse(await runner.runManaged(owner.user, controller.signal, sig => nativeCall(res, [], sig)))
        if (!parsed.success) throw new ArtiumError('INVALID_RESPONSE'); if (controller.signal.aborted) throw new ArtiumError('CANCELLED')
        const pv = parsed.data, plan: Plan = { ...res, id, instance: binding.instance, token: pv.token, retentionMs: policy.retentionSeconds * 1000, expiresAt: Date.now() + 900_000, timer: defer(() => { void discardPlan(plan).catch(() => {}) }, 900_000) }
        plans.set(id, plan); reconciler.touch()
        return { confirm: id, instance: plan.instance, command: input.command, operation, total: pv.total, queryCredits: pv.queryCredits, limit: input.limit, maxBytes: input.maxBytes, queryCreditBudget: input.queryCreditBudget, maxRequests: input.maxRequests, retentionSeconds: policy.retentionSeconds, expiresAt: plan.expiresAt }
      } catch (e) { await rmDir(directory); throw e } finally { pending.delete(id) }
    })
    pending.set(id, { ...res, controller, job }); reconciler.touch(); return job
  })
  app.post(prefix + '/start', async req => {
    const owner = shodanOwner(db, req), { instance, confirm, input } = parseReq(req.body), plan = confirm === undefined ? undefined : plans.get(confirm)
    if (!plan || !sameOwner(plan.owner, owner)) throw new ArtiumError('NOT_FOUND')
    denials.mark(req, plan)
    if (jobs.size >= 8 || [...jobs.values()].filter(j => j.owner.user === owner.user).length >= 2) throw new ArtiumError('TOO_MANY_CALLS')
    const base = auditBase(owner, plan.id, req.ip, plan.credential, plan.instance)
    try {
      if (plan.expiresAt <= Date.now() || (instance !== undefined && instance !== plan.instance) || JSON.stringify(input) !== JSON.stringify(plan.input)) throw new ArtiumError('INVALID_INPUT')
      authorize(plan); clearTimeout(plan.timer); plans.delete(plan.id); auditStart(audit, base, ['export', plan.operation])
    } catch (e) { await discardPlan(plan); throw e }
    const { token, timer: _t, expiresAt: _e, ...res } = plan
    const job: Export = { ...res, state: 'running', controller: new AbortController(), job: Promise.resolve(), timer: setTimeout(() => {}, 0), changed: new EventEmitter(), retrieving: false }; clearTimeout(job.timer)
    jobs.set(job.id, job); reconciler.touch(); const startedAt = Date.now()
    job.job = (async () => {
      let failure: string | undefined
      try {
        const p = exportNativeResult.safeParse(await runner.runManaged(owner.user, job.controller.signal, sig => nativeCall(job, ['--execute', '--confirm', token], sig, Math.min(3_600_000, 30_000 + input.maxRequests * 10_000))))
        const file = join(job.directory, 'files', p.success && p.data.complete ? 'export.json.gz' : 'export.json.gz.partial')
        if (!p.success || p.data.path !== file || (await stat(file)).size !== p.data.bytes) throw new ArtiumError('INVALID_RESPONSE')
        job.state = p.data.complete ? 'completed' : 'partial'; job.result = { count: p.data.count, total: p.data.total, complete: p.data.complete, bytes: p.data.bytes, sha256: p.data.sha256, requests: p.data.requests, retainedUntil: Date.now() + job.retentionMs }
      } catch (e) { failure = e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR'; job.state = 'failed'; job.result = { error: failure }; await rmDir(job.directory).catch(() => {}) }
      job.timer = defer(() => { void discardExport(job).catch(() => {}) }, job.retentionMs); job.changed.emit('change'); auditEnd(audit, base, !failure, 'read', startedAt)
    })()
    return { id: job.id, state: job.state }
  })
  const ownJob = (req: FastifyRequest<{ Params: { id: string } }>) => { const owner = shodanOwner(db, req), job = jobs.get(req.params.id); if (!job || job.retrieving || !sameOwner(job.owner, owner)) throw new ArtiumError('NOT_FOUND'); denials.mark(req, job); authorize(job); return job }
  app.get<{ Params: { id: string }; Querystring: { waitMs?: string } }>(prefix + '/:id', async req => {
    const job = ownJob(req), wait = parseWaitMs(req.query.waitMs); if (wait && job.state === 'running') await waitEvent(job.changed, 'change', wait)
    authorize(job); return { id: job.id, state: job.state, instance: job.instance, ...(job.result ? { result: job.result } : {}) }
  })
  app.post<{ Params: { id: string } }>(prefix + '/:id/retrieve', async (req, reply) => {
    const job = ownJob(req); if (job.state !== 'completed' && job.state !== 'partial') throw new ArtiumError('INVALID_INPUT'); job.retrieving = true
    const file = join(job.directory, 'files', job.state === 'completed' ? 'export.json.gz' : 'export.json.gz.partial'), result = job.result!
    reply.raw.once('close', () => { void discardExport(job).catch(() => {}) })
    reply.headers({ 'content-type': 'application/gzip', 'content-length': result.bytes as number, 'x-artium-export-sha256': result.sha256 as string, 'x-artium-export-complete': String(result.complete), 'x-content-type-options': 'nosniff', 'cache-control': 'no-store, no-transform' })
    const fsStream = createReadStream(file, { highWaterMark: 64 * 1024 }); job.stream = fsStream
    return reply.send(Readable.from((async function* () { try { for await (const chunk of fsStream) { authorize(job); yield chunk } } finally { await discardExport(job) } })(), { objectMode: false }))
  })
  const reconciler = registerReconciler(app, {
    hasActive: () => pending.size > 0 || plans.size > 0 || jobs.size > 0,
    async reconcile() {
      await Promise.all([...pending.values()].map(async p => { try { authorize(p) } catch { p.controller.abort(); await p.job.catch(() => {}) } }))
      for (const p of plans.values()) try { authorize(p) } catch { await discardPlan(p) }
      await Promise.all([...jobs.values()].map(async j => { try { authorize(j) } catch { j.controller.abort(); await j.job; await discardExport(j) } }))
    },
  })
  sessions.onShutdown(async () => {
    closing = true; reconciler.unregister()
    await Promise.all([...pending.values()].map(async p => { p.controller.abort(); await p.job.catch(() => {}) }))
    await Promise.all([...jobs.values()].map(async j => { j.controller.abort(); await j.job; await discardExport(j) }))
    await Promise.all([...plans.values()].map(discardPlan))
  })
}

const writeInputHash = (input: z.infer<typeof shodanWriteInput>) => createHash('sha256').update(JSON.stringify(input, (_k, v: unknown) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : v)).digest('hex')

export function registerShodanWrites(app: PluginApp, db: Database.Database, resolver: IdentityResolver, adapter: Adapter<unknown>, runner: Runner, audit: Audit, sessions: Sessions) {
  adapter = withAppliedSettings(db, adapter)
  interface Plan { id: string; owner: ShodanOwner; credential: CredentialReference; instance: string; requestedInstance: string | undefined; inputHash: string; operation: string; token: string; directory: string; binding: string; expiresAt: number; timer: NodeJS.Timeout }
  const prefix = '/v1/tools/shodan-axi/writes', root = join(dirname(db.name), 'tool-logs', 'shodan-axi', 'writes')
  const writePrev = shodanWriteInput.extend({ instance: instanceNameSchema.optional() }), writeExec = shodanWriteInput.extend({ confirm: z.uuid(), instance: instanceNameSchema.optional() })
  const plans = new Map<string, Plan>(), pending = new Map<string, string>(); let closing = false; const initialized = initScratchDir(app, root)
  const authorize = (p: Pick<Plan, 'owner' | 'credential' | 'binding' | 'operation'>) => { if (shodanWriteBinding(db, p.owner, p.credential, p.operation.split(',')).hash !== p.binding) throw new ArtiumError('REVISION_CONFLICT') }
  const discard = async (p: Plan) => { clearTimeout(p.timer); plans.delete(p.id); await rmDir(p.directory) }

  app.post(prefix + '/preview', async req => {
    const owner = shodanOwner(db, req), { instance, ...input } = parseInput(writePrev, req.body), operation = shodanWriteOperation(input)
    const credential = await resolver.resolve(owner.user, 'shodan-axi', instance), binding = shodanWriteBinding(db, owner, credential, operation.split(','))
    if (input.queryCreditBudget > binding.settings.maxQueryCredits || input.maxRequests > binding.settings.maxRequests) throw new ArtiumError('INVALID_INPUT')
    if (closing || plans.size + pending.size >= 128 || [...plans.values()].filter(p => p.owner.user === owner.user).length + [...pending.values()].filter(u => u === owner.user).length >= 8) throw new ArtiumError('TOO_MANY_CALLS')
    const id = randomUUID(), directory = join(root, `write-${id}`); pending.set(id, owner.user)
    try {
      await initialized
      const pv = await runner.runManaged(owner.user, undefined, sig => previewShodanWrite(directory, adapter, credential, input, operation, sig, () => authorize({ owner, credential, binding: binding.hash, operation }), runner.configuredCaPem))
      if (closing) throw new ArtiumError('CANCELLED')
      const now = Date.now(), expiresAt = Math.min(now + 900_000, pv.nativeExpiresAt); if (expiresAt <= now) throw new ArtiumError('INVALID_RESPONSE')
      const plan: Plan = { id, owner, credential, instance: binding.instance, requestedInstance: instance, inputHash: writeInputHash(input), operation, token: pv.token, directory, binding: binding.hash, expiresAt, timer: defer(() => { void discard(plan) }, expiresAt - Date.now()) }
      plans.set(id, plan); reconciler.touch()
      return { confirm: id, instance: plan.instance, command: input.command, operation, effects: pv.effects, ...(input.body ? { arguments: Object.keys(input.body.args) } : {}), ...(input.command === 'alert domain' ? { dnsMore: pv.dnsMore, futureDnsTracking: pv.futureDnsTracking } : {}), queryCreditBudget: input.queryCreditBudget, maxRequests: input.maxRequests, cost: 'unknown', expiresAt: plan.expiresAt }
    } catch (e) { await rmDir(directory); throw e } finally { pending.delete(id) }
  })
  app.post(prefix + '/execute', async req => {
    const owner = shodanOwner(db, req), body = parseInput(writeExec, req.body), plan = plans.get(body.confirm); if (!plan || !sameOwner(plan.owner, owner)) throw new ArtiumError('NOT_FOUND')
    clearTimeout(plan.timer); plans.delete(plan.id); const { confirm: _c, instance, ...input } = body
    try {
      if (plan.expiresAt <= Date.now() || instance !== plan.requestedInstance || writeInputHash(input) !== plan.inputHash) throw new ArtiumError('INVALID_INPUT')
      authorize(plan)
      const base = auditBase(owner, plan.id, req.ip, plan.credential, plan.instance); auditStart(audit, base, ['write', plan.operation])
      const startedAt = Date.now(); let result: Awaited<ReturnType<typeof executeShodanWrite>> | undefined
      try {
        return (result = await runner.runManaged(owner.user, undefined, async sig => {
          const c = new AbortController(), t = setInterval(() => { try { authorize(plan) } catch { c.abort() } }, 60_000).unref()
          try { return await executeShodanWrite(plan.directory, adapter, plan.credential, input, plan.operation, plan.token, AbortSignal.any([sig, c.signal]), () => authorize(plan), runner.configuredCaPem) } finally { clearInterval(t) }
        }))
      } finally { auditEnd(audit, base, result?.status === 'completed', 'write', startedAt) }
    } finally { await rmDir(plan.directory) }
  })
  const reconciler = registerReconciler(app, { hasActive: () => plans.size > 0, async reconcile() { for (const p of [...plans.values()]) try { authorize(p) } catch { await discard(p) } } })
  sessions.onShutdown(async () => { closing = true; reconciler.unregister(); await Promise.all([...plans.values()].map(discard)) })
  return { retainedPlans: (): readonly Readonly<Omit<Plan, 'timer'>>[] => [...plans.values()].map(({ timer: _t, ...p }) => p) }
}
