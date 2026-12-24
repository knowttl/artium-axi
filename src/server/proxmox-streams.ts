import { createHash, randomUUID } from 'node:crypto'
import { mkdir, open, rm, type FileHandle } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import type { Duplex } from 'node:stream'
import { decode } from '@toon-format/toon'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { z } from 'zod'
import { transferLimits } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import { ProxmoxFrameMeter, ProxmoxStreamWire, proxmoxStreamStart } from '../shared/proxmox-stream.js'
import { hostedStatus } from './adapters/hosted-status.js'
import type { ProxmoxAdapter, ProxmoxStreamSelection } from './adapters/proxmox.js'
import type { Audit } from './audit/audit.js'
import { authorizeDelegatedOperation, classifyDelegatedCommand, credentialIssuingCommand } from './auth/delegations.js'
import { delegationPaused } from './auth/tokens.js'
import { protectedResultLimits } from './config.js'
import { toolFailureCode } from './health/diagnostic.js'
import type { IdentityResolver } from './policy/identity-resolver.js'
import { checkInstanceChange, checkToolPolicy } from './policy/policy.js'
import { checkOperationLimit, checkToolWriteSwitch, requestToolSettings } from './policy/tool-limits.js'
import type { ProtectedResults, ResultScope } from './protected-results.js'
import { ProxmoxAccess, proxmoxTrust } from './runner/proxmox.js'
import { RunnerError, type Runner } from './runner/runner.js'
import { SessionLeaseManager, registerDenialHook, registerUpgradeRoute, singleEnabledCandidate } from './session-leases.js'
import { initScratchDir, parseInput, stmt, verifiedPrincipal, type PluginApp, type RequestPrincipal } from './shell.js'
import { readCredentialTrust } from './store/trusted-certificates.js'
import { withCallSettings } from './policy/call-settings.js'

type Input = z.infer<typeof proxmoxStreamStart>
interface Lease {
  id: string; owner: ResultScope & { familyId: string; trustRevision: string; delegation?: NonNullable<RequestPrincipal['delegation']> }; selection: ProxmoxStreamSelection
  instance?: string; input: Input; directory: string; expiresAt: number; controller: AbortController; timer?: NodeJS.Timeout
  file?: FileHandle; received: number; hash: ReturnType<typeof createHash>; ended: boolean
  socket?: Duplex; native?: Duplex; job?: Promise<void>; receiving: Promise<void>; cleaning?: Promise<void>
  delivered: Promise<void>; acknowledge: () => void; accepted: boolean; resultSent: boolean; succeeded: boolean
  reservation?: ReturnType<ProtectedResults['reserve']>; validateNative?: () => void
}

export function registerProxmoxStreams(app: PluginApp, db: Database.Database, resolver: IdentityResolver,
  adapter: ProxmoxAdapter, runner: Runner, access: ProxmoxAccess, results: ProtectedResults, audit: Audit,
  environment: NodeJS.ProcessEnv, proxies: readonly string[]) {
  const pos = (n: string, fb: number, max: number) => { const v = Number(environment[n] ?? fb); if (!Number.isSafeInteger(v) || v < 1 || v > max) throw new Error('Invalid Proxmox stream limits'); return v }
  const bytes = pos('ARTIUM_PVE_TRANSFER_BYTES', 8 * 1024 ** 3, 8 * 1024 ** 3), streamMs = pos('ARTIUM_PVE_STREAM_MS', 300000, 1800000)
  const limits = { bytes, streamMs, idleMs: pos('ARTIUM_PVE_DUPLEX_IDLE_MS', 30000, 1800000), duplexBytes: Math.min(bytes, 64 * 1024 ** 2),
    uploadBytes: Math.min(bytes, transferLimits.artifactBytes), spiceBytes: Math.min(bytes, protectedResultLimits.bytes), perUser: 2, total: 16, frameBytes: 1048576 }
  const mgr = new SessionLeaseManager<Lease>(), prefix = '/v1/tools/proxmox-axi/streams', admitted = new WeakMap<FastifyRequest, { credentialId: string; instance?: string }>()
  registerDenialHook(app, db, audit, {
    prefixes: [prefix], tool: 'proxmox-axi',
    identityFor: (req, u, f) => { const id = (req.params as { id?: string } | undefined)?.id, l = id ? mgr.get(id) : undefined; return admitted.get(req) ?? (l && u === l.owner.userId && f === l.owner.familyId ? { credentialId: l.owner.credential.id, instance: l.instance } : u && req.method === 'POST' && req.url.split('?')[0] === prefix ? singleEnabledCandidate(db, 'proxmox-axi') : {}) },
  })
  const root = join(dirname(db.name), 'tool-logs', 'proxmox-axi', 'byte-streams'), initialized = initScratchDir(app, root, 'stream-')
  const caller = (req: Pick<FastifyRequest, 'headers'>) => { const { userId, familyId, delegation } = verifiedPrincipal(db, req); checkToolPolicy(db, userId, 'proxmox-axi'); return { userId, familyId, ...(delegation ? { delegation } : {}) } }
  const authorize = (l: Lease) => {
    if (l.controller.signal.aborted || l.expiresAt <= Date.now() || !access.valid(l.owner)) throw new ArtiumError('TOKEN_INVALID')
    if (l.selection.write && !l.selection.preview) {
      checkInstanceChange(db, l.owner.userId, 'proxmox-axi', l.owner.credential.id, !!(stmt(db, 'SELECT read_only FROM credentials WHERE id = ?').get(l.owner.credential.id) as { read_only: number }).read_only, () => true)
      const settings = requestToolSettings(db, adapter, l.input.args, { stdin: l.input.stdin }).native
      checkToolWriteSwitch(db, 'proxmox-axi', settings)
      checkOperationLimit(db, adapter, classifyDelegatedCommand(adapter, l.input.args, { stdin: l.input.stdin }).command, settings)
    }
    const { delegation, userId } = l.owner
    if (delegation) {
      if (delegation.expiresAt <= Date.now() || delegationPaused(db, userId) || !stmt(db, 'SELECT 1 FROM delegations WHERE id=? AND creator_id=? AND revoked_at IS NULL AND expires_at>?').get(delegation.id, userId, Date.now())) throw new ArtiumError('TOKEN_INVALID')
      authorizeDelegatedOperation(db, userId, delegation, adapter, classifyDelegatedCommand(adapter, l.input.args, { stdin: l.input.stdin }), l.owner.credential.id)
      if (!l.selection.preview && (l.selection.duplex || l.selection.spice)) authorizeDelegatedOperation(db, userId, delegation, adapter, { command: 'result take', effect: 'write' }, l.owner.credential.id)
    }
  }
  const cleanup = (l: Lease) => l.cleaning ??= (async () => { l.controller.abort(); l.socket?.destroy(); l.acknowledge(); await Promise.allSettled([l.receiving]); await l.file?.close(); l.file = undefined; await rm(l.directory, { recursive: true, force: true }); if (!l.succeeded) l.reservation?.cancel(); mgr.delete(l.id) })()
  const stop = async (l: Lease) => { l.controller.abort(); l.socket?.destroy(); l.acknowledge(); await l.job; await cleanup(l) }
  const select = (req: Pick<FastifyRequest, 'headers'>, id: string) => { const o = caller(req), l = mgr.get(id); if (!l || l.owner.userId !== o.userId || l.owner.familyId !== o.familyId) throw new ArtiumError('NOT_FOUND'); authorize(l); return l }

  app.get(prefix + '/limits', async req => { const o = caller(req); if (o.delegation) authorizeDelegatedOperation(db, o.userId, o.delegation, adapter, { command: 'stream limits', effect: 'read' }); return limits })
  app.post(prefix, async (req, reply) => {
    const owner = caller(req), input = parseInput(proxmoxStreamStart, req.body), op = classifyDelegatedCommand(adapter, input.args, { stdin: input.stdin })
    if (owner.delegation) authorizeDelegatedOperation(db, owner.userId, owner.delegation, adapter, op)
    const { reference: cred, readOnly } = await resolver.resolveForRun(owner.userId, 'proxmox-axi', input.instance, owner.delegation, op.command)
    if (owner.delegation) authorizeDelegatedOperation(db, owner.userId, owner.delegation, adapter, op, cred.id)
    const instance = (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(cred.id) as { name: string } | undefined)?.name
    admitted.set(req, { credentialId: cred.id, instance })
    const selection = withCallSettings('proxmox-axi', requestToolSettings(db, adapter, input.args, { stdin: input.stdin }), () => adapter.inspectStream(input.args, cred, { stdin: input.stdin }))
    checkInstanceChange(db, owner.userId, 'proxmox-axi', cred.id, readOnly, () => selection.write && !selection.preview)
    if (selection.upload !== !!input.source || (input.source && input.source.bytes > limits.uploadBytes)) throw new ArtiumError('INVALID_INPUT')
    await initialized
    const all = [...mgr.values()], sourceBytes = all.reduce((s, l) => s + (l.input.source?.bytes ?? 0), 0), owned = all.filter(l => l.owner.userId === owner.userId)
    if (mgr.size >= limits.total || owned.length >= 2 || (owner.delegation && owned.filter(l => l.owner.delegation).length >= 1) || (input.source && (sourceBytes + input.source.bytes > transferLimits.reservedBytes || all.filter(l => l.input.source).length >= transferLimits.reservations))) throw new ArtiumError('TOO_MANY_CALLS')
    const id = randomUUID(), scope = { ...owner, delegated: !!owner.delegation, credential: cred, operation: selection.operation, trustRevision: proxmoxTrust(db, cred), change: !!selection.write && !selection.preview }
    let ack!: () => void; const lifetime = Math.min(streamMs, (selection.duplex || selection.spice) ? protectedResultLimits.lifetimeMs : streamMs)
    const l: Lease = { id, owner: scope, selection, instance, input, directory: join(root, 'stream-' + id), expiresAt: Date.now() + lifetime, controller: new AbortController(), received: 0, hash: createHash('sha256'), ended: false, receiving: Promise.resolve(), delivered: new Promise(r => { ack = r }), acknowledge: () => ack(), accepted: false, resultSent: false, succeeded: false }
    authorize(l); if (!selection.preview && (selection.duplex || selection.spice)) l.reservation = results.reserve(scope)
    mgr.set(l)
    try {
      await mkdir(l.directory, { mode: 0o700 }); if (input.source) l.file = await open(join(l.directory, 'source.bin'), 'wx', 0o600)
      authorize(l); mgr.set(l, lifetime, x => { void stop(x).catch(() => {}) }); return reply.header('cache-control', 'no-store').send({ id, selection, limits, expiresAt: l.expiresAt })
    } catch (e) { await cleanup(l); throw e }
  })
  app.delete<{ Params: { id: string } }>(prefix + '/:id', async (req, reply) => { await stop(select(req, req.params.id)); return reply.code(204).send() })

  registerUpgradeRoute(app, db, audit, {
    prefix, suffix: 'pipe', tool: 'proxmox-axi', proxies, rejectExtensions: true,
    identityFor: (id, u, f) => { const l = id ? mgr.get(id) : undefined; return l && l.owner.userId === u && l.owner.familyId === f ? { credentialId: l.owner.credential.id, instance: l.instance } : {} },
    async handle(req, socket, head, id, accept) {
      const l = select(req, id); if (l.socket) throw new ArtiumError('INVALID_INPUT'); l.socket = socket
      socket.write(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`)
      const incoming = new ProxmoxFrameMeter(limits.duplexBytes), outgoing = new ProxmoxFrameMeter(limits.duplexBytes)
      let setupSending = Promise.resolve(), spice: Buffer | undefined
      const publish = (b: Buffer) => { authorize(l); let ref: ReturnType<NonNullable<Lease['reservation']>['commit']>; try { ref = l.reservation!.commit(b) } finally { b.fill(0) }; setupSending = wire.send({ type: 'control', value: { event: 'setup', result: ref } }); void setupSending.catch(() => { l.controller.abort(); socket.destroy() }) }
      const launch = () => {
        l.job = (async () => {
          let dispatched = false; const started = Date.now(), command = classifyDelegatedCommand(adapter, l.input.args, { stdin: l.input.stdin }).command
          const credIssue = !!l.owner.delegation && credentialIssuingCommand('proxmox-axi', command), ident = { credentialId: l.owner.credential.id, instance: l.instance }
          const recCred = (outcome: 'attempt' | 'preview' | 'success') => audit.record({ event: 'credential-issue', ...ident, userId: l.owner.userId, delegationId: l.owner.delegation?.id, tool: 'proxmox-axi', requestId: l.id, clientAddress: req.socket.remoteAddress ?? null, targetId: command, outcome })
          try {
            authorize(l); if (credIssue) recCred(l.selection.preview ? 'preview' : 'attempt')
            const prepared = await withCallSettings('proxmox-axi', requestToolSettings(db, adapter, l.input.args, { stdin: l.input.stdin }), () => adapter.prepareStream(l.input.args, l.owner.credential, { stdin: l.input.stdin })); authorize(l)
            if (l.input.source) prepared.args.push('--input-file', join(l.directory, 'source.bin'))
            const lifetime = l.expiresAt - Date.now(), nativeMs = Math.min(streamMs, (l.selection.duplex || l.selection.spice) ? protectedResultLimits.lifetimeMs : streamMs)
            Object.assign(prepared.environment, { PROXMOX_AXI_TRANSFER_BYTES: String(limits.bytes), PROXMOX_AXI_TRANSFER_MS: String(nativeMs), PROXMOX_AXI_DUPLEX_BYTES: String(limits.duplexBytes), PROXMOX_AXI_DUPLEX_MS: String(nativeMs), PROXMOX_AXI_DUPLEX_IDLE_MS: String(limits.idleMs) })
            prepared.beforeSpawn = () => authorize(l); l.validateNative = () => prepared.beforeSpawn?.()
            audit.record({ event: 'run-start', userId: l.owner.userId, delegationId: l.owner.delegation?.id, tool: 'proxmox-axi', requestId: l.id, ...ident, clientAddress: req.socket.remoteAddress ?? null, outcome: 'started', args: l.input.args.slice(0, 3), sensitive: { positions: [], flags: [] } })
            let downloaded = 0; const dlHash = createHash('sha256')
            let result = await access.execute({ userId: l.owner.userId, familyId: l.owner.familyId, credential: l.owner.credential, requestId: l.id, signal: l.controller.signal, delegated: !!l.owner.delegation }, prepared,
              overrides => runner.run('proxmox-axi', l.owner.userId, prepared.executable, prepared.args, prepared.environment, prepared.secrets, { ...prepared.limits, delegated: !!l.owner.delegation, publicContent: prepared.publicContent, outputBytesPerStream: 32768, credentialTrust: readCredentialTrust(db, l.owner.credential), timeoutMs: lifetime,
                bytePipe: { environment: 'PROXMOX_AXI_STREAM_FD', async connect(native, sig) {
                  l.native = native; const cancel = () => { native.destroy(); socket.destroy() }; sig.addEventListener('abort', cancel, { once: true }); const parts: Buffer[] = []; let count = 0
                  try {
                    if (sig.aborted) throw new ArtiumError('CANCELLED')
                    await wire.send({ type: 'control', value: { event: 'running' } })
                    for await (const chunk of native) {
                      prepared.beforeSpawn?.(); const b = Buffer.from(chunk); count += b.length
                      if (l.selection.duplex) outgoing.add(b)
                      else if (count > (l.selection.spice ? limits.spiceBytes : limits.bytes)) throw new ArtiumError('OUTPUT_LIMIT')
                      else { downloaded += b.length; dlHash.update(b) }
                      if (l.selection.spice) parts.push(b)
                      else for (let i = 0; i < b.length; i += 32768) await wire.send({ type: 'data', bytes: b.subarray(i, i + 32768) })
                    }
                    if (l.selection.spice && !l.selection.preview && count > 0) {
                      const b = Buffer.concat(parts), lines = new TextDecoder('utf-8', { fatal: true }).decode(b).split(/\r?\n/)
                      if (!lines.some(x => x.trim() === '[virt-viewer]') || lines.some(x => x.trim() && !/^\s*(?:\[[^\]]+\]|[#;].*|[A-Za-z0-9_-]+\s*=.*)$/.test(x))) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID')
                      const vals = lines.flatMap(x => { const m = /^\s*[A-Za-z0-9_-]+\s*=(.*)$/.exec(x); return m?.[1] ? [m[1]] : [] })
                      prepared.secrets.push(...vals, ...vals.map(v => v.replace(/\\([sntr\\])/g, (_m, k: string) => ({ s: ' ', n: '\n', t: '\t', r: '\r', '\\': '\\' })[k as 's' | 'n' | 't' | 'r' | '\\'])))
                      spice = b
                    }
                    await wire.send({ type: 'eof' })
                  } finally { for (const p of parts) p.fill(0); sig.removeEventListener('abort', cancel) }
                } }, ...overrides }, {}, prepared.files, () => { prepared.beforeSpawn?.(); dispatched = true }), publish)
            authorize(l); if (result.truncated.stdout || result.truncated.stderr) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID')
            result = hostedStatus('proxmox-axi', prepared.invocation, result)
            if (result.exitCode === 0 && !l.selection.preview) {
              const t = ((result.stdout.trimStart().startsWith('{') ? JSON.parse(result.stdout) : decode(result.stdout)) as { transfer?: Record<string, unknown> }).transfer
              if (t?.status !== 'complete') throw new ArtiumError('UPSTREAM_RESPONSE_INVALID')
              if (l.selection.upload) { if (t.bytes !== l.input.source!.bytes || t.sha256 !== l.input.source!.sha256) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID') }
              else if (!l.selection.duplex && (t.bytes !== downloaded || t.sha256 !== dlHash.digest('hex'))) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID')
              if (l.selection.duplex) { const s = incoming.finish(), r = outgoing.finish(); if (t.sent !== s.bytes || t.sentSha256 !== s.sha256 || t.framesSent !== s.frames || t.received !== r.bytes || t.receivedSha256 !== r.sha256 || t.framesReceived !== r.frames) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID') }
              if (l.selection.spice) { if (!spice || t.bytes !== spice.length || t.sha256 !== createHash('sha256').update(spice).digest('hex')) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID'); publish(spice) }
            }
            await setupSending; authorize(l); l.resultSent = true
            await wire.send({ type: 'control', value: { event: 'result', stdout: result.stdout, stderr: result.stderr, exitCode: result.exitCode } })
            await l.delivered; authorize(l); if (!l.accepted) throw new ArtiumError('CANCELLED')
            l.succeeded = result.exitCode === 0; if (credIssue && l.succeeded && !l.selection.preview) recCred('success')
            const fc = toolFailureCode(result.stdout, result.stderr), unc = ['WRITE_UNCERTAIN', 'DELIVERY_UNCERTAIN', 'OUTCOME_UNKNOWN'].includes(fc ?? '')
            audit.record({ event: 'run-terminal', userId: l.owner.userId, delegationId: l.owner.delegation?.id, tool: 'proxmox-axi', requestId: l.id, ...ident, clientAddress: req.socket.remoteAddress ?? null, action: l.selection.write && !l.selection.preview ? (result.exitCode === 0 ? 'write' : 'unknown') : 'read', outcome: unc ? 'UNKNOWN_OUTCOME' : 'completed', errorCode: fc ?? null, exitCode: result.exitCode, durationMs: Date.now() - started, outputBytes: result.outputBytes })
          } catch (e) {
            const unc = l.selection.write && !l.selection.preview && (e instanceof RunnerError ? e.processStarted : dispatched), code = unc ? 'UNKNOWN_OUTCOME' : e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR'
            audit.record({ event: 'run-terminal', userId: l.owner.userId, delegationId: l.owner.delegation?.id, tool: 'proxmox-axi', requestId: l.id, ...ident, clientAddress: req.socket.remoteAddress ?? null, action: unc ? 'unknown' : 'read', outcome: code, exitCode: null, durationMs: Date.now() - started, outputBytes: { stdout: 0, stderr: 0 } })
            if (!socket.destroyed) await wire.send({ type: 'control', value: { event: 'failed', code } }).catch(() => {})
          } finally { spice?.fill(0); await cleanup(l) }
        })()
        void l.job.catch(() => {})
      }
      const wire = new ProxmoxStreamWire(socket, true, pkt => {
        l.receiving = (async () => {
          authorize(l); l.validateNative?.()
          if (pkt.type === 'control') { if (pkt.value.event !== 'delivered' || !l.resultSent || l.accepted) throw new ArtiumError('INVALID_INPUT'); l.accepted = true; l.acknowledge(); return }
          if (l.input.source && !l.ended) {
            if (pkt.type === 'data') { l.received += pkt.bytes.length; if (l.received > l.input.source.bytes) throw new ArtiumError('INVALID_INPUT'); l.hash.update(pkt.bytes); await l.file!.writeFile(pkt.bytes) }
            else { if (l.received !== l.input.source.bytes || l.hash.digest('hex') !== l.input.source.sha256) throw new ArtiumError('INVALID_INPUT'); await l.file!.sync(); await l.file!.close(); l.file = undefined; l.ended = true; launch() }
            return
          }
          if (!l.selection.duplex || l.selection.preview || !l.native || l.ended) throw new ArtiumError('INVALID_INPUT')
          if (pkt.type === 'eof') { incoming.finish(); l.ended = true; l.native.end() }
          else { incoming.add(pkt.bytes); await new Promise<void>((res, rej) => l.native!.write(pkt.bytes, e => e ? rej(e) : res())) }
        })()
        return l.receiving
      }, head)
      socket.once('close', () => { void stop(l).catch(() => {}) }); if (!l.input.source) launch()
    },
  })
  mgr.attach(app, async () => { await Promise.all([...mgr.values()].map(async l => { try { authorize(l) } catch { await stop(l) } })) }, async () => { await Promise.all([...mgr.values()].map(stop)) })
}
