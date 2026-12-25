import type { ChildProcess } from 'node:child_process'
import { spawnTool } from './tool-process.js'
import { createHash, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { constants, mkdirSync } from 'node:fs'
import { copyFile, mkdir, open, readdir, rm } from 'node:fs/promises'
import { createConnection, type Socket } from 'node:net'
import { dirname, join } from 'node:path'
import { Readable, type Duplex } from 'node:stream'
import { finished } from 'node:stream/promises'
import type Database from 'better-sqlite3'
import { withAppliedSettings } from './policy/tool-settings.js'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { z } from 'zod'
import { ArtiumError } from '../shared/errors.js'
import { KubernetesTunnelWire, type TunnelFrame } from '../shared/kubernetes-tunnel.js'
import { kubernetesFile, kubernetesSessionStart, kubernetesWorkspaceManifest as manifestSchema, kubernetesWorkspacePath } from '../shared/kubernetes.js'
import type { Adapter } from './adapters/types.js'
import type { Audit } from './audit/audit.js'
import { checkDelegation, classifyDelegatedCommand, credentialIssuingCommand, delegatedInstanceIds } from './auth/delegations.js'
import { runnerLimits, runtimePath } from './config.js'
import type { IdentityResolver } from './policy/identity-resolver.js'
import { authorizeKubernetesOwner, kubernetesBinding, kubernetesOwner, type KubernetesOwner } from './policy/kubernetes.js'
import type { Runner } from './runner/runner.js'
import { SecretScanner } from './runner/scan.js'
import { SessionLeaseManager, prepareXdgEnv, registerDenialHook, registerUpgradeRoute, singleEnabledCandidate } from './session-leases.js'
import { initScratchDir, parseInput, stmt, type PluginApp } from './shell.js'
import type { CredentialReference } from './store/credential-store.js'
import { readCredentialTrust } from './store/trusted-certificates.js'

export { kubernetesWorkspacePath as workspacePath }
const showQuery = z.strictObject({ wait: z.enum(['true', 'false', 'ready']).default('false'), operation: z.enum(['show', 'artifact', 'tunnel']).default('show') })
const confirmBody = z.strictObject({ digest: z.string().regex(/^[a-f0-9]{64}$/) })
const outputQuery = z.strictObject({ after: z.coerce.number().int().min(0).default(0), wait: z.enum(['true', 'false']).default('false') })
const wsShowQ = z.strictObject({ operation: z.enum(['create', 'download', 'show']).default('show') }), wsDelQ = z.strictObject({ operation: z.enum(['create', 'delete']).default('delete') })
const pfPreview = z.object({ execution: z.object({ argv: z.array(z.string()) }) })
const messageSchema = z.discriminatedUnion('event', [
  z.strictObject({ event: z.literal('prepared'), preview: z.record(z.string(), z.unknown()) }),
  z.strictObject({ event: z.literal('running') }),
  z.strictObject({ event: z.literal('ports'), ports: z.array(z.strictObject({ remote: z.number().int().min(1).max(65535), local: z.number().int().min(1).max(65535) })).min(1).max(8) }),
  z.strictObject({ event: z.literal('output'), channel: z.enum(['stdout', 'stderr']), base64: z.string().max(2 * 1024 * 1024) }),
  z.strictObject({ event: z.literal('result'), value: z.unknown() }),
  z.strictObject({ event: z.literal('artifacts'), files: z.array(kubernetesFile).max(100).refine(fs => fs.reduce((s, f) => s + f.bytes, 0) <= 250 * 1024 * 1024) }),
  z.strictObject({ event: z.literal('exit'), exitCode: z.number().int(), stdoutEOF: z.boolean(), stderrEOF: z.boolean() }),
  z.strictObject({ event: z.literal('failed'), code: z.string().regex(/^[A-Z_]{1,64}$/), message: z.string().max(8192) }),
])
type Input = z.infer<typeof kubernetesSessionStart>
type FileEntry = z.infer<typeof manifestSchema>['files'][number] & { state: 'empty' | 'uploading' | 'ready' }
interface Chunk { channel: 'stdout' | 'stderr'; sequence: number; offset: number; length: number; base64: string }
interface Workspace { id: string; owner: KubernetesOwner; credential: CredentialReference; binding: string; directory: string; instance?: string; expiresAt: number; files: Map<string, FileEntry>; controller: AbortController; active: Set<Promise<unknown>>; timer?: NodeJS.Timeout; closing?: Promise<void> }
interface Session {
  id: string; owner: KubernetesOwner; kind: Input['kind']; binding: string; directory: string; credentialId: string; instance?: string
  state: 'starting' | 'prepared' | 'running' | 'exited' | 'failed' | 'cancelled' | 'expired'
  expiresAt: number; startedAt: number; controller: AbortController; child?: ChildProcess; job: Promise<void>; timer?: NodeJS.Timeout
  changed: EventEmitter; active: Set<Promise<unknown>>; ready: Promise<void>; acknowledge: () => void
  preview?: Record<string, unknown>; digest?: string; confirmed: boolean; exitCode?: number; code?: string
  artifacts?: z.infer<typeof kubernetesFile>[]; result?: unknown; chunks: Chunk[]; sequence: number
  offsets: { stdout: number; stderr: number }; retained: number; limit: number; truncated: boolean
  approvedPorts: number[]; ports: Map<number, number>; tunnels: Set<Promise<void>>
  usedConnections: Set<string>; activeConnections: Set<string>; portsReady: Promise<void>; portsAcknowledge: () => void
}

export async function kubernetesByteLease<T>(owner: { active: Set<Promise<unknown>> }, op: () => Promise<T>): Promise<T> {
  const p = op(); owner.active.add(p); try { return await p } finally { owner.active.delete(p) }
}
export function sendKubernetesBytes(reply: FastifyReply, owner: { controller: AbortController; active: Set<Promise<unknown>> }, bytes: Buffer, sha256: string) {
  if (owner.controller.signal.aborted) throw new ArtiumError('CANCELLED')
  const cancel = () => { reply.raw.destroy() }, pending = finished(reply.raw).catch(() => {})
  owner.active.add(pending); owner.controller.signal.addEventListener('abort', cancel, { once: true })
  void pending.then(() => { owner.active.delete(pending); owner.controller.signal.removeEventListener('abort', cancel) })
  return reply.headers({ 'cache-control': 'no-store, no-transform', 'content-type': 'application/octet-stream', 'content-length': bytes.length,
    'x-artium-content-sha256': sha256, 'x-artium-archive-sha256': sha256, 'content-disposition': 'attachment; filename="artifact.bin"', 'x-content-type-options': 'nosniff' }).send(bytes)
}

function attachKubernetesTunnel(socket: Duplex, head: Buffer, session: string,
  ports: ReadonlyMap<number, number>, used: Set<string>, active: Set<string>, signal: AbortSignal, authorize: () => void): Promise<void> {
  const conns = new Map<string, { socket: Socket; port: number; ended: boolean }>(), draining = new Set<Promise<void>>()
  const close = () => { for (const c of conns.values()) c.socket.destroy(); socket.destroy() }
  signal.addEventListener('abort', close, { once: true })
  const monitor = setInterval(() => { try { authorize() } catch { close() } }, 1000).unref()
  const closed = new Promise<void>(res => socket.once('close', () => { clearInterval(monitor); signal.removeEventListener('abort', close); close(); void Promise.all([...draining]).then(() => res()) }))
  const wire = new KubernetesTunnelWire(socket, true, async frame => {
    if (socket.destroyed) throw new Error('Tunnel closed')
    authorize(); if (frame.session !== session) throw new Error('Wrong session')
    const respond = (type: TunnelFrame['type'], message?: string) => wire.send({ session, connection: frame.connection, port: frame.port, type, ...(message ? { message } : {}) })
    if (frame.type === 'open') {
      const local = ports.get(frame.port)
      if (!local || used.has(frame.connection) || used.size >= 4096 || active.size >= 16) { await respond('error', 'The connection or port is outside the session limits.'); return }
      used.add(frame.connection); active.add(frame.connection)
      const upstream = createConnection({ host: '127.0.0.1', port: local, allowHalfOpen: true })
      const d = new Promise<void>(r => upstream.once('close', () => r())); draining.add(d); void d.then(() => draining.delete(d))
      const conn = { socket: upstream, port: frame.port, ended: false }; conns.set(frame.connection, conn)
      let sending = Promise.resolve()
      upstream.on('error', () => { void respond('error', 'The forwarded connection failed.').catch(close); upstream.destroy() })
      upstream.once('close', () => { conns.delete(frame.connection); active.delete(frame.connection); void sending.then(() => respond('close')).catch(close) })
      upstream.once('end', () => { void sending.then(() => respond('half-close')).then(() => { if (conn.ended) upstream.destroy() }).catch(close) })
      upstream.on('data', (bytes: Buffer) => {
        upstream.pause()
        sending = sending.then(async () => { authorize(); for (let i = 0; i < bytes.length; i += 32768) await wire.send({ session, connection: frame.connection, port: frame.port, type: 'data', dataBase64: bytes.subarray(i, i + 32768).toString('base64') }); upstream.resume() })
        void sending.catch(close)
      })
      await new Promise<void>((res, rej) => { upstream.once('connect', res); upstream.once('error', rej) })
      authorize(); await respond('open'); return
    }
    const conn = conns.get(frame.connection)
    if (!conn || conn.port !== frame.port) { await respond('error', 'The connection is unavailable.'); return }
    if (frame.type === 'data') { if (conn.ended) throw new Error('Input already ended'); await new Promise<void>((res, rej) => conn.socket.write(Buffer.from(frame.dataBase64!, 'base64'), e => e ? rej(e) : res())) }
    else if (frame.type === 'half-close') { conn.ended = true; conn.socket.end(); if (conn.socket.readableEnded) conn.socket.destroy() }
    else conn.socket.destroy()
  }, head)
  if (signal.aborted) close(); return closed
}

export function registerKubernetesWorkspaces(app: PluginApp, db: Database.Database, resolver: IdentityResolver, adapter: Adapter<unknown>, audit: Audit) {
  adapter = withAppliedSettings(db, adapter)
  const mgr = new SessionLeaseManager<Workspace>(), admitted = new WeakMap<FastifyRequest, { credentialId: string; instance?: string }>()
  const root = initScratchDir(app, join(dirname(db.name), 'tool-logs', 'kubernetes-axi', 'workspaces'), 'workspace-'), prefix = '/v1/tools/kubernetes-axi/workspaces'
  const ownerFor = (req: FastifyRequest, cmd?: string) => { const o = kubernetesOwner(db, req); if (cmd) authorizeKubernetesOwner(db, o, adapter, cmd); return o }
  const record = (req: FastifyRequest, owner: KubernetesOwner, id: string, action: 'create' | 'show' | 'upload' | 'download' | 'retrieve' | 'delete') => audit.record({ event: 'admin-change', userId: owner.user, delegationId: owner.delegation?.id, tool: 'kubernetes-axi', requestId: req.id, ...admitted.get(req), clientAddress: req.ip, outcome: 'success', action: `kubernetes-workspace-${action}`, targetId: id })
  const access = (w: Workspace) => { if (w.controller.signal.aborted || w.expiresAt <= Date.now()) throw new ArtiumError('TOKEN_EXPIRED'); if (kubernetesBinding(db, w.owner, w.credential.id).hash !== w.binding) throw new ArtiumError('REVISION_CONFLICT') }
  const discard = (w: Workspace) => w.closing ??= (async () => { mgr.delete(w.id); w.controller.abort(); await Promise.allSettled([...w.active]); await rm(w.directory, { recursive: true, force: true }) })()
  async function selected(req: FastifyRequest, id: string, cmd: string) {
    const owner = ownerFor(req, cmd), w = mgr.get(id)
    if (!w || w.owner.user !== owner.user || w.owner.family !== owner.family) throw new ArtiumError('NOT_FOUND')
    admitted.set(req, { credentialId: w.credential.id, instance: w.instance })
    try { access(w) } catch (e) { await discard(w); throw e }
    if (!w.instance) throw new ArtiumError('REVISION_CONFLICT')
    const cred = await resolver.resolve(owner.user, 'kubernetes-axi', w.instance, owner.delegation)
    authorizeKubernetesOwner(db, owner, adapter, cmd, cred.id)
    if (cred.id !== w.credential.id || cred.revision !== w.credential.revision) { await discard(w); throw new ArtiumError('REVISION_CONFLICT') }
    return w
  }
  const view = (w: Workspace) => ({ id: w.id, owner: w.owner.user, expiresAt: w.expiresAt, files: [...w.files.values()].map(f => ({ ...f })), ready: [...w.files.values()].every(f => f.state === 'ready') })
  app.post(prefix, async (req, reply) => {
    const owner = ownerFor(req, 'workspace create'), { files, lifetimeSeconds, instance: reqInst } = parseInput(manifestSchema, req.body), paths = new Set(files.map(f => f.path))
    if (paths.size !== files.length || files.reduce((s, f) => s + f.bytes, 0) > 250 * 1024 * 1024 || files.some(f => f.path.split('/').slice(0, -1).some((_, i, p) => paths.has(p.slice(0, i + 1).join('/'))))) throw new ArtiumError('INVALID_INPUT')
    const credential = await resolver.resolve(owner.user, 'kubernetes-axi', reqInst, owner.delegation, 'workspace create')
    authorizeKubernetesOwner(db, owner, adapter, 'workspace create', credential.id)
    const instance = (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(credential.id) as { name: string } | undefined)?.name
    admitted.set(req, { credentialId: credential.id, instance })
    if (new SecretScanner((await adapter.prepare(['version'], credential)).secrets).scan('stdout', Buffer.from(JSON.stringify(files)))) throw new ArtiumError('SECRET_IN_OUTPUT')
    const id = randomUUID(), directory = join(await root, 'workspace-' + id), owned = [...mgr.values()].filter(e => e.owner.user === owner.user)
    if (mgr.size >= runnerLimits.globalCalls || owned.length >= runnerLimits.userCalls || (owner.delegation && owned.filter(e => e.owner.delegation).length >= 2)) throw new ArtiumError('TOO_MANY_CALLS')
    const binding = kubernetesBinding(db, owner, credential.id)
    if (binding.credential.id !== credential.id || binding.credential.revision !== credential.revision) throw new ArtiumError('REVISION_CONFLICT')
    mkdirSync(directory, { mode: 0o700 })
    const w: Workspace = { id, owner, credential, instance, binding: binding.hash, directory, expiresAt: Date.now() + lifetimeSeconds * 1000, files: new Map(files.map(f => [f.path, { ...f, state: 'empty' }])), controller: new AbortController(), active: new Set() }
    mgr.set(w, lifetimeSeconds * 1000, x => { void discard(x) })
    try { access(w) } catch (e) { await discard(w); throw e }
    record(req, owner, id, 'create'); return reply.header('cache-control', 'no-store').send(view(w))
  })
  app.get<{ Params: { id: string } }>(`${prefix}/:id`, async (req, reply) => { const { operation } = parseInput(wsShowQ, req.query), w = await selected(req, req.params.id, `workspace ${operation}`); record(req, w.owner, w.id, operation); return reply.header('cache-control', 'no-store').send(view(w)) })
  app.delete<{ Params: { id: string } }>(`${prefix}/:id`, async (req, reply) => { const { operation } = parseInput(wsDelQ, req.query), w = await selected(req, req.params.id, `workspace ${operation}`); await discard(w); record(req, w.owner, w.id, 'delete'); return reply.code(204).send() })
  app.register(async routes => {
    routes.addContentTypeParser('application/octet-stream', (_req, payload, done) => done(null, payload))
    routes.put<{ Params: { id: string; '*': string } }>(`${prefix}/:id/files/*`, async (req, reply) => {
      const w = await selected(req, req.params.id, 'workspace create'), file = w.files.get(req.params['*'])
      if (!file || file.state !== 'empty' || !(req.body instanceof Readable)) throw new ArtiumError('INVALID_INPUT')
      file.state = 'uploading'; const input = req.body; input.on('error', () => {})
      const cancel = () => input.destroy(new ArtiumError('CANCELLED')); w.controller.signal.addEventListener('abort', cancel, { once: true })
      const upload = (async () => {
        const p = join(w.directory, file.path); await mkdir(dirname(p), { recursive: true, mode: 0o700 })
        const out = await open(p, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600)
        try {
          const hash = createHash('sha256'); let bytes = 0
          for await (const chunk of input) { ownerFor(req); access(w); bytes += chunk.length; if (bytes > file.bytes) throw new ArtiumError('INVALID_INPUT'); hash.update(chunk); await out.writeFile(chunk) }
          if (bytes !== file.bytes || hash.digest('hex') !== file.sha256) throw new ArtiumError('INVALID_INPUT')
          access(w); file.state = 'ready'
        } finally { await out.close() }
      })()
      w.active.add(upload)
      try { await upload; record(req, w.owner, w.id, 'upload'); return reply.header('cache-control', 'no-store').send({ ...file }) }
      catch (e) { w.active.delete(upload); await discard(w); throw e }
      finally { w.active.delete(upload); w.controller.signal.removeEventListener('abort', cancel) }
    })
  })
  app.get<{ Params: { id: string; '*': string } }>(`${prefix}/:id/files/*`, async (req, reply) => {
    const w = await selected(req, req.params.id, 'workspace download')
    const { bytes, sha256 } = await kubernetesByteLease(w, async () => {
      const file = w.files.get(req.params['*'])
      if (!file || file.state !== 'ready' || req.headers.range) throw new ArtiumError('INVALID_INPUT')
      const scanner = new SecretScanner((await adapter.prepare(['version'], w.credential)).secrets)
      const src = await open(join(w.directory, file.path), constants.O_RDONLY | constants.O_NOFOLLOW)
      try {
        const info = await src.stat(); if (!info.isFile() || info.size !== file.bytes) throw new ArtiumError('INVALID_INPUT')
        const buf = await src.readFile(); ownerFor(req); access(w)
        if (createHash('sha256').update(buf).digest('hex') !== file.sha256) throw new ArtiumError('INVALID_INPUT')
        if (scanner.scan('stdout', buf)) throw new ArtiumError('SECRET_IN_OUTPUT')
        record(req, w.owner, w.id, 'retrieve'); return { bytes: buf, sha256: file.sha256 }
      } finally { await src.close() }
    })
    ownerFor(req); access(w); return sendKubernetesBytes(reply, w, bytes, sha256)
  })
  mgr.attach(app, async () => { for (const w of mgr.values()) try { access(w) } catch { await discard(w) } },
    async () => { await Promise.all([...mgr.values()].map(discard)); await rm(await root, { recursive: true, force: true }) })
  return {
    auditIdentity(req: FastifyRequest, userId: string | null, familyId: string | undefined) {
      const id = req.url.startsWith(prefix + '/') ? (req.params as { id?: string } | undefined)?.id : undefined, w = id ? mgr.get(id) : undefined
      return admitted.get(req) ?? (w && w.owner.user === userId && w.owner.family === familyId ? { credentialId: w.credential.id, instance: w.instance } : undefined)
    },
    async materializeFile(req: FastifyRequest, id: string, path: string, dest: string, cmd: string) {
      const w = await selected(req, id, cmd), f = w.files.get(path)
      if (!f || f.state !== 'ready') throw new ArtiumError('INVALID_INPUT')
      await copyFile(join(w.directory, f.path), dest, constants.COPYFILE_EXCL); access(w)
    },
    async materialize(req: FastifyRequest, id: string, dir: string, cmd: string) {
      const w = await selected(req, id, cmd)
      if (![...w.files.values()].every(f => f.state === 'ready')) throw new ArtiumError('INVALID_INPUT')
      for (const f of w.files.values()) { access(w); const t = join(dir, f.path); await mkdir(dirname(t), { recursive: true, mode: 0o700 }); await copyFile(join(w.directory, f.path), t, constants.COPYFILE_EXCL) }
      access(w)
    },
  }
}

export function registerKubernetesSessions(app: PluginApp, db: Database.Database, resolver: IdentityResolver,
  adapter: Adapter<unknown>, runner: Runner, audit: Audit, workspaces: ReturnType<typeof registerKubernetesWorkspaces>, trustedProxies: readonly string[] = []) {
  adapter = withAppliedSettings(db, adapter)
  const mgr = new SessionLeaseManager<Session>(), admitted = new WeakMap<FastifyRequest, { credentialId: string; instance?: string }>()
  const root = join(dirname(db.name), 'tool-logs', 'kubernetes-axi', 'byte-sessions'), prefix = '/v1/tools/kubernetes-axi/sessions', initialized = initScratchDir(app, root, 'session-')
  const isActive = (s: Session) => ['starting', 'prepared', 'running'].includes(s.state)
  const access = (s: Session) => { if (s.expiresAt <= Date.now()) throw new ArtiumError('TOKEN_EXPIRED'); if (kubernetesBinding(db, s.owner, s.credentialId, s.kind).hash !== s.binding) throw new ArtiumError('REVISION_CONFLICT') }
  const record = (req: FastifyRequest, s: Session, action: 'show' | 'confirm' | 'output' | 'artifact' | 'tunnel' | 'cancel') => audit.record({ event: 'admin-change', userId: s.owner.user, delegationId: s.owner.delegation?.id, tool: 'kubernetes-axi', requestId: req.id, clientAddress: req.ip, outcome: 'success', action: `kubernetes-session-${action}`, targetId: s.id })
  async function stop(s: Session, state: 'cancelled' | 'expired' | 'failed') {
    if (isActive(s)) s.state = state
    s.controller.abort(); s.acknowledge(); s.portsAcknowledge(); s.changed.emit('change')
    await s.job; await Promise.allSettled([...s.active])
    s.chunks = []; s.retained = 0; s.preview = undefined; s.result = undefined; s.artifacts = undefined
    await rm(s.directory, { recursive: true, force: true })
  }
  async function selected(req: Pick<FastifyRequest, 'headers'>, id: string, cmd: string) {
    const owner = kubernetesOwner(db, req); authorizeKubernetesOwner(db, owner, adapter, cmd); const s = mgr.get(id)
    if (!s || s.owner.user !== owner.user || s.owner.family !== owner.family) throw new ArtiumError('NOT_FOUND')
    authorizeKubernetesOwner(db, owner, adapter, cmd, s.credentialId)
    try { access(s) } catch (e) { await stop(s, 'cancelled'); throw e }
    return s
  }
  const view = (s: Session) => ({ id: s.id, instance: s.instance, operation: s.kind, state: s.state, expiresAt: s.expiresAt, nextSequence: s.sequence, exitCode: s.exitCode ?? null,
    stdoutEOF: !isActive(s), stderrEOF: !isActive(s), outputBytes: s.offsets, truncated: s.truncated, limits: { outputBytes: s.limit },
    ...(s.kind === 'port-forward' ? { remotePorts: s.approvedPorts, tunnelReady: s.state === 'running' && s.approvedPorts.length > 0 && s.ports.size === s.approvedPorts.length } : {}),
    ...(s.preview ? { preview: s.preview } : {}), ...(s.code ? { code: s.code } : {}), ...(s.result ? { result: s.result } : {}), ...(s.artifacts ? { artifacts: s.artifacts } : {}) })

  async function execute(s: Session, input: Input, req: FastifyRequest) {
    try {
      await runner.runManaged(s.owner.user, s.controller.signal, async signal => {
        access(s); const binding = kubernetesBinding(db, s.owner, s.credentialId, s.kind)
        if (!s.instance) throw new ArtiumError('REVISION_CONFLICT')
        const cred = await resolver.resolve(s.owner.user, 'kubernetes-axi', s.instance, s.owner.delegation)
        if (cred.id !== binding.credential.id || cred.revision !== binding.credential.revision) throw new ArtiumError('REVISION_CONFLICT')
        const prepared = await adapter.prepare(['version'], cred)
        if (prepared.limits.systemCaBundle?.transport !== 'kubectl') throw new ArtiumError('CREDENTIAL_INVALID')
        if (prepared.limits.systemCaBundle.serverName) s.code = 'MANAGED_SERVER_NAME_UNSUPPORTED'
        const trustPem = runner.caBundleFor(prepared.limits.systemCaBundle, readCredentialTrust(db, cred))
        let scanner: SecretScanner | undefined = new SecretScanner(prepared.secrets), metaScanner: SecretScanner | undefined = new SecretScanner(prepared.secrets)
        if (metaScanner.scan('stdout', Buffer.from(JSON.stringify(input)))) throw new ArtiumError('INVALID_INPUT')
        const dirs = await prepareXdgEnv(s.directory, prepared.files, false, (name, content) => {
          if (name !== 'kubernetes-axi/config.json') return content
          const p = JSON.parse(Buffer.from(content).toString('utf8')); p.profiles.artium.certificateAuthority += '\n' + trustPem; return JSON.stringify(p)
        })
        if (input.inputArtifact) await workspaces.materializeFile(req, input.inputArtifact.workspace, input.inputArtifact.path, join(s.directory, 'stdin.bin'), `session start ${input.kind}`)
        let argv = input.argv
        if (input.workspace) {
          const dest = join(s.directory, 'workspace'); await workspaces.materialize(req, input.workspace, dest, `session start ${input.kind}`)
          const mat = (v: string) => v.split(',').map(x => x.startsWith('workspace:') ? join(dest, kubernetesWorkspacePath.parse(x.slice(10))) : x).join(',')
          const sep = argv.indexOf('--', argv[0] === 'prepare' ? 2 : 0)
          argv = argv.map((arg, idx) => {
            if (sep >= 0 && idx > sep) return arg
            const flag = /^(--(?:filename|kustomize|patch-file)=|-[fk]=?)(.+)$/.exec(arg)
            return flag ? flag[1] + mat(flag[2]) : (input.kind === 'cp' || ['-f', '--filename', '-k', '--kustomize', '--patch-file'].includes(argv[idx - 1]) ? mat(arg) : arg)
          })
        }
        access(s); if (signal.aborted) throw new ArtiumError('CANCELLED')
        const child = spawnTool('kubernetes-axi', process.execPath, [join(dirname(adapter.executable), '../dist/hosted-session.js')], {
          detached: true, cwd: dirs.HOME, stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
          env: { ...prepared.environment, ...dirs, TMPDIR: s.directory, PATH: runtimePath, NODE_OPTIONS: '--max-old-space-size=256',
            KUBERNETES_AXI_READ_ONLY: String(['logs', 'watch'].includes(s.kind)), KUBERNETES_AXI_COLLECTION_DELETE: String(binding.settings.collectionDelete === true) },
        })
        s.child = child
        const killSig = (sig: NodeJS.Signals) => { if (child.pid) try { process.kill(-child.pid, sig) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ESRCH') throw e } }
        let force: NodeJS.Timeout | undefined
        const cancel = () => { if (isActive(s)) s.state = 'cancelled'; killSig('SIGTERM'); force ??= setTimeout(() => killSig('SIGKILL'), 500) }
        const failure = () => { s.state = 'failed'; s.code ??= 'SPAWN_FAILED'; cancel() }
        const unexpected = () => { s.code = 'INVALID_OUTPUT'; failure() }
        const receive = (raw: unknown) => {
          try {
            access(s); if (!isActive(s) || !scanner || !metaScanner) return
            if (Buffer.byteLength(JSON.stringify(raw)) > 2 * 1024 * 1024) throw new Error()
            const ev = messageSchema.parse(raw)
            if (ev.event === 'output') {
              const bytes = Buffer.from(ev.base64, 'base64')
              if (scanner.scan(ev.channel, bytes)) throw new Error()
              s.offsets[ev.channel] += bytes.length
              if (s.offsets.stdout + s.offsets.stderr > 64 * 1024 * 1024) throw new Error()
              s.chunks.push({ channel: ev.channel, sequence: s.sequence++, offset: s.offsets[ev.channel] - bytes.length, length: bytes.length, base64: ev.base64 }); s.retained += bytes.length
              while (s.retained > s.limit && s.chunks.length) {
                const first = s.chunks[0], excess = s.retained - s.limit
                if (excess < first.length) { first.base64 = Buffer.from(first.base64, 'base64').subarray(excess).toString('base64'); first.offset += excess; first.length -= excess; s.retained -= excess }
                else s.retained -= s.chunks.shift()!.length
                s.truncated = true
              }
            } else {
              if (metaScanner.scan('stdout', Buffer.from(JSON.stringify(ev)))) throw new Error()
              if (ev.event === 'prepared') {
                if (s.state !== 'starting' || typeof ev.preview.digest !== 'string' || !/^[a-f0-9]{64}$/.test(ev.preview.digest)) throw new Error()
                if (s.kind === 'port-forward') {
                  const { execution } = pfPreview.parse(ev.preview), end = execution.argv.indexOf('--namespace')
                  const ports = execution.argv.slice(2, end).map(v => { const m = /^0:([1-9][0-9]{0,4})$/.exec(v); if (!m || Number(m[1]) > 65535) throw new Error(); return Number(m[1]) })
                  if (execution.argv[0] !== 'port-forward' || end < 3 || !ports.length || ports.length > 8 || new Set(ports).size !== ports.length) throw new Error()
                  s.approvedPorts = ports
                }
                const disp = (v: unknown): unknown => typeof v === 'string' ? v.replaceAll(join(s.directory, 'workspace') + '/', 'workspace:').replaceAll(s.directory, '[private session]')
                  : Array.isArray(v) ? v.map(disp) : v !== null && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, i]) => [k, disp(i)])) : v
                s.preview = { ...disp(ev.preview) as Record<string, unknown>, help: [`artium-axi kubernetes-axi session confirm ${s.id} --digest ${ev.preview.digest}`] }
                s.digest = ev.preview.digest; s.state = 'prepared'; s.acknowledge()
              } else if (ev.event === 'running') { s.state = 'running'; s.acknowledge() }
              else if (ev.event === 'ports') {
                if (s.kind !== 'port-forward' || s.state !== 'running' || !s.confirmed || ev.ports.some(p => !s.approvedPorts.includes(p.remote)) || new Set(ev.ports.map(p => p.remote)).size !== ev.ports.length) throw new Error()
                s.ports = new Map(ev.ports.map(p => [p.remote, p.local])); if (s.ports.size === s.approvedPorts.length) s.portsAcknowledge()
              } else if (ev.event === 'result') s.result = ev.value
              else if (ev.event === 'artifacts') s.artifacts = ev.files
              else if (ev.event === 'exit') { s.exitCode = ev.exitCode; s.state = ev.exitCode === 0 ? 'exited' : 'failed' }
              else { s.code = ev.code; failure() }
            }
            s.changed.emit('change')
          } catch { s.code = 'OUTPUT_REFUSED'; s.chunks = []; s.retained = 0; failure() }
        }
        child.on('message', receive); child.once('error', failure); child.stdout!.on('data', unexpected); child.stderr!.on('data', unexpected)
        signal.addEventListener('abort', cancel, { once: true })
        try {
          await new Promise<void>(res => {
            child.once('close', () => { if (isActive(s)) { s.state = 'failed'; s.code = 'PROCESS_SIGNAL' }; res() })
            child.send({ action: 'start', args: argv, ...(input.inputArtifact ? { inputFile: 'stdin.bin' } : { stdinBase64: input.stdinBase64 ?? '' }), timeoutMs: s.expiresAt - Date.now() }, err => { if (err) failure() })
          })
        } finally {
          killSig('SIGKILL'); clearTimeout(force); signal.removeEventListener('abort', cancel)
          child.off('message', receive); child.off('error', failure); child.stdout!.off('data', unexpected); child.stderr!.off('data', unexpected)
          scanner = undefined; metaScanner = undefined; s.child = undefined
        }
      }, !!s.owner.delegation)
    } catch (e) { if (isActive(s)) { s.state = 'failed'; s.code ??= e instanceof ArtiumError ? e.code : 'SESSION_FAILED' } }
    finally {
      if (s.kind === 'port-forward') { s.controller.abort(); await Promise.allSettled([...s.tunnels]) }
      try {
        if (s.state !== 'exited') await rm(s.directory, { recursive: true, force: true })
        else for (const n of await readdir(s.directory)) if (n !== 'artifacts') await rm(join(s.directory, n), { recursive: true, force: true })
        audit.record({ event: 'run-terminal', userId: s.owner.user, delegationId: s.owner.delegation?.id, tool: 'kubernetes-axi', requestId: req.id, credentialId: s.credentialId, instance: s.instance, clientAddress: req.ip, outcome: s.state === 'exited' ? 'completed' : 'interrupted', exitCode: s.exitCode ?? null, durationMs: Date.now() - s.startedAt, outputBytes: s.offsets })
      } catch { s.state = 'failed'; s.code = 'AUDIT_UNAVAILABLE' }
      s.acknowledge(); s.portsAcknowledge(); s.changed.emit('change')
    }
  }

  const reconcile = async () => { for (const s of mgr.values()) try { access(s) } catch { await stop(s, 'cancelled'); mgr.delete(s.id) } }
  app.get(prefix, async (req, reply) => {
    const owner = kubernetesOwner(db, req); authorizeKubernetesOwner(db, owner, adapter, 'session list'); await reconcile()
    const instances = delegatedInstanceIds(owner.delegation, 'kubernetes-axi', 'session list')
    const owned = [...mgr.values()].filter(s => s.owner.user === owner.user && s.owner.family === owner.family && (!instances || instances.has(s.credentialId)))
    return reply.header('cache-control', 'no-store').send({ sessions: owned.map(s => ({ id: s.id, instance: s.instance, operation: s.kind, state: s.state, expiresAt: s.expiresAt })), count: owned.length })
  })
  app.post(prefix, async (req, reply) => {
    const owner = kubernetesOwner(db, req), input = parseInput(kubernetesSessionStart, req.body), cmd = `session start ${input.kind}`
    authorizeKubernetesOwner(db, owner, adapter, cmd)
    const checkCreate = (credId?: string) => { if (!owner.delegation || input.kind !== 'create') return; const op = classifyDelegatedCommand(adapter, input.argv); if (credentialIssuingCommand(adapter.name, op.command)) checkDelegation(owner.delegation.scopeJson, owner.delegation.readOnly, adapter, op.command, 'write', false, credId) }
    checkCreate()
    const cred = await resolver.resolve(owner.user, 'kubernetes-axi', input.instance, owner.delegation, cmd)
    authorizeKubernetesOwner(db, owner, adapter, cmd, cred.id); checkCreate(cred.id)
    const binding = kubernetesBinding(db, owner, cred.id, input.kind), policy = binding.settings.sessions ?? {}
    if (binding.credential.revision !== cred.revision) throw new ArtiumError('REVISION_CONFLICT')
    const instance = (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(binding.credential.id) as { name: string } | undefined)?.name
    admitted.set(req, { credentialId: binding.credential.id, instance })
    const writing = !['watch', 'logs'].includes(input.kind), opCmd = input.kind === 'watch' ? 'get' : input.kind
    if (writing ? input.argv[0] !== 'prepare' || input.argv[1] !== '--' || input.argv[2] !== opCmd : input.argv[0] !== opCmd) throw new ArtiumError('INVALID_INPUT')
    const lifetime = input.limits.lifetimeSeconds ?? Math.min(300, policy.lifetimeSeconds ?? 1800), limit = input.limits.outputBytes ?? policy.outputBytes ?? 1048576
    if (lifetime > (policy.lifetimeSeconds ?? 1800) || limit > (policy.outputBytes ?? 1048576)) throw new ArtiumError('INVALID_INPUT')
    await initialized
    const owned = [...mgr.values()].filter(e => e.owner.user === owner.user)
    if (mgr.size >= runnerLimits.globalCalls || owned.length >= runnerLimits.userCalls || (owner.delegation && owned.filter(e => e.owner.delegation).length >= 2)) throw new ArtiumError('TOO_MANY_CALLS')
    let ack!: () => void, pAck!: () => void
    const s: Session = { id: randomUUID(), owner, kind: input.kind, binding: binding.hash, credentialId: binding.credential.id, instance, directory: join(root, 'session-' + randomUUID()), state: 'starting',
      expiresAt: Date.now() + lifetime * 1000, startedAt: Date.now(), controller: new AbortController(), job: Promise.resolve(), changed: new EventEmitter(), active: new Set(),
      ready: new Promise(r => { ack = r }), acknowledge: () => ack(), confirmed: false, chunks: [], sequence: 1, offsets: { stdout: 0, stderr: 0 }, retained: 0, limit, truncated: false,
      approvedPorts: [], ports: new Map(), tunnels: new Set(), usedConnections: new Set(), activeConnections: new Set(), portsReady: new Promise(r => { pAck = r }), portsAcknowledge: () => pAck() }
    mgr.set(s)
    try {
      await mkdir(s.directory, { mode: 0o700 }); access(s)
      audit.record({ event: 'run-start', userId: owner.user, delegationId: owner.delegation?.id, tool: 'kubernetes-axi', requestId: req.id, credentialId: s.credentialId, instance: s.instance, clientAddress: req.ip, outcome: 'started', args: [input.kind], sensitive: { flags: [], positions: [] } })
      s.job = execute(s, input, req); mgr.set(s, lifetime * 1000, x => { void stop(x, 'expired').then(() => mgr.delete(x.id)) })
      await s.ready; if (!isActive(s)) await s.job; access(s); return reply.header('cache-control', 'no-store').send(view(s))
    } catch (e) { await stop(s, 'failed'); mgr.delete(s.id); throw e }
  })
  app.get<{ Params: { id: string } }>(`${prefix}/:id`, async (req, reply) => {
    const q = parseInput(showQuery, req.query), cmd = q.operation === 'tunnel' ? 'tunnel' : `session ${q.operation}`, s = await selected(req, req.params.id, cmd)
    if (q.wait === 'ready') { if (s.kind !== 'port-forward' || !s.confirmed) throw new ArtiumError('INVALID_INPUT'); await s.portsReady }
    if (q.wait === 'true' || !isActive(s)) await s.job
    await selected(req, s.id, cmd); record(req, s, q.operation); return reply.header('cache-control', 'no-store').send(view(s))
  })
  app.post<{ Params: { id: string } }>(`${prefix}/:id/confirm`, async (req, reply) => {
    const s = await selected(req, req.params.id, 'session confirm'), body = parseInput(confirmBody, req.body)
    if (body.digest !== s.digest) throw new ArtiumError('INVALID_INPUT')
    record(req, s, 'confirm')
    if (!s.confirmed) { if (s.state !== 'prepared' || !s.child?.connected) throw new ArtiumError('INVALID_INPUT'); s.confirmed = true; s.child.send({ action: 'confirm', digest: body.digest }, err => { if (err) void stop(s, 'failed') }) }
    return reply.header('cache-control', 'no-store').send(view(s))
  })
  app.get<{ Params: { id: string } }>(`${prefix}/:id/output`, async (req, reply) => {
    const s = await selected(req, req.params.id, 'session output'), q = parseInput(outputQuery, req.query)
    if (q.wait === 'true' && isActive(s) && !s.chunks.some(c => c.sequence > q.after)) {
      await new Promise<void>(res => { const finish = () => { clearTimeout(t); s.changed.off('change', onChg); res() }, onChg = () => { if (!isActive(s) || s.chunks.some(c => c.sequence > q.after)) finish() }, t = setTimeout(finish, 20000); s.changed.on('change', onChg) })
    }
    if (!isActive(s)) await s.job
    await selected(req, s.id, 'session output'); record(req, s, 'output'); return reply.header('cache-control', 'no-store').send({ ...view(s), chunks: s.chunks.filter(c => c.sequence > q.after) })
  })
  app.delete<{ Params: { id: string } }>(`${prefix}/:id`, async (req, reply) => { const s = await selected(req, req.params.id, 'session cancel'); await stop(s, 'cancelled'); record(req, s, 'cancel'); mgr.delete(s.id); return reply.code(204).send() })
  app.get<{ Params: { id: string; '*': string } }>(`${prefix}/:id/artifacts/*`, async (req, reply) => {
    const s = await selected(req, req.params.id, 'session artifact')
    const { bytes, sha256 } = await kubernetesByteLease(s, async () => {
      await s.job; access(s); const file = s.artifacts?.find(f => f.path === req.params['*'])
      if (s.state !== 'exited' || !file || req.headers.range) throw new ArtiumError('NOT_FOUND')
      if (!s.instance) throw new ArtiumError('REVISION_CONFLICT')
      const ref = await resolver.resolve(s.owner.user, 'kubernetes-axi', s.instance, s.owner.delegation)
      if (ref.id !== s.credentialId) throw new ArtiumError('REVISION_CONFLICT')
      const prepared = await adapter.prepare(['version'], ref), src = await open(join(s.directory, 'artifacts', file.path), constants.O_RDONLY | constants.O_NOFOLLOW)
      try {
        const info = await src.stat(); if (!info.isFile() || info.size !== file.bytes) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID')
        const buf = await src.readFile(); access(s)
        if (createHash('sha256').update(buf).digest('hex') !== file.sha256 || new SecretScanner(prepared.secrets).scan('stdout', buf)) throw new ArtiumError('SECRET_IN_OUTPUT')
        record(req, s, 'artifact'); return { bytes: buf, sha256: file.sha256 }
      } finally { await src.close() }
    })
    access(s); return sendKubernetesBytes(reply, s, bytes, sha256)
  })
  registerUpgradeRoute(app, db, audit, {
    prefix, suffix: 'tunnel', tool: 'kubernetes-axi', proxies: trustedProxies,
    identityFor: (id, u, f) => { const s = id ? mgr.get(id) : undefined; return s && s.owner.user === u && s.owner.family === f ? { credentialId: s.credentialId, instance: s.instance } : {} },
    async handle(req, socket, head, id, accept) {
      const s = await selected(req, id, 'tunnel')
      if (s.kind !== 'port-forward' || s.state !== 'running' || !s.approvedPorts.length || s.ports.size !== s.approvedPorts.length || s.tunnels.size >= 4) throw new ArtiumError('INVALID_INPUT')
      audit.record({ event: 'admin-change', userId: s.owner.user, delegationId: s.owner.delegation?.id, tool: 'kubernetes-axi', requestId: randomUUID(), clientAddress: req.socket.remoteAddress ?? null, outcome: 'success', action: 'kubernetes-session-tunnel', targetId: s.id })
      socket.write(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ${accept}\r\nX-Artium-Remote-Ports: ${s.approvedPorts.join(',')}\r\n\r\n`)
      const drained = attachKubernetesTunnel(socket, head, s.id, s.ports, s.usedConnections, s.activeConnections, s.controller.signal, () => { kubernetesOwner(db, req); access(s) })
      s.active.add(drained); s.tunnels.add(drained); void drained.then(() => { s.tunnels.delete(drained); s.active.delete(drained) })
    },
  })
  registerDenialHook(app, db, audit, {
    prefixes: [prefix, '/v1/tools/kubernetes-axi/workspaces'], tool: 'kubernetes-axi',
    identityFor: (req, u, f) => {
      const id = req.url.startsWith(prefix + '/') ? (req.params as { id?: string } | undefined)?.id : undefined, s = id ? mgr.get(id) : undefined
      return admitted.get(req) ?? workspaces.auditIdentity(req, u, f) ?? (s && s.owner.user === u && s.owner.family === f ? { credentialId: s.credentialId, instance: s.instance }
        : u && req.method === 'POST' && [prefix, '/v1/tools/kubernetes-axi/workspaces'].includes(req.url.split('?')[0]!) ? singleEnabledCandidate(db, 'kubernetes-axi') : {})
    },
  })
  mgr.attach(app, reconcile, async () => { for (const s of mgr.values()) clearTimeout(s.timer); await Promise.all([...mgr.values()].map(s => stop(s, 'cancelled'))); mgr.entries.clear(); await rm(root, { recursive: true, force: true }) })
}
