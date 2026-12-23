import { fork, type ChildProcess } from 'node:child_process'
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { z } from 'zod'
import inventory from '../../tools/inventories/ssh-axi.json' with { type: 'json' }
import { ArtiumError } from '../shared/errors.js'
import { sshExecutionInput, sshExecutionStatus, type SshExecutionInput } from '../shared/ssh-execution.js'
import { createSshAdapter, sshProfile, verifySshArtifact } from './adapters/ssh.js'
import { registerSshAudit } from './admin/ssh-audit.js'
import type { Audit } from './audit/audit.js'
import { authorizeDelegatedOperation } from './auth/delegations.js'
import { verifyFamilyPrincipal } from './auth/tokens.js'
import { toolPaths } from './config.js'
import { checkSshCommand, checkToolPolicy, decideAccess } from './policy/policy.js'
import { sshBinding, type SshOwner as Owner } from './policy/ssh.js'
import type { Runner } from './runner/runner.js'
import { SecretScanner } from './runner/scan.js'
import { registerDenialHook } from './session-leases.js'
import { parseInput, registerReconciler, stmt, verifiedPrincipal, type BrowserShell } from './shell.js'
import { decryptCredential, encryptCredential, type EncryptedCredential } from './store/crypto.js'
import type { KeyProvider } from './store/key-provider.js'
import type { SshHosts } from './store/ssh-hosts.js'

export interface SshExecutionRow { id: string; request_key: string; input_hash: string; user_id: string; family_id: string; host_id: string; account: string; binding: string; command: string; sudo: number; request_id: string; started_at: number; finished_at: number | null; outcome: z.infer<typeof sshExecutionStatus>['outcome']; metadata: string }
export interface SshExecutionOptions { provider: KeyProvider; writeLog: string; executable?: string }

interface Connection {
  id: string; owner: Owner; host: string; sudo: boolean; binding: string; delegated: boolean; child?: ChildProcess
  state: 'opening' | 'idle' | 'active' | 'closed'; idle: number; started: number; idleStart: number; wall: number
  timer?: NodeJS.Timeout; closing?: Promise<void>; done: Promise<void>; finish: () => void; directory: string
  pending: Map<string, { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }>
}
const connRespSchema = z.strictObject({ id: z.uuid(), ok: z.boolean(), result: z.record(z.string(), z.unknown()).optional(), error: z.object({ code: z.string(), message: z.string() }).optional() })

export class SshConnections {
  private readonly entries = new Map<string, Connection>()
  private readonly root: string
  private stopped = false
  constructor(private readonly db: Database.Database, private readonly hosts: SshHosts, private readonly writeLog: string, private readonly executable: string) {
    if (inventory.credentialSchema['x-connection-protocol-revision'] !== 2) throw new ArtiumError('CREDENTIAL_INVALID')
    this.root = join(dirname(writeLog), 'connections'); mkdirSync(this.root, { recursive: true, mode: 0o700 })
    for (const n of readdirSync(this.root)) if (n.startsWith('connection-')) rmSync(join(this.root, n), { recursive: true, force: true })
  }
  private current = (c: Connection) => !this.stopped && c.state !== 'closed' && c.binding === sshBinding(this.db, this.hosts, c.owner, c.host, c.sudo).hash
  private owned(owner: Owner, id: string) { const c = this.entries.get(id); if (!c || c.owner.user !== owner.user || c.owner.family !== owner.family) throw new ArtiumError('NOT_FOUND'); sshBinding(this.db, this.hosts, owner, c.host, c.sudo); return c }
  private view = (c: Connection) => ({ id: c.id, host: c.host, sudo: c.sudo, state: c.state, idleTimeout: `${c.idle}m`, openedAt: new Date(c.wall).toISOString(), expiresAt: new Date(c.wall + (c.state === 'active' ? 8 * 3600000 : Math.min(8 * 3600000, c.idleStart - c.started + c.idle * 60000))).toISOString() })
  private record(c: Connection, event: string) { try { stmt(this.db, 'INSERT INTO ssh_connection_events (connection_id,user_id,family_id,host_id,sudo,event,occurred_at,binding) VALUES (?,?,?,?,?,?,?,?)').run(c.id, c.owner.user, c.owner.family, c.host, Number(c.sudo), event, Date.now(), c.binding) } catch { throw new ArtiumError('AUDIT_UNAVAILABLE') } }
  list(owner: Owner) { const connections = [...this.entries.values()].filter(e => e.owner.user === owner.user && e.owner.family === owner.family && e.state !== 'closed').map(e => this.view(e)); return { connections, count: connections.length, ...(connections.length ? {} : { message: 'No open connections found for this caller.' }) } }
  show = (owner: Owner, id: string) => this.view(this.owned(owner, id))
  assertAvailable(owner: Owner, host: string, id: string, sudo: boolean): void {
    const c = this.owned(owner, id)
    if (c.host !== host || c.sudo !== sudo) throw new ArtiumError('NOT_FOUND')
    if (!this.current(c) || performance.now() >= c.started + 8 * 3600000 || (c.state === 'idle' && performance.now() >= c.idleStart + c.idle * 60000)) throw new ArtiumError('CONNECTION_CLOSED')
    if (c.state !== 'idle') throw new ArtiumError('CONNECTION_BUSY')
  }
  private schedule(c: Connection) {
    clearTimeout(c.timer); if (c.state === 'closed') return
    const max = c.started + 8 * 3600000, rem = (c.state === 'active' ? max : Math.min(max, c.idleStart + c.idle * 60000)) - performance.now()
    if (rem <= 0) { void this.closeEntry(c, 'expired'); return }
    c.timer = setTimeout(() => this.schedule(c), rem).unref()
  }
  hasActive(): boolean { for (const c of this.entries.values()) if (c.state !== 'closed' || c.closing) return true; return false }
  async reconcile() {
    const closing: Promise<void>[] = []
    for (const c of this.entries.values()) {
      if (c.state === 'closed') { if (c.closing) closing.push(c.closing); else if (c.wall <= Date.now() - 90 * 86400000) this.entries.delete(c.id); continue }
      try { if (this.current(c)) { this.schedule(c); if (c.closing) closing.push(c.closing); continue } } catch {}
      closing.push(this.closeEntry(c, 'revoked'))
    }
    await Promise.all(closing)
  }
  private request = (c: Connection, operation: 'open' | 'exec' | 'cancel' | 'close', settings?: unknown) => new Promise<Record<string, unknown>>((resolve, reject) => {
    if (!c.child?.connected) { reject(new ArtiumError('CONNECTION_CLOSED')); return }
    const id = randomUUID(); c.pending.set(id, { resolve, reject })
    c.child.send({ revision: 2, id, operation, ...(settings ? { settings } : {}) }, err => { if (err) { c.pending.delete(id); reject(new ArtiumError('CONNECTION_CLOSED')) } })
  })
  async open(owner: Owner, host: string, idle: number, sudo: boolean) {
    if (this.stopped) throw new ArtiumError('RUNNER_CLOSED')
    const state = sshBinding(this.db, this.hosts, owner, host, sudo); if (idle > state.selected.idle_minutes) throw new ArtiumError('INVALID_INPUT')
    const live = [...this.entries.values()].filter(e => e.state !== 'closed' || e.closing)
    if (live.length >= 16 || live.filter(e => e.owner.user === owner.user).length >= 4) throw new ArtiumError('TOO_MANY_CALLS')
    const delegated = !!verifyFamilyPrincipal(this.db, owner.family).delegation
    if (delegated && live.filter(e => e.owner.user === owner.user && e.delegated).length >= 2) throw new ArtiumError('TOO_MANY_CALLS', 'Delegated SSH connections are limited to two per creator.', 'Close a delegated connection before opening another.')
    verifySshArtifact(this.executable)
    const prepared = sshProfile.prepare('ssh-axi', this.hosts.profile(owner.user, host, sudo), this.writeLog, Boolean(state.selected.read_only))
    let finish!: () => void; const done = new Promise<void>(r => { finish = r }), now = performance.now()
    const c: Connection = { id: `conn_${randomUUID()}`, owner, host, sudo, binding: state.hash, delegated, state: 'opening', idle, started: now, idleStart: now, wall: Date.now(), done, finish, pending: new Map(), directory: mkdtempSync(join(this.root, 'connection-')) }
    this.entries.set(c.id, c)
    try {
      this.record(c, 'opening'); const dirs: Record<string, string> = {}
      for (const [k, leaf] of Object.entries({ HOME: 'home', XDG_CONFIG_HOME: 'config', XDG_STATE_HOME: 'state', XDG_DATA_HOME: 'data', XDG_CACHE_HOME: 'cache', XDG_RUNTIME_DIR: 'runtime', TMPDIR: 'tmp' })) { dirs[k] = join(c.directory, leaf); mkdirSync(dirs[k], { mode: 0o700 }) }
      for (const f of prepared.files) { const t = join(dirs.XDG_CONFIG_HOME, f.name); mkdirSync(dirname(t), { recursive: true, mode: 0o700 }); writeFileSync(t, f.content, { mode: 0o600, flag: 'wx' }) }
      let scanner: SecretScanner | undefined = new SecretScanner(prepared.secrets), cleaned = false
      const child = fork(join(dirname(this.executable), 'connection-worker.js'), [], { execArgv: [], detached: true, cwd: dirs.HOME, env: { ...prepared.environment, ...dirs, NODE_OPTIONS: '--max-old-space-size=128' }, stdio: ['ignore', 'pipe', 'pipe', 'ipc'] })
      c.child = child
      const failed = () => { void this.closeEntry(c, 'worker-failed') }, unexpected = () => { void this.closeEntry(c) }
      const receive = (raw: unknown) => {
        if (!scanner) return
        const bytes = Buffer.from(JSON.stringify(raw)), res = connRespSchema.safeParse(raw)
        if (bytes.length > 256 * 1024 || scanner.scan('stdout', bytes) || !res.success) { void this.closeEntry(c); return }
        const msg = res.data, pend = c.pending.get(msg.id); if (!pend) return; c.pending.delete(msg.id)
        if (msg.ok && msg.result) pend.resolve(msg.result)
        else { const code = msg.error?.code; pend.reject(new ArtiumError(code === 'CONNECTION_BUSY' ? 'CONNECTION_BUSY' : code === 'SUDO_DENIED' ? 'SUDO_DENIED' : code === 'AUTH_FAILED' ? 'UPSTREAM_AUTH_FAILED' : code === 'AUTH_TIMEOUT' ? 'TIMEOUT' : ['TRUST_FAILED', 'ADDRESS_DENIED'].includes(code ?? '') ? 'CREDENTIAL_INVALID' : 'CONNECTION_CLOSED')) }
      }
      const cleanup = () => {
        if (cleaned) return; cleaned = true
        try { if (c.state !== 'closed') this.record(c, 'worker-failed') } catch {}
        c.state = 'closed'; clearTimeout(c.timer); for (const p of c.pending.values()) p.reject(new ArtiumError('CONNECTION_CLOSED'))
        c.pending.clear(); child.off('message', receive); child.off('error', failed); child.off('close', cleanup); child.stdout!.off('data', unexpected); child.stderr!.off('data', unexpected)
        scanner = undefined; c.child = undefined; rmSync(c.directory, { recursive: true, force: true }); c.closing = undefined; finish()
      }
      child.once('error', failed); child.once('close', cleanup); child.on('message', receive); child.stdout!.on('data', unexpected); child.stderr!.on('data', unexpected)
      const deadline = setTimeout(() => { void this.closeEntry(c, 'authentication-timeout') }, 17000)
      try { await this.request(c, 'open') } finally { clearTimeout(deadline) }
      if (!this.current(c)) throw new ArtiumError('REVISION_CONFLICT')
      c.state = 'idle'; c.idleStart = performance.now(); this.schedule(c); this.record(c, 'opened'); return this.view(c)
    } catch (e) { await this.closeEntry(c); throw e }
  }
  async set(owner: Owner, id: string, idle: number) {
    const c = this.owned(owner, id); if (!this.current(c)) throw new ArtiumError('CONNECTION_CLOSED')
    if (idle > this.hosts.executionBinding(owner.user, c.host, c.sudo).idle_minutes) throw new ArtiumError('INVALID_INPUT')
    c.idle = idle; this.schedule(c); await c.closing; this.record(c, 'idle-timeout-changed'); return this.view(c)
  }
  private closeEntry(c: Connection, reason = 'closed'): Promise<void> {
    if (c.closing) return c.closing; if (c.state === 'closed') return c.done
    c.state = 'closed'; clearTimeout(c.timer); c.closing = c.done; try { this.record(c, reason) } catch {}
    if (!c.child) { rmSync(c.directory, { recursive: true, force: true }); c.closing = undefined; c.finish(); return c.done }
    const kill = setTimeout(() => { if (c.child?.pid) try { process.kill(-c.child.pid, 'SIGKILL') } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ESRCH') throw e } }, 500)
    if (c.child.connected) void this.request(c, 'close').catch(() => {})
    void c.done.then(() => clearTimeout(kill)); return c.done
  }
  async close(owner: Owner, id: string, confirm: boolean) { const c = this.owned(owner, id); if (c.state === 'active' && !confirm) throw new ArtiumError('INVALID_INPUT', 'Closing an active connection requires --confirm.'); await this.closeEntry(c); return this.view(c) }
  async execute(owner: Owner, host: string, id: string, sudo: boolean, settings: { command: string; timeout: number; outputLimit: number; sudoPassword?: boolean }, signal: AbortSignal, runner: Runner, beforeDispatch: () => void) {
    this.assertAvailable(owner, host, id, sudo); const c = this.owned(owner, id); c.state = 'active'; this.schedule(c)
    let deadline: NodeJS.Timeout | undefined; const cancel = () => { void this.request(c, 'cancel').catch(() => {}) }; signal.addEventListener('abort', cancel, { once: true })
    try {
      return await runner.runManaged(owner.user, signal, async sig => {
        beforeDispatch(); if (!this.current(c) || sig.aborted || performance.now() >= c.started + 8 * 3600000) throw new ArtiumError('CONNECTION_CLOSED')
        deadline = setTimeout(() => { void this.closeEntry(c, 'command-timeout') }, (settings.timeout + 1) * 1000)
        const shut = () => { void this.closeEntry(c, 'runner-stopped') }; sig.addEventListener('abort', shut, { once: true })
        try { this.record(c, 'execution'); return { ...await this.request(c, 'exec', settings), connectionId: id } } finally { sig.removeEventListener('abort', shut) }
      }, !!verifyFamilyPrincipal(this.db, owner.family).delegation)
    } finally { clearTimeout(deadline); signal.removeEventListener('abort', cancel); if (c.child?.connected && !c.closing) { c.state = 'idle'; c.idleStart = performance.now(); this.schedule(c) } }
  }
  async shutdown() { this.stopped = true; await Promise.all([...this.entries.values()].map(c => this.closeEntry(c))) }
}

const hash = (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex')
const remoteCmd = (i: SshExecutionInput, sudoPw: boolean) => i.sudo && !sudoPw ? `sudo -n -- /bin/sh -c '${i.command.replaceAll("'", "'\\''")}'` : i.command
const claimsSchema = z.strictObject({ version: z.literal(1), keyId: z.string(), nonce: z.uuid(), user: z.string(), family: z.string(), input: z.string(), binding: z.string(), expires: z.number().int() })
const streamSchema = z.object({ text: z.string().max(8192), receivedBytes: z.number().int().nonnegative(), retainedBytes: z.number().int().min(0).max(8192), truncated: z.boolean(), encodingLoss: z.boolean(), withheld: z.boolean(), unit: z.literal('bytes') })
const nativeResult = sshExecutionStatus.omit({ id: true, host: true }).extend({ address: z.string(), outcome: z.enum(['completed', 'failed', 'cancelled', 'timed_out', 'unknown']), stdout: streamSchema, stderr: streamSchema, durationMs: z.number().nonnegative(), diagnostic: z.string().optional() })
const sudoDenied = z.object({ error: z.object({ code: z.literal('SUDO_DENIED') }) }), submitBody = z.strictObject({ requestKey: z.string().min(1).max(4096), input: sshExecutionInput })
const showBody = z.strictObject({ id: z.string().optional(), requestKey: z.string().max(4096).optional(), full: z.boolean().default(false) }).refine(v => Boolean(v.id) !== Boolean(v.requestKey))
const emptyObj = z.strictObject({}), cancelBody = z.strictObject({ id: z.string(), confirm: z.literal(true) }), idleSchema = z.number().int().min(1).max(60)
const connOpen = z.strictObject({ host: sshExecutionInput.shape.host, idle: idleSchema.default(10), sudo: z.boolean().default(false) })
const connId = z.strictObject({ id: z.string() }), connSet = z.strictObject({ id: z.string(), idle: idleSchema }), connClose = z.strictObject({ id: z.string(), confirm: z.boolean().default(false) })

export function registerSshExecutions(shell: BrowserShell, options: SshExecutionOptions & { db: Database.Database; hosts: SshHosts; runner: Runner; audit: Audit; environment: NodeJS.ProcessEnv }): void {
  const { app, services: { authorizeAdmin } } = shell, { db, hosts, runner, audit, provider, writeLog, environment, executable = toolPaths['ssh-axi'] } = options
  const connections = new SshConnections(db, hosts, writeLog, executable), adapter = createSshAdapter(hosts, writeLog, executable)
  const delegationId = (family: string) => (stmt(db, 'SELECT delegation_id FROM session_families WHERE id = ?').get(family) as { delegation_id: string | null }).delegation_id
  const active = new Map<string, { controller: AbortController; guard: () => void; done: Promise<void>; connection?: string }>()
  const prune = () => db.transaction(() => {
    stmt(db, 'DELETE FROM ssh_execution_results WHERE updated_at<=?').run(Date.now() - 14 * 86400000)
    stmt(db, 'DELETE FROM ssh_executions WHERE finished_at<=?').run(Date.now() - 90 * 86400000)
    stmt(db, 'DELETE FROM ssh_connection_events WHERE occurred_at<=?').run(Date.now() - 90 * 86400000)
  }).immediate()
  const authorize = (owner: Owner, command: string, effect: 'read' | 'write', setup = false) => {
    const p = verifyFamilyPrincipal(db, owner.family); if (p.userId !== owner.user) throw new ArtiumError('TOKEN_INVALID'); checkToolPolicy(db, owner.user, 'ssh-axi')
    if (p.delegation) { if (setup && p.delegation.readOnly) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); authorizeDelegatedOperation(db, owner.user, p.delegation, adapter, { command, effect }) }
    return p.delegation
  }
  const identity = (req: FastifyRequest, cmd: string, effect: 'read' | 'write' = 'read', setup = false): Owner => { const { userId: user, familyId: family } = verifiedPrincipal(db, req); authorize({ user, family }, cmd, effect, setup); prune(); return { user, family } }
  const binding = (owner: Owner, input: SshExecutionInput) => {
    const state = decideAccess(db, { userId: owner.user, tool: 'ssh-axi', target: input.host, kind: input.sudo ? 'ssh-command:sudo' : 'ssh-command' }, () => {
      if (environment.SSH_AXI_READ_ONLY && !['false', '0'].includes(environment.SSH_AXI_READ_ONLY)) throw new ArtiumError('FLAG_BLOCKED')
      const current = sshBinding(db, hosts, owner, input.host, input.sudo)
      if (current.selected.read_only) throw new ArtiumError('FLAG_BLOCKED')
      return current
    }, () => { const current = sshBinding(db, hosts, owner, input.host, input.sudo); checkSshCommand(db, owner.user, input.host, input.sudo, environment); return current })
    if (input.timeout > state.selected.command_seconds || input.outputLimit > state.selected.output_bytes) throw new ArtiumError('INVALID_INPUT')
    return state
  }
  const admit = async (owner: Owner, raw: unknown) => {
    const input = parseInput(sshExecutionInput, raw), state = binding(owner, input)
    if (input.connection) connections.assertAvailable(owner, input.host, input.connection, input.sudo)
    verifySshArtifact(executable)
    const credential = hosts.profile(owner.user, input.host, input.sudo), profile = sshProfile.prepare('ssh-axi', credential, writeLog, false)
    const sudoPassword = input.sudo && credential.password !== undefined, command = remoteCmd(input, sudoPassword)
    try { const prot = await (import(pathToFileURL(join(dirname(executable), 'output.js')).href) as Promise<typeof import('../../tools/node_modules/@knowttl/ssh-axi/dist/output.js')>); prot.checkCommand(input.command, profile.secrets); prot.checkCommand(command, profile.secrets) }
    catch { throw new ArtiumError('INVALID_INPUT', 'Command is invalid or contains protected material; nothing was journaled or dispatched.') }
    if (binding(owner, input).hash !== state.hash) throw new ArtiumError('REVISION_CONFLICT')
    if (input.connection) connections.assertAvailable(owner, input.host, input.connection, input.sudo)
    return { input, state, profile, command, sudoPassword }
  }
  const sign = (body: string) => createHmac('sha256', provider.getKey().bytes).update('ssh-execution-v1\0').update(body).digest('base64url')
  const verifyKey = (key: string, owner: Owner) => {
    const [body, sig, extra] = key.split('.')
    if (!body || !sig || extra || !/^[A-Za-z0-9_-]{43}$/.test(sig) || !timingSafeEqual(Buffer.from(sig), Buffer.from(sign(body)))) throw new ArtiumError('INVALID_INPUT')
    let raw: unknown; try { raw = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) } catch { throw new ArtiumError('INVALID_INPUT') }
    const claims = parseInput(claimsSchema, raw)
    if (claims.keyId !== provider.getKey().id || claims.user !== owner.user || claims.family !== owner.family) throw new ArtiumError('NOT_FOUND')
    return claims
  }
  const owned = (owner: Owner, sel: { id?: string; requestKey?: string }): SshExecutionRow => {
    const row = stmt(db, `SELECT * FROM ssh_executions WHERE user_id=? AND family_id=? AND ${sel.requestKey ? 'request_key' : 'id'}=?`).get(owner.user, owner.family, sel.requestKey ?? sel.id) as SshExecutionRow | undefined
    if (!row) throw new ArtiumError('NOT_FOUND'); hosts.executionBinding(owner.user, row.host_id, Boolean(row.sudo)); return row
  }
  const view = (row: SshExecutionRow, includeOutput = true) => {
    let result: Record<string, unknown> = JSON.parse(row.metadata)
    const enc = stmt(db, 'SELECT * FROM ssh_execution_results WHERE id=?').get(row.id) as EncryptedCredential | undefined
    if (enc && includeOutput) { const pt = decryptCredential(enc, provider.getKey()); try { result = { ...result, ...JSON.parse(pt.toString('utf8')) } } finally { pt.fill(0) } }
    if (!includeOutput) for (const s of ['stdout', 'stderr']) if (result[s] && typeof result[s] === 'object') { const { text: _, ...counts } = result[s] as Record<string, unknown>; result[s] = counts }
    return { remoteExit: null, remoteSignal: null, termination: 'unknown', ...result, samples: !includeOutput ? 'omitted' : enc ? 'available' : row.finished_at === null ? 'pending' : 'unavailable-or-expired',
      id: row.id, host: row.host_id, account: row.account, sudo: Boolean(row.sudo), command: row.command, confirmed: true, requestId: row.request_id,
      startedAt: new Date(row.started_at).toISOString(), finishedAt: row.finished_at === null ? null : new Date(row.finished_at).toISOString(),
      outcome: row.outcome === 'running' && !active.has(row.id) ? 'unknown' : row.outcome,
      help: ['Inspect remote state before preparing another uncertain command. No automatic replay.', `artium-axi ssh-axi execution show ${row.id}`] }
  }
  prune(); stmt(db, "UPDATE ssh_executions SET outcome='unknown', finished_at=? WHERE outcome='running'").run(Date.now()); audit.recoverInterrupted()

  const execute = async (row: SshExecutionRow, adm: Awaited<ReturnType<typeof admit>>, controller: AbortController, guard: () => void) => {
    let result: Record<string, unknown> = { remoteExit: null, remoteSignal: null, termination: 'unknown', outcome: 'unknown', diagnostic: 'No proven remote result. Inspect remote state before preparing another command.' }
    try {
      const { command, sudoPassword } = adm, settings = { command, timeout: adm.input.timeout, outputLimit: Math.min(adm.input.outputLimit, 8192), ...(sudoPassword ? { sudoPassword: true } : {}) }
      const raw = adm.input.connection ? await connections.execute({ user: row.user_id, family: row.family_id }, row.host_id, adm.input.connection, adm.input.sudo, settings, controller.signal, runner, guard)
        : JSON.parse((await runner.run(row.user_id, process.execPath, [executable, 'exec', row.host_id, '--confirm', '--json'], adm.profile.environment, adm.profile.secrets,
          { timeoutMs: (adm.input.timeout + 18) * 1000, delegated: !!delegationId(row.family_id), signal: controller.signal,
            trustedIpc: { revision: 1, hosts: [{ id: row.host_id, address: adm.state.selected.address, port: adm.state.selected.port, username: row.account }], execution: settings } }, {}, adm.profile.files, guard)).stdout)
      if (adm.input.sudo && sudoDenied.safeParse(raw).success) throw new ArtiumError('SUDO_DENIED')
      const p = nativeResult.safeParse(raw)
      if (p.success) {
        result = p.data
        if (adm.input.sudo && !adm.sudoPassword && result.remoteExit !== 0 && /sudo:.*(?:password|terminal|tty|required|not allowed|not in the sudoers)/i.test(p.data.stderr.text))
          result = { ...result, code: 'SUDO_DENIED', diagnostic: 'The approved sudo account needs independently reviewed non-interactive passwordless authorization.' }
      }
    } catch (e) { if (adm.input.sudo && e instanceof ArtiumError && e.code === 'SUDO_DENIED') result = { remoteExit: null, remoteSignal: null, termination: 'unknown', outcome: 'failed', code: e.code, diagnostic: e.message } }
    if (controller.signal.reason === 'user' && result.outcome === 'unknown') result.outcome = 'cancelled'
    const { stdout, stderr, ...metadata } = result, counts = (v: unknown) => v && typeof v === 'object' ? { ...v, text: '' } : undefined, plain = Buffer.from(JSON.stringify({ stdout, stderr }))
    try {
      const enc = encryptCredential(row.id, 'ssh-axi', plain, provider.getKey())
      audit.change({ event: 'run-terminal', userId: row.user_id, delegationId: delegationId(row.family_id), tool: 'ssh-axi', requestId: row.request_id, clientAddress: null,
        outcome: result.outcome === 'unknown' ? 'interrupted' : 'completed', action: result.outcome === 'unknown' ? 'unknown' : 'write', exitCode: typeof result.remoteExit === 'number' ? result.remoteExit : null,
        durationMs: Date.now() - row.started_at, outputBytes: { stdout: (stdout as { receivedBytes?: number } | undefined)?.receivedBytes ?? null, stderr: (stderr as { receivedBytes?: number } | undefined)?.receivedBytes ?? null } }, () => {
        stmt(db, 'INSERT INTO ssh_execution_results (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at, updated_by) VALUES (@id, @tool, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, @now, @user)').run({ ...enc, now: Date.now(), user: row.user_id })
        stmt(db, 'UPDATE ssh_executions SET metadata=?, outcome=?, finished_at=? WHERE id=?').run(JSON.stringify({ ...JSON.parse(row.metadata), ...metadata, stdout: counts(stdout), stderr: counts(stderr) }), result.outcome, Date.now(), row.id)
      })
    } finally { plain.fill(0); active.delete(row.id) }
  }

  const recordRead = (req: FastifyRequest, userId: string, action: string, targetId = 'ssh-executions') => {
    const delegation = req.headers.authorization ? verifiedPrincipal(db, req).delegation : null
    audit.record({ event: 'admin-change', userId, delegationId: delegation?.id ?? null, tool: 'ssh-axi', requestId: req.id, clientAddress: req.ip, outcome: 'success', action, targetId })
  }
  app.post('/v1/ssh/prepare', async req => {
    const owner = identity(req, 'exec', 'write'), adm = await admit(owner, req.body); authorize(owner, 'exec', 'write')
    const body = Buffer.from(JSON.stringify({ version: 1, keyId: provider.getKey().id, nonce: randomUUID(), ...owner, input: hash(adm.input), binding: adm.state.hash, expires: Date.now() + 600000 })).toString('base64url')
    return { requestKey: `${body}.${sign(body)}`, host: adm.input.host }
  })
  app.post('/v1/ssh/submit', async req => {
    const owner = identity(req, 'exec', 'write'), body = parseInput(submitBody, req.body)
    const existing = stmt(db, 'SELECT id FROM ssh_executions WHERE request_key=?').get(body.requestKey) as { id: string } | undefined
    if (existing) {
      const row = owned(owner, { id: existing.id })
      if (row.input_hash !== hash(body.input)) throw new ArtiumError('INVALID_INPUT')
      if (binding(owner, body.input).hash !== row.binding) throw new ArtiumError('REVISION_CONFLICT')
      return view(row)
    }
    const claims = verifyKey(body.requestKey, owner), adm = await admit(owner, body.input); authorize(owner, 'exec', 'write')
    if (claims.input !== hash(adm.input) || claims.binding !== adm.state.hash) throw new ArtiumError('REVISION_CONFLICT')
    if (claims.expires <= Date.now()) throw new ArtiumError('INVALID_INPUT', 'Unused execution preparation expired; prepare again only after inspecting remote state.')
    let created = false; const sel = adm.state.selected
    const row: SshExecutionRow = { id: `exec_${randomUUID()}`, request_key: body.requestKey, input_hash: claims.input, user_id: owner.user, family_id: owner.family, host_id: adm.input.host, account: sel.username,
      binding: adm.state.hash, command: adm.input.command, sudo: Number(adm.input.sudo), request_id: req.id, started_at: Date.now(), finished_at: null, outcome: 'running',
      metadata: JSON.stringify({ connectionId: adm.input.connection ?? null, owner: owner.user, sessionFamily: owner.family, endpoint: { address: sel.address, port: sel.port },
        binding: { hostRevision: sel.host_revision, bindingRevision: sel.binding_revision, credentialRevision: sel.credential_revision, credentialId: sel.credential_id } }) }
    const dup = Symbol()
    try {
      audit.change({ event: 'run-start', userId: owner.user, delegationId: delegationId(owner.family), tool: 'ssh-axi', requestId: row.request_id, clientAddress: req.ip, outcome: 'started',
        args: ['exec', row.host_id, '--command', row.command, '--confirm'], sensitive: { flags: ['--command'], positions: [] } }, () => {
        if (stmt(db, 'SELECT 1 FROM ssh_executions WHERE request_key=?').get(body.requestKey)) throw dup
        if (claims.expires <= Date.now()) throw new ArtiumError('INVALID_INPUT')
        if (adm.input.connection) connections.assertAvailable(owner, adm.input.host, adm.input.connection, adm.input.sudo)
        stmt(db, 'INSERT INTO ssh_executions VALUES (@id, @request_key, @input_hash, @user_id, @family_id, @host_id, @account, @binding, @command, @sudo, @request_id, @started_at, @finished_at, @outcome, @metadata)').run(row)
        created = true
      })
    } catch (e) { if (e !== dup) throw e }
    const claimed = owned(owner, { requestKey: body.requestKey })
    if (created) {
      const controller = new AbortController()
      const guard = () => { if (controller.signal.aborted) throw new ArtiumError('CANCELLED'); authorize(owner, 'exec', 'write'); if (binding(owner, adm.input).hash !== row.binding) throw new ArtiumError('REVISION_CONFLICT') }
      const done = execute(row, adm, controller, guard); active.set(row.id, { controller, guard, done, connection: adm.input.connection }); reconciler.touch(); void done.catch(() => {})
    }
    return view(claimed)
  })
  app.post('/v1/ssh/show', async req => { const o = identity(req, 'execution show'), sel = parseInput(showBody, req.body); prune(); const row = owned(o, sel); audit.record({ event: 'admin-change', userId: o.user, delegationId: delegationId(o.family), tool: 'ssh-axi', requestId: req.id, clientAddress: req.ip, outcome: 'success', action: 'ssh-execution-read', targetId: row.id }); return view(row) })
  app.post('/v1/ssh/list', async req => {
    const o = identity(req, 'execution list'); parseInput(emptyObj, req.body)
    const rows = stmt(db, 'SELECT * FROM ssh_executions WHERE user_id=? AND family_id=? ORDER BY started_at DESC,id DESC').all(o.user, o.family) as SshExecutionRow[]
    const executions = rows.filter(r => { try { hosts.executionBinding(o.user, r.host_id, Boolean(r.sudo)); return true } catch { return false } }).map(r => ({ id: r.id, host: r.host_id, outcome: r.outcome, startedAt: new Date(r.started_at).toISOString() }))
    recordRead(req, o.user, 'ssh-execution-list')
    return { executions, count: executions.length, ...(executions.length ? {} : { message: 'No retained executions for this caller and session.' }), help: ['artium-axi ssh-axi execution show <id> --full'] }
  })
  app.post('/v1/ssh/cancel', async req => { const o = identity(req, 'execution cancel', 'write'), b = parseInput(cancelBody, req.body), row = owned(o, b), j = active.get(row.id); if (j) { j.controller.abort('user'); await j.done }; recordRead(req, o.user, 'ssh-execution-cancel', row.id); return view(owned(o, b)) })
  app.post('/v1/ssh/connection/open', async req => { const o = identity(req, 'connection open', 'read', true), b = parseInput(connOpen, req.body), r = await connections.open(o, b.host, b.idle, b.sudo); reconciler.touch(); return r })
  app.post('/v1/ssh/connection/list', async req => { const o = identity(req, 'connection list'); parseInput(emptyObj, req.body); await connections.reconcile(); recordRead(req, o.user, 'ssh-connection-list'); return connections.list(o) })
  app.post('/v1/ssh/connection/show', async req => { const o = identity(req, 'connection show'), b = parseInput(connId, req.body); await connections.reconcile(); const r = connections.show(o, b.id); recordRead(req, o.user, 'ssh-connection-show', b.id); return r })
  app.post('/v1/ssh/connection/set', async req => { const o = identity(req, 'connection set', 'read', true), b = parseInput(connSet, req.body); await connections.reconcile(); const r = await connections.set(o, b.id, b.idle); recordRead(req, o.user, 'ssh-connection-set', b.id); return r })
  app.post('/v1/ssh/connection/close', async req => { const o = identity(req, 'connection close', 'write'), b = parseInput(connClose, req.body), r = await connections.close(o, b.id, b.confirm); for (const j of active.values()) if (j.connection === b.id) { j.controller.abort('user'); await j.done }; recordRead(req, o.user, 'ssh-connection-close', b.id); return r })
  registerSshAudit(shell, db, authorizeAdmin, recordRead, prune, view)
  const reconciler = registerReconciler(app, { hasActive: () => active.size > 0 || connections.hasActive(), async reconcile() { await connections.reconcile(); for (const j of active.values()) try { j.guard() } catch { j.controller.abort(); await j.done } } })
  const retention = setInterval(prune, 3600000).unref()
  registerDenialHook(app, db, audit, { prefixes: ['/v1/ssh'], tool: 'ssh-axi', fallbackCode: 'INVALID_INPUT' })
  app.addHook('preClose', async () => { reconciler.unregister(); clearInterval(retention); await connections.shutdown(); for (const j of active.values()) j.controller.abort(); await Promise.allSettled([...active.values()].map(j => j.done)) })
}
