import { createHash } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import type Database from 'better-sqlite3'
import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import { proxmoxProfile } from '../adapters/proxmox.js'
import type { PreparedCall } from '../adapters/types.js'
import { toolFailure, toolFailureCode } from '../health/diagnostic.js'
import type { IdentityResolver } from '../policy/identity-resolver.js'
import { checkToolPolicy, effectiveAccess, roleModelDecides } from '../policy/policy.js'
import type { ProtectedResults, ResultScope } from '../protected-results.js'
import { stmt } from '../store/db.js'
import type { CredentialReference } from '../store/credential-store.js'
import { readCredentialTrust, type CredentialTrust } from '../store/trusted-certificates.js'
import { RunnerError, type Runner, type RunnerLimits, type RunnerResult } from './runner.js'

const bindingSchema = z.strictObject({ origin: z.string(), identity: z.string(), operation: z.string(), request: z.string(), actor: z.string(), credentialRevision: z.string() })
export type ProxmoxResultBinding = z.infer<typeof bindingSchema>
const frameSchema = z.strictObject({ version: z.literal(1), binding: bindingSchema, payload: z.json() })
const protectedField = /^(?:password|passwd|secret|token|ticket|otp|challenge|recovery|value|csrf[-_]?prevention[-_]?token|private[-_]?key|api[-_]?key|access[-_]?token|refresh[-_]?token|authorization|cookie)$/i

export function proxmoxResult(bytes: Buffer, expected: ProxmoxResultBinding) {
  if (bytes.length < 5 || bytes.length > 65540 || bytes.readUInt32BE(0) !== bytes.length - 4) throw new RunnerError('UNKNOWN_OUTCOME')
  let value: unknown; try { value = JSON.parse(bytes.subarray(4).toString('utf8')) } catch { throw new RunnerError('UNKNOWN_OUTCOME') }
  const parsed = frameSchema.safeParse(value)
  if (!parsed.success || Object.entries(expected).some(([k, v]) => parsed.data.binding[k as keyof ProxmoxResultBinding] !== v)) throw new RunnerError('UNKNOWN_OUTCOME')
  const secrets: string[] = []
  const collect = (v: unknown): void => { if (typeof v === 'string' && v) secrets.push(v); else if (Array.isArray(v)) v.forEach(collect); else if (v && typeof v === 'object') Object.values(v).forEach(collect) }
  const minted = (v: unknown): void => { if (Array.isArray(v)) v.forEach(minted); else if (v && typeof v === 'object') for (const [k, item] of Object.entries(v)) if (protectedField.test(k)) collect(item); else minted(item) }
  minted(parsed.data.payload); return { payload: parsed.data.payload, secrets }
}

const sessionSchema = z.strictObject({ session: z.uuid(), state: z.literal('ready'), expires: z.number().int(), ticket: z.string().min(1).regex(/^[\x21-\x7e]+$/), csrfPreventionToken: z.string().min(1).regex(/^[\x21-\x7e]+$/) })
type Session = Pick<z.infer<typeof sessionSchema>, 'ticket' | 'csrfPreventionToken' | 'expires'>
export const proxmoxTrust = (db: Database.Database, credential: CredentialReference) => createHash('sha256').update(JSON.stringify(readCredentialTrust(db, credential))).digest('hex')
const resultBinding = (p: PreparedCall, operation: string): ProxmoxResultBinding => ({ origin: p.proxmox!.origin, identity: p.proxmox!.identity, operation, request: p.environment.PROXMOX_AXI_REQUEST_ID, actor: p.environment.PROXMOX_AXI_ACTOR, credentialRevision: p.environment.PROXMOX_AXI_CREDENTIAL_REVISION })

export async function acquireProxmox(runner: Runner, user: string, prepared: PreparedCall, trust: readonly CredentialTrust[], signal: AbortSignal | undefined, beforeSpawn: () => void, delegated = false): Promise<Session> {
  let payload: unknown; const binding = resultBinding(prepared, 'auth acquire')
  const result = await runner.run('proxmox-axi', user, prepared.executable, [prepared.args[0], 'auth', 'acquire', '--format', 'json'], prepared.environment, prepared.secrets,
    { ...prepared.limits, delegated, publicContent: prepared.publicContent, signal, credentialTrust: trust,
      protectedPipe: { environment: 'PROXMOX_AXI_RESULT_FD', receive(bytes) { const r = proxmoxResult(bytes, binding); payload = r.payload; prepared.secrets.push(...r.secrets); return r.secrets } } },
    {}, prepared.files, beforeSpawn).catch(e => { if (e instanceof RunnerError) e.processStarted = false; throw e })
  if (result.exitCode !== 0) throw toolFailure(result.stdout, result.stderr, result.exitCode, 'proxmox-axi')
  if (payload && typeof payload === 'object' && 'state' in payload && payload.state === 'challenge') { payload = undefined; throw new ArtiumError('UPSTREAM_AUTH_FAILED', 'This Proxmox account requires an interactive authentication challenge.', 'TFA accounts cannot sign in automatically. Configure a PVE API token instead.') }
  const value = sessionSchema.safeParse(payload)
  if (!value.success || value.data.expires <= Date.now()) throw new ArtiumError('UPSTREAM_RESPONSE_INVALID')
  return { ticket: value.data.ticket, csrfPreventionToken: value.data.csrfPreventionToken, expires: value.data.expires }
}

interface Owner extends ResultScope { familyId: string; trustRevision: string }
interface Context { userId: string; familyId: string; credential: CredentialReference; requestId: string; signal?: AbortSignal; delegated?: boolean }
interface Cached { owner: Owner; delegated: boolean; value: Session; deadline: number; timer: NodeJS.Timeout }
interface Pending { owner: Owner; delegated: boolean; controller: AbortController; users: number; job: Promise<Session> }
interface Active { valid: () => boolean; controller: AbortController; done: Promise<void> }

export class ProxmoxAccess {
  private readonly sessions = new Map<string, Cached>(); private readonly pending = new Map<string, Pending>(); private readonly active = new Set<Active>(); private closed = false
  constructor(private readonly db: Database.Database, private readonly resolver: IdentityResolver, private readonly runner: Runner, private readonly results: ProtectedResults, private readonly now = () => performance.now()) {}
  private remove(key: string) { const e = this.sessions.get(key); if (e) { clearTimeout(e.timer); this.sessions.delete(key) } }

  valid(owner: ResultScope): boolean {
    try {
      if (this.closed || !owner.familyId || !owner.trustRevision) return false
      // The role model's one decider answers the re-check too, so an instance turned off or a person disabled stops the stream even when no revision changed.
      if (roleModelDecides(this.db)) { if ((effectiveAccess(this.db, owner.userId, 'proxmox-axi', owner.credential.id)?.level ?? 'none') === 'none') return false }
      else checkToolPolicy(this.db, owner.userId, 'proxmox-axi', owner.credential.id)
      if (!stmt(this.db, 'SELECT 1 FROM session_families f JOIN users u ON u.id=f.user_id WHERE f.id=? AND f.user_id=? AND f.revoked_at IS NULL AND f.expires_at>? AND u.disabled=0').get(owner.familyId, owner.userId, Date.now())) return false
      const cur = stmt(this.db, "SELECT id,revision FROM credentials WHERE tool='proxmox-axi' AND id=?").get(owner.credential.id) as { id: string; revision: number } | undefined
      return cur?.id === owner.credential.id && cur.revision === owner.credential.revision && proxmoxTrust(this.db, owner.credential) === owner.trustRevision
    } catch { return false }
  }
  async reconcile(): Promise<void> {
    for (const [k, c] of this.sessions) if (c.deadline <= this.now() || !this.valid(c.owner)) this.remove(k)
    for (const e of this.pending.values()) if (!this.valid(e.owner)) e.controller.abort()
    const stopped: Promise<void>[] = []
    for (const e of this.active) if (!e.valid()) { e.controller.abort(); stopped.push(e.done) }
    this.results.invalidate(s => s.credential.tool === 'proxmox-axi' && !this.valid(s))
    await Promise.allSettled(stopped)
  }
  async close(): Promise<void> {
    this.closed = true; for (const k of this.sessions.keys()) this.remove(k)
    for (const e of this.pending.values()) e.controller.abort(); for (const e of this.active) e.controller.abort()
    await Promise.allSettled([...this.active].map(e => e.done))
  }
  async health(user: string, credential: CredentialReference, requestId: string, prepared: PreparedCall, authorize: () => void, invoke: (limits: Partial<RunnerLimits>) => Promise<RunnerResult>): Promise<RunnerResult> {
    const controller = new AbortController(), trust = proxmoxTrust(this.db, credential), prev = prepared.beforeSpawn
    prepared.beforeSpawn = () => { prev?.(); if (this.closed || controller.signal.aborted || proxmoxTrust(this.db, credential) !== trust) throw new ArtiumError('CREDENTIAL_INVALID') }
    let settle!: () => void; const valid = () => { try { authorize(); return !this.closed } catch { return false } }
    if (!valid()) throw new ArtiumError('CREDENTIAL_INVALID')
    const entry: Active = { valid, controller, done: new Promise(r => { settle = r }) }; this.active.add(entry)
    Object.assign(prepared.environment, { PROXMOX_AXI_ACTOR: createHash('sha256').update(JSON.stringify({ user, credential, health: requestId })).digest('hex'),
      PROXMOX_AXI_CREDENTIAL_REVISION: `${credential.id}:${credential.revision}`, PROXMOX_AXI_SESSION_FAMILY: `health:${requestId}`, PROXMOX_AXI_REQUEST_ID: requestId })
    try {
      if (prepared.proxmox!.password && prepared.proxmox!.authenticate) {
        const s = await acquireProxmox(this.runner, user, prepared, readCredentialTrust(this.db, credential), controller.signal, authorize)
        proxmoxProfile.proxmoxTicket(prepared, s.ticket, s.csrfPreventionToken)
      }
      if (controller.signal.aborted || !valid()) throw new RunnerError('CANCELLED')
      return await invoke({ signal: controller.signal })
    } finally { this.active.delete(entry); settle() }
  }
  private async login(key: string, owner: Owner, prepared: PreparedCall, signal: AbortSignal, delegated: boolean): Promise<Session> {
    const cached = this.sessions.get(key)
    if (cached && cached.deadline > this.now()) return cached.value
    this.remove(key)
    let pending = this.pending.get(key)
    if (!pending) {
      const owned = [...this.sessions.values(), ...this.pending.values()].filter(e => e.owner.userId === owner.userId)
      if (this.sessions.size + this.pending.size >= 64 || owned.length >= 4 || (delegated && owned.filter(e => e.delegated).length >= 2)) throw new ArtiumError('TOO_MANY_CALLS')
      const controller = new AbortController()
      const job = acquireProxmox(this.runner, owner.userId, prepared, readCredentialTrust(this.db, owner.credential), controller.signal,
        () => { if (this.closed || !this.valid(owner)) throw new ArtiumError('CREDENTIAL_INVALID') }, delegated).then(value => {
        if (controller.signal.aborted || !this.valid(owner)) throw new RunnerError('CANCELLED')
        const life = Math.min(300000, value.expires - Date.now())
        this.sessions.set(key, { owner, delegated, value, timer: setTimeout(() => { this.remove(key); void this.reconcile().catch(() => {}) }, life).unref(), deadline: this.now() + life })
        return value
      }).finally(() => { if (controller.signal.aborted) this.remove(key); if (this.pending.get(key) === entry) this.pending.delete(key) })
      const entry: Pending = { owner, delegated, controller, users: 0, job }; this.pending.set(key, entry); pending = entry
    }
    const entry = pending; entry.users++; let released = false
    const release = () => { if (released) return; released = true; if (--entry.users === 0 && this.pending.get(key) === entry) entry.controller.abort() }
    signal.addEventListener('abort', release, { once: true }); if (signal.aborted) release()
    try { const v = await entry.job; if (signal.aborted) throw new RunnerError('CANCELLED'); return v }
    finally { signal.removeEventListener('abort', release); release() }
  }
  async execute(context: Context, prepared: PreparedCall, invoke: (limits: Partial<RunnerLimits>) => Promise<RunnerResult>, receive: (bytes: Buffer) => void): Promise<RunnerResult> {
    const owner: Owner = { userId: context.userId, familyId: context.familyId, credential: { ...context.credential }, operation: prepared.protectedResult?.operation ?? '', trustRevision: proxmoxTrust(this.db, context.credential) }
    if (this.closed || !this.valid(owner)) throw new ArtiumError('CREDENTIAL_INVALID')
    const inst = stmt(this.db, "SELECT name FROM credentials WHERE tool='proxmox-axi' AND id=?").get(owner.credential.id) as { name: string }
    const cur = await this.resolver.resolve(owner.userId, 'proxmox-axi', inst.name)
    if (cur.id !== owner.credential.id || cur.revision !== owner.credential.revision) throw new ArtiumError('CREDENTIAL_INVALID')
    const controller = new AbortController(), signal = context.signal ? AbortSignal.any([context.signal, controller.signal]) : controller.signal
    let settle!: () => void, authExpires: number | undefined
    const entry: Active = { valid: () => this.valid(owner) && (authExpires === undefined || authExpires > this.now()), controller, done: new Promise(r => { settle = r }) }; this.active.add(entry)
    const prev = prepared.beforeSpawn; prepared.beforeSpawn = () => { prev?.(); if (signal.aborted || !entry.valid()) throw new ArtiumError('CREDENTIAL_INVALID') }
    Object.assign(prepared.environment, { PROXMOX_AXI_SESSION_FAMILY: context.familyId, PROXMOX_AXI_REQUEST_ID: context.requestId,
      PROXMOX_AXI_ACTOR: createHash('sha256').update(JSON.stringify({ userId: context.userId, family: context.familyId, reference: context.credential })).digest('hex'), PROXMOX_AXI_CREDENTIAL_REVISION: `${context.credential.id}:${context.credential.revision}` })
    const key = createHash('sha256').update(JSON.stringify({ ...owner, operation: undefined, origin: prepared.proxmox!.origin, identity: prepared.proxmox!.identity })).digest('hex')
    try {
      if (prepared.proxmox!.password && prepared.proxmox!.authenticate) {
        const s = await this.login(key, owner, prepared, signal, context.delegated ?? false)
        authExpires = this.sessions.get(key)?.deadline ?? this.now(); proxmoxProfile.proxmoxTicket(prepared, s.ticket, s.csrfPreventionToken)
      }
      if (signal.aborted || !entry.valid()) throw new RunnerError('CANCELLED')
      const protectedPipe: RunnerLimits['protectedPipe'] = prepared.protectedResult?.source === 'proxmox'
        ? { environment: 'PROXMOX_AXI_RESULT_FD', early: prepared.proxmox?.stream?.duplex === true, receive(bytes) {
          const r = proxmoxResult(bytes, resultBinding(prepared, prepared.protectedResult!.operation)); prepared.secrets.push(...r.secrets); receive(Buffer.from(bytes)); return r.secrets
        } } : undefined
      const result = await invoke({ signal, ...(protectedPipe ? { protectedPipe } : {}) })
      if (!entry.valid()) throw Object.assign(new RunnerError('CANCELLED'), { processStarted: true, durationMs: result.durationMs, outputBytes: result.outputBytes, truncated: result.truncated })
      if (result.exitCode !== 0 && toolFailureCode(result.stdout, result.stderr) === 'AUTH_REQUIRED') this.remove(key)
      return result
    } catch (e) { if (signal.aborted || (e instanceof RunnerError && ['CANCELLED', 'TIMEOUT', 'PROCESS_SIGNAL'].includes(e.code))) this.remove(key); throw e }
    finally { this.active.delete(entry); settle() }
  }
}
