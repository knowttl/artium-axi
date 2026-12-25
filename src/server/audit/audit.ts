import type Database from 'better-sqlite3'
import { z } from 'zod'
import { transferAuditSchema, transferEvidenceSchema, type adminAuditQuerySchema, type adminAuditRecordSchema, type transferOutcomeSchema } from '../../shared/api.js'
import { diagnosticCode, structuredDiagnostic, type StructuredDiagnostic } from '../../shared/diagnostic.js'
import { ArtiumError, runtimeTlsDiagnostic, type Diagnostic, type ErrorCode } from '../../shared/errors.js'
import type { CompletedMutation } from '../../shared/mutation-outcome.js'
import type { RunAction } from '../adapters/run-journal.js'
import { safeDiagnostic } from '../health/diagnostic.js'
import type { RawApiCall } from '../policy/raw-api.js'
import type { ToolName } from '../store/credential-store.js'
import { stmt } from '../store/db.js'
import type { AdminAction } from './admin-actions.js'

export interface SensitiveArguments { flags: readonly string[]; positions: readonly number[] }
const safeText = (v: string) => { const s = v.replace(/[\x00-\x1f\x7f-\x9f]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`); return s.length > 512 ? `${s.slice(0, 509)}...` : s }
export function redactArguments(args: readonly string[], sensitive: SensitiveArguments): string[] {
  let hideNext = false
  return args.slice(0, 64).map((arg, i) => {
    const eq = arg.indexOf('='), flag = eq < 0 ? arg : arg.slice(0, eq), isSens = sensitive.flags.includes(flag)
    const hide = hideNext || sensitive.positions.includes(i); hideNext = isSens && eq < 0
    return hide ? '[redacted]' : isSens && eq >= 0 ? `${safeText(flag)}=[redacted]` : safeText(arg)
  })
}

export const settingChangeSchema = z.union([z.strictObject({ path: z.array(z.string()), before: z.json(), after: z.json() }), z.strictObject({ path: z.array(z.string()), added: z.array(z.json()), removed: z.array(z.json()) })])
export type SettingChange = z.infer<typeof settingChangeSchema>
export const settingsChangesArgumentsSchema = z.strictObject({ settings: z.array(settingChangeSchema) })
type Json = z.infer<ReturnType<typeof z.json>>
const isRec = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const shapeOf = (v: unknown) => v === undefined ? 'absent' : Array.isArray(v) ? 'list' : isRec(v) ? 'object' : 'value'
export function diffSettings(before: unknown, after: unknown, path: string[] = []): SettingChange[] {
  const [from, to] = [shapeOf(before), shapeOf(after)], shape = from === 'absent' ? to : to === 'absent' || from === to ? from : 'value'
  if ((from === 'absent' || to === 'absent') && (shape === 'object' || shape === 'list') && !Object.keys((from === 'absent' ? after : before) as object).length) return [{ path, before: (before ?? null) as Json, after: (after ?? null) as Json }]
  if (shape === 'object') { const [l, r] = [isRec(before) ? before : {}, isRec(after) ? after : {}]; return [...new Set([...Object.keys(l), ...Object.keys(r)])].sort().flatMap(k => diffSettings(l[k], r[k], [...path, k])) }
  if (shape === 'list') {
    const [l, r] = [(Array.isArray(before) ? before : []) as Json[], (Array.isArray(after) ? after : []) as Json[]]
    const only = (a: Json[], b: Json[]) => { const s = new Set(b.map(i => JSON.stringify(i))); return [...new Map(a.map(i => [JSON.stringify(i), i])).entries()].filter(([k]) => !s.has(k)).map(([, v]) => v) }
    const [added, removed] = [only(r, l), only(l, r)]; return added.length || removed.length ? [{ path, added, removed }] : []
  }
  return JSON.stringify(before) === JSON.stringify(after) ? [] : [{ path, before: (before ?? null) as Json, after: (after ?? null) as Json }]
}

interface Context { userId: string | null; delegationId?: string | null; tool: ToolName | null; credentialId?: string | null; instance?: string | null; requestId: string; clientAddress: string | null }
type Outcome = 'success' | 'failure' | ErrorCode
type Args = { args: readonly string[]; sensitive: SensitiveArguments }
type TestEv = { checkedAt: number | null; credentialRevision: number | null; errorCode: ErrorCode | null }
export type AuditEvent = Context & (
  | { event: 'protected-result'; outcome: 'success'; result: { id: string; operation: string; bytes: number; sha256: string } }
  | ({ event: 'upload'; outcome: 'success'; file: { name: string; size: number; sha256: string } } & Args)
  | ({ event: 'raw-api'; outcome: 'allowed' | 'refused'; route: string | null } & RawApiCall)
  | { event: 'raw-api-result'; outcome: 'success' | 'failure'; upstreamStatus: number | null; exitCode: number }
  | { event: 'transfer'; outcome: z.infer<typeof transferOutcomeSchema>; credentialRevision: number; transfer: z.infer<typeof transferAuditSchema> }
  | ({ event: 'run-start'; outcome: 'started' } & Args & Partial<TestEv>)
  | ({ event: 'run-terminal'; action?: RunAction; nativeAuditId?: string; completedMutation?: CompletedMutation; outcome: 'completed' | 'interrupted' | ErrorCode; exitCode: number | null; durationMs: number; outputBytes: { stdout: number | null; stderr: number | null }; errorCode?: string | null; failure?: { diagnostic: Diagnostic | undefined; secrets: readonly string[] } } & Partial<Omit<TestEv, 'errorCode'>>)
  | { event: 'denial'; outcome: ErrorCode }
  | { event: 'sign-in' | 'reauth' | 'password-change'; outcome: Outcome; authenticationMethod?: 'sso' | 'local' | 'break-glass'; providerId?: string; subject?: string }
  | { event: 'credential-issue'; outcome: Outcome | 'attempt' | 'preview'; targetId?: string }
  | { event: 'lockout' | 'token-reuse' | 'token-create' | 'token-exchange' | 'token-revoke' | 'delegation-access' | 'protected-result-take'; outcome: Outcome; targetId?: string }
  | { event: 'device-approve' | 'device-deny'; outcome: Outcome; requestingAddress: string }
  | { event: 'sign-out'; outcome: Outcome; action?: string; targetId?: string }
  | ({ event: 'credential-test' | 'health-check'; outcome: Outcome; action?: string } & TestEv)
  | { event: 'admin-change'; outcome: Outcome; action: AdminAction; targetId: string; subject?: string; settingsChanges?: SettingChange[]; requestingAddress?: string }
  | { event: 'tool-write-access'; outcome: Outcome; enabled: boolean; allowDeletes?: boolean; allowSecurityAdministration?: boolean; operations: string[]; unsupportedOperationCount: number }
  | { event: 'invite-create' | 'invite-resend' | 'invite-revoke'; outcome: Outcome; targetId: string }
  | { event: 'invite-claim' | 'identity-link'; outcome: Outcome; targetId: string; providerId: string; subject: string }
  | { event: 'role-sync'; outcome: Outcome; providerId: string; subject: string; added: string[]; removed: string[] }
  | { event: 'maintenance'; outcome: 'success'; cutoff: number; deletedCount: number }
)
export interface AuditRecord extends Pick<z.infer<typeof adminAuditRecordSchema>, 'transfer_id' | 'session_family_id' | 'transfer_operation' | 'artifact_type' | 'artifact_selector' | 'requested_target_digest' | 'archive_bytes' | 'archive_sha256' | 'native_audit_id' | 'native_journal_result' | 'client_save_outcome'> {
  id: number; occurred_at: number; event: AuditEvent['event']; user_id: string | null; tool: ToolName | null; arguments: string | null; request_id: string; exit_code: number | null; duration_ms: number | null; stdout_bytes: number | null; stderr_bytes: number | null; client_address: string | null; outcome: string; action: string | null; target_id: string | null; cutoff: number | null; deleted_count: number | null; checked_at: number | null; credential_revision: number | null; error_code: string | null; authentication_method: string | null; provider_id: string | null; subject: string | null; delegation_id?: string | null; credential_id?: string | null; instance?: string | null
}

const dayMs = 86400000, retentionMs = 90 * dayMs, diagnosticRetentionMs = 14 * dayMs, retentionBatch = 500
const COLS = ['occurred_at', 'event', 'user_id', 'tool', 'arguments', 'request_id', 'exit_code', 'duration_ms', 'stdout_bytes', 'stderr_bytes', 'client_address', 'outcome', 'action', 'target_id', 'cutoff', 'deleted_count', 'checked_at', 'credential_revision', 'error_code', 'authentication_method', 'provider_id', 'subject', 'transfer_id', 'session_family_id', 'transfer_operation', 'artifact_type', 'artifact_selector', 'requested_target_digest', 'archive_bytes', 'archive_sha256', 'native_audit_id', 'native_journal_result', 'client_save_outcome', 'delegation_id', 'credential_id', 'instance'] as const
const INSERT_SQL = `INSERT INTO audit (${COLS.join(', ')}) VALUES (${COLS.map(c => `@${c}`).join(', ')})`
const QUERY_FILTERS = [['requestId', 'request_id'], ['user', 'user_id'], ['tool', 'tool'], ['instance', 'instance'], ['event', 'event'], ['outcome', 'outcome'], ['errorCode', 'error_code'], ['delegationId', 'delegation_id']] as const

function serializeArgs(e: AuditEvent): string | null {
  switch (e.event) {
    case 'upload': return JSON.stringify({ command: redactArguments(e.args, e.sensitive), file: e.file })
    case 'protected-result': return JSON.stringify({ id: e.result.id, operation: e.result.operation, bytes: e.result.bytes, sha256: e.result.sha256 })
    case 'raw-api': return JSON.stringify({ method: e.method, path: e.path, query: e.query, decision: e.outcome, route: e.route, bodySha256: e.bodySha256, bodyBytes: e.bodyBytes })
    case 'raw-api-result': return JSON.stringify({ upstreamStatus: e.upstreamStatus, exitCode: e.exitCode })
    case 'run-start': return JSON.stringify(redactArguments(e.args, e.sensitive))
    case 'tool-write-access': return JSON.stringify({ enabled: e.enabled, operations: e.operations, ...(e.allowDeletes !== undefined ? { allowDeletes: e.allowDeletes } : {}), ...(e.allowSecurityAdministration !== undefined ? { allowSecurityAdministration: e.allowSecurityAdministration } : {}), unsupportedOperationCount: e.unsupportedOperationCount })
    case 'role-sync': return JSON.stringify({ added: e.added, removed: e.removed })
    case 'admin-change': return e.settingsChanges?.length ? JSON.stringify({ settings: e.settingsChanges }) : e.requestingAddress ? JSON.stringify({ requestingAddress: e.requestingAddress }) : null
    case 'device-approve': case 'device-deny': return JSON.stringify({ requestingAddress: e.requestingAddress })
    default: return null
  }
}
const ignoreStdoutError = () => {}, writeToStdout = (line: string) => { if (!process.stdout.listeners('error').includes(ignoreStdoutError)) process.stdout.on('error', ignoreStdoutError); process.stdout.write(line) }
export class Audit {
  constructor(private readonly db: Database.Database, private readonly clock: () => number = Date.now, private readonly stream: ((line: string) => void) | undefined = process.env.ARTIUM_AXI_AUDIT_STDOUT === '1' ? writeToStdout : undefined) {}
  record = (event: AuditEvent): AuditRecord => this.change(event, () => undefined).record
  runDiagnostic(requestId: string): StructuredDiagnostic | undefined {
    const row = stmt(this.db, 'SELECT diagnostic FROM run_diagnostics WHERE request_id = ? AND occurred_at > ?').get(requestId, this.clock() - diagnosticRetentionMs) as { diagnostic: string } | undefined; if (!row) return
    let detail: (Diagnostic & { runtimeTlsDiagnostic?: unknown }) | undefined; try { detail = JSON.parse(row.diagnostic) } catch {}
    return (detail && typeof detail === 'object' && 'runtimeTlsDiagnostic' in detail ? structuredDiagnostic(detail.runtimeTlsDiagnostic, 'structured') : safeDiagnostic(detail, [])) ?? { stage: 'tool run', message: 'Details unavailable.' }
  }
  query(input: z.infer<typeof adminAuditQuerySchema>): { records: AuditRecord[]; nextCursor: string | null } {
    const cursor = input.cursor?.split(':').map(Number), ceiling = cursor?.[0] ?? (stmt(this.db, 'SELECT COALESCE(MAX(id), 0) AS id FROM audit').get() as { id: number }).id
    const clauses = ['id <= @ceiling'], values: Record<string, string | number> = { ceiling, limit: input.limit + 1 }
    if (cursor) { clauses.push('(occurred_at < @time OR (occurred_at = @time AND id < @id))'); values.time = cursor[1]!; values.id = cursor[2]! }
    if (input.failed === '1') clauses.push("event = 'run-terminal' AND (exit_code IS NULL OR exit_code <> 0 OR outcome <> 'completed')")
    for (const [f, col] of QUERY_FILTERS) if (input[f] !== undefined) { clauses.push(`${col} = @${f}`); values[f] = input[f]! }
    for (const [f, op] of [['from', '>='], ['to', '<=']] as const) if (input[f] !== undefined) { clauses.push(`occurred_at ${op} @${f}`); values[f] = Date.parse(input[f]!) }
    const rows = stmt(this.db, `SELECT * FROM audit WHERE ${clauses.join(' AND ')} ORDER BY occurred_at DESC, id DESC LIMIT @limit`).all(values) as AuditRecord[]
    const records = rows.slice(0, input.limit).map(r => ({ ...r, error_code: diagnosticCode(r.error_code) })), last = records.at(-1)
    return { records, nextCursor: rows.length > input.limit ? `${ceiling}:${last!.occurred_at}:${last!.id}` : null }
  }
  change<T>(event: AuditEvent | AuditEvent[], mutation: () => T): { value: T; record: AuditRecord } {
    if (this.db.inTransaction) throw new ArtiumError('AUDIT_UNAVAILABLE')
    let result: { value: T; records: AuditRecord[] }, mutationFailed = false
    try { result = this.db.transaction(() => { let value: T; try { value = mutation() } catch (e) { mutationFailed = true; throw e }; return { value, records: (Array.isArray(event) ? event : [event]).map(i => this.insert(i)) } }).immediate() }
    catch (e) { if (mutationFailed) throw e; const f = new ArtiumError('AUDIT_UNAVAILABLE'); Object.defineProperty(f, 'cause', { value: e }); throw f }
    for (const r of result.records) try { this.stream?.(`${JSON.stringify(r)}\n`) } catch {}
    return { value: result.value, record: result.records[0]! }
  }
  recoverInterrupted(): number {
    const starts = stmt(this.db, "SELECT * FROM audit AS s WHERE event = 'run-start' AND NOT EXISTS (SELECT 1 FROM audit AS t WHERE t.event = 'run-terminal' AND t.request_id = s.request_id) ORDER BY id").all() as AuditRecord[]
    for (const s of starts) this.record({ event: 'run-terminal', userId: s.user_id, tool: s.tool, requestId: s.request_id, clientAddress: s.client_address, delegationId: s.delegation_id, credentialId: s.credential_id, instance: s.instance, outcome: 'interrupted', action: 'unknown', exitCode: null, durationMs: Math.max(0, this.clock() - s.occurred_at), outputBytes: { stdout: null, stderr: null }, credentialRevision: s.credential_revision, checkedAt: null, errorCode: null })
    return starts.length
  }
  recoverInterruptedTransfers(): number {
    const pending = stmt(this.db, "SELECT * FROM audit AS p WHERE event = 'transfer' AND outcome IN ('preview', 'ready') AND NOT EXISTS (SELECT 1 FROM audit AS l WHERE l.event = 'transfer' AND l.transfer_id = p.transfer_id AND l.id > p.id) ORDER BY id").all() as AuditRecord[]
    for (const p of pending) {
      const transfer = transferAuditSchema.parse(Object.fromEntries(Object.keys(transferAuditSchema.shape).map(k => [k, p[k as keyof AuditRecord]])))
      this.record({ event: 'transfer', userId: p.user_id, tool: p.tool, requestId: p.request_id, clientAddress: p.client_address, delegationId: p.delegation_id, outcome: 'interrupted', credentialRevision: p.credential_revision!, transfer: { ...transfer, archive_bytes: null, archive_sha256: null, client_save_outcome: 'unconfirmed' } })
    }
    return pending.length
  }
  maintain(): number {
    if (this.db.inTransaction) throw new ArtiumError('AUDIT_UNAVAILABLE')
    const now = this.clock(), cutoff = now - retentionMs; let total = 0, record: AuditRecord
    do {
      try {
        record = this.db.transaction(() => {
          stmt(this.db, 'DELETE FROM run_diagnostics WHERE occurred_at <= ?').run(now - diagnosticRetentionMs)
          const deletedCount = stmt(this.db, 'DELETE FROM audit WHERE id IN (SELECT id FROM audit WHERE occurred_at < ? ORDER BY occurred_at, id LIMIT ?)').run(cutoff, retentionBatch).changes
          for (const { id } of stmt(this.db, 'SELECT id FROM delegations WHERE expires_at < ? AND NOT EXISTS (SELECT 1 FROM audit WHERE audit.delegation_id = delegations.id) LIMIT ?').all(cutoff, retentionBatch) as { id: string }[]) {
            for (const f of stmt(this.db, 'SELECT id FROM session_families WHERE delegation_id = ?').all(id) as { id: string }[]) { for (const t of ['recent_auth_tickets', 'tokens', 'sessions']) stmt(this.db, `DELETE FROM ${t} WHERE family_id = ?`).run(f.id); stmt(this.db, 'DELETE FROM session_families WHERE id = ?').run(f.id) }
            stmt(this.db, 'DELETE FROM delegations WHERE id = ?').run(id)
          }
          return this.insert({ event: 'maintenance', userId: null, tool: null, requestId: `retention-${now}`, clientAddress: null, outcome: 'success', cutoff, deletedCount })
        }).immediate()
      } catch { throw new ArtiumError('AUDIT_UNAVAILABLE') }
      try { this.stream?.(`${JSON.stringify(record)}\n`) } catch {}; total += record.deleted_count!
    } while (record.deleted_count === retentionBatch)
    return total
  }
  private insert(e: AuditEvent): AuditRecord {
    const tr = e.event === 'transfer' ? transferAuditSchema.parse(e.transfer) : undefined
    if (tr) transferEvidenceSchema.parse({ outcome: e.outcome, archive: tr.archive_bytes === null ? null : { archiveBytes: tr.archive_bytes, archiveSha256: tr.archive_sha256 }, saveOutcome: tr.client_save_outcome })
    const term = e.event === 'run-terminal' ? e : undefined, test = ['health-check', 'credential-test', 'run-start', 'run-terminal'].includes(e.event) ? e as Extract<AuditEvent, { event: 'health-check' | 'credential-test' | 'run-start' | 'run-terminal' }> : undefined
    const row = {
      occurred_at: this.clock(), event: e.event, user_id: e.userId, tool: e.tool, arguments: serializeArgs(e), request_id: e.requestId,
      exit_code: term?.exitCode ?? null, duration_ms: term ? Math.round(term.durationMs) : null, stdout_bytes: term?.outputBytes.stdout ?? null, stderr_bytes: term?.outputBytes.stderr ?? null,
      client_address: e.clientAddress, outcome: e.outcome, action: ('action' in e ? e.action : null) ?? null, target_id: ('targetId' in e ? e.targetId : null) ?? null,
      cutoff: e.event === 'maintenance' ? e.cutoff : null, deleted_count: e.event === 'maintenance' ? e.deletedCount : null,
      checked_at: test?.checkedAt ?? null, credential_revision: e.event === 'transfer' ? e.credentialRevision : test?.credentialRevision ?? null,
      error_code: diagnosticCode(test?.errorCode), authentication_method: ('authenticationMethod' in e ? e.authenticationMethod : null) ?? null,
      provider_id: ('providerId' in e ? e.providerId : null) ?? null, subject: ('subject' in e ? e.subject : null) ?? null,
      transfer_id: tr?.transfer_id ?? null, session_family_id: tr?.session_family_id ?? null, transfer_operation: tr?.transfer_operation ?? null,
      artifact_type: tr?.artifact_type ?? null, artifact_selector: tr?.artifact_selector ?? null, requested_target_digest: tr?.requested_target_digest ?? null,
      archive_bytes: tr?.archive_bytes ?? null, archive_sha256: tr?.archive_sha256 ?? null, native_audit_id: tr?.native_audit_id ?? term?.nativeAuditId ?? null,
      native_journal_result: tr?.native_journal_result ?? (term?.completedMutation ? JSON.stringify(term.completedMutation) : null), client_save_outcome: tr?.client_save_outcome ?? null,
      delegation_id: e.delegationId ?? null, credential_id: e.credentialId ?? null, instance: e.instance ?? null,
    }
    const inserted = stmt(this.db, INSERT_SQL).run(row)
    if (term?.failure && (term.exitCode !== 0 || term.outcome !== 'completed')) {
      const detail = safeDiagnostic(term.failure.diagnostic, term.failure.secrets)
      if (detail) stmt(this.db, 'INSERT INTO run_diagnostics (request_id, occurred_at, diagnostic) VALUES (?, ?, ?)').run(e.requestId, row.occurred_at, JSON.stringify(detail[runtimeTlsDiagnostic] ? { runtimeTlsDiagnostic: detail } : detail))
    }
    return { id: Number(inserted.lastInsertRowid), ...row }
  }
}
