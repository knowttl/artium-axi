import { readFile } from 'node:fs/promises'
import { decode } from '@toon-format/toon'
import { z } from 'zod'
import { transferPreviewSchema, transferTool, transferWarningFor, type TransferScope } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { giteaTransferBytes } from '../../shared/gitea-writes.js'
import type { PreparedCall } from '../adapters/types.js'
import { ArtifactGenerationFailure, type ArtifactReservation, type NativeArtifactEvidence, type NativeArtifactIdentity } from '../artifacts.js'
import type { RunContext } from './run.js'
import { RunnerError, logRun, type Runner, type RunnerResult } from './runner.js'

const sha256Hex = z.string().regex(/^[a-f0-9]{64}$/), maxBytes = 50 * 1024 * 1024
const completionSchema = z.object({ id: z.string(), type: z.string(), output: z.string(), bytes: z.number().int().nonnegative(), auditId: z.uuid() })
const recordSchema = z.object({ kind: z.enum(['intent', 'outcome']), time: z.iso.datetime(), auditId: z.uuid(), intentKey: sha256Hex, profile: z.string(), operation: z.string(), target: sha256Hex, effect: z.literal('write'), result: z.enum(['SUCCESS', 'FAILED', 'NOT_SENT', 'OUTCOME_UNKNOWN']).optional(), status: z.number().int().optional() })
const confirmSchema = z.tuple([z.string(), z.string(), z.record(z.string(), z.string()), sha256Hex])
const dryRunSchema = z.object({ kind: z.literal('dry-run'), preview: z.object({ confirm: z.string(), warnings: z.array(z.string()) }) })
const giteaSchema = z.strictObject({ downloads: z.tuple([z.strictObject({ id: z.number(), name: z.string(), path: z.string(), bytes: z.number().int().nonnegative().max(giteaTransferBytes), sha256: sha256Hex, content_type: z.string() })]) })
const mgCompletion = z.strictObject({ path: z.string(), size: z.number().int().nonnegative().max(maxBytes), sha256: sha256Hex, contentType: z.string(), kind: z.string() })
const mgRecord = z.object({ id: z.uuid(), intentKey: z.string(), operation: z.string(), target: z.literal('[mail resource]'), method: z.literal('GET'), effect: z.literal('disruptive'), kind: z.enum(['intent', 'outcome']), outcome: z.literal('SUCCESS').optional() })
const ckptCompletion = z.strictObject({ path: z.string(), size: z.number().int().nonnegative().max(maxBytes), sha256: sha256Hex }), btCompletion = ckptCompletion.extend({ contentType: z.string() })
const failSchema = z.object({ error: z.object({ auditId: z.uuid(), code: z.string().optional(), status: z.number().optional(), keyLevel: z.string().optional() }) })

function nativeConfirmation(scope: TransferScope, output: string, confirm: string) {
  const c = confirmSchema.parse(JSON.parse(confirm))
  if (c[1] !== scope.selection.operation || c[2].output !== output || c[2].type !== scope.selection.type || c[2][scope.selection.operation === 'hash-download-bin' ? 'sha256' : 'id'] !== scope.selection.selector) throw new Error()
  return c
}

async function nativeJournal(path: string | undefined, scope: TransferScope, output: string, confirm: string, auditId: string) {
  const c = nativeConfirmation(scope, output, confirm)
  if (!path) throw new Error()
  const content = await readFile(path, 'utf8')
  if (!content.endsWith('\n')) throw new Error()
  const recs = content.trim().split('\n').map(l => recordSchema.parse(JSON.parse(l))).filter(r => r.auditId === auditId), [intent, outcome] = recs
  if (recs.length !== 2 || intent.kind !== 'intent' || intent.result !== undefined || intent.status !== undefined || outcome.kind !== 'outcome' || intent.intentKey !== outcome.intentKey || recs.some(r => r.operation !== scope.selection.operation || r.profile !== c[0] || r.target !== c[3])) throw new Error()
  return outcome
}

function nativeArgs(scope: TransferScope, output: string): string[] {
  const { operation: op, selector, type } = scope.selection, tool = transferTool(op)
  if (tool === 'gitea-axi') { const [o, r, ...p] = selector.split('/'), asset = p.pop()!; return [op.split('.')[1], 'download', '--repo', `${o}/${r}`, '--asset-id', asset, '--output', output, '--', p.join('/')] }
  if (tool === 'beyondtrust-axi') return [...op.split('.'), ...(op === 'api-definition.download' ? [] : [selector]), '--out', output]
  if (tool === 'mg-axi') { const [mb, msg, att] = selector.split('/'); return ['mail', att ? 'attachment' : 'message', att ? 'save' : 'export', '--mailbox', mb, '--id', msg, ...(att ? ['--attachment', att] : []), '--out', output] }
  if (tool === 'checkpoint-axi') { const [e, a] = selector.split('/'); return [op === 'email.download' ? 'email' : 'attachment', op === 'attachment.download-all' ? 'download-all' : 'download', e, ...(op === 'attachment.download' ? [a] : []), ...(type === 'original' ? ['--original'] : []), '--out', output] }
  return [op === 'hash-download-bin' ? 'hash' : 'report', 'file', selector, ...(op === 'hash-download-bin' ? [] : ['--type', type]), '--output', output]
}
const hostedConfirm = (s: TransferScope) => JSON.stringify([s.transferId, s.targetDigest, s.credentialRevision, s.selection, s.expiresAt])

export async function previewNativeArtifact(reservation: ArtifactReservation, runner: Runner, prepare: (args: string[]) => Promise<PreparedCall>, authorize: () => void, ctx: Pick<RunContext, 'signal' | 'requestId'>) {
  const { scope } = reservation, tool = transferTool(scope.selection.operation)
  return reservation.preview(async (output, signal) => {
    const profile = await prepare(nativeArgs(scope, output))
    if (tool !== 'hybrid-axi') {
      authorize()
      return transferPreviewSchema.parse({ transferId: scope.transferId, expiresAt: scope.expiresAt, targetDigest: scope.targetDigest, confirm: hostedConfirm(scope),
        warnings: ['mg-axi', 'beyondtrust-axi', 'gitea-axi'].includes(tool) ? [transferWarningFor(scope.selection.operation)]
          : ['Host-owned confirmation. Download once, save only; do not extract or execute. Native SHA-256 verification is mandatory; live scopes and email/ZIP hash availability remain unverified. ZIP responses may contain only some attachments.'] })
    }
    const res = await logRun({ requestId: ctx.requestId, tool }, () => runner.run(tool, scope.userId, profile.executable, profile.args, profile.environment, profile.secrets, { ...profile.limits, signal }, {}, profile.files, authorize))
    if (res.exitCode !== 0 || res.truncated.stdout || res.truncated.stderr) throw new ArtiumError('UNKNOWN_OUTCOME')
    try { const preview = dryRunSchema.parse(decode(res.stdout)).preview; nativeConfirmation(scope, output, preview.confirm); return transferPreviewSchema.parse({ ...preview, transferId: scope.transferId, expiresAt: scope.expiresAt, targetDigest: scope.targetDigest }) }
    catch { throw new ArtiumError('UNKNOWN_OUTCOME') }
  }, ctx.signal)
}

export async function executeNativeArtifact(reservation: ArtifactReservation, runner: Runner, prepare: (args: string[]) => Promise<PreparedCall>, confirm: string, authorize: () => void, ctx: Pick<RunContext, 'signal' | 'requestId'>) {
  const { scope } = reservation, tool = transferTool(scope.selection.operation)
  return reservation.execute(async (output, signal): Promise<NativeArtifactEvidence> => {
    let launched = false, result: RunnerResult | undefined, profile: PreparedCall | undefined
    const run = async (args: string[]) => {
      profile = await prepare(args)
      result = await logRun({ requestId: ctx.requestId, tool }, () => runner.run(tool, scope.userId, profile!.executable, profile!.args, profile!.environment, profile!.secrets, { ...profile!.limits, signal }, {}, profile!.files, () => { authorize(); launched = true }))
      if (result.exitCode !== 0 || result.timedOut || result.truncated.stdout || result.truncated.stderr) throw new ArtiumError('UNKNOWN_OUTCOME')
      return result
    }
    try {
      if (tool !== 'hybrid-axi' && confirm !== hostedConfirm(scope)) throw new ArtiumError('INVALID_INPUT')
      if (tool === 'gitea-axi') {
        const c = giteaSchema.parse(decode((await run(nativeArgs(scope, output))).stdout)).downloads[0]
        if (c.id !== Number(scope.selection.selector.split('/').at(-1)) || c.path !== output) throw new Error()
        return { archiveBytes: c.bytes, verifiedSha256: c.sha256, nativeAuditId: null, nativeJournalResult: null }
      }
      if (tool === 'mg-axi') {
        const c = mgCompletion.parse(decode((await run([...nativeArgs(scope, output), '--execute', '--confirm', scope.selection.selector.split('/').at(-1)!])).stdout))
        if (c.path !== output || c.kind !== scope.selection.type) throw new Error()
        const j = await readFile(profile!.environment.MG_AXI_WRITE_LOG, 'utf8')
        if (!j.endsWith('\n')) throw new Error()
        const recs = j.trim().split('\n').map(l => mgRecord.parse(JSON.parse(l))), [intent, outcome] = recs
        if (recs.length !== 2 || intent.kind !== 'intent' || intent.outcome !== undefined || outcome.kind !== 'outcome' || outcome.outcome !== 'SUCCESS' || intent.id !== outcome.id || intent.intentKey !== outcome.intentKey || recs.some(r => r.operation !== scope.selection.operation)) throw new Error()
        return { archiveBytes: c.size, verifiedSha256: c.sha256, nativeAuditId: intent.id, nativeJournalResult: 'SUCCESS' }
      }
      if (tool === 'checkpoint-axi' || tool === 'beyondtrust-axi') {
        const c = (tool === 'beyondtrust-axi' ? btCompletion : ckptCompletion).parse(decode((await run(nativeArgs(scope, output))).stdout))
        if (c.path !== output) throw new Error()
        return { archiveBytes: c.size, verifiedSha256: c.sha256, nativeAuditId: null, nativeJournalResult: null }
      }
      const c = completionSchema.parse(decode((await run([...nativeArgs(scope, output), '--execute', '--confirm', confirm])).stdout))
      if (c.id !== scope.selection.selector || c.type !== scope.selection.type || c.output !== output) throw new Error()
      const outcome = await nativeJournal(profile!.environment.HYBRID_AXI_WRITE_LOG, scope, output, confirm, c.auditId)
      if (outcome.result !== 'SUCCESS' || outcome.status === undefined || outcome.status < 200 || outcome.status >= 300) throw new Error()
      return { archiveBytes: c.bytes, nativeAuditId: c.auditId, nativeJournalResult: 'SUCCESS' }
    } catch (error) {
      let outcome: ArtifactGenerationFailure['outcome'] = (error instanceof RunnerError ? !error.processStarted : !launched) ? 'denied-not-sent' : 'native-outcome-unknown', evidence: NativeArtifactIdentity | undefined
      if (profile && result && result.exitCode !== 0 && !result.truncated.stdout) {
        try {
          const f = failSchema.parse(decode(result.stdout)), n = await nativeJournal(profile.environment.HYBRID_AXI_WRITE_LOG, scope, output, confirm, f.error.auditId)
          if (n.result === 'FAILED' && n.status !== undefined && n.status >= 300 && n.status <= 599) outcome = 'upstream-failure'
          if (n.result === 'NOT_SENT' && n.status === undefined) outcome = 'denied-not-sent'
          if (n.result) evidence = { nativeAuditId: f.error.auditId, nativeJournalResult: n.result }
          if (n.result === 'FAILED' && n.status === 403 && f.error.status === 403) error = new ArtiumError(f.error.code === 'KEY_LEVEL_RESTRICTED' && f.error.keyLevel === 'restricted' ? 'KEY_LEVEL_RESTRICTED' : 'PERMISSION_DENIED')
        } catch {}
      }
      throw new ArtifactGenerationFailure(outcome, error instanceof ArtiumError ? error : new ArtiumError('UNKNOWN_OUTCOME'), evidence)
    }
  }, ctx.signal)
}
