import { createHash } from 'node:crypto'
import { encode } from '@toon-format/toon'
import { ZodError } from 'zod'
import { meResponseSchema, transferExecuteSchema, transferLimits, transferPrepareSchema, transferPreviewSchema, transferRoutesFor, transferTool, transferStatusSchema, transferWarningFor } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'
import { artifactDestination, assertArtifactPlatform } from './artifact-save.js'
import { ssoReauth } from './device.js'
import { Client } from './http.js'
import type { ManagedSession } from './managed-session.js'

export async function download(args: string[], output: (text: string) => void, managed?: ManagedSession, platform: NodeJS.Platform = process.platform) {
  assertArtifactPlatform(platform)
  const announce = (v: Record<string, unknown>) => { const t = encode(v) + '\n'; managed ? managed.notice(t) : output(t) }
  announce({ warning: transferWarningFor(args[args.indexOf('--operation') + 1] ?? '') })
  const flags = new Map<string, string>(); for (let i = 0; i < args.length; i++) flags.set(args[i], args[i] === '--execute' || args[i] === '--sso' ? 'true' : args[++i])
  const destination = flags.get('--destination') ?? '', input = transferPrepareSchema.safeParse({ selection: { operation: flags.get('--operation'), selector: flags.get('--selector'), type: flags.get('--type') }, targetDigest: createHash('sha256').update(destination).digest('hex') })
  if (!input.success || !destination) throw new ArtiumError('INVALID_INPUT')
  const routes = transferRoutesFor(transferTool(input.data.selection.operation)), execute = flags.has('--execute')
  if (execute !== flags.has('--transfer') || execute !== flags.has('--confirm')) throw new ArtiumError('INVALID_INPUT')
  let execution: ReturnType<typeof transferExecuteSchema.parse> | undefined
  if (execute) { const p = transferExecuteSchema.safeParse({ ...input.data, transferId: flags.get('--transfer'), execute: true, confirm: flags.get('--confirm') }); if (!p.success) throw new ArtiumError('INVALID_INPUT'); execution = p.data }
  const client = new Client(process.env, managed), local = await artifactDestination(destination), interrupt = () => client.cancel()
  process.once('SIGINT', interrupt); process.once('SIGTERM', interrupt)
  try {
    await client.transferSession(async token => {
      let ticket = ''
      if (flags.has('--sso')) { if ('delegation' in meResponseSchema.parse(await client.request('/v1/me', 'GET', undefined, token))) throw new ArtiumError('INVALID_INPUT'); ticket = await ssoReauth(client, token, s => announce({ status: 'approval-required', open: s.verificationUri, code: s.userCode, expiresAt: s.expiresAt }), managed) }
      const request = (p: string, body: unknown) => client.request(p, 'POST', body, token, false, ticket ? { 'x-artium-reauth-ticket': ticket } : undefined)
      if (!execution) {
        const preview = transferPreviewSchema.parse(await request(routes.prepare.path, input.data)); if (preview.targetDigest !== input.data.targetDigest) throw new ArtiumError('INVALID_RESPONSE')
        announce({ ...input.data.selection, destination, limits: transferLimits, ...preview, saveOutcome: 'unconfirmed', next: `Repeat this exact selection and destination with --transfer <transferId> --execute --confirm <exact confirm>${flags.has('--sso') ? ' --sso' : ''}. No automatic retries.` }); return
      }
      const retrieval = { ...input.data, transferId: execution.transferId }; let archive: NonNullable<ReturnType<typeof transferStatusSchema.parse>['archive']> | undefined, saved = false, receipt = 'unconfirmed'
      try {
        const pending = transferStatusSchema.parse(await request(routes.status.path, retrieval)); if (pending.transferId !== execution.transferId || pending.outcome !== 'preview' || pending.archive !== null) throw new ArtiumError('INVALID_RESPONSE')
        announce({ ...input.data.selection, destination, limits: transferLimits, expiresAt: pending.expiresAt, saveOutcome: 'unconfirmed' })
        const status = transferStatusSchema.parse(await request(routes.execute.path, execution)); if (status.transferId !== execution.transferId || status.expiresAt !== pending.expiresAt || status.outcome !== 'ready' || !status.archive) throw new ArtiumError('INVALID_RESPONSE')
        archive = status.archive; await client.artifact(routes.retrieve.path, retrieval, token, ticket, status.expiresAt, (r, s) => local.save(r, archive!, s)); saved = true; await local.close()
        try { await request(routes.receipt.path, { ...retrieval, archive, saveOutcome: 'verified-save' }); receipt = 'confirmed' } catch {}
      } catch (e) {
        if (archive && !saved) { try { await request(routes.receipt.path, { ...retrieval, archive, saveOutcome: 'save-failed' }) } catch {} }
        try { await request(routes.cancel.path, retrieval) } catch {}; throw e
      } finally { output(encode({ ...input.data.selection, destination, archiveBytes: archive?.archiveBytes ?? null, archiveSha256: archive?.archiveSha256 ?? null, saveOutcome: saved ? 'verified-save' : 'save-failed', receipt }) + '\n') }
    })
  } catch (e) { if (e instanceof ZodError) throw new ArtiumError('INVALID_RESPONSE'); throw e }
  finally { process.off('SIGINT', interrupt); process.off('SIGTERM', interrupt); await local.close() }
}
