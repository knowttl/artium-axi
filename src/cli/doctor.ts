import { meResponseSchema, toolsResponseSchema } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'
import { Client } from './http.js'
import { sessionExpiryView } from './views.js'

export async function doctor(createClient = (deadline: number) => new Client(process.env, undefined, deadline), write = (t: string) => { process.stdout.write(t) }): Promise<void> {
  let failure: ArtiumError | undefined, client: Client, addressOk = false, versionOk = true, versionError: ArtiumError | undefined, tokenOk = false, tokenError: ArtiumError | undefined, tokenDetail: string | undefined
  const line = (name: string, pass: boolean, detail?: string, error?: ArtiumError) => { if (!pass) failure ??= error ?? new ArtiumError('INVALID_RESPONSE'); write(`${pass ? 'pass' : 'fail'}: ${name}${detail ? ` (${detail})` : ''}\n`) }
  try { client = createClient(5_000) } catch (e) { for (const n of ['server address', 'certificate', 'token', 'CLI version']) line(n, false, 'CLIENT_CONFIG_INVALID'); throw e }
  try {
    const live = await client.request('/health/live', 'GET'); addressOk = !!live && typeof live === 'object' && 'status' in live && live.status === 'ok'
    line('server address', addressOk, client.serverUrlSource); line('certificate', client.certificateVerified, client.certificateVerified ? undefined : 'test HTTP', new ArtiumError('CLIENT_CONFIG_INVALID'))
  } catch (e) {
    const c = e instanceof ArtiumError ? e : new ArtiumError('INVALID_RESPONSE')
    line('server address', c.code === 'CERTIFICATE_INVALID', `${client.serverUrlSource}: ${c.code}`, c); line('certificate', client.certificateVerified, client.certificateVerified ? undefined : c.code, c)
  }
  if (!addressOk && failure) throw failure
  try { await client.request('/v1/me', 'GET') } catch (e) { versionOk = e instanceof ArtiumError && e.code === 'TOKEN_INVALID'; if (!versionOk) versionError = e instanceof ArtiumError ? e : new ArtiumError('INVALID_RESPONSE') }
  try { const p = meResponseSchema.safeParse(await client.authenticated('/v1/me', 'GET')); tokenOk = p.success; if (p.success) tokenDetail = `session expires ${sessionExpiryView(p.data.sessionExpiresAt)}` } catch (e) { tokenError = e instanceof ArtiumError ? e : new ArtiumError('INVALID_RESPONSE') }
  line('token', tokenOk, tokenDetail, tokenError); line('CLI version', versionOk, undefined, versionError)
  if (tokenOk && versionOk) {
    try {
      const p = toolsResponseSchema.safeParse(await client.authenticated('/v1/tools', 'GET')); if (!p.success) throw new ArtiumError('INVALID_RESPONSE')
      for (const t of p.data.tools) {
        if (t.name === 'ssh-axi' && t.status === 'unknown') { write('pass: ssh-axi configuration (authentication not checked; run artium-axi ssh-axi doctor <host> per host)\n'); continue }
        if (t.status === 'checking') { write(`pass: ${t.name} (checking)\n`); continue }
        line(t.name, t.status === 'ok', t.status === 'error' && t.errorCode ? `${t.status}: ${t.errorCode}` : t.status, new ArtiumError(t.status === 'unconfigured' ? 'CREDENTIAL_NOT_CONFIGURED' : t.status === 'error' ? t.errorCode ?? 'TOOL_FAILED' : t.status === 'disabled' ? 'TOOL_DISABLED' : 'SERVER_UNAVAILABLE'))
      }
    } catch (e) { const c = e instanceof ArtiumError ? e : new ArtiumError('INVALID_RESPONSE'); line('tools', false, c.code, c) }
  }
  if (failure) throw failure
}
