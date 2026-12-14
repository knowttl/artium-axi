import { setTimeout } from 'node:timers/promises'
import { devicePollResponseSchema, deviceStartResponseSchema, reauthResponseSchema, ssoReauthResponseSchema } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'
import type { Client } from './http.js'
import type { ManagedSession } from './managed-session.js'

export async function ssoReauth(client: Client, token: string, onApproval: (start: { verificationUri: string, userCode: string, expiresAt: number }) => void, managed?: ManagedSession): Promise<string> {
  const start = deviceStartResponseSchema.parse(await client.request('/v1/auth/reauth', 'POST', {}, token))
  if (start.verificationUri !== client.serverUrl + '/device') throw new ArtiumError('INVALID_RESPONSE')
  managed?.protect(start.deviceCode); onApproval(start); let proof: unknown
  while (Date.now() < start.expiresAt) {
    try { proof = ssoReauthResponseSchema.parse(await client.request('/v1/auth/reauth', 'POST', { deviceCode: start.deviceCode }, token)); if (reauthResponseSchema.safeParse(proof).success) break }
    catch (e) { if (!(e instanceof ArtiumError) || e.code !== 'DEVICE_POLL_LIMITED') throw e }
    await setTimeout(Math.min(start.intervalMs, Math.max(0, start.expiresAt - Date.now())))
  }
  const { ticket } = reauthResponseSchema.parse(proof); managed?.protect(ticket); return ticket
}

export async function ssoLogin(client: Client, managed?: ManagedSession) {
  const parsed = deviceStartResponseSchema.safeParse(await client.request('/v1/auth/device', 'POST', {}))
  if (!parsed.success || parsed.data.verificationUri !== client.serverUrl + '/device') throw new ArtiumError('INVALID_RESPONSE')
  const device = parsed.data; managed?.protect(device.deviceCode)
  process.stdout.write(`status: approval-required\nopen: ${JSON.stringify(device.verificationUri)}\ncode: ${device.userCode}\nexpires: ${new Date(device.expiresAt).toISOString()}\n`)
  process.stderr.write('Waiting for browser approval. Approve only the code shown on your own terminal.\n')
  while (Date.now() < device.expiresAt) {
    try {
      const res = devicePollResponseSchema.safeParse(await client.request('/v1/auth/device/poll', 'POST', { deviceCode: device.deviceCode }))
      if (!res.success || res.data.status === 'password-change-required') throw new ArtiumError('INVALID_RESPONSE')
      if (res.data.status === 'authenticated') {
        const s = res.data
        if (managed) await managed.emit(client.serverUrl, s); else await client.sessions.locked(async () => { client.sessions.write(s); client.sessions.writeClientConfig(client.caFile) })
        const msg = `status: authenticated\nsession-ends: ${new Date(s.familyExpiresAt).toISOString()}\nnext: artium-axi tools\n`
        managed ? managed.write('stdout', msg) : process.stdout.write(msg); return
      }
    } catch (e) { if (!(e instanceof ArtiumError) || e.code !== 'DEVICE_POLL_LIMITED') throw e }
    await setTimeout(Math.min(device.intervalMs, Math.max(0, device.expiresAt - Date.now())))
  }
  throw new ArtiumError('DEVICE_CODE_EXPIRED')
}
