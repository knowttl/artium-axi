import { setTimeout as delay } from 'node:timers/promises'
import { ArtiumError, errors, type ErrorCode } from '../../shared/errors.js'
import { intakePollResponseSchema, intakeStartResponseSchema, type IntakeCreate } from '../../shared/secret-intake.js'
import type { Client } from '../http.js'
import type { AdminOutputGuard } from '../secrets.js'
import type { ParsedCommandArgs } from './plan.js'

export const browserIntakeFlag = { '--browser-secret-intake': 'boolean' } as const

const otherSources = ['--secret-file', '--secrets-json-file', '--secret-stdin', '--secrets-json-stdin', '--secret-fd', '--prompt-secrets', '--raw-secret']

export function usesBrowserIntake(parsed: ParsedCommandArgs): boolean {
  if (!parsed.booleans.has('--browser-secret-intake')) return false
  const other = otherSources.find(flag => parsed.booleans.has(flag) || parsed.strings.has(flag) || parsed.repeatables.has(flag))
  if (other) throw new ArtiumError('INVALID_INPUT', `--browser-secret-intake cannot be combined with ${other}.`, 'Choose one secret source.')
  return true
}

export async function browserSecretIntake(client: Client, headers: Record<string, string>, guard: AdminOutputGuard, input: IntakeCreate): Promise<unknown> {
  const call = (path: string, body: unknown) => client.authenticated(`/v1/admin/secret-intake${path}`, 'POST', body, undefined, headers)
  const start = intakeStartResponseSchema.parse(await call('', input))
  if (start.verificationUri !== client.serverUrl + '/admin/secret-intake') throw new ArtiumError('INVALID_RESPONSE')
  const { intakeToken } = start
  guard.addSecrets([intakeToken])
  guard.write('stderr', `open: ${start.verificationUri}?code=${start.userCode}\ncode: ${start.userCode}\nexpires: ${new Date(start.expiresAt).toISOString()}\n`)
  const cancel = () => { void call('/cancel', { intakeToken }).catch(() => {}).finally(() => process.exit(130)) }
  process.once('SIGINT', cancel); process.once('SIGTERM', cancel)
  try {
    while (Date.now() <= start.expiresAt + 30_000) {
      await delay(start.intervalMs)
      let polled
      try { polled = intakePollResponseSchema.parse(await call('/poll', { intakeToken })) }
      catch (error) {
        if (error instanceof ArtiumError && error.code === 'INTAKE_POLL_LIMITED') continue
        throw error
      }
      if (polled.status === 'completed') return polled.result
      if (polled.status === 'failed') throw new ArtiumError(polled.errorCode && Object.hasOwn(errors, polled.errorCode) ? polled.errorCode as ErrorCode : 'INTERNAL_ERROR', 'Browser secret intake failed and nothing was saved.', 'Read the current state and start a new intake.')
      if (polled.status === 'cancelled') throw new ArtiumError('INTAKE_CODE_INVALID', 'Browser secret intake was cancelled.', 'Start a new intake.')
      if (polled.status === 'expired') break
    }
    throw new ArtiumError('INTAKE_CODE_EXPIRED')
  } finally {
    process.off('SIGINT', cancel); process.off('SIGTERM', cancel)
  }
}
