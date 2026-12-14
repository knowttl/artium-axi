import { chmodSync, closeSync, existsSync, fchmodSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { encode } from '@toon-format/toon'
import { z } from 'zod'
import { deviceStartResponseSchema, reauthResponseSchema, ssoReauthResponseSchema } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import type { Client } from './http.js'
import { restrictWindowsAcl, sessionPath } from './session.js'
import { type AdminOutputGuard, promptSecret, readPrivateSecretFile, readSecretFromStream, rejectArgvSecrets } from './secrets.js'

const cachedReauthSchema = z.strictObject({
  ticket: z.string().min(1),
  expiresAt: z.number().int().positive(),
  serverUrl: z.string().min(1),
  loginGeneration: z.uuid(),
})

export type CachedReauth = z.infer<typeof cachedReauthSchema>

export function reauthPath(platform = process.platform, environment = process.env): string {
  return sessionPath(platform, environment).replace(/session\.json$/, 'reauth.json')
}

export function clearReauthTicket(environment = process.env, platform = process.platform): void {
  try { rmSync(reauthPath(platform, environment), { force: true }) }
  catch {}
}

export function writeReauthTicket(
  record: CachedReauth,
  environment = process.env,
  platform = process.platform,
  acl = restrictWindowsAcl,
): void {
  const file = reauthPath(platform, environment)
  const dir = dirname(file)
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (platform === 'win32') acl(dir, true)
    else chmodSync(dir, 0o700)
  } catch {
    throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE')
  }
  const parsed = cachedReauthSchema.parse(record)
  const temporary = join(dir, `.reauth-${randomUUID()}.tmp`)
  try {
    const fd = openSync(temporary, 'wx', 0o600)
    try {
      if (platform === 'win32') acl(temporary, false)
      else fchmodSync(fd, 0o600)
      writeFileSync(fd, JSON.stringify(parsed))
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(temporary, file)
  } catch {
    throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE')
  } finally {
    rmSync(temporary, { force: true })
  }
}

export function readCachedReauthTicket(
  client: Client,
  options: { environment?: NodeJS.ProcessEnv, platform?: NodeJS.Platform, now?: number, acl?: typeof restrictWindowsAcl } = {},
): { ticket: string, expiresAt: number } | undefined {
  const environment = options.environment ?? process.env
  const platform = options.platform ?? process.platform
  const acl = options.acl ?? restrictWindowsAcl
  const now = options.now ?? Date.now()
  const file = reauthPath(platform, environment)
  if (!existsSync(file)) return undefined
  const drop = () => {
    try { rmSync(file, { force: true }) } catch {}
    return undefined
  }
  try {
    if (platform === 'win32') acl(file, false)
    const stat = statSync(file)
    if (!stat.isFile()) return drop()
    if (platform !== 'win32') {
      if ((stat.mode & 0o777) !== 0o600 || (statSync(dirname(file)).mode & 0o777) !== 0o700) return drop()
    }
    const parsed = cachedReauthSchema.safeParse(JSON.parse(readFileSync(file, 'utf8')))
    if (!parsed.success) return drop()
    const session = client.sessions.read()
    if (!session || parsed.data.serverUrl !== client.serverUrl || parsed.data.loginGeneration !== session.loginGeneration || parsed.data.expiresAt <= now) {
      return drop()
    }
    return { ticket: parsed.data.ticket, expiresAt: parsed.data.expiresAt }
  } catch {
    return drop()
  }
}

export function requireCachedReauthTicket(
  client: Client,
  guard?: AdminOutputGuard,
  options?: { environment?: NodeJS.ProcessEnv, platform?: NodeJS.Platform, now?: number },
): string {
  const cached = readCachedReauthTicket(client, options)
  if (!cached) {
    throw new ArtiumError(
      'REAUTH_REQUIRED',
      'Recent administrator identity confirmation is required.',
      'Run artium-axi admin reauth --sso or artium-axi admin reauth --password-file <path>.',
    )
  }
  guard?.addSecrets([cached.ticket])
  return cached.ticket
}

const reauthHelpText = [
  'purpose: Confirm administrator identity and cache the 15-minute reauth ticket.',
  'usage: artium-axi admin reauth (--sso | --password-file <path> | --password-stdin | --prompt-secrets | --status | --clear) [--json]',
  'flags[8]:',
  '  - "--help (show help)"',
  '  - "--sso (confirm identity through browser SSO /device flow)"',
  '  - "--password-file <path> (read local admin password from a private 0600 file)"',
  '  - "--password-stdin (read local admin password from piped stdin)"',
  '  - "--prompt-secrets (prompt for local admin password on a TTY)"',
  '  - "--status (show remaining TTL of cached ticket without printing the ticket)"',
  '  - "--clear (delete cached reauth.json immediately)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin reauth --status',
].join('\n') + '\n'

const validReauthFlags = ['--help', '--sso', '--password-file', '--password-stdin', '--prompt-secrets', '--status', '--clear', '--json']

function emit(guard: AdminOutputGuard, payload: Record<string, unknown>, json: boolean): void {
  guard.write('stdout', (json ? JSON.stringify(payload) : encode(payload)) + '\n')
}

export async function adminReauthCommand(
  args: string[],
  clientOrFactory: Client | (() => Client),
  guard: AdminOutputGuard,
  options: {
    environment?: NodeJS.ProcessEnv
    platform?: NodeJS.Platform
    stdin?: NodeJS.ReadableStream & { isTTY?: boolean, setRawMode?: (mode: boolean) => void, pause?: () => void, resume?: () => void }
    stderr?: NodeJS.WritableStream & { isTTY?: boolean }
    pollDelay?: (ms: number) => Promise<void>
  } = {},
): Promise<void> {
  rejectArgvSecrets(args)
  const environment = options.environment ?? process.env
  const platform = options.platform ?? process.platform
  const seen = new Set<string>()
  let passwordFile: string | undefined
  let json = false
  let help = false
  for (let index = 0; index < args.length; index++) {
    const token = args[index]
    const flag = token.split('=')[0]
    if (!validReauthFlags.includes(flag) || seen.has(flag)) {
      throw new ArtiumError(
        'INVALID_INPUT',
        `Unknown or duplicate flag ${JSON.stringify(flag)} for admin reauth.`,
        `Valid flags: ${validReauthFlags.join(', ')}.`,
      )
    }
    seen.add(flag)
    if (flag === '--json') json = true
    else if (flag === '--help') help = true
    else if (flag === '--password-file') {
      const hasEq = token.includes('=')
      const value = hasEq ? token.slice(token.indexOf('=') + 1) : args[++index]
      if (!value || (!hasEq && value.startsWith('-'))) {
        throw new ArtiumError('INVALID_INPUT', 'Missing value for --password-file.', `Valid flags: ${validReauthFlags.join(', ')}.`)
      }
      passwordFile = value
    } else if (token.includes('=')) {
      throw new ArtiumError('INVALID_INPUT', `Unexpected value for ${JSON.stringify(flag)}.`, `Valid flags: ${validReauthFlags.join(', ')}.`)
    }
  }
  if (help) {
    guard.write('stdout', reauthHelpText)
    return
  }
  const modes = ['--sso', '--password-file', '--password-stdin', '--prompt-secrets', '--status', '--clear'].filter(mode => seen.has(mode))
  if (modes.length !== 1) {
    throw new ArtiumError(
      'INVALID_INPUT',
      'Choose exactly one reauth mode.',
      `Valid flags: ${validReauthFlags.join(', ')}.`,
    )
  }

  if (seen.has('--clear')) {
    clearReauthTicket(environment, platform)
    emit(guard, { status: 'cleared' }, json)
    return
  }

  const client = typeof clientOrFactory === 'function' ? clientOrFactory() : clientOrFactory

  if (seen.has('--status')) {
    const cached = readCachedReauthTicket(client, { environment, platform })
    if (!cached) {
      emit(guard, { status: 'none', next: 'artium-axi admin reauth --sso' }, json)
      return
    }
    guard.addSecrets([cached.ticket])
    const remainingSeconds = Math.max(0, Math.floor((cached.expiresAt - Date.now()) / 1000))
    emit(guard, { status: 'active', expiresAt: new Date(cached.expiresAt).toISOString(), remainingSeconds }, json)
    return
  }

  const session = await client.freshSession()
  guard.addSecrets([session.accessToken, session.refreshToken])

  let proof: unknown
  if (seen.has('--sso')) {
    const start = deviceStartResponseSchema.parse(await client.request('/v1/auth/reauth', 'POST', {}, session.accessToken))
    if (start.verificationUri !== client.serverUrl + '/device') throw new ArtiumError('INVALID_RESPONSE')
    guard.addSecrets([start.deviceCode])
    emit(guard, {
      status: 'approval-required',
      open: start.verificationUri,
      code: start.userCode,
      expiresAt: new Date(start.expiresAt).toISOString(),
    }, json)
    const wait = options.pollDelay ?? (ms => delay(ms))
    while (Date.now() < start.expiresAt) {
      try {
        const response = ssoReauthResponseSchema.parse(await client.request('/v1/auth/reauth', 'POST', { deviceCode: start.deviceCode }, session.accessToken))
        if (reauthResponseSchema.safeParse(response).success) {
          proof = response
          break
        }
      } catch (error) {
        if (!(error instanceof ArtiumError) || error.code !== 'DEVICE_POLL_LIMITED') throw error
      }
      await wait(Math.min(start.intervalMs, Math.max(0, start.expiresAt - Date.now())))
    }
    if (!proof) throw new ArtiumError('DEVICE_CODE_EXPIRED')
  } else {
    let password: string
    if (passwordFile !== undefined) {
      password = readPrivateSecretFile(passwordFile)
    } else if (seen.has('--password-stdin')) {
      password = await readSecretFromStream(options.stdin ?? process.stdin)
    } else {
      password = await promptSecret('Password', { stdin: options.stdin, stderr: options.stderr })
    }
    guard.addSecrets([password])
    proof = await client.request('/v1/auth/reauth', 'POST', { password }, session.accessToken)
  }

  const { ticket, expiresAt } = reauthResponseSchema.parse(proof)
  guard.addSecrets([ticket])
  writeReauthTicket({ ticket, expiresAt, serverUrl: client.serverUrl, loginGeneration: session.loginGeneration }, environment, platform)
  const remainingSeconds = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000))
  emit(guard, { status: 'authenticated', expiresAt: new Date(expiresAt).toISOString(), remainingSeconds }, json)
}
