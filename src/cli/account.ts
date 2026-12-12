import { z } from 'zod'
import { accountSessionRoutes } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import { Client } from './http.js'
import type { ManagedSession } from './managed-session.js'
import { createAdminOutputGuard, rejectArgvSecrets } from './secrets.js'
import { emitStructured, handleGroupHelp, parseCommandArgs } from './admin/plan.js'

const accountHelpText = [
  'purpose: Manage your own Artium account sessions.',
  'usage: artium-axi account sessions <list|revoke|revoke-all> [options]',
  'commands[3]{command,purpose}:',
  '  sessions list,"List your own active browser and CLI sessions."',
  '  sessions revoke,"Revoke one of your own active sessions by ID."',
  '  sessions revoke-all,"Revoke all of your own active sessions and clear local tokens."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi account sessions list',
].join('\n') + '\n'

export async function accountCommand(
  args: string[],
  rawOutput: (stream: 'stdout' | 'stderr', text: string) => void,
  managed?: ManagedSession,
  environment = process.env,
): Promise<void> {
  if (managed) {
    throw new ArtiumError(
      'INVALID_INPUT',
      'Account commands are unavailable in managed session mode.',
      'The caller manages session persistence and revocation.',
    )
  }
  rejectArgvSecrets(args)
  const guard = createAdminOutputGuard([], rawOutput)
  if (handleGroupHelp(args, {
    helpText: accountHelpText,
    usage: 'artium-axi account sessions <list|revoke|revoke-all> [options]',
  }, guard)) return
  const group = args[0]!
  if (group !== 'sessions') {
    throw new ArtiumError(
      'INVALID_INPUT',
      `Unknown account subcommand ${JSON.stringify(group.split('=')[0])}.`,
      'Valid subcommands: sessions. Valid flags: --help, --json.',
    )
  }
  if (handleGroupHelp(args.slice(1), {
    helpText: accountHelpText,
    usage: 'artium-axi account sessions <list|revoke|revoke-all> [options]',
  }, guard)) return
  const action = args[1]!

  const createClient = () => {
    const client = new Client(environment)
    try {
      const session = client.sessions.read()
      if (session?.status === 'authenticated') guard.addSecrets([session.accessToken, session.refreshToken])
    } catch {}
    return client
  }

  const rest = args.slice(2)
  if (action === 'list') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      usage: 'artium-axi account sessions list [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi account sessions list [--json]\n'); return }
    const client = createClient()
    const data = accountSessionRoutes.list.response.parse(await client.authenticated('/v1/account/sessions', 'GET'))
    if (parsed.json) { emitStructured(guard, data, true); return }
    emitStructured(guard, {
      count: `${data.sessions.length} of ${data.sessions.length} total`,
      sessions: data.sessions.length ? data.sessions : '0 active sessions found',
    }, false)
    return
  }

  if (action === 'revoke') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi account sessions revoke <session-id> [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi account sessions revoke <session-id> [--json]\n'); return }
    const sessionId = parsed.positionals[0]!
    if (!z.uuid().safeParse(sessionId).success) {
      throw new ArtiumError('INVALID_INPUT', `Invalid session ID ${JSON.stringify(sessionId)}.`, 'Run artium-axi account sessions list to find valid session IDs.')
    }
    const client = createClient()
    const before = accountSessionRoutes.list.response.parse(await client.authenticated('/v1/account/sessions', 'GET'))
    const revokingCurrent = before.sessions.some(session => session.id === sessionId && session.current)
    await client.authenticated(`/v1/account/sessions/${encodeURIComponent(sessionId)}/revoke`, 'POST', {})
    if (revokingCurrent) client.sessions.remove()
    emitStructured(guard, {
      status: 'revoked',
      sessionId,
      ...(revokingCurrent ? { localSessionCleared: true, next: 'artium-axi login --sso' } : {}),
    }, parsed.json)
    return
  }

  if (action === 'revoke-all') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      usage: 'artium-axi account sessions revoke-all [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi account sessions revoke-all [--json]\n'); return }
    const client = createClient()
    await client.authenticated('/v1/account/sessions/revoke', 'POST', {})
    client.sessions.remove()
    emitStructured(guard, {
      status: 'revoked-all',
      localSessionCleared: true,
      next: 'artium-axi login --sso',
    }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown account sessions subcommand ${JSON.stringify(action.split('=')[0])}.`,
    'Valid subcommands: list, revoke, revoke-all. Valid flags: --help, --json.',
  )
}
