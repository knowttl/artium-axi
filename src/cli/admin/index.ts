import { ArtiumError } from '../../shared/errors.js'
import { Client } from '../http.js'
import type { ManagedSession } from '../managed-session.js'
import { adminReauthCommand, requireCachedReauthTicket } from '../reauth.js'
import { createAdminOutputGuard, rejectArgvSecrets } from '../secrets.js'
import { emitStructured, parseCommandArgs } from './plan.js'
import { adminRolesCommand } from './roles.js'
import { adminUsersCommand } from './users.js'

const adminHelpText = [
  'purpose: Administer Artium users, roles, and settings through audited APIs.',
  'usage: artium-axi admin [overview|reauth|users|roles] [options]',
  'commands[4]{command,purpose}:',
  '  overview,"Show admin summary counts, attention items, and next steps."',
  '  reauth,"Confirm administrator identity and manage the cached 15-minute reauth ticket."',
  '  users,"List, inspect, create, update, archive, unlock, and manage user roles and sessions."',
  '  roles,"List, inspect, create, rename, delete, and scope role grants."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin overview',
].join('\n') + '\n'

const overviewHelpText = [
  'purpose: Show admin summary counts, attention items, and contextual next commands.',
  'usage: artium-axi admin overview [--json]',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin overview',
].join('\n') + '\n'

interface OverviewResponse {
  summary: string
  counts: Record<string, number>
  attention: { title: string, text: string, action: string }[]
  attentionEmpty: string
  setupSummary: string
}

export async function adminCommand(
  args: string[],
  rawOutput: (stream: 'stdout' | 'stderr', text: string) => void,
  managed?: ManagedSession,
  environment = process.env,
): Promise<void> {
  if (managed) {
    throw new ArtiumError(
      'INVALID_INPUT',
      'Admin commands are unavailable in managed session mode.',
      'Run artium-axi admin with a full interactive session.',
    )
  }
  rejectArgvSecrets(args)
  const guard = createAdminOutputGuard([], rawOutput)
  const first = args[0]

  if (first === '--help' || first === '-h') {
    if (args.length > 1) {
      throw new ArtiumError('INVALID_INPUT', `Unexpected argument ${JSON.stringify(args[1])} for admin --help.`, 'Use artium-axi admin --help or artium-axi admin <subcommand> --help.')
    }
    guard.write('stdout', adminHelpText)
    return
  }

  const createClient = () => {
    const client = new Client(environment)
    try {
      const session = client.sessions.read()
      if (session?.status === 'authenticated') guard.addSecrets([session.accessToken, session.refreshToken])
    } catch {}
    return client
  }

  try {
    if (first === undefined || first === 'overview' || first === '--json') {
      const subArgs = first === 'overview' ? args.slice(1) : args
      const parsed = parseCommandArgs(subArgs, { flags: {}, usage: 'artium-axi admin overview [--json]' })
      if (parsed.help) {
        guard.write('stdout', overviewHelpText)
        return
      }
      const client = createClient()
      const ticket = requireCachedReauthTicket(client, guard, { environment })
      const data = await client.authenticated('/v1/admin/overview', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as OverviewResponse
      const next = [
        'artium-axi admin users list',
        'artium-axi admin roles list',
        'artium-axi admin reauth --status',
        'artium-axi admin reauth --clear',
      ]
      if (parsed.json) {
        emitStructured(guard, { ...data, next }, true)
      } else {
        emitStructured(guard, {
          summary: data.summary,
          setup: data.setupSummary,
          counts: data.counts,
          attention: data.attention.length ? data.attention.map(item => ({ title: item.title, text: item.text })) : data.attentionEmpty,
          next,
        }, false)
      }
      return
    }

    if (first === 'reauth') {
      const subArgs = args.slice(1)
      if (subArgs.includes('--help')) {
        await adminReauthCommand(subArgs, {} as Client, guard, { environment })
        return
      }
      if (subArgs.includes('--clear') && subArgs.every(token => token === '--clear' || token === '--json')) {
        await adminReauthCommand(subArgs, {} as Client, guard, { environment })
        return
      }
      await adminReauthCommand(subArgs, createClient(), guard, { environment })
      return
    }

    if (first === 'users') {
      await adminUsersCommand(args.slice(1), createClient, guard, environment)
      return
    }

    if (first === 'roles') {
      await adminRolesCommand(args.slice(1), createClient, guard, environment)
      return
    }

    const flag = first.split('=')[0]
    throw new ArtiumError(
      'INVALID_INPUT',
      `Unknown admin subcommand or flag ${JSON.stringify(flag)}.`,
      'Valid subcommands: overview, reauth, users, roles. Valid flags: --help, --json.',
    )
  } catch (error) {
    if (error instanceof ArtiumError && (guard.containsSecret(error.message) || guard.containsSecret(error.next))) {
      throw new ArtiumError('SECRET_IN_OUTPUT')
    }
    throw error
  }
}
