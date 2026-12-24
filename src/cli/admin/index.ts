import { ArtiumError } from '../../shared/errors.js'
import { Client } from '../http.js'
import type { ManagedSession } from '../managed-session.js'
import { adminReauthCommand, requireCachedReauthTicket } from '../reauth.js'
import { createAdminOutputGuard, rejectArgvSecrets } from '../secrets.js'
import { AccessChangeClient, AccessPreviewed, accessChangeHelp, accessCommand, accessRun, emitAccessPreview } from './access-change.js'
import { adminAuditCommand } from './audit.js'
import { adminCertsCommand } from './certs.js'
import { adminInstancesCommand } from './instances.js'
import { emitStructured, handleGroupHelp, parseCommandArgs } from './plan.js'
import { adminRolesCommand } from './roles.js'
import { adminSshCommand } from './ssh.js'
import { adminSsoCommand } from './sso.js'
import { adminTokensCommand } from './tokens.js'
import { adminToolsCommand } from './tools.js'
import { adminUsersCommand } from './users.js'

const adminHelpText = [
  'purpose: Administer Artium tools, instances, certificates, users, roles, SSO, tokens, SSH, and audit logs through audited APIs.',
  'usage: artium-axi admin [overview|reauth|users|roles|tools|instances|certs|sso|tokens|ssh|audit] [options]',
  'commands[11]{command,purpose}:',
  '  overview,"Show admin summary counts, attention items, and next steps."',
  '  reauth,"Confirm administrator identity and manage the cached 15-minute reauth ticket."',
  '  users,"List, inspect, create, update, archive, unlock, and manage user sessions."',
  '  roles,"List, inspect, create, rename, and delete roles, and list their members."',
  '  tools,"List, inspect, discover schema, enable, configure writes and raw API, and test tools."',
  '  instances,"List, inspect, create, update, save credentials, delete, and test tool instances."',
  '  certs,"List, inspect, trust, adopt hostnames for, and remove trusted TLS certificates."',
  '  sso,"Manage SSO providers, role rules, and invitations."',
  '  tokens,"Manage delegated token policy and active delegated tokens."',
  '  ssh,"Manage SSH hosts, credentials, bindings, and SSH audit logs."',
  '  audit,"Query and export the global audit log."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'access: A command that changes access saves only with --access-fingerprint <fp>, printed by the same command with --dry-run.',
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
  await runAdminCommand(args, rawOutput, managed, environment)
  if (accessCommand(args).help) rawOutput('stdout', accessChangeHelp)
}

async function runAdminCommand(
  args: string[],
  rawOutput: (stream: 'stdout' | 'stderr', text: string) => void,
  managed: ManagedSession | undefined,
  environment: NodeJS.ProcessEnv,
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
  const access = accessCommand(args)
  args = access.args
  const run = accessRun(access.mode)
  const first = args[0]

  if (handleGroupHelp(args, {
    helpText: adminHelpText,
    usage: 'artium-axi admin [overview|reauth|users|roles|tools|instances|certs|sso|tokens|ssh|audit] [options]',
    allowEmpty: false,
  }, guard)) return

  const createClient = () => {
    const client = access.mode ? new AccessChangeClient(environment, access.mode) : new Client(environment)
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
      await adminReauthCommand(args.slice(1), createClient, guard, { environment })
      return
    }

    if (first === 'users') {
      await adminUsersCommand(args.slice(1), createClient, guard, environment, run)
      return
    }

    if (first === 'roles') {
      await adminRolesCommand(args.slice(1), createClient, guard, environment, run)
      return
    }

    if (first === 'tools') {
      await adminToolsCommand(args.slice(1), createClient, guard, environment, run)
      return
    }

    if (first === 'instances') {
      await adminInstancesCommand(args.slice(1), createClient, guard, environment, run)
      return
    }

    if (first === 'certs') {
      await adminCertsCommand(args.slice(1), createClient, guard, environment)
      return
    }

    if (first === 'sso') {
      await adminSsoCommand(args.slice(1), createClient, guard, environment, run)
      return
    }

    if (first === 'tokens') {
      await adminTokensCommand(args.slice(1), createClient, guard, environment)
      return
    }

    if (first === 'ssh') {
      await adminSshCommand(args.slice(1), createClient, guard, environment, run)
      return
    }

    if (first === 'audit') {
      await adminAuditCommand(args.slice(1), createClient, guard, environment)
      return
    }

    const flag = first.split('=')[0]
    throw new ArtiumError(
      'INVALID_INPUT',
      `Unknown admin subcommand or flag ${JSON.stringify(flag)}.`,
      'Valid subcommands: overview, reauth, users, roles, tools, instances, certs, sso, tokens, ssh, audit. Valid flags: --help, --json.',
    )
  } catch (error) {
    if (error instanceof AccessPreviewed && access.mode?.preview) { emitAccessPreview(guard, access.mode, error, args.includes('--json')); return }
    if (error instanceof ArtiumError && (guard.containsSecret(error.message) || guard.containsSecret(error.next))) {
      throw new ArtiumError('SECRET_IN_OUTPUT')
    }
    throw error
  }
}
