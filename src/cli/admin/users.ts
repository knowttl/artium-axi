import { z } from 'zod'
import { adminRoleRoutes, adminUserRoutes, accountSessionRoutes } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import { type AdminOutputGuard, readSecrets } from '../secrets.js'
import { browserIntakeFlag, browserSecretIntake, usesBrowserIntake } from './browser-intake.js'
import { computeChanges, computeListDelta, emitDryRun, emitNoOp, emitStructured, handleGroupHelp, parseCommandArgs } from './plan.js'

type AdminUserDetail = z.infer<typeof adminUserRoutes.get.response>
type AdminRole = z.infer<typeof adminRoleRoutes.get.response>

const usersHelpText = [
  'purpose: Manage Artium users, direct role assignments, passwords, and user sessions.',
  'usage: artium-axi admin users <list|show|create|update|roles|unlock|reset-password|archive|sessions|revoke-session|revoke-sessions> [options]',
  'commands[11]{command,purpose}:',
  '  list,"List and filter users."',
  '  show,"Show one user and effective tool grants."',
  '  create,"Create a local user with a temporary password."',
  '  update,"Update display name, enabled, administrator, or break-glass flags."',
  '  roles,"Add, remove, or set direct roles for a user."',
  '  unlock,"Clear lockout state for a user."',
  '  reset-password,"Reset a local user password."',
  '  archive,"Archive a user (Tier-3 destructive; requires --confirm <username>)."',
  '  sessions,"List active sessions for a user."',
  '  revoke-session,"Revoke one active session for a user."',
  '  revoke-sessions,"Revoke all active sessions for a user."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin users list',
].join('\n') + '\n'

const secretFlagSpec = {
  '--secret-file': 'repeatable',
  '--secrets-json-file': 'string',
  '--secret-stdin': 'string',
  '--secrets-json-stdin': 'boolean',
  '--secret-fd': 'repeatable',
  '--prompt-secrets': 'boolean',
  '--raw-secret': 'boolean',
} as const

async function fetchAllRoles(client: Client, ticket: string): Promise<AdminRole[]> {
  const roles: AdminRole[] = []
  let cursor: string | null = null
  while (true) {
    const query = cursor ? `?cursor=${encodeURIComponent(cursor)}&limit=100` : '?limit=100'
    const page = adminRoleRoutes.list.response.parse(
      await client.authenticated(`/v1/admin/roles${query}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }),
    )
    roles.push(...page.roles)
    if (!page.nextCursor) break
    cursor = page.nextCursor
  }
  return roles
}

function resolveRoleId(roles: readonly AdminRole[], selector: string): string {
  const match = roles.find(role => role.id === selector || role.name === selector)
  if (!match) {
    throw new ArtiumError('NOT_FOUND', `Role ${JSON.stringify(selector)} was not found.`, 'Run artium-axi admin roles list to see valid roles.')
  }
  return match.id
}

export async function resolveUser(client: Client, ticket: string, selector: string): Promise<AdminUserDetail> {
  const headers = { 'x-artium-reauth-ticket': ticket }
  if (z.uuid().safeParse(selector).success) {
    return adminUserRoutes.get.response.parse(
      await client.authenticated(`/v1/admin/users/${encodeURIComponent(selector)}`, 'GET', undefined, undefined, headers),
    )
  }
  let cursor: string | null = null
  const lowered = selector.toLowerCase()
  while (true) {
    const params = new URLSearchParams({ q: selector, limit: '100' })
    if (cursor) params.set('cursor', cursor)
    const page = adminUserRoutes.list.response.parse(
      await client.authenticated(`/v1/admin/users?${params.toString()}`, 'GET', undefined, undefined, headers),
    )
    const match = page.users.find(user => user.username.toLowerCase() === lowered)
    if (match) {
      return adminUserRoutes.get.response.parse(
        await client.authenticated(`/v1/admin/users/${encodeURIComponent(match.id)}`, 'GET', undefined, undefined, headers),
      )
    }
    if (!page.nextCursor) break
    cursor = page.nextCursor
  }
  throw new ArtiumError('NOT_FOUND', `User ${JSON.stringify(selector)} was not found.`, 'Run artium-axi admin users list to see existing users.')
}

async function readTemporaryPassword(
  parsed: ReturnType<typeof parseCommandArgs>,
  dryRun: boolean,
  guard: AdminOutputGuard,
): Promise<string | undefined> {
  const result = await readSecrets(
    [
      { name: 'temporaryPassword', label: 'Temporary password', required: true },
      { name: 'password', label: 'Temporary password', required: false },
    ],
    {
      secretFiles: parsed.repeatables.get('--secret-file'),
      secretsJsonFile: parsed.strings.get('--secrets-json-file'),
      secretStdin: parsed.strings.get('--secret-stdin'),
      secretsJsonStdin: parsed.booleans.has('--secrets-json-stdin'),
      secretFds: parsed.repeatables.get('--secret-fd'),
      promptSecrets: parsed.booleans.has('--prompt-secrets'),
      rawSecret: parsed.booleans.has('--raw-secret'),
      dryRun,
    },
  )
  guard.addSecrets(result.rawSecrets)
  const password = (result.values.temporaryPassword ?? result.values.password) as string | undefined
  if (result.values.temporaryPassword !== undefined && result.values.password !== undefined) {
    throw new ArtiumError('INVALID_INPUT', 'Supply only one of temporaryPassword or password.', 'Provide a single temporary password secret.')
  }
  return password
}

export async function adminUsersCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, {
    helpText: usersHelpText,
    usage: 'artium-axi admin users <list|show|create|update|roles|unlock|reset-password|archive|sessions|revoke-session|revoke-sessions> [options]',
  }, guard)) return
  const action = args[0]!
  const rest = args.slice(1)
  const authed = () => {
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    return { client, ticket, headers: { 'x-artium-reauth-ticket': ticket } }
  }

  if (action === 'list') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--q': 'string',
        '--source': 'string',
        '--status': 'string',
        '--role': 'string',
        '--cursor': 'string',
        '--limit': 'string',
        '--full': 'boolean',
      },
      usage: 'artium-axi admin users list [--q <text>] [--source local|sso] [--status enabled|disabled] [--role <role>] [--cursor <id>] [--limit <n>] [--full] [--json]',
    })
    if (parsed.help) { guard.write('stdout', `usage: artium-axi admin users list [--q <text>] [--source local|sso] [--status enabled|disabled] [--role <role>] [--cursor <id>] [--limit <n>] [--full] [--json]\n`); return }
    const { client, ticket, headers } = authed()
    const params = new URLSearchParams()
    if (parsed.strings.has('--q')) params.set('q', parsed.strings.get('--q')!)
    if (parsed.strings.has('--source')) params.set('source', parsed.strings.get('--source')!)
    if (parsed.strings.has('--status')) params.set('status', parsed.strings.get('--status')!)
    if (parsed.strings.has('--cursor')) params.set('cursor', parsed.strings.get('--cursor')!)
    if (parsed.strings.has('--limit')) params.set('limit', parsed.strings.get('--limit')!)
    if (parsed.strings.has('--role')) {
      const roles = await fetchAllRoles(client, ticket)
      params.set('role', resolveRoleId(roles, parsed.strings.get('--role')!))
    }
    const qs = params.toString()
    const page = adminUserRoutes.list.response.parse(
      await client.authenticated(`/v1/admin/users${qs ? `?${qs}` : ''}`, 'GET', undefined, undefined, headers),
    )
    if (parsed.json) {
      emitStructured(guard, page, true)
      return
    }
    const count = `${page.users.length} of ${page.totalCount} total`
    if (page.users.length === 0) {
      emitStructured(guard, { users: '0 matching users found', count }, false)
      return
    }
    const rows = parsed.booleans.has('--full')
      ? page.users
      : page.users.map(user => ({
        username: user.username,
        displayName: user.displayName,
        source: user.source,
        enabled: user.enabled,
        administrator: user.administrator,
      }))
    emitStructured(guard, { count, users: rows, ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}) }, false)
    return
  }

  if (action === 'show') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users show <user> [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users show <user> [--json]\n'); return }
    const { client, ticket } = authed()
    const user = await resolveUser(client, ticket, parsed.positionals[0]!)
    emitStructured(guard, user, parsed.json)
    return
  }

  if (action === 'create') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--username': 'string',
        '--display-name': 'string',
        '--administrator': 'boolean',
        '--role': 'repeatable',
        '--dry-run': 'boolean',
        ...secretFlagSpec,
        ...browserIntakeFlag,
      },
      usage: 'artium-axi admin users create --username <username> --display-name <name> [--administrator] [--role <role>]... (--secret-file temporaryPassword=<path> | --secret-stdin temporaryPassword | --secret-fd temporaryPassword=<fd> | --prompt-secrets | --browser-secret-intake) [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users create --username <username> --display-name <name> [--administrator] [--role <role>]... [--secret-file temporaryPassword=<path>] [--browser-secret-intake] [--dry-run] [--json]\n'); return }
    const username = parsed.strings.get('--username')
    const displayName = parsed.strings.get('--display-name')
    if (!username || !displayName) {
      throw new ArtiumError('INVALID_INPUT', '--username and --display-name are required.', 'Use artium-axi admin users create --username <username> --display-name <name> --secret-file temporaryPassword=<path>.')
    }
    const dryRun = parsed.booleans.has('--dry-run')
    const browser = usesBrowserIntake(parsed)
    const password = await readTemporaryPassword(parsed, dryRun, guard)
    if (!dryRun && !browser && !password) {
      throw new ArtiumError('INVALID_INPUT', 'A temporary password secret is required.', 'Pass --secret-file temporaryPassword=<path>, --secret-stdin temporaryPassword, --secret-fd temporaryPassword=<fd>, or --prompt-secrets.')
    }
    const { client, ticket, headers } = authed()
    const roleSelectors = parsed.repeatables.get('--role') ?? []
    const roleIds = roleSelectors.length ? (() => fetchAllRoles(client, ticket).then(all => roleSelectors.map(sel => resolveRoleId(all, sel))))() : Promise.resolve([] as string[])
    const resolvedRoles = [...new Set(await roleIds)]
    const administrator = parsed.booleans.has('--administrator')
    if (dryRun) {
      const changes = computeChanges(
        {},
        { username, displayName, administrator, roleIds: resolvedRoles },
        { temporaryPassword: password ? '[provided]' : '[required]' },
      )
      emitDryRun(guard, {
        action: 'create-user',
        target: username,
        changes,
        next: `artium-axi admin users create --username ${username} --display-name ${JSON.stringify(displayName)}${administrator ? ' --administrator' : ''}${roleSelectors.map(r => ` --role ${r}`).join('')} ${browser ? '--browser-secret-intake' : '--secret-file temporaryPassword=<path>'}`,
        json: parsed.json,
      })
      return
    }
    const created = adminUserRoutes.create.response.parse(
      browser
        ? await browserSecretIntake(client, headers, guard, { target: { kind: 'user-create' }, nonSecretFields: { username, displayName, administrator, roleIds: resolvedRoles } })
        : await client.authenticated('/v1/admin/users', 'POST', {
          username,
          displayName,
          temporaryPassword: password,
          administrator,
          roleIds: resolvedRoles,
        }, undefined, headers),
    )
    emitStructured(guard, { status: 'created', user: created }, parsed.json)
    return
  }

  if (action === 'update') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--display-name': 'string',
        '--enable': 'boolean',
        '--disable': 'boolean',
        '--admin': 'boolean',
        '--no-admin': 'boolean',
        '--break-glass': 'boolean',
        '--no-break-glass': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users update <user> [--display-name <name>] [--enable|--disable] [--admin|--no-admin] [--break-glass|--no-break-glass] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users update <user> [--display-name <name>] [--enable|--disable] [--admin|--no-admin] [--break-glass|--no-break-glass] [--dry-run] [--json]\n'); return }
    if (parsed.booleans.has('--enable') && parsed.booleans.has('--disable')) throw new ArtiumError('INVALID_INPUT', '--enable and --disable are mutually exclusive.')
    if (parsed.booleans.has('--admin') && parsed.booleans.has('--no-admin')) throw new ArtiumError('INVALID_INPUT', '--admin and --no-admin are mutually exclusive.')
    if (parsed.booleans.has('--break-glass') && parsed.booleans.has('--no-break-glass')) throw new ArtiumError('INVALID_INPUT', '--break-glass and --no-break-glass are mutually exclusive.')
    const patch: Record<string, unknown> = {}
    if (parsed.strings.has('--display-name')) patch.displayName = parsed.strings.get('--display-name')
    if (parsed.booleans.has('--enable')) patch.enabled = true
    if (parsed.booleans.has('--disable')) patch.enabled = false
    if (parsed.booleans.has('--admin')) patch.administrator = true
    if (parsed.booleans.has('--no-admin')) patch.administrator = false
    if (parsed.booleans.has('--break-glass')) patch.breakGlass = true
    if (parsed.booleans.has('--no-break-glass')) patch.breakGlass = false
    if (Object.keys(patch).length === 0) {
      throw new ArtiumError('INVALID_INPUT', 'Specify at least one field to update.', 'Valid update flags: --display-name, --enable, --disable, --admin, --no-admin, --break-glass, --no-break-glass.')
    }
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    const before = { displayName: current.displayName, enabled: current.enabled, administrator: current.administrator, breakGlass: current.breakGlass }
    const after = { ...before, ...patch }
    const changes = computeChanges(before, after)
    if (changes.length === 0) {
      emitNoOp(guard, { action: 'update-user', target: current.username, message: 'User already matches requested state.', json: parsed.json })
      return
    }
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'update-user',
        target: current.username,
        changes,
        next: `artium-axi admin users update ${current.username} ${rest.filter(a => a !== '--dry-run').join(' ')}`.trim(),
        json: parsed.json,
      })
      return
    }
    const updated = adminUserRoutes.patch.response.parse(
      await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}`, 'PATCH', {
        ...patch,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', user: updated }, parsed.json)
    return
  }

  if (action === 'roles') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--add': 'repeatable',
        '--remove': 'repeatable',
        '--set': 'repeatable',
        '--clear': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users roles <user> (--add <role>... | --remove <role>... | --set <role>... | --clear) [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users roles <user> (--add <role>... | --remove <role>... | --set <role>... | --clear) [--dry-run] [--json]\n'); return }
    const addRaw = parsed.repeatables.get('--add')
    const removeRaw = parsed.repeatables.get('--remove')
    const setRaw = parsed.booleans.has('--clear') ? [] : parsed.repeatables.get('--set')
    if (parsed.booleans.has('--clear') && parsed.repeatables.has('--set')) {
      throw new ArtiumError('INVALID_INPUT', '--clear cannot be combined with --set.')
    }
    computeListDelta([], { add: addRaw, remove: removeRaw, set: setRaw })
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    const allRoles = await fetchAllRoles(client, ticket)
    const resolveList = (items?: readonly string[]) => items?.map(item => resolveRoleId(allRoles, item))
    const delta = computeListDelta(current.directRoleIds, {
      add: resolveList(addRaw),
      remove: resolveList(removeRaw),
      set: resolveList(setRaw),
    })
    if (!delta.changed) {
      emitNoOp(guard, { action: 'assign-user-roles', target: current.username, message: 'Direct roles already match requested state.', json: parsed.json })
      return
    }
    const nameOfRole = (id: string) => allRoles.find(r => r.id === id)?.name ?? id
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'assign-user-roles',
        target: current.username,
        changes: computeChanges({ directRoles: current.directRoleIds.map(nameOfRole).sort() }, { directRoles: delta.next.map(nameOfRole).sort() }),
        next: `artium-axi admin users roles ${current.username} ${rest.filter(a => a !== '--dry-run').join(' ')}`.trim(),
        json: parsed.json,
      })
      return
    }
    const updated = adminUserRoutes.roles.response.parse(
      await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}/roles`, 'PUT', {
        roleIds: delta.next,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', user: updated }, parsed.json)
    return
  }

  if (action === 'unlock') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users unlock <user> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users unlock <user> [--dry-run] [--json]\n'); return }
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'unlock-user',
        target: current.username,
        changes: computeChanges({ failedAttempts: current.failedAttempts, lockedUntil: current.lockedUntil }, { failedAttempts: 0, lockedUntil: null }),
        next: `artium-axi admin users unlock ${current.username}`,
        json: parsed.json,
      })
      return
    }
    const updated = adminUserRoutes.unlock.response.parse(
      await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}/unlock`, 'POST', {}, undefined, headers),
    )
    emitStructured(guard, { status: 'unlocked', user: updated }, parsed.json)
    return
  }

  if (action === 'reset-password') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--dry-run': 'boolean', ...secretFlagSpec, ...browserIntakeFlag },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users reset-password <user> (--secret-file temporaryPassword=<path> | --secret-stdin temporaryPassword | --secret-fd temporaryPassword=<fd> | --prompt-secrets | --browser-secret-intake) [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users reset-password <user> [--secret-file temporaryPassword=<path>] [--browser-secret-intake] [--dry-run] [--json]\n'); return }
    const dryRun = parsed.booleans.has('--dry-run')
    const browser = usesBrowserIntake(parsed)
    const password = await readTemporaryPassword(parsed, dryRun, guard)
    if (!dryRun && !browser && !password) {
      throw new ArtiumError('INVALID_INPUT', 'A temporary password secret is required.', 'Pass --secret-file temporaryPassword=<path>, --secret-stdin temporaryPassword, --secret-fd temporaryPassword=<fd>, or --prompt-secrets.')
    }
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    if (dryRun) {
      emitDryRun(guard, {
        action: 'reset-user-password',
        target: current.username,
        changes: computeChanges({}, { mustChange: true }, { temporaryPassword: password ? '[provided]' : '[required]' }),
        next: `artium-axi admin users reset-password ${current.username} ${browser ? '--browser-secret-intake' : '--secret-file temporaryPassword=<path>'}`,
        json: parsed.json,
      })
      return
    }
    const updated = adminUserRoutes.reset.response.parse(
      browser
        ? await browserSecretIntake(client, headers, guard, { target: { kind: 'user-reset', userId: current.id }, nonSecretFields: {} })
        : await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}/password-reset`, 'POST', { temporaryPassword: password }, undefined, headers),
    )
    emitStructured(guard, { status: 'reset', user: updated }, parsed.json)
    return
  }

  if (action === 'archive') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--confirm': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users archive <user> --confirm <username> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users archive <user> --confirm <username> [--dry-run] [--json]\n'); return }
    const dryRun = parsed.booleans.has('--dry-run')
    const confirm = parsed.strings.get('--confirm')
    if (!dryRun && !confirm) {
      throw new ArtiumError('INVALID_INPUT', 'Archiving a user requires --confirm <username>.', `Re-run with --confirm ${parsed.positionals[0]} after confirming with the user.`)
    }
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    if (dryRun) {
      emitDryRun(guard, {
        action: 'archive-user',
        target: current.username,
        changes: computeChanges({ enabled: current.enabled, archived: current.archivedAt !== null }, { enabled: false, archived: true }),
        next: `artium-axi admin users archive ${current.username} --confirm ${current.username}`,
        json: parsed.json,
      })
      return
    }
    const archived = adminUserRoutes.archive.response.parse(
      await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}/archive`, 'POST', { expectedRevision: current.revision }, undefined, {
        ...headers,
        'x-artium-confirm-name': confirm!,
      }),
    )
    emitStructured(guard, { status: 'archived', user: archived }, parsed.json)
    return
  }

  if (action === 'sessions') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users sessions <user> [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users sessions <user> [--json]\n'); return }
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    const data = accountSessionRoutes.list.response.parse(
      await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}/sessions`, 'GET', undefined, undefined, headers),
    )
    if (parsed.json) { emitStructured(guard, data, true); return }
    emitStructured(guard, {
      user: current.username,
      count: `${data.sessions.length} of ${data.sessions.length} total`,
      sessions: data.sessions.length ? data.sessions : '0 active sessions found',
    }, false)
    return
  }

  if (action === 'revoke-session') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin users revoke-session <user> <session-id> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users revoke-session <user> <session-id> [--dry-run] [--json]\n'); return }
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    const sessionId = parsed.positionals[1]!
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'revoke-user-session',
        target: `${current.username}:${sessionId}`,
        changes: [{ field: 'session', before: 'active', after: 'revoked' }],
        next: `artium-axi admin users revoke-session ${current.username} ${sessionId}`,
        json: parsed.json,
      })
      return
    }
    await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}/sessions/${encodeURIComponent(sessionId)}/revoke`, 'POST', {}, undefined, headers)
    emitStructured(guard, { status: 'revoked', user: current.username, sessionId }, parsed.json)
    return
  }

  if (action === 'revoke-sessions') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin users revoke-sessions <user> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin users revoke-sessions <user> [--dry-run] [--json]\n'); return }
    const { client, ticket, headers } = authed()
    const current = await resolveUser(client, ticket, parsed.positionals[0]!)
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'revoke-user-sessions',
        target: current.username,
        changes: [{ field: 'sessions', before: 'active', after: 'all revoked' }],
        next: `artium-axi admin users revoke-sessions ${current.username}`,
        json: parsed.json,
      })
      return
    }
    await client.authenticated(`/v1/admin/users/${encodeURIComponent(current.id)}/sessions/revoke`, 'POST', {}, undefined, headers)
    emitStructured(guard, { status: 'revoked', user: current.username }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown admin users subcommand ${JSON.stringify(action.split('=')[0])}.`,
    'Valid subcommands: list, show, create, update, roles, unlock, reset-password, archive, sessions, revoke-session, revoke-sessions.',
  )
}
