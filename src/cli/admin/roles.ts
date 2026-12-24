import { z } from 'zod'
import { adminRoleRoutes } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import { computeChanges, emitDryRun, emitNoOp, emitStructured, handleGroupHelp, parseCommandArgs } from './plan.js'

type AdminRole = z.infer<typeof adminRoleRoutes.get.response>

const rolesHelpText = [
  'purpose: Manage Artium roles. Set what a role gives on its Access tab in the admin pages.',
  'usage: artium-axi admin roles <list|show|members|create|rename|delete> [options]',
  'commands[6]{command,purpose}:',
  '  list,"List roles."',
  '  show,"Show role detail and what it gives."',
  '  members,"List users assigned to a role."',
  '  create,"Create a new role."',
  '  rename,"Rename an existing role."',
  '  delete,"Delete a role (Tier-3 destructive; requires --confirm <name>)."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin roles list',
].join('\n') + '\n'

async function resolveRole(client: Client, ticket: string, selector: string): Promise<AdminRole> {
  const headers = { 'x-artium-reauth-ticket': ticket }
  if (z.uuid().safeParse(selector).success) {
    return adminRoleRoutes.get.response.parse(
      await client.authenticated(`/v1/admin/roles/${encodeURIComponent(selector)}`, 'GET', undefined, undefined, headers),
    )
  }
  let cursor: string | null = null
  while (true) {
    const query = cursor ? `?cursor=${encodeURIComponent(cursor)}&limit=100` : '?limit=100'
    const page = adminRoleRoutes.list.response.parse(
      await client.authenticated(`/v1/admin/roles${query}`, 'GET', undefined, undefined, headers),
    )
    const match = page.roles.find(role => role.name === selector)
    if (match) return match
    if (!page.nextCursor) break
    cursor = page.nextCursor
  }
  throw new ArtiumError('NOT_FOUND', `Role ${JSON.stringify(selector)} was not found.`, 'Run artium-axi admin roles list to see existing roles.')
}

export async function adminRolesCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, {
    helpText: rolesHelpText,
    usage: 'artium-axi admin roles <list|show|members|create|rename|delete> [options]',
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
      flags: { '--cursor': 'string', '--limit': 'string', '--full': 'boolean' },
      usage: 'artium-axi admin roles list [--cursor <id>] [--limit <n>] [--full] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles list [--cursor <id>] [--limit <n>] [--full] [--json]\n'); return }
    const { client, headers } = authed()
    const params = new URLSearchParams()
    if (parsed.strings.has('--cursor')) params.set('cursor', parsed.strings.get('--cursor')!)
    if (parsed.strings.has('--limit')) params.set('limit', parsed.strings.get('--limit')!)
    const qs = params.toString()
    const page = adminRoleRoutes.list.response.parse(
      await client.authenticated(`/v1/admin/roles${qs ? `?${qs}` : ''}`, 'GET', undefined, undefined, headers),
    )
    if (parsed.json) { emitStructured(guard, page, true); return }
    const count = `${page.roles.length} of ${page.roles.length} total`
    if (page.roles.length === 0) {
      emitStructured(guard, { roles: '0 matching roles found', count }, false)
      return
    }
    const rows = parsed.booleans.has('--full')
      ? page.roles
      : page.roles.map(role => ({
        name: role.name,
        tools: role.tools.length,
        writes: role.writeTools.length,
        rawApi: role.rawApiTools.length,
        revision: role.revision,
      }))
    emitStructured(guard, { count, roles: rows, ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}) }, false)
    return
  }

  if (action === 'show') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin roles show <role> [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles show <role> [--json]\n'); return }
    const { client, ticket } = authed()
    const role = await resolveRole(client, ticket, parsed.positionals[0]!)
    emitStructured(guard, role, parsed.json)
    return
  }

  if (action === 'members') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--cursor': 'string', '--limit': 'string' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin roles members <role> [--cursor <id>] [--limit <n>] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles members <role> [--cursor <id>] [--limit <n>] [--json]\n'); return }
    const { client, ticket, headers } = authed()
    const role = await resolveRole(client, ticket, parsed.positionals[0]!)
    const params = new URLSearchParams()
    if (parsed.strings.has('--cursor')) params.set('cursor', parsed.strings.get('--cursor')!)
    if (parsed.strings.has('--limit')) params.set('limit', parsed.strings.get('--limit')!)
    const qs = params.toString()
    const page = adminRoleRoutes.members.response.parse(
      await client.authenticated(`/v1/admin/roles/${encodeURIComponent(role.id)}/members${qs ? `?${qs}` : ''}`, 'GET', undefined, undefined, headers),
    )
    if (parsed.json) { emitStructured(guard, page, true); return }
    const count = `${page.users.length} of ${page.totalCount} total`
    emitStructured(guard, {
      role: role.name,
      count,
      members: page.users.length ? page.users.map(u => ({ username: u.username, displayName: u.displayName, enabled: u.enabled })) : '0 matching members found',
      ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}),
    }, false)
    return
  }

  if (action === 'create') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin roles create <name> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles create <name> [--dry-run] [--json]\n'); return }
    const name = parsed.positionals[0]!
    const { client, headers } = authed()
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'create-role',
        target: name,
        changes: computeChanges({}, { name }),
        next: `artium-axi admin roles create ${name}`,
        json: parsed.json,
      })
      return
    }
    const created = adminRoleRoutes.create.response.parse(
      await client.authenticated('/v1/admin/roles', 'POST', { name }, undefined, headers),
    )
    emitStructured(guard, { status: 'created', role: created }, parsed.json)
    return
  }

  if (action === 'rename') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--name': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin roles rename <role> --name <new-name> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles rename <role> --name <new-name> [--dry-run] [--json]\n'); return }
    const newName = parsed.strings.get('--name')
    if (!newName) throw new ArtiumError('INVALID_INPUT', '--name is required.', 'Use artium-axi admin roles rename <role> --name <new-name>.')
    const { client, ticket, headers } = authed()
    const current = await resolveRole(client, ticket, parsed.positionals[0]!)
    if (current.name === newName) {
      emitNoOp(guard, { action: 'rename-role', target: current.name, message: 'Role already has that name.', json: parsed.json })
      return
    }
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'rename-role',
        target: current.name,
        changes: computeChanges({ name: current.name }, { name: newName }),
        next: `artium-axi admin roles rename ${current.name} --name ${newName}`,
        json: parsed.json,
      })
      return
    }
    const updated = adminRoleRoutes.patch.response.parse(
      await client.authenticated(`/v1/admin/roles/${encodeURIComponent(current.id)}`, 'PATCH', {
        name: newName,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', role: updated }, parsed.json)
    return
  }

  if (action === 'delete') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--confirm': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin roles delete <role> --confirm <name> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles delete <role> --confirm <name> [--dry-run] [--json]\n'); return }
    const dryRun = parsed.booleans.has('--dry-run')
    const confirm = parsed.strings.get('--confirm')
    if (!dryRun && !confirm) {
      throw new ArtiumError('INVALID_INPUT', 'Deleting a role requires --confirm <name>.', `Re-run with --confirm ${parsed.positionals[0]} after confirming with the user.`)
    }
    const { client, ticket, headers } = authed()
    const current = await resolveRole(client, ticket, parsed.positionals[0]!)
    if (dryRun) {
      emitDryRun(guard, {
        action: 'delete-role',
        target: current.name,
        changes: [{ field: 'role', before: current.name, after: null }],
        next: `artium-axi admin roles delete ${current.name} --confirm ${current.name}`,
        json: parsed.json,
      })
      return
    }
    const result = adminRoleRoutes.delete.response.parse(
      await client.authenticated(`/v1/admin/roles/${encodeURIComponent(current.id)}`, 'DELETE', {
        expectedRevision: current.revision,
      }, undefined, { ...headers, 'x-artium-confirm-name': confirm! }),
    )
    emitStructured(guard, { status: 'deleted', ...result }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown admin roles subcommand ${JSON.stringify(action.split('=')[0])}.`,
    'Valid subcommands: list, show, members, create, rename, delete.',
  )
}
