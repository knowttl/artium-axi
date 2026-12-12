import { z } from 'zod'
import { adminRoleRoutes, instanceNameSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import { computeChanges, computeListDelta, emitDryRun, emitNoOp, emitStructured, handleGroupHelp, parseCommandArgs } from './plan.js'

type AdminRole = z.infer<typeof adminRoleRoutes.get.response>

const rolesHelpText = [
  'purpose: Manage Artium roles, tool grants, instance scopes, raw API, and write permissions.',
  'usage: artium-axi admin roles <list|show|members|create|rename|delete|tools|instances|raw-api|writes> [options]',
  'commands[10]{command,purpose}:',
  '  list,"List roles."',
  '  show,"Show role detail and grants."',
  '  members,"List users assigned to a role."',
  '  create,"Create a new role."',
  '  rename,"Rename an existing role."',
  '  delete,"Delete a role (Tier-3 destructive; requires --confirm <name>)."',
  '  tools,"Add, remove, or set tools granted to a role."',
  '  instances,"Scope instances for a tool on a role (--all or --add/--remove/--set)."',
  '  raw-api,"Enable or disable Raw API access for a tool on a role."',
  '  writes,"Enable or disable write access for a tool on a role."',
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

function validateTools(values: readonly string[] | undefined): string[] | undefined {
  if (!values) return undefined
  for (const value of values) {
    if (!toolSchema.safeParse(value).success) {
      throw new ArtiumError('INVALID_INPUT', `Unknown tool ${JSON.stringify(value)}.`, `Valid tools: ${toolSchema.options.join(', ')}.`)
    }
  }
  return [...values]
}

function validateInstances(values: readonly string[] | undefined): string[] | undefined {
  if (!values) return undefined
  for (const value of values) {
    if (!instanceNameSchema.safeParse(value).success) {
      throw new ArtiumError('INVALID_INPUT', `Invalid instance name ${JSON.stringify(value)}.`, 'Use a valid instance name.')
    }
  }
  return [...values]
}

export async function adminRolesCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, {
    helpText: rolesHelpText,
    usage: 'artium-axi admin roles <list|show|members|create|rename|delete|tools|instances|raw-api|writes> [options]',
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

  if (action === 'tools') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--add': 'repeatable', '--remove': 'repeatable', '--set': 'repeatable', '--clear': 'boolean', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin roles tools <role> (--add <tool>... | --remove <tool>... | --set <tool>... | --clear) [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles tools <role> (--add <tool>... | --remove <tool>... | --set <tool>... | --clear) [--dry-run] [--json]\n'); return }
    if (parsed.booleans.has('--clear') && parsed.repeatables.has('--set')) {
      throw new ArtiumError('INVALID_INPUT', '--clear cannot be combined with --set.')
    }
    const add = validateTools(parsed.repeatables.get('--add'))
    const remove = validateTools(parsed.repeatables.get('--remove'))
    const set = parsed.booleans.has('--clear') ? [] : validateTools(parsed.repeatables.get('--set'))
    computeListDelta([], { add, remove, set })
    const { client, ticket, headers } = authed()
    const current = await resolveRole(client, ticket, parsed.positionals[0]!)
    const delta = computeListDelta(current.tools, { add, remove, set })
    if (!delta.changed) {
      emitNoOp(guard, { action: 'replace-role-tools', target: current.name, message: 'Role tools already match requested state.', json: parsed.json })
      return
    }
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'replace-role-tools',
        target: current.name,
        changes: computeChanges({ tools: [...current.tools].sort() }, { tools: delta.next }),
        next: `artium-axi admin roles tools ${current.name} ${rest.filter(a => a !== '--dry-run').join(' ')}`.trim(),
        json: parsed.json,
      })
      return
    }
    const updated = adminRoleRoutes.tools.response.parse(
      await client.authenticated(`/v1/admin/roles/${encodeURIComponent(current.id)}/tools`, 'PUT', {
        tools: delta.next,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', role: updated }, parsed.json)
    return
  }

  if (action === 'instances') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--all': 'boolean', '--add': 'repeatable', '--remove': 'repeatable', '--set': 'repeatable', '--dry-run': 'boolean' },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin roles instances <role> <tool> (--all | --add <name>... | --remove <name>... | --set <name>...) [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin roles instances <role> <tool> (--all | --add <name>... | --remove <name>... | --set <name>...) [--dry-run] [--json]\n'); return }
    const tool = parsed.positionals[1]!
    if (!toolSchema.safeParse(tool).success) {
      throw new ArtiumError('INVALID_INPUT', `Unknown tool ${JSON.stringify(tool)}.`, `Valid tools: ${toolSchema.options.join(', ')}.`)
    }
    const all = parsed.booleans.has('--all')
    const add = validateInstances(parsed.repeatables.get('--add'))
    const remove = validateInstances(parsed.repeatables.get('--remove'))
    const set = validateInstances(parsed.repeatables.get('--set'))
    if (all && (add || remove || set)) {
      throw new ArtiumError('INVALID_INPUT', '--all cannot be combined with --add, --remove, or --set.')
    }
    if (!all) computeListDelta([], { add, remove, set })
    const { client, ticket, headers } = authed()
    const current = await resolveRole(client, ticket, parsed.positionals[0]!)
    const existingGrant = current.instanceGrants.find(item => item.tool === tool)
    const currentScope = existingGrant ? 'selected' : 'all'
    const currentInstances = existingGrant ? [...existingGrant.instances].sort() : []

    let payload: { scope: 'all' | 'selected', instances: string[], expectedRevision: number }
    let afterDesc: Record<string, unknown>
    if (all) {
      if (currentScope === 'all') {
        emitNoOp(guard, { action: 'replace-role-tool-instances', target: `${current.name}:${tool}`, message: 'Role already allows all instances for this tool.', json: parsed.json })
        return
      }
      payload = { scope: 'all', instances: [], expectedRevision: current.revision }
      afterDesc = { scope: 'all', instances: [] }
    } else {
      const delta = computeListDelta(currentInstances, { add, remove, set })
      if (delta.next.length === 0) {
        throw new ArtiumError('INVALID_INPUT', 'Selected instance scope requires at least one instance.', 'Provide at least one instance or use --all.')
      }
      if (currentScope === 'selected' && !delta.changed) {
        emitNoOp(guard, { action: 'replace-role-tool-instances', target: `${current.name}:${tool}`, message: 'Role instances already match requested state.', json: parsed.json })
        return
      }
      payload = { scope: 'selected', instances: delta.next, expectedRevision: current.revision }
      afterDesc = { scope: 'selected', instances: delta.next }
    }

    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'replace-role-tool-instances',
        target: `${current.name}:${tool}`,
        changes: computeChanges({ scope: currentScope, instances: currentInstances }, afterDesc),
        next: `artium-axi admin roles instances ${current.name} ${tool} ${rest.slice(2).filter(a => a !== '--dry-run').join(' ')}`.trim(),
        json: parsed.json,
      })
      return
    }
    const updated = adminRoleRoutes.instances.response.parse(
      await client.authenticated(`/v1/admin/roles/${encodeURIComponent(current.id)}/tools/${encodeURIComponent(tool)}/instances`, 'PUT', payload, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', role: updated }, parsed.json)
    return
  }

  if (action === 'raw-api' || action === 'writes') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--enable': 'boolean', '--disable': 'boolean', '--dry-run': 'boolean' },
      minPositionals: 2,
      maxPositionals: 2,
      usage: `artium-axi admin roles ${action} <role> <tool> (--enable | --disable) [--dry-run] [--json]`,
    })
    if (parsed.help) { guard.write('stdout', `usage: artium-axi admin roles ${action} <role> <tool> (--enable | --disable) [--dry-run] [--json]\n`); return }
    const enable = parsed.booleans.has('--enable')
    const disable = parsed.booleans.has('--disable')
    if (enable === disable) {
      throw new ArtiumError('INVALID_INPUT', 'Specify exactly one of --enable or --disable.', `Usage: artium-axi admin roles ${action} <role> <tool> (--enable | --disable)`)
    }
    const tool = parsed.positionals[1]!
    if (!toolSchema.safeParse(tool).success) {
      throw new ArtiumError('INVALID_INPUT', `Unknown tool ${JSON.stringify(tool)}.`, `Valid tools: ${toolSchema.options.join(', ')}.`)
    }
    const { client, ticket, headers } = authed()
    const current = await resolveRole(client, ticket, parsed.positionals[0]!)
    const currentEnabled = action === 'raw-api' ? current.rawApiTools.includes(tool as never) : current.writeTools.includes(tool as never)
    if (currentEnabled === enable) {
      emitNoOp(guard, { action: `role-${action}`, target: `${current.name}:${tool}`, message: `Role ${action} is already ${enable ? 'enabled' : 'disabled'}.`, json: parsed.json })
      return
    }
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: `role-${action}`,
        target: `${current.name}:${tool}`,
        changes: computeChanges({ enabled: currentEnabled }, { enabled: enable }),
        next: `artium-axi admin roles ${action} ${current.name} ${tool} ${enable ? '--enable' : '--disable'}`,
        json: parsed.json,
      })
      return
    }
    const route = action === 'raw-api' ? adminRoleRoutes.rawApi : adminRoleRoutes.writes
    const updated = route.response.parse(
      await client.authenticated(`/v1/admin/roles/${encodeURIComponent(current.id)}/tools/${encodeURIComponent(tool)}/${action}`, 'PUT', {
        enabled: enable,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', role: updated }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown admin roles subcommand ${JSON.stringify(action.split('=')[0])}.`,
    'Valid subcommands: list, show, members, create, rename, delete, tools, instances, raw-api, writes.',
  )
}
