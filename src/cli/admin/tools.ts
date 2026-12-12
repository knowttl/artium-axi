import { readFileSync } from 'node:fs'
import { z } from 'zod'
import { adminToolRoutes, adminUserRoutes, rawApiModeSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { userGrantPolicyNameSchema } from '../../shared/user-grants.js'
import type { ToolSchemaResponse } from '../../server/admin/parity-api.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import { computeChanges, computeListDelta, emitDryRun, emitNoOp, emitStructured, handleGroupHelp, parseCommandArgs } from './plan.js'

type AdminTool = z.infer<typeof adminToolRoutes.get.response>
type ToolName = z.infer<typeof toolSchema>

const toolsHelpText = [
  'purpose: Manage Artium tools, schemas, enablement, native settings, write access, user grants, raw API, and health checks.',
  'usage: artium-axi admin tools <list|show|schema|enable|disable|settings|write-access|user-grants|raw-api|raw-api-routes|test> [options]',
  'commands[11]{command,purpose}:',
  '  list,"List all tools with admin status, health, writes, and raw API mode."',
  '  show,"Show admin configuration for a tool."',
  '  schema,"Show credential fields, secret fields, write operations, and user grant policies for a tool."',
  '  enable,"Enable a tool (idempotent no-op if already enabled)."',
  '  disable,"Disable a tool (idempotent no-op if already disabled)."',
  '  settings,"Update tool native settings JSON."',
  '  write-access,"Configure tool write access and allowed write operations."',
  '  user-grants,"Configure per-user tool grants for a policy."',
  '  raw-api,"Set tool Raw API mode (off, read, read-writes)."',
  '  raw-api-routes,"Set tool Raw API get and write route allowlists."',
  '  test,"Test tool credentials (supports --retest)."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin tools list',
].join('\n') + '\n'

function parseToolName(raw: string): ToolName {
  const parsed = toolSchema.safeParse(raw)
  if (!parsed.success) {
    throw new ArtiumError('INVALID_INPUT', `Unknown tool ${JSON.stringify(raw)}.`, `Valid tools: ${toolSchema.options.join(', ')}.`)
  }
  return parsed.data
}

function readJsonObjectFlag(jsonText: string | undefined, filePath: string | undefined): Record<string, unknown> {
  if (jsonText !== undefined && filePath !== undefined) {
    throw new ArtiumError('INVALID_INPUT', '--config-json and --config-json-file cannot be combined.', 'Choose one JSON input flag.')
  }
  if (jsonText === undefined && filePath === undefined) {
    throw new ArtiumError('INVALID_INPUT', 'Specify --config-json <json> or --config-json-file <path>.', 'Pass a JSON object for native settings.')
  }
  let raw: string
  if (filePath !== undefined) {
    try { raw = readFileSync(filePath, 'utf8') }
    catch { throw new ArtiumError('INVALID_INPUT', `Could not read config JSON file ${JSON.stringify(filePath)}.`, 'Verify the file exists and is readable.') }
  } else {
    raw = jsonText!
  }
  let parsed: unknown
  try { parsed = JSON.parse(raw) }
  catch { throw new ArtiumError('INVALID_INPUT', 'Settings input must be valid JSON.', 'Provide a valid JSON object.') }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ArtiumError('INVALID_INPUT', 'Settings input must be a JSON object.', 'Provide a JSON object for native settings.')
  }
  return parsed as Record<string, unknown>
}

async function resolveUserId(client: Client, ticket: string, selector: string): Promise<{ id: string, username: string }> {
  const headers = { 'x-artium-reauth-ticket': ticket }
  if (z.uuid().safeParse(selector).success) {
    const user = adminUserRoutes.get.response.parse(
      await client.authenticated(`/v1/admin/users/${encodeURIComponent(selector)}`, 'GET', undefined, undefined, headers),
    )
    return { id: user.id, username: user.username }
  }
  const page = adminUserRoutes.list.response.parse(
    await client.authenticated(`/v1/admin/users?q=${encodeURIComponent(selector)}&limit=100`, 'GET', undefined, undefined, headers),
  )
  const match = page.users.find(user => user.username === selector)
  if (!match) {
    throw new ArtiumError('NOT_FOUND', `User ${JSON.stringify(selector)} was not found.`, 'Run artium-axi admin users list to see existing users.')
  }
  return { id: match.id, username: match.username }
}

async function readAdminTool(client: Client, headers: Record<string, string>, tool: ToolName): Promise<AdminTool> {
  return adminToolRoutes.get.response.parse(
    await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}`, 'GET', undefined, undefined, headers),
  )
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b))
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableJson(v)}`).join(',')}}`
  }
  return JSON.stringify(value)
}

export async function adminToolsCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, {
    helpText: toolsHelpText,
    usage: 'artium-axi admin tools <list|show|schema|enable|disable|settings|write-access|user-grants|raw-api|raw-api-routes|test> [options]',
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
      flags: { '--full': 'boolean' },
      usage: 'artium-axi admin tools list [--full] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools list [--full] [--json]\n'); return }
    const { client, headers } = authed()
    const response = adminToolRoutes.list.response.parse(
      await client.authenticated('/v1/admin/tools', 'GET', undefined, undefined, headers),
    )
    if (parsed.json) { emitStructured(guard, response, true); return }
    const count = `${response.tools.length} of ${response.tools.length} total`
    if (response.tools.length === 0) {
      emitStructured(guard, { tools: '0 tools found', count }, false)
      return
    }
    const rows = parsed.booleans.has('--full')
      ? response.tools
      : response.tools.map(tool => ({
        name: tool.name,
        enabled: tool.enabled,
        health: tool.health.status,
        writes: tool.writeAccess.enabled,
        rawApi: tool.rawApi.mode,
      }))
    emitStructured(guard, { count, tools: rows }, false)
    return
  }

  if (action === 'show') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tools show <tool> [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools show <tool> [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const { client, headers } = authed()
    const data = await readAdminTool(client, headers, tool)
    emitStructured(guard, data, parsed.json)
    return
  }

  if (action === 'schema') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tools schema <tool> [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools schema <tool> [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const { client, headers } = authed()
    const schema = await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/schema`, 'GET', undefined, undefined, headers) as ToolSchemaResponse
    if (parsed.json) { emitStructured(guard, schema, true); return }
    emitStructured(guard, {
      tool: schema.tool,
      fields: schema.fields.map(field => ({
        name: field.name,
        type: field.type,
        required: field.required,
        ...(field.enum ? { enum: field.enum.join('|') } : {}),
        ...(field.clearable ? { clearable: true } : {}),
      })),
      secretFields: schema.secretFields.map(field => ({
        name: field.name,
        type: field.type,
        required: field.required,
        ...(field.pem ? { pem: true } : {}),
        ...(field.ephemeral ? { ephemeral: true } : {}),
      })),
      writePolicy: {
        capable: schema.writePolicy.capable,
        supportedOperations: schema.writePolicy.supportedOperations ?? [],
        supportsAllowDeletes: schema.writePolicy.supportsAllowDeletes,
        supportsAllowSecurityAdministration: schema.writePolicy.supportsAllowSecurityAdministration,
      },
      ...(Object.keys(schema.userGrantPolicies).length ? {
        userGrantPolicies: Object.fromEntries(
          Object.entries(schema.userGrantPolicies).map(([policyName, policy]) => [policyName, policy.operations.map(op => op.id)]),
        ),
      } : {}),
      rawApiModes: schema.rawApiModes,
      nativeSettingsKeys: schema.nativeSettingsKeys,
    }, false)
    return
  }

  if (action === 'enable' || action === 'disable') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: `artium-axi admin tools ${action} <tool> [--dry-run] [--json]`,
    })
    if (parsed.help) { guard.write('stdout', `usage: artium-axi admin tools ${action} <tool> [--dry-run] [--json]\n`); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const desired = action === 'enable'
    const { client, headers } = authed()
    const current = await readAdminTool(client, headers, tool)
    if (current.enabled === desired) {
      emitNoOp(guard, { action: `tools.${action}`, target: tool, message: `Tool is already ${desired ? 'enabled' : 'disabled'}.`, json: parsed.json })
      return
    }
    const changes = computeChanges({ enabled: current.enabled }, { enabled: desired })
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, { action: `tools.${action}`, target: tool, changes, next: `artium-axi admin tools ${action} ${tool}`, json: parsed.json })
      return
    }
    const updated = adminToolRoutes.patch.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}`, 'PATCH', {
        enabled: desired,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', tool: updated.name, enabled: updated.enabled, revision: updated.revision }, parsed.json)
    return
  }

  if (action === 'settings') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--config-json': 'string', '--config-json-file': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tools settings <tool> (--config-json <json> | --config-json-file <path>) [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools settings <tool> (--config-json <json> | --config-json-file <path>) [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const desiredSettings = readJsonObjectFlag(parsed.strings.get('--config-json'), parsed.strings.get('--config-json-file'))
    const { client, headers } = authed()
    const current = await readAdminTool(client, headers, tool)
    if (stableJson(current.nativeSettings) === stableJson(desiredSettings)) {
      emitNoOp(guard, { action: 'tools.settings', target: tool, message: 'Native settings already match.', json: parsed.json })
      return
    }
    const changes = computeChanges(current.nativeSettings, desiredSettings)
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'tools.settings',
        target: tool,
        changes,
        next: `artium-axi admin tools settings ${tool} --config-json '${JSON.stringify(desiredSettings)}'`,
        json: parsed.json,
      })
      return
    }
    const updated = adminToolRoutes.patch.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}`, 'PATCH', {
        nativeSettings: desiredSettings,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', tool: updated.name, nativeSettings: updated.nativeSettings, revision: updated.revision }, parsed.json)
    return
  }

  if (action === 'write-access') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--enable': 'boolean',
        '--disable': 'boolean',
        '--add': 'repeatable',
        '--remove': 'repeatable',
        '--set': 'repeatable',
        '--allow-deletes': 'boolean',
        '--no-allow-deletes': 'boolean',
        '--allow-security-administration': 'boolean',
        '--no-allow-security-administration': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tools write-access <tool> [--enable|--disable] [--add <op>]... [--remove <op>]... [--set <op>]... [--allow-deletes|--no-allow-deletes] [--allow-security-administration|--no-allow-security-administration] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools write-access <tool> [--enable|--disable] [--add <op>]... [--remove <op>]... [--set <op>]... [--dry-run] [--json]\n'); return }
    if (parsed.booleans.has('--enable') && parsed.booleans.has('--disable')) {
      throw new ArtiumError('INVALID_INPUT', '--enable and --disable cannot be combined.', 'Choose one of --enable or --disable.')
    }
    if (parsed.booleans.has('--allow-deletes') && parsed.booleans.has('--no-allow-deletes')) {
      throw new ArtiumError('INVALID_INPUT', '--allow-deletes and --no-allow-deletes cannot be combined.', 'Choose one flag.')
    }
    if (parsed.booleans.has('--allow-security-administration') && parsed.booleans.has('--no-allow-security-administration')) {
      throw new ArtiumError('INVALID_INPUT', '--allow-security-administration and --no-allow-security-administration cannot be combined.', 'Choose one flag.')
    }
    const tool = parseToolName(parsed.positionals[0]!)
    const hasOpsFlag = parsed.repeatables.has('--add') || parsed.repeatables.has('--remove') || parsed.repeatables.has('--set')
    const hasAnyToggle = parsed.booleans.has('--enable') || parsed.booleans.has('--disable')
      || parsed.booleans.has('--allow-deletes') || parsed.booleans.has('--no-allow-deletes')
      || parsed.booleans.has('--allow-security-administration') || parsed.booleans.has('--no-allow-security-administration')
    if (!hasOpsFlag && !hasAnyToggle) {
      throw new ArtiumError('INVALID_INPUT', 'Specify at least one write-access option.', 'Use --enable, --disable, --add, --remove, --set, --allow-deletes, or --allow-security-administration.')
    }
    const { client, headers } = authed()
    const current = await readAdminTool(client, headers, tool)
    const desiredEnabled = parsed.booleans.has('--enable') ? true : parsed.booleans.has('--disable') ? false : current.writeAccess.enabled
    const currentDeletes = (tool === 'awx-axi'
      ? current.nativeSettings.allowDeletes
      : (current.nativeSettings.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes) === true
    const currentSecAdmin = current.nativeSettings.allowSecurityAdministration === true
    const desiredDeletes = parsed.booleans.has('--allow-deletes') ? true : parsed.booleans.has('--no-allow-deletes') ? false : currentDeletes
    const desiredSecAdmin = parsed.booleans.has('--allow-security-administration') ? true : parsed.booleans.has('--no-allow-security-administration') ? false : currentSecAdmin

    let nextOperations = [...current.writeAccess.allowedOperations].sort()
    let opsChanged = false
    if (hasOpsFlag) {
      const delta = computeListDelta(current.writeAccess.allowedOperations, {
        add: parsed.repeatables.get('--add'),
        remove: parsed.repeatables.get('--remove'),
        set: parsed.repeatables.get('--set'),
      })
      nextOperations = delta.next
      opsChanged = delta.changed
    }

    const beforeState: Record<string, unknown> = {
      enabled: current.writeAccess.enabled,
      ...(current.writeAccess.supportedOperations ? { operations: [...current.writeAccess.allowedOperations].sort() } : {}),
      ...(tool === 'awx-axi' || tool === 'beyondtrust-axi' ? { allowDeletes: currentDeletes } : {}),
      ...(tool === 'awx-axi' ? { allowSecurityAdministration: currentSecAdmin } : {}),
    }
    const afterState: Record<string, unknown> = {
      enabled: desiredEnabled,
      ...(current.writeAccess.supportedOperations ? { operations: nextOperations } : {}),
      ...(tool === 'awx-axi' || tool === 'beyondtrust-axi' ? { allowDeletes: desiredDeletes } : {}),
      ...(tool === 'awx-axi' ? { allowSecurityAdministration: desiredSecAdmin } : {}),
    }
    const changes = computeChanges(beforeState, afterState)
    if (!changes.length && !opsChanged) {
      emitNoOp(guard, { action: 'tools.write-access', target: tool, message: 'Write access already matches.', json: parsed.json })
      return
    }
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'tools.write-access',
        target: tool,
        changes,
        next: `artium-axi admin tools write-access ${tool} ${desiredEnabled ? '--enable' : '--disable'}${nextOperations.map(op => ` --set ${op}`).join('')}`,
        json: parsed.json,
      })
      return
    }
    const payload: Record<string, unknown> = {
      enabled: desiredEnabled,
      expectedRevision: current.revision,
    }
    if (current.writeAccess.supportedOperations !== null) payload.operations = nextOperations
    if (parsed.booleans.has('--allow-deletes') || parsed.booleans.has('--no-allow-deletes')) payload.allowDeletes = desiredDeletes
    if (parsed.booleans.has('--allow-security-administration') || parsed.booleans.has('--no-allow-security-administration')) {
      payload.allowSecurityAdministration = desiredSecAdmin
    }
    const updated = adminToolRoutes.writeAccess.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/write-access`, 'PATCH', payload, undefined, headers),
    )
    emitStructured(guard, {
      status: 'updated',
      tool: updated.name,
      enabled: updated.writeAccess.enabled,
      operations: updated.writeAccess.allowedOperations,
      revision: updated.revision,
    }, parsed.json)
    return
  }

  if (action === 'user-grants') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--policy': 'string',
        '--add': 'repeatable',
        '--remove': 'repeatable',
        '--set': 'repeatable',
        '--clear': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin tools user-grants <tool> <user> --policy <name> (--add <op> | --remove <op> | --set <op> | --clear) [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools user-grants <tool> <user> --policy <name> (--add <op> | --remove <op> | --set <op> | --clear) [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const userSelector = parsed.positionals[1]!
    const policyRaw = parsed.strings.get('--policy')
    const policyParsed = userGrantPolicyNameSchema.safeParse(policyRaw)
    if (!policyParsed.success) {
      throw new ArtiumError('INVALID_INPUT', `Invalid or missing --policy ${JSON.stringify(policyRaw ?? '')}.`, `Valid policies: ${userGrantPolicyNameSchema.options.join(', ')}.`)
    }
    const policy = policyParsed.data
    const clearing = parsed.booleans.has('--clear')
    if (clearing && (parsed.repeatables.has('--add') || parsed.repeatables.has('--remove') || parsed.repeatables.has('--set'))) {
      throw new ArtiumError('INVALID_INPUT', '--clear cannot be combined with --add, --remove, or --set.', 'Use either --clear or --add/--remove/--set.')
    }
    const { client, ticket, headers } = authed()
    const [current, user] = await Promise.all([
      readAdminTool(client, headers, tool),
      resolveUserId(client, ticket, userSelector),
    ])
    const savedPolicy = current.nativeSettings[policy] as { grants?: Record<string, string[]> } | undefined
    const existingOps = savedPolicy?.grants?.[user.id] ?? []
    const delta = clearing
      ? { next: [] as string[], changed: existingOps.length > 0 }
      : computeListDelta(existingOps, {
        add: parsed.repeatables.get('--add'),
        remove: parsed.repeatables.get('--remove'),
        set: parsed.repeatables.get('--set'),
      })
    if (!delta.changed) {
      emitNoOp(guard, { action: 'tools.user-grants', target: `${tool}:${user.username}`, message: 'User grants already match.', json: parsed.json })
      return
    }
    const changes = computeChanges({ [policy]: [...existingOps].sort() }, { [policy]: delta.next })
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'tools.user-grants',
        target: `${tool}:${user.username}`,
        changes,
        next: `artium-axi admin tools user-grants ${tool} ${user.username} --policy ${policy}${delta.next.length ? delta.next.map(op => ` --set ${op}`).join('') : ' --clear'}`,
        json: parsed.json,
      })
      return
    }
    const updated = adminToolRoutes.userGrants.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/user-grants`, 'PUT', {
        policy,
        userId: user.id,
        operations: delta.next,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', tool: updated.name, user: user.username, policy, operations: delta.next, revision: updated.revision }, parsed.json)
    return
  }

  if (action === 'raw-api') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--mode': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tools raw-api <tool> --mode <off|read|read-writes> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools raw-api <tool> --mode <off|read|read-writes> [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const modeParsed = rawApiModeSchema.safeParse(parsed.strings.get('--mode'))
    if (!modeParsed.success) {
      throw new ArtiumError('INVALID_INPUT', 'Invalid or missing --mode.', `Valid modes: ${rawApiModeSchema.options.join(', ')}.`)
    }
    const mode = modeParsed.data
    const { client, headers } = authed()
    const current = await readAdminTool(client, headers, tool)
    if (current.rawApi.mode === mode) {
      emitNoOp(guard, { action: 'tools.raw-api', target: tool, message: `Raw API mode is already ${mode}.`, json: parsed.json })
      return
    }
    const changes = computeChanges({ mode: current.rawApi.mode }, { mode })
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, { action: 'tools.raw-api', target: tool, changes, next: `artium-axi admin tools raw-api ${tool} --mode ${mode}`, json: parsed.json })
      return
    }
    const updated = adminToolRoutes.rawApi.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/raw-api`, 'PATCH', {
        mode,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', tool: updated.name, mode: updated.rawApi.mode, revision: updated.revision }, parsed.json)
    return
  }

  if (action === 'raw-api-routes') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--add-get': 'repeatable',
        '--remove-get': 'repeatable',
        '--set-get': 'repeatable',
        '--clear-get': 'boolean',
        '--add-write': 'repeatable',
        '--remove-write': 'repeatable',
        '--set-write': 'repeatable',
        '--clear-write': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tools raw-api-routes <tool> [--add-get|--remove-get|--set-get|--clear-get] [--add-write|--remove-write|--set-write|--clear-write] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools raw-api-routes <tool> [--add-get|--remove-get|--set-get|--clear-get] [--add-write|--remove-write|--set-write|--clear-write] [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const hasGet = parsed.repeatables.has('--add-get') || parsed.repeatables.has('--remove-get') || parsed.repeatables.has('--set-get') || parsed.booleans.has('--clear-get')
    const hasWrite = parsed.repeatables.has('--add-write') || parsed.repeatables.has('--remove-write') || parsed.repeatables.has('--set-write') || parsed.booleans.has('--clear-write')
    if (!hasGet && !hasWrite) {
      throw new ArtiumError('INVALID_INPUT', 'Specify at least one get or write route option.', 'Use --add-get, --remove-get, --set-get, --clear-get, --add-write, --remove-write, --set-write, or --clear-write.')
    }
    const { client, headers } = authed()
    const current = await readAdminTool(client, headers, tool)
    const getDelta = hasGet
      ? (parsed.booleans.has('--clear-get')
        ? { next: [] as string[], changed: current.rawApi.routes.get.length > 0 }
        : computeListDelta(current.rawApi.routes.get, {
          add: parsed.repeatables.get('--add-get'),
          remove: parsed.repeatables.get('--remove-get'),
          set: parsed.repeatables.get('--set-get'),
        }))
      : { next: [...current.rawApi.routes.get].sort(), changed: false }
    const writeDelta = hasWrite
      ? (parsed.booleans.has('--clear-write')
        ? { next: [] as string[], changed: current.rawApi.routes.write.length > 0 }
        : computeListDelta(current.rawApi.routes.write, {
          add: parsed.repeatables.get('--add-write'),
          remove: parsed.repeatables.get('--remove-write'),
          set: parsed.repeatables.get('--set-write'),
        }))
      : { next: [...current.rawApi.routes.write].sort(), changed: false }
    if (!getDelta.changed && !writeDelta.changed) {
      emitNoOp(guard, { action: 'tools.raw-api-routes', target: tool, message: 'Raw API routes already match.', json: parsed.json })
      return
    }
    const changes = computeChanges(
      { get: [...current.rawApi.routes.get].sort(), write: [...current.rawApi.routes.write].sort() },
      { get: getDelta.next, write: writeDelta.next },
    )
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'tools.raw-api-routes',
        target: tool,
        changes,
        next: `artium-axi admin tools raw-api-routes ${tool}${getDelta.next.map(r => ` --set-get ${r}`).join('')}${writeDelta.next.map(r => ` --set-write ${r}`).join('')}`,
        json: parsed.json,
      })
      return
    }
    const updated = adminToolRoutes.rawApiRoutes.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/raw-api/routes`, 'PUT', {
        get: getDelta.next,
        write: writeDelta.next,
        expectedRevision: current.revision,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', tool: updated.name, routes: updated.rawApi.routes, revision: updated.revision }, parsed.json)
    return
  }

  if (action === 'test') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--retest': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tools test <tool> [--retest] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin tools test <tool> [--retest] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const { client, headers } = authed()
    const requestHeaders: Record<string, string> = {
      ...headers,
      ...(parsed.booleans.has('--retest') ? { 'x-artium-retest': '1' } : {}),
    }
    const health = adminToolRoutes.test.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/test`, 'POST', {}, undefined, requestHeaders),
    )
    emitStructured(guard, { tool, ...health }, parsed.json)
    return
  }

  const token = action.split('=')[0]
  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown tools subcommand ${JSON.stringify(token)}.`,
    'Valid subcommands: list, show, schema, enable, disable, settings, write-access, user-grants, raw-api, raw-api-routes, test.',
  )
}
