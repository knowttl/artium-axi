import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import { adminInstanceRoutes, adminToolRoutes, githubDeviceRoutes, instanceNameSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { ToolSchemaResponse } from '../../server/admin/parity-api.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import { browserIntakeFlag, browserSecretIntake, usesBrowserIntake } from './browser-intake.js'
import { assembleCredentialInput, credentialInputFlags, parseOfflineNonSecretInput } from './fields.js'
import { computeChanges, emitDryRun, emitNoOp, emitStructured, handleGroupHelp, parseCommandArgs } from './plan.js'

type ToolName = z.infer<typeof toolSchema>
type AdminTool = z.infer<typeof adminToolRoutes.get.response>
type AdminInstance = z.infer<typeof adminInstanceRoutes.get.response>

const instancesHelpText = [
  'purpose: Manage tool instances, encrypted credentials, health checks, AWX origins, and GitHub Device Flow connections.',
  'usage: artium-axi admin instances <list|show|create|update|credential|delete|test|awx-origin|gh-connect> [options]',
  'commands[9]{command,purpose}:',
  '  list,"List instances for a tool."',
  '  show,"Show instance details and non-secret metadata."',
  '  create,"Create a named tool instance with credential input."',
  '  update,"Update instance flags (enabled, read-only, description)."',
  '  credential,"Save (PATCH) or replace (PUT --replace) an instance credential."',
  '  delete,"Delete a tool instance (Tier-3 destructive; requires --confirm <name>)."',
  '  test,"Test an instance connection (supports --retest)."',
  '  awx-origin,"Save AWX controller origin before password exchange."',
  '  gh-connect,"Connect GitHub via Device Flow (start, poll, or --cancel)."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin instances list falcon-axi',
].join('\n') + '\n'

function parseToolName(raw: string): ToolName {
  const parsed = toolSchema.safeParse(raw)
  if (!parsed.success) {
    throw new ArtiumError('INVALID_INPUT', `Unknown tool ${JSON.stringify(raw)}.`, `Valid tools: ${toolSchema.options.join(', ')}.`)
  }
  return parsed.data
}

function parseInstanceName(raw: string): string {
  const parsed = instanceNameSchema.safeParse(raw)
  if (!parsed.success) {
    throw new ArtiumError('INVALID_INPUT', `Invalid instance name ${JSON.stringify(raw)}.`, 'Use lowercase letters, digits, hyphens, or underscores.')
  }
  return parsed.data
}

async function readTool(client: Client, headers: Record<string, string>, tool: ToolName): Promise<AdminTool> {
  return adminToolRoutes.get.response.parse(
    await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}`, 'GET', undefined, undefined, headers),
  )
}

async function readToolSchema(client: Client, headers: Record<string, string>, tool: ToolName): Promise<ToolSchemaResponse> {
  return await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/schema`, 'GET', undefined, undefined, headers) as ToolSchemaResponse
}

async function readInstance(client: Client, headers: Record<string, string>, tool: ToolName, name: string): Promise<AdminInstance> {
  return adminInstanceRoutes.get.response.parse(
    await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/instances/${encodeURIComponent(name)}`, 'GET', undefined, undefined, headers),
  )
}

async function findInstance(client: Client, headers: Record<string, string>, tool: ToolName, name: string): Promise<AdminInstance | undefined> {
  try {
    return await readInstance(client, headers, tool, name)
  } catch (error) {
    if (error instanceof ArtiumError && error.code === 'NOT_FOUND') return undefined
    throw error
  }
}

export async function adminInstancesCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, {
    helpText: instancesHelpText,
    usage: 'artium-axi admin instances <list|show|create|update|credential|delete|test|awx-origin|gh-connect> [options]',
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
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin instances list <tool> [--full] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances list <tool> [--full] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const { client, headers } = authed()
    const response = adminInstanceRoutes.list.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/instances`, 'GET', undefined, undefined, headers),
    )
    if (parsed.json) { emitStructured(guard, response, true); return }
    const count = `${response.instances.length} of ${response.instances.length} total`
    if (response.instances.length === 0) {
      emitStructured(guard, { instances: '0 instances found', count }, false)
      return
    }
    const rows = parsed.booleans.has('--full')
      ? response.instances
      : response.instances.map(inst => ({
        name: inst.name,
        enabled: inst.enabled,
        readOnly: inst.readOnly,
        configured: inst.configured,
        health: inst.health.status,
      }))
    emitStructured(guard, { count, instances: rows }, false)
    return
  }

  if (action === 'show') {
    const parsed = parseCommandArgs(rest, {
      flags: {},
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin instances show <tool> <name> [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances show <tool> <name> [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const name = parseInstanceName(parsed.positionals[1]!)
    const { client, headers } = authed()
    const inst = await readInstance(client, headers, tool, name)
    emitStructured(guard, inst, parsed.json)
    return
  }

  if (action === 'create') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        ...credentialInputFlags,
        ...browserIntakeFlag,
        '--description': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin instances create <tool> <name> [--description <text>] [--field <k>=<v>]... [--config-json <json>|--config-json-file <path>] [--secret-file <k>=<path>]... [--browser-secret-intake] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances create <tool> <name> [--description <text>] [--field <k>=<v>]... [--secret-file <k>=<path>]... [--browser-secret-intake] [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const name = parseInstanceName(parsed.positionals[1]!)
    parseOfflineNonSecretInput(parsed)
    const dryRun = parsed.booleans.has('--dry-run')
    const browser = usesBrowserIntake(parsed)
    const description = parsed.strings.get('--description') ?? ''
    const { client, headers } = authed()
    const schema = await readToolSchema(client, headers, tool)
    const assembled = await assembleCredentialInput(schema, parsed, guard, { mode: 'create', dryRun })
    if (dryRun) {
      const afterFields: Record<string, unknown> = {
        name,
        ...(description ? { description } : {}),
        ...assembled.nonSecretFields,
      }
      const changes = computeChanges({}, afterFields, assembled.secretMarkers)
      emitDryRun(guard, {
        action: 'instances.create',
        target: `${tool}/${name}`,
        changes,
        next: `artium-axi admin instances create ${tool} ${name}${browser ? ' --browser-secret-intake' : ''}`,
        json: parsed.json,
      })
      return
    }
    const adminTool = await readTool(client, headers, tool)
    const created = adminInstanceRoutes.create.response.parse(
      browser
        ? await browserSecretIntake(client, headers, guard, { target: { kind: 'tool-instance-create', tool, name }, nonSecretFields: assembled.nonSecretFields, description, expectedToolRevision: adminTool.revision })
        : await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/instances`, 'POST', {
          name,
          description,
          value: assembled.payload,
          expectedToolRevision: adminTool.revision,
        }, undefined, headers),
    )
    emitStructured(guard, {
      status: 'created',
      tool: created.tool,
      name: created.name,
      id: created.id,
      configured: created.configured,
      revision: created.revision,
      metadata: created.metadata,
    }, parsed.json)
    return
  }

  if (action === 'update') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--enable': 'boolean',
        '--disable': 'boolean',
        '--read-only': 'boolean',
        '--writable': 'boolean',
        '--description': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin instances update <tool> <name> [--enable|--disable] [--read-only|--writable] [--description <text>] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances update <tool> <name> [--enable|--disable] [--read-only|--writable] [--description <text>] [--dry-run] [--json]\n'); return }
    if (parsed.booleans.has('--enable') && parsed.booleans.has('--disable')) {
      throw new ArtiumError('INVALID_INPUT', '--enable and --disable cannot be combined.', 'Choose one flag.')
    }
    if (parsed.booleans.has('--read-only') && parsed.booleans.has('--writable')) {
      throw new ArtiumError('INVALID_INPUT', '--read-only and --writable cannot be combined.', 'Choose one flag.')
    }
    const desiredEnabled = parsed.booleans.has('--enable') ? true : parsed.booleans.has('--disable') ? false : undefined
    const desiredReadOnly = parsed.booleans.has('--read-only') ? true : parsed.booleans.has('--writable') ? false : undefined
    const desiredDescription = parsed.strings.get('--description')
    if (desiredEnabled === undefined && desiredReadOnly === undefined && desiredDescription === undefined) {
      throw new ArtiumError('INVALID_INPUT', 'Specify at least one update flag.', 'Use --enable, --disable, --read-only, --writable, or --description.')
    }
    const tool = parseToolName(parsed.positionals[0]!)
    const name = parseInstanceName(parsed.positionals[1]!)
    const { client, headers } = authed()
    const current = await readInstance(client, headers, tool, name)
    const beforeState = { enabled: current.enabled, readOnly: current.readOnly, description: current.description }
    const afterState = {
      enabled: desiredEnabled ?? current.enabled,
      readOnly: desiredReadOnly ?? current.readOnly,
      description: desiredDescription ?? current.description,
    }
    const changes = computeChanges(beforeState, afterState)
    if (!changes.length) {
      emitNoOp(guard, { action: 'instances.update', target: `${tool}/${name}`, message: 'Instance flags already match.', json: parsed.json })
      return
    }
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'instances.update',
        target: `${tool}/${name}`,
        changes,
        next: `artium-axi admin instances update ${tool} ${name}`,
        json: parsed.json,
      })
      return
    }
    const payload: Record<string, unknown> = {
      expectedId: current.id,
      expectedRevision: current.revision,
    }
    if (desiredEnabled !== undefined && desiredEnabled !== current.enabled) payload.enabled = desiredEnabled
    if (desiredReadOnly !== undefined && desiredReadOnly !== current.readOnly) payload.readOnly = desiredReadOnly
    if (desiredDescription !== undefined && desiredDescription !== current.description) payload.description = desiredDescription
    const updated = adminInstanceRoutes.update.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/instances/${encodeURIComponent(name)}`, 'PATCH', payload, undefined, headers),
    )
    emitStructured(guard, {
      status: 'updated',
      tool: updated.tool,
      name: updated.name,
      enabled: updated.enabled,
      readOnly: updated.readOnly,
      description: updated.description,
      revision: updated.revision,
    }, parsed.json)
    return
  }

  if (action === 'credential') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        ...credentialInputFlags,
        ...browserIntakeFlag,
        '--replace': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin instances credential <tool> <name> [--replace] [--field <k>=<v>]... [--config-json <json>|--config-json-file <path>] [--secret-file <k>=<path>]... [--browser-secret-intake] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances credential <tool> <name> [--replace] [--field <k>=<v>]... [--secret-file <k>=<path>]... [--browser-secret-intake] [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const name = parseInstanceName(parsed.positionals[1]!)
    parseOfflineNonSecretInput(parsed)
    const replace = parsed.booleans.has('--replace')
    const dryRun = parsed.booleans.has('--dry-run')
    const browser = usesBrowserIntake(parsed)
    const { client, headers } = authed()
    const [schema, current] = await Promise.all([
      readToolSchema(client, headers, tool),
      readInstance(client, headers, tool, name),
    ])
    const assembled = await assembleCredentialInput(schema, parsed, guard, {
      mode: replace ? 'replace' : 'patch',
      configured: current.configured,
      dryRun,
    })
    const nonSecretKeys = new Set(schema.fields.map(field => field.name))
    const preservedNonSecrets = replace
      ? {}
      : Object.fromEntries(Object.entries(current.metadata).filter(([k]) => nonSecretKeys.has(k)))
    const mergedNonSecrets = { ...preservedNonSecrets, ...assembled.nonSecretFields }
    const payloadValue = { ...mergedNonSecrets, ...assembled.secretFields }

    if (dryRun) {
      const beforeMeta = Object.fromEntries(Object.entries(current.metadata).filter(([k]) => nonSecretKeys.has(k)))
      const changes = computeChanges(beforeMeta, mergedNonSecrets, assembled.secretMarkers)
      emitDryRun(guard, {
        action: replace ? 'instances.credential.replace' : 'instances.credential.save',
        target: `${tool}/${name}`,
        changes,
        next: `artium-axi admin instances credential ${tool} ${name}${replace ? ' --replace' : ''}${browser ? ' --browser-secret-intake' : ''}`,
        json: parsed.json,
      })
      return
    }
    const adminTool = await readTool(client, headers, tool)
    const method = replace ? 'PUT' : 'PATCH'
    const updated = adminInstanceRoutes.save.response.parse(
      browser
        ? await browserSecretIntake(client, headers, guard, { target: { kind: replace ? 'tool-instance-replace' : 'tool-instance-save', tool, name }, nonSecretFields: mergedNonSecrets, expectedId: current.id, expectedRevision: current.revision, expectedToolRevision: adminTool.revision })
        : await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/instances/${encodeURIComponent(name)}/credential`, method, {
          expectedId: current.id,
          expectedRevision: current.revision,
          expectedToolRevision: adminTool.revision,
          value: payloadValue,
        }, undefined, headers),
    )
    emitStructured(guard, {
      status: replace ? 'replaced' : 'saved',
      tool: updated.tool,
      name: updated.name,
      configured: updated.configured,
      revision: updated.revision,
      metadata: updated.metadata,
    }, parsed.json)
    return
  }

  if (action === 'delete') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--confirm': 'string', '--dry-run': 'boolean' },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin instances delete <tool> <name> --confirm <name> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances delete <tool> <name> --confirm <name> [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const name = parseInstanceName(parsed.positionals[1]!)
    const dryRun = parsed.booleans.has('--dry-run')
    const confirm = parsed.strings.get('--confirm')
    if (!dryRun && !confirm) {
      throw new ArtiumError('INVALID_INPUT', 'Deleting an instance requires --confirm <name>.', `Re-run with --confirm ${name}.`)
    }
    const { client, headers } = authed()
    const current = await readInstance(client, headers, tool, name)
    if (dryRun) {
      emitDryRun(guard, {
        action: 'instances.delete',
        target: `${tool}/${name}`,
        changes: computeChanges({ exists: true, id: current.id }, { exists: false }),
        next: `artium-axi admin instances delete ${tool} ${name} --confirm ${name}`,
        json: parsed.json,
      })
      return
    }
    await client.authenticated(
      `/v1/admin/tools/${encodeURIComponent(tool)}/instances/${encodeURIComponent(name)}`,
      'DELETE',
      { expectedId: current.id, expectedRevision: current.revision },
      undefined,
      { ...headers, 'x-artium-confirm-name': confirm! },
    )
    emitStructured(guard, { status: 'deleted', tool, name }, parsed.json)
    return
  }

  if (action === 'test') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--retest': 'boolean' },
      minPositionals: 2,
      maxPositionals: 2,
      usage: 'artium-axi admin instances test <tool> <name> [--retest] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances test <tool> <name> [--retest] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const name = parseInstanceName(parsed.positionals[1]!)
    const { client, headers } = authed()
    const requestHeaders: Record<string, string> = {
      ...headers,
      ...(parsed.booleans.has('--retest') ? { 'x-artium-retest': '1' } : {}),
    }
    const health = adminInstanceRoutes.test.response.parse(
      await client.authenticated(`/v1/admin/tools/${encodeURIComponent(tool)}/instances/${encodeURIComponent(name)}/test`, 'POST', {}, undefined, requestHeaders),
    )
    emitStructured(guard, { tool, name, ...health }, parsed.json)
    return
  }

  if (action === 'awx-origin') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--origin': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin instances awx-origin <name> --origin <https-origin> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances awx-origin <name> --origin <https-origin> [--dry-run] [--json]\n'); return }
    const name = parseInstanceName(parsed.positionals[0]!)
    const origin = parsed.strings.get('--origin')
    if (!origin) {
      throw new ArtiumError('INVALID_INPUT', 'Missing required --origin <https-origin>.', `Usage: artium-axi admin instances awx-origin ${name} --origin <https-origin>`)
    }
    const { client, headers } = authed()
    const [adminTool, existing] = await Promise.all([
      readTool(client, headers, 'awx-axi'),
      findInstance(client, headers, 'awx-axi', name),
    ])
    const currentOrigin = typeof existing?.metadata.origin === 'string' ? existing.metadata.origin : null
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'instances.awx-origin',
        target: `awx-axi/${name}`,
        changes: computeChanges({ origin: currentOrigin }, { origin }),
        next: `artium-axi admin instances awx-origin ${name} --origin ${origin}`,
        json: parsed.json,
      })
      return
    }
    const saved = adminToolRoutes.saveOrigin.response.parse(
      await client.authenticated('/v1/admin/tools/awx-axi/origin', 'PUT', {
        origin,
        instance: name,
        expectedRevision: existing?.revision ?? 0,
        expectedToolRevision: adminTool.revision,
        ...(existing ? { expectedId: existing.id } : {}),
      }, undefined, headers),
    )
    emitStructured(guard, {
      status: 'saved',
      tool: 'awx-axi',
      name,
      origin,
      revision: saved.revision,
      next: `artium-axi admin instances credential awx-axi ${name} --field signIn=password --field username=<user> --secret-file password=<path>`,
    }, parsed.json)
    return
  }

  if (action === 'gh-connect') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--origin': 'string',
        '--cancel': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 0,
      maxPositionals: 1,
      usage: 'artium-axi admin instances gh-connect [name] [--origin <https-origin>] [--cancel <connection-id>] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin instances gh-connect [name] [--origin <https-origin>] [--cancel <connection-id>] [--dry-run] [--json]\n'); return }
    const cancelId = parsed.strings.get('--cancel')
    if (cancelId) {
      if (parsed.booleans.has('--dry-run')) {
        emitDryRun(guard, {
          action: 'instances.gh-connect.cancel',
          target: 'gh-axi',
          changes: computeChanges({ connectionId: cancelId, status: 'pending' }, { connectionId: cancelId, status: 'cancelled' }),
          next: `artium-axi admin instances gh-connect --cancel ${cancelId}`,
          json: parsed.json,
        })
        return
      }
      const { client, headers } = authed()
      const cancelled = githubDeviceRoutes.cancel.response.parse(
        await client.authenticated('/v1/admin/tools/gh-axi/device/cancel', 'POST', { connectionId: cancelId }, undefined, headers),
      )
      emitStructured(guard, { status: cancelled.status, connectionId: cancelId }, parsed.json)
      return
    }
    const name = parsed.positionals[0] ? parseInstanceName(parsed.positionals[0]) : undefined
    const origin = parsed.strings.get('--origin') ?? 'https://github.com'
    const { client, headers } = authed()
    const [adminTool, existing] = await Promise.all([
      readTool(client, headers, 'gh-axi'),
      name ? findInstance(client, headers, 'gh-axi', name) : Promise.resolve(undefined),
    ])
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'instances.gh-connect',
        target: name ? `gh-axi/${name}` : 'gh-axi',
        changes: computeChanges({ origin: existing?.metadata.origin ?? null }, { origin, auth: 'device' }),
        next: `artium-axi admin instances gh-connect${name ? ` ${name}` : ''} --origin ${origin}`,
        json: parsed.json,
      })
      return
    }
    const started = githubDeviceRoutes.start.response.parse(
      await client.authenticated('/v1/admin/tools/gh-axi/device', 'POST', {
        origin,
        expectedRevision: existing?.revision ?? 0,
        expectedToolRevision: adminTool.revision,
        ...(name ? { instance: name } : {}),
        ...(existing ? { expectedId: existing.id } : {}),
      }, undefined, headers),
    )
    guard.write('stderr', `open: ${started.verificationUri}\ncode: ${started.userCode}\nconnectionId: ${started.connectionId}\n`)
    let waitMs = Math.max(50, started.interval * 1000)
    while (true) {
      if (Date.now() > started.expiresAt + 5_000) {
        throw new ArtiumError('DEVICE_CODE_EXPIRED', 'GitHub device flow expired before authorization completed.', 'Run artium-axi admin instances gh-connect again.')
      }
      await delay(waitMs)
      const polled = githubDeviceRoutes.poll.response.parse(
        await client.authenticated('/v1/admin/tools/gh-axi/device/poll', 'POST', { connectionId: started.connectionId }, undefined, headers),
      )
      if (polled.status === 'pending') {
        waitMs = Math.max(50, polled.interval * 1000)
        continue
      }
      emitStructured(guard, {
        status: 'connected',
        tool: 'gh-axi',
        ...(name ? { name } : {}),
        credential: polled.credential,
      }, parsed.json)
      return
    }
  }

  const token = action.split('=')[0]
  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown instances subcommand ${JSON.stringify(token)}.`,
    'Valid subcommands: list, show, create, update, credential, delete, test, awx-origin, gh-connect.',
  )
}
