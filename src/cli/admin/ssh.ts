import type { SshAdminHost } from '../../shared/ssh-admin.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import { type AdminOutputGuard, readSecrets, type SecretFieldSpec } from '../secrets.js'
import { checkNewOutputPathOffline, streamExportToPrivateFile } from './audit.js'
import {
  computeChanges,
  emitDryRun,
  emitNoOp,
  emitStructured,
  handleGroupHelp,
  parseCommandArgs,
} from './plan.js'

interface SshBindingRow {
  host: string
  username: string
  credential: string
  revision: number
  sudo: number | boolean
}

interface SshGrantRow {
  user: string
  host: string
  shell: number | boolean
  sudo: number | boolean
}

interface SshHostsResponse {
  hosts: SshAdminHost[]
  bindings: SshBindingRow[]
  grants: SshGrantRow[]
}

interface SshCredentialRow {
  id: string
  revision: number
  updatedAt: number | null
  updatedBy: string | null
}

interface UserSummary {
  id: string
  username: string
}

const sshHelpText = [
  'purpose: Manage SSH hosts, credentials, bindings, grants, and SSH audit logs.',
  'usage: artium-axi admin ssh <hosts|credentials|bindings|grants|audit> <subcommand> [options]',
  'commands[5]{command,purpose}:',
  '  hosts,"List, save, or delete approved SSH hosts."',
  '  credentials,"List, save, or delete SSH credentials."',
  '  bindings,"Save ordinary or sudo SSH host credential bindings."',
  '  grants,"Save per-user SSH host shell/sudo grants."',
  '  audit,"List or export SSH execution and connection audit records."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin ssh hosts list',
].join('\n') + '\n'

const sshSecretFlags = {
  '--secret-file': 'repeatable',
  '--secrets-json-file': 'string',
  '--secret-stdin': 'string',
  '--secrets-json-stdin': 'boolean',
  '--secret-fd': 'repeatable',
  '--prompt-secrets': 'boolean',
  '--raw-secret': 'boolean',
} as const

const sshCredentialSecretSpecs: readonly SecretFieldSpec[] = [
  { name: 'privateKey', label: 'SSH private key (PEM)', required: false, type: 'string', pem: true },
  { name: 'passphrase', label: 'SSH key passphrase', required: false, type: 'string', pem: false },
  { name: 'password', label: 'SSH password', required: false, type: 'string', pem: false },
]

function parseIntInRange(raw: string, flag: string, min: number, max: number): number {
  if (!/^\d+$/.test(raw)) {
    throw new ArtiumError('INVALID_INPUT', `Flag ${flag} expects an integer.`, `Pass an integer between ${min} and ${max} for ${flag}.`)
  }
  const num = Number(raw)
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new ArtiumError('INVALID_INPUT', `Flag ${flag} must be between ${min} and ${max}.`, `Pass an integer between ${min} and ${max} for ${flag}.`)
  }
  return num
}

async function fetchSshHosts(client: Client, ticket: string): Promise<SshHostsResponse> {
  return await client.authenticated('/v1/admin/ssh/hosts', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as SshHostsResponse
}

async function fetchSshCredentials(client: Client, ticket: string): Promise<SshCredentialRow[]> {
  const res = await client.authenticated('/v1/admin/ssh/credentials', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { credentials: SshCredentialRow[] }
  return res.credentials
}

async function resolveUserId(client: Client, ticket: string, selector: string): Promise<string> {
  const page = await client.authenticated(`/v1/admin/users?limit=100&q=${encodeURIComponent(selector)}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { users: UserSummary[] }
  const exact = page.users.find(u => u.id === selector || u.username.toLowerCase() === selector.toLowerCase())
  if (exact) return exact.id
  const all = await client.authenticated('/v1/admin/users?limit=100', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { users: UserSummary[] }
  const fallback = all.users.find(u => u.id === selector || u.username.toLowerCase() === selector.toLowerCase())
  if (fallback) return fallback.id
  throw new ArtiumError('NOT_FOUND', `User ${JSON.stringify(selector)} was not found.`, 'Run artium-axi admin users list to see available users.')
}

async function handleHosts(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  const helpText = [
    'purpose: Manage approved SSH hosts.',
    'usage: artium-axi admin ssh hosts <list|save|delete> [options]',
    'commands[3]{command,purpose}:',
    '  list,"List SSH hosts, bindings, and grants."',
    '  save,"Create or update an SSH host definition."',
    '  delete,"Delete an SSH host (requires --confirm <id>)."',
    'flags[2]:',
    '  - "--help (show help)"',
    '  - "--json (emit JSON output)"',
  ].join('\n') + '\n'
  if (handleGroupHelp(args, { helpText, usage: 'artium-axi admin ssh hosts <list|save|delete> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, { flags: {}, usage: 'artium-axi admin ssh hosts list [--json]' })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh hosts list [--json]\n')
      return
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const data = await fetchSshHosts(client, ticket)
    if (parsed.json) {
      emitStructured(guard, { ...data, totalCount: data.hosts.length }, true)
      return
    }
    if (!data.hosts.length) {
      emitStructured(guard, { hosts: '0 SSH hosts configured', count: '0 of 0 total' }, false)
      return
    }
    emitStructured(guard, {
      count: `${data.hosts.length} of ${data.hosts.length} total`,
      hosts: data.hosts.map(h => ({ id: h.id, address: `${h.address}:${h.port}`, enabled: h.enabled, readOnly: h.readOnly, revision: h.revision })),
    }, false)
    return
  }

  if (sub === 'save') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--address': 'string',
        '--port': 'string',
        '--host-key': 'repeatable',
        '--allowed-address': 'repeatable',
        '--verification': 'string',
        '--enabled': 'boolean',
        '--disabled': 'boolean',
        '--read-only': 'boolean',
        '--writable': 'boolean',
        '--command-seconds': 'string',
        '--output-bytes': 'string',
        '--idle-minutes': 'string',
        '--expected-revision': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin ssh hosts save <id> --address <addr> [--port <1-65535>] --host-key <key>... --allowed-address <ip>... --verification <text> [--enabled|--disabled] [--read-only|--writable] [--command-seconds <1-600>] [--output-bytes <0-1048576>] [--idle-minutes <1-60>] [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh hosts save <id> --address <addr> [--port <1-65535>] --host-key <key>... --allowed-address <ip>... --verification <text> [--enabled|--disabled] [--read-only|--writable] [--command-seconds <1-600>] [--output-bytes <0-1048576>] [--idle-minutes <1-60>] [--dry-run] [--json]\n')
      return
    }
    const id = parsed.positionals[0]!
    if (parsed.booleans.has('--enabled') && parsed.booleans.has('--disabled')) {
      throw new ArtiumError('INVALID_INPUT', '--enabled and --disabled cannot be combined.', 'Choose either --enabled or --disabled.')
    }
    if (parsed.booleans.has('--read-only') && parsed.booleans.has('--writable')) {
      throw new ArtiumError('INVALID_INPUT', '--read-only and --writable cannot be combined.', 'Choose either --read-only or --writable.')
    }
    const dryRun = parsed.booleans.has('--dry-run')
    const portRaw = parsed.strings.get('--port')
    const cmdSecRaw = parsed.strings.get('--command-seconds')
    const outBytesRaw = parsed.strings.get('--output-bytes')
    const idleMinRaw = parsed.strings.get('--idle-minutes')
    const expRevRaw = parsed.strings.get('--expected-revision')

    const parsedPort = portRaw !== undefined ? parseIntInRange(portRaw, '--port', 1, 65535) : undefined
    const parsedCmdSec = cmdSecRaw !== undefined ? parseIntInRange(cmdSecRaw, '--command-seconds', 1, 600) : undefined
    const parsedOutBytes = outBytesRaw !== undefined ? parseIntInRange(outBytesRaw, '--output-bytes', 0, 1_048_576) : undefined
    const parsedIdleMin = idleMinRaw !== undefined ? parseIntInRange(idleMinRaw, '--idle-minutes', 1, 60) : undefined
    const overrideRev = expRevRaw !== undefined ? parseIntInRange(expRevRaw, '--expected-revision', 0, Number.MAX_SAFE_INTEGER) : undefined

    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const { hosts } = await fetchSshHosts(client, ticket)
    const existing = hosts.find(h => h.id === id)

    const address = parsed.strings.get('--address') ?? existing?.address
    const approvedHostKeys = parsed.repeatables.get('--host-key') ?? existing?.approvedHostKeys
    const allowedAddresses = parsed.repeatables.get('--allowed-address') ?? existing?.allowedAddresses
    const independentVerification = parsed.strings.get('--verification') ?? existing?.independentVerification

    if (!address || !approvedHostKeys?.length || !allowedAddresses?.length || !independentVerification) {
      throw new ArtiumError(
        'INVALID_INPUT',
        'Creating an SSH host requires --address, --host-key, --allowed-address, and --verification.',
        'Specify --address, at least one --host-key, at least one --allowed-address, and --verification.',
      )
    }

    const desired = {
      id,
      address,
      port: parsedPort ?? existing?.port ?? 22,
      approvedHostKeys,
      allowedAddresses,
      independentVerification,
      enabled: parsed.booleans.has('--enabled') ? true : parsed.booleans.has('--disabled') ? false : (existing?.enabled ?? true),
      readOnly: parsed.booleans.has('--read-only') ? true : parsed.booleans.has('--writable') ? false : (existing?.readOnly ?? true),
      commandSeconds: parsedCmdSec ?? existing?.commandSeconds ?? 30,
      outputBytes: parsedOutBytes ?? existing?.outputBytes ?? 65536,
      idleMinutes: parsedIdleMin ?? existing?.idleMinutes ?? 10,
    }

    const before = existing
      ? {
          address: existing.address,
          port: existing.port,
          approvedHostKeys: existing.approvedHostKeys,
          allowedAddresses: existing.allowedAddresses,
          independentVerification: existing.independentVerification,
          enabled: existing.enabled,
          readOnly: existing.readOnly,
          commandSeconds: existing.commandSeconds,
          outputBytes: existing.outputBytes,
          idleMinutes: existing.idleMinutes,
        }
      : {}
    const { id: _id, ...after } = desired
    const changes = computeChanges(before, after)

    if (existing && !changes.length) {
      emitNoOp(guard, { action: 'ssh-host-save', target: id, message: 'SSH host already matches desired state.', json: parsed.json })
      return
    }
    if (dryRun) {
      emitDryRun(guard, {
        action: 'ssh-host-save',
        target: id,
        changes,
        next: `artium-axi admin ssh hosts save ${id} --address ${desired.address}`,
        json: parsed.json,
      })
      return
    }
    const saved = await client.authenticated(
      '/v1/admin/ssh/hosts',
      'POST',
      {
        ...desired,
        expectedRevision: overrideRev ?? existing?.revision ?? 0,
        confirm: true,
      },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as { id: string, revision: number }
    emitStructured(guard, { status: existing ? 'updated' : 'created', ...saved }, parsed.json)
    return
  }

  if (sub === 'delete') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--confirm': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin ssh hosts delete <id> --confirm <id> [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh hosts delete <id> --confirm <id> [--dry-run] [--json]\n')
      return
    }
    const id = parsed.positionals[0]!
    const confirm = parsed.strings.get('--confirm')
    const dryRun = parsed.booleans.has('--dry-run')
    if (!dryRun && !confirm) {
      throw new ArtiumError('INVALID_INPUT', `Deleting SSH host ${JSON.stringify(id)} requires --confirm ${id}.`, `Repeat with --confirm ${id}.`)
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const { hosts } = await fetchSshHosts(client, ticket)
    const existing = hosts.find(h => h.id === id)
    if (!existing) throw new ArtiumError('NOT_FOUND', `SSH host ${JSON.stringify(id)} was not found.`, 'Run artium-axi admin ssh hosts list to see available hosts.')
    if (dryRun) {
      emitDryRun(guard, {
        action: 'ssh-host-delete',
        target: id,
        changes: [{ field: 'deleted', before: false, after: true }],
        next: `artium-axi admin ssh hosts delete ${id} --confirm ${id}`,
        json: parsed.json,
      })
      return
    }
    await client.authenticated(
      '/v1/admin/ssh/host-delete',
      'POST',
      { id, expectedRevision: existing.revision, confirm: true },
      undefined,
      { 'x-artium-reauth-ticket': ticket, 'x-artium-confirm-name': confirm! },
    )
    emitStructured(guard, { status: 'deleted', id }, parsed.json)
    return
  }

  throw new ArtiumError('INVALID_INPUT', `Unknown ssh hosts subcommand ${JSON.stringify(sub.split('=')[0])}.`, 'Valid subcommands: list, save, delete.')
}

async function handleCredentials(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  const helpText = [
    'purpose: Manage encrypted SSH credentials.',
    'usage: artium-axi admin ssh credentials <list|save|delete> [options]',
    'commands[3]{command,purpose}:',
    '  list,"List SSH credentials."',
    '  save,"Create or replace an SSH key or password credential."',
    '  delete,"Delete an SSH credential (requires --confirm <id>)."',
    'flags[2]:',
    '  - "--help (show help)"',
    '  - "--json (emit JSON output)"',
  ].join('\n') + '\n'
  if (handleGroupHelp(args, { helpText, usage: 'artium-axi admin ssh credentials <list|save|delete> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, { flags: {}, usage: 'artium-axi admin ssh credentials list [--json]' })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh credentials list [--json]\n')
      return
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const credentials = await fetchSshCredentials(client, ticket)
    if (parsed.json) {
      emitStructured(guard, { credentials, totalCount: credentials.length }, true)
      return
    }
    if (!credentials.length) {
      emitStructured(guard, { credentials: '0 SSH credentials configured', count: '0 of 0 total' }, false)
      return
    }
    emitStructured(guard, {
      count: `${credentials.length} of ${credentials.length} total`,
      credentials: credentials.map(c => ({ id: c.id, revision: c.revision, updatedBy: c.updatedBy ?? '-' })),
    }, false)
    return
  }

  if (sub === 'save') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        ...sshSecretFlags,
        '--expected-revision': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin ssh credentials save <id> --secret-file privateKey=<path> [--secret-file passphrase=<path>] | --secret-file password=<path> [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh credentials save <id> --secret-file privateKey=<path> [--secret-file passphrase=<path>] | --secret-file password=<path> [--dry-run] [--json]\n')
      return
    }
    const id = parsed.positionals[0]!
    const dryRun = parsed.booleans.has('--dry-run')
    const expRevRaw = parsed.strings.get('--expected-revision')
    const overrideRev = expRevRaw !== undefined ? parseIntInRange(expRevRaw, '--expected-revision', 0, Number.MAX_SAFE_INTEGER) : undefined

    const secrets = await readSecrets(sshCredentialSecretSpecs, {
      secretFiles: parsed.repeatables.get('--secret-file'),
      secretsJsonFile: parsed.strings.get('--secrets-json-file'),
      secretStdin: parsed.strings.get('--secret-stdin'),
      secretsJsonStdin: parsed.booleans.has('--secrets-json-stdin'),
      secretFds: parsed.repeatables.get('--secret-fd'),
      promptSecrets: parsed.booleans.has('--prompt-secrets'),
      rawSecret: parsed.booleans.has('--raw-secret'),
      dryRun,
    })
    guard.addSecrets(secrets.rawSecrets)

    const hasPrivateKey = Object.hasOwn(secrets.values, 'privateKey')
    const hasPassphrase = Object.hasOwn(secrets.values, 'passphrase')
    const hasPassword = Object.hasOwn(secrets.values, 'password')
    if (hasPassword && (hasPrivateKey || hasPassphrase)) {
      throw new ArtiumError('INVALID_INPUT', 'Provide either privateKey (+ optional passphrase) or password, not both.', 'Supply either a key credential or a password credential.')
    }
    if (!dryRun && !hasPrivateKey && !hasPassword) {
      throw new ArtiumError('INVALID_INPUT', 'An SSH credential requires privateKey or password.', 'Pass --secret-file privateKey=<path> or --secret-file password=<path>.')
    }

    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const credentials = await fetchSshCredentials(client, ticket)
    const existing = credentials.find(c => c.id === id)

    if (dryRun) {
      const markers: Record<string, '[provided]' | '[unchanged]' | '[required]'> = {}
      if (hasPrivateKey) markers.privateKey = '[provided]'
      if (hasPassphrase) markers.passphrase = '[provided]'
      if (hasPassword) markers.password = '[provided]'
      if (!hasPrivateKey && !hasPassword) markers.privateKey = '[required]'
      emitDryRun(guard, {
        action: 'ssh-credential-save',
        target: id,
        changes: computeChanges({}, {}, markers),
        next: `artium-axi admin ssh credentials save ${id} --secret-file privateKey=<path>`,
        json: parsed.json,
      })
      return
    }

    const saved = await client.authenticated(
      '/v1/admin/ssh/credential',
      'POST',
      {
        id,
        expectedRevision: overrideRev ?? existing?.revision ?? 0,
        confirm: true,
        ...secrets.values,
      },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as { id: string, revision: number }
    emitStructured(guard, { status: existing ? 'updated' : 'created', ...saved }, parsed.json)
    return
  }

  if (sub === 'delete') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--confirm': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin ssh credentials delete <id> --confirm <id> [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh credentials delete <id> --confirm <id> [--dry-run] [--json]\n')
      return
    }
    const id = parsed.positionals[0]!
    const confirm = parsed.strings.get('--confirm')
    const dryRun = parsed.booleans.has('--dry-run')
    if (!dryRun && !confirm) {
      throw new ArtiumError('INVALID_INPUT', `Deleting SSH credential ${JSON.stringify(id)} requires --confirm ${id}.`, `Repeat with --confirm ${id}.`)
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const credentials = await fetchSshCredentials(client, ticket)
    const existing = credentials.find(c => c.id === id)
    if (!existing) throw new ArtiumError('NOT_FOUND', `SSH credential ${JSON.stringify(id)} was not found.`, 'Run artium-axi admin ssh credentials list to see available credentials.')
    if (dryRun) {
      emitDryRun(guard, {
        action: 'ssh-credential-delete',
        target: id,
        changes: [{ field: 'deleted', before: false, after: true }],
        next: `artium-axi admin ssh credentials delete ${id} --confirm ${id}`,
        json: parsed.json,
      })
      return
    }
    await client.authenticated(
      '/v1/admin/ssh/credential-delete',
      'POST',
      { id, expectedRevision: existing.revision, confirm: true },
      undefined,
      { 'x-artium-reauth-ticket': ticket, 'x-artium-confirm-name': confirm! },
    )
    emitStructured(guard, { status: 'deleted', id }, parsed.json)
    return
  }

  throw new ArtiumError('INVALID_INPUT', `Unknown ssh credentials subcommand ${JSON.stringify(sub.split('=')[0])}.`, 'Valid subcommands: list, save, delete.')
}

async function handleBindings(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  const helpText = [
    'purpose: Manage SSH host credential bindings.',
    'usage: artium-axi admin ssh bindings save --host <host> --username <user> --credential <cred> [--sudo] [--dry-run] [--json]',
    'commands[1]{command,purpose}:',
    '  save,"Bind an ordinary or sudo account and credential to an SSH host."',
  ].join('\n') + '\n'
  if (handleGroupHelp(args, { helpText, usage: 'artium-axi admin ssh bindings save [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)
  if (sub !== 'save') {
    throw new ArtiumError('INVALID_INPUT', `Unknown ssh bindings subcommand ${JSON.stringify(sub.split('=')[0])}.`, 'Valid subcommands: save.')
  }
  const parsed = parseCommandArgs(subArgs, {
    flags: {
      '--host': 'string',
      '--username': 'string',
      '--credential': 'string',
      '--sudo': 'boolean',
      '--expected-revision': 'string',
      '--dry-run': 'boolean',
    },
    usage: 'artium-axi admin ssh bindings save --host <host> --username <user> --credential <cred> [--sudo] [--expected-revision <n>] [--dry-run] [--json]',
  })
  if (parsed.help) {
    guard.write('stdout', 'usage: artium-axi admin ssh bindings save --host <host> --username <user> --credential <cred> [--sudo] [--expected-revision <n>] [--dry-run] [--json]\n')
    return
  }
  const host = parsed.strings.get('--host')
  const username = parsed.strings.get('--username')
  const credential = parsed.strings.get('--credential')
  const sudo = parsed.booleans.has('--sudo')
  const dryRun = parsed.booleans.has('--dry-run')
  const expRevRaw = parsed.strings.get('--expected-revision')
  const overrideRev = expRevRaw !== undefined ? parseIntInRange(expRevRaw, '--expected-revision', 0, Number.MAX_SAFE_INTEGER) : undefined
  if (!host || !username || !credential) {
    throw new ArtiumError('INVALID_INPUT', '--host, --username, and --credential are required.', 'Specify --host, --username, and --credential.')
  }
  const client = createClient()
  const ticket = requireCachedReauthTicket(client, guard, { environment })
  const data = await fetchSshHosts(client, ticket)
  const hostRow = data.hosts.find(h => h.id === host)
  if (!hostRow) throw new ArtiumError('NOT_FOUND', `SSH host ${JSON.stringify(host)} was not found.`, 'Run artium-axi admin ssh hosts list to see available hosts.')
  const existing = data.bindings.find(b => b.host === host && Boolean(b.sudo) === sudo)
  const before = existing ? { username: existing.username, credential: existing.credential, sudo: Boolean(existing.sudo) } : {}
  const after = { username, credential, sudo }
  const changes = computeChanges(before, after)
  if (existing && !changes.length) {
    emitNoOp(guard, { action: 'ssh-binding-save', target: `${host}:${sudo ? 'sudo' : 'ordinary'}`, message: 'SSH binding already matches desired state.', json: parsed.json })
    return
  }
  if (dryRun) {
    emitDryRun(guard, {
      action: 'ssh-binding-save',
      target: `${host}:${sudo ? 'sudo' : 'ordinary'}`,
      changes,
      next: `artium-axi admin ssh bindings save --host ${host} --username ${username} --credential ${credential}${sudo ? ' --sudo' : ''}`,
      json: parsed.json,
    })
    return
  }
  const saved = await client.authenticated(
    '/v1/admin/ssh/binding',
    'POST',
    { host, sudo, username, credential, expectedRevision: overrideRev ?? hostRow.revision, confirm: true },
    undefined,
    { 'x-artium-reauth-ticket': ticket },
  ) as { id: string, revision: number }
  emitStructured(guard, { status: 'saved', ...saved, sudo }, parsed.json)
}

async function handleGrants(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  const helpText = [
    'purpose: Manage per-user SSH host grants.',
    'usage: artium-axi admin ssh grants save --host <host> --user <user> [--shell|--no-shell] [--sudo|--no-sudo] [--dry-run] [--json]',
    'commands[1]{command,purpose}:',
    '  save,"Grant or update a user\'s shell/sudo access on an SSH host."',
  ].join('\n') + '\n'
  if (handleGroupHelp(args, { helpText, usage: 'artium-axi admin ssh grants save [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)
  if (sub !== 'save') {
    throw new ArtiumError('INVALID_INPUT', `Unknown ssh grants subcommand ${JSON.stringify(sub.split('=')[0])}.`, 'Valid subcommands: save.')
  }
  const parsed = parseCommandArgs(subArgs, {
    flags: {
      '--host': 'string',
      '--user': 'string',
      '--shell': 'boolean',
      '--no-shell': 'boolean',
      '--sudo': 'boolean',
      '--no-sudo': 'boolean',
      '--expected-revision': 'string',
      '--dry-run': 'boolean',
    },
    usage: 'artium-axi admin ssh grants save --host <host> --user <user> [--shell|--no-shell] [--sudo|--no-sudo] [--expected-revision <n>] [--dry-run] [--json]',
  })
  if (parsed.help) {
    guard.write('stdout', 'usage: artium-axi admin ssh grants save --host <host> --user <user> [--shell|--no-shell] [--sudo|--no-sudo] [--expected-revision <n>] [--dry-run] [--json]\n')
    return
  }
  if (parsed.booleans.has('--shell') && parsed.booleans.has('--no-shell')) {
    throw new ArtiumError('INVALID_INPUT', '--shell and --no-shell cannot be combined.', 'Choose either --shell or --no-shell.')
  }
  if (parsed.booleans.has('--sudo') && parsed.booleans.has('--no-sudo')) {
    throw new ArtiumError('INVALID_INPUT', '--sudo and --no-sudo cannot be combined.', 'Choose either --sudo or --no-sudo.')
  }
  const host = parsed.strings.get('--host')
  const userSelector = parsed.strings.get('--user')
  const dryRun = parsed.booleans.has('--dry-run')
  const expRevRaw = parsed.strings.get('--expected-revision')
  const overrideRev = expRevRaw !== undefined ? parseIntInRange(expRevRaw, '--expected-revision', 0, Number.MAX_SAFE_INTEGER) : undefined
  if (!host || !userSelector) {
    throw new ArtiumError('INVALID_INPUT', '--host and --user are required.', 'Specify --host and --user.')
  }
  const client = createClient()
  const ticket = requireCachedReauthTicket(client, guard, { environment })
  const data = await fetchSshHosts(client, ticket)
  const hostRow = data.hosts.find(h => h.id === host)
  if (!hostRow) throw new ArtiumError('NOT_FOUND', `SSH host ${JSON.stringify(host)} was not found.`, 'Run artium-axi admin ssh hosts list to see available hosts.')
  const userId = await resolveUserId(client, ticket, userSelector)
  const existing = data.grants.find(g => g.host === host && g.user === userId)

  const sudo = parsed.booleans.has('--sudo') ? true : parsed.booleans.has('--no-sudo') ? false : Boolean(existing?.sudo ?? false)
  const shell = parsed.booleans.has('--shell') ? true : parsed.booleans.has('--no-shell') ? false : (sudo ? true : Boolean(existing?.shell ?? true))
  if (sudo && !shell) {
    throw new ArtiumError('INVALID_INPUT', '--sudo requires --shell.', 'Enable --shell when granting --sudo.')
  }

  const before = existing ? { shell: Boolean(existing.shell), sudo: Boolean(existing.sudo) } : {}
  const after = { shell, sudo }
  const changes = computeChanges(before, after)
  if (existing && !changes.length) {
    emitNoOp(guard, { action: 'ssh-grant-save', target: `${host}:${userId}`, message: 'SSH grant already matches desired state.', json: parsed.json })
    return
  }
  if (dryRun) {
    emitDryRun(guard, {
      action: 'ssh-grant-save',
      target: `${host}:${userId}`,
      changes,
      next: `artium-axi admin ssh grants save --host ${host} --user ${userSelector}${shell ? ' --shell' : ' --no-shell'}${sudo ? ' --sudo' : ''}`,
      json: parsed.json,
    })
    return
  }
  const saved = await client.authenticated(
    '/v1/admin/ssh/grant',
    'POST',
    { host, user: userId, shell, sudo, expectedRevision: overrideRev ?? hostRow.revision, confirm: true },
    undefined,
    { 'x-artium-reauth-ticket': ticket },
  ) as { id: string, revision: number }
  emitStructured(guard, { status: 'saved', ...saved, user: userId, shell, sudo }, parsed.json)
}

async function handleSshAudit(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  const helpText = [
    'purpose: Read and export SSH execution and connection audit logs.',
    'usage: artium-axi admin ssh audit <list|export> [options]',
    'commands[2]{command,purpose}:',
    '  list,"List SSH executions, connections, and denials."',
    '  export,"Stream SSH audit metadata export to a new 0600 file."',
  ].join('\n') + '\n'
  if (handleGroupHelp(args, { helpText, usage: 'artium-axi admin ssh audit <list|export> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--before': 'string', '--id': 'string' },
      usage: 'artium-axi admin ssh audit list [--before <cursor>] [--id <exec-id>] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh audit list [--before <cursor>] [--id <exec-id>] [--json]\n')
      return
    }
    const params = new URLSearchParams()
    const before = parsed.strings.get('--before')
    const id = parsed.strings.get('--id')
    if (before !== undefined) params.set('before', String(parseIntInRange(before, '--before', 1, Number.MAX_SAFE_INTEGER)))
    if (id !== undefined) params.set('id', id)
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const qs = params.size ? `?${params.toString()}` : ''
    const data = await client.authenticated(`/v1/admin/ssh/audit${qs}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as {
      executions: { id: string, host: string, account: string, outcome: string, startedAt: string }[]
      count: number
      nextCursor: number | null
      connections: unknown[]
      denials: unknown[]
    }
    if (parsed.json) {
      emitStructured(guard, data, true)
      return
    }
    emitStructured(guard, {
      count: `${data.count} shown`,
      ...(data.nextCursor !== null ? { nextCursor: data.nextCursor } : {}),
      executions: data.executions.length
        ? data.executions.map(e => ({ id: e.id, host: e.host, account: e.account, outcome: e.outcome, startedAt: e.startedAt }))
        : '0 SSH executions found',
      connectionsCount: data.connections.length,
      denialsCount: data.denials.length,
    }, false)
    return
  }

  if (sub === 'export') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--before': 'string', '--id': 'string', '--output': 'string' },
      usage: 'artium-axi admin ssh audit export --output <path> [--before <cursor>] [--id <exec-id>] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin ssh audit export --output <path> [--before <cursor>] [--id <exec-id>] [--json]\n')
      return
    }
    const outputPath = parsed.strings.get('--output')
    if (!outputPath) {
      throw new ArtiumError('INVALID_INPUT', '--output <path> is required.', 'Pass --output <new-file-path>.')
    }
    checkNewOutputPathOffline(outputPath, 'Export file')
    const params = new URLSearchParams()
    const before = parsed.strings.get('--before')
    const id = parsed.strings.get('--id')
    if (before !== undefined) params.set('before', String(parseIntInRange(before, '--before', 1, Number.MAX_SAFE_INTEGER)))
    if (id !== undefined) params.set('id', id)
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const qs = params.size ? `?${params.toString()}` : ''
    const { bytes } = await streamExportToPrivateFile(client, `/v1/admin/ssh/audit/export${qs}`, ticket, outputPath)
    emitStructured(guard, { status: 'exported', output: outputPath, bytes, mode: '0600' }, parsed.json)
    return
  }

  throw new ArtiumError('INVALID_INPUT', `Unknown ssh audit subcommand ${JSON.stringify(sub.split('=')[0])}.`, 'Valid subcommands: list, export.')
}

export async function adminSshCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, { helpText: sshHelpText, usage: 'artium-axi admin ssh <hosts|credentials|bindings|grants|audit> <subcommand> [options]' }, guard)) return
  const group = args[0]!
  const rest = args.slice(1)
  if (group === 'hosts') {
    await handleHosts(rest, createClient, guard, environment)
    return
  }
  if (group === 'credentials') {
    await handleCredentials(rest, createClient, guard, environment)
    return
  }
  if (group === 'bindings') {
    await handleBindings(rest, createClient, guard, environment)
    return
  }
  if (group === 'grants') {
    await handleGrants(rest, createClient, guard, environment)
    return
  }
  if (group === 'audit') {
    await handleSshAudit(rest, createClient, guard, environment)
    return
  }
  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown ssh subcommand ${JSON.stringify(group.split('=')[0])}.`,
    'Valid subcommands: hosts, credentials, bindings, grants, audit.',
  )
}
