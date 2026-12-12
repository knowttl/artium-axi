import { lstatSync, writeSync } from 'node:fs'
import type { RoleRuleMatchesResponse, SsoProvidersSchemaResponse } from '../../server/admin/parity-api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import { assembleCredentialInput, credentialInputFlags, parseOfflineNonSecretInput } from './fields.js'
import {
  computeChanges,
  emitDryRun,
  emitNoOp,
  emitStructured,
  handleGroupHelp,
  parseCommandArgs,
  writePrivateNewFile,
} from './plan.js'

interface ProviderRecord {
  id: string
  name: string
  kind: 'entra' | 'oidc'
  issuer: string
  tenantId?: string
  enabled: boolean
  revision: number
  updatedAt: number | null
  updatedBy: string | null
}

interface ProviderCredentialResponse {
  configured: boolean
  revision: number
  updatedAt: number | null
  updatedBy: string | null
  metadata: Record<string, unknown>
}

interface RoleRuleRecord {
  id: string
  providerId: string
  claim: string
  value: string
  roleId: string
  revision: number
  updatedAt: number | null
  updatedBy: string | null
}

interface InvitationRecord {
  id: string
  providerId: string
  expectedUsername: string
  displayName: string
  userId: string | null
  roleIds: string[]
  createdAt: number
  createdBy: string
  expiresAt: number
  claimedAt: number | null
  revokedAt: number | null
  status: 'pending' | 'expired' | 'claimed' | 'revoked'
  revision: number
}

interface RoleSummary {
  id: string
  name: string
}

interface UserSummary {
  id: string
  username: string
}

export interface SsoCommandOptions {
  stdoutIsTty?: boolean
}

const ssoHelpText = [
  'purpose: Manage SSO providers, role rules, and invitations.',
  'usage: artium-axi admin sso <providers|rules|invitations> <subcommand> [options]',
  'commands[3]{command,purpose}:',
  '  providers,"List, create, update, configure credentials for, and enable/disable SSO providers."',
  '  rules,"List, create, update, delete, and inspect user matches for SSO role rules."',
  '  invitations,"List, create, resend, and revoke one-time SSO invitations."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin sso providers list',
].join('\n') + '\n'

const providersHelpText = [
  'purpose: Manage Entra ID and OpenID Connect SSO providers.',
  'usage: artium-axi admin sso providers <list|schema|create|update|credential|enable|disable> [options]',
  'commands[7]{command,purpose}:',
  '  list,"List configured SSO providers."',
  '  schema,"Show SSO provider credential schema (entra and oidc)."',
  '  create,"Create an Entra ID or OIDC SSO provider."',
  '  update,"Update an SSO provider name, tenant ID, or issuer."',
  '  credential,"Read or save an SSO provider credential."',
  '  enable,"Enable an SSO provider (requires break-glass local admin)."',
  '  disable,"Disable an SSO provider."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin sso providers list',
].join('\n') + '\n'

const rulesHelpText = [
  'purpose: Manage SSO role-mapping rules.',
  'usage: artium-axi admin sso rules <list|create|update|delete|matches> [options]',
  'commands[5]{command,purpose}:',
  '  list,"List SSO role rules."',
  '  create,"Create an SSO role rule."',
  '  update,"Update an SSO role rule."',
  '  delete,"Delete an SSO role rule (requires --confirm <value>)."',
  '  matches,"Inspect users matching an SSO role rule."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin sso rules list --provider <provider>',
].join('\n') + '\n'

const invitationsHelpText = [
  'purpose: Manage one-time SSO invitations.',
  'usage: artium-axi admin sso invitations <list|create|resend|revoke> [options]',
  'commands[4]{command,purpose}:',
  '  list,"List SSO invitations."',
  '  create,"Create an SSO invitation (new user or link local user)."',
  '  resend,"Resend an invitation with a rotated token."',
  '  revoke,"Revoke a pending or expired invitation."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin sso invitations list',
].join('\n') + '\n'

function parsePositiveInt(raw: string, flag: string, min = 1, max?: number): number {
  if (!/^\d+$/.test(raw)) {
    throw new ArtiumError('INVALID_INPUT', `Flag ${flag} expects an integer.`, `Pass an integer for ${flag}.`)
  }
  const value = Number(raw)
  if (!Number.isSafeInteger(value) || value < min || (max !== undefined && value > max)) {
    const range = max !== undefined ? `between ${min} and ${max}` : `>= ${min}`
    throw new ArtiumError('INVALID_INPUT', `Flag ${flag} must be ${range}.`, `Pass a value ${range} for ${flag}.`)
  }
  return value
}

async function fetchProviders(client: Client, ticket: string): Promise<ProviderRecord[]> {
  const res = await client.authenticated('/v1/admin/sso/providers', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { providers: ProviderRecord[] }
  return res.providers
}

async function resolveProvider(client: Client, ticket: string, selector: string): Promise<ProviderRecord> {
  const providers = await fetchProviders(client, ticket)
  const exactId = providers.find(p => p.id === selector)
  if (exactId) return exactId
  const matches = providers.filter(p => p.name.toLowerCase() === selector.toLowerCase())
  if (matches.length === 1) return matches[0]!
  if (matches.length > 1) {
    throw new ArtiumError('INVALID_INPUT', `Multiple SSO providers match ${JSON.stringify(selector)}.`, 'Specify the provider UUID instead.')
  }
  throw new ArtiumError('NOT_FOUND', `SSO provider ${JSON.stringify(selector)} was not found.`, 'Run artium-axi admin sso providers list to see available providers.')
}

async function resolveRoleId(client: Client, ticket: string, selector: string): Promise<string> {
  const roles: RoleSummary[] = []
  let cursor: string | null = null
  do {
    const query = cursor ? `?limit=100&cursor=${encodeURIComponent(cursor)}` : '?limit=100'
    const page = await client.authenticated(`/v1/admin/roles${query}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { roles: RoleSummary[], nextCursor: string | null }
    roles.push(...page.roles)
    cursor = page.nextCursor
  } while (cursor)
  const byId = roles.find(r => r.id === selector)
  if (byId) return byId.id
  const byName = roles.filter(r => r.name.toLowerCase() === selector.toLowerCase())
  if (byName.length === 1) return byName[0]!.id
  if (byName.length > 1) throw new ArtiumError('INVALID_INPUT', `Multiple roles match ${JSON.stringify(selector)}.`, 'Specify the role UUID instead.')
  throw new ArtiumError('NOT_FOUND', `Role ${JSON.stringify(selector)} was not found.`, 'Run artium-axi admin roles list to see available roles.')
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

async function findRuleById(client: Client, ticket: string, ruleId: string, providerSelector?: string): Promise<RoleRuleRecord> {
  const providers = providerSelector
    ? [await resolveProvider(client, ticket, providerSelector)]
    : await fetchProviders(client, ticket)
  for (const provider of providers) {
    const res = await client.authenticated(`/v1/admin/sso/role-rules?providerId=${encodeURIComponent(provider.id)}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { rules: RoleRuleRecord[] }
    const found = res.rules.find(r => r.id === ruleId)
    if (found) return found
  }
  throw new ArtiumError('NOT_FOUND', `SSO role rule ${JSON.stringify(ruleId)} was not found.`, 'Run artium-axi admin sso rules list to see available rules.')
}

async function findInvitationById(client: Client, ticket: string, id: string): Promise<InvitationRecord> {
  let cursor: string | null = null
  do {
    const query = cursor ? `?limit=100&cursor=${encodeURIComponent(cursor)}` : '?limit=100'
    const page = await client.authenticated(`/v1/admin/sso/invitations${query}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { invitations: InvitationRecord[], nextCursor: string | null }
    const found = page.invitations.find(inv => inv.id === id)
    if (found) return found
    cursor = page.nextCursor
  } while (cursor)
  throw new ArtiumError('NOT_FOUND', `Invitation ${JSON.stringify(id)} was not found.`, 'Run artium-axi admin sso invitations list to see available invitations.')
}

function validateClaimUrlPreflight(
  parsed: ReturnType<typeof parseCommandArgs>,
  stdoutIsTty: boolean,
  dryRun: boolean,
): { claimUrlFile?: string, claimUrlFd?: number, printClaimUrl: boolean } {
  const claimUrlFile = parsed.strings.get('--claim-url-file')
  const claimUrlFdRaw = parsed.strings.get('--claim-url-fd')
  const printClaimUrl = parsed.booleans.has('--print-claim-url')
  const claimUrlFd = claimUrlFdRaw !== undefined ? parsePositiveInt(claimUrlFdRaw, '--claim-url-fd', 3) : undefined

  if (claimUrlFile !== undefined && claimUrlFd !== undefined) {
    throw new ArtiumError('INVALID_INPUT', '--claim-url-file and --claim-url-fd cannot be combined.', 'Choose one claim URL destination.')
  }
  if (!dryRun && !stdoutIsTty && !claimUrlFile && claimUrlFd === undefined && !printClaimUrl) {
    throw new ArtiumError(
      'INVALID_INPUT',
      'Non-interactive invitation creation requires a claim URL destination.',
      'Pass --claim-url-file <0600-path>, --claim-url-fd <fd>, or --print-claim-url.',
    )
  }
  if (!dryRun && claimUrlFile !== undefined) {
    try {
      lstatSync(claimUrlFile)
      throw new ArtiumError('INVALID_INPUT', `Claim URL file ${JSON.stringify(claimUrlFile)} already exists.`, 'Choose a new file path that does not exist yet.')
    } catch (error) {
      if (error instanceof ArtiumError) throw error
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw new ArtiumError('INVALID_INPUT', `Could not inspect claim URL file ${JSON.stringify(claimUrlFile)}.`, 'Choose a new regular file path.')
      }
    }
  }
  return { claimUrlFile, claimUrlFd, printClaimUrl }
}

function deliverClaimUrl(
  client: Client,
  claimPath: string,
  dest: { claimUrlFile?: string, claimUrlFd?: number, printClaimUrl: boolean },
  stdoutIsTty: boolean,
  guard: AdminOutputGuard,
): { claimUrl?: string, claimUrlDestination?: string } {
  const fullUrl = `${client.serverUrl}${claimPath}`
  const tokenMatch = /[?&]invitation=([^&]+)/.exec(claimPath)
  const rawToken = tokenMatch?.[1]

  if (dest.claimUrlFile) {
    writePrivateNewFile(dest.claimUrlFile, `${fullUrl}\n`, 'Claim URL file')
  }
  if (dest.claimUrlFd !== undefined) {
    try {
      writeSync(dest.claimUrlFd, `${fullUrl}\n`, undefined, 'utf8')
    } catch {
      throw new ArtiumError('INVALID_INPUT', `Could not write claim URL to file descriptor ${dest.claimUrlFd}.`, 'Verify the descriptor is open for writing.')
    }
  }

  const shouldPrint = dest.printClaimUrl || (stdoutIsTty && !dest.claimUrlFile && dest.claimUrlFd === undefined)
  if (!shouldPrint) {
    const secrets = [fullUrl, claimPath, ...(rawToken ? [rawToken] : [])]
    guard.addSecrets(secrets)
    return {
      claimUrlDestination: dest.claimUrlFile
        ? `file:${dest.claimUrlFile}`
        : `fd:${dest.claimUrlFd}`,
    }
  }
  return { claimUrl: fullUrl }
}

async function handleProviders(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  if (handleGroupHelp(args, { helpText: providersHelpText, usage: 'artium-axi admin sso providers <subcommand> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, { flags: {}, usage: 'artium-axi admin sso providers list [--json]' })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso providers list [--json]\n')
      return
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const providers = await fetchProviders(client, ticket)
    if (parsed.json) {
      emitStructured(guard, { providers, totalCount: providers.length }, true)
      return
    }
    if (!providers.length) {
      emitStructured(guard, { providers: '0 SSO providers configured', count: '0 of 0 total' }, false)
      return
    }
    emitStructured(guard, {
      count: `${providers.length} of ${providers.length} total`,
      providers: providers.map(p => ({ id: p.id, name: p.name, kind: p.kind, enabled: p.enabled, issuer: p.issuer })),
    }, false)
    return
  }

  if (sub === 'schema') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {},
      minPositionals: 0,
      maxPositionals: 1,
      usage: 'artium-axi admin sso providers schema [entra|oidc] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso providers schema [entra|oidc] [--json]\n')
      return
    }
    const kindFilter = parsed.positionals[0]
    if (kindFilter !== undefined && kindFilter !== 'entra' && kindFilter !== 'oidc') {
      throw new ArtiumError('INVALID_INPUT', `Unknown provider kind ${JSON.stringify(kindFilter)}.`, 'Use entra or oidc.')
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const schema = await client.authenticated('/v1/admin/sso/providers/schema', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as SsoProvidersSchemaResponse
    emitStructured(guard, kindFilter ? schema.providers[kindFilter] : schema, parsed.json)
    return
  }

  if (sub === 'create') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--name': 'string',
        '--kind': 'string',
        '--tenant-id': 'string',
        '--issuer': 'string',
        '--dry-run': 'boolean',
      },
      usage: 'artium-axi admin sso providers create --name <name> --kind entra|oidc (--tenant-id <uuid> | --issuer <url>) [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso providers create --name <name> --kind entra|oidc (--tenant-id <uuid> | --issuer <url>) [--dry-run] [--json]\n')
      return
    }
    const name = parsed.strings.get('--name')
    const kind = parsed.strings.get('--kind')
    const tenantId = parsed.strings.get('--tenant-id')
    const issuer = parsed.strings.get('--issuer')
    const dryRun = parsed.booleans.has('--dry-run')
    if (!name) throw new ArtiumError('INVALID_INPUT', '--name is required.', 'Pass --name <provider-name>.')
    if (kind !== 'entra' && kind !== 'oidc') {
      throw new ArtiumError('INVALID_INPUT', '--kind must be entra or oidc.', 'Pass --kind entra or --kind oidc.')
    }
    if (kind === 'entra' && (!tenantId || issuer)) {
      throw new ArtiumError('INVALID_INPUT', 'Entra providers require --tenant-id and do not accept --issuer.', 'Pass --tenant-id <uuid>.')
    }
    if (kind === 'oidc' && (!issuer || tenantId)) {
      throw new ArtiumError('INVALID_INPUT', 'OIDC providers require --issuer and do not accept --tenant-id.', 'Pass --issuer <https-url>.')
    }
    const payload = kind === 'entra' ? { name, kind, tenantId: tenantId! } : { name, kind, issuer: issuer! }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    if (dryRun) {
      const next = kind === 'entra'
        ? `artium-axi admin sso providers create --name ${name} --kind entra --tenant-id ${tenantId}`
        : `artium-axi admin sso providers create --name ${name} --kind oidc --issuer ${issuer}`
      emitDryRun(guard, {
        action: 'sso-provider-create',
        target: name,
        changes: computeChanges({}, payload),
        next,
        json: parsed.json,
      })
      return
    }
    const created = await client.authenticated('/v1/admin/sso/providers', 'POST', payload, undefined, { 'x-artium-reauth-ticket': ticket }) as ProviderRecord
    emitStructured(guard, { status: 'created', provider: created }, parsed.json)
    return
  }

  if (sub === 'update') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--name': 'string',
        '--tenant-id': 'string',
        '--issuer': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin sso providers update <provider> [--name <name>] [--tenant-id <uuid>] [--issuer <url>] [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso providers update <provider> [--name <name>] [--tenant-id <uuid>] [--issuer <url>] [--dry-run] [--json]\n')
      return
    }
    const selector = parsed.positionals[0]!
    const nextName = parsed.strings.get('--name')
    const nextTenantId = parsed.strings.get('--tenant-id')
    const nextIssuer = parsed.strings.get('--issuer')
    const dryRun = parsed.booleans.has('--dry-run')
    if (nextName === undefined && nextTenantId === undefined && nextIssuer === undefined) {
      throw new ArtiumError('INVALID_INPUT', 'Specify at least one field to update.', 'Pass --name, --tenant-id, or --issuer.')
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const current = await resolveProvider(client, ticket, selector)
    if (current.kind === 'entra' && nextIssuer !== undefined) {
      throw new ArtiumError('INVALID_INPUT', 'Entra providers use --tenant-id, not --issuer.', 'Pass --tenant-id <uuid>.')
    }
    if (current.kind === 'oidc' && nextTenantId !== undefined) {
      throw new ArtiumError('INVALID_INPUT', 'OIDC providers use --issuer, not --tenant-id.', 'Pass --issuer <https-url>.')
    }
    const desired = current.kind === 'entra'
      ? { kind: 'entra' as const, name: nextName ?? current.name, tenantId: nextTenantId ?? current.tenantId! }
      : { kind: 'oidc' as const, name: nextName ?? current.name, issuer: nextIssuer ?? current.issuer }
    const before = current.kind === 'entra'
      ? { name: current.name, tenantId: current.tenantId }
      : { name: current.name, issuer: current.issuer }
    const after = current.kind === 'entra'
      ? { name: desired.name, tenantId: desired.tenantId }
      : { name: desired.name, issuer: desired.issuer }
    const changes = computeChanges(before, after)
    if (!changes.length) {
      emitNoOp(guard, { action: 'sso-provider-update', target: current.name, message: 'Provider settings already match desired state.', json: parsed.json })
      return
    }
    if (dryRun) {
      emitDryRun(guard, {
        action: 'sso-provider-update',
        target: current.name,
        changes,
        next: `artium-axi admin sso providers update ${selector}${nextName ? ` --name ${nextName}` : ''}${nextTenantId ? ` --tenant-id ${nextTenantId}` : ''}${nextIssuer ? ` --issuer ${nextIssuer}` : ''}`,
        json: parsed.json,
      })
      return
    }
    const updated = await client.authenticated(
      `/v1/admin/sso/providers/${encodeURIComponent(current.id)}`,
      'PATCH',
      { ...desired, expectedRevision: current.revision },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as ProviderRecord
    emitStructured(guard, { status: 'updated', provider: updated }, parsed.json)
    return
  }

  if (sub === 'credential') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        ...credentialInputFlags,
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin sso providers credential <provider> [--field k=v]... [--secret-file k=path]... [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso providers credential <provider> [--field k=v]... [--secret-file k=path]... [--dry-run] [--json]\n')
      return
    }
    const selector = parsed.positionals[0]!
    const dryRun = parsed.booleans.has('--dry-run')
    const hasWriteInput = dryRun
      || (parsed.repeatables.get('--field')?.length ?? 0) > 0
      || parsed.strings.has('--config-json')
      || parsed.strings.has('--config-json-file')
      || (parsed.repeatables.get('--secret-file')?.length ?? 0) > 0
      || parsed.strings.has('--secrets-json-file')
      || parsed.strings.has('--secret-stdin')
      || parsed.booleans.has('--secrets-json-stdin')
      || (parsed.repeatables.get('--secret-fd')?.length ?? 0) > 0
      || parsed.booleans.has('--prompt-secrets')
      || parsed.booleans.has('--raw-secret')

    if (hasWriteInput) parseOfflineNonSecretInput(parsed)

    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const provider = await resolveProvider(client, ticket, selector)
    const currentCred = await client.authenticated(
      `/v1/admin/sso/providers/${encodeURIComponent(provider.id)}/credential`,
      'GET',
      undefined,
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as ProviderCredentialResponse

    if (!hasWriteInput) {
      emitStructured(guard, { provider: provider.name, providerId: provider.id, ...currentCred }, parsed.json)
      return
    }

    const schemaRes = await client.authenticated('/v1/admin/sso/providers/schema', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as SsoProvidersSchemaResponse
    const kindSchema = schemaRes.providers[provider.kind]
    const assembled = await assembleCredentialInput(kindSchema, parsed, guard, {
      mode: 'patch',
      configured: currentCred.configured,
      dryRun,
    })

    const value: Record<string, unknown> = {
      ...(provider.kind === 'entra' && provider.tenantId ? { tenantId: provider.tenantId } : {}),
      ...assembled.payload,
    }

    if (dryRun) {
      const nonSecretTarget: Record<string, unknown> = {
        ...(provider.kind === 'entra' && provider.tenantId ? { tenantId: provider.tenantId } : {}),
        ...assembled.nonSecretFields,
      }
      emitDryRun(guard, {
        action: 'sso-provider-credential',
        target: provider.name,
        changes: computeChanges(currentCred.metadata, nonSecretTarget, assembled.secretMarkers),
        next: `artium-axi admin sso providers credential ${selector}`,
        json: parsed.json,
      })
      return
    }

    const saved = await client.authenticated(
      `/v1/admin/sso/providers/${encodeURIComponent(provider.id)}/credential`,
      'PATCH',
      {
        value,
        expectedRevision: currentCred.revision,
        expectedProviderRevision: provider.revision,
      },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as ProviderCredentialResponse
    emitStructured(guard, { status: 'saved', provider: provider.name, providerId: provider.id, ...saved }, parsed.json)
    return
  }

  if (sub === 'enable' || sub === 'disable') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: `artium-axi admin sso providers ${sub} <provider> [--dry-run] [--json]`,
    })
    if (parsed.help) {
      guard.write('stdout', `usage: artium-axi admin sso providers ${sub} <provider> [--dry-run] [--json]\n`)
      return
    }
    const selector = parsed.positionals[0]!
    const desired = sub === 'enable'
    const dryRun = parsed.booleans.has('--dry-run')
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const provider = await resolveProvider(client, ticket, selector)
    if (provider.enabled === desired) {
      emitNoOp(guard, { action: `sso-provider-${sub}`, target: provider.name, message: `Provider is already ${desired ? 'enabled' : 'disabled'}.`, json: parsed.json })
      return
    }
    if (dryRun) {
      emitDryRun(guard, {
        action: `sso-provider-${sub}`,
        target: provider.name,
        changes: [{ field: 'enabled', before: provider.enabled, after: desired }],
        next: `artium-axi admin sso providers ${sub} ${selector}`,
        json: parsed.json,
      })
      return
    }
    const updated = await client.authenticated(
      `/v1/admin/sso/providers/${encodeURIComponent(provider.id)}/activation`,
      'PATCH',
      { enabled: desired, expectedRevision: provider.revision },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as ProviderRecord
    emitStructured(guard, { status: desired ? 'enabled' : 'disabled', provider: updated }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown sso providers subcommand ${JSON.stringify(sub.split('=')[0])}.`,
    'Valid subcommands: list, schema, create, update, credential, enable, disable.',
  )
}

async function handleRules(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  if (handleGroupHelp(args, { helpText: rulesHelpText, usage: 'artium-axi admin sso rules <subcommand> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--provider': 'string' },
      usage: 'artium-axi admin sso rules list [--provider <provider>] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso rules list [--provider <provider>] [--json]\n')
      return
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const providerSelector = parsed.strings.get('--provider')
    const providers = providerSelector
      ? [await resolveProvider(client, ticket, providerSelector)]
      : await fetchProviders(client, ticket)
    const rules: RoleRuleRecord[] = []
    for (const provider of providers) {
      const res = await client.authenticated(`/v1/admin/sso/role-rules?providerId=${encodeURIComponent(provider.id)}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { rules: RoleRuleRecord[] }
      rules.push(...res.rules)
    }
    if (parsed.json) {
      emitStructured(guard, { rules, totalCount: rules.length }, true)
      return
    }
    if (!rules.length) {
      emitStructured(guard, { rules: '0 SSO role rules found', count: '0 of 0 total' }, false)
      return
    }
    emitStructured(guard, {
      count: `${rules.length} of ${rules.length} total`,
      rules: rules.map(r => ({ id: r.id, providerId: r.providerId, claim: r.claim, value: r.value, roleId: r.roleId })),
    }, false)
    return
  }

  if (sub === 'create') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--provider': 'string',
        '--claim': 'string',
        '--value': 'string',
        '--role': 'string',
        '--dry-run': 'boolean',
      },
      usage: 'artium-axi admin sso rules create --provider <provider> --claim <claim> --value <value> --role <role> [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso rules create --provider <provider> --claim <claim> --value <value> --role <role> [--dry-run] [--json]\n')
      return
    }
    const providerSelector = parsed.strings.get('--provider')
    const claim = parsed.strings.get('--claim')
    const value = parsed.strings.get('--value')
    const roleSelector = parsed.strings.get('--role')
    const dryRun = parsed.booleans.has('--dry-run')
    if (!providerSelector || !claim || !value || !roleSelector) {
      throw new ArtiumError('INVALID_INPUT', '--provider, --claim, --value, and --role are required.', 'Specify --provider, --claim, --value, and --role.')
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const provider = await resolveProvider(client, ticket, providerSelector)
    const roleId = await resolveRoleId(client, ticket, roleSelector)
    const payload = { providerId: provider.id, claim, value, roleId }
    if (dryRun) {
      emitDryRun(guard, {
        action: 'sso-rule-create',
        target: `${provider.name}:${claim}=${value}`,
        changes: computeChanges({}, payload),
        next: `artium-axi admin sso rules create --provider ${providerSelector} --claim ${claim} --value ${value} --role ${roleSelector}`,
        json: parsed.json,
      })
      return
    }
    const created = await client.authenticated('/v1/admin/sso/role-rules', 'POST', payload, undefined, { 'x-artium-reauth-ticket': ticket }) as RoleRuleRecord
    emitStructured(guard, { status: 'created', rule: created }, parsed.json)
    return
  }

  if (sub === 'update') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--provider': 'string',
        '--claim': 'string',
        '--value': 'string',
        '--role': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin sso rules update <rule-id> [--provider <provider>] [--claim <claim>] [--value <value>] [--role <role>] [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso rules update <rule-id> [--provider <provider>] [--claim <claim>] [--value <value>] [--role <role>] [--dry-run] [--json]\n')
      return
    }
    const ruleId = parsed.positionals[0]!
    const providerSelector = parsed.strings.get('--provider')
    const claim = parsed.strings.get('--claim')
    const value = parsed.strings.get('--value')
    const roleSelector = parsed.strings.get('--role')
    const dryRun = parsed.booleans.has('--dry-run')
    if (providerSelector === undefined && claim === undefined && value === undefined && roleSelector === undefined) {
      throw new ArtiumError('INVALID_INPUT', 'Specify at least one field to update.', 'Pass --provider, --claim, --value, or --role.')
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const current = await findRuleById(client, ticket, ruleId)
    const nextProviderId = providerSelector ? (await resolveProvider(client, ticket, providerSelector)).id : current.providerId
    const nextRoleId = roleSelector ? await resolveRoleId(client, ticket, roleSelector) : current.roleId
    const desired = {
      providerId: nextProviderId,
      claim: claim ?? current.claim,
      value: value ?? current.value,
      roleId: nextRoleId,
    }
    const before = { providerId: current.providerId, claim: current.claim, value: current.value, roleId: current.roleId }
    const changes = computeChanges(before, desired)
    if (!changes.length) {
      emitNoOp(guard, { action: 'sso-rule-update', target: ruleId, message: 'Role rule already matches desired state.', json: parsed.json })
      return
    }
    if (dryRun) {
      emitDryRun(guard, {
        action: 'sso-rule-update',
        target: ruleId,
        changes,
        next: `artium-axi admin sso rules update ${ruleId}`,
        json: parsed.json,
      })
      return
    }
    const updated = await client.authenticated(
      `/v1/admin/sso/role-rules/${encodeURIComponent(ruleId)}`,
      'PATCH',
      { ...desired, expectedRevision: current.revision },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as RoleRuleRecord
    emitStructured(guard, { status: 'updated', rule: updated }, parsed.json)
    return
  }

  if (sub === 'delete') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--confirm': 'string',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin sso rules delete <rule-id> --confirm <value> [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso rules delete <rule-id> --confirm <value> [--dry-run] [--json]\n')
      return
    }
    const ruleId = parsed.positionals[0]!
    const confirm = parsed.strings.get('--confirm')
    const dryRun = parsed.booleans.has('--dry-run')
    if (!dryRun && !confirm) {
      throw new ArtiumError('INVALID_INPUT', 'Deleting an SSO role rule requires --confirm <value>.', `Repeat with --confirm <rule-value>.`)
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const current = await findRuleById(client, ticket, ruleId)
    if (dryRun) {
      emitDryRun(guard, {
        action: 'sso-rule-delete',
        target: ruleId,
        changes: [{ field: 'deleted', before: false, after: true }],
        next: `artium-axi admin sso rules delete ${ruleId} --confirm ${current.value}`,
        json: parsed.json,
      })
      return
    }
    const deleted = await client.authenticated(
      `/v1/admin/sso/role-rules/${encodeURIComponent(ruleId)}`,
      'DELETE',
      { expectedRevision: current.revision },
      undefined,
      { 'x-artium-reauth-ticket': ticket, 'x-artium-confirm-name': confirm! },
    ) as { id: string, deleted: true }
    emitStructured(guard, { status: 'deleted', ...deleted }, parsed.json)
    return
  }

  if (sub === 'matches') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {},
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin sso rules matches <rule-id> [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso rules matches <rule-id> [--json]\n')
      return
    }
    const ruleId = parsed.positionals[0]!
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const data = await client.authenticated(`/v1/admin/sso/role-rules/${encodeURIComponent(ruleId)}/matches`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as RoleRuleMatchesResponse
    if (parsed.json) {
      emitStructured(guard, data, true)
      return
    }
    emitStructured(guard, {
      ruleId: data.ruleId,
      claim: data.claim,
      value: data.value,
      count: `${data.matches.length} of ${data.matches.length} total`,
      matches: data.matches.length ? data.matches : '0 matching users found',
    }, false)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown sso rules subcommand ${JSON.stringify(sub.split('=')[0])}.`,
    'Valid subcommands: list, create, update, delete, matches.',
  )
}

async function handleInvitations(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment: NodeJS.ProcessEnv,
  options: SsoCommandOptions,
): Promise<void> {
  if (handleGroupHelp(args, { helpText: invitationsHelpText, usage: 'artium-axi admin sso invitations <subcommand> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)
  const stdoutIsTty = options.stdoutIsTty ?? Boolean(process.stdout.isTTY)

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--cursor': 'string', '--limit': 'string' },
      usage: 'artium-axi admin sso invitations list [--cursor <cursor>] [--limit <n>] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso invitations list [--cursor <cursor>] [--limit <n>] [--json]\n')
      return
    }
    const params = new URLSearchParams()
    const cursor = parsed.strings.get('--cursor')
    const limit = parsed.strings.get('--limit')
    if (cursor) params.set('cursor', cursor)
    if (limit) params.set('limit', String(parsePositiveInt(limit, '--limit', 1, 100)))
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const qs = params.size ? `?${params.toString()}` : ''
    const data = await client.authenticated(`/v1/admin/sso/invitations${qs}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { invitations: InvitationRecord[], nextCursor: string | null }
    if (parsed.json) {
      emitStructured(guard, data, true)
      return
    }
    if (!data.invitations.length) {
      emitStructured(guard, { invitations: '0 invitations found', count: '0 of 0 total' }, false)
      return
    }
    emitStructured(guard, {
      count: `${data.invitations.length} shown`,
      ...(data.nextCursor ? { nextCursor: data.nextCursor } : {}),
      invitations: data.invitations.map(inv => ({
        id: inv.id,
        username: inv.expectedUsername,
        displayName: inv.displayName,
        status: inv.status,
        expiresAt: new Date(inv.expiresAt).toISOString(),
      })),
    }, false)
    return
  }

  if (sub === 'create') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--provider': 'string',
        '--username': 'string',
        '--display-name': 'string',
        '--user': 'string',
        '--role': 'repeatable',
        '--expires-in-days': 'string',
        '--claim-url-file': 'string',
        '--claim-url-fd': 'string',
        '--print-claim-url': 'boolean',
        '--dry-run': 'boolean',
      },
      usage: 'artium-axi admin sso invitations create --provider <provider> --username <username> --display-name <name> [--user <user>] [--role <role>]... [--expires-in-days <1-30>] [--claim-url-file <path> | --claim-url-fd <fd> | --print-claim-url] [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso invitations create --provider <provider> --username <username> --display-name <name> [--user <user>] [--role <role>]... [--expires-in-days <1-30>] [--claim-url-file <path> | --claim-url-fd <fd> | --print-claim-url] [--dry-run] [--json]\n')
      return
    }
    const providerSelector = parsed.strings.get('--provider')
    const expectedUsername = parsed.strings.get('--username')
    const displayName = parsed.strings.get('--display-name')
    const userSelector = parsed.strings.get('--user')
    const roleSelectors = parsed.repeatables.get('--role') ?? []
    const expiresRaw = parsed.strings.get('--expires-in-days')
    const expiresInDays = expiresRaw !== undefined ? parsePositiveInt(expiresRaw, '--expires-in-days', 1, 30) : 7
    const dryRun = parsed.booleans.has('--dry-run')

    if (!providerSelector || !expectedUsername || !displayName) {
      throw new ArtiumError('INVALID_INPUT', '--provider, --username, and --display-name are required.', 'Pass --provider, --username, and --display-name.')
    }
    const dest = validateClaimUrlPreflight(parsed, stdoutIsTty, dryRun)

    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const provider = await resolveProvider(client, ticket, providerSelector)
    const userId = userSelector ? await resolveUserId(client, ticket, userSelector) : undefined
    const roleIds: string[] = []
    for (const roleSelector of roleSelectors) {
      roleIds.push(await resolveRoleId(client, ticket, roleSelector))
    }
    const payload = {
      providerId: provider.id,
      expectedUsername,
      displayName,
      ...(userId ? { userId } : {}),
      roleIds,
      expiresInDays,
    }
    if (dryRun) {
      emitDryRun(guard, {
        action: 'sso-invitation-create',
        target: expectedUsername,
        changes: computeChanges({}, payload),
        next: `artium-axi admin sso invitations create --provider ${providerSelector} --username ${expectedUsername} --display-name ${JSON.stringify(displayName)} --claim-url-file <path>`,
        json: parsed.json,
      })
      return
    }
    const created = await client.authenticated('/v1/admin/sso/invitations', 'POST', payload, undefined, { 'x-artium-reauth-ticket': ticket }) as { invitation: InvitationRecord, claimPath: string }
    const claimInfo = deliverClaimUrl(client, created.claimPath, dest, stdoutIsTty, guard)
    emitStructured(guard, { status: 'created', invitation: created.invitation, ...claimInfo }, parsed.json)
    return
  }

  if (sub === 'resend') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--expires-in-days': 'string',
        '--claim-url-file': 'string',
        '--claim-url-fd': 'string',
        '--print-claim-url': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin sso invitations resend <id> [--expires-in-days <1-30>] [--claim-url-file <path> | --claim-url-fd <fd> | --print-claim-url] [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso invitations resend <id> [--expires-in-days <1-30>] [--claim-url-file <path> | --claim-url-fd <fd> | --print-claim-url] [--dry-run] [--json]\n')
      return
    }
    const id = parsed.positionals[0]!
    const expiresRaw = parsed.strings.get('--expires-in-days')
    const expiresInDays = expiresRaw !== undefined ? parsePositiveInt(expiresRaw, '--expires-in-days', 1, 30) : 7
    const dryRun = parsed.booleans.has('--dry-run')
    const dest = validateClaimUrlPreflight(parsed, stdoutIsTty, dryRun)

    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const current = await findInvitationById(client, ticket, id)
    if (dryRun) {
      emitDryRun(guard, {
        action: 'sso-invitation-resend',
        target: id,
        changes: [{ field: 'expiresInDays', before: null, after: expiresInDays }],
        next: `artium-axi admin sso invitations resend ${id} --expires-in-days ${expiresInDays} --claim-url-file <path>`,
        json: parsed.json,
      })
      return
    }
    const resent = await client.authenticated(
      `/v1/admin/sso/invitations/${encodeURIComponent(id)}/resend`,
      'POST',
      { expectedRevision: current.revision, expiresInDays },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as { invitation: InvitationRecord, claimPath: string }
    const claimInfo = deliverClaimUrl(client, resent.claimPath, dest, stdoutIsTty, guard)
    emitStructured(guard, { status: 'resent', invitation: resent.invitation, ...claimInfo }, parsed.json)
    return
  }

  if (sub === 'revoke') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin sso invitations revoke <id> [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin sso invitations revoke <id> [--dry-run] [--json]\n')
      return
    }
    const id = parsed.positionals[0]!
    const dryRun = parsed.booleans.has('--dry-run')
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const current = await findInvitationById(client, ticket, id)
    if (current.status === 'revoked') {
      emitNoOp(guard, { action: 'sso-invitation-revoke', target: id, message: 'Invitation is already revoked.', json: parsed.json })
      return
    }
    if (dryRun) {
      emitDryRun(guard, {
        action: 'sso-invitation-revoke',
        target: id,
        changes: [{ field: 'status', before: current.status, after: 'revoked' }],
        next: `artium-axi admin sso invitations revoke ${id}`,
        json: parsed.json,
      })
      return
    }
    const revoked = await client.authenticated(
      `/v1/admin/sso/invitations/${encodeURIComponent(id)}/revoke`,
      'POST',
      { expectedRevision: current.revision },
      undefined,
      { 'x-artium-reauth-ticket': ticket },
    ) as InvitationRecord
    emitStructured(guard, { status: 'revoked', invitation: revoked }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown sso invitations subcommand ${JSON.stringify(sub.split('=')[0])}.`,
    'Valid subcommands: list, create, resend, revoke.',
  )
}

export async function adminSsoCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
  options: SsoCommandOptions = {},
): Promise<void> {
  if (handleGroupHelp(args, { helpText: ssoHelpText, usage: 'artium-axi admin sso <providers|rules|invitations> <subcommand> [options]' }, guard)) return
  const group = args[0]!
  const rest = args.slice(1)

  if (group === 'providers') {
    await handleProviders(rest, createClient, guard, environment)
    return
  }
  if (group === 'rules') {
    await handleRules(rest, createClient, guard, environment)
    return
  }
  if (group === 'invitations') {
    await handleInvitations(rest, createClient, guard, environment, options)
    return
  }
  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown sso subcommand ${JSON.stringify(group.split('=')[0])}.`,
    'Valid subcommands: providers, rules, invitations.',
  )
}
