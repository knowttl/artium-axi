import type { TokenSettingsResponse } from '../../server/admin/parity-api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import {
  computeChanges,
  emitDryRun,
  emitNoOp,
  emitStructured,
  handleGroupHelp,
  parseCommandArgs,
} from './plan.js'

interface DelegatedTokenRow {
  id: string
  creatorId: string
  label: string
  scopeJson: string
  readOnly: number | boolean
  singleUse: number | boolean
  createdAt: number
  expiresAt: number
  revokedAt: number | null
  consumedAt: number | null
}

const tokensHelpText = [
  'purpose: Manage delegated token policy and active delegated tokens across all users.',
  'usage: artium-axi admin tokens <settings|list|revoke|revoke-all> [options]',
  'commands[4]{command,purpose}:',
  '  settings,"Read or update delegated token minting policy."',
  '  list,"List all users\' delegated tokens."',
  '  revoke,"Revoke one delegated token by ID."',
  '  revoke-all,"Revoke all active delegated tokens (requires --confirm revoke-all)."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin tokens settings',
].join('\n') + '\n'

function parseBooleanString(raw: string, flag: string): boolean {
  if (raw === 'true') return true
  if (raw === 'false') return false
  throw new ArtiumError('INVALID_INPUT', `Flag ${flag} expects true or false.`, `Pass ${flag} true or ${flag} false.`)
}

function parsePositiveNumber(raw: string, flag: string): number {
  const num = Number(raw)
  if (!Number.isFinite(num) || num <= 0) {
    throw new ArtiumError('INVALID_INPUT', `Flag ${flag} expects a positive number.`, `Pass a positive number for ${flag}.`)
  }
  return num
}

function parsePositiveInt(raw: string, flag: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new ArtiumError('INVALID_INPUT', `Flag ${flag} expects a positive integer.`, `Pass a positive integer for ${flag}.`)
  }
  const num = Number(raw)
  if (!Number.isSafeInteger(num) || num <= 0) {
    throw new ArtiumError('INVALID_INPUT', `Flag ${flag} expects a positive integer.`, `Pass a positive integer for ${flag}.`)
  }
  return num
}

export async function adminTokensCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, { helpText: tokensHelpText, usage: 'artium-axi admin tokens <settings|list|revoke|revoke-all> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)

  if (sub === 'settings') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--minting-enabled': 'string',
        '--enable-minting': 'boolean',
        '--disable-minting': 'boolean',
        '--max-lifetime-ms': 'string',
        '--max-lifetime-hours': 'string',
        '--sso-window-ms': 'string',
        '--sso-window-days': 'string',
        '--dry-run': 'boolean',
      },
      usage: 'artium-axi admin tokens settings [--minting-enabled true|false | --enable-minting | --disable-minting] [--max-lifetime-ms <ms> | --max-lifetime-hours <h>] [--sso-window-ms <ms> | --sso-window-days <d>] [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin tokens settings [--minting-enabled true|false | --enable-minting | --disable-minting] [--max-lifetime-ms <ms> | --max-lifetime-hours <h>] [--sso-window-ms <ms> | --sso-window-days <d>] [--dry-run] [--json]\n')
      return
    }

    const mintingRaw = parsed.strings.get('--minting-enabled')
    const enableMinting = parsed.booleans.has('--enable-minting')
    const disableMinting = parsed.booleans.has('--disable-minting')
    if ([mintingRaw !== undefined, enableMinting, disableMinting].filter(Boolean).length > 1) {
      throw new ArtiumError('INVALID_INPUT', 'Specify only one of --minting-enabled, --enable-minting, or --disable-minting.', 'Choose a single minting flag.')
    }
    const maxMsRaw = parsed.strings.get('--max-lifetime-ms')
    const maxHoursRaw = parsed.strings.get('--max-lifetime-hours')
    if (maxMsRaw !== undefined && maxHoursRaw !== undefined) {
      throw new ArtiumError('INVALID_INPUT', '--max-lifetime-ms and --max-lifetime-hours cannot be combined.', 'Choose one max-lifetime flag.')
    }
    const ssoMsRaw = parsed.strings.get('--sso-window-ms')
    const ssoDaysRaw = parsed.strings.get('--sso-window-days')
    if (ssoMsRaw !== undefined && ssoDaysRaw !== undefined) {
      throw new ArtiumError('INVALID_INPUT', '--sso-window-ms and --sso-window-days cannot be combined.', 'Choose one sso-window flag.')
    }

    const desiredMinting = mintingRaw !== undefined
      ? parseBooleanString(mintingRaw, '--minting-enabled')
      : enableMinting ? true : disableMinting ? false : undefined
    const desiredMaxLifetimeMs = maxMsRaw !== undefined
      ? parsePositiveInt(maxMsRaw, '--max-lifetime-ms')
      : maxHoursRaw !== undefined ? Math.round(parsePositiveNumber(maxHoursRaw, '--max-lifetime-hours') * 3_600_000) : undefined
    const desiredSsoWindowMs = ssoMsRaw !== undefined
      ? parsePositiveInt(ssoMsRaw, '--sso-window-ms')
      : ssoDaysRaw !== undefined ? Math.round(parsePositiveNumber(ssoDaysRaw, '--sso-window-days') * 86_400_000) : undefined
    const dryRun = parsed.booleans.has('--dry-run')
    const isUpdate = desiredMinting !== undefined || desiredMaxLifetimeMs !== undefined || desiredSsoWindowMs !== undefined

    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const current = await client.authenticated('/v1/admin/token-settings', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as TokenSettingsResponse

    if (!isUpdate && !dryRun) {
      emitStructured(guard, current, parsed.json)
      return
    }

    const desired: TokenSettingsResponse = {
      mintingEnabled: desiredMinting ?? current.mintingEnabled,
      maxLifetimeMs: desiredMaxLifetimeMs ?? current.maxLifetimeMs,
      ssoWindowMs: desiredSsoWindowMs ?? current.ssoWindowMs,
    }
    const changes = computeChanges(
      { mintingEnabled: current.mintingEnabled, maxLifetimeMs: current.maxLifetimeMs, ssoWindowMs: current.ssoWindowMs },
      { mintingEnabled: desired.mintingEnabled, maxLifetimeMs: desired.maxLifetimeMs, ssoWindowMs: desired.ssoWindowMs },
    )
    if (!changes.length) {
      emitNoOp(guard, { action: 'token-settings', target: 'delegation-settings', message: 'Token settings already match desired state.', json: parsed.json })
      return
    }
    if (dryRun) {
      emitDryRun(guard, {
        action: 'token-settings',
        target: 'delegation-settings',
        changes,
        next: `artium-axi admin tokens settings --minting-enabled ${desired.mintingEnabled} --max-lifetime-ms ${desired.maxLifetimeMs} --sso-window-ms ${desired.ssoWindowMs}`,
        json: parsed.json,
      })
      return
    }
    await client.authenticated('/v1/admin/token-settings', 'PATCH', desired, undefined, { 'x-artium-reauth-ticket': ticket })
    emitStructured(guard, { status: 'updated', ...desired }, parsed.json)
    return
  }

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, { flags: {}, usage: 'artium-axi admin tokens list [--json]' })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin tokens list [--json]\n')
      return
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const res = await client.authenticated('/v1/admin/tokens', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { tokens: DelegatedTokenRow[] }
    if (parsed.json) {
      emitStructured(guard, { tokens: res.tokens, totalCount: res.tokens.length }, true)
      return
    }
    if (!res.tokens.length) {
      emitStructured(guard, { tokens: '0 delegated tokens found', count: '0 of 0 total' }, false)
      return
    }
    emitStructured(guard, {
      count: `${res.tokens.length} of ${res.tokens.length} total`,
      tokens: res.tokens.map(t => ({
        id: t.id,
        creatorId: t.creatorId,
        label: t.label,
        readOnly: Boolean(t.readOnly),
        status: t.revokedAt ? 'revoked' : t.expiresAt <= Date.now() ? 'expired' : 'active',
      })),
    }, false)
    return
  }

  if (sub === 'revoke') {
    const parsed = parseCommandArgs(subArgs, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 1,
      usage: 'artium-axi admin tokens revoke <token-id> [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin tokens revoke <token-id> [--dry-run] [--json]\n')
      return
    }
    const id = parsed.positionals[0]!
    const dryRun = parsed.booleans.has('--dry-run')
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    if (dryRun) {
      const res = await client.authenticated('/v1/admin/tokens', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { tokens: DelegatedTokenRow[] }
      const existing = res.tokens.find(t => t.id === id)
      if (!existing) throw new ArtiumError('NOT_FOUND', `Delegated token ${JSON.stringify(id)} was not found.`, 'Run artium-axi admin tokens list to see available tokens.')
      if (existing.revokedAt) {
        emitNoOp(guard, { action: 'token-revoke', target: id, message: 'Delegated token is already revoked.', json: parsed.json })
        return
      }
      emitDryRun(guard, {
        action: 'token-revoke',
        target: id,
        changes: [{ field: 'revoked', before: false, after: true }],
        next: `artium-axi admin tokens revoke ${id}`,
        json: parsed.json,
      })
      return
    }
    await client.authenticated(`/v1/admin/tokens/${encodeURIComponent(id)}/revoke`, 'POST', {}, undefined, { 'x-artium-reauth-ticket': ticket })
    emitStructured(guard, { status: 'revoked', id }, parsed.json)
    return
  }

  if (sub === 'revoke-all') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        '--confirm': 'string',
        '--dry-run': 'boolean',
      },
      usage: 'artium-axi admin tokens revoke-all --confirm revoke-all [--dry-run] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin tokens revoke-all --confirm revoke-all [--dry-run] [--json]\n')
      return
    }
    const confirm = parsed.strings.get('--confirm')
    const dryRun = parsed.booleans.has('--dry-run')
    if (!dryRun && !confirm) {
      throw new ArtiumError('INVALID_INPUT', 'Revoking all delegated tokens requires --confirm revoke-all.', 'Repeat with --confirm revoke-all.')
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    if (dryRun) {
      const res = await client.authenticated('/v1/admin/tokens', 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { tokens: DelegatedTokenRow[] }
      const activeCount = res.tokens.filter(t => !t.revokedAt).length
      emitDryRun(guard, {
        action: 'token-revoke-all',
        target: 'all-delegated-tokens',
        changes: [{ field: 'activeTokensRevoked', before: 0, after: activeCount }],
        next: 'artium-axi admin tokens revoke-all --confirm revoke-all',
        json: parsed.json,
      })
      return
    }
    await client.authenticated('/v1/admin/tokens/revoke-all', 'POST', {}, undefined, {
      'x-artium-reauth-ticket': ticket,
      'x-artium-confirm-name': confirm!,
    })
    emitStructured(guard, { status: 'revoked-all' }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown tokens subcommand ${JSON.stringify(sub.split('=')[0])}.`,
    'Valid subcommands: settings, list, revoke, revoke-all.',
  )
}
