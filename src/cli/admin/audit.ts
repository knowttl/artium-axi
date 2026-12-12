import { closeSync, lstatSync, unlinkSync, writeSync } from 'node:fs'
import { ArtiumError } from '../../shared/errors.js'
import { type Client, DEFAULT_REQUEST_DEADLINE_MS } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import {
  emitStructured,
  handleGroupHelp,
  openPrivateNewFile,
  parseCommandArgs,
} from './plan.js'

interface AuditRecord {
  id: number
  occurred_at: number
  event: string
  user_id: string | null
  tool: string | null
  instance: string | null
  action: string | null
  target_id: string | null
  outcome: string
  error_code: string | null
  request_id: string
  delegation_id: string | null
}

const auditHelpText = [
  'purpose: Query and export the Artium global audit log.',
  'usage: artium-axi admin audit <list|export> [options]',
  'commands[2]{command,purpose}:',
  '  list,"Query audit records with optional filters."',
  '  export,"Stream audit log export (jsonl or csv) to a new 0600 file."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin audit list --limit 20',
].join('\n') + '\n'

const filterFlags = {
  '--user': 'string',
  '--tool': 'string',
  '--instance': 'string',
  '--event': 'string',
  '--outcome': 'string',
  '--error-code': 'string',
  '--request-id': 'string',
  '--delegation-id': 'string',
  '--failed': 'boolean',
  '--from': 'string',
  '--to': 'string',
} as const

function buildAuditQueryParams(parsed: ReturnType<typeof parseCommandArgs>): URLSearchParams {
  const params = new URLSearchParams()
  const mapping: [string, string][] = [
    ['--user', 'user'],
    ['--tool', 'tool'],
    ['--instance', 'instance'],
    ['--event', 'event'],
    ['--outcome', 'outcome'],
    ['--error-code', 'errorCode'],
    ['--request-id', 'requestId'],
    ['--delegation-id', 'delegationId'],
    ['--from', 'from'],
    ['--to', 'to'],
  ]
  for (const [flag, key] of mapping) {
    const val = parsed.strings.get(flag)
    if (val !== undefined) params.set(key, val)
  }
  if (parsed.booleans.has('--failed')) params.set('failed', '1')
  return params
}

export function checkNewOutputPathOffline(outputPath: string, label = 'Export file'): void {
  if (!outputPath) {
    throw new ArtiumError('INVALID_INPUT', `${label} path is required.`, 'Pass --output <new-file-path>.')
  }
  try {
    const st = lstatSync(outputPath)
    if (st.isSymbolicLink()) {
      throw new ArtiumError('INVALID_INPUT', `${label} ${JSON.stringify(outputPath)} must not be a symbolic link.`, 'Choose a new regular file path.')
    }
    throw new ArtiumError('INVALID_INPUT', `${label} ${JSON.stringify(outputPath)} already exists.`, 'Choose a new file path that does not exist yet.')
  } catch (error) {
    if (error instanceof ArtiumError) throw error
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw new ArtiumError('INVALID_INPUT', `Could not inspect ${label.toLowerCase()} ${JSON.stringify(outputPath)}.`, 'Choose a new regular file path.')
    }
  }
}

export async function streamExportToPrivateFile(
  client: Client,
  path: string,
  ticket: string,
  outputPath: string,
): Promise<{ bytes: number }> {
  checkNewOutputPathOffline(outputPath, 'Export file')
  const session = await client.freshSession()
  let bytes = 0
  await client.artifact(
    path,
    undefined,
    session.accessToken,
    ticket,
    Date.now() + DEFAULT_REQUEST_DEADLINE_MS,
    async response => {
      const fd = openPrivateNewFile(outputPath, 'Export file')
      try {
        for await (const chunk of response) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
          writeSync(fd, buf)
          bytes += buf.length
        }
      } catch (error) {
        try { unlinkSync(outputPath) } catch {}
        throw error
      } finally {
        closeSync(fd)
      }
    },
    'GET',
  )
  return { bytes }
}

export async function adminAuditCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, { helpText: auditHelpText, usage: 'artium-axi admin audit <list|export> [options]' }, guard)) return
  const sub = args[0]!
  const subArgs = args.slice(1)

  if (sub === 'list') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        ...filterFlags,
        '--cursor': 'string',
        '--limit': 'string',
      },
      usage: 'artium-axi admin audit list [--user <u>] [--tool <t>] [--instance <i>] [--event <e>] [--outcome <o>] [--error-code <c>] [--request-id <r>] [--delegation-id <d>] [--failed] [--from <iso>] [--to <iso>] [--cursor <c>] [--limit <1-100>] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin audit list [--user <u>] [--tool <t>] [--instance <i>] [--event <e>] [--outcome <o>] [--error-code <c>] [--request-id <r>] [--delegation-id <d>] [--failed] [--from <iso>] [--to <iso>] [--cursor <c>] [--limit <1-100>] [--json]\n')
      return
    }
    const params = buildAuditQueryParams(parsed)
    const cursor = parsed.strings.get('--cursor')
    const limit = parsed.strings.get('--limit')
    if (cursor !== undefined) params.set('cursor', cursor)
    if (limit !== undefined) {
      if (!/^\d+$/.test(limit) || Number(limit) < 1 || Number(limit) > 100) {
        throw new ArtiumError('INVALID_INPUT', '--limit must be an integer between 1 and 100.', 'Pass --limit between 1 and 100.')
      }
      params.set('limit', limit)
    }
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const qs = params.size ? `?${params.toString()}` : ''
    const data = await client.authenticated(`/v1/admin/audit${qs}`, 'GET', undefined, undefined, { 'x-artium-reauth-ticket': ticket }) as { records: AuditRecord[], nextCursor: string | null }
    if (parsed.json) {
      emitStructured(guard, data, true)
      return
    }
    if (!data.records.length) {
      emitStructured(guard, { records: '0 matching audit records found', count: '0 of 0 total' }, false)
      return
    }
    emitStructured(guard, {
      count: `${data.records.length} shown`,
      ...(data.nextCursor ? { nextCursor: data.nextCursor } : {}),
      records: data.records.map(r => ({
        id: r.id,
        occurredAt: new Date(r.occurred_at).toISOString(),
        event: r.event,
        outcome: r.outcome,
        tool: r.tool ?? r.action ?? '-',
      })),
    }, false)
    return
  }

  if (sub === 'export') {
    const parsed = parseCommandArgs(subArgs, {
      flags: {
        ...filterFlags,
        '--format': 'string',
        '--output': 'string',
      },
      usage: 'artium-axi admin audit export --format jsonl|csv --output <path> [filters] [--json]',
    })
    if (parsed.help) {
      guard.write('stdout', 'usage: artium-axi admin audit export --format jsonl|csv --output <path> [filters] [--json]\n')
      return
    }
    const format = parsed.strings.get('--format')
    const outputPath = parsed.strings.get('--output')
    if (format !== 'jsonl' && format !== 'csv') {
      throw new ArtiumError('INVALID_INPUT', '--format must be jsonl or csv.', 'Pass --format jsonl or --format csv.')
    }
    if (!outputPath) {
      throw new ArtiumError('INVALID_INPUT', '--output <path> is required.', 'Pass --output <new-file-path>.')
    }
    checkNewOutputPathOffline(outputPath, 'Export file')
    const params = buildAuditQueryParams(parsed)
    params.set('format', format)
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    const { bytes } = await streamExportToPrivateFile(client, `/v1/admin/audit/export?${params.toString()}`, ticket, outputPath)
    emitStructured(guard, { status: 'exported', format, output: outputPath, bytes, mode: '0600' }, parsed.json)
    return
  }

  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown audit subcommand ${JSON.stringify(sub.split('=')[0])}.`,
    'Valid subcommands: list, export.',
  )
}
