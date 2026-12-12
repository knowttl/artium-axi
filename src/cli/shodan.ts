import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import { z } from 'zod'
import { ArtiumError } from '../shared/errors.js'
import { shodanExportInput, shodanScanInput, shodanStreamStart, shodanWriteInput } from '../shared/shodan-stream.js'
import { shodanBulkWriteCommands, shodanBulkWriteDeadlineMs, shodanNotifierBody, shodanWriteBodyLimit, shodanWriteCommands, shodanWriteOutcome, shodanWritePreview, type ShodanWriteCommand } from '../shared/shodan-write.js'
import { artifactDestination } from './artifact-save.js'
import { parseCliFlags, parseIntFlag, pollUntilDone, renderOutput } from './cli-util.js'
import type { Client } from './http.js'
import type { ManagedSession } from './managed-session.js'
import { isUuid } from './session.js'

type Output = (stream: 'stdout' | 'stderr', text: string) => void
const BASE = '/v1/tools/shodan-axi', SESSION_BASE = `${BASE}/sessions`, SCAN_PREFIX = `${BASE}/scan-collections`, EXPORT_PREFIX = `${BASE}/exports`, WRITE_PREFIX = `${BASE}/writes`
const SESSION_HELP = 'usage: artium-axi shodan-axi stream session <preview|start|status|read|extend|stop> [options]\nPreview and start require --operation, --limit, --max-bytes, --timeout, --idle-timeout and --accept-unknown-cost.\n--limit is an event count, --max-bytes is in bytes, and --timeout and --idle-timeout are in milliseconds.\nUse --selector and --value together when a stream selector is needed. Start repeats the preview arguments and adds --confirm.\nPreview and start accept --events <count>, --bytes <bytes>, --retention <seconds> and --lease <seconds> to lower administrator ceilings.\nEvents, bytes and retention default to administrator ceilings; lease defaults to the smaller of 900 seconds and the administrator ceiling.\nStatus, read, extend and stop take a session ID. Read accepts --continuation, --limit and --wait.\nExtend previews with: artium-axi shodan-axi stream session extend <id> --seconds <seconds>\nApply with: artium-axi shodan-axi stream session extend <id> --confirm <token>\nStop cancels the session.\nAll actions accept --json for JSON output instead of the default TOON output.\n'
const RADAR_HELP = 'usage: artium-axi shodan-axi radar --session <id> [--max-events <n>] [--output <absolute-new-path>]\nInteractive radar stops the session on q. Non-interactive output requires --max-events and --output.\n'
const SCAN_HELP = 'usage: artium-axi shodan-axi scan submit <targets> [options]\nUse exact --allow-operation grants, --scan-credit-budget and --max-requests. Collection also needs --wait, --limit, --max-bytes, --idle-timeout, --accept-unknown-cost and the OP-046 stream grant. Preview first, then repeat with --execute --confirm <token>.\n'
const EXPORT_HELP = 'usage: artium-axi shodan-axi download <query> --output <absolute-new-path> [options]\n       artium-axi shodan-axi alert download [--alert-id <id>] --output <absolute-new-path> [options]\nPreview first with --limit, --max-bytes, --query-credit-budget and --max-requests; optional --fields <a,b> selects fields.\nRepeat the same options with --execute --confirm <token> to run the retained export and save it.\nThe file is gzip JSONL. A complete export is saved at --output; an incomplete one is saved at --output.partial and exits 1.\nSaving requires Linux and a new normalized absolute path in an existing directory owned by the current user with mode 0700 and no symlink components.\nThe --output path must not exist. An incomplete export replaces an existing regular --output.partial file. The file has mode 0600, and its size and SHA-256 are verified.\nThe server releases the export after one retrieval, so a failed save needs a new preview and confirmation.\nAdd --json for JSON output instead of the default TOON output.\n'
export const shodanWriteHelp = 'usage: artium-axi shodan-axi <alert|notifier|org> <write command> [options]\nCommands: alert create <name> <networks> [--expires <seconds>], alert update <id> <networks>, alert remove <id>, alert enable|disable <id> <trigger>,\nalert ignore [--vulns <CVE,...>]|unignore <id> <trigger> <ip:port>, alert notifier add|remove <id> <notifier>,\nnotifier create --body-file <path>, notifier update <id> --body-file <path>, notifier remove <id>, org add <email> [--silent], org remove <email>,\nalert clear, alert domain <domain> [--triggers <names>], alert import <path>.\nEvery command needs the exact --allow-operation grants, --query-credit-budget, --max-requests and --accept-unknown-cost.\nRun without --execute to preview. Apply with the same arguments plus --execute --confirm <token>; the token expires after 15 minutes and works once.\nNotifier and import files are read locally, must be private (mode 0600) and are sent in the request. The server never reads a path.\nAdd --json for JSON output. A result with status OUTCOME_UNKNOWN or READBACK_UNVERIFIED exits 1; inspect before retrying.\n'

const SESSION_VALS = new Set(['--operation', '--selector', '--value', '--limit', '--max-bytes', '--timeout', '--idle-timeout', '--events', '--bytes', '--retention', '--lease', '--confirm', '--continuation', '--seconds'])
const SESSION_PREVIEW = ['--operation', '--selector', '--value', '--limit', '--max-bytes', '--timeout', '--idle-timeout', '--events', '--bytes', '--retention', '--lease']
const SESSION_OK: Record<string, string[]> = { preview: SESSION_PREVIEW, start: [...SESSION_PREVIEW, '--confirm'], status: [], read: ['--continuation', '--limit'], extend: ['--seconds', '--confirm'], stop: [] }
const parseStrict = <T>(schema: z.ZodType<T>, raw: unknown, code: 'INVALID_INPUT' | 'INVALID_RESPONSE' = 'INVALID_RESPONSE'): T => { const r = schema.safeParse(raw); if (!r.success) throw new ArtiumError(code); return r.data }

async function shodanJob<T extends { state: string }>(client: Client, prefix: string, data: object, confirm: string | undefined, instance: string | undefined, json: boolean, label: string, schema: z.ZodType<T>, output: Output, managed?: ManagedSession): Promise<{ id: string, status: T } | undefined> {
  await client.ensureFreshSession()
  const call = (r: string, b: object) => client.transferSession(t => client.request(prefix + r, 'POST', instance === undefined ? b : { ...b, instance }, t))
  if (!confirm) { output('stdout', renderOutput(await call('/preview', data), json)); return undefined }
  const started = await call('/start', { ...data, confirm }) as { id?: unknown }; if (!started || typeof started !== 'object' || !isUuid(started.id)) throw new ArtiumError('INVALID_RESPONSE')
  const id = started.id; if (managed) managed.notice(`${label}: ${id}\n`, 'stderr'); else output('stderr', `${label}: ${id}\n`)
  return { id, status: await pollUntilDone(async () => parseStrict(schema, await client.authenticated(`${prefix}/${id}?waitMs=20000`, 'GET')), s => s.state !== 'running') }
}

export async function shodanSession(args: string[], createClient: () => Client, output: Output, instance?: string) {
  if (args[0] !== 'stream' || args[1] !== 'session') return false
  if (args.includes('--help')) { output('stdout', SESSION_HELP); return true }
  const action = args[2], { values, switches, positional } = parseCliFlags(args, 3, SESSION_VALS, new Set(['--json', '--accept-unknown-cost', '--wait']), new Set(['--selector'])), isStart = action === 'preview' || action === 'start'
  if (!action || !SESSION_OK[action] || [...values.keys()].some(k => !SESSION_OK[action].includes(k)) || (switches.has('--accept-unknown-cost') && !isStart) || (switches.has('--wait') && action !== 'read')) throw new ArtiumError('INVALID_INPUT')
  if (instance !== undefined && !isStart) throw new ArtiumError('INVALID_INPUT', '--instance applies only to stream session preview and start.', 'Run the command without --instance.')
  const num = (n: string) => parseIntFlag(values, n, true); let path = SESSION_BASE, method: 'GET' | 'POST' | 'DELETE' = 'POST', body: unknown
  if (isStart) {
    if (positional.length || !switches.has('--accept-unknown-cost') || (action === 'start' && !isUuid(values.get('--confirm')))) throw new ArtiumError('INVALID_INPUT')
    const data = parseStrict(shodanStreamStart, { operation: values.get('--operation'), selector: { flag: values.get('--selector'), value: values.get('--value') }, bounds: { limit: num('--limit'), maxBytes: num('--max-bytes'), timeout: num('--timeout'), idleTimeout: num('--idle-timeout') }, limits: { events: num('--events'), bytes: num('--bytes'), retentionSeconds: num('--retention'), leaseSeconds: num('--lease') }, acceptUnknownCost: true }, 'INVALID_INPUT')
    path += `/${action}`; body = { ...data, ...(action === 'start' ? { confirm: values.get('--confirm') } : {}), ...(instance === undefined ? {} : { instance }) }
  } else {
    if (positional.length !== 1 || !isUuid(positional[0])) throw new ArtiumError('INVALID_INPUT'); path += `/${positional[0]}`
    if (action === 'status') method = 'GET'
    else if (action === 'stop') method = 'DELETE'
    else if (action === 'read') { path += '/read'; body = { continuation: values.get('--continuation'), limit: num('--limit') ?? 100, waitMs: switches.has('--wait') ? 20000 : 0 } }
    else if (values.has('--seconds') === values.has('--confirm')) throw new ArtiumError('INVALID_INPUT')
    else if (values.has('--seconds')) { path += '/extend/preview'; body = { seconds: num('--seconds') } }
    else { path += '/extend'; body = { confirm: values.get('--confirm') } }
  }
  const client = createClient(); await client.ensureFreshSession(); output('stdout', renderOutput(await client.transferSession(t => client.request(path, method, body, t)), switches.has('--json'))); return true
}

const radarRes = z.object({ items: z.array(z.object({ sequence: z.number().int().positive(), value: z.record(z.string(), z.unknown()) })), lost: z.array(z.object({ from: z.number(), to: z.number(), reason: z.string() })), upstreamLoss: z.record(z.string(), z.number()), continuation: z.string(), cleaned: z.boolean(), hasMore: z.boolean(), state: z.enum(['starting', 'running', 'stopping', 'closed', 'failed', 'expired']) })
const radarPt = z.object({ location: z.object({ latitude: z.number().min(-90).max(90), longitude: z.number().min(-180).max(180) }) })
const radarRows = (cells: Set<number>) => Array.from({ length: 18 }, (_, y) => Array.from({ length: 36 }, (_, x) => cells.has(y * 36 + x) ? '*' : '.').join(''))

export async function shodanRadar(args: string[], createClient: () => Client, output: Output) {
  if (args[0] !== 'radar') return false
  if (args.includes('--help') || args.includes('-h')) { output('stdout', RADAR_HELP); return true }
  const { values, positional } = parseCliFlags(args, 1, new Set(['--session', '--max-events', '--output']), new Set()), session = values.get('--session'), rawLim = values.get('--max-events')
  if (positional.length || !isUuid(session) || (rawLim && (!/^[1-9]\d*$/.test(rawLim) || Number(rawLim) > 10000)) || (!process.stdin.isTTY && (!rawLim || !values.has('--output')))) throw new ArtiumError('INVALID_INPUT')
  const limit = rawLim ? Number(rawLim) : 10000, dest = values.has('--output') ? await artifactDestination(values.get('--output')!) : undefined, client = createClient(), cells = new Set<number>(), lost: { from: number, to: number, reason: string }[] = [], tty = Boolean(process.stdin.isTTY), base = `${SESSION_BASE}/${session}`
  let upstreamLoss: Record<string, number> = {}, continuation: string | undefined, count = 0, plotted = 0, ignored = 0, quit = false, state: z.infer<typeof radarRes>['state'] = 'starting', failure: unknown
  const cancel = () => { quit = true; client.cancel() }, onInput = (c: Buffer) => { if (c.includes(0x71) || c.includes(0x03)) cancel() }
  process.on('SIGINT', cancel); process.on('SIGTERM', cancel)
  try {
    if (tty) { process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.on('data', onInput) }
    try {
      while (!quit && count < limit) {
        let raw: unknown; try { raw = await client.authenticated(base + '/read', 'POST', { continuation, limit: Math.min(100, limit - count), waitMs: 20000 }) } catch (e) { if (quit) break; throw e }
        const data = parseStrict(radarRes, raw); continuation = data.continuation; state = data.state; lost.push(...data.lost); upstreamLoss = data.upstreamLoss
        for (const item of data.items) { count++; const loc = radarPt.safeParse(item.value); if (!loc.success) { ignored++; continue }; cells.add(Math.min(17, Math.floor((90 - loc.data.location.latitude) / 10)) * 36 + Math.min(35, Math.floor((loc.data.location.longitude + 180) / 10))); plotted++ }
        if (lost.length > 1024) throw new ArtiumError('OUTPUT_LIMIT')
        if (tty) output('stdout', `\u001b[H\u001b[2J${radarRows(cells).join('\n')}\nPress q to stop\n`)
        if (data.cleaned && !data.hasMore) break
      }
    } catch (e) { failure = e }
    const res = { rows: radarRows(cells), plottedPoints: plotted, ignoredPoints: ignored, events: count, lost, upstreamLoss, state }
    if (dest) { const bytes = Buffer.from(JSON.stringify(res) + '\n'); try { await dest.saveBytes(bytes); output('stdout', `saved: ${JSON.stringify(values.get('--output'))}\nbytes: ${bytes.length}\nsha256: ${createHash('sha256').update(bytes).digest('hex')}\n`) } finally { bytes.fill(0) } }
    else if (!tty) output('stdout', JSON.stringify(res) + '\n')
    if (state === 'failed') throw new ArtiumError('TOOL_FAILED', 'The Shodan stream session failed.', 'Inspect the session status; saved radar output contains only the events consumed before failure.')
  } catch (e) { failure ??= e } finally {
    try { if (tty) { process.stdin.off('data', onInput); process.stdin.setRawMode(false); process.stdin.pause() }; try { await dest?.close() } finally { await createClient().authenticated(base, 'DELETE') } }
    catch (e) { failure ??= e } finally { process.off('SIGINT', cancel); process.off('SIGTERM', cancel) }
  }
  if (failure) throw failure
  return true
}

const scanStatus = z.object({ id: z.uuid(), state: z.enum(['running', 'completed', 'partial']), result: z.object({ events: z.array(z.record(z.string(), z.unknown())) }).passthrough().optional() })
export async function shodanScan(args: string[], createClient: () => Client, output: Output, instance?: string) {
  if (args[0] !== 'scan' || args[1] !== 'submit') return false
  if (args.includes('--help')) { output('stdout', SCAN_HELP); return true }
  const { values, switches, positional } = parseCliFlags(args, 2, new Set(['--allow-operation', '--scan-credit-budget', '--max-requests', '--wait', '--limit', '--max-bytes', '--idle-timeout', '--confirm']), new Set(['--json', '--accept-unknown-cost', '--execute', '--force']))
  const num = (n: string, fb?: number) => parseIntFlag(values, n, false, fb), waitSeconds = num('--wait', 0)!, confirm = values.get('--confirm'), required = waitSeconds ? ['OP-009', 'OP-046'] : ['OP-009'], grants = values.get('--allow-operation')?.split(',') ?? []
  if (positional.length !== 1 || switches.has('--execute') !== (confirm !== undefined) || (confirm !== undefined && !isUuid(confirm)) || grants.length !== required.length || new Set(grants).size !== grants.length || required.some(v => !grants.includes(v))) throw new ArtiumError('INVALID_INPUT')
  const data = parseStrict(shodanScanInput, { scope: { kind: 'targets', targets: positional[0], force: switches.has('--force') }, waitSeconds, limit: num('--limit', waitSeconds ? undefined : 1), maxBytes: num('--max-bytes', waitSeconds ? undefined : 1024), idleTimeout: num('--idle-timeout', waitSeconds ? undefined : 1000), scanCreditBudget: num('--scan-credit-budget'), maxRequests: num('--max-requests'), acceptUnknownCost: switches.has('--accept-unknown-cost') }, 'INVALID_INPUT')
  const done = await shodanJob(createClient(), SCAN_PREFIX, data, confirm, instance, switches.has('--json'), 'collection', scanStatus, output)
  if (!done) return true; if (!done.status.result) throw new ArtiumError('INVALID_RESPONSE')
  output('stdout', renderOutput(done.status.result, switches.has('--json'))); if (done.status.state === 'partial') process.exitCode = 1; return true
}

const exportRes = z.object({ count: z.number().int().nonnegative(), total: z.number().int().nonnegative().nullable(), complete: z.boolean(), bytes: z.number().int().nonnegative(), sha256: z.string().regex(/^[a-f0-9]{64}$/), retainedUntil: z.number() })
const exportStatus = z.discriminatedUnion('state', [z.object({ state: z.literal('running') }), z.object({ state: z.literal('failed'), result: z.object({ error: z.string() }) }), z.object({ state: z.enum(['completed', 'partial']), result: exportRes })])

export async function shodanExport(args: string[], createClient: () => Client, output: Output, instance?: string, managed?: ManagedSession) {
  const alert = args[0] === 'alert' && args[1] === 'download'; if (!alert && args[0] !== 'download') return false
  if (args.includes('--help')) { output('stdout', EXPORT_HELP); return true }
  const { values, switches, positional } = parseCliFlags(args, alert ? 2 : 1, new Set(['--limit', '--max-bytes', '--query-credit-budget', '--max-requests', '--fields', '--output', '--confirm', ...(alert ? ['--alert-id'] : [])]), new Set(['--json', '--execute']))
  const confirm = values.get('--confirm'), path = values.get('--output')
  if (positional.length !== (alert ? 0 : 1) || !path || switches.has('--execute') !== (confirm !== undefined) || (confirm !== undefined && !isUuid(confirm))) throw new ArtiumError('INVALID_INPUT')
  const bounds = { fields: values.get('--fields')?.split(','), limit: parseIntFlag(values, '--limit'), maxBytes: parseIntFlag(values, '--max-bytes'), queryCreditBudget: parseIntFlag(values, '--query-credit-budget'), maxRequests: parseIntFlag(values, '--max-requests') }
  const data = parseStrict(shodanExportInput, alert ? { command: 'alert download', alertId: values.get('--alert-id'), ...bounds } : { command: 'download', query: positional[0], ...bounds }, 'INVALID_INPUT')
  const dests: Awaited<ReturnType<typeof artifactDestination>>[] = [], client = createClient(), interrupt = () => client.cancel()
  process.once('SIGINT', interrupt); process.once('SIGTERM', interrupt)
  try {
    dests.push(await artifactDestination(path))
    const done = await shodanJob(client, EXPORT_PREFIX, data, confirm, instance, switches.has('--json'), 'export', exportStatus, output, managed); if (!done) return true
    const { id, status: st } = done; if (st.state === 'failed' || st.state === 'running') throw new ArtiumError('TOOL_FAILED', 'The Shodan export failed.', 'Start a fresh preview and confirmation.')
    const { result } = st; if (result.complete !== (st.state === 'completed')) throw new ArtiumError('INVALID_RESPONSE')
    await dests[0].check(); if (!result.complete) dests.push(await artifactDestination(path + '.partial', true))
    const [target, saved] = result.complete ? [dests[0], path] : [dests[1], path + '.partial']
    await client.transferSession(t => client.artifact(`${EXPORT_PREFIX}/${id}/retrieve`, {}, t, '', result.retainedUntil, (res, sig) => { if (res.headers['x-artium-export-complete'] !== String(result.complete)) throw new ArtiumError('INVALID_RESPONSE'); return target.saveExport(res, result, sig, dests[0].check) }))
    output('stdout', renderOutput({ saved, count: result.count, total: result.total, complete: result.complete, bytes: result.bytes, sha256: result.sha256 }, switches.has('--json')))
    if (!result.complete) process.exitCode = 1; return true
  } finally { process.off('SIGINT', interrupt); process.off('SIGTERM', interrupt); await Promise.allSettled(dests.map(d => d.close())) }
}

const WRITE_VALS = ['--allow-operation', '--query-credit-budget', '--max-requests', '--confirm', '--expires', '--vulns', '--triggers', '--body-file'], WRITE_SW = ['--json', '--accept-unknown-cost', '--execute', '--silent'], WRITE_COMMON = ['--allow-operation', '--query-credit-budget', '--max-requests', '--confirm', '--json', '--accept-unknown-cost', '--execute']
const REDACT_SKIP = new Set(['confirm', 'status', 'error', 'command', 'operation', 'method', 'target', 'id', 'instance', 'expires', 'expiresAt', 'expiresIn', 'expiry', 'recovery']), REDACT_SUBSTR = new Set(['reason', 'message', 'detail', 'help'])

async function readPrivateFile(path: string, limit: number) {
  const h = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW).catch(() => { throw new ArtiumError('INVALID_INPUT', 'The input file cannot be opened.', 'Pass a readable regular file that is not a symbolic link.') })
  try { const st = await h.stat(); if (!st.isFile() || st.size < 1 || st.size > limit || (process.platform !== 'win32' && (st.mode & 0o077) !== 0)) throw new ArtiumError('INVALID_INPUT', 'The input file must be a private regular file within the size limit.', `Use a non-empty file of at most ${limit} bytes and run chmod 600 on it.`); return await h.readFile() }
  finally { await h.close() }
}

export async function shodanWrite(args: string[], createClient: () => Client, output: Output, instance?: string) {
  const command = [args.slice(0, 3).join(' '), args.slice(0, 2).join(' ')].find((n): n is ShodanWriteCommand => Object.hasOwn(shodanWriteCommands, n)); if (!command) return false
  if (args.includes('--help') || args.includes('-h')) { output('stdout', shodanWriteHelp); return true }
  const spec: { positional: number, grants: readonly string[], flags: readonly string[] } = shodanWriteCommands[command], allowed = new Set([...WRITE_COMMON, ...spec.flags])
  const { values, switches, positional } = parseCliFlags(args, command.split(' ').length, new Set(WRITE_VALS.filter(f => allowed.has(f))), new Set(WRITE_SW.filter(f => allowed.has(f))))
  const execute = switches.has('--execute'), confirm = values.get('--confirm'), grants = values.get('--allow-operation')?.split(',') ?? [], req = command === 'alert ignore' && values.has('--vulns') ? ['OP-070'] : spec.grants
  const okGrants = command === 'alert import' ? grants.every(g => req.includes(g)) && grants.includes('OP-013') : grants.length === req.length && req.every(g => grants.includes(g))
  if (positional.length !== spec.positional || execute !== (confirm !== undefined) || (confirm !== undefined && !isUuid(confirm)) || !okGrants || new Set(grants).size !== grants.length || !switches.has('--accept-unknown-cost') || spec.flags.includes('--body-file') !== values.has('--body-file')) throw new ArtiumError('INVALID_INPUT')
  const importFile = command === 'alert import', bodyPath = importFile ? positional.pop() : values.get('--body-file'), body = bodyPath === undefined ? undefined : await readPrivateFile(bodyPath, importFile ? shodanWriteBodyLimit : 65536)
  let secrets: string[] = [], notifierBody: z.infer<typeof shodanNotifierBody> | undefined
  if (body !== undefined && !importFile) {
    let p: z.ZodSafeParseResult<z.infer<typeof shodanNotifierBody>>; try { p = shodanNotifierBody.safeParse(JSON.parse(body.toString('utf8'))) } catch { throw new ArtiumError('INVALID_INPUT', 'The notifier file is not valid JSON.') }
    if (!p.success || (command === 'notifier create' && !p.data.provider)) throw new ArtiumError('INVALID_INPUT', 'The notifier file needs an args object, and a provider for create.')
    notifierBody = p.data; secrets = Object.values(p.data.args).map(String).filter(Boolean)
  }
  const data = parseStrict(shodanWriteInput, { command, arguments: positional, queryCreditBudget: parseIntFlag(values, '--query-credit-budget'), maxRequests: parseIntFlag(values, '--max-requests'), expires: parseIntFlag(values, '--expires'), vulns: values.get('--vulns'), silent: switches.has('--silent') || undefined, triggers: values.get('--triggers'), body: notifierBody, ...(importFile ? { importBody: body?.toString('base64'), allowOperations: grants } : {}) }, 'INVALID_INPUT')
  const client = createClient(); await client.ensureFreshSession()
  const bulk = (shodanBulkWriteCommands as readonly string[]).includes(command), recovery = `The write may have changed state. Inspect ${bulk ? 'affected objects' : command.startsWith('notifier ') ? 'the notifier' : command.startsWith('org ') ? 'the organization' : 'the alert'} before retrying.`
  const result = await client.transferSession(t => client.request(`${WRITE_PREFIX}/${execute ? 'execute' : 'preview'}`, 'POST', { ...data, ...(execute ? { confirm } : {}), ...(instance === undefined ? {} : { instance }) }, t, false, undefined, bulk ? shodanBulkWriteDeadlineMs + 90_000 : undefined))
    .then(r => execute ? parseStrict(shodanWriteOutcome, r) : parseStrict(shodanWritePreview, r))
    .catch(e => {
      if (execute && e instanceof ArtiumError && (e.code === 'SERVER_UNAVAILABLE' || e.code === 'INVALID_RESPONSE')) throw new ArtiumError(e.code, undefined, recovery)
      if (secrets.length) throw new ArtiumError(e instanceof ArtiumError ? e.code : 'SERVER_UNAVAILABLE', undefined, execute ? recovery : undefined)
      throw e
    })
  const redact = (v: unknown, k = ''): unknown => typeof v === 'string' ? (REDACT_SKIP.has(k) ? v : REDACT_SUBSTR.has(k) ? secrets.reduce((t, s) => t.replaceAll(s, '[REDACTED]'), v) : secrets.includes(v) ? '[REDACTED]' : v) : Array.isArray(v) ? v.map(i => redact(i, k)) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([ck, cv]) => [ck, redact(cv, ck)])) : v
  output('stdout', renderOutput(redact(result), switches.has('--json')))
  if (execute && 'status' in result && (result.status === 'OUTCOME_UNKNOWN' || result.status === 'READBACK_UNVERIFIED')) process.exitCode = 1
  return true
}

export async function shodanLocalHelp(args: string[], createClient: () => Client, output: Output): Promise<boolean> {
  if (!args.some(a => a === '--help' || a === '-h')) return false
  if (args[0] === 'radar') return shodanRadar(['radar', '--help'], createClient, output)
  if (args[0] === 'scan' && args[1] === 'submit') return shodanScan(['scan', 'submit', '--help'], createClient, output)
  if (args[0] === 'download' || (args[0] === 'alert' && args[1] === 'download')) return shodanExport([...args.slice(0, args[0] === 'alert' ? 2 : 1), '--help'], createClient, output)
  return shodanWrite(args, createClient, output)
}
export async function shodanCommand(args: string[], createClient: () => Client, output: Output, wrapError: (e: unknown) => unknown, instance?: string, managed?: ManagedSession): Promise<boolean> {
  const wrap = (p: Promise<boolean>) => p.catch(e => { throw wrapError(e) })
  return (await wrap(shodanSession(args, createClient, output, instance))) || (await shodanRadar(args, createClient, output)) || (await wrap(shodanScan(args, createClient, output, instance))) || (await wrap(shodanExport(args, createClient, output, instance, managed))) || wrap(shodanWrite(args, createClient, output, instance))
}
