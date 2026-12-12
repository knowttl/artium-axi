import { encode } from '@toon-format/toon'
import { constants, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, parse } from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { setTimeout } from 'node:timers/promises'
import { commands, parseArguments } from '../../tools/node_modules/@knowttl/ssh-axi/dist/arguments.js'
import { z } from 'zod'
import { SshError } from '../../tools/node_modules/@knowttl/ssh-axi/dist/errors.js'
import { resolveSshManagedCommand, sshExecutionStatus, sshPreparation } from '../shared/ssh-execution.js'
import { ArtiumError } from '../shared/errors.js'
import type { Client } from './http.js'

const fsyncDir = (dir: string) => { const fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY); try { fsyncSync(fd) } finally { closeSync(fd) } }
function receipt(client: Client, value?: { requestKey: string, host: string }) {
  if (process.platform === 'win32') throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE', 'Native Windows SSH receipt custody is pending.')
  const dir = join(client.executionReceiptDirectory, 'ssh-executions')
  try {
    const missing: string[] = []
    for (let p = dir; p !== parse(p).root; p = dirname(p)) {
      if (!existsSync(p)) { missing.push(p); continue }
      const info = lstatSync(p); if (!info.isDirectory() || info.isSymbolicLink() || ![process.getuid!(), 0].includes(info.uid) || ((info.mode & 0o022) !== 0 && !(info.uid === 0 && (info.mode & 0o1000) !== 0))) throw new Error()
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 }); if ((lstatSync(dir).mode & 0o077) !== 0) throw new Error()
    for (const c of missing) fsyncDir(dirname(c))
    const latest = join(dir, 'latest.json')
    if (!value) {
      const info = lstatSync(latest); if (!info.isFile() || info.isSymbolicLink() || info.uid !== process.getuid!() || (info.mode & 0o077) !== 0) throw new Error()
      const { serverUrl, ...saved } = JSON.parse(readFileSync(latest, 'utf8')) as { serverUrl: string }
      if (serverUrl !== client.serverUrl) throw new ArtiumError('SESSION_SERVER_MISMATCH')
      return sshPreparation.parse(saved)
    }
    for (const target of [join(dir, `${createHash('sha256').update(value.requestKey).digest('hex')}.json`), latest]) {
      const tmp = join(dir, `${randomUUID()}.tmp`)
      try { const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600); try { writeFileSync(fd, JSON.stringify({ ...value, serverUrl: client.serverUrl })); fsyncSync(fd) } finally { closeSync(fd) }; renameSync(tmp, target); fsyncDir(dir) }
      finally { rmSync(tmp, { force: true }) }
    }
    return value
  } catch (e) { if (e instanceof ArtiumError) throw e; throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE', 'Cannot retain a private SSH recovery receipt; no new submission was sent.') }
}

export async function sshExecution(args: string[], createClient: () => Client, write: (text: string) => void): Promise<boolean> {
  let prefix = 0; while (args[prefix] === '--json' || args[prefix] === '--help') prefix++
  if (args.includes('--help') && prefix === args.length) {
    const v = { usage: 'artium-axi ssh-axi <command> [flags]', commands: ['host list', 'host show <host>', 'doctor <host>', 'exec <host> --command <text> --confirm [--connection <id>]', 'execution list', 'execution show [<id> | --request-key <key>]', 'execution cancel <id> --confirm', 'connection open <host>', 'connection list', 'connection show <id>', 'connection set <id> --idle-timeout <duration>', 'connection close <id> [--confirm]'], help: ['Execution requires a writable host and caller grants, not the tool write switch. Use each command with --help.', 'Recover with execution show after an interrupted submission. No automatic replay.'] }
    write((args.includes('--json') ? JSON.stringify(v) : encode(v)) + '\n'); return true
  }
  const command = resolveSshManagedCommand(args); if (!command) return false
  const flags = ['--json', '--help', ...Object.keys(commands[command]?.flags ?? {}).map(f => `--${f}`)].join(', ')
  let parsed: ReturnType<typeof parseArguments>
  try { parsed = parseArguments(args) } catch (e) { if (e instanceof SshError) throw new ArtiumError('INVALID_INPUT', 'Invalid SSH execution arguments.', `Valid flags: ${flags}. Every exec requires <host> --command <text> --confirm.`); throw e }
  if (parsed.config !== undefined || (command !== 'exec' && parsed.profile !== undefined)) throw new ArtiumError('FLAG_BLOCKED')
  const print = (v: Record<string, unknown>) => write((parsed.json ? JSON.stringify(v) : encode(v)) + '\n')
  if (parsed.help) {
    print({ usage: command === 'exec' ? 'artium-axi ssh-axi exec <host> --command <text> --confirm [flags]' : command === 'execution show' ? 'artium-axi ssh-axi execution show [<id> | --request-key <key>] [--full]' : `artium-axi ssh-axi ${command}${commands[command]?.arguments ? (command === 'connection open' ? ' <host>' : ' <id>') : ''} [flags]`, flags, help: ['Execution requires a writable host and caller grants, not the tool write switch. Every arbitrary command needs --confirm.', 'Managed output samples retain at most 8192 bytes per stream. No automatic resubmission or replay.', 'A private command-free receipt is saved before submission. execution show without an ID recovers it.', 'Connections are owned by one user and session, expire after 10 minutes idle by default, and never reconnect automatically.', 'Use --confirm to cancel an execution or close an active connection. Audit reads and metadata exports are at /admin/ssh/audit.'] }); return true
  }
  if (command === 'exec' && (typeof parsed.values.command !== 'string' || parsed.values.confirm !== true)) throw new ArtiumError('INVALID_INPUT', 'Every arbitrary command requires --command <text> --confirm.')
  if (command === 'execution cancel' && parsed.values.confirm !== true) throw new ArtiumError('INVALID_INPUT', 'Cancellation requires --confirm.')
  const idleVal = parsed.values['idle-timeout'] ?? '10m', idle = typeof idleVal === 'string' && /^\d+m?$/.test(idleVal) ? Number(idleVal.replace(/m$/, '')) : NaN
  if ((command === 'connection open' || command === 'connection set') && (!Number.isInteger(idle) || idle < 1 || idle > 60 || (command === 'connection set' && parsed.values['idle-timeout'] === undefined))) throw new ArtiumError('INVALID_INPUT', 'Use --idle-timeout 1m-60m within the host ceiling.')
  const client = createClient()
  if (command.startsWith('connection ') || command === 'execution list' || command === 'execution cancel') {
    const action = command.split(' ')[1], route = command.startsWith('connection ') ? `connection/${action}` : action
    const payload = action === 'list' ? {} : action === 'open' ? { host: parsed.id, idle, sudo: parsed.values.sudo === true } : action === 'set' ? { id: parsed.id, idle } : action === 'show' ? { id: parsed.id } : { id: parsed.id, confirm: parsed.values.confirm === true }
    print(z.record(z.string(), z.unknown()).parse(await client.authenticated(`/v1/ssh/${route}`, 'POST', payload))); return true
  }
  if (command === 'execution show') {
    const requestKey = parsed.values['request-key'] ?? (!parsed.id ? receipt(client).requestKey : undefined)
    print(sshExecutionStatus.parse(await client.authenticated('/v1/ssh/show', 'POST', { ...(requestKey ? { requestKey } : { id: parsed.id }), full: parsed.values.full === true }))); return true
  }
  if (process.platform === 'win32') throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE', 'Native Windows SSH receipt custody is pending.')
  const input = { host: parsed.id!, command: parsed.values.command, confirm: true, timeout: parsed.timeout, outputLimit: parsed.outputLimit, sudo: parsed.values.sudo === true, ...(parsed.values.connection ? { connection: parsed.values.connection } : {}) }
  let interrupted = false, executionId: string | undefined, cancelling: Promise<unknown> | undefined
  const interrupt = () => { interrupted = true; if (executionId && !cancelling) cancelling = client.authenticated('/v1/ssh/cancel', 'POST', { id: executionId, confirm: true }); void cancelling?.catch(() => {}) }
  process.on('SIGINT', interrupt)
  try {
    const prepared = parsed.values['request-key'] ? { requestKey: String(parsed.values['request-key']), host: input.host } : sshPreparation.parse(await client.authenticated('/v1/ssh/prepare', 'POST', input))
    receipt(client, prepared); if (interrupted) throw new ArtiumError('CANCELLED')
    let result
    try { result = sshExecutionStatus.parse(await client.transferSession(t => client.request('/v1/ssh/submit', 'POST', { requestKey: prepared.requestKey, input }, t))) }
    catch (e) { if (e instanceof ArtiumError) throw new ArtiumError(e.code, e.message, 'Recover with artium-axi ssh-axi execution show. No submission was retried.'); throw e }
    executionId = result.id; if (interrupted) interrupt()
    while (!parsed.values.detach && !interrupted && result.outcome === 'running') { await setTimeout(200); result = sshExecutionStatus.parse(await client.authenticated('/v1/ssh/show', 'POST', { id: result.id })) }
    if (interrupted) { await cancelling; result = sshExecutionStatus.parse(await client.authenticated('/v1/ssh/show', 'POST', { id: result.id })) }
    print(result)
    if (interrupted) process.exitCode = 130
    else if (result.outcome !== 'running' && result.outcome !== 'completed') process.exitCode = result.remoteExit && result.remoteExit > 0 && result.remoteExit <= 255 ? result.remoteExit : 1
  } finally { process.off('SIGINT', interrupt) }
  return true
}
