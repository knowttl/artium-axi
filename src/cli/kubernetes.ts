import { encode } from '@toon-format/toon'
import { createHash, randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, open, readdir } from 'node:fs/promises'
import { createServer, type Server, type Socket } from 'node:net'
import { join, resolve } from 'node:path'
import { z } from 'zod'
import { kubernetesFile, kubernetesHostedCommands, kubernetesHostedArguments, kubernetesSessionStart, kubernetesWorkspaceManifest, kubernetesSessionView as sessionSchema } from '../shared/kubernetes.js'
import { KubernetesTunnelWire, type TunnelFrame } from '../shared/kubernetes-tunnel.js'
import { ArtiumError } from '../shared/errors.js'
import { artifactDestination } from './artifact-save.js'
import { DEFAULT_REQUEST_DEADLINE_MS, openWebSocketUpgrade, type Client } from './http.js'
import { deliverPrivateResult } from './private-result.js'
import inventory from '../../tools/inventories/kubernetes-axi.json' with { type: 'json' }

const workspaceSchema = z.object({ id: z.uuid(), expiresAt: z.number(), files: z.array(kubernetesFile.extend({ state: z.enum(['empty', 'uploading', 'ready']) })), ready: z.boolean() }).passthrough()
const validated = <S extends z.ZodType>(schema: S, value: unknown, code: 'INVALID_INPUT' | 'INVALID_RESPONSE' = 'INVALID_INPUT'): z.output<S> => { const r = schema.safeParse(value); if (!r.success) throw new ArtiumError(code); return r.data }
async function fileBytes(path: string, limit = 100 * 1024 * 1024) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW).catch(() => { throw new ArtiumError('INVALID_INPUT') })
  try { const info = await file.stat(); if (!info.isFile() || info.size > limit) throw new ArtiumError('INVALID_INPUT'); const bytes = await file.readFile(); if (bytes.length !== info.size) throw new ArtiumError('INVALID_INPUT'); return bytes }
  finally { await file.close() }
}

export async function openKubernetesTunnel(options: { serverUrl: string, session: string, ports: number[], accessToken: string, caFile?: string, signal: AbortSignal }) {
  const url = new URL(`${options.serverUrl}/v1/tools/kubernetes-axi/sessions/${options.session}/tunnel`)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(url.hostname))) throw new ArtiumError('CLIENT_CONFIG_INVALID')
  const { socket, head } = await openWebSocketUpgrade(url, options.accessToken, options.caFile, options.signal, reply => {
    const permitted = String(reply.headers['x-artium-remote-ports'] ?? '').split(',').map(Number)
    if (options.ports.some(p => !permitted.includes(p))) throw new ArtiumError('INVALID_INPUT', 'Select only the session-approved remote ports.')
  })
  const listeners: Server[] = [], connections = new Map<string, { socket: Socket, port: number }>(), listening = new AbortController(), ports: { remote: number, local: number }[] = []
  let finish!: () => void, closing: Promise<void> | undefined
  const closed = new Promise<void>(r => { finish = r }), close = () => closing ??= (async () => { listening.abort(); socket.destroy(); for (const c of connections.values()) c.socket.destroy(); await Promise.all(listeners.map(l => new Promise<void>(r => l.close(() => r())))); finish() })(), stop = () => { void close() }
  const wire = new KubernetesTunnelWire(socket, false, async f => {
    if (f.session !== options.session) throw new Error('Wrong session')
    const c = connections.get(f.connection); if (!c && (f.type === 'close' || f.type === 'error')) return; if (!c || c.port !== f.port) throw new Error('Wrong connection')
    if (f.type === 'open') c.socket.resume()
    else if (f.type === 'data') await new Promise<void>((r, j) => c.socket.write(Buffer.from(f.dataBase64!, 'base64'), e => e ? j(e) : r()))
    else if (f.type === 'half-close') await new Promise<void>(r => c.socket.end(r))
    else c.socket.destroy()
  }, head)
  socket.once('close', stop); options.signal.addEventListener('abort', stop, { once: true }); void closed.then(() => options.signal.removeEventListener('abort', stop))
  try {
    for (const port of options.ports) {
      if (options.signal.aborted || socket.destroyed) throw new ArtiumError('CANCELLED')
      const listener = createServer({ allowHalfOpen: true }, local => {
        if (connections.size >= 16) { local.destroy(); return }
        const id = randomUUID(), mk = (type: TunnelFrame['type'], dataBase64?: string): TunnelFrame => ({ session: options.session, connection: id, port, type, ...(dataBase64 === undefined ? {} : { dataBase64 }) })
        connections.set(id, { socket: local, port }); let sending = Promise.resolve(); local.pause(); local.on('error', () => local.destroy())
        local.on('data', (b: Buffer) => { local.pause(); sending = sending.then(async () => { for (let i = 0; i < b.length; i += 32768) await wire.send(mk('data', b.subarray(i, i + 32768).toString('base64'))); local.resume() }); void sending.catch(() => local.destroy()) })
        local.once('end', () => { void sending.then(() => wire.send(mk('half-close'))).catch(() => local.destroy()) })
        local.once('close', () => { connections.delete(id); void wire.send(mk('close')).catch(() => {}) })
        void wire.send(mk('open')).catch(() => local.destroy())
      })
      listeners.push(listener); await new Promise<void>((r, j) => { listener.once('error', j).once('close', () => j(new ArtiumError('CANCELLED'))).listen({ port: 0, host: '127.0.0.1', signal: listening.signal }, r) })
      listener.on('error', stop); const addr = listener.address(); if (!addr || typeof addr === 'string') throw new ArtiumError('SERVER_UNAVAILABLE'); ports.push({ remote: port, local: addr.port })
    }
    if (options.signal.aborted || socket.destroyed) throw new ArtiumError('CANCELLED')
    return { ports, closed, close }
  } catch (e) { await close(); throw e }
}

export async function kubernetesTunnel(createClient: () => Client, supplied: string[], output: (text: string) => void): Promise<boolean> {
  const json = supplied.includes('--json'), args = supplied.filter(a => a !== '--json'); if (args[0] !== 'tunnel') return false
  const print = (v: unknown) => output((json ? JSON.stringify(v) : encode(v)) + '\n'), usage = 'artium-axi kubernetes-axi tunnel <session-id> --port <remote-port> [--port <remote-port>]'
  if (args[1] === '--help' && args.length === 2) { print({ usage, description: 'Connect loopback listeners to an owned, confirmed port-forward session.', flags: ['--port <1-65535> (repeat for each approved remote port)', '--help'], examples: ['artium-axi kubernetes-axi tunnel <session-id> --port 8080', 'artium-axi kubernetes-axi tunnel <session-id> --port 8080 --port 9090'] }); return true }
  const session = args[1] ?? '', ports: number[] = []
  for (let i = 2; i < args.length; i += 2) { if (args[i] !== '--port' || !/^[1-9][0-9]{0,4}$/.test(args[i + 1] ?? '') || Number(args[i + 1]) > 65535) throw new ArtiumError('INVALID_INPUT', 'Use approved remote ports with --port.', usage); ports.push(Number(args[i + 1])) }
  if (!z.uuid().safeParse(session).success || !ports.length || ports.length > 8 || new Set(ports).size !== ports.length) throw new ArtiumError('INVALID_INPUT', 'Select one session and one to eight distinct remote ports.', usage)
  const client = createClient(), ctl = new AbortController(), stop = () => { ctl.abort(); client.cancel() }
  process.once('SIGINT', stop); process.once('SIGTERM', stop)
  try {
    await client.authenticated('/v1/me', 'GET')
    const path = `/v1/tools/kubernetes-axi/sessions/${session}?operation=tunnel`, st = validated(sessionSchema, await client.transferSession(t => client.request(path, 'GET', undefined, t)), 'INVALID_RESPONSE')
    const ready = validated(sessionSchema, await client.transferSession(t => client.request(path + '&wait=ready', 'GET', undefined, t, false, undefined, Math.max(0, st.expiresAt - Date.now()) + DEFAULT_REQUEST_DEADLINE_MS)), 'INVALID_RESPONSE')
    if (!ready.tunnelReady || ready.state !== 'running') throw new ArtiumError('INVALID_INPUT', 'The confirmed port-forward session is not running.')
    const tunnel = await client.transferSession(accessToken => openKubernetesTunnel({ serverUrl: client.serverUrl, session, ports, accessToken, caFile: client.caFile, signal: ctl.signal }))
    try { print({ session, ports: tunnel.ports }); await tunnel.closed } finally { await tunnel.close() }
  } finally { process.off('SIGINT', stop); process.off('SIGTERM', stop) }
  return true
}

export async function kubernetesCredential(createClient: () => Client, supplied: string[], output: (text: string) => void) {
  const json = supplied.includes('--json'), args = supplied.filter(a => a !== '--json')
  if (args.length === 2 && args[1] === '--help') { const v = { usage: 'artium-axi kubernetes-axi credential <result-id> --credential-fd <private-pipe-fd>', help: ['Retrieve a token-create result once, within five minutes, using the same caller and sign-in family.', 'Use an inherited writable private pipe distinct from stdin, stdout, stderr and reserved session descriptors 3 and 4.', 'No token bytes enter routine output or files. An interrupted delivery is never retried.'] }; output((json ? JSON.stringify(v) : encode(v)) + '\n'); return true }
  if (args.length !== 4 || !z.uuid().safeParse(args[1]).success || args[2] !== '--credential-fd' || !/^[1-9][0-9]*$/.test(args[3]) || !Number.isSafeInteger(Number(args[3])) || Number(args[3]) < 5) throw new ArtiumError('INVALID_INPUT')
  await deliverPrivateResult(createClient, { tool: 'kubernetes-axi', operation: 'token-create', id: args[1], fd: args[3], json }, output); return true
}

export async function kubernetesHosted(args: string[], createClient: () => Client, write: (text: string, stream?: 'stdout' | 'stderr') => void, permittedCommands?: readonly string[], instance?: string): Promise<boolean> {
  let prefix = 0; while (args[prefix] === '--json') prefix++
  if (args[prefix] === 'tunnel') return kubernetesTunnel(createClient, [...args.slice(prefix), ...(prefix ? ['--json'] : [])], t => write(t))
  if (args[prefix] === 'credential') return kubernetesCredential(createClient, [...args.slice(prefix), ...(prefix ? ['--json'] : [])], t => write(t))
  const [group, action, ...rest] = args.slice(prefix)
  if (group !== 'workspace' && group !== 'session') {
    if (args.includes('--help') && args.every(a => a === '--help' || a === '--json')) {
      const h = { command: 'artium-axi kubernetes-axi', usage: 'artium-axi kubernetes-axi <command> [flags]', commands: permittedCommands ?? inventory.discovery.commands, flags: ['--namespace <name>', '--json', '--help'], help: ['Reads use managed credentials. Mutations require administrator Allow writes, off by default.', 'Use prepare -- <mutation>, preview <request-key>, then confirm <request-key> --digest <exact-digest>.', 'Byte sessions also require explicit caller/session-kind grants. Each session is one bounded operation.', 'Use tunnel for an approved port-forward session. Credential issuance also requires administrator acquireCredential=true and private credential --credential-fd delivery.', 'Use each command with --help. Interactive execution remains unavailable.'] }
      const txt = (args.includes('--json') ? JSON.stringify(h) : encode(h)) + '\n'; write(txt); write(txt, 'stderr'); return true
    }
    return false
  }
  const { flags, positionals, native, help, route } = kubernetesHostedArguments(rest, group, action)
  if (instance !== undefined && !help && route !== 'workspace create' && route !== 'session start') throw new ArtiumError('INVALID_INPUT')
  const print = (v: unknown) => write((prefix || flags.has('--json') ? JSON.stringify(v) : encode(v)) + '\n')
  if (help) {
    const kinds = (permittedCommands ?? []).filter(c => c.startsWith('session start ')).map(c => c.slice(14))
    print({ usage: `artium-axi kubernetes-axi ${group} <command> [flags]`, commands: kubernetesHostedCommands.filter(c => c.startsWith(group) && (permittedCommands === undefined || (c.startsWith('session start ') ? kinds.length > 0 : permittedCommands.includes(c.split(' ').slice(0, 2).join(' '))))), flags: '--json, --help; start: --workspace <id>, --stdin-file <file> or --input-workspace <id> --input-path <path>, --timeout 1-1800, --output-limit 1-1048576', help: permittedCommands ? (group === 'session' && kinds.length ? [`Kinds: ${kinds.join(', ')}. Every kind needs its explicit caller grant; mutations additionally need Allow writes.`] : []) : ['Native arguments follow --. Session start prepends prepare -- for mutation kinds; inspect its preview, then confirm the exact digest.', 'Kinds: watch, logs, exec, attach, apply, create, cp, port-forward. Every kind needs its explicit caller grant; mutations additionally need Allow writes.', 'Logs and watch start immediately as reads. Other kinds return a native preview for exact-digest confirmation.', 'For port-forward use session show <id> --ready, then tunnel <id> --port <approved-remote-port>. Local listeners bind only 127.0.0.1.', 'Workspace paths use workspace:<relative-path>; copy downloads use artifact:<relative-path>. Copy requires tar in the container.', 'A session runs one bounded operation and never reconnects or replays automatically. Recover a lost start reply with session list.', 'Inspect state after interrupted confirmation. Output is bounded and may be truncated; --wait on output waits up to 20 seconds for more bytes.', 'Downloads need a new absolute file in an existing private (0700) directory. Bytes and SHA-256 are verified before publication.'] }); return true
  }
  let client: Client | undefined; const current = () => client ??= createClient(), base = `/v1/tools/kubernetes-axi/${group === 'workspace' ? 'workspaces' : 'sessions'}`
  const call = async (p: string, m: 'GET' | 'POST' | 'PUT' | 'DELETE', input?: unknown, deadlineMs?: number) => { const c = current(); await c.ensureFreshSession(); return c.transferSession(t => c.request(p, m, input, t, false, undefined, deadlineMs)) }
  if (route === 'workspace create') {
    if (positionals.length !== 1) throw new ArtiumError('INVALID_INPUT')
    const root = resolve(positionals[0]), files: { path: string, bytes: number, sha256: string }[] = []
    if (!(await lstat(root).catch(() => { throw new ArtiumError('INVALID_INPUT') })).isDirectory()) throw new ArtiumError('INVALID_INPUT')
    const visit = async (dir: string, rel = ''): Promise<void> => { for (const e of await readdir(dir, { withFileTypes: true }).catch(() => { throw new ArtiumError('INVALID_INPUT') })) { const p = rel + e.name, src = join(dir, e.name); if (e.isDirectory()) await visit(src, p + '/'); else if (e.isFile()) { const b = await fileBytes(src); files.push({ path: p, bytes: b.length, sha256: createHash('sha256').update(b).digest('hex') }); if (files.length > 100 || files.reduce((s, f) => s + f.bytes, 0) > 250 * 1024 * 1024) throw new ArtiumError('INVALID_INPUT') } else throw new ArtiumError('INVALID_INPUT') } }
    await visit(root); const ws = validated(workspaceSchema, await call(base, 'POST', validated(kubernetesWorkspaceManifest, { files, instance })), 'INVALID_RESPONSE')
    try { for (const f of files) await call(`${base}/${ws.id}/files/${f.path.split('/').map(encodeURIComponent).join('/')}`, 'PUT', await fileBytes(join(root, f.path))); print(validated(workspaceSchema, await call(`${base}/${ws.id}?operation=create`, 'GET'), 'INVALID_RESPONSE')) }
    catch (e) { try { await call(`${base}/${ws.id}?operation=create`, 'DELETE') } catch {}; throw e }
    return true
  }
  if (route === 'session list') { if (positionals.length) throw new ArtiumError('INVALID_INPUT'); print(await call(base, 'GET')); return true }
  if (route === 'session start') {
    if (positionals.length !== 1 || !native.length) throw new ArtiumError('INVALID_INPUT')
    const kind = positionals[0], input = validated(kubernetesSessionStart, { kind, instance, argv: ['watch', 'logs'].includes(kind) ? native : ['prepare', '--', ...native], workspace: flags.get('--workspace'), ...(flags.has('--stdin-file') ? { stdinBase64: (await fileBytes(flags.get('--stdin-file')!, 512 * 1024)).toString('base64') } : {}), ...(flags.has('--input-workspace') || flags.has('--input-path') ? { inputArtifact: { workspace: flags.get('--input-workspace'), path: flags.get('--input-path') } } : {}), limits: { lifetimeSeconds: flags.has('--timeout') ? Number(flags.get('--timeout')) : undefined, outputBytes: flags.has('--output-limit') ? Number(flags.get('--output-limit')) : undefined } })
    print(validated(sessionSchema, await call(base, 'POST', input), 'INVALID_RESPONSE')); return true
  }
  const id = validated(z.uuid(), positionals[0]), path = `${base}/${id}`
  if (route === 'workspace download' || route === 'session artifact') {
    if (positionals.length !== 2 || !flags.has('--output')) throw new ArtiumError('INVALID_INPUT')
    const st = group === 'workspace' ? validated(workspaceSchema, await call(`${path}?operation=${action}`, 'GET'), 'INVALID_RESPONSE') : validated(sessionSchema, await call(`${path}?operation=${action}`, 'GET'), 'INVALID_RESPONSE')
    const file = (group === 'workspace' ? (st as z.infer<typeof workspaceSchema>).files : (st as z.infer<typeof sessionSchema>).artifacts)?.find(f => f.path === positionals[1]); if (!file) throw new ArtiumError('NOT_FOUND')
    const dest = await artifactDestination(flags.get('--output')!)
    try { await current().transferSession(t => current().artifact(`${path}/${group === 'workspace' ? 'files' : 'artifacts'}/${file.path.split('/').map(encodeURIComponent).join('/')}`, undefined, t, '', st.expiresAt, (r, s) => dest.save(r, { archiveBytes: file.bytes, archiveSha256: file.sha256 }, s), 'GET')); print({ ...file, saveOutcome: 'verified-save' }) }
    finally { await dest.close() }
    return true
  }
  if (positionals.length !== 1) throw new ArtiumError('INVALID_INPUT')
  if (action === 'delete' || action === 'cancel') { if (action === 'cancel' && !flags.has('--confirm')) throw new ArtiumError('INVALID_INPUT'); await call(path, 'DELETE'); print({ id, state: 'cancelled' }); return true }
  if (action === 'confirm') { print(await call(path + '/confirm', 'POST', { digest: validated(z.string().regex(/^[a-f0-9]{64}$/), flags.get('--digest')) })); return true }
  if (route === 'session show' && (flags.has('--wait') || flags.has('--ready'))) { const s = validated(sessionSchema, await call(path, 'GET'), 'INVALID_RESPONSE'); print(await call(`${path}?wait=${flags.has('--ready') ? 'ready' : 'true'}`, 'GET', undefined, Math.max(0, s.expiresAt - Date.now()) + DEFAULT_REQUEST_DEADLINE_MS)); return true }
  const q = new URLSearchParams(); if (flags.has('--wait')) q.set('wait', 'true'); if (flags.has('--after')) q.set('after', String(validated(z.coerce.number().int().min(0), flags.get('--after'))))
  print(await call(path + (action === 'output' ? '/output' : '') + (q.size ? '?' + q : ''), 'GET')); return true
}
