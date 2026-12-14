import { createHash } from 'node:crypto'
import { constants, fstatSync } from 'node:fs'
import { open, type FileHandle } from 'node:fs/promises'
import { Socket } from 'node:net'
import { isAbsolute } from 'node:path'
import type { Duplex } from 'node:stream'
import { encode, decode } from '@toon-format/toon'
import { z } from 'zod'
import { ArtiumError, errors } from '../shared/errors.js'
import { ProxmoxFrameMeter, ProxmoxStreamWire } from '../shared/proxmox-stream.js'
import { resolveProxmoxStream } from '../shared/proxmox-commands.js'
import { privateDescriptor, deliverPrivateResult } from './private-result.js'
import { toolInput } from './input.js'
import { openWebSocketUpgrade, type Client } from './http.js'

const posInt = (max?: number) => { const s = z.number().int().positive(); return max === undefined ? s : s.max(max) }
const limitSchema = z.object({ bytes: posInt(8 * 1024 ** 3), streamMs: posInt(1800000), duplexBytes: posInt(64 * 1024 ** 2), uploadBytes: posInt(250 * 1024 ** 2), spiceBytes: posInt(4 * 1024 ** 2), idleMs: posInt(), perUser: z.union([z.literal(1), z.literal(2)]), total: z.literal(16), frameBytes: z.literal(1048576) })
const leaseSchema = z.object({ id: z.uuid(), expiresAt: z.number().int(), limits: limitSchema, selection: z.object({ duplex: z.boolean(), spice: z.boolean(), upload: z.boolean(), preview: z.boolean(), write: z.boolean(), operation: z.string() }) })

export const openProxmoxStream = (client: Client, id: string, token: string, signal: AbortSignal) =>
  openWebSocketUpgrade(new URL(`${client.serverUrl}/v1/tools/proxmox-axi/streams/${id}/pipe`), token, client.caFile, signal, r => {
    if (r.headers.upgrade?.toLowerCase() !== 'websocket' || r.headers['sec-websocket-extensions']) throw new ArtiumError('INVALID_RESPONSE')
  })

export async function proxmoxStream(createClient: () => Client, supplied: string[], output: (stream: 'stdout' | 'stderr', text: string) => void, instance?: string): Promise<boolean> {
  if (supplied[0] !== 'stream') return false
  const usage = 'artium-axi proxmox-axi stream -- transfer|duplex <native arguments>', { separator, json, options, args, route } = resolveProxmoxStream(supplied)
  const print = (v: unknown) => output('stdout', (json ? JSON.stringify(v) : encode(v)) + '\n')
  if (separator < 0 && options.length === 1 && options[0] === '--help') { print({ usage, help: ['Use stream limits for authenticated host bounds.', 'Execution requires PROXMOX_AXI_STREAM_FD on a private descriptor of at least 5. Duplex also requires a distinct PROXMOX_AXI_RESULT_FD.', 'Upload --input-file is local only. Preview and confirm identical sources and native inputs; interrupted operations never reconnect or resend.', 'Keep partial download bytes only when completion, count and SHA-256 are verified.'] }); return true }
  if (separator < 0 && options.length === 1 && options[0] === 'limits') { const v = limitSchema.safeParse(await createClient().authenticated('/v1/tools/proxmox-axi/streams/limits', 'GET')); if (!v.success) throw new ArtiumError('INVALID_RESPONSE'); print(v.data); return true }
  if (separator < 0 || options.length) throw new ArtiumError('INVALID_INPUT', 'Use stream -- before native transfer or duplex arguments.', usage)
  if (!route) throw new ArtiumError('INVALID_INPUT', 'Select a reviewed managed transfer or duplex route.', usage)
  if (args.includes('--help')) { print({ usage, command: route.command, operation: route.operationId, flags: { ...route.flags, ...(route.path.endsWith('/upload') ? { 'input-file': 'absolute local source' } : {}) } }); return true }
  const preview = args.includes('--preview'), duplex = args[0] === 'duplex', spice = /\/(spiceproxy|spiceshell)$/.test(route.path), upload = route.path.endsWith('/upload')
  const byteFd = preview ? undefined : privateDescriptor(process.env.PROXMOX_AXI_STREAM_FD, duplex)
  if (duplex && !preview) { const a = fstatSync(byteFd!), b = fstatSync(privateDescriptor(process.env.PROXMOX_AXI_RESULT_FD)); if (a.dev === b.dev && a.ino === b.ino) throw new ArtiumError('INVALID_INPUT', 'Byte and setup destinations must be distinct private channels.') }
  let path: string | undefined
  for (let i = 0; i < args.length; i++) if (args[i] === '--input-file' || args[i].startsWith('--input-file=')) {
    if (path !== undefined || !upload) throw new ArtiumError('INVALID_INPUT')
    path = args[i].includes('=') ? args[i].slice(13) : args[i + 1]; if (!path || !isAbsolute(path)) throw new ArtiumError('INVALID_INPUT', 'Upload sources must be absolute local file paths.')
    args.splice(i, args[i].includes('=') ? 1 : 2); i--
  }
  if (upload !== !!path) throw new ArtiumError('INVALID_INPUT', 'Supply one local --input-file for an upload.')
  const input = await toolInput('proxmox-axi', args), client = createClient(), ctl = new AbortController()
  let source: FileHandle | undefined, byteSocket: Socket | undefined, socket: Duplex | undefined, leaseId: string | undefined, sourceInfo: { bytes: number, sha256: string } | undefined, running = false, completed = false, timer: NodeJS.Timeout | undefined
  const cancel = () => { ctl.abort(); client.cancel(); socket?.destroy(); byteSocket?.destroy() }
  process.once('SIGINT', cancel); process.once('SIGTERM', cancel)
  try {
    if (path) {
      source = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); const info = await source.stat(); if (!info.isFile() || info.size > 250 * 1024 ** 2) throw new ArtiumError('INVALID_INPUT')
      const h = createHash('sha256'); for await (const c of source.createReadStream({ start: 0, autoClose: false, highWaterMark: 32768 })) h.update(c); sourceInfo = { bytes: info.size, sha256: h.digest('hex') }
    }
    const resp = leaseSchema.safeParse(await client.authenticated('/v1/tools/proxmox-axi/streams', 'POST', { args: input.args, ...(instance === undefined ? {} : { instance }), ...(input.stdin === undefined ? {} : { stdin: input.stdin }), ...(sourceInfo ? { source: sourceInfo } : {}) }))
    if (!resp.success) throw new ArtiumError('INVALID_RESPONSE'); const lease = resp.data; leaseId = lease.id
    if (lease.selection.operation !== route.operationId || lease.selection.duplex !== duplex || lease.selection.spice !== spice || lease.selection.upload !== upload || lease.selection.preview !== preview) throw new ArtiumError('INVALID_RESPONSE')
    timer = setTimeout(cancel, Math.max(0, lease.expiresAt - Date.now()))
    const conn = await client.transferSession(t => openProxmoxStream(client, lease.id, t, ctl.signal)); socket = conn.socket
    if (!preview && !spice) { byteSocket = new Socket({ fd: byteFd!, readable: duplex, writable: true, allowHalfOpen: true }); byteSocket.on('error', cancel) }
    const sent = new ProxmoxFrameMeter(lease.limits.duplexBytes), recv = new ProxmoxFrameMeter(lease.limits.duplexBytes), hash = createHash('sha256')
    let count = 0, byteEOF = false, resolveRunning!: () => void, result!: (v: { stdout: string, stderr: string, exitCode: number }) => void, fail!: (e: Error) => void
    const ready = new Promise<void>(r => { resolveRunning = r }), finished = new Promise<{ stdout: string, stderr: string, exitCode: number }>((r, j) => { result = r; fail = j })
    const wire = new ProxmoxStreamWire(socket, false, async pkt => {
      if (pkt.type === 'data') {
        if (preview || spice || byteEOF || !byteSocket) throw new ArtiumError('INVALID_RESPONSE')
        if (duplex) recv.add(pkt.bytes); else { count += pkt.bytes.length; hash.update(pkt.bytes); if (count > lease.limits.bytes) throw new ArtiumError('INVALID_RESPONSE') }
        await new Promise<void>((r, j) => byteSocket!.write(pkt.bytes, e => e ? j(e) : r()))
      } else if (pkt.type === 'eof') {
        if (byteEOF) throw new ArtiumError('INVALID_RESPONSE'); byteEOF = true; if (duplex && !preview) { byteSocket!.push(null); byteSocket!.resume() }; if (byteSocket) await new Promise<void>(r => byteSocket!.end(r))
      } else {
        const ev = pkt.value
        if (ev.event === 'running') { if (running) throw new ArtiumError('INVALID_RESPONSE'); running = true; resolveRunning() }
        else if (ev.event === 'setup') {
          if (preview || (!duplex && !spice) || ev.result.operation !== route.operationId || ev.result.path !== `/v1/results/proxmox-axi/${encodeURIComponent(route.operationId)}/${ev.result.id}`) throw new ArtiumError('INVALID_RESPONSE')
          await deliverPrivateResult(() => client, { tool: 'proxmox-axi', operation: ev.result.operation, id: ev.result.id, fd: spice ? process.env.PROXMOX_AXI_STREAM_FD : process.env.PROXMOX_AXI_RESULT_FD, json: true, maxBytes: spice ? lease.limits.spiceBytes : 65540, expected: ev.result }, () => {})
        } else if (ev.event === 'result') {
          if (!byteEOF) throw new ArtiumError('INVALID_RESPONSE')
          if (ev.exitCode === 0 && !preview) {
            const tr = ((ev.stdout.trimStart().startsWith('{') ? JSON.parse(ev.stdout) : decode(ev.stdout)) as { transfer?: Record<string, unknown> }).transfer; if (tr?.status !== 'complete') throw new ArtiumError('INVALID_RESPONSE')
            if (duplex) { const a = sent.finish(), b = recv.finish(); if (tr.sent !== a.bytes || tr.sentSha256 !== a.sha256 || tr.framesSent !== a.frames || tr.received !== b.bytes || tr.receivedSha256 !== b.sha256 || tr.framesReceived !== b.frames) throw new ArtiumError('INVALID_RESPONSE') }
            else if (upload ? tr.bytes !== sourceInfo!.bytes || tr.sha256 !== sourceInfo!.sha256 : !spice && (tr.bytes !== count || tr.sha256 !== hash.digest('hex'))) throw new ArtiumError('INVALID_RESPONSE')
          }
          await wire.send({ type: 'control', value: { event: 'delivered' } }); completed = true; result(ev)
        } else if (ev.event === 'failed') fail(new ArtiumError(Object.hasOwn(errors, ev.code) ? ev.code as keyof typeof errors : 'SERVER_UNAVAILABLE'))
        else throw new ArtiumError('INVALID_RESPONSE')
      }
    }, conn.head)
    socket.once('close', () => { resolveRunning(); if (!completed) fail(new ArtiumError(route.effect === 'write' && !preview && running ? 'UNKNOWN_OUTCOME' : 'SERVER_UNAVAILABLE', 'Stream interrupted; discard partial bytes. No request was retried.')) })
    const uploadInput = (async () => {
      if (source) {
        const h = createHash('sha256'); let bytes = 0
        for await (const c of source.createReadStream({ start: 0, autoClose: false, highWaterMark: 32768 })) { const d = Buffer.from(c); bytes += d.length; h.update(d); if (bytes > sourceInfo!.bytes) throw new ArtiumError('INVALID_INPUT', 'Upload source changed.'); await wire.send({ type: 'data', bytes: d }) }
        if (bytes !== sourceInfo!.bytes || h.digest('hex') !== sourceInfo!.sha256) throw new ArtiumError('INVALID_INPUT', 'Upload source changed.'); await wire.send({ type: 'eof' })
      } else if (duplex && !preview) { await ready; if (!running) return; for await (const c of byteSocket!) { const b = Buffer.from(c); sent.add(b); for (let i = 0; i < b.length; i += 32768) await wire.send({ type: 'data', bytes: b.subarray(i, i + 32768) }) }; sent.finish(); await wire.send({ type: 'eof' }) }
    })()
    void uploadInput.catch(e => { fail(e); socket?.destroy() })
    try { const val = await finished; output('stdout', json ? JSON.stringify(val.stdout.trimStart().startsWith('{') ? JSON.parse(val.stdout) : decode(val.stdout)) + '\n' : val.stdout); output('stderr', val.stderr); process.exitCode = val.exitCode; await uploadInput }
    finally { clearTimeout(timer); socket.destroy() }
  } finally {
    process.off('SIGINT', cancel); process.off('SIGTERM', cancel); clearTimeout(timer); ctl.abort(); socket?.destroy(); byteSocket?.destroy(); await source?.close()
    if (leaseId) await client.transferSession(t => client.request(`/v1/tools/proxmox-axi/streams/${leaseId}`, 'DELETE', undefined, t)).catch(() => {})
  }
  return true
}
