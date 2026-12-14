import { createHash } from 'node:crypto'
import { fstatSync, readvSync, writeSync } from 'node:fs'
import { Socket } from 'node:net'
import { encode } from '@toon-format/toon'
import { ArtiumError } from '../shared/errors.js'
import { protectedResultLimits } from '../server/config.js'
import { DEFAULT_REQUEST_DEADLINE_MS, type Client } from './http.js'

export function privateDescriptor(value: string | undefined, readable = false): number {
  const fd = Number(value)
  try {
    if (!value || !/^[1-9][0-9]*$/.test(value) || !Number.isSafeInteger(fd) || fd < 5) throw new Error()
    const sink = fstatSync(fd); if (!sink.isFIFO() && !sink.isSocket()) throw new Error()
    for (const r of [0, 1, 2, 3, 4]) { try { const o = fstatSync(r); if (sink.dev === o.dev && sink.ino === o.ino) throw new Error() } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EBADF') throw e } }
    writeSync(fd, Buffer.alloc(0)); if (readable) readvSync(fd, [Buffer.alloc(0)])
  } catch { throw new ArtiumError('INVALID_INPUT', 'Supply an inherited writable private pipe on a descriptor of at least 5.') }
  return fd
}

export async function deliverPrivateResult(createClient: () => Client, result: { tool: 'kubernetes-axi' | 'proxmox-axi', operation: string, id: string, fd: string | undefined, json: boolean, maxBytes?: number, expected?: { bytes: number, sha256: string } }, output: (text: string) => void): Promise<void> {
  const fd = privateDescriptor(result.fd), client = createClient(), sink = new Socket({ fd, readable: false, writable: true }), stop = () => { client.cancel(); sink.destroy() }
  sink.on('error', () => {}); process.once('SIGINT', stop); process.once('SIGTERM', stop)
  try {
    await client.ensureFreshSession()
    await client.transferSession(t => client.artifact(`/v1/results/${result.tool}/${encodeURIComponent(result.operation)}/${result.id}`, undefined, t, '', Date.now() + DEFAULT_REQUEST_DEADLINE_MS, async (res, sig) => {
      const chunks: Buffer[] = []; let size = 0
      try {
        for await (const c of res) { if ((size += c.length) > (result.maxBytes ?? (result.tool === 'proxmox-axi' ? 65540 : protectedResultLimits.bytes))) throw new ArtiumError('INVALID_RESPONSE'); chunks.push(c) }
        const bytes = Buffer.concat(chunks)
        try {
          const sha256 = createHash('sha256').update(bytes).digest('hex')
          if (!bytes.length || res.headers['x-artium-content-sha256'] !== sha256 || Number(res.headers['content-length']) !== bytes.length) throw new ArtiumError('INVALID_RESPONSE')
          if (result.expected && (result.expected.bytes !== bytes.length || result.expected.sha256 !== sha256)) throw new ArtiumError('INVALID_RESPONSE')
          await new Promise<void>((resolve, reject) => {
            const cancel = () => sink.destroy(new ArtiumError('CANCELLED')); if (sig.aborted) { reject(new ArtiumError('CANCELLED')); return }
            sig.addEventListener('abort', cancel, { once: true })
            sink.write(bytes, err => { sig.removeEventListener('abort', cancel); err ? reject(new ArtiumError('TEMP_UNAVAILABLE', 'Private delivery failed; the one-time result may have been consumed. No request was retried.')) : resolve() })
          })
          output((result.json ? JSON.stringify : encode)({ id: result.id, delivery: 'private-pipe', bytes: bytes.length, sha256 }) + '\n')
        } finally { bytes.fill(0) }
      } finally { for (const c of chunks) c.fill(0) }
    }, 'GET'))
  } finally { process.off('SIGINT', stop); process.off('SIGTERM', stop); sink.destroy() }
}
