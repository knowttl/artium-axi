import { z } from 'zod'
import type { Duplex } from 'node:stream'
import { WebSocketWire } from './websocket.js'
import { createHash } from 'node:crypto'
import { instanceNameSchema } from './instance.js'

const sha = () => z.string().regex(/^[a-f0-9]{64}$/), obj = z.strictObject
export const proxmoxStreamStart = obj({ instance: instanceNameSchema.optional(), args: z.array(z.string().max(8192)).min(3).max(64).refine(a => a.reduce((n, s) => n + Buffer.byteLength(s), 0) <= 65536), stdin: z.string().max(65536).optional(), source: obj({ bytes: z.number().int().min(0), sha256: sha() }).optional() })
export const proxmoxStreamControl = z.discriminatedUnion('event', [
  obj({ event: z.literal('running') }), obj({ event: z.literal('delivered') }),
  obj({ event: z.literal('setup'), result: obj({ id: z.uuid(), operation: z.string(), path: z.string(), bytes: z.number().int().min(1), sha256: sha() }) }),
  obj({ event: z.literal('result'), stdout: z.string().max(32768), stderr: z.string().max(32768), exitCode: z.number().int() }),
  obj({ event: z.literal('failed'), code: z.string().regex(/^[A-Z_]{1,64}$/) }),
])
export type ProxmoxStreamPacket = { type: 'data', bytes: Buffer } | { type: 'eof' } | { type: 'control', value: z.infer<typeof proxmoxStreamControl> }

export class ProxmoxStreamWire extends WebSocketWire {
  constructor(socket: Duplex, server: boolean, consume: (packet: ProxmoxStreamPacket) => Promise<void>, head: Buffer = Buffer.alloc(0)) {
    super(socket, server, 2, async b => {
      if (!b.length) throw new Error('Empty packet')
      if (b[0] === 1 && b.length <= 32769) await consume({ type: 'data', bytes: b.subarray(1) })
      else if (b[0] === 2 && b.length === 1) await consume({ type: 'eof' })
      else if (b[0] === 0) await consume({ type: 'control', value: proxmoxStreamControl.parse(JSON.parse(b.subarray(1).toString('utf8'))) })
      else throw new Error('Invalid packet')
    }, head)
  }
  send(p: ProxmoxStreamPacket): Promise<void> { return this.sendBytes(p.type === 'eof' ? Buffer.from([2]) : p.type === 'data' ? Buffer.concat([Buffer.from([1]), p.bytes]) : Buffer.concat([Buffer.from([0]), Buffer.from(JSON.stringify(proxmoxStreamControl.parse(p.value)))])) }
}

export class ProxmoxFrameMeter {
  private readonly header = Buffer.alloc(4); private readonly hash = createHash('sha256')
  private offset = 0; private remaining = 0; private bytes = 0; private frames = 0; private result?: { bytes: number, frames: number, sha256: string }
  constructor(private readonly limit: number) {}
  add(chunk: Buffer): void {
    if (this.result) throw new Error('Native input already ended')
    for (let i = 0; i < chunk.length;) {
      if (this.remaining) {
        const len = Math.min(this.remaining, chunk.length - i)
        this.hash.update(chunk.subarray(i, i + len)); this.remaining -= len; this.bytes += len; i += len; if (!this.remaining) this.frames++
      } else {
        const len = Math.min(4 - this.offset, chunk.length - i)
        chunk.copy(this.header, this.offset, i, i + len); this.offset += len; i += len
        if (this.offset === 4) { this.remaining = this.header.readUInt32BE(0); this.offset = 0; if (this.remaining > 1048576 || this.bytes + this.remaining > this.limit) throw new Error('Native frame quota'); if (!this.remaining) this.frames++ }
      }
    }
  }
  finish(): { bytes: number, frames: number, sha256: string } { if (this.offset || this.remaining) throw new Error('Truncated native frame'); return this.result ??= { bytes: this.bytes, frames: this.frames, sha256: this.hash.digest('hex') } }
}
