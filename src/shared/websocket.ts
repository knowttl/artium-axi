import { randomBytes } from 'node:crypto'
import type { Duplex } from 'node:stream'

export class WebSocketWire {
  private pending: Buffer = Buffer.alloc(0); private consuming = false; private outgoing = Promise.resolve(); private queued = 0
  constructor(readonly socket: Duplex, private readonly server: boolean, private readonly opcode: 1 | 2, private readonly consume: (bytes: Buffer) => Promise<void>, head: Buffer = Buffer.alloc(0)) {
    socket.on('error', () => socket.destroy())
    socket.on('data', (b: Buffer) => { this.pending = Buffer.concat([this.pending, b]); if (this.pending.length > 256 * 1024) { socket.destroy(); return } void this.pump().catch(() => socket.destroy()) })
    socket.once('end', () => socket.destroy())
    if (head.length) { this.pending = head; queueMicrotask(() => { void this.pump().catch(() => socket.destroy()) }) }
  }
  private async pump(): Promise<void> {
    if (this.consuming) return
    this.consuming = true; this.socket.pause()
    try {
      while (!this.socket.destroyed && this.pending.length >= 2) {
        const a = this.pending[0]!, b = this.pending[1]!, m = b & 127
        if (!(a & 128) || a & 112 || Boolean(b & 128) !== this.server) throw new Error('Invalid frame')
        if (m === 127) throw new Error('Frame limit')
        const hdr = m === 126 ? 4 : 2, mask = this.server ? 4 : 0
        if (this.pending.length < hdr + mask) return
        const len = m === 126 ? this.pending.readUInt16BE(2) : m
        if (this.pending.length < hdr + mask + len) return
        const payload = Buffer.from(this.pending.subarray(hdr + mask, hdr + mask + len))
        if (this.server) for (let i = 0; i < payload.length; i++) payload[i] ^= this.pending[hdr + i % 4]
        this.pending = Buffer.from(this.pending.subarray(hdr + mask + len))
        const op = a & 15
        if (op === 8) { this.socket.end(); return }
        if (op === 9 && len <= 125) { await this.write(payload, 10); continue }
        if (op === 10 && len <= 125) continue
        if (op !== this.opcode) throw new Error('Unsupported frame')
        await this.consume(payload)
      }
    } finally { this.consuming = false; if (!this.socket.destroyed) this.socket.resume() }
  }
  private async write(payload: Buffer, opcode: number): Promise<void> {
    if (this.socket.destroyed) throw new Error('Tunnel closed')
    if (payload.length > 65535 || this.queued + payload.length > 2 * 1024 * 1024) throw new Error('Tunnel buffer limit')
    this.queued += payload.length
    const maskLen = this.server ? 0 : 4, hdr = Buffer.alloc((payload.length < 126 ? 2 : 4) + maskLen), encoded = Buffer.from(payload)
    hdr[0] = 128 | opcode; hdr[1] = (this.server ? 0 : 128) | (payload.length < 126 ? payload.length : 126)
    if (payload.length >= 126) hdr.writeUInt16BE(payload.length, 2)
    if (!this.server) { const mask = randomBytes(4); mask.copy(hdr, hdr.length - 4); for (let i = 0; i < encoded.length; i++) encoded[i] ^= mask[i % 4] }
    const sending = this.outgoing.then(() => new Promise<void>((res, rej) => { this.socket.write(Buffer.concat([hdr, encoded]), e => e ? rej(e) : res()) })).finally(() => { this.queued -= payload.length })
    this.outgoing = sending.catch(() => {}); await sending
  }
  sendBytes(payload: Buffer): Promise<void> { return this.write(payload, this.opcode) }
}
