import { createHash } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'

type Event = { method: string, path: string, canaryReceived: boolean, body?: unknown, query?: [string, string][] }

const token = 'CANARY-ha-token'
const config = { version: '2026.11.0', state: 'RUNNING', location_name: 'Synthetic Home', time_zone: 'UTC',
  config_source: 'storage', components: ['api', 'http', 'websocket_api'] }

export function homeAssistantController(record: (event: Event) => void) {
  const lights = new Map([['light.synthetic', 'off']])
  const states = () => [...lights].map(([entity_id, state]) => ({ entity_id, state, attributes: {} }))
  const handle = (req: IncomingMessage, res: ServerResponse, url: URL): boolean => {
    if (req.headers.authorization !== `Bearer ${token}` || !url.pathname.startsWith('/api/')) return false
    let text = ''
    req.on('data', chunk => { text += chunk })
    req.on('end', () => {
      const body = text ? JSON.parse(text) as unknown : undefined
      record({ method: req.method ?? 'GET', path: url.pathname, canaryReceived: true, ...(body === undefined ? {} : { body }),
        ...(url.search ? { query: [...url.searchParams] } : {}) })
      const reply = (status: number, value: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(value)) }
      if (req.method === 'GET' && url.pathname === '/api/config') reply(200, config)
      else if (req.method === 'GET' && url.pathname === '/api/states') reply(200, states())
      else if (req.method === 'POST' && url.pathname === '/api/template') {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end((body as { template: string }).template)
      } else if (req.method === 'POST' && url.pathname === '/api/events/synthetic_disconnect') {
        res.destroy()
      } else if (req.method === 'POST' && url.pathname === '/api/services/light/turn_on') {
        const entity = (body as { entity_id?: string } | undefined)?.entity_id ?? ''
        if (!lights.has(entity)) { reply(400, { message: 'Entity not found' }); return }
        lights.set(entity, 'on')
        reply(200, states().filter(state => state.entity_id === entity))
      } else reply(404, { message: 'Not found' })
    })
    return true
  }
  return Object.assign(handle, { upgrade(req: IncomingMessage, socket: Duplex, head: Buffer): boolean {
    if (new URL(req.url ?? '', 'https://synthetic.invalid').pathname !== '/api/websocket') return false
    const key = createHash('sha1').update(String(req.headers['sec-websocket-key']) + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ${key}\r\n\r\n`)
    socket.on('error', () => {})
    const send = (value: unknown) => {
      const payload = Buffer.from(JSON.stringify(value))
      const header = payload.length < 126 ? Buffer.from([129, payload.length]) : Buffer.from([129, 126, payload.length >> 8, payload.length & 255])
      socket.write(Buffer.concat([header, payload]))
    }
    let authenticated = false
    let pending = head
    const receive = (bytes: Buffer) => {
      pending = Buffer.concat([pending, bytes])
      while (pending.length >= 2) {
        const opcode = pending[0] & 15
        let length = pending[1] & 127, offset = 2
        if (length === 126) { if (pending.length < 4) return; length = pending.readUInt16BE(2); offset = 4 }
        if (length === 127 || !(pending[1] & 128) || pending.length < offset + 4 + length) return
        const mask = pending.subarray(offset, offset + 4), payload = Buffer.from(pending.subarray(offset + 4, offset + 4 + length))
        pending = pending.subarray(offset + 4 + length)
        for (let index = 0; index < payload.length; index++) payload[index] ^= mask[index % 4]
        if (opcode === 8) { socket.end(Buffer.from([0x88, 0])); return }
        if (opcode !== 1) continue
        const message = JSON.parse(payload.toString('utf8')) as { id?: number, type: string, access_token?: string, [field: string]: unknown }
        if (!authenticated) {
          authenticated = message.type === 'auth' && message.access_token === token
          send({ type: authenticated ? 'auth_ok' : 'auth_invalid', ha_version: config.version })
          continue
        }
        const { id, type, ...fields } = message
        record({ method: 'WS', path: type, canaryReceived: true, body: fields })
        if (type === 'get_states') send({ id, type: 'result', success: true, result: states() })
        else if (type === 'synthetic_disconnect') socket.destroy()
        else if (type === 'call_service' && fields.domain === 'light' && fields.service === 'turn_off') {
          const entity = (fields.target as { entity_id?: string } | undefined)?.entity_id ?? ''
          if (lights.has(entity)) lights.set(entity, 'off')
          send({ id, type: 'result', success: lights.has(entity), ...(lights.has(entity) ? { result: { context: { id: 'synthetic-context' } } }
            : { error: { code: 'not_found', message: 'Entity not found' } }) })
        } else send({ id, type: 'result', success: false, error: { code: 'unknown_command', message: 'Unknown command.' } })
      }
    }
    socket.on('data', receive)
    send({ type: 'auth_required', ha_version: config.version })
    if (head.length) receive(Buffer.alloc(0))
    return true
  } })
}
