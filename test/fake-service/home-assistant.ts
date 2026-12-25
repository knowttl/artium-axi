import { createHash } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'

type Event = { method: string, path: string, canaryReceived: boolean, body?: unknown, query?: [string, string][] }

const token = 'CANARY-ha-token'
const config = { version: '2026.11.0', state: 'RUNNING', location_name: 'Synthetic Home', time_zone: 'UTC',
  config_source: 'storage', components: ['api', 'http', 'websocket_api'] }
const changedAt = '2026-12-01T00:00:00+00:00'

/** An answer a test gives in place of the controller's own: a REST reply, a WebSocket result or a dropped connection. */
export type HomeAssistantAnswer = { status?: number, json?: unknown, text?: string } | { result: unknown } | { error: { code: string, message: string } } | 'drop'

export function homeAssistantController(record: (event: Event) => void, answer: (event: Event) => HomeAssistantAnswer | undefined = () => undefined, accepted: readonly string[] = [token]) {
  const entities = new Map<string, { state: string, attributes: Record<string, unknown> }>([
    ['light.synthetic', { state: 'off', attributes: {} }],
    ['automation.existing_auto', { state: 'on', attributes: { id: 'existing_auto', friendly_name: 'Existing Automation', last_triggered: null } }],
    ['script.existing_script', { state: 'off', attributes: { friendly_name: 'Existing Script', last_triggered: null } }],
    ['scene.existing_scene', { state: 'scening', attributes: { id: 'existing_scene', friendly_name: 'Existing Scene' } }],
  ])
  const storedConfigs: Record<string, Map<string, Record<string, unknown>>> = {
    automation: new Map([['existing_auto', { id: 'existing_auto', alias: 'Existing Automation', triggers: [], conditions: [], actions: [] }]]),
    script: new Map([['existing_script', { alias: 'Existing Script', sequence: [] }]]),
    scene: new Map([['existing_scene', { id: 'existing_scene', name: 'Existing Scene', entities: {} }]]),
  }
  const areas = new Map<string, Record<string, unknown>>([
    ['synthetic_area', { area_id: 'synthetic_area', name: 'Synthetic Area', floor_id: null, labels: [], aliases: [], icon: null, picture: null }],
  ])
  const booleans = new Map<string, Record<string, unknown>>([
    ['synthetic_flag', { id: 'synthetic_flag', name: 'Synthetic Flag', icon: 'mdi:toggle-switch' }],
  ])
  const dashboards = new Map<string, Record<string, unknown>>([
    ['synthetic_dash', { id: 'synthetic_dash', url_path: 'synthetic-dash', title: 'Synthetic Dashboard', mode: 'storage', icon: null, show_in_sidebar: true, require_admin: false }],
  ])
  const dashboardConfigs = new Map<string, Record<string, unknown>>([
    ['synthetic-dash', { views: [{ title: 'Overview', cards: [] }] }],
  ])
  const states = () => [...entities].map(([entity_id, entry]) => ({ entity_id, state: entry.state, attributes: entry.attributes, last_changed: changedAt }))
  const handle = (req: IncomingMessage, res: ServerResponse, url: URL): boolean => {
    if (!accepted.some(t => req.headers.authorization === `Bearer ${t}`) || !url.pathname.startsWith('/api/')) return false
    let text = ''
    req.on('data', chunk => { text += chunk })
    req.on('end', () => {
      const body = text ? JSON.parse(text) as unknown : undefined
      const event: Event = { method: req.method ?? 'GET', path: url.pathname, canaryReceived: true, ...(body === undefined ? {} : { body }),
        ...(url.search ? { query: [...url.searchParams] } : {}) }
      record(event)
      const own = answer(event)
      if (own === 'drop') { res.destroy(); return }
      if (own && !('result' in own) && !('error' in own)) {
        res.writeHead(own.status ?? 200, { 'content-type': own.text === undefined ? 'application/json' : 'text/plain' })
        res.end(own.text ?? JSON.stringify(own.json))
        return
      }
      const reply = (status: number, value: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(value)) }
      const stateMatch = /^\/api\/states\/([^/]+)$/.exec(url.pathname)
      const configMatch = /^\/api\/config\/(automation|script|scene)\/config\/([^/]+)$/.exec(url.pathname)
      const eventMatch = /^\/api\/events\/([^/]+)$/.exec(url.pathname)
      if (req.method === 'GET' && url.pathname === '/api/config') reply(200, config)
      else if (req.method === 'GET' && url.pathname === '/api/states') reply(200, states())
      else if (req.method === 'GET' && stateMatch) {
        const entry = entities.get(stateMatch[1])
        if (!entry) reply(404, { message: 'Entity not found.' })
        else reply(200, { entity_id: stateMatch[1], state: entry.state, attributes: entry.attributes, last_changed: changedAt })
      } else if (req.method === 'POST' && stateMatch) {
        const input = (body ?? {}) as { state?: string, attributes?: Record<string, unknown> }
        const next = { state: String(input.state ?? ''), attributes: input.attributes ?? {} }
        entities.set(stateMatch[1], next)
        reply(200, { entity_id: stateMatch[1], state: next.state, attributes: next.attributes, last_changed: changedAt })
      } else if (req.method === 'GET' && url.pathname === '/api/services') {
        reply(200, [{ domain: 'light', services: { turn_on: { name: 'Turn on', description: 'Turn on a light', fields: {}, target: { entity: [{ domain: ['light'] }] } } } }])
      } else if (req.method === 'GET' && /^\/api\/logbook\/[^/]+$/.test(url.pathname)) {
        reply(200, [{ when: changedAt, name: 'Synthetic Event', entity_id: 'light.synthetic', message: 'synthetic_event' }])
      } else if (req.method === 'POST' && url.pathname === '/api/template') {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end((body as { template: string }).template)
      } else if (req.method === 'POST' && url.pathname === '/api/events/synthetic_disconnect') {
        res.destroy()
      } else if (req.method === 'POST' && eventMatch) {
        reply(200, { message: `Event ${eventMatch[1]} fired.` })
      } else if (req.method === 'POST' && url.pathname === '/api/services/light/turn_on') {
        const entity = (body as { entity_id?: string } | undefined)?.entity_id ?? ''
        const current = entities.get(entity)
        if (!current) { reply(400, { message: 'Entity not found' }); return }
        entities.set(entity, { ...current, state: 'on' })
        reply(200, states().filter(state => state.entity_id === entity))
      } else if (configMatch && req.method === 'GET') {
        const item = storedConfigs[configMatch[1]].get(configMatch[2])
        if (!item) reply(404, { message: 'Resource not found' })
        else reply(200, item)
      } else if (configMatch && req.method === 'POST') {
        storedConfigs[configMatch[1]].set(configMatch[2], body as Record<string, unknown>)
        reply(200, { result: 'ok' })
      } else if (configMatch && req.method === 'DELETE') {
        storedConfigs[configMatch[1]].delete(configMatch[2])
        reply(200, { result: 'ok' })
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
      const header = Buffer.from([129, payload.length < 126 ? payload.length : payload.length < 65536 ? 126 : 127, ...payload.length < 126 ? [] : payload.length < 65536 ? [0, 0] : [0, 0, 0, 0, 0, 0, 0, 0]])
      if (header.length === 4) header.writeUInt16BE(payload.length, 2)
      if (header.length === 10) header.writeBigUInt64BE(BigInt(payload.length), 2)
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
          authenticated = message.type === 'auth' && accepted.some(t => message.access_token === t)
          send({ type: authenticated ? 'auth_ok' : 'auth_invalid', ha_version: config.version })
          continue
        }
        const { id, type, ...fields } = message
        const event: Event = { method: 'WS', path: type, canaryReceived: true, body: fields }
        record(event)
        const own = answer(event)
        if (own === 'drop') { socket.destroy(); return }
        if (own && ('result' in own || 'error' in own)) { send({ id, type: 'result', success: 'result' in own, ...own }); continue }
        if (type === 'get_states') send({ id, type: 'result', success: true, result: states() })
        else if (type === 'get_services') {
          send({ id, type: 'result', success: true, result: { light: { turn_on: { name: 'Turn on', description: 'Turn on a light', fields: {}, target: { entity: [{ domain: ['light'] }] } } } } })
        } else if (type === 'system_log/list') {
          send({ id, type: 'result', success: true, result: [{ message: ['Synthetic warning'], level: 'WARNING', source: ['synthetic.py', 12], timestamp: 1764547200, count: 1 }] })
        } else if (type === 'config/area_registry/list') {
          send({ id, type: 'result', success: true, result: [...areas.values()] })
        } else if (type === 'config/area_registry/create') {
          const areaId = String(fields.name ?? 'area').toLowerCase().replace(/[^a-z0-9]+/g, '_')
          const created = { area_id: areaId, name: fields.name, floor_id: fields.floor_id ?? null, labels: fields.labels ?? [], aliases: fields.aliases ?? [], icon: fields.icon ?? null, picture: fields.picture ?? null }
          areas.set(areaId, created)
          send({ id, type: 'result', success: true, result: created })
        } else if (type === 'input_boolean/list') {
          send({ id, type: 'result', success: true, result: [...booleans.values()] })
        } else if (type === 'input_boolean/create') {
          const helperId = String(fields.name ?? 'flag').toLowerCase().replace(/[^a-z0-9]+/g, '_')
          const created = { id: helperId, ...fields }
          booleans.set(helperId, created)
          send({ id, type: 'result', success: true, result: created })
        } else if (type === 'input_boolean/update') {
          const helperId = String(fields.input_boolean_id ?? '')
          const { input_boolean_id: _, ...rest } = fields
          const updated = { id: helperId, ...rest }
          booleans.set(helperId, updated)
          send({ id, type: 'result', success: true, result: updated })
        } else if (type === 'lovelace/dashboards/list') {
          send({ id, type: 'result', success: true, result: [...dashboards.values()] })
        } else if (type === 'lovelace/dashboards/create') {
          const urlPath = String(fields.url_path ?? '')
          const dashId = urlPath.replaceAll('-', '_')
          const created = { id: dashId, url_path: urlPath, title: fields.title, mode: 'storage', icon: fields.icon ?? null,
            show_in_sidebar: fields.show_in_sidebar ?? true, require_admin: fields.require_admin ?? false }
          dashboards.set(dashId, created)
          send({ id, type: 'result', success: true, result: created })
        } else if (type === 'lovelace/config') {
          const item = dashboardConfigs.get(String(fields.url_path ?? ''))
          if (item) send({ id, type: 'result', success: true, result: item })
          else send({ id, type: 'result', success: false, error: { code: 'config_not_found', message: 'No config found.' } })
        } else if (type === 'synthetic_disconnect') socket.destroy()
        else if (type === 'call_service' && fields.domain === 'light' && (fields.service === 'turn_off' || fields.service === 'turn_on')) {
          const entity = (fields.target as { entity_id?: string } | undefined)?.entity_id ?? ''
          const current = entities.get(entity)
          if (current) entities.set(entity, { ...current, state: fields.service === 'turn_on' ? 'on' : 'off' })
          send({ id, type: 'result', success: Boolean(current), ...(current ? { result: { context: { id: 'synthetic-context' } } }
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
