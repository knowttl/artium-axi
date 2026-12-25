import { readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:https'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import inventory from '../../tools/inventories/ha-axi.json' with { type: 'json' }
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createHaAdapter } from '../../src/server/adapters/ha.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { homeAssistantController, type HomeAssistantAnswer } from '../fake-service/home-assistant.js'
import { earlierRecording, parityHarness, previewField, record, type Access, type Observation, type ParityCase, type Step } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const pkg = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/ha-axi')
// Four separate Artium instances share the cases. Each binds an ephemeral port and maps it to its recorded port for comparison.
const ports = [46374, 46375, 46376, 46377], token = 'CANARY-ha-token', address = (port: number) => `https://localhost:${port}`
const hiddenChunks = hiddenFieldChunks('H', 1500), control = (i: number) => `shown-control-${i}`
type Body = Record<string, any>

/** A token whose base64 and base64url differ, for answers that repeat it encoded. */
const repeated = 'CANARY~~>>??ha-token'
const encoded = (text: string) => Buffer.from(text).toString('base64url')
/** Texts whose secrets 0.1.0-alpha.8 printed in hosted runs, or that hide one value inside another. */
const texts: Record<string, unknown> = {
  jwt: `see eyJVENDORHEAD.${encoded(`${token}VENDORTAIL`)}.VENDORSIGNATURE now`, bearer: `Bearer ${encoded(`${token}x`)}VENDORAFTER now`,
  key: `${token}-----BEGIN PRIVATE KEY-----VENDORKEY-----END PRIVATE KEY----- now`, basic: `Authorization: Basic ${encoded(`user:${token}`)} now`,
  camera: '/api/camera_proxy/camera.door?token=VENDORCAMERA&authSig=VENDORSIG now', stream: 'https://home.invalid/api/hls/x.m3u8?access_token=VENDORSTREAM&sig=VENDORSIG2#x', user: 'rtsp://admin:VENDORPASS@camera.invalid/stream',
  fields: { password_expiry: 'VENDOREXPIRY', has_token: true, token_count: 7731, webhook_id: 'VENDORWEBHOOK', apiKey: 'VENDORAPIKEY', 'wifi-psk': 'VENDORPSK', session: { id: 'VENDORSESSION' }, access_token: ['VENDORACCESS'], entity_picture: '/api/image?token=VENDORPICTURE', kept: 'shown' },
  short: { pin_code: 'S28x1', password: 'k7', note: 'use k7 here' }, plain: token, encoded: encoded(token), escaped: JSON.stringify({ token: `line\n"${token}"`, password: 'VENDOR\\"QUOTED' }),
}
const secretText = `password=VENDORSECRET1 Authorization: Bearer VENDORSECRET2 token ${token}`
/** Bodies of a refused write, as Home Assistant or a gateway in front of it sends them. */
const refusals: Record<string, HomeAssistantAnswer> = { text: { text: `Refused ${secretText}` }, html: { text: `<html><body>Refused ${secretText}</body></html>` }, string: { json: `Refused ${secretText}` },
  cut: { text: JSON.stringify({ message: 'Refused', api_key: 'VENDORSECRET1', note: secretText }).slice(0, -20) }, list: { json: [{ message: 'Refused', api_key: 'VENDORSECRET1' }, secretText] }, object: { json: { message: `Refused ${secretText}`, api_key: 'VENDORSECRET1' } } }

const rowKeys: Record<string, [list: string, id: string, payload: string]> = { area: ['config/area_registry/list', 'area_id', 'area_id'], floor: ['config/floor_registry/list', 'floor_id', 'floor_id'], label: ['config/label_registry/list', 'label_id', 'label_id'],
  entity: ['config/entity_registry/list', 'entity_id', 'entity_id'], device: ['config/device_registry/list', 'id', 'device_id'] }
const helperTypes = ['input_boolean', 'input_number', 'input_text', 'input_select', 'input_datetime', 'input_button', 'counter', 'timer', 'schedule']
const when = '2026-12-01T00:00:00+00:00'
const seed = (): Record<string, Body[]> => ({
  area: [{ area_id: 'kitchen', name: 'Kitchen', floor_id: 'ground', labels: ['kept'], aliases: [], icon: null, picture: null }], floor: [{ floor_id: 'ground', name: 'Ground', level: 0, icon: null, aliases: [] }],
  label: [{ label_id: 'kept', name: 'Kept', icon: null, color: null, description: null }], entity: [{ entity_id: 'light.lamp', name: 'Lamp', original_name: 'Lamp', area_id: 'kitchen', device_id: 'dev1', disabled_by: null, hidden_by: null, labels: ['kept'] }],
  device: [{ id: 'dev1', name: 'Hub', name_by_user: null, area_id: 'kitchen', manufacturer: 'Synthetic', model: 'One', disabled_by: null, labels: [] }],
  ...Object.fromEntries(helperTypes.map(type => [type, [{ id: 'kept', name: `Kept ${type}`, icon: 'mdi:test-tube', ...type === 'input_number' ? { min: 0, max: 10 } : type === 'input_select' ? { options: ['a', 'b'] } : {} }]])),
  dashboards: [{ id: 'kept_dash', url_path: 'kept-dash', title: 'Kept', mode: 'storage', icon: null, show_in_sidebar: true, require_admin: false }],
})

const entryRow = { entry_id: 'entry1', domain: 'synthetic', title: 'Synthetic entry', state: 'loaded', source: 'user', supports_options: true }
const traceRow = { domain: 'automation', item_id: 'existing_auto', run_id: 'run1', state: 'stopped', script_execution: 'finished', last_step: 'action/0', error: null, trigger: 'state', timestamp: { start: when, finish: when } }
/** One synthetic Home Assistant. While `hidden.next` is set, each call answers the next generated chunk in the shape its surface expects. */
function synthetic() {
  const hidden = { next: -1, status: 200 }, on = new Set<string>(), dashboardConfigs: Record<string, unknown> = { 'kept-dash': { views: [{ title: 'Kept', cards: [] }] } }
  const rows = seed()
  const hiddenAnswer = (method: string, path: string): HomeAssistantAnswer => {
    const i = hidden.next++, chunk = hiddenChunks[i]!, answer: Body = { control: control(i), ...chunk.body }, text = `${control(i)} ${JSON.stringify(chunk.body)}`
    if (hidden.status !== 200) return method === 'WS' ? { error: { code: 'refused', message: text } } : { status: hidden.status, json: { message: text, ...answer } }
    if (path.startsWith('/api/states/')) return { json: { entity_id: path.slice(12), state: control(i), attributes: { note: text, ...answer }, last_changed: when } }
    if (path === '/api/template') return { text }
    if (path === 'system_log/list') return { result: [{ name: 'a', message: [text], level: 'ERROR', source: ['a.py', 1], timestamp: 1764547200, exception: text, count: 1, first_occurred: 1 }] }
    return method === 'WS' ? { result: answer } : { json: answer }
  }
  const answer = ({ method, path, body: sent }: { method: string, path: string, body?: unknown }): HomeAssistantAnswer | undefined => {
    const body = (sent ?? {}) as Body
    if (hidden.next >= 0) return hiddenAnswer(method, path)
    const refused = /refuse_(\d+)_(\w+)/.exec(path)
    if (refused && method !== 'GET') return { status: Number(refused[1]), ...refusals[refused[2]!] as object }
    if (refused && path.startsWith('/api/states/')) return { json: { entity_id: path.slice(12), state: 'off', attributes: {}, last_changed: when } }
    if (path === '/api/config/core/check_config') return { json: { result: 'valid', errors: null, warnings: null } }
    if (path.startsWith('/api/history/')) return { json: [[{ entity_id: 'light.synthetic', state: 'off', last_changed: when }]] }
    if (path === '/api/error_log') return { text: `2026-12-01 ERROR Synthetic log line ${secretText}` }
    if (path === '/api/config/config_entries/entry') return { json: [entryRow] }
    const called = path === 'call_service' ? String(body.service) : path, repeat = /repeat_(base64(?:url)?)$/.exec(called)
    if (repeat) {
      const echo = { message: `before ${Buffer.from(repeated).toString(repeat[1] as BufferEncoding)} after`, kept: 'shown' }
      if (called.includes('denied')) return method === 'WS' ? { error: { code: 'unauthorized', message: echo.message } } : { status: 403, json: echo }
      return method === 'WS' ? { result: path === 'call_service' ? { context: { id: 'synthetic-context' }, response: echo } : echo } : { json: echo }
    }
    const echoed = !called.includes('echo') ? undefined : path === 'call_service' ? body.service_data : body
    if (echoed) {
      const echo = { note: `echo ${Object.values(echoed).join(' and ')}`, ...echoed }
      if (called.includes('denied')) return method === 'WS' ? { error: { code: 'service_validation_error', message: echo.note } } : { status: 400, json: { message: echo.note } }
      return method === 'WS' ? { result: path === 'call_service' ? { context: { id: 'synthetic-context' }, response: echo } : echo } : { json: echo }
    }
    if (path === '/api/template' && body.variables) return { text: `rendered ${Object.values(body.variables).join(' and ')}` }
    if (path.startsWith('/api/calendars/')) return { json: texts[path.slice(15)] }
    if (path.startsWith('/api/synthetic/')) return { json: { ok: true, message: 'Synthetic answer' } }
    const many = /^\/api\/states\/(light\.many_\d+)$/.exec(path)
    if (many) return { json: { entity_id: many[1], state: on.has(many[1]!) ? 'on' : 'off', attributes: {}, last_changed: when } }
    if (method !== 'WS') return undefined
    if (path === 'call_service') {
      const code = /^refuse_(\w+)$/.exec(String(body.service))?.[1]
      if (code) return code === 'drop' ? 'drop' : { error: { code, message: `Refused ${secretText}` } }
      for (const id of [body.target?.entity_id ?? []].flat()) on.add(id)
      return [body.target?.entity_id ?? []].flat().some((id: string) => id.startsWith('light.many_')) || body.domain !== 'light' ? { result: { context: { id: 'synthetic-context' }, response: body.return_response ? { password: 'VENDORRESPONSE', kept: 'shown' } : null } } : undefined
    }
    if (path === 'synthetic/refused') return { error: { code: 'unauthorized', message: `Unauthorized ${secretText}` } }
    if (path === 'synthetic/write' || path.startsWith('config_entries/') && path !== 'config_entries/get') return { result: { ok: true, message: 'Synthetic answer' } }
    if (path === 'repairs/list_issues') return { result: { issues: [{ domain: 'synthetic', issue_id: 'one', severity: 'warning', is_fixable: true, ignored: false }] } }
    if (path === 'system_log/list') return { result: [{ name: 'a', message: [`Synthetic log ${secretText}`], level: 'ERROR', source: ['a.py', 1], timestamp: 1764547200, exception: '', count: 1, first_occurred: 1 }] }
    if (path === 'config_entries/get') return { result: [entryRow] }
    if (path === 'trace/list') return { result: [traceRow] }
    if (path === 'trace/get') return { result: { ...traceRow, config: {}, trace: { 'action/0': [{ path: 'action/0', timestamp: when, result: { password: 'VENDORTRACE', kept: 'shown' } }] } } }
    if (path === 'lovelace/resources') return { result: [{ id: 'one', type: 'module', url: '/local/card.js?token=VENDORCARD' }] }
    if (path === 'lovelace/dashboards/list') return { result: rows.dashboards }
    if (path === 'lovelace/dashboards/create') { const row = { ...seed().dashboards![0], ...body, id: String(body.url_path).replaceAll('-', '_') }; rows.dashboards!.push(row); return { result: row } }
    if (path === 'lovelace/dashboards/update') { const row = rows.dashboards!.find(r => r.id === body.dashboard_id)!; const { dashboard_id: _, ...fields } = body; Object.assign(row, fields); return { result: row } }
    if (path === 'lovelace/dashboards/delete') { rows.dashboards = rows.dashboards!.filter(r => r.id !== body.dashboard_id); return { result: null } }
    if (path === 'lovelace/config') { const saved = dashboardConfigs[String(body.url_path)]; return saved ? { result: saved } : { error: { code: 'config_not_found', message: 'No config found.' } } }
    if (path === 'lovelace/config/save') { dashboardConfigs[String(body.url_path)] = body.config; return { result: null } }
    const registry = /^config\/(\w+)_registry\/(\w+)$/.exec(path), helper = /^(\w+)\/(list|create|update|delete)$/.exec(path), kind = registry?.[1] ?? helper?.[1] ?? '', verb = registry?.[2] ?? helper?.[2]
    if (!rows[kind]) return undefined
    const [idKey, payloadKey] = registry ? rowKeys[kind]!.slice(1) as [string, string] : ['id', `${kind}_id`], { [payloadKey]: id, clear: _clear, ...fields } = body
    if (verb === 'list') return { result: rows[kind] }
    if (verb === 'create') { const row = { [idKey]: String(fields.name).toLowerCase(), ...fields }; rows[kind].push(row); return { result: row } }
    if (verb === 'delete') { rows[kind] = rows[kind].filter(r => r[idKey] !== id); return { result: 'success' } }
    const row = rows[kind].find(r => r[idKey] === id)!
    if (registry) Object.assign(row, fields); else rows[kind][rows[kind].indexOf(row)] = { id, ...fields }
    return { result: kind === 'entity' ? { entity_entry: row } : row }
  }
  return { hidden, answer }
}

const grants = inventory.writeOperations, all = { writes: { allowWrites: true, operations: grants } }, only = (...operations: string[]) => ({ writes: { allowWrites: true, operations } })
const file = (value: unknown) => ({ files: { 'in.json': typeof value === 'string' ? value : JSON.stringify(value) } })
const withFile = (args: string[], value: unknown, flag = '--payload-file'): Step => ({ args: [...args, flag, 'in.json'], ...file(value) })
const run = (...args: string[]): Step => ({ args })
const execute = (s: Step): Step => ({ ...s, args: stdout => [...s.args as string[], '--execute', '--confirm', previewField(stdout, 'confirm')] })
const both = (s: Step) => [s, execute(s)]
const targets = (count: number) => Array.from({ length: count }, (_, i) => `light.many_${i}`)
const callMany = (count: number) => withFile(['actions', 'call', 'light.turn_on'], { target: { entity_id: targets(count) } })

/** Every dedicated write once, in an order where each one finds what it changes. */
const writeSteps: Record<string, Step> = {
  'states set': withFile(['states', 'set', 'light.synthetic', 'on'], { friendly_name: 'Lamp', password: 'VENDORSENT' }), 'actions call': withFile(['actions', 'call', 'light.turn_on'], { target: { entity_id: 'light.synthetic' } }),
  'events fire': withFile(['events', 'fire', 'synthetic_event'], { note: 'one', token: 'VENDORSENT2' }),
  'automations create': withFile(['automations', 'create', 'fresh'], { alias: 'Fresh', triggers: [], actions: [] }), 'automations update': withFile(['automations', 'update', 'existing_auto'], { alias: 'Changed', triggers: [], conditions: [], actions: [] }), 'automations delete': run('automations', 'delete', 'existing_auto'),
  'scripts create': withFile(['scripts', 'create', 'fresh'], { alias: 'Fresh', sequence: [] }), 'scripts update': withFile(['scripts', 'update', 'existing_script'], { alias: 'Changed', sequence: [] }), 'scripts delete': run('scripts', 'delete', 'existing_script'),
  'scenes create': withFile(['scenes', 'create', 'fresh'], { name: 'Fresh', entities: {} }), 'scenes update': withFile(['scenes', 'update', 'existing_scene'], { name: 'Changed', entities: {} }), 'scenes delete': run('scenes', 'delete', 'existing_scene'),
  'registries entities update': withFile(['registries', 'entities', 'update', 'light.lamp'], { name: 'Changed' }), 'registries devices update': withFile(['registries', 'devices', 'update', 'dev1'], { name_by_user: 'Changed' }),
  ...Object.fromEntries([['areas', 'kitchen'], ['floors', 'ground'], ['labels', 'kept']].flatMap(([kind, id]) => [[`registries ${kind} create`, withFile(['registries', kind!, 'create'], { name: 'Fresh' })],
    [`registries ${kind} update`, withFile(['registries', kind!, 'update', id!], { name: 'Changed' })], [`registries ${kind} delete`, run('registries', kind!, 'delete', id!)]])),
  'helpers create': withFile(['helpers', 'create', 'input_boolean'], { name: 'Fresh' }), 'helpers update': withFile(['helpers', 'update', 'input_boolean', 'kept', '--clear-icon'], { name: 'Changed' }), 'helpers delete': run('helpers', 'delete', 'input_boolean', 'kept'),
  'dashboards create': withFile(['dashboards', 'create'], { url_path: 'fresh-dash', title: 'Fresh' }), 'dashboards update': withFile(['dashboards', 'update', '--url-path', 'kept-dash'], { title: 'Changed' }),
  'dashboards save': withFile(['dashboards', 'save', '--url-path', 'kept-dash'], { views: [{ title: 'Changed' }] }), 'dashboards delete': run('dashboards', 'delete', '--url-path', 'kept-dash'),
}
const everyWrite = Object.values(writeSteps)
const reads = [[], ['doctor'], ['status'], ['config', 'check'], ['auth', 'status'], ['profile', 'list'], ['logs', 'list'], ['logs', 'list', '--level', 'critical'], ['repairs', 'list'], ['integrations', 'list'], ['template', 'render', '{{ 1 }}'],
  ['history', 'get', 'light.synthetic', '--since', '1h'], ['logbook', 'list', '--since', '1h'], ['logbook', 'list', '--entity', 'light.synthetic', '--since', '1h'], ['states', 'list'], ['states', 'list', '--domain', 'light'], ['states', 'get', 'light.synthetic'], ['states', 'get', 'light.missing'],
  ['actions', 'list'], ['actions', 'list', '--domain', 'light'], ['automations', 'list'], ['automations', 'get', 'existing_auto'], ['automations', 'traces', 'existing_auto'], ['automations', 'trace-get', 'existing_auto', 'run1'], ['scripts', 'list'], ['scripts', 'get', 'existing_script'],
  ['scenes', 'list'], ['scenes', 'get', 'existing_scene'], ...['entities', 'devices', 'areas', 'floors', 'labels'].map(kind => ['registries', kind, 'list']), ['helpers', 'list'], ['helpers', 'list', '--type', 'counter'], ['dashboards', 'list'], ['dashboards', 'get', '--url-path', 'kept-dash'], ['dashboards', 'get'], ['dashboards', 'resources']].map(args => run(...args))

const rest = (method: string, path: string, body?: unknown): Step => body === undefined ? run('api', method, path) : withFile(['api', method, path], body, '--body-file')
const ws = (type: string, body?: unknown): Step => body === undefined ? run('ws', type) : withFile(['ws', type], body)
const rawReads = [rest('GET', 'config'), rest('GET', '/api/states/light.synthetic'), rest('get', 'states'), rest('GET', '/api/error_log'), rest('GET', 'config/config_entries/entry'), rest('GET', 'synthetic/read'), rest('POST', 'template', { template: '{{ 1 }}' }), rest('POST', 'config/core/check_config'),
  rest('GET', 'config', { a: 1 }), run('api', 'GET', 'logbook/x', '--query', 'end_time=1'), run('api', 'GET', 'states', '--max-bytes', '40'), run('api', 'GET', 'config', '--header', 'X-Synthetic:1'), run('api', 'GET', 'config', '--timeout', '5000'),
  ...inventory.webSocketReads.map(type => ws(type)), ws('config_entries/get', { type_filter: ['hub'] })]
const rawWrites = [rest('POST', 'services/light/turn_on', { entity_id: 'light.synthetic' }), rest('POST', 'events/synthetic_event'), rest('DELETE', 'config/automation/config/existing_auto'), rest('PUT', 'synthetic/put', { a: 1 }), rest('PATCH', 'synthetic/patch', '{"a":1,"a":2}'),
  rest('POST', 'services/homeassistant/restart'), rest('POST', 'events/homeassistant_stop'), rest('POST', 'template/x'), ws('call_service', { domain: 'homeassistant', service: 'restart' }), ws('call_service', { domain: 'light', service: 'turn_on', target: { entity_id: 'light.synthetic' } }),
  ws('synthetic/write', { a: 1 }), ws('Get_States'), ws('config_entries/get_single', { entry_id: 'entry1' }), ws('config_entries/subentries/list', { entry_id: 'entry1' }), ws('config_entries/disable', { entry_id: 'entry1', disabled_by: 'user' }), ws('config/area_registry/create', { name: 'Fresh' }), rest('POST', 'synthetic/id'), ws('synthetic/id', { id: 7 }), ...['config_entries /flow/progress', 'config_entries\\flow\\progress', 'config_entries/flow /progress', ' config_entries/flow'].map(type => ws(type))]
/** Raw commands with whitespace or a backslash inside the name of a refused family. */
const spacedFamilies = ['supervisor /api', 'hassio\\update/addon', 'backup /info', 'backup\\config/info', 'hacs /repositories/list', 'config/auth /list', 'config\\auth_provider/x', 'auth /sign_path']
/** Routes and commands alpha.7 refuses for every method, in the spellings that reach the same handler. */
const refusedFamilies = [...['hassio/core/logs', '/api/hassio/host/logs', '/api//hassio/host/logs', '/api/%68assio/host/logs', '/API/hassio/host/logs', '/api/hassio_ingress/x/y', 'hassio/backups/0123abcd/info', 'hassio/addons/probe/changelog', 'backup/info', 'hacs', 'config/config_entries/flow_handlers',
  'config/config_entries/flow/x', 'config/config_entries/options/flow/x', '/api/x/../hassio/info', 'https://home.invalid/api/config', '//evil.invalid/api/config', '/other'].flatMap(path => [rest('GET', path), rest('POST', path)]), rest('POST', 'config/config_entries/flow', { handler: 'x' }), rest('DELETE', 'config/config_entries/subentries/flow/x'),
  rest('POST', 'services/hassio/host_reboot'), rest('POST', 'services/Hassio/addon_stop'), rest('POST', 'hassio/backups/new/upload'), ...['supervisor/api', 'supervisor/event', 'hassio/update/addon', 'backup/info', 'Backup/Info', 'backup/generate', 'backup/config/info', 'backup/config/update', 'hacs/repositories/list', 'config_entries/flow',
    'config_entries/flow/progress', 'config/auth/list', 'config/auth/create', 'config/auth_provider/homeassistant/create', 'auth/sign_path', 'auth/long_lived_access_token'].map(type => ws(type, {})), ws('call_service', { domain: 'hassio', service: 'host_reboot' }), ws('call_service', '{"domain":"light","domain":"HASSIO","service":"x"}'), ws('CALL_SERVICE', { domain: 'hassio', service: 'x' })]
/** Payloads whose field names look secret, for answers that repeat the values under harmless names. */
const named = { password: 'kitchen-lamp-9', access_token_name: 'light.kitchen' }, shortNamed = { password: 'lamp-9' }
const echoes = [rest('POST', 'synthetic/echo', named), ws('synthetic/echo', named), rest('POST', 'template', { template: '{{ x }}', variables: named }), ...both(withFile(['actions', 'call', 'synthetic.echo', '--return-response'], { data: named })), rest('POST', 'synthetic/denied_echo', named),
  ...both(withFile(['states', 'set', 'light.synthetic', 'on'], { friendly_name: 'light.synthetic', token_name: 'light.synthetic' })), rest('POST', 'synthetic/echo', shortNamed), rest('POST', 'synthetic/denied_echo', shortNamed),
  ...[named, shortNamed].flatMap(body => both(withFile(['actions', 'call', 'synthetic.denied_echo'], { data: body })))]
const statuses = [400, 401, 403, 404, 409, 500, 503], kinds = Object.keys(refusals)
const bodies = statuses.flatMap(status => (status === 403 || status === 500 ? kinds : ['object']).map(kind => `refuse_${status}_${kind}`))
const refusedWrites = [...bodies.flatMap(name => both(run('states', 'set', `light.${name}`, 'on'))), ...['unauthorized', 'not_found', 'home_assistant_error', 'service_validation_error', 'unknown_error', 'drop'].flatMap(code => both(run('actions', 'call', `synthetic.refuse_${code}`))), ...both(run('events', 'fire', 'synthetic_disconnect'))]
const refusedRaw = [...bodies.map(name => rest('POST', `synthetic/${name}`)), ws('synthetic/refused'), ...['unauthorized', 'home_assistant_error', 'drop'].map(code => ws('call_service', { domain: 'synthetic', service: `refuse_${code}` })), ws('synthetic_disconnect'), rest('POST', 'events/synthetic_disconnect')]
const raw = (rawApi: Access['rawApi'], more: Partial<Access> = {}): Access => ({ settings: {}, rawApi, rawRoutes: { get: [], write: [] }, ...more })
const sample = [...both(writeSteps['states set']!), rest('GET', 'config'), rest('POST', 'events/synthetic_event'), ws('get_config'), ws('synthetic/write')], stored = (name: string, extra: Record<string, unknown>, access: Partial<Access> = {}): ParityCase => ({ name: `stored credential with ${name}`, access: { ...raw('read-writes'), settings: {}, credential: extra, ...access }, steps: [run('auth', 'status'), ...both(writeSteps['states set']!), rest('POST', 'events/synthetic_event'), ws('get_config')] })

const cases: ParityCase[] = [
  { name: 'reads', access: { settings: {} }, steps: reads },
  { name: 'dedicated writes', access: { settings: all }, steps: everyWrite.flatMap(both) },
  { name: 'writes without a setting', access: { settings: {} }, steps: everyWrite },
  { name: 'writes switched off with a full list', access: { settings: { writes: { allowWrites: false, operations: grants } } }, steps: everyWrite },
  { name: 'writes switched on with an empty list', access: { settings: only() }, steps: everyWrite },
  ...grants.map((grant): ParityCase => ({ name: `only ${grant}`, access: { settings: only(grant) }, steps: everyWrite.filter(s => { const c = inventory.commands.find(c => (s.args as string[]).join(' ').startsWith(c.command + ' ') && 'grantId' in c); return c && 'grantId' in c && c.grantId === grant }).slice(0, 1).flatMap(both).concat(writeSteps[grant === 'states.set' ? 'events fire' : 'states set']!) })),
  { name: 'writes with a role that has none', access: { settings: all, roleWrites: false }, steps: sample },
  { name: 'writes with a read-only credential', access: { ...raw('read-writes'), settings: all, readOnlyCredential: true }, steps: sample },
  { name: 'confirmation of other bytes', access: { settings: all }, steps: [withFile(['events', 'fire', 'synthetic_event'], '{"a":1,"b":2}'), { ...withFile([], '{"b":2,"a":1}'), args: stdout => ['events', 'fire', 'synthetic_event', '--payload-file', 'in.json', '--execute', '--confirm', previewField(stdout, 'confirm')] },
    run('events', 'fire', 'synthetic_event', '--execute'), run('events', 'fire', 'synthetic_event', '--execute', '--confirm', 'wrong')] },
  { name: 'refused actions and events', access: { settings: all }, steps: ['hassio.host_reboot', 'Hassio.addon_stop', 'homeassistant.restart', 'HOMEASSISTANT.STOP', 'homeassistant.reload_all', 'bad name'].flatMap(name => both(run('actions', 'call', name)))
    .concat(['*', 'call_service', 'state_changed', 'homeassistant_stop', 'device_registry_updated', 'service_registered', 'custom'].flatMap(name => both(run('events', 'fire', name)))) },
  { name: 'targets of one action', access: { ...raw('read-writes'), settings: all }, steps: [...[1, 2, 20, 21, 300].flatMap(count => both(callMany(count))), ...[1, 20, 21, 300].map(count => ws('call_service', { domain: 'light', service: 'turn_on', target: { entity_id: targets(count) } })),
    ...both(withFile(['actions', 'call', 'light.turn_on'], { target: { area_id: ['kitchen', 'attic'], exclude: { entity_id: 'light.lamp' } } })), ...both(withFile(['actions', 'call', 'synthetic.answer', '--return-response'], { data: { password: 'VENDORSENT' } })), withFile(['actions', 'call', 'light.turn_on'], { targets: [1] })] },
  { name: 'refused dedicated writes', access: { settings: all }, steps: refusedWrites },
  { name: 'raw calls switched off', access: raw('off'), steps: [rest('GET', 'config'), rest('POST', 'events/synthetic_event'), ws('get_config'), ws('synthetic/write')] },
  { name: 'raw reads', access: raw('read'), steps: [...rawReads, ...rawWrites] },
  { name: 'raw writes', access: raw('read-writes'), steps: rawWrites },
  { name: 'raw calls for a role without them', access: raw('read-writes', { roleRawApi: false }), steps: sample },
  { name: 'raw calls with routes', access: raw('read-writes', { rawRoutes: { get: ['api/states/**'], write: ['POST api/events/*'] } }), steps: [rest('GET', 'states/light.synthetic'), rest('GET', 'config'), rest('POST', 'events/synthetic_event'), rest('POST', 'services/light/turn_on'), ws('get_config'), ws('synthetic/write')] },
  { name: 'refused families', access: { ...raw('read-writes'), settings: all }, steps: refusedFamilies },
  { name: 'refused raw writes', access: raw('read-writes'), steps: refusedRaw },
  { name: 'texts with secrets', access: raw('read'), steps: Object.keys(texts).map(name => rest('GET', `calendars/${name}`)) },
  { name: 'answers that repeat the token encoded', access: { ...raw('read-writes'), settings: all, credential: { token: repeated } }, steps: ['base64', 'base64url'].flatMap(form => [rest('GET', `calendars/repeat_${form}`), rest('POST', `synthetic/repeat_${form}`), ws(`synthetic/repeat_${form}`), ...both(run('actions', 'call', `synthetic.repeat_${form}`, '--return-response'))]).concat(rest('POST', 'synthetic/denied_repeat_base64'), both(run('actions', 'call', 'synthetic.denied_repeat_base64'))) },
  { name: 'blocked flags and commands', access: { ...raw('read-writes'), settings: all }, steps: [['status', '--config', '/tmp/x.json'], ['status', '--profile', 'other'], ['profile', 'set', 'x'], ['profile', 'remove', 'artium'], ['writes', 'pending'], ['writes', 'status', 'x'], ['config', 'path'], ['integrations', 'list', '--domain', 'x'], ['integrations', 'get', 'entry1'],
    ['integrations', 'handlers'], ['integrations', 'flows', 'list'], ['integrations', 'subentries', 'list', 'entry1'], ['integrations', 'reload', 'entry1'], ['integrations', 'disable', 'entry1'], ['integrations', 'enable', 'entry1'], ['integrations', 'remove', 'entry1'], ['integrations', 'subentries', 'delete', 'entry1', 's1'],
    ['integrations', 'flows', 'start', 'synthetic'], ['integrations', 'options', 'start', 'entry1'], ['integrations', 'subentries', 'start', 'entry1', 'x'], ['integrations', 'flows', 'resume', 'f1'], ['integrations', 'flows', 'step', 'f1'], ['integrations', 'flows', 'step', 'f1', '--secret-env', 'x=HA_AXI_TOKEN'], ['integrations', 'flows', 'abort', 'f1'],
    ['integrations', 'flows', 'ignore', 'f1', '--title', 'x'], ['states', 'set', 'light.synthetic', 'on', '--stdin'], ['api', 'POST', 'events/x', '--request-id', 'r1'], ['ws', 'synthetic/write', '--request-id', 'r1'], ['unknown']].map(args => run(...args)) },
  stored('no write setting', {}), stored('its own write setting', { writes: { allowWrites: true, operations: ['states.set'] } }), stored('its own closed write setting', { writes: { allowWrites: false, operations: [] } }), stored('a repeated grant', { writes: { allowWrites: true, operations: ['states.set', 'states.set'] } }),
  stored('half a write setting', { writes: { allowWrites: true } }), stored('a list alone', { writes: { operations: ['states.set'] } }), stored('an empty write setting', { writes: {} }), stored('an unknown grant', { writes: { allowWrites: true, operations: ['unknown.grant'] } }), stored('a new grant', { writes: { allowWrites: true, operations: ['integrations.manage'] } }),
  stored('showSecrets', { showSecrets: true }), stored('showSecrets false', { showSecrets: false }), stored('an unknown field', { extra: 1 }), stored('plain HTTP', { origin: 'http://localhost:46374' }), stored('plain HTTP allowed', { allowInsecureHttp: true }), stored('a slash after the origin', { origin: 'https://localhost:46374/' }), stored('an origin in capitals', { origin: 'https://LOCALHOST:46374' }),
  stored('a user in the origin', { origin: 'https://a:b@localhost:46374' }), stored('a space in the token', { token: `${token} ` }), stored('a line break in the token', { token: `${token}\n` }), stored('an odd token', { token: 'a"\\{}&=%41' }), stored('a one character token', { token: 'r' }), stored('an empty token', { token: '' }), stored('a token reference', { token: { env: 'HOME' } }),
  ...Object.entries({ 'half a write setting': { allowWrites: true }, 'a list alone': { operations: ['states.set'] }, 'an unknown grant': { allowWrites: true, operations: ['unknown.grant'] }, 'a new grant': { allowWrites: true, operations: ['integrations.manage'] }, 'a repeated grant': { allowWrites: true, operations: ['states.set', 'states.set'] } })
    .map(([name, writes]): ParityCase => ({ name: `tool settings with ${name}`, access: { ...raw('read-writes'), settings: { writes } }, steps: [run('status'), ...both(writeSteps['states set']!), rest('POST', 'events/synthetic_event')] })),
  { name: 'help of every command', access: { ...raw('read-writes'), settings: all }, steps: [run('help'), run('--help'), run('-h'), run('--version'), ...inventory.commands.map(c => run(...c.command.split(' '), '--help'))] },
  { name: 'raw commands with a space or a backslash in a refused family', access: raw('read-writes'), steps: spacedFamilies.map(type => ws(type)) },
  { name: 'answers that repeat a value sent under a secret name', access: { ...raw('read-writes'), settings: all }, steps: echoes },
]

/** Reads the tool sends at once, so their order is chance: states around an action, and the four reads of the summary. */
const together = /^(?:\/api\/config|\/api\/states(?:\/.*)?|repairs\/list_issues|system_log\/list)$/
/** Takes the clock out of an observation: the time in a confirmation, the order of reads sent at once, and how often the tool reads states while it waits for the effect of an action. */
const timeless = (observations: Observation[]): Observation[] => observations.map(o => {
  const requests: typeof o.requests = [], isTogether = (r?: { path: string }) => r !== undefined && together.test(r.path), afterAction = () => requests.some(r => r.path === 'call_service')
  for (const r of o.requests) {
    let at = requests.length
    while (isTogether(r) && isTogether(requests[at - 1]) && requests[at - 1]!.path > r.path) at--
    if (!(isTogether(r) && afterAction() && requests[at - 1]?.path === r.path)) requests.splice(at, 0, r)
  }
  return { ...o, requests, ...o.outcome === 'ran' ? { stdout: o.stdout.replace(/\b\d{10}\.<hex>/g, '<time>.<hex>') } : {} }
})

type Ran = Extract<Observation, { outcome: 'ran' }>
/** In every case Artium now writes the closed write setting for a credential without one. The earlier version closed writes by itself when the setting was missing, the new line opens them. */
const withClosedWrites = (recorded: Observation[]): Observation[] => recorded.map(o => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(({ environment, files }) => ({ environment, files: Object.fromEntries(Object.entries(files).map(([name, content]) => {
  const config = content as { profiles?: { artium: Body } }
  return [name, config.profiles ? { ...config, profiles: { artium: { ...config.profiles.artium, writes: config.profiles.artium.writes ?? { allowWrites: false, operations: [] } } } } : content]
})) })) })
/** The printed text of one step. A text that is not in the recording throws, so an entry here cannot go stale unnoticed. */
const printed = (step: number, before: string, after: string) => (recorded: Observation[]): Observation[] => recorded.map((o, i) => {
  if (i !== step) return o
  if (o.outcome !== 'ran' || !o.stdout.includes(before)) throw new Error(`Step ${step} did not print ${before}`)
  return { ...o, stdout: o.stdout.replace(before, () => after) }
})
const inTurn = (...changes: ((recorded: Observation[]) => Observation[])[]) => (recorded: Observation[]) => changes.reduce((seen, change) => change(seen), recorded)
const text = (name: string) => Object.keys(texts).indexOf(name), integrationsList = '  integrations list,read,"List integration config entries with domain, title and load state"\n'
/** Every other place where the output differs from the recorded output. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // A call without a command prints the help and sends nothing (#793). The recorded main sent four reads and failed.
  reads: ([, doctor, ...others]) => {
    const [help] = expectedDifferences['help of every command']!(earlierRecording('ha-axi')!.recording.cases['help of every command']!)
    return [{ ...doctor as Ran, stdout: (help as Ran).stdout, requests: [] }, doctor!, ...others]
  },
  'help of every command': inTurn(
    // The tool moved this command behind the helpers in its own list. Artium still offers the same 64 commands.
    printed(0, integrationsList, ''), printed(0, '  api,passthrough,', `${integrationsList}  api,passthrough,`),
    // The version itself.
    printed(3, '0.1.0-alpha.7', inventory.version),
  ),
  'texts with secrets': inTurn(
    // The access token inside other base64 text is hidden, the text around it stays.
    printed(text('basic'), encoded(`user:${token}`), 'dXNlcjp[REDACTED]4'),
    // Signatures of camera and media links are hidden too.
    printed(text('camera'), 'authSig=VENDORSIG', 'authSig=[REDACTED]'),
    // Passwords inside URLs are hidden too.
    printed(text('user'), 'VENDORPASS', '[REDACTED]'),
    // The tool printed the access token in base64, so Artium held the whole answer back. The tool now hides the token, so the rest of the answer arrives.
    recorded => recorded.map((o, i): Observation => i !== text('encoded') ? o : { ...recorded[text('plain')] as Ran, requests: o.requests, stdout: 'request: GET /api/calendars/encoded\nstatus: 200\nbody: "[REDACTED]"\n' }),
  ),
  // The same for an answer that repeats the token in base64 or base64url: alpha.7 printed it, so Artium ended a read with SECRET_IN_OUTPUT and a sent write with UNKNOWN_OUTCOME.
  // Now the answer, or the refusal of a denied write, arrives with the token hidden. The last four bits and the padding stay.
  'answers that repeat the token encoded': recorded => recorded.map((o, i): Observation => {
    if (o.outcome === 'ran') return o
    const form = i < 5 || i > 9 ? 'base64' : 'base64url', { handed: [preview], stderr } = recorded[3] as Ran
    const answer = (indent: string) => `${indent}message: "before [REDACTED]4${form === 'base64' ? '=' : ''} after"\n${indent}kept: shown\n`
    const [environment, stdout, exitCode = 0] = [
      [{ HA_AXI_READ_ONLY: 'true' }, `request: GET /api/calendars/repeat_${form}\nstatus: 200\nbody:\n${answer('  ')}`],
      [{ HA_AXI_READ_ONLY: 'false' }, `request: POST /api/synthetic/repeat_${form}\nstatus: 200\nentryId: <uuid>\nbody:\n${answer('  ')}`],
      [{ HA_AXI_READ_ONLY: 'false' }, `command: synthetic/repeat_${form}\nsuccess: true\nentryId: <uuid>\nresult:\n${answer('  ')}`],
      [],
      [{ HA_AXI_READ_ONLY: 'false', HA_AXI_WRITE_LOG: '<dir>/writes.log' }, `outcome: executed_unverified\nentryId: <uuid>\ngrantId: actions.call\ntarget: synthetic.repeat_${form}\ndetails:\n  response:\n${answer('    ')}  readback: no entity target\n`
        + `help[2]: Home Assistant acknowledged the write; check synthetic.repeat_${form} to confirm its effect,Run \`artium-axi ha-axi writes status <uuid>\` to see the journal entry\n`],
      ...i < 10 ? [] : [
        [{ HA_AXI_READ_ONLY: 'false' }, `request: POST /api/synthetic/denied_repeat_base64\nstatus: 403\nentryId: <uuid>\nbody:\n${answer('  ')}`],
        [],
        [{ HA_AXI_READ_ONLY: 'false', HA_AXI_WRITE_LOG: '<dir>/writes.log' }, 'error:\n  code: FORBIDDEN\n  message: "WebSocket command call_service failed (unauthorized): before [REDACTED]4= after"\n'
          + 'help[2]: Use a token from a Home Assistant administrator account,Run `artium-axi ha-axi writes status <uuid>` to see the journal entry\n', 3],
      ],
    ][i < 10 ? i % 5 : i - 5] as [Record<string, string>, string, number?]
    return { outcome: 'ran', exitCode, stdout, stderr, requests: o.requests, handed: [{ ...preview!, environment: { ...preview!.environment, ...environment } }] }
  }),
  // alpha.7 sent these spellings and Home Assistant has no such command. The tool now refuses them itself. The same spellings of a config flow command are still sent, see the raw writes.
  'raw commands with a space or a backslash in a refused family': recorded => recorded.map((o, i): Observation => {
    const type = spacedFamilies[i]!, family = /^(?:hassio|hacs|backup(?!.config))/.exec(type)?.[0]
    const message = family ? `Command ${JSON.stringify(type)} is in the checked ${family} family but has capitals, whitespace or a backslash, so it is refused`
      : `Command ${type} can create or return a credential (user and auth management, the backup encryption password, or any Supervisor endpoint) and is refused for reads and writes`
    if (o.outcome !== 'ran' || o.requests[0]?.path !== type) throw new Error(`${type} was not sent before`)
    return { ...o, exitCode: 2, stdout: `error:\n  code: INVALID_ARGUMENT\n  message: ${JSON.stringify(message)}\n`, requests: [] }
  }),
  // A value sent under a field name with "passw", "secret" or "token" is hidden wherever the output repeats it. Below 8 characters only error messages hide it.
  'answers that repeat a value sent under a secret name': inTurn(
    ...[0, 1, 4, 5].map(step => printed(step, 'echo kitchen-lamp-9 and light.kitchen', '"echo [REDACTED] and [REDACTED]"')),
    printed(2, 'rendered kitchen-lamp-9 and light.kitchen', '"rendered [REDACTED] and [REDACTED]"'),
    printed(6, 'target: light.synthetic', 'target: "[REDACTED]"'), printed(6, 'friendly_name: light.synthetic', 'friendly_name: "[REDACTED]"'), printed(7, 'target: light.synthetic', 'target: "[REDACTED]"'),
    printed(11, 'echo kitchen-lamp-9 and light.kitchen', 'echo [REDACTED] and [REDACTED]'), printed(13, 'echo lamp-9', 'echo [REDACTED]'),
  ),
}

type Instance = { harness: Awaited<ReturnType<typeof parityHarness>>, fresh: () => ReturnType<typeof synthetic> }
let instances: Instance[] = []
beforeAll(async () => {
  instances = await Promise.all(ports.map(async recordedPort => {
    let fresh!: Instance['fresh']
    const harness = await parityHarness({ tool: 'ha-axi', adapter: (source, writeLog) => createHaAdapter(source, writeLog), bin: 'dist/cli.js', transport: 'test/fake-service/ha-parity-transport.mjs', credential: origin => ({ origin, token }), recordedPort, listen: (certificate, recorded, origin) => {
      const seen = ({ method, path, body, query }: { method: string, path: string, body?: unknown, query?: [string, string][] }) =>
        recorded({ method, path: (path + (query ? `?${new URLSearchParams(query)}` : '')).replace(/\d{4}-\d\d-\d\dT\d\d(?::|%3A)\d\d(?::|%3A)[\d.]+Z/g, '<time>'), body: body === undefined ? '' : JSON.stringify(body) })
      let controller: ReturnType<typeof homeAssistantController>
      fresh = () => { const vendor = synthetic(); controller = homeAssistantController(seen, vendor.answer, [token, repeated]); return vendor }
      fresh()
      const server = createServer(certificate, (req, res) => { if (!controller(req, res, new URL(req.url ?? '', origin()))) { recorded({ method: req.method ?? '', path: `${req.url} without the token`, body: '' }); res.writeHead(401).end('401: Unauthorized') } })
      server.on('upgrade', (req, socket, head) => { controller.upgrade(req, socket, head) })
      return server
    } })
    return { harness, fresh }
  }))
}, 60_000)
afterAll(() => Promise.all(instances.map(({ harness }) => harness.close())))

/** Gives item n to instance n modulo four, so each case always meets the same recorded address. */
const share = async <T>(items: readonly T[], observe: (instance: Instance, item: T) => Promise<Record<string, Observation[]>>, solo?: (item: T) => boolean) => {
  const indexed = items.map((item, i) => ({ item, i }))
  const parallel = solo ? indexed.filter(({ item }) => !solo(item)) : indexed
  const serial = solo ? indexed.filter(({ item }) => solo(item)) : []
  const observed = Object.assign({}, ...await Promise.all(instances.map(async (instance, n) => {
    const lane: Record<string, Observation[]> = {}
    for (const { item } of parallel.filter(({ i }) => i % instances.length === n)) Object.assign(lane, await observe(instance, item))
    return lane
  }))) as Record<string, Observation[]>
  for (const { item, i } of serial) Object.assign(observed, await observe(instances[i % instances.length]!, item))
  return observed
}

test('re-pinned ha-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  // Run the 300-target action case without sibling lanes contending on the same event loop during its 2-second readback window.
  const observed = await share(cases, ({ harness, fresh }, c) => { fresh(); return harness.observe([c]) }, c => c.name === 'targets of one action'), earlier = earlierRecording('ha-axi')
  // Every command's help is the same list, so the recording holds it once.
  const help = observed['help of every command']!, first = help[0] as Extract<Observation, { outcome: 'ran' }>
  observed['help of every command'] = help.map((o, i) => i && o.outcome === 'ran' && o.stdout === first.stdout ? { ...o, stdout: 'the same as the first' } : o)
  if (record('ha-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  for (const c of cases) expect(timeless(observed[c.name]!), c.name).toEqual((expectedDifferences[c.name] ?? (r => r))(withClosedWrites(timeless(earlier.recording.cases[c.name]!))))
}, 600_000)

test('re-pinned ha-axi prints no returned value the earlier version hid', async () => {
  const chunks = hiddenChunks.length, readRaw = raw('read'), writeRaw = raw('read-writes'), times = (step: Step) => Array.from({ length: chunks }, () => step)
  const surfaces: Record<string, { status?: number, access: Access, step: Step }> = {
    'api GET': { access: readRaw, step: rest('GET', 'config') }, 'api template': { access: readRaw, step: rest('POST', 'template', { template: 'x' }) }, 'api write refused': { status: 403, access: writeRaw, step: rest('POST', 'synthetic/write') },
    'ws read': { access: readRaw, step: ws('get_config') }, 'ws write refused': { status: 1, access: writeRaw, step: ws('synthetic/write') },
    'states get': { access: { settings: {} }, step: run('states', 'get', 'sensor.hidden') }, 'logs list': { access: { settings: {} }, step: run('logs', 'list') }, 'template render': { access: { settings: {} }, step: run('template', 'render', 'x') },
    'states set preview': { access: { settings: all }, step: run('states', 'set', 'sensor.hidden', 'on') },
  }
  const observed = await share(Object.entries(surfaces), async ({ harness, fresh }, [surface, { status, access, step }]) => {
    const { hidden } = fresh()
    Object.assign(hidden, { next: 0, status: status ?? 200 })
    const seen = await harness.observe([{ name: surface, access, steps: times(step) }])
    expect(hidden.next, surface).toBe(chunks)
    return seen
  })
  expect(missingControls(observed, (_, i) => control(i))).toEqual([])
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('ha-axi')
  if (!earlier) { recordHiddenFields('ha-axi', { version: JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('ha-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 600_000)

test('re-pinned ha-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('ha-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'ha-axi'), now = createHaAdapter({ getCredential: async () => ({}) }).credentialProfile!
  expect(now.fields()).toEqual(before.fields())
  for (const c of cases.filter(c => c.access.credential)) {
    const value = { origin: address(ports[0]!), token, ...c.access.credential }
    expect(now.credentialSchema.safeParse(value).success, c.name).toBe(before.credentialSchema.safeParse(value).success)
  }
})

test('re-pinned ha-axi serves agents the skill text of the recorded earlier version', () => {
  const served = loadToolSkill('ha-axi', join(pkg, 'skills/ha-axi/SKILL.md')), recorded = join(process.cwd(), 'test/pin-parity/ha-axi.skill.md')
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
