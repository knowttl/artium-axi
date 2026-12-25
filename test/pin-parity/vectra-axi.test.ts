import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { earlierRecording, parityHarness, record, type Access, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

// Production loads the profile from the installed package's schema, so the test does too.
const pkg = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/vectra-axi')
const profile = new CredentialProfile(JSON.parse(readFileSync(join(pkg, 'axi-credential.schema.json'), 'utf8')), 'vectra-axi')
// Recordings hold a fixed port in stored origins and cursors. The fake server binds an ephemeral port and maps it back.
const port = 46125, origin = `https://localhost:${port}`, token = 'CANARY-vectra-token'
const credential = { kind: 'qux', apiVersion: '2.5', origin, auth: 'token', token }
const rux = { kind: 'rux', apiVersion: '3.4', auth: 'oauth', token: undefined, clientId: 'synthetic-client', clientSecret: 'CANARY-vectra-secret' }
const hiddenChunks = hiddenFieldChunks('V', 600), firstHidden = 1000

const row = (id: number) => ({ id, detection_type: `Synthetic detection ${id}`, name: `synthetic-${id}`, state: 'active', status: 'active', threat: 10, certainty: 20, note: null, notes: [], tags: ['kept'], detection_set: [] })
const notes = [{ id: 3, note: 'Synthetic note', created_by: 'alice', date_created: '2026-01-01T00:00:00Z' }]
/** Which generated body the vendor answers with outside the record routes, and the status it refuses generated records with. */
const hidden = { chunk: -1, read: 200, write: 200 }
const control = (i: number) => `shown-control-${i}`
const json = (res: Parameters<Vendor>[1], status: number, body: unknown) => { res.statusCode = status; res.end(typeof body === 'string' ? body : JSON.stringify(body)) }
// Answers of an API gateway in front of the vendor, each repeating the token and a secret of its own.
const secretText = `api_token=VENDORSECRET1 Authorization: Bearer VENDORSECRET2 token ${token}`
const refusals: Record<string, string> = { text: `Refused ${secretText}`, html: `<html><body>Refused ${secretText}</body></html>`, string: JSON.stringify(`Refused ${secretText}`),
  cut: JSON.stringify({ detail: 'Refused', api_token: 'VENDORSECRET1', note: secretText }).slice(0, -20), list: JSON.stringify([{ detail: 'Refused', api_token: 'VENDORSECRET1' }, secretText]), object: JSON.stringify({ detail: `Refused ${secretText}`, api_token: 'VENDORSECRET1' }) }
// Answers whose hidden values 0.2.1 printed again: text glued behind a token or around the tool's own one, short values and their echoes, and a value inside the paging link.
const encoded = (text: string) => Buffer.from(text).toString('base64url')
const hiddenBefore: Record<number, Record<string, unknown>> = {
  81: { description: `see eyJVENDORHEAD.eyJ${encoded(`a${token}VENDORTAIL`)}.VENDORSIGNATURE now` },
  82: { api_token: 'S28x1', description: 'use S28x1 here' },
  83: { description: 'see eyJa.eyJb.--.VENDORSECRET now' },
  84: { destination_params: { url: 'https://ab7:cd8@vendor.invalid/?code=ef9' }, description: 'sent ab7 cd8 ef9 out' },
  85: { api_token: 'VENDORPAGESECRET', description: 'page VENDORPAGESECRET' },
}
// Answers that repeat the tool's own credential in base64, alone and inside a longer text, and the access token it got.
const base64 = (text: string) => Buffer.from(text).toString('base64')
const repeated: Record<number, string> = { 90: base64(token), 91: encoded(`${token}?`), 92: base64(`user:${token}`), 93: base64(rux.clientSecret), 94: base64(`${rux.clientId}:${rux.clientSecret}`), 95: base64('CANARY-vectra-access') }
const vendor = ({ method, path, body }: Parameters<Vendor>[0], res: Parameters<Vendor>[1], actualOrigin: string) => {
  const url = new URL(path, actualOrigin), p = decodeURIComponent(url.pathname).replace(/^\/api\/v[\d.]+/, '').replace(/\/$/, '')
  if (url.pathname === '/oauth2/token') return json(res, 200, { access_token: 'CANARY-vectra-access', token_type: 'Bearer', expires_in: 3600 })
  const status = /refuse-(\d+)-(\w+)/.exec(body) ?? /\/refuse-(\d+)-(\w+)/.exec(p)
  if (status) return json(res, Number(status[1]), refusals[status[2]!]!)
  const id = Number(/\/(\d+)(?=\/|$)/.exec(p)?.[1] ?? 0), i = hidden.chunk >= 0 ? hidden.chunk : id - firstHidden, chunk = hiddenChunks[i]
  if (chunk) {
    const text = `${control(i)} ${JSON.stringify(chunk.body)}`, answer = { detail: text, ...chunk.body, summary: { text, ...chunk.body }, control: control(i) }, status = method === 'GET' ? hidden.read : hidden.write
    if (status !== 200) return json(res, status, answer)
    if (p === '/detections') return url.searchParams.get('page') === '2' ? json(res, 403, answer) : json(res, 200, { count: 300, next: `${actualOrigin}/api/v2.5/detections?page=2`, results: [{ ...row(firstHidden + i), ...answer, detection_type: text }] })
    if (p === '/settings/syslog_config') return json(res, 200, { syslog_servers: [{ ...answer, host: control(i) }] })
    if (method === 'GET' && p.endsWith('/notes')) return json(res, 200, [{ ...answer, id: 3, note: text }])
    if (method === 'GET' && p.startsWith('/tagging/')) return json(res, 200, { status: 'success', tag_ids: {}, tags: [control(i), text, ...chunk.canaries.map(c => `${c.key}=${c.value}`)] })
    return json(res, 200, method === 'GET' ? { ...row(id), ...answer, id, name: control(i), description: text } : { ...answer, id })
  }
  if (repeated[id]) return json(res, 200, p.startsWith('/tagging/') ? { status: 'success', tag_ids: {}, tags: [`see ${repeated[id]} now`] } : { ...row(id), description: `see ${repeated[id]} now` })
  if (id === 404) return json(res, 404, { detail: 'Not found.' })
  if (hiddenBefore[id]) return json(res, 200, { ...row(id), ...hiddenBefore[id] })
  if (p === '/detections' && url.searchParams.get('host_id') === '85') return json(res, 200, { count: 300, next: `${actualOrigin}/api/v2.5/detections?host_id=85&page=2&page_size=1&state=VENDORPAGESECRET`, results: [{ ...row(1), ...hiddenBefore[85] }] })
  if (method !== 'GET') return json(res, method === 'POST' ? 201 : 200, { id: 9, status: 'success', tags: ['fresh'], assignment: { id: 9 }, note: 'Synthetic note' })
  if (p === '/detections' || p === '/hosts' || p === '/accounts' || p === '/entities') {
    const page = Number(url.searchParams.get('page') ?? 1), size = Math.min(Number(url.searchParams.get('page_size') ?? 2), 2)
    const next = page < 3 ? `${actualOrigin}${url.pathname}?page=${page + 1}&page_size=${size}` : null
    return json(res, 200, { count: 6, previous: null, next, results: Array.from({ length: size }, (_, i) => row((page - 1) * size + i + 1)) })
  }
  if (p.startsWith('/tagging/')) return json(res, 200, { status: 'success', tag_ids: {}, tags: ['kept'] })
  if (p.endsWith('/notes')) return json(res, 200, notes)
  if (p === '/assignments') return json(res, 200, { count: 0, next: null, results: [] })
  if (p === '/settings/syslog_config') return json(res, 200, { syslog_servers: [{ host: 'syslog.example.test', port: 514, tls_client_key: 'VENDORSYSLOGKEY', password: 'VENDORSYSLOGPASS' }] })
  if (p === '/health') return json(res, 200, { health: { cpu: { idle_percent: 90 } } })
  if (p.startsWith('/events/')) return json(res, 200, { next_checkpoint: 7, remaining_count: 1, events: [{ id: 1, entity_id: 7, type: 'host', api_token: 'VENDOREVENTSECRET', note: 'event VENDOREVENTSECRET' }, { id: 2, entity_id: 8, type: 'host' }] })
  if (id) return json(res, 200, row(id))
  json(res, 404, { detail: 'Unknown synthetic route' })
}

const writes = (operations: string[], allowWrites = true) => ({ writes: { allowWrites, operations } })
const step = (...args: string[]): Step => ({ args })
const confirmed = (args: string[], target: string): Step => ({ args: [...args, '--execute', '--confirm', target] })
const tagSet = ['host', 'tag', 'set', '--id', '7', '--tags', 'fresh'], noteAdd = ['detection', 'note', 'add', '--id', '7', '--note', 'Synthetic note'], noteEdit = ['detection', 'note', 'edit', '--id', '7', '--note-id', '3', '--note', 'Changed note']
const close = ['detection', 'close', '--id', '7', '--reason', 'benign'], everyWrite = [tagSet, noteAdd, noteEdit, close, ['assignment', 'set', '--host', '7', '--user', '3'], ['host', 'close', '--id', '7', '--reason', 'benign'], ['detection', 'tag', 'bulk-set', '--ids', '7,8', '--tags', 'fresh'], ['group', 'create', '--name', 'Synthetic', '--type', 'host']]
// Writes whose record or note Vectra does not have, which 0.1 looked up before it checked the write settings.
const missingTargets: { write: [method: string, operation: string], args: string[] }[] = [
  { write: ['PATCH', 'qux.host.tag.set'], args: ['host', 'tag', 'set', '--id', '404', '--tags', 'fresh'] },
  { write: ['PATCH', 'qux.detection.note.edit'], args: ['detection', 'note', 'edit', '--id', '7', '--note-id', '99', '--note', 'Changed note'] },
  { write: ['POST', 'qux.host.assignment.create'], args: ['assignment', 'set', '--host', '7', '--user', '404'] },
  { write: ['PATCH', 'qux.detection.tag.bulk-set'], args: ['detection', 'tag', 'bulk-set', '--ids', '404,500', '--tags', 'fresh'] },
]
const twice = (args: string[], target: string) => [step(...args), confirmed(args, target)]
const cursorOf = (stdout: string[]) => /cursor: "?([A-Za-z0-9_-]+)/.exec(stdout.at(-1) ?? '')?.[1] ?? 'none'
const forged = (edit: (cursor: Record<string, any>) => void) => (stdout: string[]) => {
  const cursor = JSON.parse(Buffer.from(cursorOf(stdout), 'base64url').toString()) as Record<string, any>
  edit(cursor)
  return ['detection', 'list', '--limit', '1', '--cursor', Buffer.from(JSON.stringify(cursor)).toString('base64url')]
}
const forge = (edit: (cursor: Record<string, any>) => void): Step[] => [step('detection', 'list', '--limit', '1'), { args: forged(edit) }]
// Every way to name a route in place of --operation, which 0.1 did not have.
const routes = ['detections/7', '/api/v2.5/detections/7', 'detections??page=2', '%64etections/7', 'detections%2f7', 'detections/7;x', '//detections/7', '/api/v2.5/../v2.5/detections', `${origin}/api/v2.5/detections`, 'sensor_token', 'settings/aws_connectors', '/api/v2.5/oauth2/token']
const routeReads = routes.flatMap(route => [step('api', 'get', route), step('api', 'get', route, '--query', 'page=2'), step('api', 'get', route, '--operation', 'qux.detection.list'), step('api', 'get', '--operation', 'qux.detection.list', route)])
const operationReads = [step('api', 'get', '--operation', 'qux.detection.list', '--query', 'state=active', '--limit', '1'), step('api', 'get', '--operation', 'qux.detection.show', '--path', 'id=7'), step('api', 'get', '--operation', 'qux.host.show', '--path', 'id=7', '--fields', 'id,name'),
  step('api', 'get', '--operation', 'qux.setting.syslog.show'), step('api', 'get', '--operation', 'qux.sensor-token.show'), step('api', 'get', '--operation', 'qux.detection.show', '--path', 'id=../sensor_token'), step('api', 'get', '--operation', 'unknown.operation'), step('api', 'get')]
const post = (path: string, body = '{"note":"Synthetic note"}') => step('api', 'post', path, '--body', body)
const rawWrites = [post('/api/v2.5/detections/7/notes'), post('detections/7/notes'), step('api', 'patch', '/api/v2.5/tagging/host/7', '--body', '{"tags":["fresh"]}'), step('api', 'put', 'assignments/5', '--body', '{"assign_to_user_id":4}'), step('api', 'delete', 'detections/7/notes/3'),
  step('api', 'post', 'detections/7/notes', '--body', '{"note":"Synthetic note"}', '--query', 'page=2&state=active')]
// The exact blocked routes 0.1 refused as well.
const blockedRoutes = ['sensor_token', '/api/v2.5/sensor_token', 'sensor_token/', '%73ensor_token', 'settings/aws_connectors', 'oauth2/token'].map(path => post(path))
// Other spellings and routes below them, which 0.1 sent, and paths without one plain form.
const newlyRefusedPaths = ['Sensor_Token', 'sensor_token.json', 'sensor_token/1', 'settings/aws_connectors/1', 'oauth2/token/x', 'detections//7', 'detections/7;x', 'detections/%252e/7'].map(path => post(path))
const writeRoute = { get: ['**'], write: ['POST **', 'PATCH **', 'PUT **', 'DELETE **'] }

// Addresses saved before the save check refused them. The URL parser drops the odd characters, but Artium refuses a stored one that is not its plain form.
const storedAddresses = [`${origin}/`, `${origin} `, `${origin}\u0001\r\n `, `https://loc\talhost:${port}`, `https://localhost:46\r\n125`, `https://@localhost:${port}`, `https://:@localhost:${port}`, ` ${origin}`, `HTTPS://LOCALHOST:${port}`,
  `https://reader@localhost:${port}`, `https://:pw@localhost:${port}`, `https://@@localhost:${port}`, `${origin}/x`, `${origin}/api/v2.5`, `${origin}?`, `${origin}#`, `https://local host:${port}`, `http://localhost:${port}`, `${origin}\u00a0`]

// A synthetic CA certificate that signs nothing here.
const savedCa = `-----BEGIN CERTIFICATE-----
MIIBmDCCAT+gAwIBAgIUdQi9IaNGY5CPqT2Au51vY8c25CAwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWU3ludGhldGljIHVucmVsYXRlZCBDQTAgFw0yNjEyMjQwNTA3
MDNaGA8yMTI2MTEzMDA1MDcwM1owITEfMB0GA1UEAwwWU3ludGhldGljIHVucmVs
YXRlZCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBCRV6PgDb1VfcKniDEn
+42fbWExW4ONjzeI0vcK7wU/jRuYpZHP2E0Oa9ERpBtHfzGdjoMJMKgBc66yrwaC
2e2jUzBRMB0GA1UdDgQWBBRNADPj9y4A9ajGf+L1gp7MoYZRNDAfBgNVHSMEGDAW
gBRNADPj9y4A9ajGf+L1gp7MoYZRNDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0cAMEQCIAxnIjlWuuWCUZ3OaGJ/NmhEKnYEwvGpmPFuF6trG+pgAiAR/EQ6
YCcCOgYHe3D13NpFf/o6hbG7zlIncM5z485oRA==
-----END CERTIFICATE-----
`

const cases: ParityCase[] = [
  { name: 'saved CA PEM', access: { settings: {}, credential: { caBundle: savedCa } }, steps: [step('detection', 'show', '--id', '7'), step('auth', 'status')] },
  ...storedAddresses.map((address): ParityCase => ({ name: `stored address ${JSON.stringify(address)}`, access: { settings: {}, credential: { origin: address } }, steps: [step('detection', 'show', '--id', '7')] })),
  { name: 'reads with default settings', access: { settings: {} }, steps: [step(), step('home'), step('doctor'), step('auth', 'status'), step('detection', 'list'), step('detection', 'show', '--id', '7'), step('detection', 'show', '7', '--full'), step('detection', 'list', '--host-id', '7'), step('detection', 'list', '--all'),
    step('host', 'list', '--limit', '2'), step('host', 'show', '--id', '7'), step('entity', 'show', '--type', 'host', '--id', '7'), step('account', 'show', '--id', '7'), step('detection', 'note', 'list', '--id', '7'), step('host', 'tag', 'list', '--id', '7'), step('assignment', 'list'), step('health', 'list'), step('user', 'list'), step('host', 'show', '--id', 'x')] },
  { name: 'cloud reads and writes', access: { credential: rux, settings: writes(['rux.host.tag.set', 'rux.detection.note.add']) }, steps: [step(), step('detection', 'list', '--limit', '1'), step('entity', 'list', '--type', 'host'), step('entity', 'scoring', 'list', '--type', 'host', '--limit', '1'),
    { args: out => ['entity', 'scoring', 'list', '--type', 'host', '--cursor', cursorOf(out)] }, step('host', 'tag', 'list', '--id', '7'), ...twice(tagSet, 'host 7'), ...twice(noteAdd, 'detection 7'), ...twice(noteEdit, 'detection 7 note 3')] },
  { name: 'cloud writes without write settings', access: { credential: rux, settings: {} }, steps: everyWrite.flatMap(args => twice(args, 'host 7')) },
  { name: 'cursors', access: { settings: {} }, steps: [step('detection', 'list', '--limit', '1'), { args: out => ['detection', 'list', '--limit', '1', '--cursor', cursorOf(out)] }, { args: out => ['detection', 'list', '--limit', '1', '--state', 'inactive', '--cursor', cursorOf(out)] }, step('detection', 'list', '--cursor', 'forged'),
    ...forge(c => { c.operation = 'qux.host.list' }), ...forge(c => { c.profile.origin = 'https://vendor.invalid' }), ...forge(c => { c.page = { page: '2', extra: '1' } }), ...forge(c => { c.page = { page: '3' }; c.offset = 0 }), ...forge(c => { c.offset = 9999 }), ...forge(c => { c.query = { fields: 'id' } }), ...forge(c => { c.pathParams = { id: '../sensor_token' } }), ...forge(c => { delete c.page })] },
  { name: 'values the earlier version hid', access: { settings: {}, rawApi: 'read-writes' }, steps: [...Object.keys(hiddenBefore).flatMap(id => [step('detection', 'show', '--id', id, '--full'), step('api', 'get', '--operation', 'qux.detection.show', '--path', `id=${id}`), post(`detections/${id}/notes`)]),
    step('detection', 'list', '--host-id', '85', '--limit', '1'), { args: out => ['detection', 'list', '--host-id', '85', '--limit', '1', '--cursor', cursorOf(out)] }] },
  { name: 'own credential in base64', access: { settings: writes(['qux.host.tag.set']), rawApi: 'read-writes' }, steps: [90, 91, 92].flatMap(id => [step('detection', 'show', '--id', `${id}`), step('api', 'get', '--operation', 'qux.detection.show', '--path', `id=${id}`), post(`detections/${id}/notes`),
    step('host', 'tag', 'set', '--id', `${id}`, '--tags', 'fresh'), confirmed(['host', 'tag', 'set', '--id', `${id}`, '--tags', 'fresh'], `host ${id}`)]) },
  { name: 'own cloud credential in base64', access: { credential: rux, settings: {}, rawApi: 'read-writes' }, steps: [93, 94, 95].flatMap(id => [step('detection', 'show', '--id', `${id}`), post(`detections/${id}/notes`)]) },
  { name: 'writes without write settings', access: { settings: {} }, steps: everyWrite.flatMap(args => twice(args, 'host 7')) },
  { name: 'write settings without a list', access: { settings: { writes: { allowWrites: true } } }, steps: [step('detection', 'list'), ...twice(tagSet, 'host 7')] },
  { name: 'write settings without allowWrites', access: { settings: { writes: { operations: ['qux.host.tag.set'] } } }, steps: [step('detection', 'list'), ...twice(tagSet, 'host 7')] },
  { name: 'empty write settings', access: { settings: { writes: {} } }, steps: [step('detection', 'list'), ...twice(tagSet, 'host 7')] },
  { name: 'an empty write list', access: { settings: writes([]) }, steps: [step('detection', 'list'), ...twice(tagSet, 'host 7')] },
  { name: 'listed writes preview and execute', access: { settings: writes(['qux.host.tag.set', 'qux.detection.note.add', 'qux.detection.note.edit', 'qux.detection.close', 'qux.host.assignment.create', 'qux.setting.syslog.set']) }, steps: [...twice(tagSet, 'host 7'), ...twice(noteAdd, 'detection 7'), ...twice(noteEdit, 'detection 7 note 3'), ...twice(close, 'detection 7'),
    ...twice(['assignment', 'set', '--host', '7', '--user', '3'], 'host 7'), confirmed(tagSet, 'host 8'), step(...tagSet, '--execute'), step(...tagSet, '--dry-run'),
    { args: ['host', 'tag', 'set', '--id', '7', '--tags-file', 'tags.txt'], files: { 'tags.txt': 'fresh' } }, { args: ['setting', 'syslog', 'set', '--config-file', 'syslog.json'], files: { 'syslog.json': '{"syslog_servers":[]}' } }] },
  { name: 'unlisted write is refused', access: { settings: writes(['qux.detection.note.add']) }, steps: everyWrite.flatMap(args => twice(args, 'host 7')) },
  { name: 'writes off', access: { settings: writes(['qux.host.tag.set', 'qux.detection.note.add'], false) }, steps: [step('host', 'tag', 'list', '--id', '7'), ...twice(tagSet, 'host 7'), ...twice(noteAdd, 'detection 7')] },
  { name: 'writes off for records that do not exist', access: { settings: writes(['qux.host.tag.set'], false) }, steps: missingTargets.map(({ args }) => ({ args })) },
  { name: 'unlisted writes for records that do not exist', access: { settings: writes(['qux.group.create']) }, steps: missingTargets.map(({ args }) => ({ args })) },
  { name: 'write on a read-only credential', access: { settings: writes(['qux.host.tag.set']), readOnlyCredential: true }, steps: twice(tagSet, 'host 7') },
  { name: 'write for a role without writes', access: { settings: writes(['qux.host.tag.set']), roleWrites: false }, steps: twice(tagSet, 'host 7') },
  { name: 'raw calls off', access: { settings: {} }, steps: [...operationReads.slice(0, 2), ...rawWrites.slice(0, 2), ...routeReads.slice(0, 4)] },
  { name: 'raw reads', access: { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: [...operationReads, ...rawWrites.slice(0, 1), ...routeReads] },
  { name: 'raw reads with an empty route list', access: { settings: {}, rawApi: 'read', rawRoutes: { get: [], write: [] } }, steps: [...operationReads, ...routeReads] },
  { name: 'raw reads in read-writes mode with an empty route list', access: { settings: {}, rawApi: 'read-writes', rawRoutes: { get: [], write: ['POST **'] } }, steps: routeReads },
  { name: 'raw reads without the role grant', access: { settings: {}, rawApi: 'read', roleRawApi: false }, steps: [...operationReads.slice(0, 2), ...routeReads.slice(0, 2)] },
  { name: 'raw writes without write settings', access: { settings: {}, rawApi: 'read-writes', rawRoutes: writeRoute }, steps: rawWrites },
  { name: 'raw writes with writes off', access: { settings: writes(['qux.host.tag.set'], false), rawApi: 'read-writes', rawRoutes: writeRoute }, steps: rawWrites.slice(0, 2) },
  { name: 'raw writes on the cloud', access: { credential: rux, settings: {}, rawApi: 'read-writes', rawRoutes: writeRoute }, steps: [post('/api/v3.4/detections/7/notes'), post('detections/7/notes'), post('/api/v2.5/detections/7/notes'), post('../../oauth2/token')] },
  { name: 'raw writes to blocked routes', access: { settings: {}, rawApi: 'read-writes', rawRoutes: writeRoute }, steps: [...blockedRoutes, post('/api/v3.4/x'), post(`${origin}/api/v2.5/x`), post('detections/7?x=1')] },
  { name: 'raw writes to paths 0.2 refuses', access: { settings: {}, rawApi: 'read-writes', rawRoutes: writeRoute }, steps: newlyRefusedPaths },
  { name: 'raw write to the version root', access: { settings: {}, rawApi: 'read-writes', rawRoutes: writeRoute }, steps: [post('/api/v2.5/', '{"a":1}')] },
  { name: 'raw writes on a read-only credential', access: { settings: {}, rawApi: 'read-writes', rawRoutes: writeRoute, readOnlyCredential: true }, steps: rawWrites.slice(0, 2) },
  { name: 'raw writes in read mode', access: { settings: {}, rawApi: 'read' }, steps: rawWrites.slice(0, 2) },
  { name: 'raw writes outside the route list', access: { settings: {}, rawApi: 'read-writes', rawRoutes: { get: [], write: ['POST /api/v2.5/hosts/**'] } }, steps: rawWrites },
  { name: 'refused and failed raw writes', access: { settings: {}, rawApi: 'read-writes', rawRoutes: writeRoute }, steps: [401, 403, 400, 503].flatMap(status => Object.keys(refusals).map(form => post(`detections/7/refuse-${status}-${form}`))) },
  { name: 'refused and failed named writes', access: { settings: writes(['qux.detection.note.add']) }, steps: [401, 403, 400, 503].flatMap(status => Object.keys(refusals).map(form => confirmed(['detection', 'note', 'add', '--id', '7', '--note', `refuse-${status}-${form}`], 'detection 7'))) },
  { name: 'blocked flags and commands', access: { settings: {} }, steps: [step('detection', 'list', '--config', '/etc/passwd'), step('detection', 'list', '--profile', 'other'), step('setup', 'hooks'), step('config', 'path'), step('profile', 'list'), step('detection', 'list', '--unknown', 'x'), step('--version')] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [step('--help'), step('api', 'get', '--help'), step('api', 'post', '--help'), step('api', '--help'), step('host', 'tag', 'set', '--help'), step('match', 'enablement', 'set', '--help'), step('detection', 'list', '--help')] },
]

/** Each place where the re-pinned output may differ from the recorded output. None sends a request 0.1 did not send, allows something it refused or prints a value it hid. */
const edited = (edit: (o: Extract<Observation, { outcome: 'ran' }>, i: number) => Partial<Observation>) => (recorded: Observation[]) => recorded.map((o, i) => o.outcome !== 'ran' ? o : { ...o, ...edit(o, i) } as Observation)
const text = (from: string | RegExp, to: string, value: string) => { expect(value).toMatch(from); return value.replace(from, to) }
// A write outside the settings is refused before the target is read, with the same code and a shorter help text.
const refusedEarly = edited(({ stdout }) => /^code: WRITES_DISABLED$/m.test(stdout)
  ? { requests: [], stdout: text(/^help\[6\].*$/m, 'help[2]: No credential was used and no request was sent,Unset VECTRA_AXI_READ_ONLY or set it to 0 or false to allow writes', text('writes are disabled for', 'VECTRA_AXI_READ_ONLY refuses writes for', stdout)) }
  : /^code: OPERATION_NOT_WRITABLE$/m.test(stdout)
    ? { requests: [], stdout: text(/^help\[6\].*$/m, `help[2]: No credential was used and no request was sent,"Add \\"${/operation '([\w.-]+)'/.exec(stdout)![1]}\\" to writes.operations"`, stdout) } : {})
// The same refusals for a record or note Vectra does not have. 0.1 answered with the failed lookup, so the code changes, and the exit status too where the lookup was a usage error.
const refusedBeforeLookup = (refusal: (method: string, operation: string) => string) => edited(({ stdout }, i) => {
  expect(stdout).toMatch(/^code: (REQUEST_FAILED|VALIDATION_ERROR)$/m)
  return { exitCode: 1, requests: [], stdout: refusal(...missingTargets[i]!.write) }
})
// The home view also names the raw write state and says that secrets are hidden.
const home = (steps: number, rawWrites: string) => edited(({ stdout }, i) => i < steps ? { stdout: text(/^( {2}writes: .*)$/m, `$1\n  rawWrites: ${rawWrites}\n  secrets: hidden`, stdout) } : {})
const sensitive = 'error: Refusing sensitive Vectra route\ncode: OPERATION_BLOCKED\nhelp[1]: "Credential, token and secret routes stay blocked on every surface, including raw api writes"\n'
const refusedWrite = (status: string) => `error: The API refused the write with HTTP ${status} and nothing was changed`
// What a call prints whose own answer Artium refused: the recorded answer for the next record, which differs only in its number.
const answerLike = (recorded: Observation[], from: number, to: number) => JSON.parse(JSON.stringify(recorded).replace(new RegExp(`\\b${from}\\b`, 'g'), `${to}`)) as Observation[]
// Base64 has no place where the credential ends, so the characters next to the placeholder can together still show up to four bits of it.
const hiddenAs: Record<number, string> = { 90: '***redacted***g==', 91: '***redacted***j8', 92: 'dXNlcjp***redacted***', 93: '***redacted***Q=', 94: '***redacted***', 95: '***redacted***M=' }
const ownHidden = edited(({ stdout, requests }) => ({ stdout: stdout.replace(/see \S+ now/g, `see ${hiddenAs[Number(/\/(9\d)\b/.exec(requests.at(-1)!.path)![1])]} now`) }))
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  'reads with default settings': home(2, 'disabled'),
  'cloud reads and writes': recorded => home(1, 'allowed')(refusedEarly(recorded)),
  'cloud writes without write settings': refusedEarly,
  'writes without write settings': refusedEarly,
  'writes off': refusedEarly,
  'unlisted write is refused': refusedEarly,
  'writes off for records that do not exist': refusedBeforeLookup((method, operation) => `error: "blocked: VECTRA_AXI_READ_ONLY refuses writes for profile 'artium' (${method} ${operation})"\ncode: WRITES_DISABLED\nhelp[2]: No credential was used and no request was sent,Unset VECTRA_AXI_READ_ONLY or set it to 0 or false to allow writes\n`),
  'unlisted writes for records that do not exist': refusedBeforeLookup((method, operation) => `error: "blocked: operation '${operation}' is outside the write scope of profile 'artium' (${method} request)"\ncode: OPERATION_NOT_WRITABLE\nhelp[2]: No credential was used and no request was sent,"Add \\"${operation}\\" to writes.operations"\n`),
  // Both the old and the new rule for a token hide a part of this text, so more of it is hidden.
  'values the earlier version hid': edited(({ stdout }, i) => i >= 6 && i <= 8 ? { stdout: text('see eyJa.***redacted***', 'see ***redacted***', stdout) } : {}),
  // Artium ended a call when the answer held its credential alone in base64, and a write then had an unknown outcome. 0.1 printed the credential inside longer base64 text and in tags. 0.2 hides all of them, so each call answers.
  'own credential in base64': recorded => ownHidden([...answerLike(recorded.slice(10), 92, 90), ...recorded.slice(5)]),
  'own cloud credential in base64': recorded => ownHidden([...answerLike(recorded.slice(2, 4), 94, 93), ...recorded.slice(2)]),
  'raw writes to blocked routes': edited(({ stdout }) => /^code: OPERATION_BLOCKED$/m.test(stdout) ? { stdout: text('raw writes"', 'raw api writes"', stdout) } : {}),
  // 0.1 blocked only the exact routes. 0.2 blocks every spelling of them and every route below them, and a path with a semicolon.
  'raw writes to paths 0.2 refuses': edited(({ requests }) => ({ exitCode: 1, requests: [], stdout: requests[0]!.path.includes(';')
    ? 'error: "Refusing an API path with empty, dot, encoded, semicolon or control segments"\ncode: DESTINATION_DENIED\nhelp[1]: "Pass the path once-encoded without //, . or .. segments, semicolons, encoded slashes or control characters; no credential was sent"\n' : sensitive })),
  // 0.1 sent a write to the bare version root. 0.2 accepts only paths below it.
  'raw write to the version root': edited(() => ({ exitCode: 1, requests: [], stdout: `error: Refusing API path outside /api/v2.5/\ncode: DESTINATION_DENIED\nhelp[1]: "Raw API writes stay under ${origin}/api/v2.5/; no credential was sent"\n` })),
  // One sentence for a 401 or 403 answer to a write, with the same codes.
  'refused and failed raw writes': edited(({ stdout }) => ({ stdout: stdout.replace('error: API credential was rejected', refusedWrite('401')).replace('error: API access was denied', refusedWrite('403')) })),
  'refused and failed named writes': edited(({ stdout }) => ({ stdout: stdout.replace(/^error: .* was rejected with status (40[13])$/m, (_, status: string) => refusedWrite(status)) })),
  'blocked flags and commands': edited(({ stdout }, i) => i === 6 ? { stdout: text('0.1.15', JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string, stdout) } : {}),
}

// 0.2 needs a complete write setting in a hosted run, so Artium names the 0.1 default whenever the settings have none.
const withDefaults = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profiles = (file as { profiles?: Record<string, Record<string, unknown>> }).profiles
  return [name, profiles ? { ...(file as object), profiles: Object.fromEntries(Object.entries(profiles).map(([key, profile]) => [key, { writes: { allowWrites: false, operations: ['none'] }, ...profile }])) } : file]
})) })) }

// The tool prints its own start command in help suggestions and encodes its origin in base64url cursors.
const normalizeCursors = (text: string) => text.replace(/([A-Za-z0-9_-]{40,})/g, token => {
  try {
    const decoded = Buffer.from(token, 'base64url').toString('utf8')
    if (!decoded.includes(`localhost:${harness.port}`)) return token
    return Buffer.from(decoded.replaceAll(`localhost:${harness.port}`, `localhost:${port}`)).toString('base64url')
  } catch { return token }
})
const local = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: normalizeCursors(o.stdout.replace(/\S*\/bin\/vectra-axi\.js/g, 'vectra-axi')), stderr: o.stderr.replace(/\S*\/bin\/vectra-axi\.js/g, 'vectra-axi') }
const localAll = (observed: Record<string, Observation[]>) => Object.fromEntries(Object.entries(observed).map(([name, steps]) => [name, steps.map(local)]))

let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'vectra-axi', adapter: (source, writeLog) => createVectraAdapter(source, writeLog, profile), bin: 'bin/vectra-axi.js', vendor, credential: actualOrigin => ({ ...credential, origin: actualOrigin }), recordedPort: port })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned vectra-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = localAll(await harness.observe(cases)), earlier = earlierRecording('vectra-axi')
  if (record('vectra-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(withDefaults))])))
}, 600_000)

test('re-pinned vectra-axi prints no returned value the earlier version hid', async () => {
  const raw: Access = { settings: {}, rawApi: 'read-writes' }, note: Access = { settings: writes(['qux.detection.note.add']) }
  const addNote = (id: number) => confirmed(['detection', 'note', 'add', '--id', String(id), '--note', 'Synthetic note'], `detection ${id}`), rawNote = (id: number) => post(`detections/${id}/notes`)
  type Surface = { access: Access, step: (id: number) => Step, everywhere?: boolean, read?: number, write?: number, control?: string }
  // The tool answers a refusal with its own text only, so its control is that text. The cases above compare every status and body form.
  const surfaces: Record<string, Surface> = {
    'host show': { access: { settings: {} }, step: id => step('host', 'show', '--id', String(id), '--full') },
    'detection show': { access: { settings: {} }, step: id => step('detection', 'show', '--id', String(id), '--full') },
    'note list': { access: { settings: {} }, step: id => step('detection', 'note', 'list', '--id', String(id), '--full') },
    'tag list': { access: { settings: {} }, step: id => step('host', 'tag', 'list', '--id', String(id)) },
    'partial list': { access: { settings: {} }, step: () => step('detection', 'list', '--all'), everywhere: true },
    'raw read': { access: raw, step: id => step('api', 'get', '--operation', 'qux.detection.show', '--path', `id=${id}`, '--full') },
    syslog: { access: raw, step: () => step('api', 'get', '--operation', 'qux.setting.syslog.show', '--full'), everywhere: true },
    'raw write': { access: raw, step: rawNote },
    'read 403': { access: { settings: {} }, step: id => step('detection', 'show', '--id', String(id), '--full'), read: 403, control: 'code: ACCESS_DENIED' },
    'raw write 400': { access: raw, step: rawNote, write: 400, control: 'code: REQUEST_FAILED' },
    'raw write 403': { access: raw, step: rawNote, write: 403, control: 'code: ACCESS_DENIED' },
    'named write 403': { access: note, step: addNote, write: 403, control: 'operation: qux.detection.note.add' },
  }
  const observed: Record<string, Observation[]> = {}
  for (const [surface, s] of Object.entries(surfaces)) {
    observed[surface] = []
    for (const i of hiddenChunks.keys()) {
      Object.assign(hidden, { chunk: s.everywhere ? i : -1, read: s.read ?? 200, write: s.write ?? 200 })
      observed[surface].push(...localAll(await harness.observe([{ name: surface, access: s.access, steps: [s.step(firstHidden + i)] }]))[surface]!)
    }
  }
  Object.assign(hidden, { chunk: -1, read: 200, write: 200 })
  expect(missingControls(observed, (surface, i) => surfaces[surface]!.control ?? control(i))).toEqual([])
  expect(Object.entries(observed).flatMap(([surface, o]) => o.filter(x => !x.requests.length).map(() => surface))).toEqual([])
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('vectra-axi')
  if (!earlier) { recordHiddenFields('vectra-axi', { version: JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('vectra-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 600_000)

test('re-pinned vectra-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('vectra-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'vectra-axi'), list = ['qux.host.tag.set']
  expect(profile.fields()).toEqual(before.fields())
  for (const v of [credential, { ...credential, ...rux }, ...[true, false].map(showSecrets => ({ ...credential, showSecrets })), ...[{}, { allowWrites: true }, { operations: list }, { allowWrites: true, operations: [] }, { allowWrites: true, operations: list }, { allowWrites: false, operations: list },
    { allowWrites: true, operations: ['unknown'] }, { allowWrites: true, operations: list, extra: true }].map(w => ({ ...credential, writes: w })), { ...credential, rawWrites: true }, { ...credential, kind: 'rux' }, { ...credential, token: undefined }, ...storedAddresses.map(address => ({ ...credential, origin: address }))])
    expect(profile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})

test('re-pinned vectra-axi serves agents the skill text of the recorded earlier version', () => {
  const version = JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string
  const served = loadToolSkill('vectra-axi', join(pkg, 'skills/vectra-axi/SKILL.md')).replaceAll(`/blob/v${version}/`, '/blob/v<version>/'), recorded = join(process.cwd(), 'test/pin-parity/vectra-axi.skill.md')
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
