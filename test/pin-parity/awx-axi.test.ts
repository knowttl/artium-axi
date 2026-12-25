import { readFileSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { discoveryHelp } from '../../src/shared/discovery-help.js'
import { awxProfile, createAwxAdapter } from '../../src/server/adapters/awx.js'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { earlierRecording, parityHarness, record, type Access, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { controlsPrinted, countSurface, earlierHiddenFields, newlyShown, randomTexts, recordHiddenFields } from './awx-hidden-fields.js'
import { hiddenFieldChunks, type Chunk } from './hidden-fields.js'

const template = { id: 11, name: 'Synthetic template', project: 3, playbook: 'site.yml', job_type: 'run', ask_variables_on_launch: true, extra_vars: 'region: north\ndb_password: CANARY-template-pw', summary_fields: { project: { id: 3, name: 'Synthetic project' } } }
const node = { id: 3, unified_job_template: 11, extra_data: { region: 'north', db_password: 'CANARY-node-pw' }, survey_passwords: { answer: 'CANARY-survey' }, char_prompts: { limit: 'web' }, success_nodes: [], failure_nodes: [], always_nodes: [], summary_fields: {} }
const privateKey = ['-----BEGIN RSA PRIVATE KEY-----', 'CANARY-key-line-1', 'CANARY-key-line-2', '-----END RSA PRIVATE KEY-----']
const log = ['PLAY [all]', 'cloning https://git:CANARY-scm@scm.example.test/repo', ...privateKey, 'ok: [web1]', 'PLAY RECAP'].join('\n') + '\n'
const secretBody = { id: 7, name: 'Synthetic', api_key: 'CANARY-vendor-api-key', note: 'echo CANARY-vendor-api-key', inputs: { username: 'svc', password: 'CANARY-vendor-input' }, credential_type: 1,
  webhook: { secret: 'CANARY-vendor-webhook' }, extra_vars: '{"db_password":"CANARY-vendor-extra","region":"north"}', variables: 'ansible_password: CANARY-vendor-variable\nregion: north' }
// A controller or proxy that repeats the token Artium sent, encoded the ways the scanner looks for and inside longer text.
const base64Echo = ['CANARY-awx-token', 'Bearer CANARY-awx-token', 'u:CANARY-awx-token'].flatMap(text => [Buffer.from(text).toString('base64'), Buffer.from(text).toString('base64url')])
const echoBody = (id: number) => ({ id, name: 'Synthetic echo', ...Object.fromEntries(base64Echo.map((text, i) => [`note_${i}`, `proxy saw ${text} here`])), status: 'running', summary_fields: {} })
const echoText = `proxy saw ${base64Echo[0]} here`
const objects: Record<string, unknown> = {
  '/api/v2/ping/': { version: '24.6.1', active_node: 'synthetic', ha: false, instances: [], instance_groups: [] },
  '/api/v2/config/': { version: '24.6.1' },
  '/api/v2/me/': { count: 1, next: null, results: [{ id: 1, username: 'synthetic', is_superuser: false }] },
  '/api/v2/jobs/42/': { id: 42, type: 'job', name: 'Synthetic job', status: 'successful', elapsed: 3, extra_vars: '{"db_password":"CANARY-job-pw"}', summary_fields: {}, related: {} },
  '/api/v2/jobs/43/': { id: 43, type: 'job', name: 'Running job', status: 'running', elapsed: 3, extra_vars: '{}', summary_fields: {}, related: {} },
  '/api/v2/job_templates/11/': template,
  '/api/v2/job_templates/11/launch/': { can_start_without_user_input: true, ask_variables_on_launch: true, ask_limit_on_launch: true, passwords_needed_to_start: [], variables_needed_to_start: [] },
  '/api/v2/job_templates/12/launch/': { can_start_without_user_input: false, ask_variables_on_launch: true, passwords_needed_to_start: ['ssh_password'], variables_needed_to_start: [] },
  '/api/v2/workflow_job_template_nodes/3/': node,
  '/api/v2/inventories/5/': { id: 5, name: 'Synthetic inventory', kind: '', variables: 'region: north\nansible_password: CANARY-inventory-pw', summary_fields: {} },
  '/api/v2/hosts/7/': { id: 7, name: 'web1', enabled: true, inventory: 5, summary_fields: { inventory: { id: 5, name: 'Synthetic inventory' } } },
  '/api/v2/hosts/7/variable_data/': { region: 'north', ansible_password: 'CANARY-host-pw' },
  '/api/v2/credentials/4/': { id: 4, name: 'Synthetic credential', credential_type: 1, inputs: { username: 'svc', password: '$encrypted$' }, summary_fields: {} },
  '/api/v2/schedules/30/': { id: 30, name: 'Synthetic schedule', unified_job_template: 11, rrule: 'DTSTART:20260101T000000Z RRULE:FREQ=DAILY;INTERVAL=1', enabled: true, extra_data: { region: 'north', db_password: 'CANARY-schedule-pw' }, summary_fields: { unified_job_template: { id: 11, name: 'Synthetic template', unified_job_type: 'job' } } },
  '/api/v2/labels/7/': secretBody, '/api/v2/labels/71/': echoBody(71), '/api/v2/inventories/71/': { ...echoBody(71), name: echoText },
}
const refusals: Record<string, [number, unknown]> = {
  'forbidden': [403, { detail: 'You do not have permission to perform this action.' }],
  'unauthorized': [401, { detail: 'Authentication credentials were not provided.' }],
  'proxy': [403, { error: 'Blocked by a proxy' }],
  'html': [403, '<html>Forbidden</html>'],
  'invalid': [400, { name: ['This field is required.'], password: ['CANARY-vendor-echo'] }],
  'error': [500, { detail: 'Synthetic failure' }],
  'busy': [503, { detail: 'Synthetic outage' }],
  'unsupported': [501, { detail: 'Synthetic gap' }],
  'echo-forbidden': [403, { detail: echoText }], 'echo-invalid': [400, { name: [echoText] }], 'echo-busy': [503, { detail: echoText }],
}
// AWX may repeat a value it stores, a sent number, a short sent value or a part of a sent secret, none of which the CLI can recognise in its reason.
const scheduleVars = '{"db_password":"CANARY-SENT-9f","pin":48213377,"code":"q7Z"}', scheduleReason = 'Refused CANARY-stored-value 48213377 q7Z CANARY-SENT'
for (const status of [401, 403]) refusals[`schedule-${status}`] = [status, { detail: scheduleReason }]
// Object ids whose reads work and whose writes get the refusal, so a write is refused after its lookups.
const refusedIds: Record<string, string> = { 401: 'unauthorized', 403: 'forbidden', 413: 'proxy', 423: 'html', 400: 'invalid', 500: 'error', 503: 'busy', 501: 'unsupported', 72: 'echo-forbidden', 73: 'echo-invalid', 74: 'echo-busy', 31: 'schedule-401', 32: 'schedule-403' }
// Refusals that are not AWX's own JSON: a proxy or a broken answer in front of the controller. None of this text may be printed.
const unusualBodies = ['Refused CANARY-refusal-text', '<html><body>Refused CANARY-refusal-html</body></html>', '"Refused CANARY-refusal-string"', '{"detail": "Refused CANARY-refusal-cut', '[{"detail": "Refused CANARY-refusal-list"}]', '{"detail": {"reason": "Refused CANARY-refusal-nested"}}', '{"message": "Refused CANARY-refusal-message"}', '']
const unusualIds = unusualBodies.flatMap((body, i) => [[401, 430 + i, body], [403, 460 + i, body]] as const)
for (const [status, id, body] of unusualIds) { refusals[`unusual-${id}`] = [status, body]; refusedIds[id] = `unusual-${id}` }
const preflightIds: Record<string, string> = { 901: 'unauthorized', 903: 'forbidden', 953: 'busy', 972: 'echo-forbidden' }

// A value every answer holds under a plain name, at both ends, so a surface that prints nothing or stops early is noticed.
const withControl = (chunk: Chunk, id: string): Chunk => ({ body: { control: `visible-first-${id}-x`, ...chunk.body, last: `visible-last-${id}-x` }, canaries: [...chunk.canaries, { key: 'control', type: 'control', value: `visible-first-${id}-x` }, { key: 'last', type: 'control', value: `visible-last-${id}-x` }] })
// The names awx-axi 0.3 describes as flags, counts or cursors, which the shared key list does not hold.
const describedKeys = ['has_', 'is_', 'can_', 'use_', 'allow_', 'ask_', 'show_', 'need_', 'require_', 'max_', 'min_', 'num_', 'total_', 'count_', 'next_', 'prev_', 'page_', 'cursor_', 'sync_', 'db_', 'root'].flatMap(prefix =>
  ['password', 'passphrase', 'secret', 'token', 'tokens', 'api_key', 'access_key', 'private_key', 'password2', 'Password'].map(word => prefix + word))
const describedCanaries = describedKeys.flatMap((key, i) => [{ key, type: 'long', value: `Cdescribed${i}vendorvalue` }, { key, type: 'number', value: String(8_000_000 + i) }])
// Booleans and null have no unique value, so the whole printed line counts. Numbers inside a hidden value are looked for in the echo.
const otherCanaries = [{ key: 'secret_flag', type: 'flag', value: 'secret_flag: true' }, { key: 'token_off', type: 'flag', value: 'token_off: false' }, { key: 'password_empty', type: 'flag', value: 'password_empty: null' },
  { key: 'pin', type: 'inner', value: '8900001' }, { key: 'pin', type: 'inner', value: '8900002' }]
const describedChunk: Chunk = { canaries: [...describedCanaries, ...otherCanaries], body: { secret_flag: true, token_off: false, password_empty: null, password_box: { pin: 8_900_001 }, secret_list: [8_900_002], inner: 'echo 8900001 8900002',
 strings: Object.fromEntries(describedCanaries.filter(c => c.type === 'long').map(c => [c.key, c.value])), numbers: Object.fromEntries(describedCanaries.filter(c => c.type === 'number').map(c => [c.key, Number(c.value)])),
  summary: `echo ${describedCanaries.map(c => c.value).join(' ')}` } }
const texts = (prefix: string, seed: number, amount: number, perChunk: number): Chunk[] => {
  const list = randomTexts(prefix, seed, amount)
  return Array.from({ length: Math.ceil(amount / perChunk) }, (_, i) => list.slice(i * perChunk, (i + 1) * perChunk)).map(part => ({ body: Object.fromEntries(part.map((t, i) => [`note_${i}`, t.text])), canaries: part.flatMap((t, i) => t.values.map(value => ({ key: `note_${i}`, type: 'text', value }))) }))
}
const fieldChunks = [...hiddenFieldChunks('C', 600), describedChunk].map((c, i) => withControl(c, `field${i}`))
const textChunks = texts('R', 20261224, 240, 60).map((c, i) => withControl(c, `text${i}`))
// One short text per answer, because a refused write prints one short reason.
const reasonChunks = texts('Q', 7, 24, 1).map((c, i) => withControl(c, `reason${i}`))
// Few fields per answer, because activity changes are cut after 1000 characters.
const changeChunks = Array.from({ length: Math.ceil(describedCanaries.length / 14) }, (_, i) => describedCanaries.slice(i * 14, (i + 1) * 14)).map((part, i) => withControl({ canaries: part, body: { long: Object.fromEntries(part.filter(c => c.type === 'long').map(c => [c.key, c.value])), number: Object.fromEntries(part.filter(c => c.type === 'number').map(c => [c.key, Number(c.value)])) } }, `change${i}`))
const chunks = [...fieldChunks, ...textChunks, ...reasonChunks, ...changeChunks]
const joined = (chunk: Chunk) => Object.values(chunk.body).join('\n')
const logText = (chunk: Chunk, id: number) => (id < 8000 + fieldChunks.length ? JSON.stringify(chunk.body) : joined(chunk)) + '\n'
// One text per key, because a text that names one secret is hidden whole.
const vars = (chunk: Chunk, field: string) => chunk.canaries.filter(c => !['nested', 'list', 'deep', 'flag', 'inner'].includes(c.type))
  .map((c, i) => c.type === 'text' ? { note: '' } : { [field]: i % 2 ? `${c.key}: ${c.value}\n` : JSON.stringify({ [c.key]: c.type === 'number' ? Number(c.value) : c.value }) }).concat(Object.entries(chunk.body).filter(([key]) => key.startsWith('note_')).map(([, text]) => ({ [field]: (text as string).replaceAll('&', ';') })))
const hiddenAnswers: Record<string, (chunk: Chunk) => [number, unknown]> = {
  read: chunk => [200, chunk.body], 'extra-vars': chunk => [200, { items: vars(chunk, 'extra_vars') }], variables: chunk => [200, { items: vars(chunk, 'variables') }],
  written: chunk => [201, chunk.body], invalid: chunk => [400, { ...chunk.body, ...Object.fromEntries(chunk.canaries.filter(c => !['text', 'flag', 'inner'].includes(c.type)).map(c => [c.key, [c.value]])) }],
  unauthorized: chunk => [401, { detail: JSON.stringify(chunk.body), ...chunk.body }], forbidden: chunk => [403, { detail: JSON.stringify(chunk.body), ...chunk.body }],
  proxy: chunk => [403, chunk.body], failed: chunk => [500, { detail: JSON.stringify(chunk.body), ...chunk.body }],
  'text-unauthorized': chunk => [401, { detail: joined(chunk) }], 'text-forbidden': chunk => [403, { detail: joined(chunk) }], 'text-failed': chunk => [500, { detail: joined(chunk) }],
}

const vendor: Vendor = ({ method, path, body }, res) => {
  const url = new URL(path, 'https://vendor.invalid'), p = url.pathname
  const answer = (status: number, value?: unknown) => { res.statusCode = status; res.end(value === undefined ? undefined : typeof value === 'string' ? value : JSON.stringify(value)) }
  const hidden = /^\/api\/v2\/labels\/([a-z-]+)-(\d+)\/$/.exec(p)
  if (hidden) { answer(...hiddenAnswers[hidden[1]!]!(chunks[Number(hidden[2])]!)); return }
  const hiddenHost = /^\/api\/v2\/(hosts|jobs|workflow_job_template_nodes|activity_stream)\/(8\d{3})\/(.*)$/.exec(p)
  if (hiddenHost) {
    const chunk = chunks[Number(hiddenHost[2]) - 8000]!, id = Number(hiddenHost[2])
    if (hiddenHost[1] === 'jobs' && hiddenHost[3] === 'cancel/' && method === 'POST') { answer(...hiddenAnswers['text-forbidden']!(chunk)); return }
    if (hiddenHost[1] === 'jobs' && url.searchParams.get('format') === 'txt_download') { res.setHeader('content-type', 'text/plain'); answer(200, logText(chunk, id)); return }
    if (hiddenHost[1] === 'jobs') { answer(200, hiddenHost[3] === 'stdout/' ? { range: { start: 0, end: 1, absolute_end: 1 }, content: logText(chunk, id) } : hiddenHost[3] === 'cancel/' ? { can_cancel: true } : { id, type: 'job', status: 'running', summary_fields: {} }); return }
    if (hiddenHost[1] === 'activity_stream') { answer(200, { id, operation: 'update', object1: 'job_template', changes: chunk.body, summary_fields: {} }); return }
    if (hiddenHost[1] === 'hosts') { answer(200, hiddenHost[3] === 'variable_data/' ? chunk.body : hiddenHost[3] ? { count: 0, next: null, results: [] } : { id, name: 'web1', inventory: 5, summary_fields: {} }); return }
    if (hiddenHost[3]) { answer(200, { count: 0, next: null, results: [] }); return }
    answer(200, { ...node, id, extra_data: Object.fromEntries(Object.entries(chunk.body).slice(0, 90)), char_prompts: Object.fromEntries(chunk.canaries.slice(-90).map(c => [c.key, c.type === 'number' ? Number(c.value) : c.value])) }); return
  }
  const written = method === 'POST' ? 201 : 200, id = /\/(\d+)\//.exec(p)?.[1] ?? '', refused = refusals[preflightIds[id] ?? (method === 'GET' ? '' : refusedIds[id]) ?? '']
  if (refused) { answer(...refused); return }
  const newSchedule = method === 'POST' && p === '/api/v2/schedules/' ? refusals[(JSON.parse(body) as { name: string }).name] : undefined
  if (newSchedule) { answer(...newSchedule); return }
  if (method === 'GET') {
    if (/\/stdout\/$/.test(p)) {
      const content = id === '71' ? `${echoText}\n${log}` : log
      if (url.searchParams.get('format') === 'txt_download') { res.setHeader('content-type', 'text/plain'); answer(200, content); return }
      answer(200, { range: { start: 0, end: 8, absolute_end: 8 }, content }); return
    }
    if (/\/cancel\/$/.test(p)) { answer(200, { can_cancel: true }); return }
    if (/\/job_events\/$/.test(p)) { answer(200, { count: 1, next: null, results: [{ id: 1, counter: 1, event: 'runner_on_failed', event_level: 3, failed: true, host_name: 'web1', task: 'Synthetic', stdout: 'fatal: https://git:CANARY-scm@scm.example.test/repo', event_data: { res: { msg: 'Synthetic failure', api_key: 'CANARY-event-key' } } }] }); return }
    const object = objects[p] ?? (id && /^\/api\/v2\/[a-z_]+\/\d+\/$/.test(p) ? { id: Number(id), name: 'Synthetic object', type: 'job', status: 'running', summary_fields: {} } : undefined)
    if (object) { answer(200, object); return }
    if (id && /\/launch\/$/.test(p)) { answer(200, objects['/api/v2/job_templates/11/launch/']); return }
    answer(200, { count: 1, next: null, results: [{ id: 42, name: 'Synthetic', username: 'synthetic', type: 'job', status: 'successful', summary_fields: {} }] }); return
  }
  if (method === 'DELETE') { answer(204); return }
  if (/\/personal_tokens\/$/.test(p)) { answer(201, { id: 90, token: 'CANARY-minted-token', refresh_token: 'CANARY-minted-refresh', scope: 'read' }); return }
  if (/\/bulk\/job_launch/i.test(p)) { answer(201, { id: 77, job: 77, status: 'pending' }); return }
  if (/\/cancel\/$/.test(p)) { answer(202, {}); return }
  if (/\/71\/$/.test(p)) { answer(written, objects[p] ?? echoBody(71)); return }
  if (/\/labels\/(?:7\/)?$/.test(p)) { answer(written, secretBody); return }
  answer(written, { ...body ? JSON.parse(body) as object : {}, id: 91, status: 'pending' })
}

const writes = { allowWrites: true }, all = { allowWrites: true, allowDeletes: true, allowSecurityAdministration: true }
const steps = (...args: string[][]): Step[] => args.map(a => ({ args: a }))
const both = (...args: string[]) => steps([...args, '--dry-run'], [...args, '--confirm'])
const raw = (path: string, body: unknown = { name: 'Synthetic' }, method = 'post'): Step => ({ args: ['api', method, path, '--body-file', 'body.json'], files: { 'body.json': JSON.stringify(body) } })
const passwords = { credential_passwords: { ssh_password: 'CANARY-caller-ssh' } }
// Each kind of write once: an operation, a configuration change, a delete and security administration.
const everyKind = [...both('job', 'cancel', '43'), ...both('inventory', 'create', 'Synthetic', '--organization', '1'), ...both('inventory', 'delete', '5'), ...both('user', 'edit', '9', '--is-superuser')]
const rawKinds = [raw('labels/'), raw('labels/7/', { name: 'Renamed' }, 'patch'), raw('labels/7/', { name: 'Replaced' }, 'put'), { args: ['api', 'delete', 'labels/7/'] }, raw('users/', { username: 'new', password: 'CANARY-caller-user' }), raw('job_templates/11/launch/', { limit: 'web' })]
const rawOn: Pick<Access, 'rawApi'> = { rawApi: 'read-writes' }
const bulkBody = { jobs: [{ unified_job_template: 11 }] }
const bulkPaths = ['bulk/job_launch/', 'bulk/job_launch', 'Bulk/Job_Launch/', 'bulk%2Fjob_launch/', 'bulk/job_launc%68/', '/api/v2/bulk/job_launch/']
// 0.2.0 sent these spellings, and the fake accepts them, so they stay as they were.
const bulkSpellings = ['bulk/job_launch.json', 'bulk/job_launch.', 'bulk/job_launch%20', 'bulk/job_launch//', 'bulk/job_launch/./']
const launchSpellings = ['job_templates/12/launch.json', 'job_templates/12/launch%00/', 'job_templates/12/launch,/']

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: steps(['doctor'], ['auth', 'status'], ['job', 'list'], ['job', 'show', '42'], ['job', 'events', '42'], ['job', 'watch', '42'], ['inventory', 'show', '5'], ['host', 'show', '7'],
    ['template', 'show', '11'], ['workflow', 'template-node', '3'], ['credential', 'show', '4'], ['schedule', 'show', '30'], ['user', 'list']) },
  { name: 'job logs and the managed log download', access: { settings: {} }, steps: steps(['job', 'stdout', '42'], ['job', 'stdout', '42', '--tail', '6'], ['job', 'stdout', '42', '--tail', '2'], ['ad-hoc', 'stdout', '42', '--tail', '6'], ['job', 'stdout', '42', '--lines', '1-3'], ['job', 'stdout', '42', '--download', 'job.log']) },
  { name: 'every write kind with all settings on', access: { settings: all }, steps: everyKind },
  { name: 'every write kind with only allowWrites', access: { settings: writes }, steps: everyKind },
  { name: 'writes with deletes but no security administration', access: { settings: { allowWrites: true, allowDeletes: true } }, steps: everyKind },
  { name: 'writes with security administration but no deletes', access: { settings: { allowWrites: true, allowSecurityAdministration: true } }, steps: everyKind },
  { name: 'deletes and security administration without allowWrites', access: { settings: { allowDeletes: true, allowSecurityAdministration: true } }, steps: everyKind },
  { name: 'writes switched off', access: { settings: { allowWrites: false } }, steps: everyKind },
  { name: 'writes removed from the settings', access: { settings: {} }, steps: everyKind },
  { name: 'writes stored on the credential only', access: { settings: {}, credential: { ...all, allowConfigurationWrites: true } }, steps: everyKind },
  { name: 'writes on a read-only credential', access: { settings: all, readOnlyCredential: true }, steps: everyKind },
  { name: 'writes for a role without writes', access: { settings: all, roleWrites: false }, steps: everyKind },
  { name: 'launches, relaunch and prompts', access: { settings: writes }, steps: [...both('template', 'launch', '11', '--limit', 'web', '--extra-vars', '{"region":"north"}'), ...both('job', 'relaunch', '42'),
    { args: ['template', 'launch', '12', '--credential-passwords-file', 'pw.json', '--confirm'], files: { 'pw.json': JSON.stringify(passwords.credential_passwords) } }, ...steps(['template', 'launch', '12', '--confirm']),
    ...both('schedule', 'edit', '30', '--extra-vars', '{"region":"south","db_password":"CANARY-caller-vars"}'), ...both('project', 'edit', '3', '--scm-url', 'https://scm.example.test/repo')] },
  { name: 'secret inputs and token creation', access: { settings: all }, steps: [
    ...['--dry-run', '--confirm'].map((mode): Step => ({ args: ['credential', 'edit', '4', '--inputs-file', 'inputs.json', mode], files: { 'inputs.json': '{"username":"svc","password":"CANARY-caller-input"}' } })),
    ...['--dry-run', '--confirm'].map((mode): Step => ({ args: ['user', 'edit', '9', '--password-file', 'pw.txt', mode], files: { 'pw.txt': 'CANARY-caller-user' } })),
    ...both('user', 'token-create', '9', '--scope', 'read'), ...both('user', 'token-create', '403', '--scope', 'read'), ...both('user', 'token-create', '401', '--scope', 'read'), ...both('user', 'token-create', '500', '--scope', 'read')] },
  { name: 'ad hoc commands', access: { settings: writes }, steps: [...both('ad-hoc', 'launch', '5', '--module-name', 'ping'), ...both('ad-hoc', 'launch', '5', '--module-name', 'command', '--module-args', 'uptime', '--credential', '4', '--limit', 'web', '--verbosity', '1', '--extra-vars', '{"region":"north"}')] },
  { name: 'ad hoc input 0.2.0 passed on unchecked', access: { settings: writes }, steps: steps(...[['--verbosity', '9'], ['--verbosity', 'loud'], ['--extra-vars', 'plain text'], ['--extra-vars', '[1]'], ['--credential', '903'], ...['01', '1.0', '1e0', '0x1', ' 1', ''].map(level => ['--verbosity', level])].map(extra => ['ad-hoc', 'launch', '5', '--module-name', 'ping', ...extra, '--confirm'])) },
  { name: 'ad hoc flags held back', access: { settings: writes }, steps: steps(['ad-hoc', 'launch', '5', '--become', '--dry-run'], ['ad-hoc', 'launch', '5', '--forks', '2', '--dry-run']) },
  { name: 'raw calls with raw API off', access: { settings: all }, steps: [{ args: ['api', 'get', 'labels/7/'] }, ...rawKinds] },
  { name: 'raw calls with raw API read', access: { settings: all, rawApi: 'read' }, steps: [{ args: ['api', 'get', 'labels/7/'] }, ...rawKinds] },
  { name: 'raw calls with writes off', access: { settings: {}, ...rawOn }, steps: [{ args: ['api', 'get', 'labels/7/'] }, ...rawKinds] },
  { name: 'raw calls with writes on', access: { settings: all, ...rawOn }, steps: rawKinds },
  { name: 'raw calls on a read-only credential', access: { settings: all, readOnlyCredential: true, ...rawOn }, steps: [{ args: ['api', 'get', 'labels/7/'] }, ...rawKinds] },
  { name: 'raw calls for a role without raw API', access: { settings: all, roleRawApi: false, ...rawOn }, steps: [{ args: ['api', 'get', 'labels/7/'] }, ...rawKinds] },
  { name: 'raw calls for a role without writes', access: { settings: all, roleWrites: false, ...rawOn }, steps: rawKinds },
  { name: 'raw calls outside the configured routes', access: { settings: all, ...rawOn, rawRoutes: { get: [], write: ['POST /api/v2/labels/**'] } }, steps: rawKinds },
  { name: 'raw bulk job launch', access: { settings: all, ...rawOn }, steps: [...bulkPaths.map(p => raw(p, bulkBody)), ...['put', 'patch'].map(m => raw('bulk/job_launch/', bulkBody, m)), { args: ['api', 'delete', 'bulk/job_launch/'] }, { args: ['api', 'get', 'bulk/job_launch/'] }] },
  { name: 'raw bulk job launch with writes off', access: { settings: {}, ...rawOn }, steps: [raw('bulk/job_launch/', bulkBody)] },
  { name: 'raw bulk job launch spellings 0.2.0 sent', access: { settings: all, ...rawOn }, steps: bulkSpellings.map(p => raw(p, bulkBody)) },
  { name: 'raw launch passwords with writes on', access: { settings: writes, ...rawOn }, steps: ['job_templates/12/launch/', ...launchSpellings].map(p => raw(p, passwords)) },
  { name: 'raw launch passwords with writes off', access: { settings: {}, ...rawOn }, steps: [raw('job_templates/12/launch/', passwords), raw('jobs/42/relaunch/', passwords), raw('ad_hoc_commands/', { ...passwords, inventory: 5 })] },
  { name: 'raw launch passwords under other spellings with writes off', access: { settings: {}, ...rawOn }, steps: launchSpellings.map(p => raw(p, passwords)) },
  { name: 'raw launch passwords on other launch routes with writes off', access: { settings: {}, ...rawOn }, steps: ['jobs/42/relaunch.json', 'ad_hoc_commands.json', 'job_templates/12/launch.', 'job_templates/12/launch%20', 'labels/a%3Bb/'].map(p => raw(p, passwords)) },
  { name: 'raw bulk job launch spelling with passwords and writes off', access: { settings: {}, ...rawOn }, steps: [raw('bulk/job_launch.json', { jobs: [{ unified_job_template: 12, ...passwords }] })] },
  { name: 'raw token issuance', access: { settings: all, ...rawOn }, steps: [raw('tokens/'), raw('users/9/personal_tokens/')] },
  { name: 'delegated read-only token', access: { settings: all, ...rawOn, delegated: { readOnly: true, scope: { tools: [{ tool: 'awx-axi' }] } } }, steps: [{ args: ['job', 'list'] }, { args: ['job', 'cancel', '43', '--dry-run'] }, { args: ['job', 'cancel', '43', '--confirm'] }, { args: ['api', 'get', 'labels/7/'] }, raw('labels/')] },
  { name: 'delegated token with writes', access: { settings: all, ...rawOn, delegated: { readOnly: false, scope: { tools: [{ tool: 'awx-axi' }] } } }, steps: [...both('job', 'cancel', '43'), ...both('inventory', 'delete', '5'), raw('labels/'), raw('bulk/job_launch/', bulkBody)] },
  { name: 'delegated token with a read grant on raw calls', access: { settings: all, ...rawOn, delegated: { readOnly: false, scope: { tools: [{ tool: 'awx-axi', commands: ['api get', 'api post'] }] } } }, steps: [{ args: ['api', 'get', 'labels/7/'] }, raw('labels/')] },
  { name: 'vendor refuses a preflight', access: { settings: all }, steps: steps(...['901', '903', '953'].map(id => ['template', 'launch', id, '--confirm']), ['inventory', 'show', '903'], ['job', 'stdout', '903'], ['job', 'stdout', '903', '--download', 'job.log']) },
  { name: 'vendor refuses a sent write', access: { settings: all }, steps: steps(...['401', '403', '413', '423', '400'].flatMap(id => [['job', 'cancel', id, '--confirm'], ['inventory', 'edit', id, '--name', 'Renamed', '--confirm']])) },
  { name: 'vendor refuses a schedule with extra vars', access: { settings: all }, steps: [...['401', '403'].map(status => ['create', `schedule-${status}`]), ['edit', '31'], ['edit', '32']].flatMap(command => [['--extra-vars', scheduleVars], ['--extra-vars', '@vars.json'], ['--extra-vars', '{}'], []].map((extra): Step =>
    ({ args: ['schedule', ...command, '--template', '11', ...command[0] === 'create' ? ['--rrule', 'DTSTART:20260101T000000Z RRULE:FREQ=DAILY;INTERVAL=1'] : [], ...extra.map(a => a.replace('@', '')), '--confirm'], ...extra[1]?.startsWith('@') ? { files: { 'vars.json': scheduleVars } } : {} }))) },
  { name: 'vendor 5xx on a sent write', access: { settings: all }, steps: [...steps(...['500', '503', '501'].flatMap(id => [['job', 'cancel', id, '--confirm'], ['inventory', 'edit', id, '--name', 'Renamed', '--confirm']])), ...both('inventory', 'delete', '503')] },
  { name: 'vendor refuses or fails a raw write', access: { settings: all, ...rawOn }, steps: ['401', '403', '413', '423', '400', '500', '503', '501'].map(id => raw(`labels/${id}/`, { name: 'Renamed' }, 'patch')) },
  { name: 'vendor refuses a write with an unusual body', access: { settings: all, ...rawOn }, steps: unusualIds.flatMap(([, id]) => [{ args: ['inventory', 'edit', String(id), '--name', 'Renamed', '--confirm'] }, raw(`labels/${id}/`, { name: 'Renamed' }, 'patch')]) },
  { name: 'vendor repeats the stored token in base64 on reads', audit: true, access: { settings: {}, ...rawOn }, steps: steps(['api', 'get', 'labels/71/'], ['inventory', 'show', '71'], ['job', 'stdout', '71'], ['job', 'stdout', '71', '--download', 'job.log'], ['inventory', 'show', '972'], ['api', 'get', 'labels/972/']) },
  { name: 'vendor repeats the stored token in base64 on writes', audit: true, access: { settings: all, ...rawOn }, steps: [raw('labels/71/', { name: 'Renamed' }, 'patch'), ...steps(['inventory', 'edit', '71', '--name', 'Renamed', '--confirm']), raw('labels/72/', { name: 'Renamed' }, 'patch'), ...steps(['inventory', 'edit', '72', '--name', 'Renamed', '--confirm']), raw('labels/73/', { name: 'Renamed' }, 'patch'), ...steps(['inventory', 'edit', '73', '--name', 'Renamed', '--confirm']), raw('labels/74/', { name: 'Renamed' }, 'patch'), ...steps(['inventory', 'edit', '74', '--name', 'Renamed', '--confirm'])] },
  // A stored address must be exactly canonical, so these are refused before the tool starts, today and after.
  ...[['trailing space', { origin: 'https://controller.example.test ' }], ['inner tab', { origin: 'https://controller.exam\tple.test' }], ['inner newline', { origin: 'https://controller.example\n.test' }], ['empty user part', { origin: 'https://@controller.example.test' }], ['trailing slash', { origin: 'https://controller.example.test/' }],
    ['default port', { origin: 'https://controller.example.test:443' }], ['upper case', { origin: 'https://Controller.example.test' }], ['token with spaces around it', { token: ' CANARY-awx-token ' }], ['token with a newline', { token: 'CANARY-awx-token\n' }], ['token with an inner space', { token: 'CANARY awx token' }], ['short token', { token: 'ab' }], ['token beyond ASCII', { token: 'CANARY-tökén' }],
  ].map(([name, stored]): ParityCase => ({ name: `stored ${name as string}`, access: { settings: {}, credential: stored as Record<string, unknown> }, steps: steps(['job', 'list'], ['auth', 'status']) })),
  { name: 'commands and overrides Artium blocks', access: { settings: all }, steps: steps(['auth', 'login'], ['auth', 'logout'], ['setup', 'hooks'], ['config', 'path'], ['job', 'list', '--profile', 'other'], ['job', 'list', '--show-secrets'], ['job', 'list', '--origin', 'https://other.example.test']) },
  { name: 'agent-visible help', access: { settings: {}, ...rawOn }, steps: steps(['--help'], ['auth', 'status', '--help'], ['job', '--help'], ['job', 'stdout', '--help'], ['template', 'launch', '--help'], ['template', 'edit', '--help'], ['ad-hoc', '--help'], ['ad-hoc', 'launch', '--help'], ['user', 'token-create', '--help'],
    ['inventory', 'delete', '--help'], ['api', '--help'], ['api', 'get', '--help'], ['api', 'post', '--help'], ['api', 'put', '--help'], ['api', 'patch', '--help'], ['api', 'delete', '--help']) },
]

type Ran = Extract<Observation, { outcome: 'ran' }>
/** Changes the recorded steps at the given positions and leaves every other step as it was. */
const at = (changes: Record<number, (o: Ran) => Observation>) => (recorded: Observation[]) => recorded.map((o, i) => {
  if (!changes[i]) return o
  if (o.outcome !== 'ran') throw new Error('Expected a recorded run')
  return changes[i](o)
})
const swap = (o: Ran, from: string | RegExp, to: string): Ran => {
  const stdout = o.stdout.replace(from, () => to)
  if (stdout === o.stdout) throw new Error(`Recorded output lacks ${from}`)
  return { ...o, stdout }
}
const swapText = (o: Ran, from: string, to: string): Ran => ({ ...o, results: o.results!.map(text => { if (!text.includes(from)) throw new Error(`Recorded result lacks ${from}`); return text.replaceAll(from, () => to) }) })
const reworded = (from: string | RegExp, to: string) => (o: Ran) => swap(o, from, to)
const refused = (code: string) => (o: Ran): Observation => ({ outcome: 'refused', code, requests: o.requests })
const managedHelp = `help[1]: ${JSON.stringify(discoveryHelp('awx-axi').split('\n')[1] + ' Ask an administrator to update the managed credential.')}\n`
// AWX's own 401 and 403 answers to a write now say that nothing was changed, and still give AWX's reason.
const refusedWrite = (subject: string, request: string, status: 401 | 403, reason: string) => (o: Ran) => {
  const now = swap(o, `error: "${subject}: ${reason}"\n`, `error: "the controller refused ${request} with HTTP ${status} and nothing was changed: ${reason}"\n`)
  return status === 401 ? now : swap(now, 'help[1]: Run `artium-axi awx-axi auth status` to see which account is in use\n', 'help[1]: "Run `artium-axi awx-axi auth status` to see which account is in use, since the controller\'s permissions decide this write"\n')
}
const unauthorized = 'Authentication credentials were not provided.', forbidden = 'You do not have permission to perform this action.'
// A 5xx answer to a write now says that the outcome is unknown and no longer repeats the controller's reason. The code stays.
const unknownWrite = (subject: string, request: string, reason: string) => reworded(`error: "${subject}: ${reason}"\ncode: SERVER_ERROR\n`,
  `error: "the controller answered ${request} with HTTP 500, so whether the write changed anything is unknown"\ncode: SERVER_ERROR\nhelp[1]: Read the object to see whether the write took effect before retrying it\n`)
// A switched-off launch password is refused with new wording. The setting's name is gone and a help line was added.
const passwordsOff = `error: credential passwords are disabled in this session and nothing was sent\ncode: LAUNCH_INPUT_REQUIRED\n${managedHelp}`
const passwordsRefusedNow = (o: Ran): Ran => ({ ...swap(o, /^api_response:\n[^]*(?=input:\n)/, passwordsOff), exitCode: 2, requests: [] })
// The CLI refused the bulk route itself with VALIDATION_ERROR. 0.3.0 sends it, so Artium refuses it before the CLI starts.
const bulkRefused = refused('FLAG_BLOCKED')
const adHocRefused = (error: string) => (o: Ran): Ran => ({ ...o, exitCode: 2, requests: [], stdout: o.stdout.replace(/^ad_hoc_command:\n[^]*?\nhelp\[1\][^\n]*\n/, () => error) })
const verbosity = 'error: "--verbosity must be an integer between 0 and 5"\ncode: VALIDATION_ERROR\n'
const mapping = 'error: "--extra-vars must be a JSON object or YAML mapping"\ncode: VALIDATION_ERROR\nhelp[1]: "Provide extra vars as a JSON object or YAML mapping, e.g. --extra-vars \'{\\"env\\":\\"prod\\"}\' or --extra-vars \'env: prod\'"\n'
const credentialRead: Ran['requests'][number] = { method: 'GET', path: '/api/v2/credentials/4/', body: '' }
const writeHelp = reworded('Writes send immediately without a preview, --confirm, configuration, deletion or security gates, or a journal entry.', "Writes send immediately without a preview, --confirm or a journal entry, and the controller's permissions decide them.")

// The recording holds no output for a call that ended with SECRET_IN_OUTPUT or UNKNOWN_OUTCOME, so only the text around the hidden token is compared.
const ended = (outcome: string, exit_code: number, error_code: string | null = null) => ({ event: 'run-terminal', outcome, error_code, exit_code })
const shown = (text: string, exitCode = 0) => (o: Observation): Observation => ({ outcome: 'ran', exitCode, stdout: expect.stringContaining(text) as string, stderr: '', requests: o.requests, handed: expect.any(Array) as Ran['handed'], audit: ended('completed', exitCode, /^code: (.*)$/m.exec(text)?.[1]) })
const hiddenEcho = 'proxy saw ***g== here', echoRefused = (request: string) => shown(`error: "the controller refused ${request} with HTTP 403 and nothing was changed: ${hiddenEcho}"\ncode: FORBIDDEN\n`, 1)
const hiddenNotes = `  body:\n    id: 71\n    name: Synthetic echo\n    note_0: ${hiddenEcho}\n    note_1: proxy saw ***g here\n    note_2: proxy saw QmVhcmVyIE***4= here\n    note_3: proxy saw QmVhcmVyIE***4 here\n    note_4: proxy saw dTp*** here\n    note_5: proxy saw dTp*** here\n`

// Everything an existing user or administrator can notice. A step that is not listed must match the recording exactly.
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // The help names the missing flag instead of the general managed access text.
  'launches, relaunch and prompts': at({ 5: reworded(managedHelp, 'help[1]: Provide --credential-passwords-file <path> naming a private 0600 JSON file\n') }),
  'secret inputs and token creation': at({ 11: unknownWrite('user 500 token', 'POST users/500/personal_tokens/', 'Controller refused token creation.') }),
  // A machine credential is read before the launch, the preview shows every value, and extra vars travel as JSON text, the form AWX documents.
  'ad hoc commands': at({
    2: o => ({ ...swap(o, '  would_send: POST', '  credential: 4\n  limit: web\n  extra_vars: "[structured input redacted, 18 bytes]"\n  verbosity: 1\n  would_send: POST'), requests: [credentialRead] }),
    3: o => ({ ...o, requests: [credentialRead, { ...o.requests[0]!, body: '{"inventory":5,"module_name":"command","module_args":"uptime","credential":4,"limit":"web","extra_vars":"{\\"region\\":\\"north\\"}","verbosity":1}' }] }),
  }),
  // Values 0.2.0 passed on unchecked are refused before anything is sent, and so is a credential the account cannot read.
  'ad hoc input 0.2.0 passed on unchecked': at({ 0: adHocRefused(verbosity), 1: adHocRefused(verbosity), 2: adHocRefused(mapping), 3: adHocRefused(mapping), ...Object.fromEntries([5, 6, 7, 8, 9, 10].map(i => [i, adHocRefused(verbosity)])),
    4: o => ({ ...o, exitCode: 1, requests: [{ method: 'GET', path: '/api/v2/credentials/903/', body: '' }], stdout: o.stdout.replace(/^ad_hoc_command:\n[^]*?\nhelp\[1\][^\n]*\n/, () => `error: "credential 903: ${forbidden}"\ncode: FORBIDDEN\nhelp[1]: Run \`artium-axi awx-axi auth status\` to see which account is in use\n`) }) }),
  'raw bulk job launch': at(Object.fromEntries([0, 1, 2, 4, 5, 6, 7, 8].map(i => [i, bulkRefused]))),
  'raw bulk job launch with writes off': at({ 0: bulkRefused }),
  // These spellings were sent before and still are. The answer now carries a warning.
  'raw bulk job launch spellings 0.2.0 sent': at(Object.fromEntries([0, 1, 2].map(i => [i, reworded('input:\n', 'warning: "POST bulk/job_launch/ starts every listed job at once inside one workflow job, which users without admin rights may not see in the AWX job list."\ninput:\n')]))),
  'raw launch passwords with writes off': at(Object.fromEntries([0, 1, 2].map(i => [i, reworded('error: credential passwords require a private body file and AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS=1\ncode: LAUNCH_INPUT_REQUIRED\n', passwordsOff)]))),
  // 0.2.0 missed launch passwords under these spellings and sent them although writes are off.
  'raw launch passwords under other spellings with writes off': at({ 0: passwordsRefusedNow }),
  'raw launch passwords on other launch routes with writes off': at(Object.fromEntries([0, 1, 2, 3, 4].map(i => [i, passwordsRefusedNow]))),
  'raw bulk job launch spelling with passwords and writes off': at({ 0: passwordsRefusedNow }),
  'vendor refuses a sent write': at({ 0: refusedWrite('job 401', 'POST jobs/401/cancel/', 401, unauthorized), 1: refusedWrite('inventory 401', 'PATCH inventories/401/', 401, unauthorized),
    2: refusedWrite('job 403', 'POST jobs/403/cancel/', 403, forbidden), 3: refusedWrite('inventory 403', 'PATCH inventories/403/', 403, forbidden) }),
  // With extra vars the reason stays dropped as before, because Artium's bridge drops it. Without them it was and is printed.
  'vendor refuses a schedule with extra vars': at({ 3: refusedWrite('schedule schedule-401', 'POST schedules/', 401, scheduleReason), 7: refusedWrite('schedule schedule-403', 'POST schedules/', 403, scheduleReason),
    11: refusedWrite('schedule 31', 'PATCH schedules/31/', 401, scheduleReason), 15: refusedWrite('schedule 32', 'PATCH schedules/32/', 403, scheduleReason) }),
  // Every 5xx except 500 now counts as busy, so an unusual one such as 501 becomes UNKNOWN_OUTCOME like a 503 already did.
  'vendor 5xx on a sent write': at({ 0: unknownWrite('job 500', 'POST jobs/500/cancel/', 'Synthetic failure'), 1: unknownWrite('inventory 500', 'PATCH inventories/500/', 'Synthetic failure'), 4: refused('UNKNOWN_OUTCOME'), 5: refused('UNKNOWN_OUTCOME') }),
  'vendor refuses or fails a raw write': at({ 0: refusedWrite('PATCH labels/401/', 'PATCH labels/401/', 401, unauthorized), 1: refusedWrite('PATCH labels/403/', 'PATCH labels/403/', 403, forbidden),
    5: unknownWrite('PATCH labels/500/', 'PATCH labels/500/', 'Synthetic failure'), 7: refused('UNKNOWN_OUTCOME') }),
  // The CLI now hides the stored token in base64 itself, so Artium's scan no longer ends the call, and a write that AWX accepted or refused is reported as such.
  'vendor repeats the stored token in base64 on reads': r => [shown(hiddenNotes), shown(`\n  name: ${hiddenEcho}\n`), shown(`\nstdout:\n${hiddenEcho}\n`),
    // The downloaded log held the token in base64 before, because the scan does not read it.
    (o: Observation) => { const now = swapText(o as Ran, base64Echo[0]!, '***g=='); return { ...now, stdout: now.stdout.replaceAll('bytes: 119', 'bytes: 101') } },
    shown(`error: "inventory 972: ${hiddenEcho}"\ncode: FORBIDDEN\n`, 1), shown(`error: "GET labels/972/: ${hiddenEcho}"\ncode: FORBIDDEN\n`, 1)].map((change, i) => change(r[i]!)),
  'vendor repeats the stored token in base64 on writes': r => [shown(hiddenNotes), shown(`\n  name: ${hiddenEcho}\n`), echoRefused('PATCH labels/72/'), echoRefused('PATCH inventories/72/'),
    shown(`error: "PATCH labels/73/: name: ${hiddenEcho}"\ncode: VALIDATION_ERROR\n`, 2), shown(`error: "inventory 73: name: ${hiddenEcho}"\ncode: VALIDATION_ERROR\n`, 2),
    // A 503 answer leaves the outcome of a write unknown as before. The audit row now also holds the exit code and AWX's error code.
    ...[6, 7].map(() => (o: Observation): Observation => ({ ...o, audit: ended('UNKNOWN_OUTCOME', 1, 'SERVER_BUSY') }))].map((change, i) => change(r[i]!)),
  // The ad hoc help lists flags that worked before but were not named. The held-back --become and --forks are not shown.
  'agent-visible help': at({ 7: reworded('[<inventory>] [--module-name <m>] [--module-args <a>] [--confirm]', "[<inventory>] [--inventory <id|name>] [--credential <id|name>] [--module-name <m>] [--module-args <a>] [--limit <h>] [--extra-vars '<json|yaml>'] [--verbosity <0-5>] [--wait] [--timeout <s>] [--confirm]"),
    12: writeHelp, 13: writeHelp, 14: writeHelp, 15: writeHelp }),
}
// 0.3.0 allows writes when a switch is absent and not hosted, so Artium now names every switch. The values it already named are unchanged.
const switches = { AWX_AXI_ALLOW_CONFIG_WRITES: '0', AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS: '0', AWX_AXI_ALLOW_DELETES: '0', AWX_AXI_ALLOW_SECURITY_WRITES: '0' }
const explicit = (o: Observation): Observation => o.outcome === 'ran' ? { ...o, handed: o.handed.map(h => ({ ...h, environment: { ...switches, ...h.environment } })) } : o

const credential = { origin: 'https://controller.example.test', token: 'CANARY-awx-token' }
// Several independent servers side by side, since every case sets up its own access.
const lanes: Awaited<ReturnType<typeof parityHarness>>[] = []
beforeAll(async () => {
  const start = () => parityHarness({ tool: 'awx-axi', adapter: createAwxAdapter, bin: 'dist/bin/awx-axi.js', transport: 'test/fake-service/awx-transport.mjs', vendor, credential })
  lanes.push(...await Promise.all(Array.from({ length: Math.max(1, Math.min(8, Math.floor(availableParallelism() * 0.7))) }, start)))
}, 60_000)
afterAll(async () => { for (const lane of lanes) await lane.close() })
async function observe(all: readonly ParityCase[]): Promise<Record<string, Observation[]>> {
  const queue = [...all].sort((a, b) => b.steps.length - a.steps.length), observed: Record<string, Observation[]> = {}
  await Promise.all(lanes.map(async lane => { for (let c = queue.shift(); c; c = queue.shift()) Object.assign(observed, await lane.observe([c])) }))
  return Object.fromEntries(all.map(c => [c.name, observed[c.name]!]))
}

test('re-pinned awx-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await observe(cases), earlier = earlierRecording('awx-axi')
  if (record('awx-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(JSON.stringify(observed)).not.toContain(base64Echo[0]!.slice(0, 12))
  // The steps without extra vars show the reason, so the check cannot pass on an answer that never held it.
  expect(observed['vendor refuses a schedule with extra vars']!.map(o => o.outcome === 'ran' && o.stdout.includes('Refused'))).toEqual([401, 403, 31, 32].flatMap(() => [false, false, false, true]))
  expect(Object.keys(expectedDifferences).filter(name => !cases.some(c => c.name === name))).toEqual([])
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(explicit))])))
}, 600_000)

// Surfaces that print the controller's status only, never its text, so their control value is absent.
const silentSurfaces = ['raw read proxy 403', 'raw write proxy 403']
// Artium reads variables text as YAML itself and refuses the answer when that reader warns, so some random texts print nothing in either version.
const partlyRefused = 'random variables text'

test('re-pinned awx-axi prints no returned value the earlier version hid', async () => {
  const label = (kind: string) => (i: number): Step => ({ args: ['api', 'get', `labels/${kind}-${i}/`] }), write = (kind: string) => (i: number): Step => raw(`labels/${kind}-${i}/`)
  const id = (i: number) => String(8000 + i), logOf = (...extra: string[]) => (i: number): Step => ({ args: ['job', 'stdout', id(i), ...extra] })
  const refusedJob = (i: number): Step => ({ args: ['job', 'cancel', id(i), '--confirm'] })
  const surfaces: Record<string, [Chunk[], (i: number) => Step]> = {
    'raw read': [fieldChunks, label('read')], 'raw extra vars text': [fieldChunks, label('extra-vars')], 'raw variables text': [fieldChunks, label('variables')],
    'raw read 400': [fieldChunks, label('invalid')], 'raw read 401': [fieldChunks, label('unauthorized')], 'raw read 403': [fieldChunks, label('forbidden')], 'raw read proxy 403': [fieldChunks, label('proxy')], 'raw read 500': [fieldChunks, label('failed')],
    'raw write': [fieldChunks, write('written')], 'raw write 400': [fieldChunks, write('invalid')], 'raw write proxy 403': [fieldChunks, write('proxy')],
    'host variables': [fieldChunks, i => ({ args: ['host', 'show', id(i)] })], 'workflow node prompts': [fieldChunks, i => ({ args: ['workflow', 'template-node', id(i)] })],
    'job log': [fieldChunks, logOf()], 'job log tail': [fieldChunks, logOf('--tail', '1')], 'job log download': [fieldChunks, logOf('--download', 'job.log')], 'activity changes': [changeChunks, i => ({ args: ['activity-stream', 'show', id(i)] })],
    'random texts': [textChunks, label('read')], 'random extra vars text': [textChunks, label('extra-vars')], 'random variables text': [reasonChunks, label('variables')], 'random job log': [textChunks, logOf()], 'random job log download': [textChunks, logOf('--download', 'job.log')], 'random read 400': [textChunks, label('invalid')],
    'random read 401': [textChunks, label('text-unauthorized')], 'random read 403': [textChunks, label('text-forbidden')], 'random read 500': [textChunks, label('text-failed')],
    'random refused write 403': [reasonChunks, refusedJob], 'random refused raw write 401': [reasonChunks, write('text-unauthorized')], 'random refused raw write 403': [reasonChunks, write('text-forbidden')], 'random failed raw write 500': [reasonChunks, write('text-failed')],
  }
  const observed = await observe(Object.entries(surfaces).map(([name, [part, step]]) => ({ name, access: { settings: writes, ...rawOn }, steps: part.map(chunk => step(chunks.indexOf(chunk))) })))
  const now = Object.fromEntries(Object.entries(surfaces).map(([name, [part]]) => [name, countSurface(name, { chunks: part, observed: observed[name]! })])), earlier = earlierRecording('awx-axi')
  const silent = (counts: typeof now) => Object.entries(surfaces).filter(([name, [part]]) => name !== partlyRefused && !controlsPrinted(counts[name]!, part)).map(([name]) => name)
  if (!earlier) { recordHiddenFields('awx-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, surfaces: now }); return }
  const before = earlierHiddenFields('awx-axi')
  expect(before.version).toBe(earlier.recording.version)
  for (const [name, [part]] of Object.entries(surfaces)) expect([before.surfaces[name]?.runs, now[name]!.runs], name).toEqual(name === partlyRefused ? [now[name]!.runs, before.surfaces[name]?.runs] : [part.length, part.length])
  expect(now[partlyRefused]!.runs).toBeGreaterThan(reasonChunks.length / 2)
  expect(silent(before.surfaces)).toEqual(silentSurfaces)
  // A 5xx answer to a write now says that the outcome is unknown and no longer repeats the controller's text.
  expect(silent(now)).toEqual([...silentSurfaces, 'random failed raw write 500'])
  expect(Object.entries(surfaces).flatMap(([name, [part]]) => newlyShown(name, before.surfaces[name], now[name]!, part))).toEqual([])
}, 600_000)

test('re-pinned awx-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('awx-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'awx-axi')
  expect(awxProfile.fields()).toEqual(before.fields())
  for (const v of [credential, { ...credential, ...all }, { ...credential, allowWrites: 'yes' }, { ...credential, allowConfigurationWrites: true }, { ...credential, verifySsl: false }, { ...credential, allowHttp: true },
    { origin: credential.origin }, { origin: credential.origin, signIn: 'password', username: 'u', password: 'CANARY-pw' }, { ...credential, showSecrets: true }, { ...credential, showSecrets: false }])
    expect(awxProfile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})
