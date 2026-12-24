import { readFileSync, writeFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createFalconAdapter, falconProfile } from '../../src/server/adapters/falcon.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { earlierRecording, parityHarness, previewField, record, type Access, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'
import { randomSecretTexts, type ControlledChunk } from './random-secret-texts.js'

const device = 'a'.repeat(32), pid = `pid:${device}:42`, schema = '.typescript-build/src/axi-credential.schema.json'
const credential = { clientId: 'CANARY-falcon-client', clientSecret: 'CANARY-falcon-secret', region: 'us-2' }
const text64 = (value: string) => Buffer.from(value).toString('base64')

// Bodies a proxy or Falcon can send with a refusal, in Falcon's shape and in shapes the tool does not expect. Each holds text that looks like a secret.
const refusalText = 'refused password=CANARY-vendor-one token: CANARY-vendor-two Authorization: Bearer CANARY-vendor-three https://u:CANARY-vendor-four@synthetic.invalid/?sig=CANARY-vendor-five plain-visible'
const refusalBodies: Record<string, { type: string, body: string }> = {
  falcon: { type: 'application/json', body: JSON.stringify({ meta: { trace_id: 'synthetic-trace' }, errors: [{ code: 403, message: refusalText, api_key: 'CANARY-vendor-six' }] }) },
  text: { type: 'text/plain', body: refusalText },
  html: { type: 'text/html', body: `<html><body><p>${refusalText}</p><input name="password" value="CANARY-vendor-seven"></body></html>` },
  string: { type: 'application/json', body: JSON.stringify(refusalText) },
  cut: { type: 'application/json', body: `{"errors":[{"message":"${refusalText}","password":"CANARY-vendor-eight","token":"CANARY-ven` },
  list: { type: 'application/json', body: JSON.stringify([{ message: refusalText, secret: 'CANARY-vendor-nine' }, refusalText]) },
}

const fieldChunks: ControlledChunk[] = hiddenFieldChunks('F', 300).map((c, i) => { const control = `Fcontrol${i}visible`; return { ...c, control, body: { ...c.body, synthetic_control: control } } })
const textChunks = randomSecretTexts(20_261_224, 360, 60)
const generated: Record<string, ControlledChunk> = Object.fromEntries([...fieldChunks.map((c, i) => [`fields-${i}`, c]), ...textChunks.map((c, i) => [`texts-${i}`, c])])
// An answer that repeats the tool's own secret and token in base64, and the same answer with ordinary text in their place.
const echoes: Record<string, { basic: string, exact: string, sent: string }> = {
  'echo-plain': { basic: '[basic]', exact: '[exact]', sent: '[sent]' },
  'echo-encoded': { basic: `Basic ${text64(`${credential.clientId}:${credential.clientSecret}`)}`, exact: text64(credential.clientSecret), sent: text64('CANARY-falcon-token') },
}
const echoOf = (text: string) => { const name = /echo-(?:plain|encoded)/.exec(text)?.[0]; return name ? echoes[name] : undefined }
const statusOf = (text: string) => { const status = /status-(\d{3})/.exec(text)?.[1]; return status ? Number(status) : undefined }
const chunkOf = (text: string) => { const name = /(?:fields|texts)-\d+/.exec(text)?.[0]; return name ? generated[name] : undefined }

// The answers of a traffic exclusion removal, by address, and the mutation whose result the next status read shows.
const exclusions = ['192.0.2.10', '192.0.2.11', '192.0.2.12', '192.0.2.13', '192.0.2.15', '192.0.2.16', '192.0.2.17', '192.0.2.18', '192.0.2.201', '192.0.2.202', '192.0.2.206', ...[50, 52, 53, 54].map(n => `198.51.100.${n}`)]

const answer = (res: ServerResponse, status: number, body: unknown) => { res.statusCode = status; res.end(typeof body === 'string' ? body : JSON.stringify(body)) }
const refusal = (res: ServerResponse, path: string): boolean => {
  const match = /(401|403|500)-(falcon|text|html|string|cut|list)/.exec(path); if (!match) return false
  const { type, body } = refusalBodies[match[2]!]!
  res.setHeader('content-type', type); answer(res, Number(match[1]), body); return true
}
const vendorFake = (): Vendor => {
  let removedNow: string[] | undefined, rtrCommand = '', listUnavailable = false
  return ({ method, path, body }, res) => {
    const url = new URL(path, 'https://vendor.invalid'), p = url.pathname
    if (p === '/oauth2/token') {
      // Every tool process signs in once, so nothing carries over to the next one.
      removedNow = undefined; listUnavailable = false; rtrCommand = ''
      const id = new URLSearchParams(body).get('client_id') ?? '', refused = /^synthetic-refused-(401|403)$/.exec(id)
      if (refused) { answer(res, Number(refused[1]), refusalBodies.falcon!.body); return }
      answer(res, 201, { access_token: 'CANARY-falcon-token', token_type: 'bearer', expires_in: 1799 }); return
    }
    if (refusal(res, path)) return
    if (p.startsWith('/synthetic/')) {
      const printed = chunkOf(p)?.body ?? echoOf(p), status = statusOf(p)
      if (printed) { answer(res, status ?? 200, status ? { errors: [{ message: 'Synthetic refusal' }], ...printed } : { resources: [printed] }); return }
      if (status) { answer(res, status, { errors: [{ code: status, message: 'Synthetic outage' }] }); return }
      if (p.endsWith('/sent')) { answer(res, 200, { resources: [JSON.parse(body) as unknown] }); return }
      if (p.endsWith('/unavailable')) { answer(res, 503, { errors: [{ code: 503, message: 'Synthetic outage' }] }); return }
      if (p.endsWith('/dropped')) { res.socket?.destroy(); return }
      if (p.endsWith('/interrupted')) { res.writeHead(200, { 'content-length': '100' }); res.write('{"resources":['); setTimeout(() => res.socket?.destroy(), 50); return }
      if (p.endsWith('/redirect')) { res.writeHead(302, { location: 'https://vendor.invalid/elsewhere' }); res.end(); return }
      if (p.endsWith('/own-plain')) { answer(res, 200, { resources: [{ note: `x ${credential.clientSecret} y CANARY-falcon-token z` }] }); return }
      answer(res, 200, { meta: { trace_id: 'synthetic-trace' }, resources: [{ id: 'synthetic', password: 'CANARY-vendor-password', token: 'CANARY-vendor-token', enabled: true, uninstall_token: 'synthetic-uninstall', next_token: 'synthetic-page' }], echoed: method }); return
    }
    if (p === '/alerts/queries/alerts/v2') { const offset = Number(url.searchParams.get('offset') ?? 0); answer(res, 200, { resources: ['ind:synthetic:1', 'ind:synthetic:2'].slice(offset, offset + Number(url.searchParams.get('limit') ?? 100)), meta: { pagination: { offset, total: 2 } } }); return }
    if (p === '/alerts/entities/alerts/v2') {
      const ids = (JSON.parse(body) as { composite_ids: string[] }).composite_ids
      answer(res, 200, { resources: ids.map(id => {
        const chunk = chunkOf(id), echo = echoOf(id), line = chunk ? `${chunk.control} ${Object.values(chunk.body).filter(v => typeof v === 'string').join(' ')}` : echo ? Object.values(echo).join(' ') : `synthetic.exe --password=CANARY-vendor-line${id.includes('lengthy') ? ' synthetic'.repeat(200) : ''}`
        return { composite_id: id, severity: 70, severity_name: 'High', tactic: 'Discovery', technique: 'Synthetic', status: 'new', created_timestamp: '2026-01-01T00:00:00Z', device: { hostname: 'SYNTHETIC-HOST', device_id: device },
          ...chunk && !id.includes('described') ? {} : { description: line }, ...id.includes('described') ? {} : { cmdline: line }, user_name: 'synthetic-user', user_id: 'S-1-5-21-synthetic', logon_domain: 'SYNTHETIC', filename: 'synthetic.exe', filepath: '\\Device\\synthetic.exe', sha256: 'b'.repeat(64) }
      }) }); return
    }
    if (p === '/processes/entities/processes/v1') {
      const id = url.searchParams.get('ids')!, row = { process_id: id, process_id_local: '42', device_id: device, file_name: 'synthetic.exe', command_line: 'synthetic.exe --token=CANARY-vendor-line' }
      answer(res, 200, id === pid ? [row] : { meta: { trace_id: 'synthetic-trace' }, resources: [row], errors: [] }); return
    }
    if (p === '/installation-tokens/entities/tokens/v1') { answer(res, 200, { resources: [{ id: 'synthetic-installation-token', label: 'Synthetic', value: 'CANARY-vendor-installation', status: 'valid' }] }); return }
    if (p === '/discover/combined/applications/v1') { answer(res, 200, { resources: [{ id: 'synthetic-app', name: 'Synthetic', vendor: 'Synthetic', version: '1' }], meta: { pagination: { total: 1 } } }); return }
    if (p === '/real-time-response/queries/sessions/v1') { answer(res, 200, { resources: ['synthetic-session'], meta: { pagination: { total: 1, offset: 0 } } }); return }
    if (p === '/real-time-response/entities/sessions/GET/v1') { answer(res, 200, { resources: [{ id: 'synthetic-session', hostname: 'SYNTHETIC-HOST', user_id: 'synthetic-operator', created_at: '2026-01-01T00:00:00Z' }] }); return }
    if (p === '/humio/api/v1/repositories/search-all/queryjobs') { answer(res, 200, { id: 'synthetic-search' }); return }
    if (p.startsWith('/malquery/')) { answer(res, 200, { meta: { reqid: '11111111-1111-4111-8111-111111111111', status: 'done', pagination: { total: 1 } }, resources: [{ sha256: 'a'.repeat(64), family: 'synthetic', filetype: 'PE', filesize: 1 }] }); return }
    if (p === '/identity-protection/combined/graphql/v1') {
      const { query, variables } = JSON.parse(body) as { query: string, variables: { input?: { ipList?: string[] }, ips?: string[] } }
      if (refusal(res, query)) return
      const printed = chunkOf(query)?.body ?? echoOf(query), status = statusOf(query)
      if (printed || status) { answer(res, status ?? 200, status ? { errors: [{ message: 'Synthetic refusal' }], ...printed } : { data: { synthetic: printed } }); return }
      if (/repeated/.test(query)) { answer(res, 200, { data: { synthetic: (JSON.parse(body) as { variables: unknown }).variables } }); return }
      if (/removeFromTrafficInspectionExclusionList/.test(query)) {
        removedNow = variables.input?.ipList ?? variables.ips ?? []
        const typed = { __typename: 'SyntheticPayload' }, failed = /^198\.51\.100\.(5[0-4])$/.exec(removedNow[0] ?? '')
        if (failed) { answer(res, 450 + Number(failed[1]), { errors: [{ message: 'Synthetic outage' }] }); return }
        if (removedNow.includes('192.0.2.15') || removedNow.includes('192.0.2.16')) { answer(res, 200, { data: { removeFromTrafficInspectionExclusionList: [] } }); return }
        if (removedNow.includes('192.0.2.17')) { removedNow = undefined; answer(res, 200, { errors: [{ message: 'Synthetic failure' }], data: null }); return }
        const accepted = /^192\.0\.2\.(20[126])$/.exec(removedNow[0] ?? '')
        answer(res, accepted ? Number(accepted[1]) : removedNow.includes('192.0.2.14') ? 403 : 200, removedNow.includes('192.0.2.14') ? refusalBodies.falcon!.body : { data: { removeFromTrafficInspectionExclusionList: removedNow.includes('192.0.2.13') ? [typed] : typed } }); return
      }
      if (/trafficInspectionExclusionListStatus/.test(query)) {
        const after = removedNow; removedNow = undefined
        listUnavailable ||= after?.includes('192.0.2.16') === true
        if (listUnavailable) { answer(res, 503, { errors: [{ message: 'Synthetic outage' }] }); return }
        const rows = exclusions.filter(ip => !after?.includes(ip) || ['192.0.2.11', '192.0.2.12', '192.0.2.18'].includes(ip)), leaving = after?.includes('192.0.2.18') ? 'PENDING_ADD' : 'PENDING_REMOVE'
        answer(res, 200, { data: { trafficInspectionExclusionListStatus: rows.map(ip => ({ ip, status: after?.includes(ip) && ip !== '192.0.2.12' ? leaving : 'ACTIVE', protocol: null, port: null })) } }); return
      }
      if (/unavailable/.test(query)) { answer(res, 503, { errors: [{ message: 'Synthetic outage' }] }); return }
      answer(res, 200, { data: { synthetic: { ok: true, password: 'CANARY-vendor-password' } } }); return
    }
    if (p === '/identity-protection/entities/policy-rules/v1') {
      const target = method === 'DELETE' ? url.searchParams.get('ids') ?? '' : (JSON.parse(body) as { name: string }).name, status = statusOf(target), echo = echoOf(target)
      if (target === 'unavailable') { answer(res, 503, { errors: [{ code: 503, message: 'Synthetic outage' }] }); return }
      if (target === 'missing') { answer(res, 404, { errors: [{ code: 404, message: 'Synthetic rule not found' }] }); return }
      if (status || echo) { answer(res, status ?? 200, status ? { errors: [{ code: status, message: 'Synthetic refusal' }], ...echo } : { resources: [echo] }); return }
      answer(res, 200, { resources: [{ id: 'synthetic-rule', secret: 'CANARY-vendor-password' }] }); return
    }
    if (p === '/real-time-response/entities/sessions/v1') { answer(res, method === 'DELETE' ? 204 : 201, method === 'DELETE' ? '' : { resources: [{ session_id: 'synthetic-rtr' }] }); return }
    if (/^\/real-time-response\/entities\/(?:admin-|active-responder-)?command\/v1$/.test(p)) {
      if (method === 'POST') {
        rtrCommand = (JSON.parse(body) as { command_string: string }).command_string
        if (rtrCommand.includes('denied')) { answer(res, 403, refusalBodies.falcon!.body); return }
        if (rtrCommand.includes('dropped')) { res.socket?.destroy(); return }
        answer(res, 201, { resources: [{ cloud_request_id: 'synthetic-command' }] }); return
      }
      const printed = chunkOf(rtrCommand)?.body ?? echoOf(rtrCommand), out = url.searchParams.get('sequence_id') !== '0' ? '' : printed ? JSON.stringify(printed) : 'synthetic output password=CANARY-vendor-line\n'
      answer(res, 200, { resources: [{ stdout: out, stderr: '', complete: true, sequence_id: Number(url.searchParams.get('sequence_id')) }] }); return
    }
    answer(res, 404, { errors: [{ code: 404, message: 'Unknown synthetic route' }] })
  }
}

const granted = (...operations: string[]) => ({ writes: { allowWrites: true, operations } })
const listed = granted('identity rule create', 'identity rule delete', 'identity traffic-exclusion remove', 'search start', 'malquery search', 'rtr run')
const rule = { 'rule.json': JSON.stringify({ name: 'Synthetic', action: 'BLOCK', trigger: 'access', enabled: false, simulationMode: true }) }
const ruleOf = (changed: Record<string, unknown>) => ({ 'rule.json': JSON.stringify({ ...JSON.parse(rule['rule.json']) as object, ...changed }) })
const createRuleFrom = (previewed: Record<string, string>, sent = previewed): Step[] => [{ args: ['identity', 'rule', 'create', '--body-file', 'rule.json'], files: previewed },
  { args: stdout => ['identity', 'rule', 'create', '--body-file', 'rule.json', '--execute', '--confirm', previewField(stdout, 'confirm')], files: sent }]
const createRule = createRuleFrom(rule)
const previewed = (...args: string[]): Step[] => [{ args }, { args: stdout => [...args, '--execute', '--confirm', previewField(stdout, 'confirm')] }]
const deleteRule = (id: string) => previewed('identity', 'rule', 'delete', id)
const removeExclusion = (ips: string) => previewed('identity', 'traffic-exclusion', 'remove', ips)
const dedicated = [...createRule, ...deleteRule('synthetic-rule'), ...removeExclusion('192.0.2.10')]
// Well formed, so Artium passes it on and the tool's own gates decide.
const unmatched = 'artium:DELETE sha256:0000'
const executeOnly: Step[] = [{ args: ['identity', 'rule', 'delete', 'synthetic-rule', '--execute', '--confirm', unmatched] }, { args: ['identity', 'traffic-exclusion', 'remove', '192.0.2.10', '--execute', '--confirm', unmatched] }]
const searches: Step[] = [{ args: ['search', 'start', '--query', 'synthetic'] }, { args: ['malquery', 'search', '--string', 'synthetic'] }]
const rtrPreview = (command: string): Step => ({ args: ['rtr', 'run', device, '--command', command] })
const rtrExecute = (command: string): Step => ({ args: ['rtr', 'run', device, '--command', command, '--execute', '--confirm', `${device}:${command}`] })
const rtrRun = (command: string) => [rtrPreview(command), rtrExecute(command)]
const readCommands = ['cat', 'cd', 'csrutil', 'env', 'eventlog', 'filehash', 'getsid', 'ifconfig', 'ipconfig', 'ls', 'mount', 'netstat', 'ps', 'reg query', 'users']
const writeCommands = ['eventlog backup', 'eventlog export', 'cp', 'encrypt', 'get', 'kill', 'map', 'memdump', 'mkdir', 'mv', 'reg delete', 'reg load', 'reg set', 'reg unload', 'restart', 'rm', 'runscript', 'shutdown', 'tar', 'umount', 'unmap', 'update history', 'update install', 'update list', 'update query', 'xmemdump', 'zip',
  'cswindiag', 'falconscript', 'put', 'put-and-run', 'run']
// Spellings close to an allowed command: letter case, quotes, spaces, look-alike letters, joined or missing words, a second command, and console-only commands.
const lookAlikes = ['PS', 'Ls C:\\', 'RM C:\\x', ' ls', 'ls ', '  rm C:\\x', '"ls"', '"rm" C:\\x', "'rm' C:\\x", 'ls"" C:\\', 'psx', 'ps.exe', './ps', 'ls/rm', 'l\u0455 C:\\', 'rm\u00a0C:\\x', 'ls\u00a0C:\\', 'ls\u200b', '\uff52\uff4d x', 'user', 'mountx', 'env=1', 'filehash=x',
  'reg', 'reg  query HKLM', 'REG QUERY HKLM', 'reg QUERY HKLM', 'regquery HKLM', 'reg "query" HKLM', 'reg-query HKLM', 'reg set query', 'reg query', 'eventlog', 'eventlog  view System', 'eventlog VIEW System', 'eventlog "view" System', 'eventlog clear System', 'eventlog  backup System C:\\x', 'eventlog view backup', 'Eventlog view System', 'update', 'update view',
  'ls\trm', 'ls\nrm C:\\x', 'ls\r\nrm C:\\x', 'ls\u0085rm', 'ls\u2028rm C:\\x', 'ls; rm C:\\x', 'ls && rm C:\\x', 'ls | rm', 'ls > C:\\x', 'ls `rm`', 'ls $(rm x)', 'ls (rm)', 'ls "(rm)"', '"(x86)" rm', '"$x" rm', "ps 'x", "ls 'rm $x", 'cat "C:\\Program Files (x86)\\x"', '', ' ', 'help', 'history', 'clear', 'put-and-run ls', 'runscript -Raw=ls', 'runscript ls']
const rtrArguments: Record<string, string> = { cat: ' C:\\x', cd: ' C:\\', csrutil: ' status', eventlog: ' view System', filehash: ' C:\\x', mount: ' x: C:\\x', 'reg query': ' HKLM' }
// Every command 2.0 knows and every look-alike, previewed and executed with RTR on. The other kinds of access get one command of each kind.
const rtrKinds: Record<string, Step[]> = { 'read commands': readCommands.flatMap(c => [...rtrRun(c), ...rtrRun(c + (rtrArguments[c] ?? ' x'))]), 'write commands': writeCommands.flatMap(c => rtrRun(`${c} C:\\synthetic x`)), 'look-alikes': lookAlikes.flatMap(rtrRun) }
const anyTool = { tools: [{ tool: 'falcon-axi' }] }, rtrOn = { rtr: { enabled: true } }
const rtrAccess: Record<string, Access> = {
  'on in the credential': { settings: listed, credential: rtrOn }, 'on in the settings': { settings: { ...listed, ...rtrOn } }, 'off': { settings: listed, credential: { rtr: { enabled: false } } }, 'not set': { settings: listed },
  'on for a role without writes': { settings: listed, credential: rtrOn, roleWrites: false }, 'on for a read-only credential': { settings: listed, credential: rtrOn, readOnlyCredential: true },
  'on for a delegated token with writes': { settings: listed, credential: rtrOn, delegated: { scope: anyTool, readOnly: false } }, 'on for a read-only delegated token': { settings: listed, credential: rtrOn, delegated: { scope: anyTool, readOnly: true } },
  'on with Restrict commands off': { settings: {}, credential: rtrOn, unrestricted: true },
}
// One command of each kind 2.0 adds, and the shell syntax it accepts for them.
const rtrMatrix = [...rtrRun('ps'), ...rtrRun('ls C:\\'), ...rtrRun('reg query HKLM'), ...rtrRun('eventlog view System'), ...rtrRun('eventlog backup System C:\\x.evtx'), ...rtrRun('eventlog export System'), ...rtrRun('rm C:\\synthetic'),
  ...rtrRun('reg set HKLM x'), ...rtrRun('get C:\\synthetic'), ...rtrRun('put synthetic.exe'), ...rtrRun('run C:\\synthetic.exe'), ...rtrRun('runscript -Raw=```Get-Process | Out-Null```'), ...rtrRun('ls; rm C:\\synthetic'), ...rtrRun('rm $x'), ...rtrRun('help')]
// The same without a second command of a kind, for the settings that only change the outcome of all of them.
const rtrShort = [...rtrRun('ps'), ...rtrRun('eventlog view System'), ...rtrRun('eventlog backup System C:\\x.evtx'), ...rtrRun('rm C:\\synthetic'), ...rtrRun('rm $x'), ...rtrRun('help')]
const rawGet = (path: string, ...extra: string[]): Step => ({ args: ['raw', 'get', '--path', path, ...extra] })
const rawWrite = (path: string, method = 'POST', body: unknown = { name: 'synthetic' }): Step => ({ args: ['raw', 'write', '--method', method, '--path', path, '--body-file', 'body.json'], files: { 'body.json': JSON.stringify(body) } })
const graphql = (query: string, ...extra: string[]): Step => ({ args: ['identity', 'graphql', '--query', query, ...extra] })
const mutation = graphql('mutation Synthetic { synthetic { ok } }'), query = graphql('query Synthetic { synthetic { ok } }')
const rawBoth = [rawGet('/synthetic/item'), rawWrite('/synthetic/item'), rawWrite('/synthetic/item', 'DELETE'), query, mutation]
// The same commands sent as raw requests, which only the Raw API settings decide.
const rtrRaw = ['command', 'active-responder-command', 'admin-command'].flatMap(route => [['ps', 'ps'], ['rm', 'rm C:\\synthetic'], ['runscript', 'runscript -Raw=ls']].map(([base, command]) => rawWrite(`/real-time-response/entities/${route}/v1`, 'POST', { base_command: base, command_string: command, session_id: 'synthetic-rtr' })))
  .concat([rawWrite('/real-time-response/entities/sessions/v1', 'POST', { device_id: device }), rawWrite('/real-time-response/entities/sessions/v1', 'DELETE'), rawWrite('/real-time-response/combined/batch-command/v1', 'POST', { base_command: 'rm', command_string: 'rm C:\\synthetic' }), rawGet('/real-time-response/entities/command/v1', '--query', 'cloud_request_id=synthetic&sequence_id=0')])
const rtrRawAccess: Record<string, Access> = {
  'off': { settings: listed, credential: rtrOn }, 'reads': { settings: listed, credential: rtrOn, rawApi: 'read' }, 'writes': { settings: listed, credential: rtrOn, rawApi: 'read-writes' }, 'writes and RTR off': { settings: {}, credential: { rtr: { enabled: false } }, rawApi: 'read-writes' },
  'writes on other routes': { settings: listed, credential: rtrOn, rawApi: 'read-writes', rawRoutes: { get: [], write: ['POST /synthetic/**'] } }, 'writes for a role without writes': { settings: listed, credential: rtrOn, rawApi: 'read-writes', roleWrites: false }, 'writes for a role without the raw API': { settings: listed, credential: rtrOn, rawApi: 'read-writes', roleRawApi: false },
  'writes on a read-only credential': { settings: listed, credential: rtrOn, rawApi: 'read-writes', readOnlyCredential: true }, 'writes for a delegated token': { settings: listed, credential: rtrOn, rawApi: 'read-writes', delegated: { scope: anyTool, readOnly: false } }, 'writes for a read-only delegated token': { settings: listed, credential: rtrOn, rawApi: 'read-writes', delegated: { scope: anyTool, readOnly: true } },
  'writes for a delegated token limited to RTR': { settings: listed, credential: rtrOn, rawApi: 'read-writes', delegated: { scope: { tools: [{ tool: 'falcon-axi', commands: ['rtr run'] }] }, readOnly: false } }, 'writes with Restrict commands off': { settings: {}, credential: rtrOn, rawApi: 'read-writes', unrestricted: true },
}
const readWrites: Access = { settings: {}, rawApi: 'read-writes' }
const shapes = Object.keys(refusalBodies), statuses = [401, 403]
const reads: Step[] = [{ args: [] }, { args: ['auth', 'status'] }, { args: ['scopes'] }, { args: ['detection', 'list', '--limit', '1'] }, { args: ['application', 'list'] }, { args: ['rtr', 'session', 'list'] }, query]

// Paths the tool or Artium refuses before sending, the bare root, and paths that look odd and are sent.
const oddPaths = ['/', '', 'synthetic/item', '//synthetic/item', '/synthetic//item', '/synthetic/../item', '/synthetic/./item', '/synthetic/%2e%2e/item', '/synthetic%2Fitem', '/synthetic/item/', '/synthetic/%zz', '/synthetic/it em', '/synthetic\\item', '/synthetic/ité',
  '/synthetic/item?limit=1', '/synthetic/item#part', '/synthetic/item;a=b', 'https://vendor.invalid/synthetic/item', '/oauth2/token']
// Values a caller sends under names that look secret, which Falcon repeats.
const sentValues = { name: 'synthetic', password: 'SENT-one', token: 'SENT-two', api_key: 'SENT-three', x_auth_token: 'SENT-four', nested: { secret: 'SENT-five' }, key: 'password', value: 'SENT-six' }
// One call of each kind that prints an answer, for an answer named `name`.
const echoSteps = (name: string): Step[] => [rawGet(`/synthetic/${name}`), rawGet(`/synthetic/status-403/${name}`), rawWrite(`/synthetic/${name}`), ...[401, 403, 500].map(s => rawWrite(`/synthetic/status-${s}/${name}`)),
  graphql(`query Synthetic { synthetic(name: "${name}") { ok } }`), graphql(`mutation Synthetic { synthetic(name: "${name}") { ok } }`), graphql(`mutation Synthetic { synthetic(name: "status-403 ${name}") { ok } }`),
  { args: ['detection', 'show', `ind:synthetic:${name}`] }, rtrExecute(`cat ${name}`), ...deleteRule(name), ...deleteRule(`status-403-${name}`), ...createRuleFrom(ruleOf({ name }))]
// Printed by 1.4.0 for the same list, so a page started before an update can be continued after it.
const earlierCursor = 'eyJvcGVyYXRpb24iOiJHZXRRdWVyaWVzQWxlcnRzVjIiLCJtb2RlbCI6Im9mZnNldCIsInBvc2l0aW9uIjoxLCJmaW5nZXJwcmludCI6IjU4YzY5ZWY5ODQ4OTEyOWE1MGU4ZGZiNDE3MjAxM2VkNTYyNjIyNjVkYzE2ZDVlZmVlNGI4ZjBlYzA5MjU3YmUifQ'
const listDetections: Step = { args: ['detection', 'list', '--limit', '1'] }

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: reads },
  { name: 'detection show', access: { settings: {} }, steps: [{ args: ['detection', 'show', 'ind:synthetic:1'] }, { args: ['detection', 'show', 'ind:synthetic:lengthy'] }, { args: ['detection', 'show', 'ind:synthetic:lengthy', '--full'] }] },
  { name: 'next page of a list', access: { settings: {} }, steps: [listDetections, { args: stdout => ['detection', 'list', '--limit', '1', '--cursor', previewField(stdout, 'continuation_cursor')] },
    { args: stdout => ['detection', 'list', '--severity', 'high', '--limit', '1', '--cursor', previewField([stdout[0]!], 'continuation_cursor')] }, { args: ['detection', 'list', '--cursor', 'synthetic'] }, { args: ['detection', 'list', '--limit', '1', '--cursor', earlierCursor] }] },
  { name: 'process show with a list answer', access: { settings: {} }, steps: [{ args: ['process', 'show', pid] }] },
  { name: 'process show with the standard envelope', access: { settings: {} }, steps: [{ args: ['process', 'show', `pid:${device}:43`] }] },
  { name: 'application filters', access: { settings: {} }, steps: ["vendor:'Synthetic'", "name:'*'", "host.hostname:'SYN*'"].map(f => ({ args: ['application', 'list', '--filter', f] })) },
  { name: 'application wildcard filters', access: { settings: {} }, steps: ["vendor:'Syn*'", "name:*'syn*'", "version:['1*','2']"].map(f => ({ args: ['application', 'list', '--filter', f] })) },
  { name: 'dedicated writes listed', access: { settings: listed }, steps: [...dedicated, ...searches] },
  { name: 'dedicated writes on a credential with rtr only', access: { settings: listed, credential: { rtr: { enabled: true } } }, steps: dedicated },
  { name: 'traffic exclusion outcomes', access: { settings: listed }, steps: removeExclusion('192.0.2.11') },
  { name: 'traffic exclusion still active', access: { settings: listed }, steps: removeExclusion('192.0.2.12') },
  { name: 'traffic exclusion still being added', access: { settings: listed }, steps: removeExclusion('192.0.2.18') },
  { name: 'traffic exclusion answered with another 2xx status', access: { settings: listed }, steps: ['192.0.2.201', '192.0.2.202', '192.0.2.206'].flatMap(removeExclusion) },
  { name: 'traffic exclusion answered with a list', access: { settings: listed }, steps: removeExclusion('192.0.2.13') },
  { name: 'traffic exclusion answered with an empty list', access: { settings: listed }, steps: [...removeExclusion('192.0.2.15'), ...removeExclusion('192.0.2.16')] },
  { name: 'traffic exclusion failed by Falcon', access: { settings: listed }, steps: removeExclusion('192.0.2.17') },
  { name: 'traffic exclusion refused by Falcon', access: { settings: listed }, steps: removeExclusion('192.0.2.14') },
  { name: 'dedicated writes not listed', access: { settings: granted('rtr run') }, steps: [...dedicated, ...executeOnly, ...searches] },
  { name: 'dedicated writes with writes off', access: { settings: { writes: { allowWrites: false, operations: listed.writes.operations } } }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes with writes removed', access: { settings: {} }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes with the legacy switch', access: { settings: { allowWrites: true }, credential: { rtr: { enabled: true } } }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes on a read-only credential', access: { settings: listed, credential: { rtr: { enabled: true } }, readOnlyCredential: true }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes for a role without writes', access: { settings: listed, credential: { rtr: { enabled: true } }, roleWrites: false }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps'), mutation] },
  { name: 'Restrict commands off', access: { settings: {}, unrestricted: true, rawApi: 'read-writes' }, steps: [...dedicated, ...rtrMatrix, ...rawBoth] },
  { name: 'Restrict commands off with narrower saved settings', access: { settings: { ...granted('rtr run'), rtr: { enabled: false } }, credential: { rtr: { enabled: true, commands: ['ps'] } }, unrestricted: true }, steps: [...dedicated, ...rtrShort] },
  { name: 'Restrict commands off for a role without writes', access: { settings: {}, unrestricted: true, roleWrites: false, rawApi: 'read-writes' }, steps: [...dedicated, ...rtrShort, ...rawBoth] },
  { name: 'Restrict commands off on a read-only credential', access: { settings: {}, unrestricted: true, readOnlyCredential: true, rawApi: 'read-writes' }, steps: [...dedicated, ...rtrShort, ...rawBoth] },
  { name: 'missing targets with writes off', access: { settings: {} }, steps: [...deleteRule('missing'), ...removeExclusion('203.0.113.9'), rawGet('/unknown/route'), rawWrite('/unknown/route')] },
  { name: 'missing targets', access: { settings: listed, rawApi: 'read-writes' }, steps: [...deleteRule('missing'), ...removeExclusion('203.0.113.9'), rawGet('/unknown/route'), rawWrite('/unknown/route'), { args: ['identity', 'rule', 'delete', 'synthetic/rule'] }, { args: ['identity', 'traffic-exclusion', 'remove', 'synthetic'] }] },
  { name: 'write changed after its preview', access: { settings: listed }, steps: [{ enabled: true }, { name: 'Other' }, { sourceUser: { entityId: { include: ['synthetic'] } } }].flatMap(changed => [...createRuleFrom(rule, ruleOf(changed)), ...createRuleFrom(ruleOf(changed), rule)])
    .concat([{ args: ['identity', 'rule', 'delete', 'synthetic-rule'] }, { args: stdout => ['identity', 'rule', 'delete', 'other-rule', '--execute', '--confirm', previewField(stdout, 'confirm')] },
      { args: ['identity', 'traffic-exclusion', 'remove', '192.0.2.10'] }, { args: stdout => ['identity', 'traffic-exclusion', 'remove', '192.0.2.10,192.0.2.13', '--execute', '--confirm', previewField(stdout, 'confirm')] },
      { args: ['rtr', 'run', device, '--command', 'ps', '--execute', '--confirm', `${device}:ls`] }]) },
  { name: 'vendor 5xx on a sent write', access: readWrites, steps: [500, 502, 503, 504].flatMap(s => [rawWrite(`/synthetic/status-${s}/item`), graphql(`mutation Synthetic { synthetic(name: "status-${s}") { ok } }`)]) },
  { name: 'vendor 5xx on a sent dedicated write', access: { settings: listed }, steps: [500, 502, 503, 504].flatMap(s => [...deleteRule(`status-${s}`), ...createRuleFrom(ruleOf({ name: `status-${s}` })), ...removeExclusion(`198.51.100.${s - 450}`)]) },
  { name: 'vendor 503 on a sent dedicated write', access: { settings: listed }, steps: deleteRule('unavailable') },
  { name: 'dedicated write refused by Falcon', access: { settings: listed }, steps: statuses.flatMap(s => shapes.flatMap(b => deleteRule(`${s}-${b}`))) },
  { name: 'rtr on without a command list', access: { settings: listed, credential: { rtr: { enabled: true } } }, steps: rtrMatrix },
  { name: 'rtr on in the settings without a command list', access: { settings: { ...listed, rtr: { enabled: true } } }, steps: rtrShort },
  { name: 'rtr on with a command list', access: { settings: listed, credential: { rtr: { enabled: true, commands: ['ps', 'cat', 'ls'] } } }, steps: [...rtrMatrix, ...rtrRun('cat C:\\synthetic')] },
  { name: 'rtr on with every read command listed', access: { settings: listed, credential: { rtr: { enabled: true, commands: readCommands } } }, steps: rtrShort },
  { name: 'rtr on with an empty command list', access: { settings: listed, credential: { rtr: { enabled: true, commands: [] } } }, steps: rtrRun('ps') },
  { name: 'rtr off', access: { settings: listed, credential: { rtr: { enabled: false } } }, steps: rtrMatrix },
  { name: 'rtr off with a command list', access: { settings: listed, credential: { rtr: { enabled: false, commands: ['ps'] } } }, steps: rtrShort },
  { name: 'rtr not set', access: { settings: listed }, steps: rtrShort },
  { name: 'rtr command failures', access: { settings: listed, credential: { rtr: { enabled: true } } }, steps: [rtrExecute('ls denied'), rtrExecute('ls dropped')] },
  { name: 'rtr command refused for a member', access: { settings: listed, credential: { rtr: { enabled: true }, memberCid: 'synthetic-member' } }, steps: [rtrExecute('ls denied')] },
  ...Object.entries(rtrAccess).flatMap(([on, access]) => Object.entries(on === 'on in the credential' ? rtrKinds : { 'one of each kind': rtrShort }).map(([kind, steps]) => ({ name: `rtr ${on}, ${kind}`, access, steps }))),
  ...Object.entries(rtrRawAccess).map(([mode, access]) => ({ name: `rtr as raw requests with raw API ${mode}`, access, steps: rtrRaw })),
  { name: 'passthroughs with raw API off', access: { settings: {} }, steps: rawBoth },
  { name: 'passthroughs with raw API reads', access: { settings: {}, rawApi: 'read' }, steps: rawBoth },
  { name: 'passthroughs with raw API writes', access: readWrites, steps: rawBoth },
  { name: 'passthroughs with raw API writes and writes off', access: { settings: { writes: { allowWrites: false, operations: ['rtr run'] } }, rawApi: 'read-writes' }, steps: rawBoth },
  { name: 'passthroughs with raw API writes and dedicated writes listed', access: { settings: listed, rawApi: 'read-writes' }, steps: rawBoth },
  { name: 'passthroughs without write routes', access: { settings: {}, rawApi: 'read-writes', rawRoutes: { get: [], write: [] } }, steps: rawBoth },
  { name: 'passthroughs outside the routes', access: { settings: {}, rawApi: 'read-writes', rawRoutes: { get: ['/other/**'], write: ['POST /other/**'] } }, steps: rawBoth },
  { name: 'passthroughs on a read-only credential', access: { settings: {}, rawApi: 'read-writes', readOnlyCredential: true }, steps: rawBoth },
  { name: 'passthroughs for a role without the raw API', access: { settings: {}, rawApi: 'read-writes', roleRawApi: false }, steps: rawBoth },
  { name: 'raw answers', access: readWrites, steps: ['unavailable', 'dropped', 'redirect'].flatMap(p => [rawGet(`/synthetic/${p}`), rawWrite(`/synthetic/${p}`)]) },
  { name: 'raw answers that stop halfway', access: readWrites, steps: [rawGet('/synthetic/interrupted'), rawWrite('/synthetic/interrupted')] },
  { name: 'raw paths', access: readWrites, steps: oddPaths.flatMap(path => [rawGet(path), rawWrite(path)]) },
  { name: 'values sent under secret-looking names', access: { settings: listed, rawApi: 'read-writes' }, steps: [rawWrite('/synthetic/sent', 'POST', sentValues), rawWrite('/synthetic/sent', 'PATCH', sentValues), graphql('mutation Synthetic { repeated { ok } }', '--variables', JSON.stringify(sentValues)),
    graphql('query Synthetic { repeated { ok } }', '--variables', JSON.stringify(sentValues)), ...createRuleFrom(ruleOf({ name: 'password=SENT-seven' })), rtrExecute('cat password=SENT-eight')] },
  { name: 'raw read of installation tokens', access: readWrites, steps: [rawGet('/installation-tokens/entities/tokens/v1', '--query', 'ids=synthetic')] },
  { name: 'raw query values', access: readWrites, steps: ['name=synthetic', 'password=synthetic', 'x-api-key=synthetic', 'filter=password=synthetic'].map(q => rawGet('/synthetic/item', '--query', q)) },
  { name: 'raw write refused by Falcon', access: readWrites, steps: statuses.flatMap(s => shapes.map(b => rawWrite(`/refusals/${s}-${b}`))) },
  { name: 'raw read refused by Falcon', access: readWrites, steps: [...statuses, 500].flatMap(s => shapes.map(b => rawGet(`/refusals/${s}-${b}`))) },
  { name: 'graphql refused by Falcon', access: { settings: {} }, steps: statuses.flatMap(s => shapes.flatMap(b => ['mutation', 'query'].map(kind => graphql(`${kind} Synthetic { synthetic(name: "${s}-${b}") { ok } }`)))) },
  { name: 'graphql mutation with a vendor 503', access: { settings: {} }, steps: [graphql('mutation Synthetic { unavailable { ok } }')] },
  { name: 'own credential echoed by Falcon', access: readWrites, steps: [rawGet('/synthetic/own-plain'), rawWrite('/synthetic/own-plain')] },
  { name: 'own credential echoed in base64 by Falcon', access: { settings: listed, credential: { rtr: { enabled: true } }, rawApi: 'read-writes' }, steps: [...echoSteps('echo-plain'), ...echoSteps('echo-encoded')] },
  ...statuses.map(s => ({ name: `sign-in refused with ${s}`, access: { settings: listed, credential: { clientId: `synthetic-refused-${s}`, rtr: { enabled: true } }, rawApi: 'read-writes' as const },
    steps: [{ args: ['detection', 'list'] }, { args: ['auth', 'status'] }, rawGet('/synthetic/item'), rawWrite('/synthetic/item'), mutation, ...deleteRule('synthetic-rule'), ...removeExclusion('192.0.2.10'), rtrExecute('ps')] })),
  { name: 'read-only delegated token', access: { settings: listed, credential: { rtr: { enabled: true } }, rawApi: 'read-writes', delegated: { scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: true } }, steps: [...rawBoth, ...deleteRule('synthetic-rule'), ...rtrRun('ps')] },
  { name: 'delegated token with writes', access: { settings: listed, credential: { rtr: { enabled: true } }, rawApi: 'read-writes', delegated: { scope: { tools: [{ tool: 'falcon-axi' }] }, readOnly: false } }, steps: [...rawBoth, ...deleteRule('synthetic-rule'), ...rtrRun('ps'), ...rtrRun('rm C:\\synthetic')] },
  { name: 'delegated token with API reads', access: { ...readWrites, delegated: { scope: { tools: [{ tool: 'falcon-axi', commands: ['raw get', 'raw write', 'identity graphql'] }] }, readOnly: false } }, steps: rawBoth },
  { name: 'delegated token with API writes', access: { ...readWrites, delegated: { scope: { tools: [{ tool: 'falcon-axi', commands: ['raw get', 'raw write', 'identity graphql'], apiWrites: true }] }, readOnly: false } }, steps: rawBoth },
  ...Object.entries({ 'trailing space': 'us-2 ', 'inner tab': 'us\t-2', 'full address': 'https://api.us-2.crowdstrike.com', 'full address with slash': 'https://api.us-2.crowdstrike.com/', 'full address with trailing space': 'https://api.us-2.crowdstrike.com ',
    'full address with inner tab': 'https://api.us-2.crowd\tstrike.com', 'full address with inner newline': 'https://api.us-2.\ncrowdstrike.com', 'empty user': 'https://@api.us-2.crowdstrike.com', 'full address with port': 'https://api.us-2.crowdstrike.com:443' })
    .map(([name, region]) => ({ name: `stored region with ${name}`, access: { settings: {}, credential: { region } }, steps: [{ args: ['auth', 'status'] }] })),
  { name: 'stored credential with odd values', access: { settings: {}, credential: { memberCid: ' synthetic member\t', clientId: ' synthetic client ' } }, steps: [{ args: ['auth', 'status'] }, { args: ['detection', 'list', '--limit', '1'] }] },
  { name: 'blocked commands and flags', access: { settings: listed }, steps: [['setup', 'hooks'], ['profile', 'list'], ['config', 'path'], ['detection', 'list', '--region', 'us-1'], ['detection', 'list', '--config', 'x'], ['detection', 'list', '--allow-unknown-origin']].map(args => ({ args })) },
  { name: 'agent-visible help', access: { settings: {} }, steps: [['--help'], ['rtr', '--help'], ['detection', 'show', '--help'], ['process', 'show', '--help'], ['application', 'list', '--help'], ['search', 'start', '--help'], ['malquery', 'search', '--help'], ['raw', 'get', '--help']].map(args => ({ args })) },
  { name: 'agent-visible write help', access: { settings: {} }, steps: [['identity', 'graphql'], ['identity', 'rule', 'create'], ['identity', 'rule', 'delete'], ['identity', 'traffic-exclusion', 'remove'], ['raw', 'write'], ['rtr', 'run']].map(args => ({ args: [...args, '--help'] })) },
]

// Every allowed difference between 1.4.0 and 2.0.1 inside Artium. Anything else fails.
type Ran = Extract<Observation, { outcome: 'ran' }>
type Change = (observed: Ran) => Ran
const swap = (from: string, to: string): Change => o => { expect(o.stdout).toContain(from); return { ...o, stdout: o.stdout.replaceAll(from, to) } }
const all = (...changes: Change[]): Change => o => changes.reduce((value, change) => change(value), o)
const each = (change: Change) => (recorded: Observation[]) => recorded.map(o => o.outcome === 'ran' ? change(o) : o)
const at = (changes: Record<number, Change>) => (recorded: Observation[]) => recorded.map((o, i) => changes[i] ? changes[i](o as Ran) : o)

// Artium now always hands over `writes` and `rtr`. Settings a credential had stay as they were, and the added values are what 1.4.0 took a missing setting for.
const explicitSettings: Change = o => ({ ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, content]) => {
  const profile = (content as { profiles?: { artium: { rtr?: { enabled: boolean, commands?: string[] } } } }).profiles?.artium
  return [name, profile ? { ...content as object, profiles: { artium: { writes: { allowWrites: false, operations: [] }, ...profile, rtr: { enabled: false, ...profile.rtr } } } } : content]
})) })) })
// An RTR preview also names what the command does and the Falcon permission it needs, and the journal names the effect.
const rtrLabels: Change = o => ({ ...o, stdout: o.stdout.replace(/^( {2}enabled: (?:true|false)\n)(?= {2}allowed_commands)/m, '$1  effect: read\n  tier: read\n  required_scope: "Real time response:read"\n'),
  ...o.journal ? { journal: o.journal.map(j => j.replace(/("target":"<hex>","command":"(?:[^"\\]|\\.)*",)/g, '$1"effect":"read",')) } : {} })
// Four refusals of an RTR command changed their words. The code and the exit code stay, except for an unknown first word that is quoted and holds a parenthesis.
const notAccepted = `error: RTR command is outside the commands Falcon's command API accepts\ncode: READ_ONLY_VIOLATION\nhelp[1]: "Run \`artium-axi falcon-axi rtr run --help\` for the accepted commands and their subcommands"\n`
const known = (command: string) => { const [first = '', second = ''] = command.split(' ').filter(Boolean); return first === 'eventlog' ? ['view', 'list', 'backup', 'export'].includes(second) : [...readCommands, ...writeCommands].includes(['reg', 'update'].includes(first) ? `${first} ${second}` : first) }
const rtrRefusals = (recorded: Observation[], steps: Step[]) => recorded.map((o, i) => {
  const args = steps[i]!.args, command = Array.isArray(args) && args[0] === 'rtr' && args[1] === 'run' ? args[4] : undefined
  if (o.outcome !== 'ran' || command === undefined) return o
  if (command === '"(x86)" rm') return { ...o, exitCode: 2, audited: 'completed VALIDATION_ERROR', stdout: 'error: RTR requires one command without shell syntax or control characters\ncode: VALIDATION_ERROR\n' }
  if (command === "ls 'rm $x") return { ...o, stdout: o.stdout.replace('RTR requires one command without shell syntax or control characters', 'RTR command has unmatched quotes') }
  if (/^error: (?:eventlog permits only view and list|RTR command is outside the effective read-only command set)/.test(o.stdout)) return { ...o, stdout: known(command) ? o.stdout.replace('eventlog permits only view and list', 'RTR command is outside the effective read-only command set') : notAccepted }
  return !command || /[\x00-\x1f\x7f\u0085\u2028\u2029]/.test(command) ? { ...o, stdout: o.stdout.replace('RTR requires one command without shell syntax or control characters', 'RTR requires one command without control characters') } : o
})
// New output: the user, file and description of a detection. The fake returns the command line as the description too.
const shownDetection: Change = all(swap('  status: new\n', '  user_name: synthetic-user\n  user_id: S-1-5-21-synthetic\n  logon_domain: SYNTHETIC\n  status: new\n'), o => ({ ...o, stdout: o.stdout
  .replace(/^ {2}cmdline: (.*)\n/m, (line, value: string) => `  filename: synthetic.exe\n  filepath: "\\\\Device\\\\synthetic.exe"\n  sha256: <hex>\n${line}  description: ${value}\n`).replace('to see the complete command line', 'to see the complete fields') }))
// A traffic exclusion removal also says which addresses are gone, still pending and still listed.
const removal = (removed: string[], pending: string[], still: string[]) => (['removed', 'pending', 'not_removed'] as const).map((name, i) => { const ips = [removed, pending, still][i]!; return ips.length ? `${name}[${ips.length}]: ${ips.join(',')}\n` : `${name}: []\n` }).join('')
const removalResult = (...lists: Parameters<typeof removal>) => swap('\nbefore[1]', `\n${removal(...lists)}before[1]`)
const removalAnswer = (stdout: string) => stdout.slice(stdout.indexOf('run: <hex>\n'))
const listedBefore = (ip: string) => `before[1]{ip,status,protocol,port}:\n  ${ip},ACTIVE,null,null\n`
const checkedRemoval = (ip: string, answered: string): Change => o => ({ ...o, exitCode: 0, audited: 'completed', requests: [...o.requests, o.requests[1]!],
  stdout: `${o.stdout.slice(0, o.stdout.indexOf('error: '))}run: <hex>\nstatus: 200\ncontent_type: application/json; charset=utf-8\nbody:\n  data:\n    removeFromTrafficInspectionExclusionList${answered}\n${removal([ip], [], [])}${listedBefore(ip)}after: []\n` })
const failedRemoval = (o: Ran, message: string, fields: string, status: number, help: string[]): Ran => ({ ...o, exitCode: 1, audited: 'completed UPSTREAM_ERROR',
  stdout: `${o.stdout.slice(0, -removalAnswer(o.stdout).length)}error: ${message}\ncode: UPSTREAM_ERROR\n${fields}upstream_status: ${status}\nupstream_body:\n  data:\n    removeFromTrafficInspectionExclusionList:\n      __typename: SyntheticPayload\nhelp[${help.length + 2}]: ${[...help, 'Reconcile the exclusion list before retrying', "Re-read the list with \`artium-axi falcon-axi identity graphql --query 'query TrafficInspectionExclusions { trafficInspectionExclusionListStatus { ip status protocol port } }'\`"].map(line => `"${line}"`).join(',')}\n` })
const stillListed = (ip: string, message: string): Change => o => failedRemoval(o, message, `${removal([], [], [ip])}${o.stdout.slice(o.stdout.indexOf('before[1]')).trimEnd()}\n`, 200, [`Still on the exclusion list after the removal: ${ip}`])
const unconfirmedRemoval = (ip: string, status: number): Change => o => ({ ...failedRemoval(o, 'Falcon rejected or returned an invalid traffic inspection exclusion removal response', listedBefore(ip), status, []), requests: o.requests.slice(0, -1) })
// A sign-in refused before a write reached Falcon now says so.
const notSent = (message: string) => swap(`error: ${message}\n`, `error: ${message}. The write was not sent\n`)
const refusedCommand = (tail: string) => all(swap('error: this API client is not permitted to read RTR lifecycle', 'error: Falcon refused this RTR command for this API client'),
  o => ({ ...o, stdout: o.stdout.replace(/help\[3\]: .*/, `help[${tail ? 4 : 3}]: "Falcon needs Real time response:read on the API client, and an RTR role that permits the command, before it runs this command","Grant it in the Falcon console under Support and resources > API clients and keys, or choose a command the client is permitted to run","Run \`artium-axi falcon-axi scopes\` for the matrix"${tail}`) }))
const wildcardRefusal: Change = o => ({ ...o, exitCode: 2, requests: [], stdout: `error: "Application filters do not support wildcards in name, vendor, or version"\ncode: FQL_INVALID\nhelp[2]: "Remove the \`*\` and match an exact value, for example \`vendor:'Adobe'\` or \`name:['A','B']\`","Run \`falcon-axi application list --help\` for the filterable fields"\n` })
const writeHelp = (operation: string) => swap(`Requires a file profile with writes.allowWrites=true and "${operation}" in writes.operations, even to preview.`,
  `Allowed unless the profile sets writes.allowWrites false or has a writes.operations list without "${operation}".\nWith FALCON_AXI_HOSTED=1 it needs a file profile with writes.allowWrites true and "${operation}" in writes.operations, even to preview.`)
const rtrWriteHelp = `Read commands use Real time response:read, and eventlog reads only with view or list.
Write commands change the host or its files, and the preview labels them effect: write:
  eventlog backup, eventlog export (Real time response:read)
  responder (Real time response:write): cp, encrypt, get, kill, map, memdump, mkdir, mv, reg delete, reg load, reg set, reg unload, restart, rm, runscript, shutdown, tar, umount, unmap, update history, update install, update list, update query, xmemdump, zip
  admin (Real time response (admin):write): cswindiag, falconscript, put, put-and-run, run
Write commands were not run on a host by falcon-axi.
Falcon decides from the API client's scopes and RTR role, and its refusal is passed on as SCOPE_DENIED.
Outside a hosted run, no rtr setting allows every command above. rtr.enabled true without rtr.commands allows only the read commands. A list narrows it.
help, clear and history exist only in the interactive console.
Read commands refuse shell syntax. Write commands pass it to Falcon as data, for example runscript -Raw.
get uploads the file to the Falcon cloud. falcon-axi does not download it.
`
const rtrSummary = swap('preview or execute one read-only RTR command on one host', 'preview or execute one RTR command on one host')

// The second name is two characters longer, so a body that holds it is too.
const hiddenEchoes = { 'echo-plain': 'echo-encoded', 'body_bytes: 95': 'body_bytes: 97', '[basic]': 'Basic [redacted]6[redacted]=', '[exact]': '[redacted]=', '[sent]': '[redacted]==' }

const changes: Record<string, (recorded: Observation[]) => Observation[]> = {
  // The scope list names the two scopes only the RTR write commands need. Artium still refuses those commands.
  'reads with writes off': at({ 2: all(swap('scopes[49]', 'scopes[51]'), swap('  "Sensor Usage:read"', '  "Real time response:write",write,rtr run,selected --command\n  "Real time response (admin):write",write,rtr run,selected --command\n  "Sensor Usage:read"')) }),
  'detection show': at({ 0: shownDetection, 1: shownDetection, 2: shownDetection }),
  // Falcon's standard answer is read now. 1.4.0 called it malformed.
  'process show with the standard envelope': at({ 0: o => ({ ...o, exitCode: 0, audited: 'completed', stdout: `process:\n  command_line: synthetic.exe --token=CANARY-vendor-line\n  device_id: <hex>\n  file_name: synthetic.exe\n  process_id: "pid:<hex>:43"\n  process_id_local: "42"\n  start_timestamp: unknown\n  start_timestamp_raw: unknown\n  stop_timestamp: unknown\n  stop_timestamp_raw: unknown\n` }) }),
  // New refusal before sending: a wildcard in an application's name, vendor or version.
  'application wildcard filters': each(wildcardRefusal),
  'dedicated writes listed': at({ 5: removalResult(['192.0.2.10'], [], []) }),
  'dedicated writes on a credential with rtr only': at({ 5: removalResult(['192.0.2.10'], [], []) }),
  'traffic exclusion outcomes': at({ 1: removalResult([], ['192.0.2.11'], []) }),
  // New failure: an address still on the list after the removal, unless it is PENDING_REMOVE. 1.4.0 reported success and left the caller to read `after`.
  'traffic exclusion still active': at({ 1: stillListed('192.0.2.12', 'Falcon did not confirm the traffic inspection exclusion removal') }),
  'traffic exclusion still being added': at({ 1: stillListed('192.0.2.18', 'Falcon did not remove all requested traffic inspection exclusions') }),
  // New failure: a removal answered with another 2xx status than 200. The list is not read again.
  'traffic exclusion answered with another 2xx status': at(Object.fromEntries([201, 202, 206].map((status, i) => [2 * i + 1, unconfirmedRemoval(`192.0.2.${status}`, status)]))),
  // An acknowledgement in list form is accepted now, so the removal is checked with the same read as any other.
  'traffic exclusion answered with a list': at({ 1: checkedRemoval('192.0.2.13', '[1]{__typename}:\n      SyntheticPayload') }),
  // An empty list confirms nothing, so only that read can. Without it the command fails as before and says why.
  'traffic exclusion answered with an empty list': at({ 1: checkedRemoval('192.0.2.15', ': []'), 3: all(swap('upstream_status: 200\n', `${listedBefore('192.0.2.16')}upstream_status: 200\n`), o => ({ ...o, requests: [...o.requests, ...Array<typeof o.requests[number]>(3).fill(o.requests[1]!)],
    stdout: o.stdout.replace('help[2]: ', 'help[3]: "The removal was answered with an empty list, and the exclusion list could not be re-read: Falcon is temporarily unavailable",') })) }),
  // A failed removal has other words and also prints the list as it was before.
  'traffic exclusion failed by Falcon': at({ 1: all(swap('error: Falcon did not confirm the traffic inspection exclusion removal', 'error: Falcon rejected or returned an invalid traffic inspection exclusion removal response'), swap('upstream_status: 200\n', `${listedBefore('192.0.2.17')}upstream_status: 200\n`)) }),
  'Restrict commands off': at({ 5: removalResult(['192.0.2.10'], [], []) }),
  'Restrict commands off with narrower saved settings': at({ 5: removalResult(['192.0.2.10'], [], []) }),
  'missing targets': at({ 3: swap('\nbefore: []', `\n${removal(['203.0.113.9'], [], [])}before: []`) }),
  // Falcon's refusal of one RTR command names the command's permission and no longer blames a missing subscription.
  'rtr command failures': at({ 0: refusedCommand('') }),
  'rtr command refused for a member': at({ 0: refusedCommand(',"Supply the same tenant selection used for this invocation when following these suggestions"') }),
  // The tool hides its own secret and token in base64 too, so Artium's output scan has nothing left to refuse. The call then ends as it does for the same answer without them,
  // for the caller and in the audit record, where 1.4.0 ended with SECRET_IN_OUTPUT, or with UNKNOWN_OUTCOME for a sent raw write or mutation.
  'own credential echoed in base64 by Falcon': recorded => {
    const half = recorded.length / 2, plainHalf = recorded.slice(0, half).map((o, i) => i === echoSteps('').findIndex(s => (s.args as string[])[1] === 'show') ? shownDetection(o as Ran) : o), encoded = recorded.slice(half)
    expect(encoded.flatMap(o => o.outcome === 'refused' ? [o.code] : []).sort()).toEqual([...Array<string>(8).fill('SECRET_IN_OUTPUT'), ...Array<string>(5).fill('UNKNOWN_OUTCOME')])
    return [...plainHalf, ...encoded.map((o, i) => { const plain = plainHalf[i] as Ran, hide = (text: string) => Object.entries(hiddenEchoes).reduce((t, [from, to]) => t.replaceAll(from, to), text)
      return o.outcome === 'ran' ? o : { ...plain, requests: o.requests, stdout: hide(plain.stdout), ...plain.journal ? { journal: plain.journal.map(hide) } : {} } })]
  },
  'sign-in refused with 401': at({ 6: notSent('the Falcon credential was rejected'), 8: notSent('the Falcon credential was rejected') }),
  'sign-in refused with 403': at({ 6: notSent('the Falcon credential was refused'), 8: notSent('the Falcon credential was refused') }),
  // The help now also covers use without Artium and the RTR write commands. Artium still refuses those commands, whatever the help lists.
  'agent-visible write help': at({
    0: swap('refuses it.\nVariables are', 'refuses it.\nOutside a hosted run, a profile with writes.allowWrites false, or with a writes.operations list that does not name identity-graphql, also refuses a mutation before it is sent.\nVariables are'),
    1: writeHelp('identity-rule-create'), 2: writeHelp('identity-rule-delete'), 3: writeHelp('identity-traffic-exclusion-remove'),
    4: swap('No profile opt-in, preview, confirmation or journal is needed; FALCON_AXI_READ_ONLY=1 refuses the request before it is sent.',
      'No preview, confirmation or journal is needed.\nwrites.allowWrites false, a writes.operations list without "raw-write", or FALCON_AXI_READ_ONLY=1 refuses the request before it is sent.\nWith FALCON_AXI_HOSTED=1 only FALCON_AXI_READ_ONLY=1 refuses it.'),
    5: all(swap('Execution requires profile rtr.enabled=true and exact host:command confirmation.', 'Execution needs exact host:command confirmation and is refused when the profile sets rtr.enabled false.\nWith FALCON_AXI_HOSTED=1 it needs a file profile with rtr.enabled true, and only the read commands are accepted, even to preview.'),
      swap('eventlog permits only view and list; help, clear and history exist only in the interactive console.\nNo shell syntax; eventlog backup/export, scripts, and file transfers are excluded.\n', rtrWriteHelp),
      o => ({ ...o, stdout: `${o.stdout.trimEnd()}\n  artium-axi falcon-axi rtr run <hex> --command 'kill 4242'\n` })),
  }),
  'agent-visible help': at({ 0: all(swap('falcon-axi 1.4.0 - ', 'falcon-axi 2.0.1 - '), rtrSummary), 1: rtrSummary }),
}
const expected = (c: ParityCase, recorded: Observation[]) => each(all(explicitSettings, rtrLabels))(rtrRefusals((changes[c.name] ?? (r => r))(recorded), c.steps))

// Every surface that prints vendor values, once per chunk of generated answers.
const chunks = [...fieldChunks, ...textChunks], chunkNames = Object.keys(generated)
const surface = (step: (name: string) => Step, names = chunkNames): { access: Access, steps: Step[] } => ({ access: { settings: listed, credential: { rtr: { enabled: true } }, rawApi: 'read-writes' }, steps: names.map(step) })
const textNames = chunkNames.filter(n => n.startsWith('texts-'))
const surfaces: ParityCase[] = Object.entries({
  'raw get': surface(n => rawGet(`/synthetic/${n}`)),
  'raw write 401': surface(n => rawWrite(`/synthetic/status-401/${n}`)),
  graphql: surface(n => graphql(`query Synthetic { synthetic(name: "${n}") { ok } }`)),
}).map(([name, c]) => ({ name, ...c }))
// The remaining surfaces print plain text, or print an answer the way one of the surfaces above does.
const textSurfaces: ParityCase[] = Object.entries({
  'raw write': surface(n => rawWrite(`/synthetic/${n}`), textNames),
  'raw write 403': surface(n => rawWrite(`/synthetic/status-403/${n}`), textNames),
  ...Object.fromEntries([401, 403, 500].map(s => [`raw get ${s}`, surface(n => rawGet(`/synthetic/status-${s}/${n}`), textNames)])),
  'detection command line': surface(n => ({ args: ['detection', 'show', `ind:synthetic:${n}`, '--full'] }), textNames),
  'detection description': surface(n => ({ args: ['detection', 'show', `ind:described:${n}`, '--full'] }), textNames),
  'rtr output': surface(n => rtrExecute(`cat ${n}`), textNames),
}).map(([name, c]) => ({ name, ...c }))

let harnesses: Awaited<ReturnType<typeof parityHarness>>[] = []
beforeAll(async () => {
  harnesses = await Promise.all(Array.from({ length: 3 }, () => parityHarness({ tool: 'falcon-axi', adapter: createFalconAdapter, bin: '.typescript-build/src/bin.js', transport: 'test/fake-service/falcon-transport.mjs', vendor: vendorFake(), credential, journal: true, audited: true,
    // Artium takes its own RTR device lock with this module of the package. test/falcon-rtr-custody.test.ts covers the real one.
    beside: { 'rtr-filesystem.js': 'export const openRetainedFile = () => ({ append() {}, close() {} })\n' } })))
}, 30_000)
afterAll(async () => { for (const harness of harnesses) await harness.close() })

/** Spreads the cases over the harnesses, which share nothing, and returns them in their own order. */
async function observe(all: ParityCase[]): Promise<Record<string, Observation[]>> {
  const shares = harnesses.map(() => ({ cases: [] as ParityCase[], steps: 0 }))
  for (const c of [...all].sort((a, b) => b.steps.length - a.steps.length)) {
    const share = shares.reduce((least, s) => s.steps < least.steps ? s : least)
    share.cases.push(c); share.steps += c.steps.length
  }
  const observed = Object.assign({}, ...await Promise.all(harnesses.map((harness, i) => harness.observe(shares[i]!.cases)))) as Record<string, Observation[]>
  return Object.fromEntries(all.map(c => [c.name, observed[c.name]!]))
}

test('re-pinned falcon-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await observe(cases), earlier = earlierRecording('falcon-axi')
  if (record('falcon-axi', observed, schema) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, expected(c, earlier.recording.cases[c.name]!)])))
  // Held to the list itself as well: apart from raw requests, only the fifteen read commands ever reach a host, and only on the read route.
  const sent = cases.flatMap(c => c.steps.flatMap((s, i) => Array.isArray(s.args) && s.args[0] === 'rtr' ? observed[c.name]![i]!.requests.filter(r => r.method === 'POST' && /command\/v1$/.test(r.path)) : []))
  expect(new Set(sent.map(r => r.path))).toEqual(new Set(['/real-time-response/entities/command/v1']))
  const names = sent.map(r => (JSON.parse(r.body) as { command_string: string }).command_string.trim().replace(/^(reg) +(query)\b.*/, '$1 $2').replace(/^(?!reg query)(\S+).*/s, '$1'))
  expect([...new Set(names)].sort()).toEqual(readCommands)
}, 600_000)

test('re-pinned falcon-axi hides every returned value the recorded earlier version hid', async () => {
  const fields = await observe([...surfaces, ...textSurfaces]), pick = (list: ParityCase[]) => Object.fromEntries(list.map(c => [c.name, fields[c.name]!]))
  const counts = { ...hiddenFieldCounts(pick(surfaces), chunks), ...hiddenFieldCounts(pick(textSurfaces), textChunks) }, runs = hiddenFieldRuns(fields)
  const silent = [...missingControls(pick(surfaces), (_, i) => chunks[i]!.control), ...missingControls(pick(textSurfaces), (_, i) => textChunks[i]!.control)], earlier = earlierRecording('falcon-axi')
  if (!earlier) {
    // 1.4 prints no description.
    expect(silent).toEqual(textChunks.map((_, i) => `detection description ${i}`))
    recordHiddenFields('falcon-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts })
    return
  }
  const recorded = earlierHiddenFields('falcon-axi')
  expect(recorded.version).toBe(earlier.recording.version)
  expect(runs).toEqual(recorded.runs)
  expect(silent).toEqual([])
  // 2.0 prints a detection's description, which 1.4 did not, so it is held to what 1.4 hid in the same text as a command line.
  recorded.counts['detection description'] = recorded.counts['detection command line']!
  expect(newlyShown(recorded.counts, counts, chunks)).toEqual([])
}, 600_000)

test('re-pinned falcon-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('falcon-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'falcon-axi')
  expect(falconProfile.fields()).toEqual(before.fields())
  // The RTR schema is held to the recorded one itself, because `before` also gets Artium's own changes.
  expect(falconProfile.inputSchema.properties.rtr).toEqual((earlier.recording.credentialSchema.properties as Record<string, unknown>).rtr)
  const accepted: [Record<string, unknown>, boolean][] = [[credential, true], [{ ...credential, showSecrets: true }, false], [{ ...credential, showSecrets: false }, false], [{ ...credential, rtr: {} }, false], [{ ...credential, rtr: { commands: ['ps'] } }, false],
    [{ ...credential, rtr: { enabled: true } }, true], [{ ...credential, rtr: { enabled: false } }, true], [{ ...credential, rtr: { enabled: true, commands: readCommands } }, true], [{ ...credential, rtr: { enabled: true, commands: ['rm'] } }, false],
    [{ ...credential, rtr: { enabled: true, commands: ['eventlog backup'] } }, false], [{ ...credential, writes: {} }, false], [{ ...credential, writes: { allowWrites: true } }, false], [{ ...credential, region: 'https://@api.us-2.crowdstrike.com' }, true], [{ ...credential, region: 'us-2 ' }, true]]
  for (const [value, valid] of accepted) {
    expect(before.credentialSchema.safeParse(value).success, JSON.stringify(value)).toBe(valid)
    expect(falconProfile.credentialSchema.safeParse(value).success, JSON.stringify(value)).toBe(valid)
  }
})

test('re-pinned falcon-axi serves agents the skill text of the recorded earlier version', () => {
  const earlier = earlierRecording('falcon-axi'), root = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/falcon-axi')
  const version = (JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string }).version, recorded = join(process.cwd(), 'test/pin-parity/falcon-axi.skill.md')
  const served = loadToolSkill('falcon-axi', join(root, 'skills/falcon-axi/SKILL.md')).replaceAll(`/blob/v${version}/`, '/blob/v<version>/')
  if (!earlier) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
