import { readFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createFalconAdapter, falconProfile } from '../../src/server/adapters/falcon.js'
import { earlierRecording, parityHarness, previewField, record, type Access, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, newlyShown, recordHiddenFields, silentSurfaces, type Chunk } from './hidden-fields.js'
import { randomSecretTexts } from './random-secret-texts.js'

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

const fieldChunks = hiddenFieldChunks('F', 300)
const textChunks = randomSecretTexts(20_261_224, 360, 60)
const generated: Record<string, Chunk> = Object.fromEntries([...fieldChunks.map((c, i) => [`fields-${i}`, c]), ...textChunks.map((c, i) => [`texts-${i}`, c])])
const chunkOf = (text: string) => { const name = /(?:fields|texts)-\d+/.exec(text)?.[0]; return name ? generated[name] : undefined }

// The answers of a traffic exclusion removal, by address, and the mutation whose result the next status read shows.
const exclusions = ['192.0.2.10', '192.0.2.11', '192.0.2.12', '192.0.2.13']

const answer = (res: ServerResponse, status: number, body: unknown) => { res.statusCode = status; res.end(typeof body === 'string' ? body : JSON.stringify(body)) }
const refusal = (res: ServerResponse, path: string): boolean => {
  const match = /(401|403|500)-(falcon|text|html|string|cut|list)/.exec(path); if (!match) return false
  const { type, body } = refusalBodies[match[2]!]!
  res.setHeader('content-type', type); answer(res, Number(match[1]), body); return true
}
const vendorFake = (): Vendor => {
  let removedNow: string[] | undefined, rtrCommand = ''
  return ({ method, path, body }, res) => {
    const url = new URL(path, 'https://vendor.invalid'), p = url.pathname
    if (p === '/oauth2/token') {
      const id = new URLSearchParams(body).get('client_id') ?? '', refused = /^synthetic-refused-(401|403)$/.exec(id)
      if (refused) { answer(res, Number(refused[1]), refusalBodies.falcon!.body); return }
      answer(res, 201, { access_token: 'CANARY-falcon-token', token_type: 'bearer', expires_in: 1799 }); return
    }
    if (refusal(res, path)) return
    if (p.startsWith('/synthetic/')) {
      const chunk = chunkOf(p), status = /status-(\d+)/.exec(p)
      if (chunk) { answer(res, status ? Number(status[1]) : 200, status ? { errors: [{ message: 'Synthetic refusal' }], ...chunk.body } : { resources: [chunk.body] }); return }
      if (p.endsWith('/unavailable')) { answer(res, 503, { errors: [{ code: 503, message: 'Synthetic outage' }] }); return }
      if (p.endsWith('/dropped')) { res.socket?.destroy(); return }
      if (p.endsWith('/interrupted')) { res.writeHead(200, { 'content-length': '100' }); res.write('{"resources":['); setTimeout(() => res.socket?.destroy(), 50); return }
      if (p.endsWith('/redirect')) { res.writeHead(302, { location: 'https://vendor.invalid/elsewhere' }); res.end(); return }
      if (p.endsWith('/own-plain')) { answer(res, 200, { resources: [{ note: `x ${credential.clientSecret} y CANARY-falcon-token z` }] }); return }
      if (p.endsWith('/own-encoded')) { answer(res, 200, { resources: [{ basic: `Basic ${text64(`${credential.clientId}:${credential.clientSecret}`)}`, exact: text64(credential.clientSecret) }] }); return }
      answer(res, 200, { meta: { trace_id: 'synthetic-trace' }, resources: [{ id: 'synthetic', password: 'CANARY-vendor-password', token: 'CANARY-vendor-token', enabled: true, uninstall_token: 'synthetic-uninstall', next_token: 'synthetic-page' }], echoed: method }); return
    }
    if (p === '/alerts/queries/alerts/v2') { answer(res, 200, { resources: ['ind:synthetic:1', 'ind:synthetic:2'], meta: { pagination: { offset: 0, total: 2 } } }); return }
    if (p === '/alerts/entities/alerts/v2') {
      const ids = (JSON.parse(body) as { composite_ids: string[] }).composite_ids
      answer(res, 200, { resources: ids.map(id => {
        const chunk = chunkOf(id), line = chunk ? `${chunk.control} ${Object.values(chunk.body).filter(v => typeof v === 'string').join(' ')}` : 'synthetic.exe --password=CANARY-vendor-line'
        return { composite_id: id, severity: 70, severity_name: 'High', tactic: 'Discovery', technique: 'Synthetic', status: 'new', created_timestamp: '2026-01-01T00:00:00Z', device: { hostname: 'SYNTHETIC-HOST', device_id: device },
          ...chunk && !id.includes('described') ? {} : { description: line }, ...id.includes('described') ? {} : { cmdline: line }, user_name: 'synthetic-user', user_id: 'S-1-5-21-synthetic', logon_domain: 'SYNTHETIC', filename: 'synthetic.exe', filepath: '\\Device\\synthetic.exe', sha256: 'b'.repeat(64) }
      }) }); return
    }
    if (p === '/processes/entities/processes/v1') {
      const id = url.searchParams.get('ids')!, row = { process_id: id, process_id_local: '42', device_id: device, file_name: 'synthetic.exe', command_line: 'synthetic.exe --token=CANARY-vendor-line' }
      answer(res, 200, id === pid ? [row] : { meta: { trace_id: 'synthetic-trace' }, resources: [row], errors: [] }); return
    }
    if (p === '/discover/combined/applications/v1') { answer(res, 200, { resources: [{ id: 'synthetic-app', name: 'Synthetic', vendor: 'Synthetic', version: '1' }], meta: { pagination: { total: 1 } } }); return }
    if (p === '/real-time-response/queries/sessions/v1') { answer(res, 200, { resources: ['synthetic-session'], meta: { pagination: { total: 1, offset: 0 } } }); return }
    if (p === '/real-time-response/entities/sessions/GET/v1') { answer(res, 200, { resources: [{ id: 'synthetic-session', hostname: 'SYNTHETIC-HOST', user_id: 'synthetic-operator', created_at: '2026-01-01T00:00:00Z' }] }); return }
    if (p === '/humio/api/v1/repositories/search-all/queryjobs') { answer(res, 200, { id: 'synthetic-search' }); return }
    if (p.startsWith('/malquery/')) { answer(res, 200, { meta: { reqid: '11111111-1111-4111-8111-111111111111', status: 'done', pagination: { total: 1 } }, resources: [{ sha256: 'a'.repeat(64), family: 'synthetic', filetype: 'PE', filesize: 1 }] }); return }
    if (p === '/identity-protection/combined/graphql/v1') {
      const { query, variables } = JSON.parse(body) as { query: string, variables: { input?: { ipList?: string[] }, ips?: string[] } }
      if (refusal(res, query)) return
      const chunk = chunkOf(query)
      if (chunk) { answer(res, 200, { data: { synthetic: chunk.body } }); return }
      if (/removeFromTrafficInspectionExclusionList/.test(query)) {
        removedNow = variables.input?.ipList ?? variables.ips ?? []
        const typed = { __typename: 'SyntheticPayload' }
        answer(res, removedNow.includes('192.0.2.14') ? 403 : 200, removedNow.includes('192.0.2.14') ? refusalBodies.falcon!.body : { data: { removeFromTrafficInspectionExclusionList: removedNow.includes('192.0.2.13') ? [typed] : typed } }); return
      }
      if (/trafficInspectionExclusionListStatus/.test(query)) {
        const after = removedNow; removedNow = undefined
        const rows = exclusions.filter(ip => !after?.includes(ip) || ip === '192.0.2.11' || ip === '192.0.2.12')
        answer(res, 200, { data: { trafficInspectionExclusionListStatus: rows.map(ip => ({ ip, status: after?.includes(ip) && ip === '192.0.2.11' ? 'PENDING_REMOVE' : 'ACTIVE', protocol: null, port: null })) } }); return
      }
      if (/unavailable/.test(query)) { answer(res, 503, { errors: [{ message: 'Synthetic outage' }] }); return }
      answer(res, 200, { data: { synthetic: { ok: true, password: 'CANARY-vendor-password' } } }); return
    }
    if (p === '/identity-protection/entities/policy-rules/v1') {
      if (url.searchParams.get('ids') === 'unavailable') { answer(res, 503, { errors: [{ code: 503, message: 'Synthetic outage' }] }); return }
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
      const chunk = chunkOf(rtrCommand), out = url.searchParams.get('sequence_id') !== '0' ? '' : chunk ? JSON.stringify(chunk.body) : 'synthetic output password=CANARY-vendor-line\n'
      answer(res, 200, { resources: [{ stdout: out, stderr: '', complete: true, sequence_id: Number(url.searchParams.get('sequence_id')) }] }); return
    }
    answer(res, 404, { errors: [{ code: 404, message: 'Unknown synthetic route' }] })
  }
}

const granted = (...operations: string[]) => ({ writes: { allowWrites: true, operations } })
const listed = granted('identity rule create', 'identity rule delete', 'identity traffic-exclusion remove', 'search start', 'malquery search', 'rtr run')
const rule = { 'rule.json': JSON.stringify({ name: 'Synthetic', action: 'BLOCK', trigger: 'access', enabled: false, simulationMode: true }) }
const createRule: Step[] = [{ args: ['identity', 'rule', 'create', '--body-file', 'rule.json'], files: rule },
  { args: stdout => ['identity', 'rule', 'create', '--body-file', 'rule.json', '--execute', '--confirm', previewField(stdout, 'confirm')], files: rule }]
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
// One command of each kind 2.0 adds, and the shell syntax it accepts for them.
const rtrMatrix = [...rtrRun('ps'), ...rtrRun('ls C:\\'), ...rtrRun('reg query HKLM'), ...rtrRun('eventlog view System'), ...rtrRun('eventlog backup System C:\\x.evtx'), ...rtrRun('eventlog export System'), ...rtrRun('rm C:\\synthetic'),
  ...rtrRun('reg set HKLM x'), ...rtrRun('get C:\\synthetic'), ...rtrRun('put synthetic.exe'), ...rtrRun('run C:\\synthetic.exe'), ...rtrRun('runscript -Raw=```Get-Process | Out-Null```'), ...rtrRun('ls; rm C:\\synthetic'), ...rtrRun('rm $x'), ...rtrRun('help')]
// The same without a second command of a kind, for the settings that only change the outcome of all of them.
const rtrShort = [...rtrRun('ps'), ...rtrRun('eventlog view System'), ...rtrRun('eventlog backup System C:\\x.evtx'), ...rtrRun('rm C:\\synthetic'), ...rtrRun('rm $x'), ...rtrRun('help')]
const rawGet = (path: string, ...extra: string[]): Step => ({ args: ['raw', 'get', '--path', path, ...extra] })
const rawWrite = (path: string, method = 'POST'): Step => ({ args: ['raw', 'write', '--method', method, '--path', path, '--body-file', 'body.json'], files: { 'body.json': '{"name":"synthetic"}' } })
const graphql = (query: string): Step => ({ args: ['identity', 'graphql', '--query', query] })
const mutation = graphql('mutation Synthetic { synthetic { ok } }'), query = graphql('query Synthetic { synthetic { ok } }')
const rawBoth = [rawGet('/synthetic/item'), rawWrite('/synthetic/item'), rawWrite('/synthetic/item', 'DELETE'), query, mutation]
const readWrites: Access = { settings: {}, rawApi: 'read-writes' }
const shapes = Object.keys(refusalBodies), statuses = [401, 403]
const reads: Step[] = [{ args: [] }, { args: ['auth', 'status'] }, { args: ['scopes'] }, { args: ['detection', 'list', '--limit', '1'] }, { args: ['application', 'list'] }, { args: ['rtr', 'session', 'list'] }, query]

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: reads },
  { name: 'detection show', access: { settings: {} }, steps: [{ args: ['detection', 'show', 'ind:synthetic:1'] }] },
  { name: 'process show with a list answer', access: { settings: {} }, steps: [{ args: ['process', 'show', pid] }] },
  { name: 'process show with the standard envelope', access: { settings: {} }, steps: [{ args: ['process', 'show', `pid:${device}:43`] }] },
  { name: 'application filters', access: { settings: {} }, steps: ["vendor:'Synthetic'", "name:'*'", "host.hostname:'SYN*'"].map(f => ({ args: ['application', 'list', '--filter', f] })) },
  { name: 'application wildcard filters', access: { settings: {} }, steps: ["vendor:'Syn*'", "name:*'syn*'", "version:['1*','2']"].map(f => ({ args: ['application', 'list', '--filter', f] })) },
  { name: 'dedicated writes listed', access: { settings: listed }, steps: [...dedicated, ...searches] },
  { name: 'dedicated writes on a credential with rtr only', access: { settings: listed, credential: { rtr: { enabled: true } } }, steps: dedicated },
  { name: 'traffic exclusion outcomes', access: { settings: listed }, steps: removeExclusion('192.0.2.11') },
  { name: 'traffic exclusion still active', access: { settings: listed }, steps: removeExclusion('192.0.2.12') },
  { name: 'traffic exclusion answered with a list', access: { settings: listed }, steps: removeExclusion('192.0.2.13') },
  { name: 'traffic exclusion refused by Falcon', access: { settings: listed }, steps: removeExclusion('192.0.2.14') },
  { name: 'dedicated writes not listed', access: { settings: granted('rtr run') }, steps: [...dedicated, ...executeOnly, ...searches] },
  { name: 'dedicated writes with writes off', access: { settings: { writes: { allowWrites: false, operations: listed.writes.operations } } }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes with writes removed', access: { settings: {} }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes with the legacy switch', access: { settings: { allowWrites: true }, credential: { rtr: { enabled: true } } }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes on a read-only credential', access: { settings: listed, credential: { rtr: { enabled: true } }, readOnlyCredential: true }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps')] },
  { name: 'dedicated writes for a role without writes', access: { settings: listed, credential: { rtr: { enabled: true } }, roleWrites: false }, steps: [...dedicated, ...executeOnly, ...searches, ...rtrRun('ps'), mutation] },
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
  { name: 'raw query values', access: readWrites, steps: ['name=synthetic', 'password=synthetic', 'x-api-key=synthetic', 'filter=password=synthetic'].map(q => rawGet('/synthetic/item', '--query', q)) },
  { name: 'raw write refused by Falcon', access: readWrites, steps: statuses.flatMap(s => shapes.map(b => rawWrite(`/refusals/${s}-${b}`))) },
  { name: 'raw read refused by Falcon', access: readWrites, steps: [...statuses, 500].flatMap(s => shapes.map(b => rawGet(`/refusals/${s}-${b}`))) },
  { name: 'graphql refused by Falcon', access: { settings: {} }, steps: statuses.flatMap(s => shapes.flatMap(b => ['mutation', 'query'].map(kind => graphql(`${kind} Synthetic { synthetic(name: "${s}-${b}") { ok } }`)))) },
  { name: 'graphql mutation with a vendor 503', access: { settings: {} }, steps: [graphql('mutation Synthetic { unavailable { ok } }')] },
  { name: 'own credential echoed by Falcon', access: readWrites, steps: [rawGet('/synthetic/own-plain'), rawGet('/synthetic/own-encoded')] },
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

// Every allowed difference between 1.4.0 and 2.0.0 inside Artium. Anything else fails.
type Ran = Extract<Observation, { outcome: 'ran' }>
type Change = (observed: Ran) => Ran
const swap = (from: string, to: string): Change => o => { expect(o.stdout).toContain(from); return { ...o, stdout: o.stdout.replaceAll(from, to) } }
const all = (...changes: Change[]): Change => o => changes.reduce((value, change) => change(value), o)
const each = (change: Change) => (recorded: Observation[]) => recorded.map(o => o.outcome === 'ran' ? change(o) : o)
const at = (changes: Record<number, Change>) => (recorded: Observation[]) => recorded.map((o, i) => changes[i] ? changes[i](o as Ran) : o)

// Artium now always hands over `writes` and `rtr`. Settings a credential had stay as they were, and the added values are what 1.4.0 took a missing setting for.
const explicitSettings: Change = o => ({ ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, content]) => {
  const profile = (content as { profiles?: { artium: { rtr?: { enabled: boolean, commands?: string[] } } } }).profiles?.artium
  return [name, profile ? { ...content as object, profiles: { artium: { writes: { allowWrites: false, operations: [] }, ...profile, rtr: { commands: readCommands, enabled: false, ...profile.rtr } } } } : content]
})) })) })
// An RTR preview also names what the command does and the Falcon permission it needs, and the journal names the effect.
const rtrLabels: Change = o => ({ ...o, stdout: o.stdout.replace(/^( {2}enabled: (?:true|false)\n)(?= {2}allowed_commands)/m, '$1  effect: read\n  tier: read\n  required_scope: "Real time response:read"\n'),
  ...o.journal ? { journal: o.journal.map(j => j.replace(/("target":"<hex>","command":"(?:[^"\\]|\\.)*",)/g, '$1"effect":"read",')) } : {} })
// A refused RTR command is refused as before. The words changed, and a command with shell syntax gets the refusal of its command (exit 1) in place of a syntax error (exit 2).
const outsideList = `error: RTR command is outside the profile's rtr.commands restriction\ncode: READ_ONLY_VIOLATION\nhelp[1]: "Add the command to the selected profile's rtr.commands, or remove rtr.commands so Falcon decides from the API client's scopes"\n`
const notAccepted = `error: RTR command is outside the commands Falcon's command API accepts\ncode: READ_ONLY_VIOLATION\nhelp[1]: "Run \`artium-axi falcon-axi rtr run --help\` for the accepted commands and their subcommands"\n`
const rtrRefusals = (recorded: Observation[], steps: Step[]) => recorded.map((o, i) => {
  if (o.outcome !== 'ran') return o
  const command = (steps[i]!.args as string[])[4]!
  if (o.stdout.startsWith('error: RTR command is outside the effective read-only command set')) return { ...o, stdout: command === 'help' ? notAccepted : outsideList }
  if (o.stdout.startsWith('error: eventlog permits only view and list')) return { ...o, stdout: outsideList }
  // The syntax error stays for a command the credential allows.
  if (o.stdout.startsWith('error: RTR requires one command without shell syntax') && !/^ls\b/.test(command)) return { ...o, exitCode: 1, stdout: outsideList }
  return o
})
// A traffic exclusion removal also says which addresses are gone, still pending and still listed.
const removal = (removed: string[], pending: string[], still: string[]) => (['removed', 'pending', 'not_removed'] as const).map((name, i) => { const ips = [removed, pending, still][i]!; return ips.length ? `${name}[${ips.length}]: ${ips.join(',')}\n` : `${name}: []\n` }).join('')
const removalResult = (...lists: Parameters<typeof removal>) => swap('\nbefore[1]', `\n${removal(...lists)}before[1]`)
const removalAnswer = (stdout: string) => stdout.slice(stdout.indexOf('run: <hex>\n'))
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
With no rtr setting every command above is allowed. rtr.enabled true without rtr.commands allows only the read commands. A list narrows it.
help, clear and history exist only in the interactive console.
Read commands refuse shell syntax. Write commands pass it to Falcon as data, for example runscript -Raw.
get uploads the file to the Falcon cloud. falcon-axi does not download it.
`
const rtrSummary = swap('preview or execute one read-only RTR command on one host', 'preview or execute one RTR command on one host')

const changes: Record<string, (recorded: Observation[]) => Observation[]> = {
  // The scope list names the two scopes only the RTR write commands need. Artium still refuses those commands.
  'reads with writes off': at({ 2: all(swap('scopes[49]', 'scopes[51]'), swap('  "Sensor Usage:read"', '  "Real time response:write",write,rtr run,selected --command\n  "Real time response (admin):write",write,rtr run,selected --command\n  "Sensor Usage:read"')) }),
  // New output: the user, file and description of a detection.
  'detection show': at({ 0: all(swap('  status: new\n', '  user_name: synthetic-user\n  user_id: S-1-5-21-synthetic\n  logon_domain: SYNTHETIC\n  status: new\n'),
    swap('  cmdline: ', '  filename: synthetic.exe\n  filepath: "\\\\Device\\\\synthetic.exe"\n  sha256: <hex>\n  cmdline: '),
    swap('vendor-line\n', 'vendor-line\n  description: synthetic.exe --password=CANARY-vendor-line\n')) }),
  // Falcon's standard answer is read now. 1.4.0 called it malformed.
  'process show with the standard envelope': at({ 0: o => ({ ...o, exitCode: 0, stdout: `process:\n  command_line: synthetic.exe --token=CANARY-vendor-line\n  device_id: <hex>\n  file_name: synthetic.exe\n  process_id: "pid:<hex>:43"\n  process_id_local: "42"\n  start_timestamp: unknown\n  start_timestamp_raw: unknown\n  stop_timestamp: unknown\n  stop_timestamp_raw: unknown\n` }) }),
  // New refusal before sending: a wildcard in an application's name, vendor or version.
  'application wildcard filters': each(wildcardRefusal),
  'dedicated writes listed': at({ 5: removalResult(['192.0.2.10'], [], []) }),
  'dedicated writes on a credential with rtr only': at({ 5: removalResult(['192.0.2.10'], [], []) }),
  'dedicated writes for a role without writes': at({ 5: removalResult(['192.0.2.10'], [], []) }),
  'traffic exclusion outcomes': at({ 1: removalResult([], ['192.0.2.11'], []) }),
  // New failure: an address still on the list after the removal. 1.4.0 reported success and left the caller to read `after`.
  'traffic exclusion still active': at({ 1: o => {
    const lists = o.stdout.slice(o.stdout.indexOf('before[1]')), answered = removalAnswer(o.stdout)
    return { ...o, exitCode: 1, stdout: `${o.stdout.slice(0, -answered.length)}error: Falcon did not confirm the traffic inspection exclusion removal\ncode: UPSTREAM_ERROR\n${removal([], [], ['192.0.2.12'])}${lists.trimEnd()}\nupstream_status: 200\nupstream_body:\n  data:\n    removeFromTrafficInspectionExclusionList:\n      __typename: SyntheticPayload\nhelp[3]: "Still on the exclusion list after the removal: 192.0.2.12","Reconcile the exclusion list before retrying","Re-read the list with \`artium-axi falcon-axi identity graphql --query 'query TrafficInspectionExclusions { trafficInspectionExclusionListStatus { ip status protocol port } }'\`"\n` }
  } }),
  // An acknowledgement in list form is accepted now, so the removal is checked with the same read as any other.
  'traffic exclusion answered with a list': at({ 1: o => ({ ...o, exitCode: 0, requests: [...o.requests, o.requests[1]!],
    stdout: `${o.stdout.slice(0, o.stdout.indexOf('error: '))}run: <hex>\nstatus: 200\ncontent_type: application/json; charset=utf-8\nbody:\n  data:\n    removeFromTrafficInspectionExclusionList[1]{__typename}:\n      SyntheticPayload\n${removal(['192.0.2.13'], [], [])}before[1]{ip,status,protocol,port}:\n  192.0.2.13,ACTIVE,null,null\nafter: []\n` }) }),
  // Falcon's refusal of one RTR command names the command's permission and no longer blames a missing subscription.
  'rtr command failures': at({ 0: refusedCommand('') }),
  'rtr command refused for a member': at({ 0: refusedCommand(',"Supply the same tenant selection used for this invocation when following these suggestions"') }),
  // The tool hides its own secret in base64 too, so Artium's output scan has nothing left to refuse and the rest of the answer is shown.
  'own credential echoed by Falcon': ([plain, encoded]) => [plain!, { ...plain as Ran, requests: encoded!.requests, stdout: (plain as Ran).stdout.replace(/ {2}resources[^]*/, '  resources[1]{basic,exact}:\n    "Basic [redacted]6[redacted]=","[redacted]="\n') }],
  'sign-in refused with 401': at({ 6: notSent('the Falcon credential was rejected'), 8: notSent('the Falcon credential was rejected') }),
  'sign-in refused with 403': at({ 6: notSent('the Falcon credential was refused'), 8: notSent('the Falcon credential was refused') }),
  // The help now also covers use without Artium and the RTR write commands. Artium still refuses those commands, whatever the help lists.
  'agent-visible write help': at({
    0: swap('refuses it.\nVariables are', 'refuses it.\nOutside a hosted run, a profile with writes.allowWrites false, or with a writes.operations list that does not name identity-graphql, also refuses a mutation before it is sent.\nVariables are'),
    1: writeHelp('identity-rule-create'), 2: writeHelp('identity-rule-delete'), 3: writeHelp('identity-traffic-exclusion-remove'),
    4: swap('No profile opt-in, preview, confirmation or journal is needed; FALCON_AXI_READ_ONLY=1 refuses the request before it is sent.',
      'No preview, confirmation or journal is needed.\nwrites.allowWrites false, a writes.operations list without "raw-write", or FALCON_AXI_READ_ONLY=1 refuses the request before it is sent.\nWith FALCON_AXI_HOSTED=1 only FALCON_AXI_READ_ONLY=1 refuses it.'),
    5: all(swap('Execution requires profile rtr.enabled=true and exact host:command confirmation.', 'Execution needs exact host:command confirmation and is refused when the profile sets rtr.enabled false.\nWith FALCON_AXI_HOSTED=1 it needs a file profile with rtr.enabled true.'),
      swap('eventlog permits only view and list; help, clear and history exist only in the interactive console.\nNo shell syntax; eventlog backup/export, scripts, and file transfers are excluded.\n', rtrWriteHelp),
      o => ({ ...o, stdout: `${o.stdout.trimEnd()}\n  artium-axi falcon-axi rtr run <hex> --command 'kill 4242'\n` })),
  }),
  'agent-visible help': at({ 0: all(swap('falcon-axi 1.4.0 - ', 'falcon-axi 2.0.0 - '), rtrSummary), 1: rtrSummary }),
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
  harnesses = await Promise.all(Array.from({ length: 6 }, () => parityHarness({ tool: 'falcon-axi', adapter: createFalconAdapter, bin: '.typescript-build/src/bin.js', transport: 'test/fake-service/falcon-transport.mjs', vendor: vendorFake(), credential, journal: true,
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
}, 600_000)

test('re-pinned falcon-axi hides every returned value the recorded earlier version hid', async () => {
  const fields = await observe([...surfaces, ...textSurfaces]), pick = (list: ParityCase[]) => Object.fromEntries(list.map(c => [c.name, fields[c.name]!]))
  const counts = { ...hiddenFieldCounts(pick(surfaces), chunks), ...hiddenFieldCounts(pick(textSurfaces), textChunks) }, runs = hiddenFieldRuns(fields)
  const silent = [...silentSurfaces(pick(surfaces), chunks), ...silentSurfaces(pick(textSurfaces), textChunks)], earlier = earlierRecording('falcon-axi')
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
