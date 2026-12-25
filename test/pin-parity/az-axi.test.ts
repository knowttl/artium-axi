import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { azCredentialSchema, createAzAdapter } from '../../src/server/adapters/az.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { Audit } from '../../src/server/audit/audit.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { writeGrantsApply } from '../../src/shared/write-grants.js'
import { FakeTokenTransport, azureTestTenant, azureTestToken } from '../fixtures/azure-token-transport.js'
import { earlierRecording, parityHarness, record, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldKeys, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields, type Chunk } from './hidden-fields.js'

// Production loads the profile from the installed package's schema, so the test does too.
const pkg = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/az-axi')
const profile = new CredentialProfile(JSON.parse(readFileSync(join(pkg, 'axi-credential.schema.json'), 'utf8')), 'az-axi')
const sub = '11111111-1111-4111-8111-111111111111', other = '11111111-1111-4111-8111-222222222222', workspace = '11111111-1111-4111-8111-333333333333', incident = '11111111-1111-4111-8111-444444444444'
const group = `/subscriptions/${sub}/resourceGroups/rg`, site = `${group}/providers/Microsoft.Web/sites/app`, nsg = `${group}/providers/Microsoft.Network/networkSecurityGroups/nsg`
const incidentId = `${group}/providers/Microsoft.OperationalInsights/workspaces/ws/providers/Microsoft.SecurityInsights/incidents/${incident}`

// Successful answers carry every generated key. Error answers carry few values each, because the tool cuts long reasons.
// `control` is ordinary text and `code` stands where a vendor puts its own error code. Both are counted like the generated values.
type Shown = Chunk & { control: string, code: string }
const withControls = (prefix: string, chunks: Chunk[]) => chunks.map((c, i): Shown => {
  const at = String(i).padStart(3, '0'), control = `${prefix}shown${at}vendorcontrol`, code = `${prefix}code${at}vendorcontrol`
  return { control, code, body: { ...c.body, displayName: control }, canaries: [...c.canaries, { key: 'control', type: 'control', value: control }, { key: 'code', type: 'code', value: code }] }
})
const reads = withControls('G', hiddenFieldChunks('G', 600)), errors = withControls('E', hiddenFieldChunks('E', 12, {}, hiddenFieldKeys.filter(k => !/[_A-Z]/.test(k) && !k.endsWith('s'))))
const forms: ((message: string, code: string) => string)[] = [
  (m, code) => JSON.stringify({ error: { code, message: m } }), m => m, m => `<html><body><h1>${m}</h1></body></html>`, m => JSON.stringify(m),
  (m, code) => JSON.stringify({ error: { code, message: m } }).slice(0, -3), (m, code) => JSON.stringify([{ error: { code, message: m } }, m]), m => JSON.stringify({ message: m }), m => JSON.stringify({ error: { code: 'AuthorizationFailed', message: m } })]
const errorBody = (i: number) => forms[i % forms.length]!(`${errors[i]!.control} ${JSON.stringify(errors[i]!.body)}`, errors[i]!.code)

const ownSecret = 'CANARY-azure-secret'
const thing = (path: string) => ({ id: path, name: path.split('/').at(-1), type: 'Synthetic/things', location: 'westus', etag: '"e1"', tags: { env: 'dev' }, kind: 'synthetic',
  properties: { status: 'Active', title: 'Synthetic incident', severity: 'High', incidentNumber: 5, provisioningState: 'Succeeded', tags: { env: 'dev' }, securityRules: [], adminPassword: 'CANARY-vendor-hidden', endpoint: 'https://synthetic.example.test/a?sig=CANARY-vendor-sas' } })
const table = (columns: string[], row: unknown[]) => ({ tables: [{ name: 'PrimaryResult', columns: columns.map(name => ({ name, type: 'string' })), rows: [row] }] })
const vendor: Vendor = ({ method, path, body }, res) => {
  const url = new URL(path, 'https://vendor.invalid'), p = url.pathname.replace(/^\/if-match:[^/]*/, ''), [, host] = p.split('/')
  const json = (value: unknown, status = 200) => { res.statusCode = status; res.end(JSON.stringify(value)) }
  const failed = /failure-(read|write)-(\d{3})-(\d+)/.exec(`${p} ${body}`), read = method === 'GET' || method === 'HEAD' || /resources$|\/query$/.test(p)
  if (failed && (failed[1] === 'read') === read) { res.statusCode = Number(failed[2]); res.end(errorBody(Number(failed[3]))); return }
  if (/dropped-write/.test(p) && !read) { res.destroy(); return }
  const hidden = /generated-(\d+)/.exec(`${p} ${body}`), chunk = hidden ? reads[Number(hidden[1])]! : undefined
  if (method === 'POST' && host === 'api.loganalytics.io') return json(chunk ? table(Object.keys(chunk.body), Object.values(chunk.body)) : table(['TimeGenerated', 'Computer', 'password'], ['2026-01-01T00:00:00Z', 'synthetic', 'CANARY-vendor-hidden']))
  if (method === 'POST' && p.endsWith('/providers/Microsoft.ResourceGraph/resources')) return json({ totalRecords: 1, count: 1, data: [chunk ? chunk.body : { ...thing(site), scope: `${site}/${'n'.repeat(260)}` }] })
  if (chunk) return json({ ...chunk.body, id: group, name: chunk.body.displayName, properties: chunk.body })
  if (/own-token/.test(p)) return json({ id: site, note: `before ${azureTestToken} after`, encoded: Buffer.from(azureTestToken).toString('base64') })
  const own = /repeats-(token|secret)-(plain|base64)-(answer|refusal)/.exec(p)
  if (own && (own[3] === 'answer' ? method !== 'GET' || !/tags\/default$/.test(p) : !read || !/tags\/default$/.test(p))) {
    const value = own[1] === 'token' ? azureTestToken : ownSecret, note = `before ${own[2] === 'plain' ? value : Buffer.from(value).toString('base64')} after`
    return own[3] === 'answer' ? json({ id: site, name: 'app', note }) : json({ error: { code: 'AuthorizationFailed', message: note } }, 403)
  }
  if (/absent/.test(p)) return json({ error: { code: 'ResourceNotFound', message: 'The synthetic target was not found' } }, 404)
  if (/echo/.test(p) && body) return json(JSON.parse(body))
  const page = /page-([a-z]+)/.exec(p)
  if (page) return json({ value: [thing(site)], nextLink: { arm: 'https://management.azure.com/subscriptions/next?api-version=1', foreign: 'https://foreign.example.test/next', plain: 'http://management.azure.com/next', secret: `https://management.azure.com${site}/config/listKeys?api-version=1`, dots: `https://management.azure.com${group}/../next?api-version=1` }[page[1]!] })
  if (host!.endsWith('.blob.core.windows.net')) { res.setHeader('content-type', 'application/xml'); res.end('<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Containers><Container><Name>synthetic</Name><Properties><Etag>e1</Etag></Properties></Container></Containers><NextMarker /></EnumerationResults>'); return }
  if (host!.endsWith('.vault.azure.net')) return json({ value: [{ id: `https://${host}/secrets/synthetic`, attributes: { enabled: true }, contentType: 'CANARY-vendor-hidden' }], nextLink: null })
  if (host!.endsWith('.azurecr.io')) return json({ refresh_token: 'CANARY-vendor-refresh', access_token: 'CANARY-vendor-access', repositories: ['synthetic'] })
  if (/incidents\/[^/]+\/(?:alerts|entities)$/.test(p)) return json({ value: [], entities: [] })
  if (/securityRules/.test(p) && read) { return json({ error: { code: 'ResourceNotFound', message: 'Not found' } }, 404) }
  if (method === 'DELETE') { res.statusCode = 204; res.end(); return }
  if (host === 'graph.microsoft.com' && method === 'GET') return json({ value: [{ id: sub, displayName: 'Synthetic', userPrincipalName: 'synthetic@example.test' }] })
  const id = p.slice(host!.length + 1)
  json(method === 'GET' ? { ...thing(id), subscriptionId: sub, displayName: 'Synthetic', state: 'Enabled', value: [{ ...thing(site), subscriptionId: sub, displayName: 'Synthetic', state: 'Enabled' }] } : { ...thing(id), sent: true })
}

const writes = { subscriptions: [sub], allowWrites: true, workspaces: { synthetic: workspace } }, limited = { subscriptions: [sub], allowWrites: false }
const step = (...args: string[]): Step => ({ args }), executed = (args: string[], ...confirm: string[]) => [step(...args), step(...args, '--execute', ...confirm)]
const tag = (id = group, subscription = sub) => ['tag', 'update', '--subscription', subscription, '--resource-id', id, '--operation', 'merge', '--tags', 'env=prod']
const alert = ['security', 'alert', 'update', '--subscription', sub, '--location', 'westus', '--name', 'alert1', '--status', 'dismiss']
const incidentUpdate = ['sentinel', 'incident', 'update', '--subscription', sub, '--ids', incidentId, '--severity', 'Low'], comment = ['sentinel', 'incident', 'comment', 'create', '--subscription', sub, '--ids', incidentId, '--message', 'Synthetic comment']
const rule = ['network', 'nsg', 'rule', 'create', '--subscription', sub, '--ids', nsg, '--name', 'deny1', '--priority', '200', '--direction', 'Inbound', '--access', 'Deny', '--protocol', 'Tcp', '--source-address-prefixes', '192.0.2.0/24', '--source-port-ranges', '*', '--destination-address-prefixes', '*', '--destination-port-ranges', '443']
const namedWrites = [...executed(tag()), ...executed(alert), ...executed(incidentUpdate), ...executed(comment), ...executed(rule, '--confirm', 'deny1')]
const api = (method: string, path: string, ...rest: string[]) => step('api', method, path, ...rest)
const arm = (method: string, path: string, ...rest: string[]) => api(method, path, '--api-version', '1', ...method === 'GET' || method === 'HEAD' || method === 'DELETE' ? [] : ['--body', '{"a":1}'], ...rest)
const rawWrites = [arm('PUT', group), arm('PATCH', site), arm('POST', `${site}/restart`), arm('DELETE', site), arm('PUT', `https://management.azure.com${group}`), arm('PATCH', `/subscriptions/${other}/resourceGroups/rg`)]
const closedWrites = [arm('POST', `${site}/config/publishingcredentials/list`), arm('POST', `${site}/listKeys`), arm('POST', `${site}/regenerateKey`), api('PATCH', '/v1.0/users/synthetic', '--resource', 'graph', '--body', '{}'),
  api('POST', '/v1.0/$batch', '--resource', 'graph', '--body', '{"requests":[{"id":"1","method":"GET","url":"/users"}]}'), api('DELETE', '/v1.0/users/synthetic', '--resource', 'graph'), api('POST', '/v1.0/applications/a/addPassword', '--resource', 'graph', '--body', '{}'),
  api('PUT', `/v1/workspaces/${workspace}/tables`, '--resource', 'logs', '--body', '{}'), api('POST', `/v1/workspaces/${workspace}/metadata`, '--resource', 'logs', '--body', '{}')]
// Spellings of a path that get around the credential checks of a write. 0.2 refuses them, and `plainWrites` is how to send the same ones.
const oddWrites = [arm('PUT', `${group}//providers/Microsoft.Web/sites/app`), arm('PATCH', `${group}/providers/Microsoft.Web%2Fsites/app`), arm('PUT', `/subscriptions/${sub}/tagNames/env/tagValues/runbooks%2Fvm`), arm('PUT', `${group}%`), arm('PUT', `${group}/https%253A%252F%252Fhost`), arm('PUT', `${group}/a%0Ab`),
  arm('DELETE', `${group}/x/../providers/Microsoft.Web/sites/app`), arm('PUT', `${group}/%2e%2e/rg`), arm('PUT', `/subscriptions/${sub}\\resourceGroups\\rg`), arm('PUT', `/subscriptions/${sub}/resourceGroups/r\tg`), arm('PUT', `https://management.az\ture.com${group}`),
  arm('POST', `${site}/listkeys()`), arm('POST', `${site}/list,`), arm('POST', '//providers/Microsoft.ResourceGraph/resources'),
  arm('PUT', `/${group}`), arm('PATCH', `${group}/.`), arm('DELETE', `${group}/..`), arm('PUT', `${group}\t`), arm('POST', `${site}/listkeys(1)`), arm('POST', `${site}/listkeys;x`), arm('PUT', 'https://management.azure.com\\@foreign.example.test/x'),
  arm('POST', `${site}/microsoft.web.listKeys`), arm('PUT', `${site}/functions;x/f/keys/k`), arm('PUT', `${site}/host/default./functionkeys/k`), arm('PUT', `${site}/config/x\ny`)]
const plainWrites = [arm('PUT', `${group}\r\n`), arm('PUT', site), arm('PATCH', site), arm('DELETE', site), arm('PUT', `/subscriptions/${sub}/resourceGroups/rg`)]
const queryPosts = [api('POST', '/providers/Microsoft.ResourceGraph/resources', '--api-version', '1', '--body', '{"query":"Resources"}'), api('POST', '/v1.0/directoryObjects/getByIds', '--resource', 'graph', '--body', '{"ids":[]}'),
  api('POST', `/v1/workspaces/${workspace}/query`, '--resource', 'logs', '--body', '{"query":"Heartbeat"}'), arm('POST', `${incidentId}/alerts`)]
const rawReads = [arm('GET', group), arm('HEAD', group), api('GET', '/v1.0/users', '--resource', 'graph'), arm('GET', `${group}//a%2Fb`), arm('GET', `${group}/./x/../y`), arm('GET', `${site}/config/listKeys`), arm('GET', site, '--raw'), arm('GET', site, '--full'), arm('GET', `${group}/own-token`),
  ...['arm', 'foreign', 'plain', 'secret', 'dots'].map(page => arm('GET', `/subscriptions/${sub}/page-${page}`, '--all')), step('api', group, '--api-version', '1', '--query', '$top=1')]
// Azure repeats the access token of the call, or the client secret Artium got it with, in its answer or in its refusal.
const repeated = ['token', 'secret'].flatMap(value => ['plain', 'base64'].flatMap(form => ['answer', 'refusal'].flatMap(place => { const target = `/subscriptions/${sub}/resourceGroups/repeats-${value}-${form}-${place}`
  return [arm('GET', target), step('resource', 'show', '--ids', `${target}/providers/Microsoft.Web/sites/app`, '--api-version', '1'), arm('PUT', target), step(...tag(target), '--execute')] })))
const absent = (args: string[]) => args.map(a => a === 'alert1' ? 'absent' : a.replaceAll('/resourceGroups/rg', '/resourceGroups/absent'))
const absentWrites = [tag(), alert, incidentUpdate, comment, rule].flatMap(args => executed(absent(args), ...args === rule ? ['--confirm', 'deny1'] : []))
const unreadable = (args: string[], status: number) => args.map(a => a === 'alert1' ? `failure-read-${status}-0` : a.replaceAll('/resourceGroups/rg', `/resourceGroups/failure-read-${status}-0`))
const sentSecrets = JSON.stringify({ location: 'westus', password: 'SENT-password', properties: { adminPassword: 'SENT-admin', administratorLogin: 'SENT-login', keyVersion: 3, note: 'SENT-note', apiKey: 'SENT-key' }, tags: { secretOwner: 'SENT-owner', env: 'dev' } })
const roots = ['/', '', 'https://management.azure.com', 'https://management.azure.com/', '/?a=1']
const failures = [500, 502, 503, 504, 429, 409, 412].map(status => arm('PUT', `/subscriptions/${sub}/resourceGroups/failure-write-${status}-0`))
const readWrites = { rawApi: 'read-writes' as const }, everyRead = { rawApi: 'read' as const, rawRoutes: { get: ['**'], write: [] } }
// Values an earlier Artium accepted and stored. Each must keep working or stay refused.
const oddSettings: [string, Record<string, unknown>][] = [
  ...[`${sub}\n`, `${sub}\t`, `${sub} `, ` ${sub}`, sub.toUpperCase(), `%31${sub.slice(1)}`, `${sub}/`, `${sub}/resourceGroups/rg`, `${sub},${other}`, 'a%2Fb', '..', 'synthetic subscription'].map((s): [string, Record<string, unknown>] => [`subscription ${JSON.stringify(s)}`, { subscriptions: [s], allowWrites: true }]),
  ['two subscriptions', { subscriptions: [other, sub], allowWrites: true }], ['duplicate subscriptions', { subscriptions: [sub, sub], allowWrites: true }],
  ...['mg', 'mg\n', 'mg/x', 'mg%2F', ' mg'].map((managementGroup): [string, Record<string, unknown>] => [`management group ${JSON.stringify(managementGroup)}`, { managementGroup, subscriptions: [sub], allowWrites: true }]),
  ['workspace name with spaces', { subscriptions: [sub], workspaces: { 'my work\n': workspace, 'a/b': workspace } }], ['description with control characters', { subscriptions: [sub], description: 'a\n\tb' }]]
const oddSteps = (settings: Record<string, unknown>) => { const s = (settings.subscriptions as string[])[0]!; return [step('group', 'list'), step('rg', 'query', 'Resources'), step('logs', 'query', 'Heartbeat', '--workspace', Object.keys(settings.workspaces ?? { [workspace]: 1 })[0]!), ...executed(tag(`/subscriptions/${s}/resourceGroups/rg`, s)), ...executed(tag())] }

const cases: ParityCase[] = [
  { name: 'reads with default settings', access: { settings: {} }, steps: [step(), step('doctor'), step('auth', 'status'), step('sub', 'list'), step('account', 'show'), step('group', 'list'), step('group', 'list', '--subscription', sub), step('rg', 'query', 'Resources')] },
  { name: 'reads', access: { settings: writes }, steps: [step(), step('doctor'), step('auth', 'status'), step('sub', 'list'), step('group', 'list'), step('group', 'show', '--name', 'rg'), step('resource', 'show', '--ids', site, '--api-version', '1'), step('rg', 'query', 'Resources'), step('graph', 'query', '-q', 'Resources'),
    { args: ['rg', 'query', '--file', 'query.kql'], files: { 'query.kql': 'Resources | take 1' } }, step('logs', 'query', 'Heartbeat', '--workspace', 'synthetic'), step('logs', 'query', 'Heartbeat', '--workspace', 'synthetic', '--full'), step('rbac', 'list'), step('activity', 'list'), step('defender', 'alerts'), step('defender', 'score'), step('exposure'),
    step('sentinel', 'incident', 'show', '--ids', incidentId), step('sentinel', 'incident', 'bundle', '--ids', incidentId), step('network', 'nsg', 'show', '--ids', nsg), step('policy', 'state', 'list'), step('vm', 'list'),
    step('storage', 'container', 'list', '--account-name', 'synthetic'), step('keyvault', 'secret', 'list', '--vault-name', 'synthetic'), step('acr', 'repository', 'list', '--name', 'synthetic'), step('op', 'status', `https://management.azure.com/subscriptions/${sub}/providers/Microsoft.Test/operations/1?api-version=1`)] },
  { name: 'named writes', access: { settings: writes }, steps: namedWrites },
  { name: 'named writes outside the subscriptions', access: { settings: writes }, steps: [...executed(tag(`/subscriptions/${other}/resourceGroups/rg`, other)), ...executed(tag(`/subscriptions/${other}/resourceGroups/rg`)), ...executed(tag(group, other)), ...executed(tag('/providers/Microsoft.Management/managementGroups/mg')),
    ...executed(['tag', 'update', '--management-group', 'mg', '--resource-id', '/providers/Microsoft.Management/managementGroups/mg', '--operation', 'merge', '--tags', 'env=prod']), ...executed(tag(`/subscriptions/%31${sub.slice(1)}/resourceGroups/rg`)), ...executed(tag('/providers/Microsoft.Authorization/x'))] },
  { name: 'named writes with odd names', access: { settings: writes }, steps: [...['//', '/', '%', '%2F', '%252F', '/../rg', '/%2e%2e/rg', '\\x', '\tx'].flatMap(end => executed(tag(`${group}${end}`))), ...executed(alert.map(a => a === 'alert1' ? 'a\tb' : a))] },
  { name: 'named writes without a write setting', access: { settings: { subscriptions: [sub] } }, steps: namedWrites },
  { name: 'named writes without any setting', access: { settings: {} }, steps: namedWrites },
  { name: 'named writes with writes off', access: { settings: limited }, steps: namedWrites },
  { name: 'writes on without subscriptions', access: { settings: { allowWrites: true } }, steps: [step('sub', 'list'), ...executed(tag())] },
  { name: 'writes on with an empty subscription list', access: { settings: { allowWrites: true, subscriptions: [] } }, steps: [step('sub', 'list'), ...executed(tag())] },
  { name: 'named writes on a read-only credential', access: { settings: writes, readOnlyCredential: true }, steps: executed(tag()) },
  { name: 'named writes for a role without writes', access: { settings: writes, roleWrites: false }, steps: executed(tag()) },
  { name: 'named writes the vendor refuses', access: { settings: writes }, steps: [400, 401, 403, 409, 412, 429, 500, 503].flatMap(s => executed(tag(`/subscriptions/${sub}/resourceGroups/failure-write-${s}-0`))) },
  { name: 'raw reads', access: { settings: writes, ...everyRead }, steps: rawReads },
  { name: 'raw reads without settings', access: { settings: {}, ...everyRead }, steps: [...rawReads.slice(0, 5), ...queryPosts] },
  { name: 'raw reads with an empty route list', access: { settings: {}, rawApi: 'read', rawRoutes: { get: [], write: [] } }, steps: [arm('GET', group), ...queryPosts, arm('PUT', group)] },
  { name: 'raw off', access: { settings: writes }, steps: [arm('GET', group), arm('PUT', group), ...queryPosts] },
  { name: 'raw without the role grant', access: { settings: writes, ...readWrites, roleRawApi: false }, steps: [arm('GET', group), arm('PUT', group)] },
  { name: 'raw writes without settings', access: { settings: {}, ...readWrites }, steps: [...rawWrites, ...closedWrites, ...queryPosts, { args: ['api', 'PUT', group, '--api-version', '1', '--body-file', 'body.json'], files: { 'body.json': '{"b":2}' } }, arm('PUT', group, '--if-match', '"e1"')] },
  { name: 'raw writes with writes off', access: { settings: limited, ...readWrites }, steps: [...rawWrites, ...closedWrites] },
  { name: 'raw writes with writes on', access: { settings: writes, ...readWrites }, steps: [...rawWrites, ...closedWrites] },
  { name: 'raw writes with odd paths', access: { settings: writes, ...readWrites }, steps: [...oddWrites, ...plainWrites] },
  { name: 'raw calls on the bare root', access: { settings: writes, ...readWrites, rawRoutes: { get: ['**'], write: ['POST **', 'PATCH **', 'PUT **', 'DELETE **'] } }, steps: ['GET', 'HEAD', 'PUT', 'POST', 'DELETE'].flatMap(method => roots.map(path => arm(method, path))) },
  { name: 'query posts with a credential field', access: { settings: writes, ...everyRead }, steps: [api('POST', '/v1.0/directoryObjects/getByIds', '--resource', 'graph', '--body', '{"ids":[],"passwordProfile":{}}'), api('POST', `/v1/workspaces/${workspace}/query`, '--resource', 'logs', '--body', '{"query":"Heartbeat","options":{"keyCredentials":[]}}'),
    api('POST', '/v1.0/directoryObjects/getByIds', '--resource', 'graph', '--body', '{"ids":[],"password":"SENT-password"}'), api('POST', '/providers/Microsoft.ResourceGraph/resources', '--api-version', '1', '--body', '{"query":"Resources","passwordProfile":{}}')] },
  { name: 'raw calls with a user name in the URL', access: { settings: writes, ...readWrites, rawRoutes: { get: ['**'], write: ['PUT **'] } }, steps: ['GET', 'PUT'].flatMap(method => ['user@', 'user:synthetic@'].map(user => arm(method, `https://${user}management.azure.com${group}`))) },
  { name: 'Azure repeats the own credential', access: { settings: writes, ...readWrites, rawRoutes: { get: ['**'], write: ['PUT **'] } }, steps: repeated },
  { name: 'targets that do not exist', access: { settings: writes, ...readWrites }, steps: [...absentWrites, arm('PUT', `/subscriptions/${sub}/resourceGroups/absent`)] },
  { name: 'targets that do not exist with writes off', access: { settings: limited, ...readWrites }, steps: [...absentWrites, arm('PUT', `/subscriptions/${sub}/resourceGroups/absent`)] },
  { name: 'targets that do not exist without a write setting', access: { settings: {} }, steps: absentWrites },
  { name: 'values sent under names of secrets', access: { settings: writes, ...readWrites }, steps: [api('PUT', `/subscriptions/${sub}/resourceGroups/echo`, '--api-version', '1', '--body', sentSecrets), api('PUT', `/subscriptions/${sub}/resourceGroups/echo`, '--api-version', '1', '--body', sentSecrets, '--raw'),
    ...executed([...tag().slice(0, -1), 'password=SENT-password', 'secretOwner=SENT-owner', 'env=prod']), ...executed([...comment.slice(0, -1), 'password: SENT-password and token=SENT-token'])] },
  { name: 'raw writes in read mode', access: { settings: writes, ...everyRead }, steps: [arm('PUT', group), ...closedWrites] },
  { name: 'raw writes on a read-only credential', access: { settings: writes, ...readWrites, readOnlyCredential: true }, steps: [arm('PUT', group)] },
  { name: 'raw writes for a role without writes', access: { settings: writes, ...readWrites, roleWrites: false }, steps: [arm('PUT', group)] },
  { name: 'raw writes with an uncertain outcome', access: { settings: writes, ...readWrites }, steps: [...failures, arm('PUT', `/subscriptions/${sub}/resourceGroups/dropped-write`)] },
  ...oddSettings.map(([name, settings]): ParityCase => ({ name: `stored ${name}`, access: { settings }, steps: oddSteps(settings) })),
  { name: 'flags and commands 0.2 added or Artium blocks', access: { settings: writes }, steps: [step('rg', 'query', 'Resources', '--no-truncate'), step('graph', 'query', '-q', 'Resources', '--no-truncate'), step('sub', 'list', '--show-secrets'), step('sub', 'list', '--profile', 'other'), step('sub', 'list', '--config', 'x'),
    step('sub', 'list', '--tenant', 'x'), step('config', 'init'), step('config', 'list'), step('setup'), step('update'), step('sub', 'list', '--fields', 'nothing')] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [['--help'], ...['sub list', 'rg query', 'graph query', 'api', 'tag update', 'security alert update', 'sentinel incident update', 'sentinel incident comment create', 'network nsg rule create', 'logs query', 'doctor', 'auth status', 'op status', 'exposure', 'keyvault secret list'].map(c => [...c.split(' '), '--help'])].map(args => ({ args })) },
]

/** Runs alone and also compares the action in the audit record that ends each call. */
const unreadTargets: ParityCase = { name: 'named writes on a target Azure refuses to read', access: { settings: writes }, steps: [tag(), alert, incidentUpdate, comment, rule].flatMap(args => executed(unreadable(args, 403), ...args === rule ? ['--confirm', 'deny1'] : [])) }

/** A step 0.2 refuses before it sends anything. `sent` lists the methods 0.1 may have used, and none means 0.1 refused the step too. */
const refused = (o: Observation, code: string, reason: RegExp, sent: string[]): Observation => {
  expect(o).toMatchObject({ outcome: 'ran', exitCode: sent.length ? 0 : 2 })
  expect(o.requests.length > 0 && o.requests.every(q => sent.includes(q.method))).toBe(sent.length > 0)
  return { ...o, exitCode: 2, requests: [], stdout: expect.toSatisfy((text: string) => reason.test(text) && text.includes(`\ncode: ${code}\n`)) as string } as Observation
}

const notSent = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: expect.toSatisfy((text: string) =>
  text.startsWith(o.stdout.slice(0, o.stdout.indexOf('help['))) && text.includes('\nresult: write not sent\nstatus: 0\n')) as string }

const overview: [string, string][] = [
  ['  # Defender for Cloud posture\n', '  # Defender for Cloud posture\nartium-axi az-axi defender alerts get <alert-resource-id>  # one Defender alert by resource ID\n'],
  ['|list-entity|update|comment create  # Sentinel incidents and related alerts/entities in one Log Analytics workspace\n', '|list-entity|update  # Sentinel incidents and related alerts/entities in one Log Analytics workspace\nartium-axi az-axi sentinel incident comment create  # gated comment on one Sentinel incident\n'],
  ['monitor metrics alert|action-group list|show  # alert rules and action groups\n', 'monitor metrics alert list|show  # metric alert rules\nartium-axi az-axi monitor action-group list|show  # action groups\n'],
  ['  # Entra-only registry catalog and tags\n', '  # Entra-only registry catalog and tags\nartium-axi az-axi acr manifest show-metadata          # Entra-only manifest metadata\n'],
]

/** Each place where the re-pinned output may differ from the recorded output. None opens a request to Azure or prints a value 0.1 hid. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // 0.2 checks the ID before it looks at the scope, so a percent-encoded subscription gets the scope refusal. Nothing is sent, as before.
  'named writes outside the subscriptions': recorded => recorded.map((o, i) => i === 10 || i === 11 ? refused(o, 'SUBSCRIPTION_NOT_WRITABLE', /^error: "blocked: writes to subscription '/, []) : o),
  // The one thing a role can lose: 0.1 sent these odd spellings of a name or an ID, 0.2 refuses them. `rg/` at 2 and 3 still works.
  'named writes with odd names': recorded => recorded.map((o, i) => i === 2 || i === 3 ? o : refused(o, 'VALIDATION_ERROR', /refusing request path '/, ['GET', 'PATCH', 'POST'])),
  // The same for raw writes. Artium itself refuses the first six with both versions, and the plain spellings after the odd ones still work.
  'raw writes with odd paths': recorded => recorded.map((o, i) => i < 6 || i >= oddWrites.length ? o
    : /list(?:keys)?[(;,]|\.listKeys|\/(?:function)?keys\//.test((oddWrites[i]!.args as string[])[2]!) ? refused(o, 'READ_ONLY', /^error: "blocked: (?:POST|PUT) /, ['POST', 'PUT']) : refused(o, 'VALIDATION_ERROR', /^error: "?refusing (?:request path|a URL)/, ['PUT', 'POST', 'PATCH', 'DELETE'])),
  // 0.2 reads a Graph or Log Analytics body too and refuses the names of fields that set a credential in Microsoft Graph. No normal query has one, and other names still pass.
  'query posts with a credential field': recorded => recorded.map((o, i) => i < 2 ? refused(o, 'READ_ONLY', /^error: "blocked: POST (?:getbyids|query) creates or returns credentials"/, ['POST']) : o),
  // No version sends these, because fetch refuses such a URL. 0.1 called that a network error, and for a write an unknown outcome.
  'raw calls with a user name in the URL': recorded => recorded.map((o, i) => { expect(o).toMatchObject({ outcome: 'ran', exitCode: 1, stdout: expect.stringContaining(`\ncode: ${i < 2 ? 'NETWORK_ERROR' : 'UNKNOWN_OUTCOME'}\n`) as string, requests: [] })
    return { ...o, exitCode: 2, stdout: 'error: refusing a URL with a user name or password in it\ncode: VALIDATION_ERROR\nhelp[1]: "Remove the user name and password, az-axi sends its own credential"\n' } as Observation }),
  // Artium ended a call whose output held the access token in base64. The tool now hides that form too, so the call answers as it always did for the plain token,
  // which is eight steps earlier. The client secret stays with Artium, so the tool cannot hide it, and Artium still ends those calls.
  'Azure repeats the own credential': recorded => recorded.map((o, i) => { if (o.outcome === 'ran' || i > 15) return o
    expect(o.code).toBe(i % 4 < 2 ? 'SECRET_IN_OUTPUT' : 'UNKNOWN_OUTCOME')
    const plain = recorded[i - 8] as Extract<Observation, { outcome: 'ran' }>
    return { ...plain, requests: o.requests, stdout: plain.stdout.replace('***redacted*** after', '***redacted***g== after').replaceAll('repeats-token-plain', 'repeats-token-base64') } }),
  // An alert update, an incident update or a comment that stops at the first read of its target now says that it sent nothing.
  'targets that do not exist': recorded => recorded.map((o, i) => i === 3 || i === 5 ? notSent(o) : o),
  // The same for any other failed read. The write log now has an entry for such a call, so its audit record says `write`, although only the read was sent.
  [unreadTargets.name]: recorded => recorded.map((o, i) => { if (i !== 3 && i !== 5 && i !== 7) return o
    expect(o).toMatchObject({ action: 'unknown', exitCode: 2, requests: [{ method: 'GET' }] })
    return { ...notSent(o), action: 'write' } }),
  // The vendor returned the credential's own token. Artium held the whole answer back, now the tool hides the token and the rest shows.
  'raw reads': recorded => recorded.map((o, i) => { if (i !== 8) return o
    expect(o).toMatchObject({ outcome: 'refused', code: 'SECRET_IN_OUTPUT' })
    const handed = (recorded[0] as { handed: unknown }).handed
    return { outcome: 'ran', exitCode: 0, handed, requests: o.requests, stderr: '', stdout: `status: 200\nid: ${site}\nnote: before ***redacted*** after\nencoded: ***redacted***g==\n` } as Observation }),
  // The stored subscription ends in a control character. The refusal now names the ID.
  ...Object.fromEntries(['\n', '\t'].map(end => [`stored subscription ${JSON.stringify(`${sub}${end}`)}`, (recorded: Observation[]) => recorded.map((o, i) => i === 3 || i === 4 ? refused(o, 'VALIDATION_ERROR', /^error: "--resource-id is not one plain ARM ID: /, []) : o)])),
  // The overview names a few commands more exactly. Every one of them already ran with 0.1.
  'agent-visible help': recorded => {
    for (const [from] of helpSentences) expect(recorded.some(o => o.outcome === 'ran' && o.stdout.includes(from)), from).toBe(true)
    return recorded.map((o, i) => o.outcome !== 'ran' ? o : { ...o, stdout: i ? helpSentences.reduce((text, [from, to]) => text.replaceAll(from, to), o.stdout) : overview.reduce((text, [from, to]) => { expect(text).toContain(from); return text.replace(from, to) }, o.stdout) })
  },
}
// 0.2.2 names what a named write needs, and says that a tag update may name a management group.
const helpSentences: [string, string][] = [
  ['Writes require the existing profile permission and subscription allowlist.', 'Writes need allowWrites: true in the profile and, when the profile sets a write scope, a target inside it.'],
  ['tag update --subscription <id> --resource-id <ARM-id>', 'tag update --subscription <id>|--management-group <name> --resource-id <ARM-id>'],
  ['names and implicit env/profile scope are not accepted.\n--resource-id', 'names and implicit env/profile scope are not accepted. --management-group instead names one management group.\n--resource-id'],
  ['--resource-id takes one exact ARM ID for a resource or resource group in that subscription.', '--resource-id takes one exact ARM ID: a resource or resource group in that subscription, or the management group itself or a scope under it.'],
]
// The same refusals and answers in other words.
const reworded: [string, string][] = [
  ["Writes are limited to this profile's subscriptions", 'Writes are limited to the scopes this profile names'],
  ['--resource-id must start with /subscriptions/<id>; tenant and management-group scopes are not supported', '--resource-id must start with /subscriptions/<id>, or with a management group and --management-group'],
  ['returns credentials"', 'creates or returns credentials"'], ['actions that return keys, secrets or credentials', 'actions that create or return keys, secrets or credentials'],
]
const inOtherWords = (o: Observation, versions: [string, string]): Observation => o.outcome !== 'ran' ? o
  : { ...o, stdout: [...reworded, versions.map(v => `package: @knowttl/az-axi ${v}\n`) as [string, string]].reduce((text, [from, to]) => text.replaceAll(from, to), o.stdout) }

// 0.2 lets a profile without these settings write, so Artium now passes them whenever the settings have none.
const defaults = { allowWrites: false, writeManagementGroups: [], writeTenant: false }
const withDefaults = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profiles = (file as { profiles?: Record<string, Record<string, unknown>> }).profiles
  return [name, profiles ? { ...(file as object), profiles: Object.fromEntries(Object.entries(profiles).map(([key, p]) => [key, { ...defaults, ...p }])) } : file]
})) })) }

const credential = { auth: 'secret', tenantId: azureTestTenant, clientId: '22222222-2222-4222-8222-222222222222', clientSecret: ownSecret }
let harnesses: Awaited<ReturnType<typeof parityHarness>>[]
beforeAll(async () => {
  harnesses = await Promise.all(Array.from({ length: 4 }, () => parityHarness({ tool: 'az-axi', adapter: (source, writeLog) => createAzAdapter(source, writeLog, new AzureTokenCache(new FakeTokenTransport()), profile), bin: 'dist/bin/az-axi.js', transport: 'test/fake-service/az-transport.mjs', vendor, credential })))
}, 30_000)
afterAll(async () => { for (const h of harnesses ?? []) await h.close() })
// A comment gets a new ID, an activity list a time window in its request path, and a write reports how long it took.
const steadyPath = (path: string) => path.replace(/(?!11111111-)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/g, '<uuid>').replace(/\d{4}-\d\d-\d\dT\d\d%3A\d\d%3A\d\d(?:\.\d+)?Z/g, '<time>')
const steady = (o: Observation): Observation => {
  const requests = o.requests.map(q => ({ ...q, path: steadyPath(q.path) }))
  // The dashboard and the exposure checks send their reads side by side, so only a write keeps the order.
  if (requests.every(q => q.method === 'GET' || q.path.includes('/Microsoft.ResourceGraph/resources'))) requests.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))
  return { ...o, requests, ...o.outcome === 'ran' ? { stdout: o.stdout.replace(/durationSec: [\d.]+/g, 'durationSec: <n>') } : {} }
}
/** Runs the cases on the harnesses side by side, each case whole on one of them. */
async function observe(all: ParityCase[]): Promise<Record<string, Observation[]>> {
  const waiting = [...all], observed: Record<string, Observation[]> = {}
  await Promise.all(harnesses.map(async h => { for (let c = waiting.shift(); c; c = waiting.shift()) Object.assign(observed, await h.observe([c])) }))
  return Object.fromEntries(all.map(c => [c.name, observed[c.name]!.map(steady)]))
}

async function observeWithAction(c: ParityCase): Promise<Observation[]> {
  const change = vi.spyOn(Audit.prototype, 'change')
  try {
    const observed = (await observe([c]))[c.name]!, ends = change.mock.calls.flatMap(([event]) => event).filter(e => e.event === 'run-terminal')
    expect(ends).toHaveLength(observed.length)
    return observed.map((o, i) => ({ ...o, action: ends[i]!.action }))
  } finally { change.mockRestore() }
}

test('re-pinned az-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = { ...await observe(cases), [unreadTargets.name]: await observeWithAction(unreadTargets) }, earlier = earlierRecording('az-axi')
  if (record('az-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries([...cases, unreadTargets].map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(o => inOtherWords(withDefaults(o), [earlier.recording.version, earlier.version])))])))
}, 600_000)

test('with Restrict commands off, Azure decides the scope where no list is stored, and a stored list limits named writes as with it on', async () => {
  const elsewhere = [...executed(tag(`/subscriptions/${other}/resourceGroups/rg`, other)), ...executed(['tag', 'update', '--management-group', 'mg', '--resource-id', '/providers/Microsoft.Management/managementGroups/mg', '--operation', 'merge', '--tags', 'env=prod'])]
  const steps = [step('doctor'), step('sub', 'list'), ...namedWrites, ...elsewhere], profileCase = (name: string, access: ParityCase['access']): ParityCase => ({ name, access, steps })
  const { open, listed, restricted, readOnly } = await observe([profileCase('open', { settings: {}, unrestricted: true }), profileCase('listed', { settings: { subscriptions: [sub] }, unrestricted: true }),
    profileCase('restricted', { settings: { subscriptions: [sub], allowWrites: true } }), profileCase('readOnly', { settings: {}, unrestricted: true, readOnlyCredential: true })]) as Record<'open' | 'listed' | 'restricted' | 'readOnly', Observation[]>
  expect(listed).toEqual(restricted)
  const profileOf = (o: Observation) => Object.values((o as Extract<Observation, { outcome: 'ran' }>).handed[0]!.files).map(f => (f as { profiles?: { artium: Record<string, unknown> } }).profiles?.artium).find(p => p)!
  for (const [i, o] of open.entries()) {
    // The vendor here never shows a created rule, so the last named write reports that its check failed, as in the recording.
    expect(o, String(i)).toMatchObject({ outcome: 'ran', exitCode: i === 1 + namedWrites.length ? 1 : 0 })
    const { armToken: _arm, ...given } = profileOf(o), { armToken: _listed, ...limited } = profileOf(listed[i]!)
    expect({ ...given, subscriptions: [sub], writeManagementGroups: [], writeTenant: false }).toEqual(limited)
    for (const scope of ['subscriptions', 'writeManagementGroups', 'writeTenant']) expect(given).not.toHaveProperty(scope)
  }
  expect((open[0] as { stdout: string }).stdout).toContain('ENABLED (Azure decides)')
  // Inside the stored list the named writes send and print the same.
  const inside = (all: Observation[]) => all.slice(2, 2 + namedWrites.length).map(o => ({ requests: o.requests, stdout: (o as { stdout: string }).stdout }))
  expect(inside(open)).toEqual(inside(listed))
  const sent = (all: Observation[]) => all.slice(-elsewhere.length).map(o => o.requests.filter(q => q.method !== 'GET').map(q => q.path.replace(/^.*management\.azure\.com/, '').split('/providers/Microsoft.Resources')[0]))
  expect(sent(open)).toEqual([[], [`/subscriptions/${other}/resourceGroups/rg`], [], ['/providers/Microsoft.Management/managementGroups/mg']])
  expect(sent(listed)).toEqual([[], [], [], []])
  expect(readOnly.flatMap(o => o.requests).filter(q => q.method !== 'GET')).toEqual([])
}, 600_000)

test('re-pinned az-axi prints no returned value the earlier version hid', async () => {
  const at = (name: string) => `/subscriptions/${sub}/resourceGroups/${name}`, raw = { settings: writes, rawApi: 'read-writes' as const, rawRoutes: { get: ['**'], write: ['PUT **'] } }
  const show = (path: string) => step('resource', 'show', '--ids', `${path}/providers/Microsoft.Web/sites/app`, '--api-version', '1', '--full'), logs = (query: string) => step('logs', 'query', query, '--workspace', workspace, '--full')
  const surface = (chunks: Shown[], steps: (i: number) => Step) => ({ chunks, access: raw, steps: chunks.map((_, i) => steps(i)) }), answer = (i: number) => at(`generated-${i}`)
  const surfaces: Record<string, { chunks: Shown[], access: ParityCase['access'], steps: Step[] }> = {
    'named read': surface(reads, i => show(answer(i))), 'raw read': surface(reads, i => arm('GET', answer(i), '--full')), 'raw read cut': surface(reads, i => arm('GET', answer(i))), 'raw text': surface(reads, i => arm('GET', answer(i), '--raw', '--full')),
    'resource graph': surface(reads, i => step('rg', 'query', `Resources | where name == "generated-${i}"`, '--full')), 'log query': surface(reads, i => logs(`Heartbeat | where Computer == "generated-${i}"`)), 'raw write': surface(reads, i => arm('PUT', answer(i), '--full')),
  }
  for (const status of [400, 401, 403]) {
    const failed = (kind: string) => (i: number) => at(`failure-${kind}-${status}-${i}`)
    Object.assign(surfaces, { [`named read ${status}`]: surface(errors, i => show(failed('read')(i))), [`raw read ${status}`]: surface(errors, i => arm('GET', failed('read')(i))), [`log query ${status}`]: surface(errors, i => logs(`Heartbeat | where Computer == "failure-read-${status}-${i}"`)),
      [`named write ${status}`]: surface(errors, i => step(...tag(failed('write')(i)), '--execute')), [`raw write ${status}`]: surface(errors, i => arm('PUT', failed('write')(i))) })
  }
  // Each surface runs in parts, so the harnesses share the work.
  const parts = Object.entries(surfaces).flatMap(([name, s]) => [0, 1, 2, 3].map(n => ({ name: `${name}/${n}`, access: s.access, steps: s.steps.filter((_, i) => i % 4 === n) })))
  const run = await observe(parts), counts: Record<string, Record<string, number>> = {}, runs: Record<string, number> = {}, earlier = earlierRecording('az-axi')
  for (const [name, s] of Object.entries(surfaces)) {
    const observed = { [name]: s.steps.map((_, i) => run[`${name}/${i % 4}`]![Math.floor(i / 4)]!) }
    Object.assign(counts, hiddenFieldCounts(observed, s.chunks)); Object.assign(runs, hiddenFieldRuns(observed))
    // The vendor's reason never shows for a rejected credential, so there the refusal itself proves the surface.
    if (name.endsWith('401')) expect(observed[name]!.every(o => o.outcome === 'ran' && o.stdout.includes('code: AUTH_REQUIRED')), name).toBe(true)
    else expect(missingControls(observed, (_, i) => s.chunks[i]!.control)).toEqual([])
  }
  if (!earlier) { recordHiddenFields('az-axi', { version: JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('az-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  for (const [name, s] of Object.entries(surfaces)) {
    expect(Object.keys(counts[name]!), name).toEqual(Object.keys(before.counts[name]!))
    expect(newlyShown({ [name]: before.counts[name]! }, { [name]: counts[name]! }, s.chunks)).toEqual([])
  }
}, 600_000)

test('re-pinned az-axi keeps the credential fields and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('az-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'az-axi'), saved = { auth: 'token', tenantId: azureTestTenant, armToken: 'synthetic' }
  expect(profile.fields()).toEqual(before.fields())
  for (const extra of [{}, { allowWrites: true }, { allowWrites: true, subscriptions: [] }, { allowWrites: true, subscriptions: [sub] }, { allowWrites: false }, { allowWrites: 'yes' }, { subscriptions: [`${sub}\n`, 'a%2Fb', ' '] }, { managementGroup: 'mg/x\n' }, { workspaces: { 'a b': workspace } },
    { showSecrets: true }, { showSecrets: false }, { writeManagementGroups: [] }, { writeManagementGroups: ['mg'], allowWrites: true }, { writeTenant: true }, { writeTenant: false }, { auth: 'az' }, { tokenEnv: { arm: 'X' } }])
    expect(profile.credentialSchema.safeParse({ ...saved, ...extra }).success, JSON.stringify(extra)).toBe(before.credentialSchema.safeParse({ ...saved, ...extra }).success)
  // Nobody can save the new settings: Artium's own credential check knows none of them.
  expect(azCredentialSchema.safeParse({ ...credential, ...writes }).success).toBe(true)
  for (const extra of [{ showSecrets: true }, { showSecrets: false }, { writeManagementGroups: ['mg'] }, { writeTenant: true }]) expect(azCredentialSchema.safeParse({ ...credential, ...writes, ...extra }).success, JSON.stringify(extra)).toBe(false)
})

test('re-pinned az-axi serves agents the skill text of the recorded earlier version', () => {
  const version = JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string
  const served = loadToolSkill('az-axi', join(pkg, 'skills/az-axi/SKILL.md')).replaceAll(`/blob/v${version}/`, '/blob/v<version>/'), recorded = join(process.cwd(), 'test/pin-parity/az-axi.skill.md')
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recorded, served); return }
  // The recorded text says named writes are off by default, which no longer holds with Restrict commands off.
  const [before, after] = ['Named write leaves are disabled by default and read-only commands never change Azure state.', `Named write leaves need administrator \`allowWrites\` ${writeGrantsApply}. Read commands never change Azure state.`], earlier = readFileSync(recorded, 'utf8')
  expect(earlier).toContain(before)
  expect(served).toBe(earlier.replace(before, after))
})
