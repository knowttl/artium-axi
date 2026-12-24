import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createTechnitiumAdapter, technitiumProfile } from '../../src/server/adapters/technitium.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Vendor, type VendorRequest } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const hiddenChunks = hiddenFieldChunks('C', 600)
const ok = (response: unknown) => JSON.stringify({ status: 'ok', response })
const settingsBody = { version: '13.6', dnsServerDomain: 'dns.example.test', proxy: { type: 'Http', address: '192.0.2.1', port: 8080, username: 'synthetic', password: 'CANARY-vendor-proxy' },
  tsigKeys: [{ keyName: 'synthetic-key', sharedSecret: 'CANARY-vendor-tsig', algorithmName: 'hmac-sha256' }] }
// The value every hidden-field answer shows, and each generated value as labelled text in documented fields, the only ones that print.
const control = (i: number) => `shown-control-${i}`
const labelled = (i: number) => [control(i), ...hiddenChunks[i]!.canaries.map(c => `${c.key}=${c.value}`)]
// While set, each settings read answers the next generated chunk.
const hiddenSettings = { next: -1 }
const scope = { name: 'synthetic', startingAddress: '192.0.2.10', endingAddress: '192.0.2.100', subnetMask: '255.255.255.0', leaseTimeDays: 1, useThisDnsServer: true, dnsServers: [],
  reservedLeases: [{ hostName: null, hardwareAddress: '00:11:22:AA:BB:CC', address: '192.0.2.20', comments: null }, { hostName: null, hardwareAddress: '001122aabbcd', address: '192.0.2.21', comments: null }] }
// The token in base64 with and without padding, named by the zone or domain. Artium refuses a call that prints either form.
const encodedTokens: Record<string, string> = { 'token-base64.test': Buffer.from('CANARY-technitium-token').toString('base64'), 'token-base64url.test': Buffer.from('CANARY-technitium-token').toString('base64url') }
const encodedToken = (name: string | null) => encodedTokens[name ?? '']
// Changes to a scope's only reservation that made 0.1.1 refuse to add another one. The scope "kept-<index>" holds each.
const keptReservations = [{ comments: 'two\nlines' }, { comments: 'a\ttab' }, { comments: 'a\u0001control' }, { comments: 'a|pipe' }, { hostName: 'a|pipe' }, { comments: 5 }, { comments: '[REDACTED]' }, { extra: 'column' }]
// What the vendor answers for a token other than the usual one: the session's info, or the status of a logout.
const administration = { canView: true, canModify: false, canDelete: false }
const sessions: Record<string, { info?: Record<string, unknown>, logout?: number }> = { 'CANARY-no-permissions': { info: {} }, 'CANARY-no-administration': { info: { permissions: { Zones: administration } } },
  'CANARY-text-permission': { info: { permissions: { Administration: { ...administration, canModify: 'true' } } } }, 'CANARY-logout-401': { logout: 401 }, 'CANARY-logout-403': { logout: 403 } }
const rows = <T>(count: number, row: (i: number) => T) => Array.from({ length: count }, (_, i) => row(i))
let serial = 0
const vendor: Vendor = ({ path, body }, res) => {
  const p = new URL(path, 'https://vendor.invalid').pathname, form = new URLSearchParams(body), session = sessions[res.req.headers.authorization?.slice('Bearer '.length) ?? '']
  const hidden = /^(hidden|refused-40[13])-(\d+)\.test$/.exec(form.get('domain') ?? form.get('zone') ?? ''), index = Number(hidden?.[2]), chunk = hidden && hiddenChunks[index]
  if (chunk && p === '/api/allowed/add') {
    if (hidden[1] !== 'hidden') res.statusCode = Number(hidden[1]!.slice(-3))
    res.end(JSON.stringify({ status: 'error', errorMessage: `${control(index)} ${JSON.stringify(chunk.body)}`, ...chunk.body })); return
  }
  // The tool refuses a record whose documented number field "labels" holds text.
  if (chunk) { const { labels: _, ...rData } = chunk.body; res.end(ok({ ...chunk.body, zone: { name: form.get('zone') ?? form.get('domain'), type: 'Primary' }, records: [{ name: 'synthetic', type: 'TXT', ttl: 60, rData }, ...labelled(index).map(text => ({ name: 'synthetic', type: 'TXT', ttl: 60, rData: { text } }))] })); return }
  if (p === '/api/user/profile/get') { res.end(ok({ displayName: 'Synthetic', username: 'synthetic', sessions: [{ username: 'synthetic', tokenName: 'synthetic', isCurrentSession: true }] })); return }
  if (p === '/api/user/logout') { res.statusCode = session?.logout ?? 200; res.end(JSON.stringify(session?.logout ? { status: 'error', errorMessage: 'CANARY-vendor-reason' } : { status: 'ok' })); return }
  if (p === '/api/zones/list' && form.get('filterName')?.startsWith('rows-')) {
    const count = Number(form.get('filterName')!.slice(5))
    res.end(ok({ pageNumber: 1, totalPages: 1, totalZones: count, zones: rows(count, i => ({ name: `z${i}.test`, type: 'Primary', internal: false, disabled: false })) })); return
  }
  if (p === '/api/zones/list') {
    const page = Number(form.get('pageNumber')), pages = form.get('filterName') === 'paged' ? 2 : 1
    res.end(ok({ pageNumber: page, totalPages: pages, totalZones: pages, zones: [{ name: page === 1 ? 'synthetic.test' : 'second.test', type: 'Primary', internal: false, disabled: false }] })); return
  }
  if (p === '/api/logs/query' && form.get('name') === 'rows-101') { res.end(ok({ pageNumber: 1, totalPages: 1, totalEntries: 101, entries: rows(101, i => ({ rowNumber: i + 1, timestamp: '2026-01-01T00:00:00Z', clientIpAddress: '192.0.2.5', protocol: 'Udp', rcode: 'NoError', qname: 'synthetic.test' })) })); return }
  if (p === '/api/logs/query') { res.end(ok({ pageNumber: 1, totalPages: 1, totalEntries: 1, entries: [{ rowNumber: 1, timestamp: '2026-01-01T00:00:00Z', clientIpAddress: '192.0.2.5', protocol: 'Udp', rcode: 'NoError', qname: 'synthetic.test' }] })); return }
  if (p === '/api/settings/get') {
    if (hiddenSettings.next < 0) { res.end(ok(settingsBody)); return }
    const i = hiddenSettings.next++
    res.end(ok({ ...settingsBody, ...hiddenChunks[i]!.body, forwarders: labelled(i) })); return
  }
  if (p === '/api/zones/records/get' && encodedToken(form.get('zone'))) { res.end(ok({ zone: { name: form.get('zone'), type: 'Primary' }, records: [{ name: 'synthetic', type: 'TXT', ttl: 60, rData: { text: `shown ${encodedToken(form.get('zone'))} shown` } }] })); return }
  if (p === '/api/allowed/add' && encodedToken(form.get('domain'))) { res.end(JSON.stringify({ status: 'error', errorMessage: `shown ${encodedToken(form.get('domain'))} shown` })); return }
  if (p === '/api/zones/delete' && encodedToken(form.get('zones'))) { res.end(ok({ deleted: [], failed: { [form.get('zones')!]: `shown ${encodedToken(form.get('zones'))} shown` } })); return }
  if (p === '/api/settings/temporaryDisableBlocking') { res.end(ok({ temporaryDisableBlockingTill: `2026-01-01 (${encodedTokens['token-base64url.test']})` })); return }
  if (p === '/api/dnsClient/resolve') { res.end(ok({ result: { Answer: [`shown ${encodedToken(form.get('domain'))} shown`] } })); return }
  if (p === '/api/dashboard/metrics/text') { res.setHeader('content-type', 'text/plain; charset=utf-8'); res.end(`synthetic{name="shown ${encodedTokens['token-base64url.test']} shown"} 1\n`); return }
  // The caller may not read the cluster state, and its session lacks Administration Modify.
  if (p === '/api/admin/cluster/state') { res.end(JSON.stringify({ status: 'error', errorMessage: 'Access was denied.' })); return }
  if (p === '/api/user/session/get') { res.end(JSON.stringify({ status: 'ok', username: 'synthetic', info: { ...session?.info ?? { permissions: { Administration: administration } }, clusterInitialized: true,
    clusterNodes: [{ type: 'Primary', state: 'Connected', url: 'https://primary.example.test/' }, { type: 'Secondary', state: 'Self', url: 'https://dns.example.test/' }] } })); return }
  if (/^\/api\/admin\/(cluster\/primary\/(delete|setOptions)|sso\/users\/(create|set))$/.test(p)) { res.end(ok({})); return }
  const kept = keptReservations[Number(/^kept-(\d)$/.exec(form.get('name') ?? '')?.[1])]
  if (p === '/api/dhcp/scopes/get' && kept) { res.end(ok({ ...scope, name: form.get('name'), reservedLeases: [{ ...scope.reservedLeases[0], ...kept }] })); return }
  if (p === '/api/dhcp/scopes/get' && form.get('name') === 'single') { res.end(ok({ ...scope, name: 'single', endingAddress: scope.startingAddress, reservedLeases: [] })); return }
  if (p === '/api/dhcp/scopes/get') { res.end(ok(form.get('name') === 'odd' ? { ...scope, name: 'odd', reservedLeases: [{ ...scope.reservedLeases[0], hardwareAddress: 'synthetic' }] } : scope)); return }
  if (p.startsWith('/api/dhcp/scopes/')) { res.end(ok({})); return }
  if (p === '/api/zones/records/get' && form.get('zone') === 'forwarder.test') { res.end(ok({ zone: { name: 'forwarder.test', type: 'Forwarder' }, records: [{ name: 'forwarder.test', type: 'FWD', ttl: 0,
    rData: { protocol: 'Udp', forwarder: '192.0.2.53', priority: 0, dnssecValidation: false, proxyType: 'Http', proxyAddress: '192.0.2.1', proxyPort: 8080, proxyUsername: 'synthetic', proxyPassword: 'CANARY-vendor-fwdproxy' } }] })); return }
  if (p === '/api/zones/records/get' && form.get('zone') === 'resync.test') { res.end(ok({ zone: { name: 'resync.test', type: 'Secondary' }, records: [{ name: 'resync.test', type: 'SOA', ttl: 60, rData: { serial: ++serial } }] })); return }
  if (p === '/api/zones/records/get') { res.end(ok({ zone: { name: 'synthetic.test', type: 'Primary' }, records: [{ name: 'synthetic.test', type: 'TXT', ttl: 60, rData: { text: 'synthetic' } }] })); return }
  if (p === '/api/allowed/add' && form.get('domain') === 'unavailable.test') { res.statusCode = 503; res.end('Synthetic outage'); return }
  // A write naming the target "answer-<status>.test" is refused with that status, and "answer-denied.test" with the vendor's own denial message.
  const answer = /^answer-(\w+)\.test$/.exec((form.get('domain') ?? form.get('zone') ?? form.get('zones') ?? form.get('allowedZones') ?? '').split(',')[0]!)?.[1]
  if (answer === 'denied') { res.end(JSON.stringify({ status: 'error', errorMessage: 'Access was denied.' })); return }
  if (answer) { res.statusCode = Number(answer); res.end(JSON.stringify({ status: 'error', errorMessage: 'CANARY-vendor-reason' })); return }
  if (p === '/api/zones/options/get') { res.end(ok({ name: 'synthetic.test', type: 'Primary', notifyNameServers: [], queryAccessNetworkACL: [] })); return }
  if (/^\/api\/(allowed\/(add|import)|blocked\/import|zones\/(delete|enable|resync|options\/set)|logs\/delete|admin\/users\/set)$/.test(p)) { res.end(ok({})); return }
  res.end(JSON.stringify({ status: 'error', errorMessage: 'Unknown synthetic route' }))
}

const operation = 'OP-057'
const granted = (operations: string[]) => ({ settings: { writes: { allowWrites: true, operations }, hostWrites: { allowWrites: true, operations } } })
const inputFile = (domain: string) => ({ 'input.json': JSON.stringify({ parameters: { domain } }) })
const add = (domain: string) => ({ args: ['allowed', 'add', '--input-file', 'input.json'], files: inputFile(domain) })
const confirmed = (domain: string) => ({ args: (stdout: string[]) => ['allowed', 'add', '--input-file', 'input.json', '--execute', '--confirm', previewField(stdout, 'digest')], files: inputFile(domain) })
// Well formed, so Artium passes it on and the tool's own gates decide.
const unmatched = `00000000-0000-4000-8000-000000000000.${'0'.repeat(64)}`
const unconfirmed = (domain: string) => ({ args: ['allowed', 'add', '--input-file', 'input.json', '--execute', '--confirm', unmatched], files: inputFile(domain) })
// Any write, previewed and then confirmed. Without a preview, a well formed confirmation lets the tool's own gates decide.
const write = (command: string, input: { parameters: Record<string, unknown>, baseline?: Record<string, unknown> }) => {
  const args = [...command.split(' '), '--input-file', 'input.json'], files = { 'input.json': JSON.stringify(input) }
  return [{ args, files }, { args: (stdout: string[]) => { const digest = previewField(stdout, 'digest'); return [...args, '--execute', '--confirm', digest === '<no preview>' ? unmatched : digest] }, files }]
}
const recordGet = (zone: string) => ({ args: ['zone', 'record', 'get', '--zone', zone, '--domain', zone] })

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: [{ args: ['zone', 'list'] }, { args: ['user', 'profile', 'get'] }, { args: ['settings', 'get'] }, recordGet('synthetic.test')] },
  { name: 'listed write previews and executes', access: granted([operation]), steps: [add('synthetic.test'), confirmed('synthetic.test')] },
  { name: 'unlisted write is refused', access: granted(['OP-058']), steps: [add('synthetic.test'), unconfirmed('synthetic.test')] },
  { name: 'write with native writes off', access: { settings: { writes: { allowWrites: false, operations: [operation] }, hostWrites: { allowWrites: true, operations: [operation] } } }, steps: [add('synthetic.test'), unconfirmed('synthetic.test')] },
  { name: 'write without the host grant', access: { settings: { writes: { allowWrites: true, operations: [operation] } } }, steps: [add('synthetic.test'), unconfirmed('synthetic.test')] },
  { name: 'write with writes removed from the settings', access: { settings: {} }, steps: [add('synthetic.test'), unconfirmed('synthetic.test')] },
  { name: 'write on a read-only credential', access: { ...granted([operation]), readOnlyCredential: true }, steps: [add('synthetic.test'), unconfirmed('synthetic.test')] },
  { name: 'write for a role without writes', access: { ...granted([operation]), roleWrites: false }, steps: [add('synthetic.test'), confirmed('synthetic.test')] },
  { name: 'vendor 503 on a sent write', access: granted([operation]), steps: [add('unavailable.test'), confirmed('unavailable.test')] },
  { name: 'flags 0.2 removed from reads', access: { settings: {} }, steps: [{ args: ['user', 'profile', 'get', '--max-pages', '2'] }, { args: ['settings', 'backup', '--full'] }, { args: ['zone', 'export', '--fields', 'name'] }] },
  { name: 'cluster writes when the cluster state is denied', access: granted(['OP-120', 'OP-126']), steps: [...write('admin cluster primary delete', { parameters: {} }),
    ...write('admin cluster primary set-options', { parameters: { heartbeatRefreshIntervalSeconds: 30 } })] },
  { name: 'SSO user create without Administration Modify', access: granted(['OP-116']), steps: write('admin sso user create', { parameters: { user: 'synthetic-user', displayName: 'Synthetic', ssoIdentifier: 'synthetic-id' } }) },
  ...['no-permissions', 'no-administration', 'text-permission'].map(token => ({ name: `SSO user writes, session with ${token.replace('-', ' ')}`, access: { ...granted(['OP-116', 'OP-117']), credential: { token: `CANARY-${token}` } }, steps: [
    ...write('admin sso user create', { parameters: { user: 'synthetic-user', displayName: 'Synthetic', ssoIdentifier: 'synthetic-id' } }), ...write('admin sso user set', { parameters: { user: 'synthetic-user', displayName: 'Synthetic' } })] })),
  { name: 'page sizes', access: { settings: {} }, steps: [['zone', 'list', '--zones-per-page', '100'], ['zone', 'list', '--zones-per-page', '101'], ['zone', 'list', '--zones-per-page', '10000', '--full'], ['zone', 'list', '--zones-per-page', '10001', '--full'],
    ...['100', '101'].map(n => ['log', 'query', '--name', 'synthetic', '--class-path', 'Synthetic.App', '--entries-per-page', n])].map(args => ({ args })) },
  { name: 'more rows than a call prints', access: { settings: {} }, steps: [{ args: ['zone', 'list', '--filter-name', 'rows-100'] }, { args: ['zone', 'list', '--filter-name', 'rows-101'] }, { args: ['zone', 'list', '--filter-name', 'rows-101', '--full'] },
    { args: ['log', 'query', '--name', 'rows-101', '--class-path', 'Synthetic.App'] }] },
  { name: 'several pages', access: { settings: {} }, steps: [{ args: ['zone', 'list', '--filter-name', 'paged', '--full'] }] },
  { name: 'several pages with a single-use token', access: { settings: {}, credential: { tokenKind: 'single-use' } }, steps: [{ args: ['zone', 'list', '--filter-name', 'paged', '--full'] }] },
  { name: 'DHCP scope checks', access: granted(['OP-092']), steps: [write('dhcp scope set', { parameters: { name: 'synthetic', leaseTimeDays: 1000 }, baseline: { leaseTimeDays: 1 } }),
    write('dhcp scope set', { parameters: { name: 'new', startingAddress: '192.0.2.50', endingAddress: '192.0.2.40', subnetMask: '255.255.255.0' } }),
    write('dhcp scope set', { parameters: { name: 'synthetic', endingAddress: '198.51.100.1' }, baseline: { endingAddress: '192.0.2.100' } }),
    write('dhcp scope set', { parameters: { name: 'synthetic', dnsServers: ['192.0.2.53'] }, baseline: { dnsServers: [] } }),
    write('dhcp scope set', { parameters: { name: 'new', startingAddress: '192.0.2.50', endingAddress: '192.0.2.50', subnetMask: '255.255.255.0' } }),
    write('dhcp scope set', { parameters: { name: 'single', leaseTimeDays: 2 }, baseline: { leaseTimeDays: 1 } })].flat() },
  { name: 'DHCP reservations of a hardware address in use', access: granted(['OP-093']), steps: ['00-11-22-AA-BB-CC', '00:11:22:aa:bb:cd'].flatMap(hardwareAddress =>
    write('dhcp scope add-reserved-lease', { parameters: { name: 'synthetic', hardwareAddress, ipAddress: '192.0.2.30' } })) },
  { name: 'DHCP reservation in a scope with an unreadable one', access: granted(['OP-093']), steps: write('dhcp scope add-reserved-lease', { parameters: { name: 'odd', hardwareAddress: '00-11-22-AA-BB-CC', ipAddress: '192.0.2.30' } }) },
  { name: 'DHCP reservation next to one with an unusual text', access: granted(['OP-093']), steps: keptReservations.flatMap((_, i) => write('dhcp scope add-reserved-lease', { parameters: { name: `kept-${i}`, hardwareAddress: '00-11-22-AA-BB-CD', ipAddress: '192.0.2.30' } })) },
  { name: 'forwarder record with a proxy password', access: { settings: {} }, steps: [recordGet('forwarder.test')] },
  { name: 'refused writes', access: granted(['OP-029', 'OP-057', 'OP-060']), steps: ['400', '401', '403', '409', 'denied'].map(answer => `answer-${answer}.test`).flatMap(name =>
    [write('allowed add', { parameters: { domain: name } }), write('zone delete', { parameters: { zones: [name, 'synthetic.test'] } }), write('allowed import', { parameters: { allowedZones: [name] } })].flat()) },
  ...[['logout', 'CANARY-technitium-token'], ['logout refused with 401', 'CANARY-logout-401'], ['logout refused with 403', 'CANARY-logout-403']].map(([name, token]) => ({ name: name!, access: { ...granted(['OP-005']), credential: { tokenKind: 'session', username: 'synthetic', token } }, steps: write('user logout', { parameters: {} }) })),
  { name: 'zone resync', access: granted(['OP-030']), steps: write('zone resync', { parameters: { zone: 'resync.test' } }) },
  { name: 'targets per write', access: granted(['OP-029', 'OP-060', 'OP-066', 'OP-104']), steps: [20, 21, 1000].flatMap(n => { const names = Array.from({ length: n }, (_, i) => `d${i}.test`)
    return [write('zone delete', { parameters: { zones: names } }), write('allowed import', { parameters: { allowedZones: names } }), write('blocked import', { parameters: { blockedZones: names } }), write('admin user set', { parameters: { user: 'synthetic', memberOfGroups: names } })].flat() }) },
  { name: 'odd write targets', access: granted(['OP-027', 'OP-029', 'OP-136']), steps: [...['../x', 'a/b.test', '%2e%2e', 'A.TEST.', 'a.test,b.test'].flatMap(zone => write('zone enable', { parameters: { zone } })),
    ...[[], [''], ['a.test,b.test'], ['a.test', 'a.test']].flatMap(zones => write('zone delete', { parameters: { zones } })), ...['../x', '..', 'a/b'].flatMap(log => write('log delete', { parameters: { log } }))] },
  { name: 'odd page values', access: { settings: {} }, steps: ['0', '-1', '1.5', '01', 'x', '99999999999'].flatMap(n => [{ args: ['zone', 'list', '--page-number', n] }, { args: ['zone', 'list', '--full', '--max-pages', n] }]) },
  { name: 'commands Artium holds, in other word orders', access: granted(['OP-057', 'OP-120']), steps: [['user', 'login'], ['login', 'user'], ['--json', 'user', 'login'], ['user', '--json', 'login'], ['zone', '--full', 'list'],
    ['admin', 'cluster', 'primary', 'delete', '--reconcile-profile', 'artium'], ['admin', 'cluster', 'primary', 'delete', '--reconcile-profile=artium']].map(args => ({ args })) },
  { name: 'scoped IPv6 addresses in zone options', access: granted(['OP-032']), steps: [...write('zone options set', { parameters: { zone: 'synthetic.test', notifyNameServers: ['fe80::1%eth0'] }, baseline: { notifyNameServers: [] } }),
    ...write('zone options set', { parameters: { zone: 'synthetic.test', queryAccessNetworkACL: ['fe80::1%eth0/64'] }, baseline: { queryAccessNetworkACL: [] } })] },
  { name: 'token in base64 in a read', access: { settings: {} }, steps: [...Object.keys(encodedTokens).map(recordGet), { args: ['dashboard', 'metrics', 'text'] }] },
  { name: 'token in base64 in a refused write', access: granted([operation]), steps: Object.keys(encodedTokens).flatMap(name => [add(name), confirmed(name)]) },
  { name: 'token in base64 in a partial zone delete', access: granted(['OP-029']), steps: Object.keys(encodedTokens).flatMap(name => write('zone delete', { parameters: { zones: [name] } })) },
  { name: 'token in base64 in a DNS answer', access: granted(['OP-077.import']), steps: [false, true].flatMap(imported => Object.keys(encodedTokens).flatMap(domain => write('dns-client resolve', { parameters: { server: 'this-server', domain, type: 'TXT', ...imported ? { import: true } : {} } }))) },
  { name: 'token in base64 in a blocking expiry', access: granted(['OP-083']), steps: write('settings temporary-disable-blocking', { parameters: { minutes: 5 } }) },
  { name: 'schema', access: { settings: {} }, steps: [{ args: ['schema'] }] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['allowed', 'add', '--help'] }, { args: ['settings', 'get', '--help'] }] },
]

const text = (from: string, to: string, value: string) => { expect(value).toContain(from); return value.replace(from, to) }
const replaced = (step: number, ...replacements: [string, string][]) => (recorded: Observation[]) => recorded.map((o, i) => i !== step || o.outcome !== 'ran' ? o
  : { ...o, stdout: replacements.reduce((t, [from, to]) => text(from, to, t), o.stdout), ...o.results ? { results: o.results.map(r => replacements.filter(([from]) => r.includes(from)).reduce((t, [from, to]) => text(from, to, t), r)) } : {} })
// settings get now names the vendor secret fields it hides, shows them as "[REDACTED]" and adds the tool's showSecrets hint. No secret value is printed.
const secretsNamed: [string, string][] = [['tsigKeys[1]{keyName,algorithmName}:\n    synthetic-key,hmac-sha256\n', 'tsigKeys[1]{keyName,algorithmName,sharedSecret}:\n    synthetic-key,hmac-sha256,"[REDACTED]"\n'],
  ['    username: synthetic\noutput:', '    username: synthetic\n    password: "[REDACTED]"\noutput:'],
  ['      complete: true\nresult:', '      complete: true\nsecrets:\n  hidden: true\n  help: "Set showSecrets: true in the profile, or TECHNITIUM_AXI_SHOW_SECRETS=true for an environment profile, to show vendor secrets."\nresult:'],
  ['  bytes: 383\n', '  bytes: 596\n']]
const secretsNamedResult: [string, string][] = secretsNamed.slice(0, 2).concat([['      complete: true\n', '      complete: true\nsecrets:\n  hidden: true\n  help: "Set showSecrets: true in the profile, or TECHNITIUM_AXI_SHOW_SECRETS=true for an environment profile, to show vendor secrets."\n']])

const changed = (o: Observation, change: Partial<Extract<Observation, { outcome: 'ran' }>>): Observation => o.outcome !== 'ran' ? o : { ...o, ...change }
const rewritten = (o: Observation, stdout: [string, string][], result: [string, string][]) => o.outcome !== 'ran' ? o
  : changed(o, { stdout: stdout.reduce((t, [from, to]) => text(from, to, t), o.stdout), results: o.results!.map(r => result.reduce((t, [from, to]) => text(from, to, t), r)) })
const failed = (o: Observation, exitCode: number, code: string, message: string, help: string, requests: VendorRequest[] = []) => changed(o, { exitCode, stdout: `error:\n  code: ${code}\n  message: ${message}\nhelp[1]: ${help}\n`, requests, results: undefined })
const post = (path: string, body: string): VendorRequest => ({ method: 'POST', path, body })
/** `details` holds the route, routing and cluster lines in print order. */
const permittedPreview = (id: string, target: string, details: string) => `preview:\n  digest: <uuid>.<hex>\n  operation: ${id}\n  origin: "https://dns.example.test"\n  identity: artium\n  node: null\n  target: ${target}\n  permitted: true\n  upload: null\n${details}  replaces: []\n`
const written200 = (id: string, extra = '') => ({ exitCode: 0, stdout: `status: ok\noperation: ${id}\nauditId: <uuid>\n${extra}result:\n  id: <uuid>\n  operation: ${id}\n  bytes: 29\n  sha256: <hex>\n  path: /v1/results/technitium-axi/${id}/<uuid>\n`, results: ['{"status":"ok","response":{}}'] })
const ssoRoute = '  route:\n    requested: "https://dns.example.test"\n    effective: "https://primary.example.test/"\n    caller: synthetic\n  routing:\n    target: primary via vendor proxy\n    cluster: unsupported\n'
const metricsStdout = `status: ok
operation: OP-016
bytes: 64
contentType: text/plain
sha256: <hex>
text: "synthetic{name=\\"shown [REDACTED]4 shown\\"} 1\\n"
complete: true
result:
  id: <uuid>
  operation: OP-016
  bytes: 64
  sha256: <hex>
  path: /v1/results/technitium-axi/OP-016/<uuid>
`
/** The call with the padded token as it ran, with the unpadded token 0.2 hides in the output and stores in the result. */
const nowStored = (padded: Observation, requests: VendorRequest[], stdout: [string, string][], result: [string, string][] = []) => changed(rewritten(padded, [...stdout, ['[REDACTED]', '[REDACTED]4']],
  [...result, [encodedTokens['token-base64.test']!, encodedTokens['token-base64url.test']!]]), { requests })
const uncertain = (o: Observation, requests: VendorRequest[]) => failed(o, 1, 'OUTCOME_UNKNOWN', 'Mutation may have applied; audit ID <uuid>', '"Do not replay; read the exact selected target, or use --reconcile <audit-id> with the original input and confirmation"', requests)
const optionsRead = post('/api/zones/options/get', 'zone=synthetic.test')
const stateRead = post('/api/admin/cluster/state', '')
const unreadCluster = (effects: string, indent: string) => ['cluster:', '  scope: selected node', `  effects: ${effects}`, '  completion: selected-node state only', '  topology: unknown',
  '  warning: "The caller may not read the cluster state, so the preview cannot name affected members and the result is not verified"'].map(line => `${indent}${line}\n`).join('')

const readOnlyPreview = () => earlierRecording('technitium-axi')!.recording.cases['write on a read-only credential']!.map(writesOff)[0]!
/** Each place where the re-pinned output may differ from the recorded output. The cases marked "Open" send writes 0.1.1 stopped by itself, or store an answer Artium refused before. Every other changed allow or refuse is a new refusal, the role model's Read only included. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // The recording is from the old access model, where a role without writes still added the allowed domain. In the role model a Read holder's profile is read-only,
  // so the preview answers as on a read-only credential and the change is refused with READ_ONLY_ACCESS before any request.
  'write for a role without writes': () => [readOnlyPreview(), { outcome: 'refused', code: 'READ_ONLY_ACCESS', requests: [] }],
  'reads with writes off': recorded => recorded.map((o, i) => i !== 2 || o.outcome !== 'ran' ? o : { ...o,
    stdout: secretsNamed.reduce((t, [from, to]) => text(from, to, t), o.stdout), results: o.results!.map(r => secretsNamedResult.reduce((t, [from, to]) => text(from, to, t), r)) }),
  // 0.2 dropped --max-pages, --fields and --full where they had no effect, so Artium refuses them as unknown flags before anything is sent.
  'flags 0.2 removed from reads': recorded => recorded.map(() => ({ outcome: 'refused', code: 'INVALID_INPUT', requests: [] })),
  // Open: 0.1.1 refused these cluster writes itself when the token may not read the cluster state. 0.2 previews and sends them.
  'cluster writes when the cluster state is denied': recorded => recorded.map((o, i) => {
    expect(o).toMatchObject({ exitCode: 1, requests: [stateRead], stdout: expect.stringContaining('Access was denied.') })
    const [id, effects, sent] = i < 2 ? ['OP-120', 'Delete selected primary cluster configuration; remote nodes are not reset', post('/api/admin/cluster/primary/delete', '')] as const
      : ['OP-126', 'Change cluster timers; omitted timers remain unchanged', post('/api/admin/cluster/primary/setOptions', 'heartbeatRefreshIntervalSeconds=30')] as const
    return changed(o, i % 2 ? { ...written200(id, `${unreadCluster(effects, '')}verified: false\n`), requests: [stateRead, sent] }
      : { exitCode: 0, stdout: permittedPreview(id, 'null', `  routing:\n    target: selected or named node via vendor proxy\n    cluster: unsupported\n${unreadCluster(effects, '  ')}`) })
  }),
  // Open: 0.1.1 refused this write itself when the session reports no Administration Modify. 0.2 sends it.
  'SSO user create without Administration Modify': recorded => recorded.map((o, i) => {
    expect(o).toMatchObject({ exitCode: 1, stdout: expect.stringContaining('code: PERMISSION_DENIED') })
    return changed(o, i ? { ...written200('OP-116'), requests: [...o.requests, post('/api/admin/sso/users/create', 'user=synthetic-user&displayName=Synthetic&ssoIdentifier=synthetic-id')] }
      : { exitCode: 0, stdout: permittedPreview('OP-116', 'synthetic-user', ssoRoute) })
  }),
  // Open: the same when the session names no permissions, no Administration, or canModify as text.
  ...Object.fromEntries(['no permissions', 'no administration', 'text permission'].map(session => [`SSO user writes, session with ${session}`, (recorded: Observation[]) => recorded.map((o, i) => {
    expect(o).toMatchObject({ exitCode: 1, stdout: expect.stringContaining('code: PERMISSION_DENIED') })
    const [id, sent] = i < 2 ? ['OP-116', post('/api/admin/sso/users/create', 'user=synthetic-user&displayName=Synthetic&ssoIdentifier=synthetic-id')] as const : ['OP-117', post('/api/admin/sso/users/set', 'user=synthetic-user&displayName=Synthetic')] as const
    return changed(o, i % 2 ? { ...written200(id), requests: [...o.requests, sent] } : { exitCode: 0, stdout: permittedPreview(id, 'synthetic-user', ssoRoute) })
  })])),
  // Open: 0.1.1 checked every text of the reservations already in the scope and stopped after the read. 0.2 reads only their addresses, and its request names only the new reservation.
  'DHCP reservation next to one with an unusual text': recorded => recorded.map((o, i) => {
    if (i % 2 === 0) return o
    expect(o).toMatchObject({ exitCode: 2, stdout: expect.stringContaining('Invalid configuration field value'), requests: [post('/api/dhcp/scopes/get', `name=kept-${(i - 1) / 2}`)] })
    return changed(o, { ...written200('OP-093'), requests: [...o.requests, post('/api/dhcp/scopes/addReservedLease', `name=kept-${(i - 1) / 2}&hardwareAddress=00-11-22-AA-BB-CD&ipAddress=192.0.2.30`)] })
  }),
  // Open: 0.1.1 stopped with an internal error after the first read when an address had an IPv6 zone. 0.2 sends the write.
  'scoped IPv6 addresses in zone options': recorded => recorded.map((o, i) => {
    if (i % 2 === 0) return o
    expect(o).toEqual({ outcome: 'refused', code: 'UNKNOWN_OUTCOME', requests: [optionsRead] })
    return uncertain(recorded[i - 1]!, [optionsRead, post('/api/zones/options/set', `zone=synthetic.test&${i === 1 ? 'notifyNameServers=fe80%3A%3A1%25eth0' : 'queryAccessNetworkACL=fe80%3A%3A1%25eth0%2F64'}`), optionsRead])
  }),
  // A write refused with 401, 403 or the vendor's own denial message is now a clear refusal without other vendor text. 400 and 409 stay as they were.
  'refused writes': recorded => recorded.map((o, i) => {
    const answer = Math.floor(i / 6)
    if (i % 2 === 0) return o
    if (i === 25) return changed(o, { stdout: text('UPSTREAM_ERROR', 'PERMISSION_DENIED', (o as { stdout: string }).stdout) })
    expect(o).toMatchObject({ stdout: expect.stringContaining('code: OUTCOME_UNKNOWN') })
    if (answer === 1) return failed(o, 1, 'AUTH_REQUIRED', 'Server refused the operation with HTTP 401; audit ID <uuid>', 'Ask an administrator to update the managed credential and connection settings.', o.requests)
    if (answer === 2) return failed(o, 1, 'PERMISSION_DENIED', 'Server refused the operation with HTTP 403; audit ID <uuid>', 'The server refused this request and nothing changed. Check the selected credential and its server permissions', o.requests)
    return answer === 4 ? failed(o, 1, 'PERMISSION_DENIED', '"Server refused the operation: Access was denied; audit ID <uuid>"', 'The server reported an explicit failure; fix the cause and preview again', o.requests) : o
  }),
  // 0.1.1 did not hide the token in base64 without padding, so Artium refused the whole call. 0.2 hides all but its last character, which holds at most four bits of the token, and the call completes.
  // Open: the stored metrics file then holds the server's answer unchanged, as every file result does.
  'token in base64 in a read': recorded => recorded.map((o, i) => { const padded = recorded[0]!
    // The stored result now quotes a text with a hidden part.
    if (i === 0) return rewritten(o, [['  bytes: 344\n', '  bytes: 346\n']], [['text: shown [REDACTED] shown', 'text: "shown [REDACTED] shown"']])
    expect(o).toMatchObject({ outcome: 'refused', code: 'SECRET_IN_OUTPUT' })
    if (i === 2) return changed(padded, { stdout: metricsStdout, requests: o.requests, results: [`synthetic{name="shown ${encodedTokens['token-base64url.test']} shown"} 1\n`] })
    const longer: [string, string][] = [['token-base64.test', 'token-base64url.test'], ['bytesRead: 200', 'bytesRead: 202']]
    return changed(rewritten(padded, [...longer, ['"shown [REDACTED] shown"', '"shown [REDACTED]4 shown"'], ['  bytes: 344\n', '  bytes: 350\n']], [...longer, ['shown [REDACTED] shown', '"shown [REDACTED]4 shown"']]), { requests: o.requests })
  }),
  'token in base64 in a refused write': recorded => recorded.map((o, i) => { if (i < 3) return o
    expect(o).toMatchObject({ outcome: 'refused', code: 'UNKNOWN_OUTCOME' })
    return changed(recorded[1]!, { stdout: text('shown [REDACTED] shown', 'shown [REDACTED]4 shown', (recorded[1] as { stdout: string }).stdout), requests: o.requests }) }),
  // Open: the same for the other three writes and reads that print the server's answer. The stored result holds that answer unchanged.
  'token in base64 in a partial zone delete': recorded => recorded.map((o, i) => { if (i < 3) return o
    expect(o).toMatchObject({ outcome: 'refused', code: 'UNKNOWN_OUTCOME' })
    return nowStored(recorded[1]!, o.requests, [['  "token-base64.test"', '  "token-base64url.test"'], ['bytes: 119', 'bytes: 121']], [['"token-base64.test"', '"token-base64url.test"']]) }),
  'token in base64 in a DNS answer': recorded => recorded.map((o, i) => { if (i % 4 !== 3) return o
    expect(o).toMatchObject({ outcome: 'refused', code: i === 3 ? 'SECRET_IN_OUTPUT' : 'UNKNOWN_OUTCOME' })
    return nowStored(recorded[i - 2]!, o.requests, [['bytes: 97', 'bytes: 96']]) }),
  'token in base64 in a blocking expiry': recorded => recorded.map((o, i) => { if (i === 0) return o
    expect(o).toMatchObject({ outcome: 'refused', code: 'UNKNOWN_OUTCOME' })
    const { stdout } = written200('OP-083', 'response:\n  temporaryDisableBlockingTill: "2026-01-01 ([REDACTED]4)"\n'), answer = ok({ temporaryDisableBlockingTill: `2026-01-01 (${encodedTokens['token-base64url.test']})` })
    return changed(recorded[0]!, { stdout: text('bytes: 29', `bytes: ${answer.length}`, stdout), requests: o.requests, results: [answer] }) }),
  // 0.2 refuses an answer with more rows than it prints. 0.1.1 printed the first 100.
  'more rows than a call prints': recorded => recorded.map((o, i) => i % 2 === 0 ? o
    : failed(o, 1, 'UPSTREAM_INVALID', 'Unexpected server response fields or types', 'Check the selected server API version and operation', o.requests)),
  // 0.2 asks only for the zone's own records to read its serial.
  'zone resync': recorded => recorded.map((o, i) => i === 0 ? o : changed(o, { requests: o.requests.map(q => q.path === '/api/zones/records/get' ? { ...q, body: text('listZone=true', 'listZone=false', q.body) } : q) })),
  // The tool prints its own credential schema, which names showSecrets. Artium's form and saved-value checks do not, see the last test.
  schema: replaced(0, ['  writes:\n', '  showSecrets:\n    type: boolean\n    default: false\n    description: "Show vendor secrets such as TSIG shared secrets and proxy passwords in settings get and zone record get. The selected token, stored sessions and any token or privateKey field are never shown."\n  writes:\n'],
    ['    required[2]: allowWrites,operations\n    default:\n      allowWrites: false\n      operations: []\n', '    description: "Optional write restriction. Absent means writes are allowed, except in hosted execution."\n'],
    ['      allowWrites:\n        type: boolean\n', '      allowWrites:\n        type: boolean\n        description: "false refuses every write. Absent means allowed, except in hosted execution."\n'],
    ['        uniqueItems: true\n', '        uniqueItems: true\n        description: "When present, only these exact operations may run. An empty list refuses every write."\n']),
  // 0.2 refuses a page larger than the rows it prints, before anything is sent.
  'page sizes': recorded => recorded.map((o, i) => i % 2 === 0 ? o : failed(o, 2, 'USAGE', `"--${i < 4 ? 'zones' : 'entries'}-per-page requires an integer from 1 to ${i === 3 ? 10000 : 100}"`, 'Run the selected command with --help')),
  // 0.2 no longer spends a single-use token on further pages.
  'several pages with a single-use token': ([o]) => {
    const fewer: [string, string][] = [['zones[2]', 'zones[1]'], ['    second.test,Primary,false,false\n', ''], ['complete: true\n  pages: 2\n  requests: 2\n  bytesRead: 317', 'complete: false\n  pages: 1\n  requests: 1\n  bytesRead: 160'],
      ['returned: 2\n      available: 2\n      complete: true\n', 'returned: 1\n      available: 1\n      complete: true\n  nextPage: 2\n']]
    return [changed(rewritten(o!, [...fewer, ['  bytes: 336\n', '  bytes: 315\n']], fewer), { requests: o!.requests.slice(0, 1) })]
  },
  // 0.2 checks DHCP scope values itself, in the preview where the input alone shows the problem and otherwise after it reads the scope.
  'DHCP scope checks': recorded => recorded.map((o, i) => {
    const help = 'Correct the DHCP scope input and preview again'
    // A scope whose range is one address is refused as well, also when only its lease time changes.
    if (i < 4 || i === 8 || i === 9) return failed(o, 2, 'USAGE', i < 2 ? 'leaseTimeDays must be between 0 and 999' : 'endingAddress must be greater than startingAddress', help)
    if (i % 2 === 0) return o
    expect(o.requests.map(q => q.path)).toEqual(['/api/dhcp/scopes/get', '/api/dhcp/scopes/set', '/api/dhcp/scopes/get'])
    if (i === 11) return failed(o, 2, 'USAGE', 'endingAddress must be greater than startingAddress', help, o.requests.slice(0, 1))
    return i === 5 ? failed(o, 2, 'USAGE', 'startingAddress and endingAddress must be in the same subnet', help, o.requests.slice(0, 1))
      : failed(o, 2, 'USAGE', 'dnsServers is ignored in the current mode. Set useThisDnsServer to false and include its current value in the baseline', 'Use --input-file with the typed input contract shown in inventory', o.requests.slice(0, 1))
  }),
  // 0.2 refuses to add a reservation when it cannot read an existing one.
  'DHCP reservation in a scope with an unreadable one': recorded => recorded.map((o, i) => i === 0 ? o
    : failed(o, 1, 'UPSTREAM_INVALID', 'Scope reservation has an invalid hardware or IP address', 'Read the selected scope and check the server API version', o.requests.slice(0, 1))),
  // zone record get names the forwarder's proxy password it hides, as settings get does.
  'forwarder record with a proxy password': ([o]) => {
    const named: [string, string][] = [['        priority: 0\n', '        priority: 0\n        proxyPassword: "[REDACTED]"\n'], ['      complete: true\n', '      complete: true\nsecrets:\n  hidden: true\n  help: "Set showSecrets: true in the profile, or TECHNITIUM_AXI_SHOW_SECRETS=true for an environment profile, to show vendor secrets."\n']]
    return [rewritten(o!, [...named, ['  bytes: 527\n', '  bytes: 723\n']], named)]
  },
  'agent-visible help': replaced(2, ['flags[8]: "--json","--help","--fields","--full","--max-bytes","--max-requests","--max-pages","--max-elapsed-ms"', 'flags[7]: "--json","--help","--fields","--full","--max-bytes","--max-requests","--max-elapsed-ms"']),
}

// 0.2 allows writes when the writes block is absent outside a hosted run, so Artium now passes writes off whenever the settings have none.
const writesOff = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profile = (file as { profiles?: { artium: Record<string, unknown> } }).profiles?.artium
  return [name, profile ? { ...(file as object), profiles: { artium: { ...profile, writes: profile.writes ?? { allowWrites: false, operations: [] } } } } : file]
})) })) }

const credential = { origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' }
let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'technitium-axi', adapter: createTechnitiumAdapter, bin: 'bin/technitium-axi.js', transport: 'test/fake-service/technitium-transport.mjs', vendor, credential })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned technitium-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await harness.observe(cases), earlier = earlierRecording('technitium-axi')
  if (record('technitium-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(writesOff))])))
}, 300_000)

const written = async (prefix: string) => {
  const observed = await harness.observe([{ name: prefix, access: granted([operation]), steps: hiddenChunks.flatMap((_, i) => [add(`${prefix}-${i}.test`), confirmed(`${prefix}-${i}.test`)]) }])
  return observed[prefix]!.filter((_, i) => i % 2)
}
const readSurfaces = async (): Promise<Record<string, Observation[]>> => {
  const read = (name: string, args: (i: number) => string[]): ParityCase => ({ name, access: { settings: {} }, steps: hiddenChunks.map((_, i) => ({ args: [...args(i), '--full'] })) })
  hiddenSettings.next = 0
  const observed = await harness.observe([read('named read', i => recordGet(`hidden-${i}.test`).args), read('settings read', () => ['settings', 'get'])])
  hiddenSettings.next = -1
  return { ...observed, 'write error': await written('hidden') }
}
const refusedSurfaces = async (): Promise<Record<string, Observation[]>> => ({ 'write refused with 401': await written('refused-401'), 'write refused with 403': await written('refused-403') })
const refusals = { 'write refused with 401': 'AUTH_REQUIRED', 'write refused with 403': 'PERMISSION_DENIED' }
const compareHidden = (observed: Record<string, Observation[]>) => {
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), before = earlierHiddenFields('technitium-axi')
  expect(before.version).toBe(earlierRecording('technitium-axi')!.recording.version)
  expect(runs).toEqual(Object.fromEntries(Object.keys(observed).map(surface => [surface, before.runs[surface]])))
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}

test('re-pinned technitium-axi prints no returned value the earlier version hid', async () => {
  const observed = await readSurfaces()
  expect(missingControls(observed, (_, i) => control(i))).toEqual([])
  if (earlierRecording('technitium-axi')) { compareHidden(observed); return }
  const refused = await refusedSurfaces(), all = { ...observed, ...refused }
  expect(missingControls(refused, () => 'code: OUTCOME_UNKNOWN')).toEqual([])
  recordHiddenFields('technitium-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs: hiddenFieldRuns(all), counts: hiddenFieldCounts(all, hiddenChunks) })
}, 300_000)

test('re-pinned technitium-axi hides the vendor text of a write refused with 401 or 403 and changes only the refusal code', async () => {
  if (!earlierRecording('technitium-axi')) return
  const refused = await refusedSurfaces()
  // The refusal prints no vendor text, so its code is the control value here.
  expect(missingControls(refused, surface => `code: ${refusals[surface as keyof typeof refusals]}`)).toEqual([])
  expect(missingControls(refused, (_, i) => control(i))).toHaveLength(2 * hiddenChunks.length)
  compareHidden(refused)
}, 300_000)

test('re-pinned technitium-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('technitium-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'technitium-axi')
  expect(technitiumProfile.fields()).toEqual(before.fields())
  for (const v of [credential, { ...credential, writes: {} }, { ...credential, writes: { allowWrites: true } }, { ...credential, writes: { operations: [operation] } },
    { ...credential, writes: { allowWrites: true, operations: [operation] } }, { ...credential, showSecrets: true }, { ...credential, showSecrets: false }])
    expect(technitiumProfile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})
