import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createUnifiAdapter, unifiProfile } from '../../src/server/adapters/unifi.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Recording, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const hiddenChunks = hiddenFieldChunks('U', 600)
const site = '22222222-2222-4222-8222-222222222222', net = '11111111-1111-4111-8111-111111111111', broadcast = '44444444-4444-4444-8444-444444444444'
const control = (i: number) => `shown-control-${i}`
const hiddenId = (i: number) => `33333333-3333-4333-8333-${String(i).padStart(12, '0')}`
const hiddenOf = (id: string) => { const m = /^33333333-3333-4333-8333-(\d{12})$/.exec(id); return m ? hiddenChunks[Number(m[1])] : undefined }
const network = { id: net, name: 'Synthetic network', vlanId: 7, enabled: true, default: false, management: 'UNMANAGED', metadata: { origin: 'USER_DEFINED' } }
// Fixture fields follow a generated chunk, so the version contract check still passes where a generated key shares a contract name.
const wifi = { id: broadcast, name: 'Synthetic', type: 'STANDARD', enabled: true, hideName: false, clientIsolationEnabled: false, channel2gLockedTo6: false, dtimPeriod2gLockedTo3: false,
  multicastToUnicastConversionEnabled: false, uapsdEnabled: false, advertiseDeviceName: false, arpProxyEnabled: false, bssTransitionEnabled: false, broadcastingFrequenciesGHz: [2.4, 5],
  network: { type: 'NATIVE' }, securityConfiguration: { type: 'WPA2_PERSONAL', passphrase: 'CANARY-vendor-passphrase' }, metadata: { origin: 'USER_DEFINED' } }
const voucher = { id: '55555555-5555-4555-8555-555555555555', code: 'CANARY-vendor-voucher', name: 'Synthetic', createdAt: '2026-01-01T00:00:00Z', expired: false, authorizedGuestCount: 0, timeLimitMinutes: 60 }
const page = (data: unknown[]) => ({ data, offset: 0, limit: 25, count: data.length, totalCount: data.length })
// A refused write whose answer is not a JSON object, and a readable object beside them. 0.1 printed only the status for all but the object.
const denial = 'SYNTHETIC-DENIAL-TEXT'
const deniedBodies = { text: `Denied: ${denial}`, string: JSON.stringify(`Denied: ${denial}`), 'cut-off': `{"code":"DENIED","message":"${denial}`,
  list: JSON.stringify([{ code: 'DENIED', message: denial }]), 'plain list': JSON.stringify([denial]), object: JSON.stringify({ code: 'DENIED', message: `Object ${denial}` }) }
const deniedKinds = Object.keys(deniedBodies) as (keyof typeof deniedBodies)[]
// The API key in the header or payload of a JWT, at each of the three base64 alignments. 0.1 hid each token whole.
const base64 = (value: string) => Buffer.from(value).toString('base64url')
const keyJwts = ['', 'a', 'ab'].flatMap(pad => { const held = JSON.stringify({ [`k${pad}`]: 'CANARY-unifi-key' }), plain = JSON.stringify({ alg: 'HS256' })
  return [[base64(held), base64(plain), 'JWTMARK'].join('.'), [base64(plain), base64(held), 'JWTMARK'].join('.')] })
const jwtNetwork = '77777777-7777-4777-8777-777777777777'
// The API key alone, in base64 with and without padding. Artium refuses a call that prints either form.
const encodedKeys = { base64: Buffer.from('CANARY-unifi-key').toString('base64'), base64url: base64('CANARY-unifi-key') }
const encodedKinds = Object.keys(encodedKeys) as (keyof typeof encodedKeys)[], encodedNetwork = (kind: keyof typeof encodedKeys) => `7777777${encodedKinds.indexOf(kind)}-7777-4777-8777-777777777777`
// Writes that take a list of targets, at sizes around the limits other AXI tools set and at the largest one the test sends.
const manyId = (i: number) => `88888888-8888-4888-8888-${String(i).padStart(12, '0')}`, zone = (size: number) => `99999999-9999-4999-8999-${String(size).padStart(12, '0')}`
const targets = (size: number) => Array.from({ length: size }, (_, i) => manyId(i)), sizes = [20, 21, 200]
// The ACL order answers with this many rules.
const order = { size: 0 }
// While set, each voucher list answers the next generated chunk.
const hiddenVouchers = { next: -1 }
const vendor: Vendor = ({ method, path, body }, res) => {
  const p = new URL(path, 'https://vendor.invalid').pathname.replace('/proxy/network/integration', '')
  const send = (status: number, value?: unknown) => { res.statusCode = status; res.end(value === undefined ? undefined : JSON.stringify(value)) }
  const query = new URL(path, 'https://vendor.invalid').searchParams, sites = `/v1/sites/${site}`, named = /\/(networks|wifi\/broadcasts)\/([a-f0-9-]{36})$/.exec(p), chunk = named && hiddenOf(named[2]!)
  if (p === '/v1/info') return send(200, { applicationVersion: '10.6.109' })
  if (p === '/v1/sites') return send(200, page([{ id: site, internalReference: 'default', name: 'Synthetic' }]))
  if (method === 'GET' && p === `${sites}/networks`) return send(200, page([network]))
  if (method === 'GET' && chunk && named[1] === 'networks') return send(200, { ...chunk.body, ...network, id: named[2], name: control(Number(named[2]!.slice(-12))) })
  if (method === 'GET' && chunk) return send(200, { ...chunk.body, ...wifi, id: named[2], name: control(Number(named[2]!.slice(-12))) })
  if (method === 'GET' && p === `${sites}/networks/${jwtNetwork}`) return send(200, { ...network, id: jwtNetwork, tokens: keyJwts.map(jwt => `shown ${jwt} shown`) })
  const encoded = encodedKinds.find(kind => p === `${sites}/networks/${encodedNetwork(kind)}`)
  if (method === 'GET' && encoded) return send(200, { ...network, id: encodedNetwork(encoded), name: `shown ${encodedKeys[encoded]} shown` })
  if (method === 'GET' && p === `${sites}/hotspot/vouchers/${voucher.id}`) return send(200, voucher)
  if (method === 'GET' && p === `${sites}/networks/${net}`) return send(200, network)
  if (method === 'GET' && p === `${sites}/wifi/broadcasts/${broadcast}`) return send(200, wifi)
  const many = /many-(\d+)/.exec(query.get('filter') ?? '')
  if (many && method === 'GET') {
    const offset = Number(query.get('offset')), limit = Number(query.get('limit')), data = targets(Number(many[1])).slice(offset, offset + limit).map(id => ({ ...voucher, id }))
    return send(200, { data, offset, limit, count: data.length, totalCount: Number(many[1]) })
  }
  if (many) return send(200, { vouchersDeleted: Number(many[1]) })
  if (method === 'POST' && p === `${sites}/hotspot/vouchers`) return send(201, { vouchers: targets((JSON.parse(body) as { count: number }).count).map(id => ({ ...voucher, id })) })
  if (p === `${sites}/acl-rules/ordering`) return send(200, method === 'PUT' ? JSON.parse(body) : { orderedAclRuleIds: targets(order.size) })
  if (p === `${sites}/firewall/policies/ordering`) return send(200, method === 'PUT' ? JSON.parse(body) : { orderedFirewallPolicyIds: { beforeSystemDefined: targets(Number(query.get('sourceFirewallZoneId')!.slice(-12))), afterSystemDefined: [] } })
  if (method === 'GET' && p === `${sites}/hotspot/vouchers`) return send(200, page([hiddenVouchers.next < 0 ? voucher : { ...hiddenChunks[hiddenVouchers.next]!.body, ...voucher, name: control(hiddenVouchers.next++) }]))
  if (method === 'POST' && p === `${sites}/networks`) {
    const name = (JSON.parse(body) as { name: string }).name, hidden = /^(answer|refused)-(\d+)$/.exec(name), part = hidden && hiddenChunks[Number(hidden[2])]
    if (name === 'unavailable') return send(503, { statusCode: 503, statusName: 'SERVICE_UNAVAILABLE', message: 'Synthetic outage' })
    if (name === 'rejected') return send(409, { statusCode: 409, statusName: 'CONFLICT', code: 'SYNTHETIC_CONFLICT', message: 'Rejected CANARY-unifi-key' })
    const denied = /^denied-(\d+)-(.+)$/.exec(name)
    if (denied) { res.statusCode = Number(denied[1]); res.end(deniedBodies[denied[2] as keyof typeof deniedBodies]); return }
    if (name.startsWith('key-')) return send(403, { statusCode: 403, statusName: 'FORBIDDEN', message: `shown ${encodedKeys[name.slice(4) as keyof typeof encodedKeys]} shown` })
    if (name === 'jwt') return send(409, { statusCode: 409, statusName: 'CONFLICT', message: keyJwts.map(jwt => `shown ${jwt} shown`).join(' ') })
    if (hidden?.[1] === 'refused') return send(409, { statusCode: 409, statusName: 'CONFLICT', ...part!.body, message: `${control(Number(hidden[2]))} ${JSON.stringify(part!.body)}` })
    return send(201, { ...network, id: '66666666-6666-4666-8666-666666666666', name, ...part?.body })
  }
  send(404, { statusCode: 404, statusName: 'NOT_FOUND', message: 'Unknown synthetic route' })
}

const operations = ['createNetwork', 'createNetwork:UNMANAGED']
// Artium keeps UniFi writes in the tool settings, which the tool reads as its profile writes.
const granted = (granted: string[] = operations) => ({ settings: { writes: { allowWrites: true, operations: granted } } })
const bodyFile = (name: string) => ({ 'body.json': JSON.stringify({ management: 'UNMANAGED', name, enabled: true, vlanId: 8 }) })
const create = (name: string) => ({ args: ['network', 'create', '--body-file', 'body.json'], files: bodyFile(name) })
const confirmed = (name: string, id = 'synthetic-request') => ({ args: (stdout: string[]) => ['network', 'create', '--body-file', 'body.json', '--execute', '--confirm', previewField(stdout, 'confirmation'), '--request-id', id], files: bodyFile(name) })
// Well formed, so Artium passes it on and the tool's own gates decide.
const unconfirmed = (name: string) => ({ args: ['network', 'create', '--body-file', 'body.json', '--execute', '--confirm', '0'.repeat(64), '--request-id', 'synthetic-request'], files: bodyFile(name) })
const show = (id: string) => ({ args: ['network', 'show', '--network-id', id] })

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: [{ args: [] }, { args: ['info'] }, { args: ['site', 'list'] }, { args: ['network', 'list'] }, show(net),
    { args: ['wifi', 'broadcast', 'show', '--wifi-broadcast-id', broadcast] }, { args: ['hotspot', 'voucher', 'list'] }, { args: ['doctor'] }] },
  { name: 'listed write previews and executes', access: granted(), steps: [create('created'), confirmed('created'), { args: ['write', 'show', '--request-id', 'synthetic-request'] }] },
  { name: 'unlisted native variant is refused', access: granted(['createNetwork']), steps: [create('created'), unconfirmed('created')] },
  { name: 'write with writes off', access: { settings: { writes: { allowWrites: false, operations } } }, steps: [create('created'), unconfirmed('created')] },
  { name: 'write with writes removed from the settings', access: { settings: {} }, steps: [create('created'), unconfirmed('created')] },
  { name: 'write of an operation not selected', access: granted(['createAclRule']), steps: [create('created'), unconfirmed('created')] },
  { name: 'write on a read-only credential', access: { ...granted(), readOnlyCredential: true }, steps: [create('created'), unconfirmed('created')] },
  { name: 'write for a role without writes', access: { ...granted(), roleWrites: false }, steps: [create('created'), confirmed('created')] },
  { name: 'vendor 503 on a sent write', access: granted(), steps: [create('unavailable'), confirmed('unavailable', 'synthetic-outage'), { args: ['write', 'reconcile', '--request-id', 'synthetic-outage'] }] },
  { name: 'vendor rejection of a sent write', access: granted(), steps: [create('rejected'), confirmed('rejected', 'synthetic-rejection')] },
  { name: 'read flags', access: { settings: {} }, steps: [{ args: ['--site', site] }, { args: ['--full'] }, { args: ['doctor', '--full'] }, { args: ['site', 'list', '--full', '--limit', '1'] }, { args: ['network', 'show', '--network-id', net, '--full'] }] },
  { name: 'commands held back from hosted runs', access: granted(), steps: [{ args: ['hotspot', 'guest', 'list'] }, { args: ['hotspot', 'guest', 'show', '--guest-id', net] }, ...['list', 'show', 'set', 'clear'].map(verb => ({ args: ['client', 'reservation', verb] }))] },
  { name: 'blocked flags', access: { settings: {} }, steps: [{ args: ['network', 'show', '--network-id', net, '--secret-output', 'out.json'] }, { args: ['site', 'list', '--api-key', 'CANARY-override'] }] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['commands'] }, { args: ['network', 'create', '--help'] }, { args: ['hotspot', 'voucher', 'list', '--help'] },
    { args: ['hotspot', 'voucher', 'create', '--help'] }, { args: ['wifi', 'broadcast', 'create', '--help'] }, { args: ['wifi', 'broadcast', 'update', '--help'] }, { args: ['write', 'show', '--help'] }, { args: ['write', 'reconcile', '--help'] }] },
  { name: 'voucher read', access: { settings: {} }, steps: [{ args: ['hotspot', 'voucher', 'show', '--voucher-id', voucher.id] }] },
]
const refusedWrites = [400, 401, 403, 409].flatMap(status => deniedKinds.map((kind): ParityCase => {
  const name = `denied-${status}-${kind}`, id = name.replace(' ', '-')
  return { name: `write refused with ${status} and ${kind}`, access: granted(), steps: [create(name), confirmed(name, id), { args: ['write', 'show', '--request-id', id] }, { args: ['write', 'reconcile', '--request-id', id] }] }
}))
const manyFile = (body: object) => ({ 'many.json': JSON.stringify(body) })
const listWrites: Record<string, { grant: string, sizes: number[], write: (size: number) => Step }> = {
  'hotspot voucher delete-many': { grant: 'deleteVouchers', sizes, write: size => ({ args: ['hotspot', 'voucher', 'delete-many', '--filter', `name.eq('many-${size}')`] }) },
  'acl-rule order set': { grant: 'updateAclRuleOrdering', sizes, write: size => ({ args: () => { order.size = size; return ['acl-rule', 'order', 'set', '--body-file', 'many.json'] }, files: manyFile({ orderedAclRuleIds: targets(size).reverse() }) }) },
  'firewall policy order set': { grant: 'updateFirewallPolicyOrdering', sizes, write: size => ({ args: ['firewall', 'policy', 'order', 'set', '--source-firewall-zone-id', zone(size), '--destination-firewall-zone-id', zone(size), '--body-file', 'many.json'], files: manyFile({ orderedFirewallPolicyIds: { beforeSystemDefined: targets(size).reverse(), afterSystemDefined: [] } }) }) },
  // The contract allows at most 1,000 vouchers per request.
  'hotspot voucher create': { grant: 'createVouchers', sizes: [20, 21, 1000, 1001], write: size => ({ args: ['hotspot', 'voucher', 'create', '--body-file', 'many.json'], files: manyFile({ name: 'Synthetic', count: size, timeLimitMinutes: 60 }) }) },
}
const execute = (step: Step, id: string): Step => ({ ...step, args: stdout => [...typeof step.args === 'function' ? step.args(stdout) : step.args, '--execute', '--confirm', previewField(stdout, 'confirmation'), '--request-id', id] })
const oddIds = [net.toUpperCase(), '..', `../${net}`, `${net}/references`, `${net}%2Freferences`, `${net}?x=1`, ` ${net}`, `{${net}}`, ''], oddNumbers = ['0', '201', '-1', '1e2', '0x10', '+5', ' 5', '5.0', '05', '2147483648']
const oddFilters = [`name.eq('many-20'))`, `(name.eq('many-20')`, `name.eq('many-20`, `name.eq("many-20")`, `name.eq('many-20')&limit=1`, `name.eq('many-20')\nor`, ' ', `name.eq('many-20') or (name.like('*'))`]
const listCases: ParityCase[] = [
  ...Object.entries(listWrites).map(([command, { grant, sizes, write }]): ParityCase => ({ name: `${command} by number of targets`, access: granted([grant]),
    steps: sizes.flatMap(size => [write(size), execute(write(size), `${grant}-${size}`)]) })),
  // Artium alone refuses the next two. The tool runs the held commands, and from 0.2 it reads a missing list as every operation.
  { name: 'held commands in other word orders', access: granted(), steps: [['--site', site, 'hotspot', 'guest', 'list'], ['hotspot', '--site', site, 'guest', 'list'], ['hotspot', 'guest', '--limit', '1', 'list'], ['hotspot guest list'], ['hotspot guest', 'list'],
    ['hotspot', 'voucher', 'list', 'guest'], ['network', 'list', '--', 'hotspot', 'guest', 'list'], ['HOTSPOT', 'guest', 'list'], ['hotspot', 'guest', 'list', '--full'], ['hotspot', 'guest'], ['hotspot', '--help'], ['hotspot', 'guest', '--help'], ['hotspot', 'guest', 'unauthorize', '--guest-id', net]].map(args => ({ args })) },
  { name: 'write settings without an operation list', access: { settings: { writes: { allowWrites: true } } }, steps: [create('created'), unconfirmed('created')] },
  { name: 'odd selectors', access: { settings: {} }, steps: [...oddIds.flatMap(id => [show(id), { args: ['network', 'list', '--site', id] }]),
    ...oddNumbers.flatMap(n => [{ args: ['network', 'list', '--limit', n] }, { args: ['network', 'list', '--offset', n] }])] },
  { name: 'write checks with an invalid request ID', access: granted(), steps: ['../x', 'a b', '.', 'x'.repeat(129)].flatMap(id => ['show', 'reconcile'].map(verb => ({ args: ['write', verb, '--request-id', id] }))) },
  { name: 'odd deletion filters', access: granted(['deleteVouchers']), steps: oddFilters.map(filter => ({ args: ['hotspot', 'voucher', 'delete-many', '--filter', filter] })) },
]
const keyJwtCases: ParityCase[] = [{ name: 'JWT with the API key in a read', access: { settings: {} }, steps: [show(jwtNetwork)] },
  { name: 'JWT with the API key in a refused write', access: granted(), steps: [create('jwt'), confirmed('jwt', 'jwt'), { args: ['write', 'show', '--request-id', 'jwt'] }] }]

const encodedKeyCases: ParityCase[] = [{ name: 'API key in base64 in a read', access: { settings: {} }, steps: [show(net), ...encodedKinds.map(kind => show(encodedNetwork(kind)))] },
  { name: 'API key in base64 in a refused write', access: granted(), steps: encodedKinds.flatMap(kind => [create(`key-${kind}`), confirmed(`key-${kind}`, `key-${kind}`), { args: ['write', 'show', '--request-id', `key-${kind}`] }]) }]

const text = (from: string, to: string, value: string) => { expect(value).toContain(from); return value.replace(from, to) }
const replaced = (steps: Record<number, [string, string][]>) => (recorded: Observation[]) => recorded.map((o, i) => !steps[i] || o.outcome !== 'ran' ? o
  : { ...o, stdout: steps[i]!.reduce((t, [from, to]) => text(from, to, t), o.stdout) })
const hint = 'secrets:\n  hidden: true\n  help: "Set showSecrets: true in the profile, or UNIFI_AXI_SHOW_SECRETS=true for an environment profile, to show vendor secrets."\n'
const writeDenied: [string, string] = ['message: "Execution requires writes.allowWrites and exact grants: createNetwork, createNetwork:UNMANAGED; read-only overrides take precedence."',
  'message: "Writes are refused by UNIFI_AXI_READ_ONLY, by writes.allowWrites: false, by a writes.operations list without createNetwork, createNetwork:UNMANAGED, or in hosted execution without writes.allowWrites: true."']
const final: [string, string] = ['This request ID is final; preview a corrected request with a new ID.', 'This request ID is final. Preview a corrected request with a new ID.']
const refusedFinal = (status: number): [string, string] => [`message: The vendor refused this request. ${final[0]}`, `message: "The vendor refused this request with HTTP ${status}, so nothing was changed. ${final[1]}"`]
const permission: [string, string] = ['permission: Local Integration API key; effective upstream permissions unverified.\n',
  'versions[3]: 10.6.109,11.0.97,11.1.61\npermission: The controller decides what the API key may do. The profile can restrict writes further.\n']

const writeOutput: [string, string] = ['output: "Preview by default. Execution requires exact grants, matching confirmation and a stable request ID."',
  'output: "Preview by default. Execution requires a matching confirmation and a stable request ID. UNIFI_AXI_READ_ONLY, a profile write restriction, or hosted execution without writes.allowWrites: true refuses it."']
const secretWriteOutput: [string, string] = [writeOutput[0], `${writeOutput[1]}\nsecrets: The preview always hides secrets. The receipt holds no secrets. --secret-output <absolute-path> writes them to a new private file.`]

const shownKey = (kind: keyof typeof encodedKeys) => `shown [REDACTED]${encodedKeys[kind].slice(21)} shown`
const rejectedKey = (kind: keyof typeof encodedKeys) => `write:
  requestId: key-${kind}
  version: 1
  auditId: <uuid>
  outcome: rejected
  binding: <hex>
  identity: <hex>
  confirmation: <hex>
  operation: OP-049
  site: <uuid>
  target: null
  bodyHash: <hex>
  bodyKeys[5]: dhcpGuarding,enabled,management,name,vlanId
  selectors:
error:
  code: WRITE_REJECTED
  ${refusedFinal(403)[1]}
upstream:
  status: 403
  message: "${shownKey(kind)}"
help[1]: "Preview a corrected request, then execute it with a new request ID."
`

const readOnlyPreview = () => earlierRecording('unifi-axi')!.recording.cases['write on a read-only credential']!.map(writesOff)[0]!
/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse of a request to UniFi or prints a value 0.1 hid, except the last base64 character of an encoded API key and the role model's Read only. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // The recording is from the old access model, where a role without writes still created the network. In the role model a Read holder's profile is read-only,
  // so the preview answers as on a read-only credential and the change is refused with READ_ONLY_ACCESS before any request.
  'write for a role without writes': () => [readOnlyPreview(), { outcome: 'refused', code: 'READ_ONLY_ACCESS', requests: [] }],
  // The wifi and voucher reads hide the same vendor secrets as before and now say so with the tool's showSecrets hint.
  'reads with writes off': replaced({ 5: [['    origin: USER_DEFINED\n', `    origin: USER_DEFINED\n${hint}`]], 6: [['complete: true\n', `complete: true\n${hint}`]] }),
  'unlisted native variant is refused': replaced({ 1: [writeDenied] }),
  'vendor rejection of a sent write': replaced({ 1: [final] }),
  'agent-visible help': replaced({
    0: [['Implemented writes require preview, exact grants, confirmation and a stable request ID."', 'Reads and writes are allowed without a setting, and the controller decides what the API key may do. Writes preview first and need a confirmation and a stable request ID."']],
    2: [permission, writeOutput],
    3: [permission, ['output: Validated read data with actual Network version and selected contract.\n', 'output: Validated read data with actual Network version and selected contract.\nsecrets: "Vendor secrets appear as [REDACTED]. Set showSecrets: true in the profile, or UNIFI_AXI_SHOW_SECRETS=true for an environment profile, to show vendor secrets. --secret-output <absolute-path> writes them to a new private file."\n']],
    4: [permission, secretWriteOutput], 5: [permission, secretWriteOutput], 6: [permission, secretWriteOutput],
    7: [['summary: Inspect durable write ownership using reads only', 'summary: Show durable write ownership using controller reads only']],
    8: [['summary: Inspect durable write ownership using reads only', 'summary: Reconcile durable write ownership using controller reads and record the observation in the local journal']] }),
  'voucher read': recorded => recorded.map(o => o.outcome === 'ran' ? { ...o, stdout: `${o.stdout}${hint}` } : o),
  ...Object.fromEntries([400, 401, 403, 409].flatMap(status => deniedKinds.map(kind => { const wording = status === 401 || status === 403 ? refusedFinal(status) : final
    return [`write refused with ${status} and ${kind}`, replaced({ 1: [wording], 2: [wording], 3: [wording] })] }))),
  'JWT with the API key in a refused write': replaced({ 1: [final], 2: [final] }),
  // 0.1.4 did not hide the key in base64, so Artium refused the whole call. 0.2 hides all but the last base64 character, which holds at most four bits of the key, and the call completes.
  'API key in base64 in a read': recorded => recorded.map((o, i) => { const plain = recorded[0]!
    if (i === 0 || plain.outcome !== 'ran') return o
    expect(o).toMatchObject({ outcome: 'refused', code: 'SECRET_IN_OUTPUT' })
    return { ...plain, stdout: text('name: Synthetic network', `name: "${shownKey(encodedKinds[i - 1]!)}"`, text(net, '<uuid>', plain.stdout)), requests: o.requests } }),
  'API key in base64 in a refused write': recorded => recorded.map((o, i) => { const preview = recorded[i - i % 3]!, kind = encodedKinds[Math.floor(i / 3)]!
    if (i % 3 === 0 || preview.outcome !== 'ran') return o
    expect(o).toMatchObject({ outcome: 'refused', code: i % 3 === 1 ? 'UNKNOWN_OUTCOME' : 'SECRET_IN_OUTPUT' })
    return { ...preview, exitCode: 1, stdout: rejectedKey(kind), requests: o.requests } }),
  // 0.1.4 read the application version before it refused the ID.
  'write checks with an invalid request ID': recorded => recorded.map(o => { expect(o.requests.map(r => r.path)).toEqual(['/proxy/network/integration/v1/info']); return { ...o, requests: [] } }),
}

// 0.2 allows writes when the writes block is absent outside a hosted run, so Artium now passes writes off whenever the credential has none.
const writesOff = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profiles = (file as { profiles?: Record<string, Record<string, unknown>> }).profiles
  return [name, profiles ? { ...(file as object), profiles: Object.fromEntries(Object.entries(profiles).map(([key, profile]) => [key, { ...profile, writes: profile.writes ?? { allowWrites: false, operations: [] } }])) } : file]
})) })) }

const expected = (group: readonly ParityCase[], recording: Recording) => Object.fromEntries(group.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(recording.cases[c.name]!.map(writesOff))]))

const credential = { origin: 'https://unifi.example.test', apiKey: 'CANARY-unifi-key', siteId: site }
let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'unifi-axi', adapter: createUnifiAdapter, bin: 'dist/bin.js', transport: 'test/fake-service/unifi-transport.mjs', vendor, credential })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned unifi-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const earlier = earlierRecording('unifi-axi'), observed = await harness.observe(earlier ? cases : [...cases, ...refusedWrites, ...listCases, ...keyJwtCases, ...encodedKeyCases])
  if (record('unifi-axi', observed, 'dist/axi-credential.schema.json') || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(expected(cases, earlier.recording))
}, 300_000)

for (const [title, group] of [['hides the vendor text of a refused write that 0.1.4 hid', refusedWrites], ['keeps the target limits and selector checks of 0.1.4', listCases], ['hides a JWT that carries the API key whole', keyJwtCases],
  ['completes a call that returns the API key in base64 and hides all but its last character', encodedKeyCases]] as const)
  test(`re-pinned unifi-axi ${title}`, async () => {
    const earlier = earlierRecording('unifi-axi')
    if (earlier) expect(await harness.observe(group)).toEqual(expected(group, earlier.recording))
  }, 300_000)

test('re-pinned unifi-axi prints no returned value the earlier version hid', async () => {
  const surfaces: Record<string, ParityCase> = {
    'named read': { name: 'hidden named read', access: { settings: {} }, steps: hiddenChunks.map((_, i) => show(hiddenId(i))) },
    'wifi read': { name: 'hidden wifi read', access: { settings: {} }, steps: hiddenChunks.map((_, i) => ({ args: ['wifi', 'broadcast', 'show', '--wifi-broadcast-id', hiddenId(i)] })) },
    'list read': { name: 'hidden list read', access: { settings: {} }, steps: hiddenChunks.map(() => ({ args: ['hotspot', 'voucher', 'list'] })) },
    'write answer': { name: 'hidden write answer', access: granted(), steps: hiddenChunks.flatMap((_, i) => [create(`answer-${i}`), confirmed(`answer-${i}`, `answer-${i}`)]) },
    'write error': { name: 'hidden write error', access: granted(), steps: hiddenChunks.flatMap((_, i) => [create(`refused-${i}`), confirmed(`refused-${i}`, `refused-${i}`)]) },
  }
  hiddenVouchers.next = 0
  const observed = await harness.observe(Object.values(surfaces))
  hiddenVouchers.next = -1
  const bySurface = Object.fromEntries(Object.entries(surfaces).map(([surface, c]) => [surface, surface.startsWith('write') ? observed[c.name]!.filter((_, i) => i % 2) : observed[c.name]!]))
  // The receipt of an executed write prints no returned field, so its outcome is the control value there.
  expect(missingControls(bySurface, (surface, i) => surface === 'write answer' ? 'outcome: accepted' : control(i))).toEqual([])
  const counts = hiddenFieldCounts(bySurface, hiddenChunks), runs = hiddenFieldRuns(bySurface), earlier = earlierRecording('unifi-axi')
  if (!earlier) { recordHiddenFields('unifi-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('unifi-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 300_000)

test('re-pinned unifi-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('unifi-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'unifi-axi')
  expect(unifiProfile.fields()).toEqual(before.fields())
  for (const v of [credential, { ...credential, writes: {} }, { ...credential, writes: { allowWrites: true } }, { ...credential, writes: { operations: operations } },
    { ...credential, writes: { allowWrites: true, operations } }, { ...credential, showSecrets: true }, { ...credential, showSecrets: false },
    { ...credential, internalApi: { enabled: false } }, { ...credential, internalApi: { enabled: true, allowWrites: true, operations: ['INT-001'] } }, { ...credential, allowSecretExport: true }])
    expect(unifiProfile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})
