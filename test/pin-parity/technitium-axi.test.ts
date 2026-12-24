import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createTechnitiumAdapter, technitiumProfile } from '../../src/server/adapters/technitium.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, newlyShown, recordHiddenFields } from './hidden-fields.js'

const hiddenChunks = hiddenFieldChunks('C', 600)
const ok = (response: unknown) => JSON.stringify({ status: 'ok', response })
const settingsBody = { version: '13.6', dnsServerDomain: 'dns.example.test', proxy: { type: 'Http', address: '192.0.2.1', port: 8080, username: 'synthetic', password: 'CANARY-vendor-proxy' },
  tsigKeys: [{ keyName: 'synthetic-key', sharedSecret: 'CANARY-vendor-tsig', algorithmName: 'hmac-sha256' }] }
// While set, each settings read answers the next generated chunk.
const hiddenSettings = { next: -1 }
const vendor: Vendor = ({ path, body }, res) => {
  const p = new URL(path, 'https://vendor.invalid').pathname, form = new URLSearchParams(body)
  const hidden = /^hidden-(\d+)\.test$/.exec(form.get('domain') ?? form.get('zone') ?? ''), chunk = hidden && hiddenChunks[Number(hidden[1])]
  if (chunk && p === '/api/allowed/add') { res.end(JSON.stringify({ status: 'error', errorMessage: JSON.stringify(chunk.body), ...chunk.body })); return }
  if (chunk) { res.end(ok({ ...chunk.body, zone: { name: form.get('zone') ?? form.get('domain'), type: 'Primary' }, records: [{ name: 'synthetic', type: 'TXT', ttl: 60, rData: chunk.body }] })); return }
  if (p === '/api/user/profile/get') { res.end(ok({ displayName: 'Synthetic', username: 'synthetic', sessions: [{ username: 'synthetic', tokenName: 'synthetic', isCurrentSession: true }] })); return }
  if (p === '/api/zones/list') { res.end(ok({ pageNumber: 1, totalPages: 1, totalZones: 1, zones: [{ name: 'synthetic.test', type: 'Primary', internal: false, disabled: false }] })); return }
  if (p === '/api/settings/get') { res.end(ok(hiddenSettings.next < 0 ? settingsBody : { ...settingsBody, ...hiddenChunks[hiddenSettings.next++]!.body })); return }
  if (p === '/api/zones/records/get') { res.end(ok({ zone: { name: 'synthetic.test', type: 'Primary' }, records: [{ name: 'synthetic.test', type: 'TXT', ttl: 60, rData: { text: 'synthetic' } }] })); return }
  if (p === '/api/allowed/add' && form.get('domain') === 'unavailable.test') { res.statusCode = 503; res.end('Synthetic outage'); return }
  if (p === '/api/allowed/add') { res.end(ok({})); return }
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

/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse of a request to Technitium, except the removed flags. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  'reads with writes off': recorded => recorded.map((o, i) => i !== 2 || o.outcome !== 'ran' ? o : { ...o,
    stdout: secretsNamed.reduce((t, [from, to]) => text(from, to, t), o.stdout), results: o.results!.map(r => secretsNamedResult.reduce((t, [from, to]) => text(from, to, t), r)) }),
  // 0.2 dropped --max-pages, --fields and --full where they had no effect, so Artium refuses them as unknown flags before anything is sent.
  'flags 0.2 removed from reads': recorded => recorded.map(() => ({ outcome: 'refused', code: 'INVALID_INPUT', requests: [] })),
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

test('re-pinned technitium-axi prints no returned value the earlier version hid', async () => {
  const hiddenZone = (i: number) => `hidden-${i}.test`
  const surfaces: Record<string, ParityCase> = {
    'named read': { name: 'hidden named read', access: { settings: {} }, steps: hiddenChunks.map((_, i) => recordGet(hiddenZone(i))) },
    'settings read': { name: 'hidden settings read', access: { settings: {} }, steps: hiddenChunks.map(() => ({ args: ['settings', 'get'] })) },
    'write error': { name: 'hidden write error', access: granted([operation]), steps: hiddenChunks.flatMap((_, i) => [add(hiddenZone(i)), confirmed(hiddenZone(i))]) },
  }
  hiddenSettings.next = 0
  const observed = await harness.observe(Object.values(surfaces))
  hiddenSettings.next = -1
  const bySurface = Object.fromEntries(Object.entries(surfaces).map(([surface, c]) => [surface, surface === 'write error' ? observed[c.name]!.filter((_, i) => i % 2) : observed[c.name]!]))
  const counts = hiddenFieldCounts(bySurface, hiddenChunks), runs = hiddenFieldRuns(bySurface), earlier = earlierRecording('technitium-axi')
  if (!earlier) { recordHiddenFields('technitium-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('technitium-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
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
