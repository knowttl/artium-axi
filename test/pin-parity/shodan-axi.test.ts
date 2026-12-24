import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import shInv from '../../tools/inventories/shodan-axi.json' with { type: 'json' }
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createShodanAdapter, shodanProfile } from '../../src/server/adapters/shodan.js'
import { toolPaths } from '../../src/server/config.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { earlierRecording, parityHarness, record, type Observation, type ParityCase, type Vendor } from './harness.js'
import { apiKey, failures, hidesEncodedKey, readAnswer, wholeKeyText } from './shodan-vendor.js'

// While `failure` is set every request of its harness fails with it. `says` replaces the text of the answers.
type World = { says?: string, failure?: { status: number, body: string, headers?: Record<string, string> } }
const vendor = (world: World): Vendor => ({ path }, res) => {
  const url = new URL(path, 'https://vendor.invalid')
  if (world.failure) { res.writeHead(world.failure.status, world.failure.headers); res.end(world.failure.body); return }
  const answer = readAnswer(url, undefined, world.says)
  res.statusCode = answer?.status ?? (answer ? 200 : 404); res.end(answer?.body ?? '{}')
}

const search = (budget: string, ...more: string[]) => ['search', 'port:443', '--allow-operation', 'OP-003', '--query-credit-budget', budget, ...more]
const domain = (budget: string, ...more: string[]) => ['domain', 'example.test', '--allow-operation', 'OP-040', '--query-credit-budget', budget, ...more]
const reads: string[][] = [[], ['info'], ['account', 'profile'], ['host', '192.0.2.7'], ['host', '192.0.2.7', '--history', '--minify', 'false'], ['count', 'port:443'], ['stats', 'port:443', '--facets', 'port'],
  ['search', 'facets'], ['search', 'filters'], ['search', 'tokens', 'port:443'], ['ports'], ['scan', 'protocols'], ['scan', 'list'], ['scan', 'status', 'scan-a'], ['dns', 'resolve', 'example.test'], ['dns', 'reverse', '192.0.2.7'],
  ['tools', 'headers'], ['myip'], ['myip', '--ipv6'], ['internetdb', 'host', '192.0.2.7'], ['query', 'list'], ['query', 'search', 'ssh'], ['query', 'tags'], ['trends', 'filters'], ['trends', 'facets'], ['alert', 'info', 'alert-a'],
  ['alert', 'list'], ['alert', 'triggers'], ['alert', 'stats'], ['notifier', 'list'], ['notifier', 'providers'], ['notifier', 'get', 'notifier-a'], ['org', 'info'], ['data', 'list'], ['data', 'list', '--dataset', 'raw-daily']]
const steps = (...args: string[][]) => args.map(a => ({ args: a }))
const allPolicies = {
  queries: { maxQueryCredits: 2 }, writes: { maxQueryCredits: 5, maxRequests: 50 }, scans: { maxScanCredits: 5, maxRequests: 5 },
  exports: { maxQueryCredits: 5, maxRequests: 5, maxRecords: 100, maxBytes: 100000, retentionSeconds: 60 },
  sessions: { perUser: 1, perCredential: 1, total: 1, sessionEvents: 10, totalEvents: 10, sessionBytes: 4096, totalBytes: 4096, retentionSeconds: 60, leaseSeconds: 30 },
  allowedOperations: { streams: ['OP-046'], scans: ['OP-009'], writes: ['OP-013'], exports: ['CLI-005'] },
}
// A credential saved before the role model may still hold the grants per person that the settings had then.
const userGrants = (operations: string[]) => ({ grants: { 'synthetic-development-user': operations } })
const savedPolicies = { ...allPolicies, writes: { ...userGrants(['OP-013', 'OP-015']), ...allPolicies.writes }, scans: { ...userGrants(['OP-009']), ...allPolicies.scans }, exports: { ...userGrants(['CLI-005']), ...allPolicies.exports }, sessions: { ...userGrants(['OP-046']), ...allPolicies.sessions } }
const mixed = steps(['info'], ['notifier', 'list'], search('1', '--limit', '1'), ['alert', 'create', 'synthetic', '192.0.2.0/24'], ['scan', 'submit', '192.0.2.7'])
const secret = (value: string) => ({ apiKey: value })
const cases: ParityCase[] = [
  { name: 'reads as JSON', access: { settings: {} }, steps: reads.map(args => ({ args: [...args, '--json'] })) },
  { name: 'reads as TOON', access: { settings: {} }, steps: steps(...reads) },
  { name: 'credit reads without a ceiling', access: { settings: {} }, steps: steps(['search', 'port:443'], search('0'), search('1', '--limit', '2'), search('1', '--limit', '2', '--full'), search('1001'), search('1', '--page', '2'), search('3', '--limit', '201', '--max-pages', '5', '--max-requests', '5'),
    search('2', '--limit', '201', '--max-pages', '5', '--max-requests', '5'), ['search', 'port:443', '--allow-operation', 'OP-040', '--query-credit-budget', '1'], ['search', 'port:443', '--query-credit-budget', '1'], ['search', 'port:443', '--allow-operation', 'OP-003'],
    ['domain', 'example.test'], domain('0'), domain('1'), domain('1', '--details'), domain('2', '--limit', '3', '--max-pages', '9', '--max-requests', '9'), ['domain', 'example.test', '--allow-operation', 'OP-003', '--query-credit-budget', '1']) },
  { name: 'credit reads under a ceiling', access: { settings: { queries: { maxQueryCredits: 2 } } }, steps: steps(search('2', '--limit', '2'), search('3', '--limit', '2'), ['search', 'port:443', '--allow-operation', 'OP-003', '--query-credit-budget=3'], ['search', 'port:443', '--allow-operation', 'OP-003', '--query-credit-budget=2', '--limit', '2'], domain('2'), domain('3'), ['info']) },
  { name: 'credit reads with the ceiling only in the stored credential', access: { settings: {}, credential: { queries: { maxQueryCredits: 1 } } }, steps: steps(search('2', '--limit', '2'), domain('2')) },
  { name: 'stored credential without settings', access: { settings: {} }, steps: mixed },
  { name: 'stored credential with every policy', access: { settings: allPolicies, credential: savedPolicies }, steps: mixed },
  { name: 'stored credential with some policies', access: { settings: {}, credential: { writes: savedPolicies.writes, allowedOperations: { writes: ['OP-013'] } } }, steps: mixed },
  { name: 'policies with empty lists', access: { settings: { writes: allPolicies.writes, allowedOperations: { writes: [] } }, credential: { allowedOperations: {} } }, steps: mixed },
  { name: 'policies removed from the settings', access: { settings: {}, credential: savedPolicies }, steps: mixed },
  { name: 'read-only credential', access: { settings: allPolicies, readOnlyCredential: true }, steps: mixed },
  { name: 'role without writes', access: { settings: allPolicies, roleWrites: false }, steps: mixed },
  { name: 'raw calls off', access: { settings: {} }, steps: steps(['api', 'get', '/api-info'], ['raw', '/api-info']) },
  { name: 'raw calls on', access: { settings: {}, rawApi: 'read-writes' }, steps: steps(['api', 'get', '/api-info'], ['raw', '/api-info'], ['info']) },
  { name: 'commands and flags outside the inventory', access: { settings: allPolicies }, steps: steps(['doctor'], ['auth', 'status'], ['profile', 'list'], ['config', 'path'], ['setup'], ['init'], ['honeyscore', '192.0.2.7'], ['services'], ['trends', 'port:443'], ['exploits', 'search', 'ssh'], ['geonet', 'ping', '192.0.2.7'],
    ['stream'], ['threatnet', 'events'], ['download', 'port:443'], ['alert', 'download'], ['data', 'download', 'raw-daily', 'synthetic.json'], ['alert', 'clear'], ['notifier', 'create'], ['scan', 'internet', '443', 'https'], ['info', '--profile', 'other'], ['info', '--config', '/tmp/x'], ['info', '--api-key', 'x'], ['notifier', 'list', '--show-secrets'],
    ['host', '../api-info'], ['host', '192.0.2.7?x=1'], ['alert', 'info', 'a%2f..'], ['alert', 'info', '..'], ['notifier', 'get', 'a/../b'], ['data', 'list', '--dataset', '../x'], search('1', '--page', '99999999'), ['version'], ['--version']) },
  ...[['a short key', 'k7'], ['spaces inside', 'CANARY key with spaces'], ['a trailing line break', 'CANARY-key-with-break\n'], ['quotes and a backslash', 'CANARY"key\\quoted'], ['non-ASCII text', 'CANARY-schl\u00fcssel'], ['URL characters', 'CANARY&key=a+b/c%2F#x']]
    .map(([name, value]): ParityCase => ({ name: `stored key with ${name}`, access: { settings: {}, credential: secret(value!) }, steps: steps(['info'], ['tools', 'headers'], ['internetdb', 'host', '192.0.2.7']) })),
  ...Object.entries({ 'an empty key': secret(''), 'a blank key': secret('  '), 'a key reference': { apiKey: { env: 'PATH' } }, 'showSecrets true': { showSecrets: true }, 'showSecrets false': { showSecrets: false }, 'an unknown field': { extra: 1 }, 'a stream address': { streamOrigin: 'https://stream.shodan.io' },
    'another address': { origin: 'https://other.example.test' }, 'no authentication': { auth: 'none' }, 'a wrong policy': { queries: { maxQueryCredits: 0 } }, 'an unknown grant': { allowedOperations: { writes: ['OP-999'] } } })
    .map(([name, credential]): ParityCase => ({ name: `stored credential with ${name}`, access: { settings: {}, credential }, steps: steps(['info'], ['notifier', 'list']) })),
  { name: 'agent-visible help', access: { settings: {} }, steps: steps(['--help'], ...shInv.commands.filter(c => c.command).map(c => [...c.command.split(' '), '--help'])) },
]
const failing = [['info'], ['notifier', 'list'], ['alert', 'stats'], search('1'), domain('1')]
const failureCases = [302, 400, 401, 403, 404, 429, 500, 503].flatMap(status => Object.keys(failures).filter(shape => shape === 'json' || [401, 503].includes(status))
  .map(shape => ({ status, shape, case: { name: `vendor ${status} as ${shape}`, access: { settings: {} }, steps: steps(...failing) } satisfies ParityCase })))

// This key has different base64 and base64url forms.
const wholeKey = 'CANARY-key~~~???>>>42'
const wholeKeyCases = (['base64', 'base64url'] as const).flatMap(encoding => {
  const says = wholeKeyText(wholeKey, encoding), access = { settings: {}, credential: secret(wholeKey) }
  return [{ says, case: { name: `whole key in ${encoding}`, access, steps: steps(['ports'], ['tools', 'headers'], ['alert', 'triggers']) } satisfies ParityCase },
    { failure: { status: 401, body: JSON.stringify({ error: says }) }, case: { name: `whole key in ${encoding} in an error`, access, steps: steps(['tools', 'headers']) } satisfies ParityCase }]
})

const printed = (recorded: Observation[], change: (stdout: string) => string) => recorded.map(o => o.outcome === 'ran' ? { ...o, stdout: change(o.stdout) } : o)
// The second search row holds the key across the 500 characters a banner shows. Its first ten characters used to be printed. Now the key is hidden before the text is cut, and the reported length counts the text after hiding.
const cutKey = (recorded: Observation[]) => printed(recorded, text => text.replace(/data: (x{490})CANARY-sho\.\.\./g, 'data: "$1[REDACTED]..."').replaceAll(',data,556', ',data,536'))
// Artium used to stop a call whose output held the whole key in base64. The tool now hides the key first, so the same call prints its answer. The error and the refusal both end a failed call.
const nowPrinted = (exitCode: number, ...stdout: string[]) => (recorded: Observation[]): Observation[] => {
  const { handed } = earlierRecording('shodan-axi')!.recording.cases['whole key in base64']![0] as Extract<Observation, { outcome: 'ran' }>, texts = [...stdout]
  return recorded.map(o => o.outcome === 'refused' && o.code === 'SECRET_IN_OUTPUT' ? { outcome: 'ran', exitCode, stdout: texts.shift()!, stderr: '', requests: o.requests, handed } : o)
}
const hiddenAnswers = nowPrinted(0, '"User-Agent": "shown text [REDACTED] after"\n', 'items[1]{name,rule,description}:\n  any,*,"shown text [REDACTED] after"\ncount: 1\n')
const hiddenError = nowPrinted(1, 'error: UPSTREAM_ERROR\nmessage: "Request to api.shodan.io failed with HTTP 401: shown text [REDACTED] after"\nhelp: Check access and retry later\n')
/** Each place where the re-pinned output may differ from the recorded output. None changes a request to Shodan or what Artium hands the tool, and only the whole key in base64 changes a refusal. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  'credit reads without a ceiling': cutKey, 'credit reads under a ceiling': cutKey, 'credit reads with the ceiling only in the stored credential': cutKey,
  'whole key in base64': hiddenAnswers, 'whole key in base64url': hiddenAnswers, 'whole key in base64 in an error': hiddenError, 'whole key in base64url in an error': hiddenError,
  // The tool's own version.
  'commands and flags outside the inventory': recorded => printed(recorded, text => text.replace(/^0\.1\.2\n$/, `${shInv.version}\n`)),
}

const credential = { auth: 'api-key', origin: 'https://api.shodan.io', apiKey }
const installed = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi'), previous = toolPaths['shodan-axi']
// Several harnesses run side by side to keep this test short.
let harnesses: (Awaited<ReturnType<typeof parityHarness>> & { world: World })[] = []
beforeAll(async () => {
  Object.assign(toolPaths, { 'shodan-axi': join(installed, 'bin/shodan-axi.js') })
  harnesses = await Promise.all(Array.from({ length: 3 }, async () => {
    const world: World = {}
    return { world, ...await parityHarness({ tool: 'shodan-axi', adapter: source => createShodanAdapter(source), bin: 'bin/shodan-axi.js', transport: 'test/fake-service/shodan-transport.mjs', credential, vendor: vendor(world) }) }
  }))
}, 60_000)
afterAll(async () => { await Promise.all(harnesses.map(h => h.close())); Object.assign(toolPaths, { 'shodan-axi': previous }) })

test('re-pinned shodan-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const sentHeaders = (status: number): Record<string, string> => status === 302 ? { location: `https://api.shodan.io/x?key=${encodeURIComponent(apiKey)}&sig=VENDORSIG` } : status === 429 ? { 'retry-after': '7' } : {}
  const waiting: (World & { case: ParityCase })[] = [...cases.map(c => ({ case: c })), ...wholeKeyCases,
    ...failureCases.map(({ status, shape, case: c }) => ({ case: c, failure: { status, body: failures[shape]!, headers: sentHeaders(status) } }))], names = waiting.map(w => w.case.name)
  const seen: Record<string, Observation[]> = {}
  await Promise.all(harnesses.map(async harness => { for (let next = waiting.shift(); next; next = waiting.shift()) { Object.assign(harness.world, { failure: next.failure, says: next.says }); Object.assign(seen, await harness.observe([next.case])) } }))
  const keys: Record<string, string> = Object.fromEntries(cases.filter(c => typeof c.access.credential?.apiKey === 'string').map(c => [c.name, c.access.credential!.apiKey as string]))
  const observed = Object.fromEntries(names.map(name => [name, seen[name]!]))
  const earlier = earlierRecording('shodan-axi')
  if (record('shodan-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(Object.keys(observed).map(name => [name, (expectedDifferences[name] ?? (r => r))(hidesEncodedKey(earlier.recording.cases[name]!, keys[name] ?? apiKey))])))
}, 600_000)

test('re-pinned shodan-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('shodan-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'shodan-axi')
  expect(shodanProfile.fields()).toEqual(before.fields())
  for (const c of cases) {
    const value = { ...credential, ...c.access.credential }
    expect(shodanProfile.credentialSchema.safeParse(value).success, c.name).toBe(before.credentialSchema.safeParse(value).success)
  }
})

test('re-pinned shodan-axi serves agents the skill text of the recorded earlier version', () => {
  const served = loadToolSkill('shodan-axi', join(installed, 'skills/shodan-axi/SKILL.md')), recorded = join(process.cwd(), 'test/pin-parity/shodan-axi.skill.md')
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
