import { createHash } from 'node:crypto'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { discoveryHelpCorrections } from '../../src/shared/discovery-help.js'
import { checkpointProfile, createCheckpointAdapter } from '../../src/server/adapters/checkpoint.js'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Vendor } from './harness.js'

const ids = (count: number) => Array.from({ length: count }, (_, i) => `synthetic-${i + 1}`).join(',')
const envelope = (responseData: unknown) => JSON.stringify({ responseEnvelope: { responseCode: 0 }, responseData })
const email = (entityId: string) => ({ entityInfo: { entityId, saasEntityType: 'office365_emails_email' },
  entityPayload: { subject: 'Synthetic email', isQuarantined: false, isRestored: false },
  entityAvailableActions: [{ entityActionName: 'quarantine' }, { entityActionName: 'restore' }] })
const event = (eventId: string) => ({ eventId, entityId: 'synthetic-email', type: 'phishing', state: 'open', severity: 'high', availableEventActions: [{ actionName: 'dismiss', actionParameter: {} }] })
const artifact = Buffer.from('Synthetic inert Check Point artifact\n')

// Each of these emails answers its first read with a 429.
const throttled = ['synthetic-throttled-1', 'synthetic-throttled-2', 'synthetic-throttled-3'], waiting = new Set(throttled)

const vendor: Vendor = ({ method, path, body }, res) => {
  const p = new URL(path, 'https://vendor.invalid').pathname
  if (p === '/auth/external') { if (body.includes('synthetic-refused-client')) { res.statusCode = 401; res.end('{}'); return } res.end(JSON.stringify({ token: 'CANARY-checkpoint-token' })); return }
  if (p.startsWith('/app/hec-api/v1.0/download/entity/')) {
    res.setHeader('x-av-sha256', createHash('sha256').update(artifact).digest('hex')); res.setHeader('content-type', 'application/octet-stream'); res.end(artifact); return
  }
  if (p.endsWith('/search/query')) { res.end(envelope([email('synthetic-email')])); return }
  if (p.includes('/search/entity/')) { if (waiting.delete(p.split('/').at(-1)!)) { res.statusCode = 429; res.setHeader('retry-after', '0'); res.end('{}'); return } res.end(envelope([email(decodeURIComponent(p.split('/').at(-1)!))])); return }
  if (p.endsWith('/event/query')) { res.end(envelope([event('synthetic-event')])); return }
  if (p.includes('/event/') && method === 'GET') { res.end(envelope([event(decodeURIComponent(p.split('/').at(-1)!))])); return }
  if (p.endsWith('/task/synthetic-task')) { res.end(envelope([{ id: 'synthetic-task', status: 'completed', actions: [{ action_status: 'completed' }], progress: 1, total: 1 }])); return }
  if (p.endsWith('/action/entity') || p.endsWith('/action/event')) {
    if (body.includes('synthetic-unavailable')) { res.statusCode = 503; res.end('{}'); return }
    const { entityIds, eventIds } = (JSON.parse(body) as { requestData: { entityIds?: string[], eventIds?: string[] } }).requestData
    res.end(envelope(eventIds?.map(eventId => ({ entityId: 'synthetic-email', taskId: 'synthetic-task', eventId })) ?? entityIds!.map(entityId => ({ entityId, taskId: 'synthetic-task' })))); return
  }
  if (p.includes('/exceptions/')) { res.end(envelope([])); return }
  res.statusCode = 404; res.end('{}')
}

const granted = (operations: string[]) => ({ writes: { allowWrites: true, operations } })
// The stored credential has no writes block, so each grant reaches the tool only because Artium passes it.
const listed = (operations: string[]) => ({ settings: granted(operations) })
const downloading = (operations: string[]) => ({ settings: granted(operations), credential: { scope: 'synthetic-scope' } })
const quarantine = (target: string) => ['email', 'quarantine', '--ids', target]
const confirmed = (args: string[]) => (stdout: string[]) => [...args, '--execute', '--confirm', previewField(stdout, 'confirm')]
const dismiss = ['event', 'action', '--ids', 'synthetic-event', '--name', 'dismiss']
const out = '/proc/self/cwd/artifact.eml'
// Every write command that takes several targets, at the limit of twenty and one over it. A preview that is refused gives no confirmation, so the refused execute supplies it.
const targetLimits = Object.entries({ 'email.quarantine': ['email', 'quarantine'], 'email.restore': ['email', 'restore'], 'event.action.dismiss': ['event', 'action', '--name', 'dismiss'],
  'exception.click-time.remove-items': ['exception', 'remove-items', 'click-time'] }).flatMap(([operation, command]) => [20, 21].map((count): ParityCase => {
  const args = [...command, '--ids', ids(count)]
  return { name: `${operation} with ${count} targets`, access: listed([operation]), steps: [{ args }, { args: [...args, '--execute', '--confirm', `${operation} ${ids(count)}`] }] }
}))

const removeItem = ['exception', 'remove-items', 'click-time', '--ids', 'synthetic-item']
const throttledBatch = [...throttled, ids(17)].join(',')

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: [{ args: ['email', 'search', '--limit', '1'] }, { args: ['email', 'show', 'synthetic-email'] },
    { args: ['event', 'list', '--limit', '1'] }, { args: ['task', 'show', 'synthetic-task'] }, { args: ['exception', 'list', 'phishing-allow'] }, { args: ['auth', 'status'] }] },
  { name: 'listed write previews and executes', access: listed(['email.quarantine']), steps: [{ args: quarantine('synthetic-email') }, { args: confirmed(quarantine('synthetic-email')) }] },
  { name: 'listed event action previews and executes', access: listed(['event.action.dismiss']), steps: [{ args: dismiss }, { args: confirmed(dismiss) }] },
  { name: 'unlisted write is refused', access: listed(['email.quarantine']), steps: [{ args: ['email', 'restore', '--ids', 'synthetic-email', '--execute', '--confirm', 'email.restore synthetic-email'] }] },
  { name: 'write listed in the settings but not in the credential', access: { settings: granted(['email.quarantine', 'email.restore']), credential: granted(['email.quarantine']) },
    steps: [{ args: ['email', 'restore', '--ids', 'synthetic-email'] }] },
  { name: 'write with a credential that has no writes block', access: { settings: granted(['email.quarantine']) }, steps: [{ args: quarantine('synthetic-email') }, { args: [...quarantine('synthetic-email'), '--execute', '--confirm', 'email.quarantine synthetic-email'] }] },
  { name: 'write with writes off in the credential', access: { settings: granted(['email.quarantine']), credential: { writes: { allowWrites: false, operations: ['email.quarantine'] } } }, steps: [{ args: quarantine('synthetic-email') }] },
  { name: 'write with writes off in the settings', access: { settings: { writes: { allowWrites: false, operations: ['email.quarantine'] } }, credential: granted(['email.quarantine']) },
    steps: [{ args: quarantine('synthetic-email') }, { args: [...quarantine('synthetic-email'), '--execute', '--confirm', 'email.quarantine synthetic-email'] }] },
  { name: 'write with writes removed from the settings', access: { settings: {}, credential: granted(['email.quarantine']) }, steps: [{ args: quarantine('synthetic-email') }] },
  { name: 'write with writes removed from the settings and none in the credential', access: { settings: {} }, steps: [{ args: quarantine('synthetic-email') }] },
  { name: 'write on a read-only credential is refused', access: { ...listed(['email.quarantine']), readOnlyCredential: true }, steps: [{ args: quarantine('synthetic-email') }] },
  { name: 'write for a role without writes', access: { ...listed(['email.quarantine']), roleWrites: false }, steps: [{ args: quarantine('synthetic-email') }, { args: confirmed(quarantine('synthetic-email')) }] },
  { name: 'vendor 503 on a sent write', access: listed(['email.quarantine']), steps: [{ args: quarantine('synthetic-unavailable') }, { args: confirmed(quarantine('synthetic-unavailable')) }] },
  { name: 'tool-run download is refused', access: downloading(['email.download']), steps: [{ args: ['email', 'download', 'synthetic-email', '--out', out] }] },
  { name: 'managed download with the operation selected', access: downloading(['email.download']), steps: [{ args: ['email', 'download', 'synthetic-email', '--out', out], artifact: { operation: 'email.download', selector: 'synthetic-email' } }] },
  { name: 'managed download without the operation selected', access: downloading(['email.quarantine']), steps: [{ args: ['email', 'download', 'synthetic-email', '--out', out], artifact: { operation: 'email.download', selector: 'synthetic-email' } }] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['email', 'quarantine', '--help'] }, { args: ['event', 'action', '--help'] }, { args: ['exception', 'remove-items', '--help'] }] },
  ...targetLimits,
  { name: 'sign-in refused on an executed write', access: { ...listed(['exception.click-time.remove-items']), credential: { clientId: 'synthetic-refused-client' } },
    steps: [{ args: [...removeItem, '--execute', '--confirm', 'exception.click-time.remove-items synthetic-item'] }] },
  { name: 'twenty targets with three throttled reads', access: listed(['email.quarantine']), steps: [{ args: [...quarantine(throttledBatch), '--execute', '--confirm', `email.quarantine ${throttledBatch}`] }] },
]

const stdout = (step: number, ...replacements: [string, string][]) => (recorded: Observation[]) => recorded.map((o, i) =>
  i !== step || o.outcome !== 'ran' ? o : { ...o, stdout: replacements.reduce((text, [from, to]) => { expect(text).toContain(from); return text.replace(from, to) }, o.stdout) })

// The recording predates the hosted help that says when the write settings apply.
const hostedHelp = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: discoveryHelpCorrections['checkpoint-axi']!.reduce((text, [generated, hosted]) => text.replace(generated, hosted), o.stdout) }
const readOnlyPreview = () => earlierRecording('checkpoint-axi')!.recording.cases['write on a read-only credential is refused']!.map(writesOff).map(hostedHelp)[0]!
/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse, except the role model's Read only. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // Command help gains the published read or write label.
  'agent-visible help': recorded => [recorded[0]!, ...[1, 2, 3].map(step => stdout(step, ['\ndescription:', '\neffect: write\ndescription:'])(recorded)[step]!)],
  // The unknown outcome also names the vendor's HTTP status. The code, the help and the requests are unchanged. This is reported to the tool.
  'vendor 503 on a sent write': stdout(1, ['  message: Action outcome is unknown; never replay automatically\n', '  message: Action outcome is unknown; never replay automatically\n  vendorStatus: 503\n']),
  // The recording is from the old access model, where a role without writes still changed the email. In the role model a Read holder's profile is read-only,
  // so the preview answers as on a read-only credential and the change is refused with READ_ONLY_ACCESS before any request.
  'write for a role without writes': () => [readOnlyPreview(), { outcome: 'refused', code: 'READ_ONLY_ACCESS', requests: [] }],
  // This write reads nothing before it signs in. The earlier version called the outcome unknown, although the write was never sent.
  'sign-in refused on an executed write': stdout(0, ['  code: OUTCOME_UNKNOWN\n  message: Action outcome is unknown; never replay automatically\n', '  code: AUTH_FAILED\n  message: "Nothing was sent: Regional API authentication failed"\n  outcome: NOT_SENT\n'],
    ['Inspect the write journal and read back every target before deciding what to do next', 'Check the selected region and credentials; run checkpoint-axi doctor']),
  // The earlier version stopped at 44 requests, before the write. The pinned one allows 53 for twenty targets, so the retries leave room to send it once.
  'twenty targets with three throttled reads': recorded => recorded.map(o => o.outcome !== 'ran' ? o : { ...o, exitCode: 0,
    stdout: ['outcome: accepted', 'auditId: <uuid>', 'tasks[20]{entityId,taskId,outcome}:', ...throttledBatch.split(',').map(id => `  ${id},synthetic-task,accepted`),
      'help[1]: Run artium-axi checkpoint-axi task show <taskId> to inspect asynchronous execution; accepted does not mean completed', ''].join('\n'),
    requests: [...o.requests, { method: 'POST', path: '/app/hec-api/v1.0/action/entity', body: JSON.stringify({ requestData: { entityIds: throttledBatch.split(','), entityActionName: ['quarantine'], entityActionParam: [''] } }) }] }),
}

// 0.2 allows writes when the writes block is absent, so Artium now passes writes off whenever neither the credential nor the settings have them.
const writesOff = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profile = (file as { profiles: { artium: Record<string, unknown> } }).profiles.artium
  return [name, { ...(file as object), profiles: { artium: { ...profile, writes: profile.writes ?? { allowWrites: false, operations: [] } } } }]
})) })) }

let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'checkpoint-axi', adapter: createCheckpointAdapter, bin: 'bin/checkpoint-axi.js', transport: 'test/fake-service/checkpoint-transport.mjs', vendor,
    credential: { region: 'us', clientId: 'synthetic-client', clientSecret: 'CANARY-checkpoint-secret' } })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned checkpoint-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await harness.observe(cases), earlier = earlierRecording('checkpoint-axi')
  if (record('checkpoint-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(writesOff).map(hostedHelp))])))
}, 180_000)

test('re-pinned checkpoint-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('checkpoint-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'checkpoint-axi')
  expect(checkpointProfile.fields()).toEqual(before.fields())
  const base = { region: 'us', clientId: 'synthetic-client', clientSecret: 'CANARY-checkpoint-secret' }
  for (const value of [base, { ...base, writes: {} }, { ...base, writes: { allowWrites: true } }, { ...base, writes: { operations: ['email.quarantine'] } },
    { ...base, writes: { allowWrites: true, operations: ['email.quarantine'] } }, { ...base, downloads: {} }, { ...base, downloads: { allow: true } }, { ...base, showSecrets: true }])
    expect(checkpointProfile.credentialSchema.safeParse(value).success, JSON.stringify(value)).toBe(before.credentialSchema.safeParse(value).success)
})
