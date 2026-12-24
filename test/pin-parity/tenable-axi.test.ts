import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createTenableAdapter, tenableProfile } from '../../src/server/adapters/tenable.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, newlyShown, recordHiddenFields } from './hidden-fields.js'

const value = '11111111-1111-4111-8111-111111111111', unavailable = '11111111-1111-4111-8111-000000000503'
const exportId = '22222222-2222-4222-8222-222222222222'

const hiddenChunks = hiddenFieldChunks('T', 600, { uuid: '', category_name: 'Synthetic', value: 'synthetic', type: 'static' })
const hiddenId = (i: number) => `11111111-1111-4111-8111-${String(i).padStart(12, '0')}`
const vendor: Vendor = ({ method, path }, res) => {
  const p = new URL(path, 'https://vendor.invalid').pathname
  const hidden = /^\/(?:tags\/values\/11111111-1111-4111-8111-|api\/v1\/hidden\/)(\d+)$/.exec(p), chunk = hidden && hiddenChunks[Number(hidden[1])]
  if (chunk && p.startsWith('/tags/') && method === 'DELETE') { res.statusCode = 403; res.end(JSON.stringify(chunk.body)); return }
  if (chunk) { res.end(JSON.stringify({ ...chunk.body, ...p.startsWith('/tags/') ? { uuid: p.split('/').at(-1) } : {} })); return }
  if (p.startsWith('/tags/values/') && method === 'GET') {
    res.end(JSON.stringify({ uuid: p.split('/').at(-1), category_name: 'Synthetic', value: 'synthetic', type: 'static' })); return
  }
  if (p === `/tags/values/${unavailable}` && method === 'DELETE') { res.statusCode = 503; res.end(JSON.stringify({ message: 'Synthetic outage' })); return }
  if (p.startsWith('/tags/values/') && method === 'DELETE') { res.end('{}'); return }
  if (/^\/api\/v1\/(t1\/inventory\/export\/(assets|findings)|export\/(attack-path|attack-technique|mitre-heatmap))$/.test(p) && method === 'POST') { res.end(JSON.stringify({ export_id: exportId })); return }
  if (p === '/api/v1/t1/exposure-view/cards') { res.end(JSON.stringify({ data: [{ id: value, name: 'Synthetic exposure', ces_score: { score: 42 } }], pagination: { total: 1 } })); return }
  if (p === '/api/v1/t1/tags/properties') { res.end(JSON.stringify({ data: [{ key: 'synthetic', secret: 'CANARY-vendor-secret' }] })); return }
  if (p === '/api/v1/example' && method === 'DELETE') { res.end('{}'); return }
  res.statusCode = 404; res.end(JSON.stringify({ message: 'Unknown synthetic route' }))
}

const granted = (operations: string[]) => ({ settings: { writes: { allowWrites: true, operations } } })
const remove = (id: string) => ['tag', 'value', 'delete', '--id', id]
const confirmed = (args: string[]) => (stdout: string[]) => [...args, '--execute', '--confirm', previewField(stdout, 'confirm')]
// The five export starts. The tool labels them reads from 0.2 on, but in Artium they stay writes that need the selected operation.
const exportStarts = [['asset', 'inventory-export-assets', { filters: [] }], ['finding', 'inventory-export-findings', { filters: [] }],
  ['attack-path', 'apa-export-attack-path', { file_format: 'JSON' }], ['attack-technique', 'apa-export-attack-technique', { file_format: 'JSON' }],
  ['mitre-heatmap', 'apa-export-mitre-heatmap', { file_format: 'JSON' }]] as const
const exportStart = (kind: string) => ['export', kind, 'start', '--body-file', 'scope.json']
const scopeFile = (body: object) => ({ 'scope.json': JSON.stringify(body) })
const [assetKind, assetOperation, assetBody] = exportStarts[0], files = scopeFile(assetBody)
const tagFile = { 'tag.json': JSON.stringify({ category_name: 'Synthetic', value: 'synthetic' }) }
const rawDelete = ['raw', 'write', '--method', 'DELETE', '--path', '/api/v1/example']

// Raw paths with dots, extensions, trailing slashes and encoded forms, on ordinary and administration routes, for both raw commands.
const rawRoots = ['/api/v1/t1/tags/properties', '/api/v1/example', '/users', '/session/keys', '/keys', '/role', '/scanners', '/a.b-keys', '/sensors/1/linking.foo-key', '/assets']
const rawForms = ['', '/', '.json', '.v1', '.', '.foo-key', '/1', '%2E', ',x', '-keys', '.json/']
const rawPaths = [...new Set(rawRoots.flatMap(root => rawForms.map(form => root + form)))]
// Paths 0.1.9 sent and 0.2.2 refuses before sending: the part before the first dot of a segment is an administration word.
const newlyRefused = ['/users', '/session/keys', '/keys', '/role'].flatMap(root => ['.json', '.v1', '.', '.json/'].map(form => root + form))
const generatedRaw = ['raw get on generated paths', 'raw write on generated paths']
// Which causes the message for a path refused before sending names differs between versions. It is still refused and nothing is sent.
const pathWording = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: o.stdout.replace(' or access-control routes', '') }

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: [{ args: ['card', 'list', '--limit', '1'] }, { args: ['auth', 'status'] }] },
  { name: 'listed write previews and executes', access: granted(['tags-delete-tag-value']), steps: [{ args: remove(value) }, { args: confirmed(remove(value)) }] },
  { name: 'unlisted write is refused', access: granted(['tags-delete-tag-value']), steps: [{ args: ['tag', 'value', 'create', '--body-file', 'tag.json'], files: tagFile },
    { args: ['tag', 'value', 'create', '--body-file', 'tag.json', '--execute', '--confirm', 'synthetic'], files: tagFile }] },
  { name: 'write with writes off', access: { settings: { writes: { allowWrites: false, operations: ['tags-delete-tag-value'] } } }, steps: [{ args: remove(value) }, { args: [...remove(value), '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write with writes removed from the settings', access: { settings: {} }, steps: [{ args: remove(value) }] },
  { name: 'write on a read-only credential', access: { ...granted(['tags-delete-tag-value']), readOnlyCredential: true }, steps: [{ args: remove(value) }, { args: [...remove(value), '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write for a role without writes', access: { ...granted(['tags-delete-tag-value']), roleWrites: false }, steps: [{ args: remove(value) }, { args: confirmed(remove(value)) }] },
  { name: 'vendor 503 on a sent write', access: granted(['tags-delete-tag-value']), steps: [{ args: remove(unavailable) }, { args: confirmed(remove(unavailable)) }] },
  ...exportStarts.flatMap(([kind, operation, body]): ParityCase[] => [
    { name: `listed export ${kind} start previews and executes`, access: granted([operation]), steps: [{ args: exportStart(kind), files: scopeFile(body) }, { args: confirmed(exportStart(kind)), files: scopeFile(body) }] },
    { name: `export ${kind} start with only another operation listed`, access: granted(['tags-delete-tag-value']), steps: [{ args: exportStart(kind), files: scopeFile(body) },
      { args: [...exportStart(kind), '--execute', '--confirm', 'synthetic'], files: scopeFile(body) }] },
    { name: `export ${kind} start with writes removed from the settings`, access: { settings: {} }, steps: [{ args: exportStart(kind), files: scopeFile(body) },
      { args: [...exportStart(kind), '--execute', '--confirm', 'synthetic'], files: scopeFile(body) }] },
  ]),
  { name: 'export start with writes off', access: { settings: { writes: { allowWrites: false, operations: [assetOperation] } } }, steps: [{ args: exportStart(assetKind), files }, { args: [...exportStart(assetKind), '--execute', '--confirm', 'synthetic'], files }] },
  { name: 'export start on a read-only credential', access: { ...granted([assetOperation]), readOnlyCredential: true }, steps: [{ args: exportStart(assetKind), files }, { args: [...exportStart(assetKind), '--execute', '--confirm', 'synthetic'], files }] },
  { name: 'export downloads stay blocked', access: granted(['inventory-export-assets']), steps: [{ args: ['export', 'inventory', 'download', '--id', value] }] },
  { name: 'raw API off', access: granted(['tags-delete-tag-value']), steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: rawDelete }] },
  { name: 'raw API reads', access: { ...granted([]), rawApi: 'read' }, steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: rawDelete }] },
  { name: 'raw API read-writes', access: { ...granted([]), rawApi: 'read-writes' }, steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: rawDelete },
    { args: ['raw', 'get', '--path', '/users'] }, { args: ['raw', 'get', '--path', '/session/keys'] }] },
  { name: 'raw write on a read-only credential', access: { ...granted([]), rawApi: 'read-writes', readOnlyCredential: true }, steps: [{ args: rawDelete }] },
  { name: 'raw read on a read-only credential', access: { ...granted([]), rawApi: 'read', readOnlyCredential: true }, steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: rawDelete }] },
  { name: 'raw API read-writes for a role without the raw API flag', access: { ...granted([]), rawApi: 'read-writes', roleRawApi: false }, steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: rawDelete }] },
  { name: 'raw API read-writes without write routes', access: { ...granted([]), rawApi: 'read-writes', rawRoutes: { get: [], write: [] } }, steps: [{ args: rawDelete }] },
  { name: 'raw API read-writes with writes off', access: { settings: { writes: { allowWrites: false, operations: [] } }, rawApi: 'read-writes' }, steps: [{ args: rawDelete }] },
  { name: 'raw API read-writes with writes removed from the settings', access: { settings: {}, rawApi: 'read-writes' }, steps: [{ args: rawDelete }] },
  // Artium strips raw-write from the operations, which leaves no writes block for the tool. Business writes must stay off.
  { name: 'only raw-write listed', access: { ...granted(['raw-write']), rawApi: 'read-writes' }, steps: [{ args: rawDelete }, { args: remove(value) }, { args: [...remove(value), '--execute', '--confirm', 'synthetic'] },
    { args: exportStart(assetKind), files }, { args: [...exportStart(assetKind), '--execute', '--confirm', 'synthetic'], files }] },
  { name: 'raw-write and a business write listed', access: { ...granted(['raw-write', 'tags-delete-tag-value']), rawApi: 'read-writes' }, steps: [{ args: rawDelete }, { args: remove(value) }, { args: confirmed(remove(value)) }] },
  { name: 'raw get on generated paths', access: { ...granted([]), rawApi: 'read-writes' }, steps: rawPaths.map(path => ({ args: ['raw', 'get', '--path', path] })) },
  { name: 'raw write on generated paths', access: { ...granted([]), rawApi: 'read-writes' }, steps: rawPaths.map(path => ({ args: ['raw', 'write', '--method', 'DELETE', '--path', path] })) },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['export', 'asset', 'start', '--help'] }, { args: ['tag', 'value', 'delete', '--help'] }, { args: ['raw', 'write', '--help'] }] },
]

const stdout = (step: number, ...replacements: [string, string][]) => (recorded: Observation[]) => recorded.map((o, i) =>
  i !== step || o.outcome !== 'ran' ? o : { ...o, stdout: replacements.reduce((text, [from, to]) => { expect(text).toContain(from); return text.replace(from, to) }, o.stdout) })
// From 0.2 the tool treats an export start as a read and previews it without its write gate. No request is sent, and
// Artium still refuses the --execute step unless the operation is selected, so only the preview text differs.
const inventoryEffect = '"Create one tenant-side inventory export job with the selected filters, properties, format and compression; no server dry run or idempotency guarantee"'
const attackEffect = 'Create one tenant-side attack export job for the previewed filter and format scope; no server-side dry run or idempotency guarantee'
const preview = (operation: string) => {
  const inventory = operation.startsWith('inventory-'), kind = inventory ? `${operation.replace('inventory-export-', 'inventory-')}-export` : 'attack-export'
  return ['kind: dry-run', 'preview:', '  profile: artium', `  operation: ${operation}`, '  target:', `    kind: ${kind}`, '    payload: true', `  effect: ${inventory ? inventoryEffect : attackEffect}`,
    '  current: null', '  proposed:', '    body:', inventory ? '      filters: []' : '      file_format: JSON', ...inventory ? ['    query:'] : [],
    `  confirm: ${JSON.stringify(JSON.stringify(['artium', operation, { digest: '<hex>', kind }, 'credential:<hex>']))}`, '  noop: false', '  credential:', '    id: <uuid>', '    revision: 1', ''].join('\n')
}
const previewed = (step: number, operation: string) => (recorded: Observation[]) => recorded.map((o, i) => i !== step || o.outcome !== 'ran' ? o : { ...o, exitCode: 0, stdout: preview(operation) })

/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse of a request to Tenable. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  ...Object.fromEntries(exportStarts.flatMap(([kind, operation]) => [[`export ${kind} start with only another operation listed`, previewed(0, operation)],
    [`export ${kind} start with writes removed from the settings`, previewed(0, operation)]])),
  'export start with writes off': previewed(0, assetOperation),
  'export start on a read-only credential': previewed(0, assetOperation),
  'only raw-write listed': previewed(3, assetOperation),
  // A 5xx after the write was sent is now an unknown outcome instead of a failure. Exactly one request was sent and nothing retries it.
  'vendor 503 on a sent write': stdout(1, ['  code: REQUEST_FAILED\n  message: Synthetic outage\n  operation: tags-delete-tag-value\n  status: 503\n',
    '  code: OUTCOME_UNKNOWN\n  message: Mutation may have been applied; never replay this intent\n  operation: tags-delete-tag-value\n'],
    ['help[1]: Run artium-axi tenable-axi tag asset-filter list for dynamic rules; read the current tag and version before retrying', 'help[1]: Run artium-axi tenable-axi tag value show --id <id>; reconcile before retrying an unknown outcome']),
  // Command help gains the tool's own wording for export starts and raw writes.
  'agent-visible help': recorded => stdout(3, ['with the selected file profile keys', 'with the selected profile keys'])(stdout(1, ['description: Preview or create an inventory asset export job',
    'description: "Preview or start one inventory asset export. A read that needs Basic [16] or INVENTORY.EXPORT, no write setting"'])(recorded)),
}

// 0.2 allows writes when the writes block is absent, so Artium now passes writes off whenever neither the credential nor the settings have them.
const writesOff = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profile = (file as { profiles: { artium: Record<string, unknown> } }).profiles.artium
  return [name, { ...(file as object), profiles: { artium: { ...profile, writes: profile.writes ?? { allowWrites: false, operations: [] } } } }]
})) })) }

let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'tenable-axi', adapter: createTenableAdapter, bin: 'bin/tenable-axi.js', transport: 'test/fake-service/tenable-transport.mjs', vendor, configEnvironment: 'TENABLE_AXI_CONFIG',
    credential: { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' } })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned tenable-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await harness.observe(cases), earlier = earlierRecording('tenable-axi')
  if (record('tenable-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  const fixed = cases.filter(c => !generatedRaw.includes(c.name))
  expect(Object.fromEntries(fixed.map(c => [c.name, observed[c.name]]))).toEqual(Object.fromEntries(fixed.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(writesOff))])))
  // On generated raw paths every outcome stays, except the listed paths, which 0.1.9 sent and 0.2.2 refuses without a request.
  for (const name of generatedRaw) {
    const refused = rawPaths.filter((path, i) => !observed[name]![i]!.requests.length && earlier.recording.cases[name]![i]!.requests.length)
    expect(refused, name).toEqual(newlyRefused)
    rawPaths.forEach((path, i) => { if (!newlyRefused.includes(path)) expect(pathWording(observed[name]![i]!), `${name} ${path}`).toEqual(pathWording(writesOff(earlier.recording.cases[name]![i]!))) })
  }
}, 300_000)

test('re-pinned tenable-axi prints no returned value the earlier version hid', async () => {
  const deletion = (i: number) => ['tag', 'value', 'delete', '--id', hiddenId(i)]
  const surfaces: Record<string, ParityCase> = {
    'named read': { name: 'hidden named read', access: { settings: {} }, steps: hiddenChunks.map((_, i) => ({ args: ['tag', 'value', 'show', '--id', hiddenId(i)] })) },
    'write preview': { name: 'hidden write preview', access: granted(['tags-delete-tag-value']), steps: hiddenChunks.map((_, i) => ({ args: deletion(i) })) },
    'write error': { name: 'hidden write error', access: granted(['tags-delete-tag-value']), steps: hiddenChunks.flatMap((_, i) => [{ args: deletion(i) }, { args: confirmed(deletion(i)) }]) },
    'raw read': { name: 'hidden raw read', access: { ...granted([]), rawApi: 'read-writes' }, steps: hiddenChunks.map((_, i) => ({ args: ['raw', 'get', '--path', `/api/v1/hidden/${i}`] })) },
    'raw write answer': { name: 'hidden raw write answer', access: { ...granted([]), rawApi: 'read-writes' }, steps: hiddenChunks.map((_, i) => ({ args: ['raw', 'write', '--method', 'POST', '--path', `/api/v1/hidden/${i}`] })) },
  }
  const observed = await harness.observe(Object.values(surfaces))
  const bySurface = Object.fromEntries(Object.entries(surfaces).map(([surface, c]) => [surface, surface === 'write error' ? observed[c.name]!.filter((_, i) => i % 2) : observed[c.name]!]))
  const counts = hiddenFieldCounts(bySurface, hiddenChunks), runs = hiddenFieldRuns(bySurface), earlier = earlierRecording('tenable-axi')
  if (!earlier) { recordHiddenFields('tenable-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('tenable-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 300_000)

test('re-pinned tenable-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('tenable-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'tenable-axi')
  expect(tenableProfile.fields()).toEqual(before.fields())
  const base = { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }
  for (const v of [base, { ...base, writes: {} }, { ...base, writes: { allowWrites: true } }, { ...base, writes: { operations: ['tags-delete-tag-value'] } },
    { ...base, writes: { allowWrites: true, operations: ['tags-delete-tag-value'] } }, { ...base, showSecrets: true }, { ...base, showSecrets: false }])
    expect(tenableProfile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})
