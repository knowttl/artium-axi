import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createTenableAdapter, tenableProfile } from '../../src/server/adapters/tenable.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Recording, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const value = '11111111-1111-4111-8111-111111111111', unavailable = '11111111-1111-4111-8111-000000000503'
const exportId = '22222222-2222-4222-8222-222222222222'

const hiddenChunks = hiddenFieldChunks('T', 600, { uuid: '', category_name: 'Synthetic', value: 'synthetic', type: 'static' })
const hiddenId = (i: number) => `11111111-1111-4111-8111-${String(i).padStart(12, '0')}`
const control = (i: number) => `shown-control-${i}`
// Tenable's reason for a refused write is one text of which the tool prints at most 1,000 characters, so each holds a few labelled values. The short values cover every key name, and the control at the end proves that nothing was cut.
const shortValues = hiddenChunks.flatMap(c => c.canaries).filter(c => c.type === 'short'), perError = 34
const errorChunks = Array.from({ length: Math.ceil(shortValues.length / perError) }, (_, i) => ({ body: {}, canaries: shortValues.slice(i * perError, (i + 1) * perError) }))
const errorText = (i: number) => [...errorChunks[i]!.canaries.map(c => `${c.key}=${c.value}`), control(i)].join(' ')
// Texts in which one secret pattern of the tool covers the key name another pattern needs. 0.1.9 hid the mark in at least one surface.
const mark = 'SYNTHETICMARK'
const texts = { 'fragment after a signature': `?sig=AAAA#password=${mark}`, 'account key before a password': `AccountKey=AAAA,password: ${mark}`, 'signature before a token': `?sig=AAAA/access_token: ${mark}`,
  'token before a password': `eyJa.b.password=${mark}`, 'empty signature before a fragment': `?sig=#${mark}`, 'dotted run': `eyJa.eyJb.--.${mark}`, 'bearer before a password': `Authorization: Bearer password: ${mark}`,
  'private key with a line break in its header': `?sig=-----BEGIN RSA\nPRIVATE KEY-----${mark}-----END RSA PRIVATE KEY-----`, 'text past the 1,000 character cut': `AccountKey=${'a'.repeat(989)} ${mark}` }
const textNames = Object.keys(texts), textOf = (i: number) => `${control(i)} ${Object.values(texts)[i]}`
// The tool's own keys as Tenable could repeat them. The first two forms are plain. The secret key's base64 and base64url differ, and its last character holds at most four bits of the key.
const accessKey = 'CANARY-tenable-access', secretKey = 'CANARY-tenable-secret-?~1'
const encodedKeys = [Buffer.from(accessKey).toString('base64'), Buffer.from(secretKey).toString('base64'), Buffer.from(secretKey).toString('base64url')], ownKeys = [accessKey, secretKey, ...encodedKeys]
const shown = (text: string) => `shown ${text} shown`
// Names and texts that hold a secret and that 0.1.9 did not hide.
const moreNames = { passwd: 'hidden-1', passphrase: 'hidden-2', api_key: 'hidden-3', scanner_key: 'hidden-4', linking_key: 'hidden-5', id_token: 'hidden-6', auth_token: 'hidden-7', bearer_token: 'hidden-8', tokens: ['hidden-9'],
  scanner: { linked: true, key: 'hidden-10' }, client: { client_id: 'hidden-11', client_secret: 'CANARY-vendor-secret' }, note: 'token=hidden-12 Authorization: Bearer hidden-13 X-ApiKeys: accessKey=hidden-14', plain: 'shown' }
// Row offsets of the tag search and ID numbers of tag values that select a kind of answer.
const errorIds = 1000, textIds = 2000, partialRows = 3000, emptyRow = 4000, ownRows = 5000, namesRow = 6000, bulkIds = 7000
const refusedId = (status: number) => hiddenId(status)
const reason = 'Synthetic vendor reason'
const vendor: Vendor = ({ method, path, body }, res) => {
  const url = new URL(path, 'https://vendor.invalid'), p = url.pathname, offset = Number(url.searchParams.get('offset') ?? 0)
  const send = (status: number, value: unknown) => { res.statusCode = status; res.end(JSON.stringify(value)) }
  const number = Number(/(\d+)$/.exec(p)?.[1])
  if (p === '/api/v1/t1/tags/search') {
    if (offset === namesRow) return send(200, { data: [{ id: 'tag-names', name: 'Synthetic', extra_properties: moreNames }], pagination: { total: 10_000, offset, limit: 1 } })
    if (offset >= ownRows) return send(200, { data: [{ id: 'tag-own', name: shown(encodedKeys[offset - ownRows]!) }], pagination: { total: 10_000, offset, limit: 1 } })
    if (offset === emptyRow) return send(200, { data: [{ id: 'tag-empty', name: 'Synthetic', extra_properties: { password: null, token: '', secret_key: 'CANARY-vendor-secret' } }], pagination: { total: 10_000, offset, limit: 1 } })
    const text = offset - textIds, partial = offset - partialRows
    if (partial >= 0 && partial % 2) return send(400, { message: textOf((partial - 1) / 2) })
    const row = partial >= 0 ? { name: 'Synthetic' } : text >= 0 ? { name: textOf(text) } : { name: control(offset), extra_properties: hiddenChunks[offset]!.body }
    return send(200, { data: [{ id: `tag-${offset}`, ...row }], pagination: { total: 10_000, offset, limit: Number(url.searchParams.get('limit')) } })
  }
  if (p === '/api/v1/t1/inventory/findings/search') return send(200, { data: [{ id: value, name: 'Synthetic finding', severity: 'High', state: 'ACTIVE', asset_id: 'asset-1', extra_properties: { finding_cves: ['CVE-2026-0001'], cves: ['CVE-2026-0002'] } }], pagination: { total: 1, offset: 0, limit: 1 } })
  if (p === '/api/v1/t1/inventory/software/search') return send(200, { data: [0, 1].map(i => ({ id: `software-${offset + i}`, name: 'Synthetic', application: 'Synthetic', publisher: 'Synthetic' })), pagination: { total: 1, offset, limit: 2 } })
  if (p.startsWith('/api/v1/own/')) return send(200, { note: shown(ownKeys[number]!) })
  if (p.startsWith('/api/v1/own-refused/')) return send(400, { message: shown(encodedKeys[number]!) })
  if (p.startsWith('/api/v1/texts/')) return send(400, { message: textOf(number) })
  if (p.startsWith('/api/v1/refused/')) return send(number, { message: reason })
  if (p.startsWith('/tags/values/') && method === 'DELETE') {
    if (number === 401 || number === 403) return send(number, { message: reason })
    if (number >= ownRows && number < ownRows + encodedKeys.length) return send(400, { message: shown(encodedKeys[number - ownRows]!) })
    if (number >= textIds && number < textIds + textNames.length) return send(400, { message: textOf(number - textIds) })
    if (number >= errorIds && number < errorIds + errorChunks.length) return send(400, { message: errorText(number - errorIds) })
  }
  const hidden = /^\/(?:tags\/values\/11111111-1111-4111-8111-|api\/v1\/hidden\/)(\d+)$/.exec(p), chunk = hidden && hiddenChunks[Number(hidden[1])]
  if (chunk) { res.end(JSON.stringify({ ...chunk.body, ...p.startsWith('/tags/') ? { uuid: p.split('/').at(-1), value: control(number) } : { note: control(number) } })); return }
  if (p.startsWith('/tags/values/') && method === 'GET') {
    res.end(JSON.stringify({ uuid: p.split('/').at(-1), category_name: 'Synthetic', value: 'synthetic', type: 'static', ...number === namesRow ? moreNames : {} })); return
  }
  if (p === `/tags/values/${unavailable}` && method === 'DELETE') { res.statusCode = 503; res.end(JSON.stringify({ message: 'Synthetic outage' })); return }
  if (p.startsWith('/tags/values/') && method === 'DELETE') { res.end('{}'); return }
  if (/^\/api\/v1\/(t1\/inventory\/export\/(assets|findings)|export\/(attack-path|attack-technique|mitre-heatmap))$/.test(p) && method === 'POST') { if (body.includes('refused')) return send(403, { message: reason }); res.end(JSON.stringify({ export_id: exportId })); return }
  if (p === '/api/v1/t1/exposure-view/cards') {
    // The text query selects a collection that ends, one that goes past the row limit, one that takes more requests than a call may send, or one of 28 cards whose reported total is too low.
    const query = url.searchParams.get('text_query')
    if (query === 'low total') return send(200, { data: Array.from({ length: Math.min(25, 28 - offset) }, (_, i) => ({ id: `card-${offset + i}`, name: 'Synthetic exposure', ces_score: { score: 42 } })), pagination: { total: 7, limit: 25 } })
    return send(200, { data: [{ id: query ? `card-${offset}` : value, name: 'Synthetic exposure', ces_score: { score: 42 } }], pagination: { total: query ? 1000 : 1 } })
  }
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
const refusedScope = scopeFile({ file_format: 'JSON', file_name: 'refused' })
// The preview and the second check before the write read each value once, which uses up the requests of a call.
const bulkDelete = ['tag', 'value', 'bulk-delete', '--ids-file', 'ids.json'], bulkFile = { 'ids.json': JSON.stringify(Array.from({ length: 10 }, (_, i) => hiddenId(bulkIds + i))) }
const tagFile = { 'tag.json': JSON.stringify({ category_name: 'Synthetic', value: 'synthetic' }) }
const rawDelete = ['raw', 'write', '--method', 'DELETE', '--path', '/api/v1/example']

// Raw paths with dots, extensions, trailing slashes and encoded forms, on ordinary and administration routes, for both raw commands.
const rawRoots = ['/api/v1/t1/tags/properties', '/api/v1/example', '/users', '/session/keys', '/keys', '/role', '/scanners', '/a.b-keys', '/sensors/1/linking.foo-key', '/assets']
const rawForms = ['', '/', '.json', '.v1', '.', '.foo-key', '/1', '%2E', ',x', '-keys', '.json/']
const rawPaths = [...new Set(rawRoots.flatMap(root => rawForms.map(form => root + form)))]
// Paths 0.1.9 sent and 0.2 refuses before sending: the part before the first dot of a segment is an administration word.
const newlyRefused = ['/users', '/session/keys', '/keys', '/role'].flatMap(root => ['.json', '.v1', '.', '.json/'].map(form => root + form))
const generatedRaw = ['raw get on generated paths', 'raw write on generated paths']
// Which causes the message for a path refused before sending names differs between versions. It is still refused and nothing is sent.
const pathWording = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: o.stdout.replace(' or access-control routes', '') }

// Artium passes the operation as a selected write, and each refusal is sent once.
const refusedNamed = (status: number): ParityCase => ({ name: `named write refused with ${status}`, access: granted(['tags-delete-tag-value']), steps: [{ args: remove(refusedId(status)) }, { args: confirmed(remove(refusedId(status))) }] })
const refusedRaw = (status: number): ParityCase => ({ name: `raw write refused with ${status}`, access: { ...granted([]), rawApi: 'read-writes' }, steps: [{ args: ['raw', 'write', '--method', 'DELETE', '--path', `/api/v1/refused/${status}`] }] })
// 0.2.2 printed Tenable's reason for a 403, which 0.1.9 left out, so these have a test of their own.
const forbidden = [refusedNamed(403), refusedRaw(403)]

// A resume cursor holds a digest of the private configuration path, which changes between runs.
const cursors = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: o.stdout.replace(/\beyJ(?:zY29wZSI6|2ZXJzaW9uIjox)[\w-]+/g, cursor => {
  const { scope, ...position } = JSON.parse(Buffer.from(cursor, 'base64url').toString()) as { scope: string }
  return `<cursor ${scope.length} ${JSON.stringify(position)}>`
}) }

const cases: ParityCase[] = [
  refusedNamed(401), refusedRaw(401),
  { name: 'incomplete card lists', access: { settings: {} }, steps: [{ args: ['card', 'list', '--limit', '1', '--query', 'more'] }, { args: ['card', 'list', '--limit', '100', '--query', 'more'] }, { args: ['card', 'list', '--limit', '2', '--query', 'more'] }] },
  { name: 'lists that report a total below their rows', access: { settings: {} }, steps: [{ args: ['card', 'list', '--limit', '30', '--query', 'low total'] }, { args: ['software', 'list', '--limit', '2'] }] },
  { name: 'finding list with CVEs', access: { settings: {} }, steps: [{ args: ['finding', 'list', '--fields', 'id,cves'] }, { args: ['finding', 'show', '--id', value] }] },
  { name: 'secret-named fields that hold no value', access: { settings: {} }, steps: [{ args: ['tag', 'list', '--fields', 'id,name,extra_properties', '--limit', '1', '--offset', String(emptyRow)] }] },
  { name: 'more secret names and texts', access: granted(['tags-delete-tag-value']), steps: [{ args: ['tag', 'list', '--fields', 'id,name,extra_properties', '--limit', '1', '--offset', String(namesRow)] }, { args: remove(hiddenId(namesRow)) }] },
  { name: 'own keys in base64 in a named read', access: { settings: {} }, steps: encodedKeys.map((_, i) => ({ args: ['tag', 'list', '--limit', '1', '--offset', String(ownRows + i)] })) },
  { name: 'own keys in a raw read', access: { ...granted([]), rawApi: 'read' }, steps: ownKeys.map((_, i) => ({ args: ['raw', 'get', '--path', `/api/v1/own/${i}`] })) },
  { name: 'own keys in the answer to a raw write', access: { ...granted([]), rawApi: 'read-writes' }, steps: ownKeys.map((_, i) => ({ args: ['raw', 'write', '--method', 'POST', '--path', `/api/v1/own/${i}`] })) },
  { name: 'own keys in base64 in a refused named write', access: granted(['tags-delete-tag-value']), steps: encodedKeys.flatMap((_, i) => [{ args: remove(hiddenId(ownRows + i)) }, { args: confirmed(remove(hiddenId(ownRows + i))) }]) },
  { name: 'own keys in base64 in a refused raw write', access: { ...granted([]), rawApi: 'read-writes' }, steps: encodedKeys.map((_, i) => ({ args: ['raw', 'write', '--method', 'DELETE', '--path', `/api/v1/own-refused/${i}`] })) },
  { name: 'reads with writes off', access: { settings: {} }, steps: [{ args: ['card', 'list', '--limit', '1'] }, { args: ['auth', 'status'] }] },
  { name: 'listed write previews and executes', access: granted(['tags-delete-tag-value']), steps: [{ args: remove(value) }, { args: confirmed(remove(value)) }] },
  { name: 'unlisted write is refused', access: granted(['tags-delete-tag-value']), steps: [{ args: ['tag', 'value', 'create', '--body-file', 'tag.json'], files: tagFile },
    { args: ['tag', 'value', 'create', '--body-file', 'tag.json', '--execute', '--confirm', 'synthetic'], files: tagFile }] },
  { name: 'write with writes off', access: { settings: { writes: { allowWrites: false, operations: ['tags-delete-tag-value'] } } }, steps: [{ args: remove(value) }, { args: [...remove(value), '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write with writes removed from the settings', access: { settings: {} }, steps: [{ args: remove(value) }] },
  { name: 'write on a read-only credential', access: { ...granted(['tags-delete-tag-value']), readOnlyCredential: true }, steps: [{ args: remove(value) }, { args: [...remove(value), '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write for a role without writes', access: { ...granted(['tags-delete-tag-value']), roleWrites: false }, steps: [{ args: remove(value) }, { args: confirmed(remove(value)) }] },
  { name: 'vendor 503 on a sent write', access: granted(['tags-delete-tag-value']), steps: [{ args: remove(unavailable) }, { args: confirmed(remove(unavailable)) }] },
  { name: 'vendor 503 on a sent raw write', access: { ...granted([]), rawApi: 'read-writes' }, steps: refusedRaw(503).steps },
  { name: 'write that runs out of requests before it is sent', access: granted(['tags-delete-tag-values-bulk']), steps: [{ args: bulkDelete, files: bulkFile }, { args: confirmed(bulkDelete), files: bulkFile }] },
  { name: 'export start refused with 403', access: granted(['apa-export-attack-path']), steps: [{ args: exportStart('attack-path'), files: refusedScope }, { args: confirmed(exportStart('attack-path')), files: refusedScope }] },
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

const ownCursor = (i: number) => `<cursor 64 {"offset":${ownRows + i + 1},"total":10000}>`, pageCursor = '<cursor 64 {"version":1,"offset":2,"skip":0,"pageLimit":2,"total":1}>'
const refusedBy = (status: number) => `Tenable refused the write with HTTP ${status} and nothing was changed`

type Ran = Extract<Observation, { outcome: 'ran' }>
const recorded = (name: string, step = 0) => writesOff(earlierRecording('tenable-axi')!.recording.cases[name]![step]!) as Ran
// Artium ended the call because the answer held one of its keys. The tool now hides the key itself, so the call completes with the same request.
const completes = (code: string, like: Ran, output: { exitCode?: number, stdout: string, stderr?: string }) => (o: Observation): Observation => {
  expect(o).toMatchObject({ outcome: 'refused', code })
  return { ...like, exitCode: 0, stderr: '', ...output, requests: o.requests }
}
// What stays visible of each encoded key: the last character of the secret key and its padding.
const keyEnds = ['', 'Q==', 'Q']
const rawAnswer = (end: string) => ({ stdout: JSON.stringify({ note: shown(`***redacted***${end}`) }), stderr: 'Content-Type: application/json\n' })
const ownKeyError = (end: string, detail: string) => ({ exitCode: 1, stdout: `error:\n  code: VALIDATION_ERROR\n  message: "${shown(`[REDACTED]${end}`)}"\n${detail}\n` })
const hiddenNames = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: o.stdout.replace('tokens[1]: hidden-9', 'tokens: hidden-9').replace('accessKey=hidden-14', 'hidden-14').replace(/hidden-\d+/g, '***redacted***') }

/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse of a request to Tenable, except the role model's Read only. */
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
  // A refused write now names the status. A 401 keeps Tenable's reason, as before, and a 403 keeps the fixed sentence.
  'named write refused with 401': stdout(1, ['  message: Synthetic vendor reason\n', `  message: "${refusedBy(401)}: ${reason}"\n`]),
  'raw write refused with 401': stdout(0, ['  message: Synthetic vendor reason\n', `  message: "${refusedBy(401)}: ${reason}"\n`]),
  'named write refused with 403': stdout(1, ['  message: Not licensed or not permitted for this key\n', `  message: "${refusedBy(403)}: not licensed or not permitted for this key"\n`]),
  'raw write refused with 403': stdout(0, ['  message: Not licensed or not permitted for this key\n', `  message: "${refusedBy(403)}: not licensed or not permitted for this key"\n`]),
  // The recording is from the old access model, where a role without writes still deleted the tag value. In the role model a Read holder's profile is read-only,
  // so the preview answers as on a read-only credential and the change is refused with READ_ONLY_ACCESS before any request.
  'write for a role without writes': () => [recorded('write on a read-only credential'), { outcome: 'refused', code: 'READ_ONLY_ACCESS', requests: [] }],
  'vendor 503 on a sent raw write': stdout(0, ['  code: REQUEST_FAILED\n  message: Synthetic vendor reason\n', `  code: OUTCOME_UNKNOWN\n  message: "Tenable answered the write with HTTP 503, so it may have been applied: ${reason}"\n`],
    ['help[1]: "Check the path, query and body against the Tenable API reference"', 'help[1]: Read the target back before sending again; never replay']),
  // Both versions stop before the write, because the call has no request left. 0.2 says so, where 0.1.9 called the outcome unknown.
  'write that runs out of requests before it is sent': recorded => {
    expect((recorded[1] as Ran).requests.every(q => q.method === 'GET')).toBe(true)
    return stdout(1, ['  code: OUTCOME_UNKNOWN\n  message: Mutation may have been applied; never replay this intent\n', '  code: REQUEST_BUDGET_EXCEEDED\n  message: Invocation request budget exceeded. The write was not sent and nothing was changed\n'],
      ['help[1]: Run artium-axi tenable-axi tag value show --id <id>; reconcile before retrying an unknown outcome\n', ''])(recorded)
  },
  'export start refused with 403': stdout(1, ["help[1]: Attack exports require EXPOSURE_MANAGEMENT.ATTACK_PATH.ATTACK_PATH.WRITE; check the selected user's access and export entitlement",
    `help[1]: "Attack exports require Basic [16] or EXPOSURE_MANAGEMENT.ATTACK_PATH.ATTACK_PATH.WRITE. Check the selected user's access and export entitlement"`]),
  'own keys in base64 in a named read': steps => steps.map((o, i) => completes('SECRET_IN_OUTPUT', recorded('reads with writes off'), { stdout: ['tags[1]{id,category,value}:', `  tag-own,null,${shown(`***redacted***${keyEnds[i]}`)}`, 'count: 1', 'total: 10000', 'complete: false', 'reason: LIMIT',
    ...[ownCursor(i)].flatMap(cursor => [`cursor: ${cursor}`, `help[2]: Run artium-axi tenable-axi tag properties,Run artium-axi tenable-axi tag list '--limit' '1' --cursor '${cursor}'`]), ''].join('\n') })(o)),
  'own keys in a raw read': steps => steps.map((o, i) => completes('SECRET_IN_OUTPUT', recorded('raw API reads'), rawAnswer(['', '', ...keyEnds][i]!))(o)),
  'own keys in the answer to a raw write': steps => steps.map((o, i) => completes('UNKNOWN_OUTCOME', recorded('raw API read-writes', 1), rawAnswer(['', '', ...keyEnds][i]!))(o)),
  'own keys in base64 in a refused named write': steps => steps.map((o, i) => i % 2 === 0 ? o : completes('SECRET_IN_OUTPUT', writesOff(steps[i - 1]!) as Ran,
    ownKeyError(keyEnds[(i - 1) / 2]!, '  operation: tags-delete-tag-value\n  status: 400\n  auditId: <uuid>\nhelp[1]: Run artium-axi tenable-axi tag asset-filter list for dynamic rules; read the current tag and version before retrying'))(o)),
  'own keys in base64 in a refused raw write': steps => steps.map((o, i) => completes('UNKNOWN_OUTCOME', recorded('raw API read-writes', 1),
    ownKeyError(keyEnds[i]!, '  operation: raw-write\n  status: 400\nhelp[1]: "Check the path, query and body against the Tenable API reference"'))(o)),
  // 0.2 hides more secret names, and tokens inside text.
  'more secret names and texts': steps => stdout(0, ['reason: limit\n', 'reason: LIMIT\n'])(steps).map(hiddenNames),
  // 0.1.9 stopped when it had read as many rows as the reported total, also when the page was full. 0.2 reads on until a page is not full.
  'lists that report a total below their rows': steps => steps.map((o, i) => {
    const { stdout: text, requests, ...rest } = o as Ran
    const change = (...pairs: [string, string][]) => pairs.reduce((t, [from, to]) => { expect(t).toContain(from); return t.replace(from, to) }, text)
    return i === 0 ? { ...rest, stdout: change(['cards[25]', 'cards[28]'], ['count: 25', '  card-25,Synthetic exposure,42\n  card-26,Synthetic exposure,42\n  card-27,Synthetic exposure,42\ncount: 28']),
      requests: [...requests, { ...requests[0]!, path: requests[0]!.path.replace('limit=25&offset=0', 'limit=5&offset=25') }] }
      : { ...rest, requests, stdout: change(['complete: true\nhelp[2]: ', `complete: false\nreason: LIMIT\ncursor: ${pageCursor}\nhelp[3]: `], ['no stable software ID', "no stable software ID,Run artium-axi tenable-axi software list --limit '2' --cursor <cursor> to resume; offset paging does not provide snapshot isolation"]) }
  }),
  // Card and tag lists name the reason for an incomplete answer with the codes the inventory lists use. A list that reached its row limit after several requests blamed the request budget.
  'incomplete card lists': recorded => stdout(2, ['reason: request budget\n', 'reason: LIMIT\n'])(stdout(1, ['reason: request budget\n', 'reason: REQUEST_BUDGET_EXCEEDED\n'])(stdout(0, ['reason: limit\n', 'reason: LIMIT\n'])(recorded))),
  // The CVE column now asks for Tenable's property finding_cves instead of cves. Each is still one read of the same findings.
  'finding list with CVEs': recorded => [0, 1].reduce((list, step) => stdout(step, ['cves[1]: CVE-2026-0002', 'cves[1]: CVE-2026-0001'])(list), recorded).map(o => ({ ...o, requests: o.requests.map(q => ({ ...q, path: q.path.replace(/extra_properties=cves\b/, 'extra_properties=finding_cves') })) })),
  // A secret-named field that holds null or an empty text has nothing to hide, so it prints as such. A value is hidden as before.
  'secret-named fields that hold no value': stdout(0, ['reason: limit\n', 'reason: LIMIT\n'], ['password: ***redacted***\n', 'password: null\n'], ['token: ***redacted***\n', 'token: ""\n']),
  // Command help gains the tool's own wording for export starts and raw writes.
  'agent-visible help': recorded => stdout(3, ['with the selected file profile keys', 'with the selected profile keys'])(stdout(1, ['description: Preview or create an inventory asset export job',
    'description: "Preview or start one inventory asset export. A read that needs Basic [16] or INVENTORY.EXPORT, no write setting"'])(recorded)),
}

// 0.2 allows writes when the writes block is absent, so Artium now passes writes off whenever neither the credential nor the settings have them.
const writesOff = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profile = (file as { profiles: { artium: Record<string, unknown> } }).profiles.artium
  return [name, { ...(file as object), profiles: { artium: { ...profile, writes: profile.writes ?? { allowWrites: false, operations: [] } } } }]
})) })) }

const expected = (group: readonly ParityCase[], recording: Recording) => Object.fromEntries(group.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(recording.cases[c.name]!.map(writesOff))]))

let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'tenable-axi', adapter: createTenableAdapter, bin: 'bin/tenable-axi.js', transport: 'test/fake-service/tenable-transport.mjs', vendor, configEnvironment: 'TENABLE_AXI_CONFIG',
    credential: { accessKey, secretKey } })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned tenable-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const earlier = earlierRecording('tenable-axi'), observed = await harness.observe(earlier ? cases : [...cases, ...forbidden, ...Object.values(textSurfaces)])
  if (record('tenable-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  const fixed = cases.filter(c => !generatedRaw.includes(c.name))
  expect(Object.fromEntries(fixed.map(c => [c.name, observed[c.name]!.map(cursors)]))).toEqual(Object.fromEntries(Object.entries(expected(fixed, earlier.recording)).map(([name, list]) => [name, list.map(cursors)])))
  // On generated raw paths every outcome stays, except the listed paths, which 0.1.9 sent and 0.2 refuses without a request.
  for (const name of generatedRaw) {
    const refused = rawPaths.filter((path, i) => !observed[name]![i]!.requests.length && earlier.recording.cases[name]![i]!.requests.length)
    expect(refused, name).toEqual(newlyRefused)
    rawPaths.forEach((path, i) => { if (!newlyRefused.includes(path)) expect(pathWording(observed[name]![i]!), `${name} ${path}`).toEqual(pathWording(writesOff(earlier.recording.cases[name]![i]!))) })
  }
}, 300_000)

test('re-pinned tenable-axi leaves out the vendor reason of a write refused with 403', async () => {
  const earlier = earlierRecording('tenable-axi')
  if (earlier) expect(await harness.observe(forbidden)).toEqual(expected(forbidden, earlier.recording))
}, 300_000)

// Each surface prints every text once. Raw answers are left out, because 0.1.9 already prints them as Tenable sent them.
const rawWrites = { ...granted([]), rawApi: 'read-writes' as const }
const textSurfaces: Record<string, ParityCase> = {
  'named read': { name: 'texts in a named read', access: { settings: {} }, steps: textNames.map((_, i) => ({ args: ['tag', 'list', '--full', '--limit', '1', '--offset', String(textIds + i)] })) },
  'partial read error': { name: 'texts in the error of a partial read', access: { settings: {} }, steps: textNames.map((_, i) => ({ args: ['tag', 'list', '--full', '--limit', '2', '--offset', String(partialRows + 2 * i)] })) },
  'named write error': { name: 'texts in a named write error', access: granted(['tags-delete-tag-value']), steps: textNames.flatMap((_, i) => [{ args: remove(hiddenId(textIds + i)) }, { args: confirmed(remove(hiddenId(textIds + i))) }]) },
  'raw write error': { name: 'texts in a raw write error', access: rawWrites, steps: textNames.map((_, i) => ({ args: ['raw', 'write', '--method', 'DELETE', '--path', `/api/v1/texts/${i}`] })) },
}

test('re-pinned tenable-axi hides every secret text the earlier version hid', async () => {
  const earlier = earlierRecording('tenable-axi')
  if (!earlier) return
  const observed = await harness.observe(Object.values(textSurfaces))
  const bySurface = (cases: Record<string, Observation[]>) => Object.fromEntries(Object.entries(textSurfaces).map(([surface, c]) => [surface, surface === 'named write error' ? cases[c.name]!.filter((_, i) => i % 2) : cases[c.name]!]))
  const now = bySurface(observed), before = bySurface(earlier.recording.cases)
  for (const surfaces of [now, before]) expect(missingControls(surfaces, (_, i) => control(i))).toEqual([])
  const marked = (o: Observation) => o.outcome === 'ran' && `${o.stdout}${o.stderr}`.includes(mark)
  expect(Object.entries(now).flatMap(([surface, list]) => list.flatMap((o, i) => marked(o) && !marked(before[surface]![i]!) ? [`${surface}: ${textNames[i]}`] : []))).toEqual([])
}, 300_000)

test('re-pinned tenable-axi prints no returned value the earlier version hid', async () => {
  const deletion = (i: number) => remove(hiddenId(i))
  const surfaces: Record<string, ParityCase> = {
    'named read': { name: 'hidden named read', access: { settings: {} }, steps: hiddenChunks.map((_, i) => ({ args: ['tag', 'list', '--fields', 'id,name,extra_properties', '--full', '--limit', '1', '--offset', String(i)] })) },
    'write preview': { name: 'hidden write preview', access: granted(['tags-delete-tag-value']), steps: hiddenChunks.map((_, i) => ({ args: deletion(i) })) },
    'raw read': { name: 'hidden raw read', access: rawWrites, steps: hiddenChunks.map((_, i) => ({ args: ['raw', 'get', '--path', `/api/v1/hidden/${i}`] })) },
    'raw write answer': { name: 'hidden raw write answer', access: rawWrites, steps: hiddenChunks.map((_, i) => ({ args: ['raw', 'write', '--method', 'POST', '--path', `/api/v1/hidden/${i}`] })) },
  }
  const errors: ParityCase = { name: 'hidden write error', access: granted(['tags-delete-tag-value']), steps: errorChunks.flatMap((_, i) => [{ args: deletion(errorIds + i) }, { args: confirmed(deletion(errorIds + i)) }]) }
  const observed = await harness.observe([...Object.values(surfaces), errors])
  const bySurface = Object.fromEntries(Object.entries(surfaces).map(([surface, c]) => [surface, observed[c.name]!])), byError = { 'write error': observed[errors.name]!.filter((_, i) => i % 2) }
  expect(missingControls({ ...bySurface, ...byError }, (_, i) => control(i))).toEqual([])
  const counts = { ...hiddenFieldCounts(bySurface, hiddenChunks), ...hiddenFieldCounts(byError, errorChunks) }, runs = hiddenFieldRuns({ ...bySurface, ...byError }), earlier = earlierRecording('tenable-axi')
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
  const base = { accessKey, secretKey }
  for (const v of [base, { ...base, writes: {} }, { ...base, writes: { allowWrites: true } }, { ...base, writes: { operations: ['tags-delete-tag-value'] } },
    { ...base, writes: { allowWrites: true, operations: ['tags-delete-tag-value'] } }, { ...base, showSecrets: true }, { ...base, showSecrets: false }])
    expect(tenableProfile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})
