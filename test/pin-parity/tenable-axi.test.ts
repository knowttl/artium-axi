import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createTenableAdapter, tenableProfile } from '../../src/server/adapters/tenable.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Vendor } from './harness.js'

const value = '11111111-1111-4111-8111-111111111111', unavailable = '11111111-1111-4111-8111-000000000503'
const scope = JSON.stringify({ filters: { and: [] } })

const vendor: Vendor = ({ method, path }, res) => {
  const p = new URL(path, 'https://vendor.invalid').pathname
  if (p.startsWith('/tags/values/') && method === 'GET') {
    res.end(JSON.stringify({ uuid: p.split('/').at(-1), category_name: 'Synthetic', value: 'synthetic', type: 'static' })); return
  }
  if (p === `/tags/values/${unavailable}` && method === 'DELETE') { res.statusCode = 503; res.end(JSON.stringify({ message: 'Synthetic outage' })); return }
  if (p.startsWith('/tags/values/') && method === 'DELETE') { res.end('{}'); return }
  if (p === '/api/v1/t1/inventory/export/assets' && method === 'POST') { res.end(JSON.stringify({ export_id: '22222222-2222-4222-8222-222222222222' })); return }
  if (p === '/api/v1/t1/exposure-view/cards') { res.end(JSON.stringify({ data: [{ id: value, name: 'Synthetic exposure', ces_score: { score: 42 } }], pagination: { total: 1 } })); return }
  if (p === '/api/v1/t1/tags/properties') { res.end(JSON.stringify({ data: [{ key: 'synthetic', secret: 'CANARY-vendor-secret' }] })); return }
  if (p === '/api/v1/example' && method === 'DELETE') { res.end('{}'); return }
  res.statusCode = 404; res.end(JSON.stringify({ message: 'Unknown synthetic route' }))
}

const granted = (operations: string[]) => ({ settings: { writes: { allowWrites: true, operations } } })
const remove = (id: string) => ['tag', 'value', 'delete', '--id', id]
const confirmed = (args: string[]) => (stdout: string[]) => [...args, '--execute', '--confirm', previewField(stdout, 'confirm')]
const exportStart = ['export', 'asset', 'start', '--body-file', 'scope.json']
const files = { 'scope.json': scope }

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: [{ args: ['card', 'list', '--limit', '1'] }, { args: ['auth', 'status'] }] },
  { name: 'listed write previews and executes', access: granted(['tags-delete-tag-value']), steps: [{ args: remove(value) }, { args: confirmed(remove(value)) }] },
  { name: 'unlisted write is refused', access: granted(['tags-delete-tag-value']), steps: [{ args: ['tag', 'value', 'create', '--category-name', 'Synthetic', '--value', 'synthetic', '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write with writes off', access: { settings: { writes: { allowWrites: false, operations: ['tags-delete-tag-value'] } } }, steps: [{ args: remove(value) }, { args: [...remove(value), '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write with writes removed from the settings', access: { settings: {} }, steps: [{ args: remove(value) }] },
  { name: 'write on a read-only credential', access: { ...granted(['tags-delete-tag-value']), readOnlyCredential: true }, steps: [{ args: remove(value) }, { args: [...remove(value), '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write for a role without writes', access: { ...granted(['tags-delete-tag-value']), roleWrites: false }, steps: [{ args: remove(value) }, { args: confirmed(remove(value)) }] },
  { name: 'vendor 503 on a sent write', access: granted(['tags-delete-tag-value']), steps: [{ args: remove(unavailable) }, { args: confirmed(remove(unavailable)) }] },
  { name: 'listed export start previews and executes', access: granted(['inventory-export-assets']), steps: [{ args: exportStart, files }, { args: confirmed(exportStart), files }] },
  { name: 'export start with only another operation listed', access: granted(['tags-delete-tag-value']), steps: [{ args: exportStart, files }, { args: [...exportStart, '--execute', '--confirm', 'synthetic'], files }] },
  { name: 'export start with writes off', access: { settings: { writes: { allowWrites: false, operations: ['inventory-export-assets'] } } }, steps: [{ args: exportStart, files }] },
  { name: 'export start with writes removed from the settings', access: { settings: {} }, steps: [{ args: exportStart, files }] },
  { name: 'export start on a read-only credential', access: { ...granted(['inventory-export-assets']), readOnlyCredential: true }, steps: [{ args: exportStart, files }, { args: [...exportStart, '--execute', '--confirm', 'synthetic'], files }] },
  { name: 'export downloads stay blocked', access: granted(['inventory-export-assets']), steps: [{ args: ['export', 'inventory', 'download', '--id', value] }] },
  { name: 'raw API off', access: granted(['tags-delete-tag-value']), steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: ['raw', 'write', '--method', 'DELETE', '--path', '/api/v1/example'] }] },
  { name: 'raw API reads', access: { ...granted([]), rawApi: 'read' }, steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: ['raw', 'write', '--method', 'DELETE', '--path', '/api/v1/example'] }] },
  { name: 'raw API read-writes', access: { ...granted([]), rawApi: 'read-writes' }, steps: [{ args: ['raw', 'get', '--path', '/api/v1/t1/tags/properties'] }, { args: ['raw', 'write', '--method', 'DELETE', '--path', '/api/v1/example'] },
    { args: ['raw', 'get', '--path', '/users'] }, { args: ['raw', 'get', '--path', '/session/keys'] }] },
  { name: 'raw write on a read-only credential', access: { ...granted([]), rawApi: 'read-writes', readOnlyCredential: true }, steps: [{ args: ['raw', 'write', '--method', 'DELETE', '--path', '/api/v1/example'] }] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['export', 'asset', 'start', '--help'] }, { args: ['tag', 'value', 'delete', '--help'] }, { args: ['raw', 'write', '--help'] }] },
]

/** Each place where the re-pinned output may differ from the recorded output. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {}

let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'tenable-axi', adapter: createTenableAdapter, bin: 'bin/tenable-axi.js', transport: 'test/fake-service/tenable-transport.mjs', vendor,
    credential: { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' } })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned tenable-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await harness.observe(cases), earlier = earlierRecording('tenable-axi')
  if (record('tenable-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!)])))
}, 180_000)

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
