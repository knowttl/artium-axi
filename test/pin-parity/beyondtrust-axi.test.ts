import { afterAll, beforeAll, expect, test } from 'vitest'
import { discoveryHelp, discoveryHelpCorrections } from '../../src/shared/discovery-help.js'
import { beyondtrustProfile, createBeyondtrustAdapter } from '../../src/server/adapters/beyondtrust.js'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Vendor } from './harness.js'

const id = '11111111-1111-4111-8111-111111111111'
const ids = Array.from({ length: 21 }, (_, i) => `11111111-1111-4111-8111-${String(i + 1).padStart(12, '0')}`)
const computer = (computerId: string) => ({ id: computerId, host: 'example', groupId: id, authorisationState: 'Pending' })
const page = (data: unknown[]) => ({ pageNumber: 1, pageSize: 50, totalRecordCount: data.length, pageCount: 1, data })

const vendor: Vendor = ({ method, path }, res) => {
  const url = new URL(path, 'https://vendor.invalid'), p = url.pathname
  if (p === '/oauth/connect/token') { res.end(JSON.stringify({ access_token: 'CANARY-beyondtrust-token', token_type: 'Bearer', expires_in: 3600 })); return }
  if (method !== 'GET') { res.end(JSON.stringify(id)); return }
  if (p === '/management-api/v3/About') { res.end(JSON.stringify([{ consoleVersion: '3', reportingDatabaseVersion: '3', policyEditorVersion: '3' }])); return }
  if (p === '/management-api/v3/Computers') { res.end(JSON.stringify(page([computer(id)]))); return }
  if (p.startsWith('/management-api/v3/Computers/')) { res.end(JSON.stringify(computer(p.split('/').at(-1)!))); return }
  if (p === `/management-api/v3/Groups/${id}`) { res.end(JSON.stringify({ id, name: 'example' })); return }
  if (p === `/management-api/v3/Policies/${id}/Content`) { res.setHeader('content-type', 'application/octet-stream'); res.end('Synthetic inert BeyondTrust artifact\n'); return }
  if (p === `/management-api/scim/v3/users/${id}`) { res.end(JSON.stringify({ id, userName: 'synthetic-one', active: true, password: 'CANARY-scim-password' })); return }
  if (p === '/management-api/scim/v3/users') {
    res.end(JSON.stringify({ schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'], totalResults: 2, itemsPerPage: 2, startIndex: 1,
      Resources: [{ id, userName: 'synthetic-one', active: true, password: 'CANARY-scim-password' }, { id: ids[0], userName: 'synthetic-two', active: true, password: null }] }))
    return
  }
  res.statusCode = 404; res.end('{}')
}

const writes = (operations: string[], allowDeletes = false) => ({ writes: { allowWrites: true, operations, allowDeletes } })
const archive = ['computer', 'archive', id]
const confirmed = (args: string[]) => (stdout: string[]) => [...args, '--execute', '--confirm', previewField(stdout, 'confirmation')]
const deleteGroup = ['group', 'delete', id]
const deleteConfirmed = (stdout: string[]) => [...deleteGroup, '--execute', '--confirm', previewField(stdout, 'confirmation'), '--confirm-delete', previewField(stdout, 'deleteConfirmation')]

const cases: ParityCase[] = [
  { name: 'read with writes off', access: { settings: {} }, steps: [{ args: ['computer', 'list'] }, { args: ['about'] }, { args: ['auth', 'status'] }] },
  { name: 'secret-bearing SCIM read', access: { settings: {} }, steps: [{ args: ['scim', 'user', 'list'] }, { args: ['scim', 'user', 'show', '--id', id] }, { args: ['scim', 'user', 'list', '--fields', 'userName,password'] }] },
  { name: 'listed write previews and executes', access: { settings: writes(['computer.archive']) }, steps: [{ args: archive }, { args: confirmed(archive) }] },
  { name: 'unlisted write is refused', access: { settings: writes(['computer.archive']) }, steps: [{ args: ['computer', 'unarchive', id, '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write with writes off is refused', access: { settings: { writes: { allowWrites: false, operations: ['computer.archive'], allowDeletes: false } } }, steps: [{ args: archive }, { args: [...archive, '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write on a read-only credential is refused', access: { settings: writes(['computer.archive']), readOnlyCredential: true }, steps: [{ args: archive }, { args: [...archive, '--execute', '--confirm', 'synthetic'] }] },
  { name: 'write for a role without writes', access: { settings: writes(['computer.archive']), roleWrites: false }, steps: [{ args: archive }, { args: confirmed(archive) }] },
  { name: 'listed delete without Allow deletes is refused', access: { settings: writes(['group.delete']) }, steps: [{ args: deleteGroup }] },
  { name: 'listed delete with Allow deletes executes', access: { settings: writes(['group.delete'], true) }, steps: [{ args: deleteGroup }, { args: deleteConfirmed }] },
  { name: 'tool-run download is refused', access: { settings: writes(['policy.download']) }, steps: [{ args: ['policy', 'download', id, '--out', 'artifact.bin'] }] },
  { name: 'managed download with the operation selected', access: { settings: writes(['policy.download']) }, steps: [{ args: ['policy', 'download', id, '--out', 'artifact.bin'], artifact: { operation: 'policy.download', selector: id } }] },
  { name: 'managed download without the operation selected', access: { settings: writes(['computer.archive']) }, steps: [{ args: ['policy', 'download', id, '--out', 'artifact.bin'], artifact: { operation: 'policy.download', selector: id } }] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['group', 'delete', '--help'] }, { args: ['computer', 'authorise', '--help'] }, { args: ['scim', 'user', 'show', '--help'] }, { args: ['scim', 'user', 'list', '--help'] }] },
  { name: 'write with twenty-one targets', access: { settings: writes(['computer.archive']) }, steps: [{ args: ['computer', 'archive', ...ids] }] },
]

// Artium drops native hints that name local settings, so an emptied hint falls back to the managed discovery help.
const managedHelp = JSON.stringify(`artium-axi ${discoveryHelp('beyondtrust-axi')}`)
const stdout = (step: number, ...replacements: [string, string][]) => (recorded: Observation[]) => recorded.map((o, i) =>
  i !== step || o.outcome !== 'ran' ? o : { ...o, stdout: replacements.reduce((text, [from, to]) => { expect(text).toContain(from); return text.replace(from, to) }, o.stdout) })
const preview21 = ['status: preview', 'operation: computer.archive', 'preview:', '  count: 21', `  hosts[21]: ${ids.join(',')}`, `  ids[21]: ${ids.join(',')}`,
  `confirmation: computer.archive ${ids.join(' ')}`, "help[1]: Repeat with --execute --confirm '<exact confirmation>' to send once", ''].join('\n')
const token = { method: 'POST', path: '/oauth/connect/token', body: 'grant_type=client_credentials&client_id=synthetic-client&client_secret=CANARY-beyondtrust-secret&scope=urn%3Amanagement%3Aapi' }
// The recording predates the hosted help that says when the write settings apply.
const hostedHelp = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: discoveryHelpCorrections['beyondtrust-axi']!.reduce((text, [generated, hosted]) => text.replace(generated, hosted), o.stdout) }
const readOnlyPreview = () => expectedDifferences['write on a read-only credential is refused']!(earlierRecording('beyondtrust-axi')!.recording.cases['write on a read-only credential is refused']!)[0]!
/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse, except the dropped twenty-target limit and the role model's Read only. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // auth status reports the new setting, which Artium never passes.
  'read with writes off': stdout(2, ['readOnly: true\n', 'readOnly: true\nshowSecrets: false\n']),
  'listed delete without Allow deletes is refused': stdout(0, ['Enable writes.allowDeletes in a named file profile', 'This hosted run allows deletes only when Artium passes Allow deletes']),
  'write with writes off is refused': stdout(0, [String.raw`"Use a named file profile with writes.allowWrites and add \"computer.archive\" to writes.operations; forced read-only takes precedence"`, managedHelp]),
  'write on a read-only credential is refused': stdout(0, [String.raw`"Use a named file profile with writes.allowWrites and add \"computer.archive\" to writes.operations; forced read-only takes precedence"`, managedHelp]),
  // Command help gains the published read or write label and words grants as restrictions.
  // SCIM user help also lists the password field, which a hosted run refuses to select. This is reported to the tool.
  'agent-visible help': recorded => [recorded[0]!,
    stdout(1, ['description: "Preview group delete; DELETE /v3/Groups/{id}; requires file-profile writes.allowWrites, writes.allowDeletes and exact operation group.delete.',
      'effect: write\ndescription: "Preview group delete; DELETE /v3/Groups/{id}; delete operation group.delete, refused when the profile turns writes or deletes off.'])(recorded)[1]!,
    stdout(2, ['description: Preview computer authorise; provide 1-20 explicit computer UUIDs', 'effect: write\ndescription: Preview computer authorise; provide explicit computer UUIDs'],
      ['requires file-profile permission for computer.authorise;', 'write operation computer.authorise;'])(recorded)[2]!,
    stdout(3, ['description: "Read scim user show', 'effect: read\ndescription: "Read scim user show'], ['fields[15]: schemas,id,userName,name,emails,displayName,locale,timezone,externalId,dateTimeFormat,groups,active,', 'fields[16]: schemas,id,userName,name,emails,displayName,locale,timezone,externalId,dateTimeFormat,groups,password,active,'])(recorded)[3]!,
    stdout(4, ['description: Read scim user list', 'effect: read\ndescription: Read scim user list'], ['fields[15]: schemas,id,userName,name,emails,displayName,locale,timezone,externalId,dateTimeFormat,groups,active,', 'fields[16]: schemas,id,userName,name,emails,displayName,locale,timezone,externalId,dateTimeFormat,groups,password,active,'])(recorded)[4]!],
  // The recording is from the old access model, where a role without writes still changed the computer. In the role model a Read holder's profile is read-only,
  // so the preview answers as on a read-only credential and the change is refused with READ_ONLY_ACCESS before any request.
  'write for a role without writes': () => [readOnlyPreview(), { outcome: 'refused', code: 'READ_ONLY_ACCESS', requests: [] }],
  // The earlier version refused more than twenty explicit targets locally. The operation, its grant and its confirmation are unchanged.
  'write with twenty-one targets': recorded => [{ outcome: 'ran', exitCode: 0, stdout: preview21, stderr: '', requests: [token, ...ids.map(i => ({ method: 'GET', path: `/management-api/v3/Computers/${i}`, body: '' }))],
    handed: (recorded[0] as Extract<Observation, { outcome: 'ran' }>).handed }],
}

let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'beyondtrust-axi', adapter: createBeyondtrustAdapter, bin: 'bin/beyondtrust-axi.js', transport: 'test/fake-service/beyondtrust-transport.mjs', vendor,
    credential: { host: 'example.pm.beyondtrustcloud.com', clientId: 'synthetic-client', clientSecret: 'CANARY-beyondtrust-secret' } })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned beyondtrust-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await harness.observe(cases), earlier = earlierRecording('beyondtrust-axi')
  if (record('beyondtrust-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(hostedHelp))])))
}, 120_000)

test('re-pinned beyondtrust-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('beyondtrust-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'beyondtrust-axi')
  expect(beyondtrustProfile.fields()).toEqual(before.fields())
  const base = { host: 'example.pm.beyondtrustcloud.com', clientId: 'synthetic-client', clientSecret: 'CANARY-beyondtrust-secret' }
  for (const value of [base, { ...base, writes: {} }, { ...base, writes: { allowWrites: true } }, { ...base, writes: { allowWrites: true, operations: ['computer.archive'] } },
    { ...base, downloads: {} }, { ...base, downloads: { allow: true } }, { ...base, showSecrets: true }, { ...base, showSecrets: false }])
    expect(beyondtrustProfile.credentialSchema.safeParse(value).success, JSON.stringify(value)).toBe(before.credentialSchema.safeParse(value).success)
})
