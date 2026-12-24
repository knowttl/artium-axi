import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createMgAdapter } from '../../src/server/adapters/mg.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { earlierRecording, parityHarness, record, type Observation, type ParityCase, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, newlyShown, recordHiddenFields } from './hidden-fields.js'

// Production loads the profile from the installed package's schema, so the test does too.
const pkg = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/mg-axi')
const profile = new CredentialProfile(JSON.parse(readFileSync(join(pkg, 'axi-credential.schema.json'), 'utf8')), 'mg-axi')
const hiddenChunks = hiddenFieldChunks('G', 600)
const alice = '11111111-1111-4111-8111-111111111111', group = '22222222-2222-4222-8222-222222222222', policy = '33333333-3333-4333-8333-333333333333', roleGroup = '55555555-5555-4555-8555-555555555555', mailbox = 'alice@example.test'
const hiddenId = (i: number) => `44444444-4444-4444-8444-${String(i).padStart(12, '0')}`
const hiddenOf = (path: string) => { const m = /44444444-4444-4444-8444-(\d{12})/.exec(path); return m ? hiddenChunks[Number(m[1])] : undefined }
const user = { id: alice, displayName: 'Alice', userPrincipalName: mailbox, mail: mailbox, accountEnabled: true }
const message = { id: 'AAMkSynthetic', subject: 'Synthetic', from: { emailAddress: { address: 'sender@example.test' } }, receivedDateTime: '2026-01-01T00:00:00Z', hasAttachments: true,
  body: { contentType: 'text', content: 'Synthetic body with CANARY-vendor-mail-token=abcdefgh' } }
const caPolicy = { id: policy, displayName: 'Synthetic policy', state: 'disabled', conditions: { users: { includeUsers: ['None'] }, applications: { includeApplications: ['None'] } }, grantControls: { operator: 'OR', builtInControls: ['mfa'] } }
const json = (res: Parameters<Vendor>[1], status: number, body?: unknown) => { res.statusCode = status; res.end(body === undefined ? undefined : JSON.stringify(body)) }
// While set, raw reads answer the next generated chunk.
const hiddenRaw = { next: -1 }
// The status a generated chunk answers with, so refusals show their error bodies too.
const hiddenStatus = { read: 200, write: 400 }
const vendor: Vendor = ({ method, path }, res) => {
  const url = new URL(path, 'https://vendor.invalid'), p = decodeURIComponent(url.pathname).replace(/^\/(?:v1\.0|beta)/, ''), chunk = hiddenOf(p)
  if (chunk && method === 'GET' && hiddenStatus.read === 200) return json(res, 200, { ...chunk.body, ...user, id: hiddenId(0) })
  if (chunk) return json(res, method === 'GET' ? hiddenStatus.read : hiddenStatus.write, { error: { code: 'Request_BadRequest', message: JSON.stringify(chunk.body), innerError: chunk.body } })
  if (hiddenRaw.next >= 0 && method === 'GET') return json(res, 200, { value: [{ ...hiddenChunks[hiddenRaw.next++]!.body, id: alice }] })
  if (method === 'GET' && p === '/users') return json(res, 200, { value: [user] })
  if (method === 'GET' && (p === `/users/${alice}` || p === `/users/${mailbox}`)) return json(res, 200, user)
  if (method === 'GET' && p === `/groups/${group}`) return json(res, 200, { id: group, displayName: 'Staff', securityEnabled: true, mailEnabled: false, isAssignableToRole: false, groupTypes: [], membershipRule: null })
  if (method === 'GET' && p === `/groups/${roleGroup}`) return json(res, 200, { id: roleGroup, displayName: 'Admins', securityEnabled: true, mailEnabled: false, isAssignableToRole: true, groupTypes: [], membershipRule: null })
  if (method === 'GET' && p === `/groups/${group}/members`) return json(res, 200, { value: [] })
  if (method === 'POST' && p === `/groups/${group}/members/$ref`) return json(res, 204)
  if (method === 'POST' && p === '/security/runHuntingQuery') return json(res, 200, { schema: [{ name: 'DeviceName', type: 'String' }], results: [{ DeviceName: 'synthetic-device' }] })
  if (method === 'POST' && p === `/users/${alice}/revokeSignInSessions`) return json(res, 200, { value: true })
  if (method === 'GET' && p === `/identity/conditionalAccess/policies/${policy}`) return json(res, 200, caPolicy)
  if (method === 'PATCH' && p === `/identity/conditionalAccess/policies/${policy}`) return json(res, 204)
  if (method === 'GET' && p === `/users/${mailbox}/messages`) return json(res, 200, { value: [message] })
  if (method === 'GET' && p === `/users/${mailbox}/messages/${message.id}`) return json(res, 200, message)
  if (method === 'GET' && p === `/users/${mailbox}/messages/${message.id}/attachments`) return json(res, 200, { value: [{ id: 'att1', name: 'synthetic.txt', contentType: 'text/plain', size: 9, isInline: false }] })
  if (method === 'GET' && p === `/users/${mailbox}/messages/${message.id}/attachments/att1`) return json(res, 200, { '@odata.type': '#microsoft.graph.fileAttachment', id: 'att1', name: 'synthetic.txt', contentType: 'text/plain', size: 9, contentBytes: Buffer.from('synthetic').toString('base64') })
  if (method === 'GET' && p === `/users/${mailbox}/messages/${message.id}/$value`) { res.setHeader('content-type', 'message/rfc822'); res.end('Subject: Synthetic\r\n\r\nSynthetic'); return }
  if (method === 'GET') return json(res, 200, { value: [] })
  if (method === 'POST' && p === '/$batch') return json(res, 200, { responses: [] })
  if (method === 'POST' || method === 'PATCH' || method === 'PUT') return json(res, 201, { id: 'created' })
  if (method === 'DELETE') return json(res, 204)
  json(res, 404, { error: { code: 'NotFound', message: 'Unknown synthetic route' } })
}

const writes = (operations: string[]) => ({ writes: { allowWrites: true, operations } })
const mail = { enabledPacks: ['entra', 'mail'] }
const confirmed = (args: string[], target: string) => ({ args: [...args, '--execute', '--confirm', target] })
const memberAdd = ['entra', 'group', 'member', 'add', '--group', group, '--user', alice]
const revoke = ['entra', 'user', 'revoke-sessions', '--user', alice]
const roleAdd = ['entra', 'group', 'member', 'add', '--group', roleGroup, '--user', alice]
const digest = (stdout: string[]) => /riskAcknowledgement: (\S+)/.exec(stdout.join('\n'))?.[1] ?? 'none'
const caUpdate = ['entra', 'conditional-access', 'policy', 'update', '--id', policy, '--state', 'enabledForReportingButNotEnforced']
const saveArgs = ['mail', 'attachment', 'save', '--mailbox', mailbox, '--id', message.id, '--attachment', 'att1', '--out', '/proc/self/cwd/artifact.bin']
const save = { args: saveArgs, artifact: { operation: 'mail.attachment.save', selector: `${mailbox}/${message.id}/att1` } }
// Raw paths with dots, extensions, encodings and trailing slashes, under every admitted and refused root.
// Mail and file relationships, which 0.1 never expanded, beside one ordinary relationship.
const expandPaths: [string, string][] = [[`/users/${alice}`, '$expand=messages'], [`/users/${alice}`, '$expand=drive'], [`/users/${alice}`, '$expand=mailFolders($select=id)'], [`/groups/${group}`, '%24expand=drive'],
  [`/users/${alice}`, '$expand=manager,Messages'], [`/users/${alice}`, '$expand=%6Dessages'], [`/users/${alice}`, '$expand=drives'], [`/users/${alice}`, '$expand=manager']]
const expands = expandPaths.map(([path, query]) => `${path}?${query}`)
const expandReads = [...expandPaths.map(([path, query]) => ({ args: ['api', 'get', path, '--query', query] })), ...expands.map(path => ({ args: ['api', 'get', path] }))]
const security = { enabledPacks: ['entra', 'security'] }
const hunt = (kql: string) => ({ args: ['security', 'hunting', 'query', '--file', 'query.kql'], files: { 'query.kql': kql } })
const huntingAdmitted = ['DeviceEvents | where Timestamp > ago(1d) | project DeviceName, Timestamp | take 5', 'EmailEvents\n| summarize count() by SenderFromAddress\n| top 3 by count_', 'DeviceInfo | where DeviceName in ("a", "b") | count',
  'DeviceEvents // a line comment\n| take 1']
// Each leaves the 0.1 read-only grammar: other tables, plugins, outside data, statements, joins, nested pipelines, qualified calls, block comments and management commands.
const huntingRefused = ['SigninLogs | take 1', 'DeviceEvents | evaluate bag_unpack(AdditionalFields)', 'externaldata (x:string) [@"https://example.test/a"]', 'union DeviceEvents, EmailEvents', 'let x = 1; DeviceEvents',
  'DeviceEvents | join (EmailEvents) on DeviceId', 'DeviceEvents | where DeviceId in ((EmailEvents | project RecipientObjectId))', 'DeviceEvents | where toscalar(EmailEvents | count) > 0', 'DeviceEvents | extend x = a.b(1)',
  '/* c */ DeviceEvents', '.show tables', 'DeviceEvents | invoke f()', 'DeviceEvents | project (DeviceName', 'DeviceEvents | where x == "a"; DeviceEvents', 'DeviceEvents | mv-expand AdditionalFields', 'DeviceEvents | take 1 | lookup EmailEvents on x']
const rawRoots = ['/users', '/me', '/groups', `/users/${mailbox}/messages`, '/applications', '/servicePrincipals', '/identity/conditionalAccess/policies', '/drives', '/sites/root', '/security/alerts_v2',
  '/deviceManagement/managedDevices', '/auditLogs/signIns', '/$batch', '/directoryRoles', '/policies']
const rawForms = ['', '/', '.json', '.', '/.', '/..', '/%2e%2e', '%2F', '/$value', '/$count', '?$select=id', ';x', '/./', '//']
const rawPaths = rawRoots.flatMap(root => rawForms.map(form => root + form))

const cases: ParityCase[] = [
  { name: 'reads with default settings', access: { settings: {} }, steps: [{ args: [] }, { args: ['doctor'] }, { args: ['entra', 'user', 'list'] }, { args: ['entra', 'user', 'show', '--id', alice] },
    { args: ['entra', 'group', 'show', '--id', group] }, { args: ['entra', 'conditional-access', 'policy', 'show', '--id', policy] }, { args: ['entra', 'user', 'list', '--api-version', 'beta'] },
    { args: ['mail', 'message', 'list', '--mailbox', mailbox] }, { args: ['security', 'hunting', 'query', '--file', 'query.kql'], files: { 'query.kql': 'DeviceInfo | take 1' } }] },
  { name: 'mail reads with the mail pack', access: { settings: mail }, steps: [{ args: ['mail', 'message', 'list', '--mailbox', mailbox] }, { args: ['mail', 'message', 'show', '--mailbox', mailbox, '--id', message.id] },
    { args: ['mail', 'message', 'show', '--mailbox', mailbox, '--id', message.id, '--headers', '--full'] }, { args: ['mail', 'attachment', 'list', '--mailbox', mailbox, '--id', message.id] }] },
  { name: 'preview setting', access: { settings: { preview: true } }, steps: [{ args: ['entra', 'user', 'list', '--api-version', 'beta'] }, { args: ['api', 'get', '/users', '--api-version', 'beta'] }] },
  { name: 'listed writes preview and execute', access: { settings: writes(['mg.entra.group.member.add', 'entra.user.revokeSessions', 'entra.conditional-access.policy.update']) },
    steps: [{ args: memberAdd }, confirmed(memberAdd, group), { args: revoke }, confirmed(revoke, alice), { args: caUpdate }, confirmed([...caUpdate, '--acknowledge-lockout-risk'], policy)] },
  { name: 'unlisted write is refused', access: { settings: writes(['entra.user.revokeSessions']) }, steps: [{ args: memberAdd }, confirmed(memberAdd, group)] },
  { name: 'writes off', access: { settings: { writes: { allowWrites: false, operations: ['mg.entra.group.member.add'] } } }, steps: [{ args: memberAdd }, confirmed(memberAdd, group)] },
  { name: 'writes removed from the settings', access: { settings: {} }, steps: [{ args: memberAdd }, confirmed(memberAdd, group)] },
  { name: 'write on a read-only credential', access: { settings: writes(['mg.entra.group.member.add']), readOnlyCredential: true }, steps: [{ args: memberAdd }, confirmed(memberAdd, group)] },
  { name: 'write for a role without writes', access: { settings: writes(['mg.entra.group.member.add']), roleWrites: false }, steps: [{ args: memberAdd }, confirmed(memberAdd, group)] },
  { name: 'downloads', access: { settings: { ...mail, ...writes(['mail.attachment.save']) } }, steps: [{ args: saveArgs }, save] },
  { name: 'download without its grant', access: { settings: { ...mail, ...writes(['mail.message.export']) } }, steps: [save] },
  { name: 'download with writes off', access: { settings: { ...mail, writes: { allowWrites: false, operations: ['mail.attachment.save'] } } }, steps: [save] },
  { name: 'download on a read-only credential', access: { settings: { ...mail, ...writes(['mail.attachment.save']) }, readOnlyCredential: true }, steps: [save] },
  { name: 'download for a role without writes', access: { settings: { ...mail, ...writes(['mail.attachment.save']) }, roleWrites: false }, steps: [save] },
  { name: 'raw reads', access: { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: rawPaths.map(path => ({ args: ['api', 'get', path] })) },
  { name: 'raw reads with an empty route list', access: { settings: {}, rawApi: 'read', rawRoutes: { get: [], write: [] } }, steps: [{ args: ['api', 'get', '/users'] }, { args: ['api', 'get', '/me'] }] },
  { name: 'raw reads without the role grant', access: { settings: {}, rawApi: 'read', roleRawApi: false }, steps: [{ args: ['api', 'get', '/users'] }] },
  { name: 'raw writes', access: { settings: {}, rawApi: 'read-writes' }, steps: [{ args: ['api', 'post', '/groups', '--body', '{"displayName":"x"}'] }, { args: ['api', 'patch', `/users/${alice}`, '--body', '{"jobTitle":"x"}'] },
    { args: ['api', 'delete', `/groups/${group}`] }, { args: ['api', 'post', '/$batch', '--body', '{"requests":[{"id":"1","method":"GET","url":"/users"}]}'] }, { args: ['api', 'post', '/drives/x/items', '--body', '{}'] }] },
  { name: 'raw writes on a read-only credential', access: { settings: {}, rawApi: 'read-writes', readOnlyCredential: true }, steps: [{ args: ['api', 'post', '/groups', '--body', '{"displayName":"x"}'] }] },
  { name: 'raw writes in read mode', access: { settings: {}, rawApi: 'read' }, steps: [{ args: ['api', 'post', '/groups', '--body', '{"displayName":"x"}'] }] },
  { name: 'flags 0.2 changed', access: { settings: writes(['mg.entra.group.member.add', 'entra.conditional-access.policy.update']) }, steps: [{ args: [...caUpdate, '--acknowledge-risk'] }, { args: [...memberAdd, '--acknowledge-risk'] }, confirmed(caUpdate, policy)] },
  { name: 'role-assignable group', access: { settings: writes(['mg.entra.group.member.add']) }, steps: [{ args: roleAdd }, confirmed(roleAdd, roleGroup), { args: prev => [...confirmed(roleAdd, roleGroup).args, '--acknowledge-risk', digest(prev)] }] },
  { name: 'raw expand with the mail pack', access: { settings: mail, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: expandReads },
  { name: 'raw expand in read-writes mode', access: { settings: {}, rawApi: 'read-writes' }, steps: [...expandReads,
    ...expands.slice(0, 4).map(url => ({ args: ['api', 'post', '/$batch', '--body', JSON.stringify({ requests: [{ id: '1', method: 'GET', url }] })] }))] },
  { name: 'hunting', access: { settings: security }, steps: [...huntingAdmitted, ...huntingRefused].map(hunt) },
  { name: 'hunting without the security pack', access: { settings: {} }, steps: [hunt(huntingAdmitted[0]!)] },
  { name: 'blocked flags and commands', access: { settings: mail }, steps: [{ args: ['mail', 'message', 'list', '--mailbox', mailbox, '--scopes', 'Mail.Read'] }, { args: ['entra', 'user', 'list', '--profile', 'other'] },
    { args: ['update'] }, { args: saveArgs }] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['entra', 'group', 'member', 'add', '--help'] }, { args: ['api', 'get', '--help'] }, { args: ['api', 'post', '--help'] },
    { args: ['entra', 'conditional-access', 'policy', 'update', '--help'] }] },
]

/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse of a request to Graph or prints a value 0.1 hid. */
const text = (from: string, to: string, value: string) => { expect(value).toContain(from); return value.replace(from, to) }
const replaced = (steps: Record<number, [string, string][]>) => (recorded: Observation[]) => recorded.map((o, i) => !steps[i] || o.outcome !== 'ran' ? o
  : { ...o, stdout: steps[i]!.reduce((t, [from, to]) => text(from, to, t), o.stdout) })
const roleAssignable: [string, string] = ['\\"displayName\\":\\"Staff\\"}', '\\"displayName\\":\\"Staff\\",\\"roleAssignable\\":false}']
const sensitiveExpand = (recorded: Observation[]) => recorded.map(o => o.outcome === 'ran' && o.stdout.startsWith('error: Sensitive relationships cannot be expanded\n') ? { outcome: 'refused' as const, code: 'INVALID_INPUT', requests: [] } : o)
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // The member add preview names the group's role-assignable state, which 0.1 checked without printing.
  // 0.2 renamed --acknowledge-lockout-risk, and Artium holds back its replacement, so the acknowledged update is refused before anything is sent.
  'listed writes preview and execute': recorded => replaced({ 0: [roleAssignable] })(recorded).map((o, i) => i === 5 ? { outcome: 'refused', code: 'INVALID_INPUT', requests: [] } : o),
  'write for a role without writes': replaced({ 0: [roleAssignable] }),
  // 0.1 refused a role-assignable group outright. 0.2 previews it with a risk digest and refuses execution without one, and Artium holds back the flag that would pass the digest.
  'role-assignable group': recorded => recorded.map((o, i) => i > 1 ? o : expect.objectContaining({ outcome: 'ran', exitCode: i, requests: expect.not.arrayContaining([expect.objectContaining({ method: expect.not.stringMatching(/^GET$/) })]),
    stdout: expect.stringContaining(i ? 'code: RISK_ACK_REQUIRED' : 'riskAcknowledgement: <hex>') }) as Observation),
  // Artium keeps the 0.1 refusal of mail and file expansions, which 0.2 allows with the mail pack or the files area that read-writes mode adds.
  'raw expand with the mail pack': sensitiveExpand,
  'raw expand in read-writes mode': sensitiveExpand,
  // Artium keeps the 0.1 hunting grammar itself, so a query outside it is refused before the tool starts, and a line comment reaches Graph as written instead of as a space.
  hunting: recorded => recorded.map((o, i) => i >= huntingAdmitted.length ? { outcome: 'refused', code: 'INVALID_INPUT', requests: [] }
    : o.outcome !== 'ran' || i !== 3 ? o : { ...o, requests: o.requests.map(r => ({ ...r, body: text('DeviceEvents  \\n', 'DeviceEvents // a line comment\\n', r.body) })) }),
  'agent-visible help': replaced({
    1: [['Add one user to a non-role-assignable security or Microsoft 365 group (WRITE-01). User members need D/A GroupMember.ReadWrite.All; delegated callers additionally need a groups role such as Groups Administrator. Role-assignable, dynamic and distribution groups are refused before sending; an already-member user is a no-op\n',
      'Add one user to a security or Microsoft 365 group (WRITE-01). User members need D/A GroupMember.ReadWrite.All; delegated callers additionally need a groups role such as Groups Administrator. A role-assignable group, or one Graph does not describe, previews a warning and needs --acknowledge-risk with the preview digest. Graph also requires RoleManagement.ReadWrite.Directory and Privileged Role Administrator for it. Dynamic and distribution groups are refused before sending; an already-member user is a no-op\n'],
      ['to confirm this access change\n', "to confirm this access change\n--acknowledge-risk <digest>: Required with --execute when the group is role-assignable or Graph does not say: repeat the preview's riskAcknowledgement digest\n"]],
    4: [['--acknowledge-lockout-risk: Required with --execute when the preview reports elevated lockout risk', "--acknowledge-risk <digest>: Required with --execute when the preview reports elevated or critical lockout risk: repeat the preview's riskAcknowledgement digest"]] }),
}

// 0.2 allows everything a profile leaves out unless the run is hosted, so Artium now passes the 0.1 defaults whenever the settings have none.
const defaults = { enabledPacks: ['entra'], preview: false, sensitiveAreas: [], rawBatch: false, writes: { allowWrites: false, operations: [] } }
const withDefaults = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profiles = (file as { profiles?: Record<string, Record<string, unknown>> }).profiles
  return [name, profiles ? { ...(file as object), profiles: Object.fromEntries(Object.entries(profiles).map(([key, profile]) => [key, { ...defaults, ...profile }])) } : file]
})) })) }

// The tool prints its own start command in help suggestions. Recordings keep the command name, not this machine's paths.
const local = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: o.stdout.replace(/\S+ '[^']*\/dist\/bin\/mg-axi\.js'/g, 'mg-axi'), stderr: o.stderr.replace(/\S+ '[^']*\/dist\/bin\/mg-axi\.js'/g, 'mg-axi') }
const localAll = (observed: Record<string, Observation[]>) => Object.fromEntries(Object.entries(observed).map(([name, steps]) => [name, steps.map(local)]))

const credential = { mode: 'application', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', auth: 'client-secret', clientSecret: 'CANARY-mg-secret' }
let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'mg-axi', adapter: (source, writeLog) => createMgAdapter(source, writeLog, profile), bin: 'dist/bin/mg-axi.js', transport: 'test/fake-service/mg-transport.mjs', vendor, credential })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned mg-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = localAll(await harness.observe(cases)), earlier = earlierRecording('mg-axi')
  if (record('mg-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(withDefaults))])))
}, 600_000)

test('re-pinned mg-axi prints no returned value the earlier version hid', async () => {
  const surfaces: Record<string, ParityCase> = {
    'named read': { name: 'hidden named read', access: { settings: {} }, steps: hiddenChunks.map((_, i) => ({ args: ['entra', 'user', 'show', '--id', hiddenId(i), '--full'] })) },
    'mail read': { name: 'hidden mail read', access: { settings: mail }, steps: hiddenChunks.map((_, i) => ({ args: ['mail', 'message', 'show', '--mailbox', mailbox, '--id', hiddenId(i), '--full'] })) },
    'raw read': { name: 'hidden raw read', access: { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: hiddenChunks.map(() => ({ args: ['api', 'get', '/users'] })) },
    'write error': { name: 'hidden write error', access: { settings: writes(['entra.user.revokeSessions']) }, steps: hiddenChunks.flatMap((_, i) => {
      const args = ['entra', 'user', 'revoke-sessions', '--user', hiddenId(i)]; return [{ args }, confirmed(args, hiddenId(i))] }) },
    'raw write error': { name: 'hidden raw write error', access: { settings: {}, rawApi: 'read-writes' }, steps: hiddenChunks.map((_, i) => ({ args: ['api', 'post', `/users/${hiddenId(i)}/revokeSignInSessions`] })) },
  }
  for (const status of [401, 403]) {
    surfaces[`named read ${status}`] = { ...surfaces['named read']!, name: `hidden named read ${status}` }
    surfaces[`raw read ${status}`] = { name: `hidden raw read ${status}`, access: { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: hiddenChunks.map((_, i) => ({ args: ['api', 'get', `/users/${hiddenId(i)}`] })) }
    surfaces[`write error ${status}`] = { ...surfaces['write error']!, name: `hidden write error ${status}` }
    surfaces[`raw write error ${status}`] = { ...surfaces['raw write error']!, name: `hidden raw write error ${status}` }
  }
  const observed: Record<string, Observation[]> = {}
  for (const [surface, c] of Object.entries(surfaces)) {
    hiddenRaw.next = surface === 'raw read' ? 0 : -1
    const status = Number(/ (40[13])$/.exec(surface)?.[1] ?? 0)
    hiddenStatus.read = status && surface.includes('read') ? status : 200
    hiddenStatus.write = status && surface.includes('write') ? status : 400
    const steps = localAll(await harness.observe([c]))[c.name]!
    observed[surface] = surface.startsWith('write error') ? steps.filter((_, i) => i % 2) : steps
  }
  hiddenRaw.next = -1
  Object.assign(hiddenStatus, { read: 200, write: 400 })
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('mg-axi')
  if (!earlier) { recordHiddenFields('mg-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('mg-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 600_000)

test('re-pinned mg-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('mg-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'mg-axi')
  expect(profile.fields()).toEqual(before.fields())
  for (const v of [credential, { ...credential, showSecrets: true }, { ...credential, showSecrets: false }, { ...credential, writes: { allowWrites: true } }, { ...credential, writes: { allowWrites: true, operations: [] } },
    { ...credential, writes: { allowWrites: true, operations: ['mail.attachment.save'] } }, { ...credential, rawWrites: true }, { ...credential, rawBatch: true }, { ...credential, sensitiveAreas: ['files'] },
    { ...credential, preview: true }, { ...credential, enabledPacks: ['mail'] }, { ...credential, enabledPacks: ['entra', 'mail'] }, { mode: 'delegated', tenantId: credential.tenantId, clientId: credential.clientId }])
    expect(profile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})

test('re-pinned mg-axi serves agents the skill text of the recorded earlier version', () => {
  const version = JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string
  const served = loadToolSkill('mg-axi', join(pkg, 'skills/mg-axi/SKILL.md')).replaceAll(`/blob/v${version}/`, '/blob/v<version>/'), recorded = join(process.cwd(), 'test/pin-parity/mg-axi.skill.md')
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
