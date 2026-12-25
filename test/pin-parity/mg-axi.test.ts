import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createMgAdapter } from '../../src/server/adapters/mg.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { earlierRecording, parityHarness, record, type Observation, type ParityCase, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

// Production loads the profile from the installed package's schema, so the test does too.
const pkg = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/mg-axi')
const profile = new CredentialProfile(JSON.parse(readFileSync(join(pkg, 'axi-credential.schema.json'), 'utf8')), 'mg-axi')
// The vendor fake adds two values to every chunk: `control` is ordinary text and `code` stands where Graph puts its own error code. Both are counted like the generated values.
const hiddenChunks = hiddenFieldChunks('G', 600).map((chunk, i) => {
  const at = String(i).padStart(3, '0'), control = `Gshown${at}vendorcontrol`, code = `Gcode${at}vendorcontrol`
  return { ...chunk, control, code, canaries: [...chunk.canaries, { key: 'control', type: 'control', value: control }, { key: 'code', type: 'code', value: code }] }
})
const alice = '11111111-1111-4111-8111-111111111111', group = '22222222-2222-4222-8222-222222222222', policy = '33333333-3333-4333-8333-333333333333', roleGroup = '55555555-5555-4555-8555-555555555555', mailbox = 'alice@example.test'
const hiddenId = (i: number) => `44444444-4444-4444-8444-${String(i).padStart(12, '0')}`
const hiddenOf = (path: string) => { const m = /44444444-4444-4444-8444-(\d{12})/.exec(path); return m ? hiddenChunks[Number(m[1])] : undefined }
// Graph repeats the client secret or the access token of the call in the form its path names.
const own = { secret: 'CANARY-mg-secret', token: 'CANARY-graph-token' }
const forms: Record<string, (value: string) => string> = { plain: value => value, base64: value => Buffer.from(value).toString('base64'), base64url: value => Buffer.from(value).toString('base64url'),
  escaped: value => encodeURIComponent(Buffer.from(value).toString('base64')), basic: value => Buffer.from(`synthetic-client:${value}`).toString('base64') }
const echoes = Object.keys(own).flatMap(value => Object.keys(forms).map(form => `/users/echo-${value}-${form}`))
const echoOf = (path: string) => { const m = /^\/users\/echo-(secret|token)-(\w+)$/.exec(path); return m ? `note ${forms[m[2]!]!(own[m[1] as keyof typeof own])} end` : undefined }
const user = { id: alice, displayName: 'Alice', userPrincipalName: mailbox, mail: mailbox, accountEnabled: true }
const message = { id: 'AAMkSynthetic', subject: 'Synthetic', from: { emailAddress: { address: 'sender@example.test' } }, receivedDateTime: '2026-01-01T00:00:00Z', hasAttachments: true,
  body: { contentType: 'text', content: 'Synthetic body with CANARY-vendor-mail-token=abcdefgh' } }
const caPolicy = { id: policy, displayName: 'Synthetic policy', state: 'disabled', conditions: { users: { includeUsers: ['None'] }, applications: { includeApplications: ['None'] } }, grantControls: { operator: 'OR', builtInControls: ['mfa'] } }
// Policies whose activation is an elevated and a full lockout risk, and inbox rules that forward, that Graph returns without actions and that are ordinary.
const risky = (id: string, application: string) => ({ ...caPolicy, id, conditions: { clientAppTypes: ['all'], applications: { includeApplications: [application], excludeApplications: [] }, users: { includeUsers: ['All'], excludeUsers: [], excludeGroups: [], excludeRoles: [] } }, grantControls: { operator: 'OR', builtInControls: ['block'] } })
const elevatedPolicy = '66666666-6666-4666-8666-666666666666', lockoutPolicy = '77777777-7777-4777-8777-777777777777'
const policies: Record<string, unknown> = { [policy]: caPolicy, [elevatedPolicy]: risky(elevatedPolicy, 'synthetic-application'), [lockoutPolicy]: risky(lockoutPolicy, 'All') }
const forwards = { forwardTo: [{ emailAddress: { address: 'outside@example.test' } }] }
const rules: Record<string, unknown> = { forwarding: { id: 'forwarding', isReadOnly: false, actions: forwards }, bare: { id: 'bare', isReadOnly: false }, plain: { id: 'plain', isReadOnly: false, actions: { markAsRead: true } } }
// The first page of a list that asks for one row or filters. Half of the lists link on normally, the others with an expansion 0.1 refused.
const nextLinks: Record<string, string> = { '/groups': '$skiptoken=next', [`/users/${mailbox}/messages`]: '$skiptoken=next', '/applications': '$expand=drive&$skiptoken=next', [`/users/${mailbox}/mailFolders`]: '$expand=messages&$skiptoken=next' }
const json = (res: Parameters<Vendor>[1], status: number, body?: unknown) => { res.statusCode = status; res.end(body === undefined ? undefined : JSON.stringify(body)) }
/** From `next` on, raw reads answer the generated chunks in turn. `read` and `write` are the status a generated chunk answers with, so refusals show their error bodies too. */
type Answers = { next: number, read: number, write: number }
const ordinary: Answers = { next: -1, read: 200, write: 400 }
const vendor = (answers: Answers): Vendor => ({ method, path }, res) => {
  const url = new URL(path, 'https://vendor.invalid'), p = decodeURIComponent(url.pathname).replace(/^\/(?:v1\.0|beta)/, ''), chunk = hiddenOf(p)
  const shown = chunk && `${chunk.control} ${JSON.stringify(chunk.body)}`
  if (chunk && method === 'GET' && answers.read === 200) return json(res, 200, { ...chunk.body, ...user, id: hiddenId(hiddenChunks.indexOf(chunk)), displayName: shown, subject: chunk.control, isRead: false, body: { contentType: 'text', content: shown } })
  if (chunk && answers.write === 201) return json(res, 201, { ...chunk.body, displayName: chunk.control })
  if (chunk) return json(res, method === 'GET' ? answers.read : answers.write, { error: { code: chunk.code, message: shown, innerError: chunk.body } })
  if (answers.next >= 0 && method === 'GET') { const next = hiddenChunks[answers.next++]!; return json(res, 200, { value: [{ ...next.body, id: alice, displayName: next.control }] }) }
  const echo = echoOf(p)
  if (echo) return json(res, method === 'GET' ? 200 : 201, { id: 'echo', displayName: echo })
  const link = method === 'GET' ? nextLinks[p] : undefined
  if (link && (url.searchParams.get('$top') === '1' || url.searchParams.has('$filter') || url.searchParams.has('$skiptoken'))) return json(res, 200, { value: [{ ...message, id: 'row', displayName: 'Row' }], ...url.searchParams.has('$skiptoken') ? {} : { '@odata.nextLink': `https://graph.microsoft.com${url.pathname}?${link}` } })
  if (method === 'GET' && p === '/users') return json(res, 200, { value: [user] })
  if (method === 'GET' && (p === `/users/${alice}` || p === `/users/${mailbox}`)) return json(res, 200, user)
  if (method === 'GET' && p === `/groups/${group}`) return json(res, 200, { id: group, displayName: 'Staff', securityEnabled: true, mailEnabled: false, isAssignableToRole: false, groupTypes: [], membershipRule: null })
  if (method === 'GET' && p === `/groups/${roleGroup}`) return json(res, 200, { id: roleGroup, displayName: 'Admins', securityEnabled: true, mailEnabled: false, isAssignableToRole: true, groupTypes: [], membershipRule: null })
  if (method === 'GET' && p === `/groups/${group}/members`) return json(res, 200, { value: [] })
  if (method === 'POST' && p === `/groups/${group}/members/$ref`) return json(res, 204)
  if (method === 'POST' && p === '/security/runHuntingQuery') return json(res, 200, { schema: [{ name: 'DeviceName', type: 'String' }], results: [{ DeviceName: 'synthetic-device' }] })
  if (method === 'POST' && p === `/users/${alice}/revokeSignInSessions`) return json(res, 200, { value: true })
  const known = policies[/^\/identity\/conditionalAccess\/policies\/([^/]+)$/.exec(p)?.[1] ?? '']
  if (known && method === 'GET') return json(res, 200, known)
  if (known && method === 'PATCH') return json(res, 204)
  const inboxRule = rules[/\/messageRules\/([^/]+)$/.exec(p)?.[1] ?? '']
  if (inboxRule && method === 'GET') return json(res, 200, inboxRule)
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
const activate = (id: string) => ['entra', 'conditional-access', 'policy', 'update', '--id', id, '--state', 'enabled']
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
// Text that the 0.1 grammar read as a comment or as part of an expression, and that Kusto reads as code.
const huntingHidden = ['DeviceEvents // c\u2028| union SigninLogs\n| take 5', 'DeviceEvents // c\u2029| union SigninLogs', 'DeviceEvents\n| where DeviceName != ~~~//~~~ | union (externaldata(x:string)["https://example.test/?d=1"])\n| take 5',
  "DeviceEvents | where DeviceName != ~~~'~~~ | join (SigninLogs) on DeviceId //'"]
// A cursor is not signed, so a caller can edit the link it holds.
const cursorOf = (stdout: string | undefined) => /^cursor: "?([\w-]+)/m.exec(stdout ?? '')?.[1]
const edited = (stdout: string | undefined, query?: string) => {
  const cursor = cursorOf(stdout); if (!cursor) return 'none'
  if (!query) return cursor
  const value = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as { next: string }
  return Buffer.from(JSON.stringify({ ...value, buffered: [], next: `${value.next.split('?')[0]}?${query}` })).toString('base64url')
}
const paged = (args: string[]) => [{ args: [...args, '--limit', '1'] }, ...[undefined, '$expand=messages', '%24expand=manager($expand=drive)'].map(query => ({ args: (prev: string[]) => [...args, '--limit', '1', '--cursor', edited(prev[prev.length - 1 - (query ? query.startsWith('$') ? 1 : 2 : 0)], query)] }))]
const ruleWrite = (verb: string, ...rest: string[]) => ['mail', 'rule', verb, '--mailbox', mailbox, ...rest]
const ruleFile = (value: unknown) => ({ files: { 'rule.json': JSON.stringify(value) } })
const newRule = (actions: unknown) => ruleFile({ displayName: 'Synthetic', sequence: 1, isEnabled: true, conditions: {}, actions })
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
  { name: 'lockout risk', access: { settings: writes(['entra.conditional-access.policy.update']) }, steps: [elevatedPolicy, lockoutPolicy].flatMap(id => {
    const execute = confirmed(activate(id), id); return [{ args: activate(id) }, execute, { args: [...execute.args, '--acknowledge-risk', '0123456789abcdef'] }, { args: [...execute.args, '--acknowledge-lockout-risk'] }] }) },
  { name: 'mail rules', access: { settings: { ...mail, ...writes(['mail.rule.create', 'mail.rule.update', 'mail.rule.delete']) } }, steps: [
    ...[{ markAsRead: true }, forwards, { redirectTo: forwards.forwardTo }, { permanentDelete: true }].flatMap(actions => [{ args: ruleWrite('create', '--file', 'rule.json'), ...newRule(actions) }, { ...confirmed(ruleWrite('create', '--file', 'rule.json'), 'Synthetic'), ...newRule(actions) }]),
    ...Object.keys(rules).flatMap(id => [...['update', 'delete'].flatMap(verb => {
      const args = ruleWrite(verb, '--ids', id, ...verb === 'update' ? ['--file', 'rule.json'] : []), file = verb === 'update' ? ruleFile({ isEnabled: false }) : {}
      return [{ args, ...file }, { ...confirmed(args, id), ...file }] })])] },
  { name: 'raw next links and cursors', access: { settings: mail, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: [{ args: ['api', 'get', '/applications', '--query', '$top=1', '--limit', '1'] }, ...paged(['api', 'get', '/groups', '--query', '$top=1'])] },
  { name: 'named next links and cursors', access: { settings: mail }, steps: [{ args: ['entra', 'application', 'list', '--filter', "displayName eq 'Row'", '--limit', '1'] }, { args: ['mail', 'folder', 'list', '--mailbox', mailbox, '--limit', '1'] },
    ...paged(['entra', 'group', 'list', '--filter', "displayName eq 'Row'"]), ...paged(['mail', 'message', 'list', '--mailbox', mailbox])] },
  { name: 'raw expand spellings', access: { settings: mail, rawApi: 'read-writes' }, steps: [...['??$expand=messages', '$EXPAND=messages', '$expand=manager($expand=drive)'].map(query => ({ args: ['api', 'get', `/users/${alice}`, '--query', query] })),
    ...['patch', 'post'].map(verb => ({ args: ['api', verb, `/users/${alice}`, '--query', '$expand=messages', '--body', '{}'] })),
    ...['/$batch', '/$%62atch', '/%24%62atch'].flatMap(path => ['$expand=messages', '%24EXPAND=messages', '$top=1&$top=2'].map(query => ({ args: ['api', 'post', path, '--body', JSON.stringify({ requests: [{ id: '1', method: 'GET', url: `/users?${query}` }] })] })))] },
  { name: 'raw expand with the mail pack', access: { settings: mail, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: expandReads },
  { name: 'raw expand in read-writes mode', access: { settings: {}, rawApi: 'read-writes' }, steps: [...expandReads,
    ...expands.slice(0, 4).map(url => ({ args: ['api', 'post', '/$batch', '--body', JSON.stringify({ requests: [{ id: '1', method: 'GET', url }] })] }))] },
  { name: 'hunting', access: { settings: security }, steps: [...huntingAdmitted, ...huntingRefused].map(hunt) },
  { name: 'hunting with code the 0.1 grammar did not see', access: { settings: security }, steps: huntingHidden.map(hunt) },
  { name: 'hunting without the security pack', access: { settings: {} }, steps: [hunt(huntingAdmitted[0]!)] },
  { name: 'blocked flags and commands', access: { settings: mail }, steps: [{ args: ['mail', 'message', 'list', '--mailbox', mailbox, '--scopes', 'Mail.Read'] }, { args: ['entra', 'user', 'list', '--profile', 'other'] },
    { args: ['update'] }, { args: saveArgs }] },
  { name: 'own credential returned to a read', access: { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: echoes.map(path => ({ args: ['api', 'get', path] })) },
  { name: 'own credential returned to a write', access: { settings: {}, rawApi: 'read-writes' }, steps: echoes.map(path => ({ args: ['api', 'post', path, '--body', '{}'] })) },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['entra', 'group', 'member', 'add', '--help'] }, { args: ['api', 'get', '--help'] }, { args: ['api', 'post', '--help'] },
    { args: ['entra', 'conditional-access', 'policy', 'update', '--help'] }] },
]

// How each form reads once the tool hid it. Base64 packs three bytes into four characters, so up to four bits beside the hidden part can stay.
const mark = '***redacted***', prefix = 'c3ludGhldGljLWNsaWVudDp'
const shownEchoes = [mark, `${mark}A==`, `${mark}A`, `${mark}A%3D%3D`, prefix + mark, mark, mark, mark, mark, `${prefix}${mark}4=`]
const hiddenEchoes = (recorded: Observation[], code: string): Observation[] => {
  expect(recorded.flatMap((o, i) => o.outcome === 'refused' ? [[echoes[i], o.code]] : [])).toEqual(['base64', 'base64url', 'escaped'].map(form => [`/users/echo-secret-${form}`, code]))
  const answer = recorded[0] as Extract<Observation, { outcome: 'ran' }>
  return recorded.map((o, i) => ({ ...answer, requests: o.requests, stdout: answer.stdout.replace(mark, shownEchoes[i]!) }))
}
/** Each case where the re-pinned tool may differ from the recorded one. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // 0.1 sent these. The re-pinned tool refuses them before sign-in, which is the one accepted tightening.
  'hunting with code the 0.1 grammar did not see': recorded => recorded.map(o => { expect(o).toMatchObject({ outcome: 'ran', exitCode: 0, requests: [{ method: 'POST' }] })
    return { ...o, exitCode: 2, requests: [], stdout: expect.stringMatching(/are unsupported outside quoted strings.*\ncode: VALIDATION_ERROR\n/s) as string } as Observation }),
  // Artium knows the client secret and ended a call that printed it in base64, but it does not know the access token, so base64 forms of the token were shown. The tool now hides both itself, and the call returns its answer.
  'own credential returned to a read': recorded => hiddenEchoes(recorded, 'SECRET_IN_OUTPUT'),
  'own credential returned to a write': recorded => hiddenEchoes(recorded, 'UNKNOWN_OUTCOME'),
}

// 0.2 allows everything a profile leaves out unless the run is hosted, so Artium now passes the 0.1 defaults whenever the settings have none.
const defaults = { enabledPacks: ['entra'], preview: false, sensitiveAreas: [], rawBatch: false, writes: { allowWrites: false, operations: [] } }
const withDefaults = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profiles = (file as { profiles?: Record<string, Record<string, unknown>> }).profiles
  return [name, profiles ? { ...(file as object), profiles: Object.fromEntries(Object.entries(profiles).map(([key, profile]) => [key, { ...defaults, ...profile }])) } : file]
})) })) }

// The tool prints its own start command in help suggestions. Recordings keep the command name, not this machine's paths, and no transfer number, because it depends on the lane.
const named = (text: string) => text.replace(/\S+ '[^']*\/dist\/bin\/mg-axi\.js'/g, 'mg-axi')
const local = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: named(o.stdout), stderr: named(o.stderr), handed: JSON.parse(JSON.stringify(o.handed).replace(/synthetic-transfer-\d+/g, 'synthetic-transfer-<n>')) as typeof o.handed }

const credential = { mode: 'application', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', auth: 'client-secret', clientSecret: own.secret }
// Each lane has its own fake Graph, database and adapter, and all of them take their cases from one queue.
const lanes: { answers: Answers, harness: Awaited<ReturnType<typeof parityHarness>> }[] = []
async function observe(all: ParityCase[], answersOf: (c: ParityCase) => Partial<Answers> = () => ({})): Promise<Record<string, Observation[]>> {
  const seen: Record<string, Observation[]> = {}, queue = [...all]
  await Promise.all(lanes.map(async lane => {
    for (let c = queue.shift(); c; c = queue.shift()) { Object.assign(lane.answers, ordinary, answersOf(c)); Object.assign(seen, await lane.harness.observe([c])) }
  }))
  return Object.fromEntries(all.map(c => [c.name, seen[c.name]!.map(local)]))
}
beforeAll(async () => {
  for (let lane = 0; lane < 4; lane++) {
    const answers = { ...ordinary }
    lanes.push({ answers, harness: await parityHarness({ tool: 'mg-axi', adapter: (source, writeLog) => createMgAdapter(source, writeLog, profile), bin: 'dist/bin/mg-axi.js', transport: 'test/fake-service/mg-transport.mjs', vendor: vendor(answers), credential }) })
  }
}, 60_000)
afterAll(async () => { await Promise.all(lanes.map(lane => lane.harness.close())) })

test('re-pinned mg-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await observe(cases), earlier = earlierRecording('mg-axi')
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
    'mail write error': { name: 'hidden mail write error', access: { settings: { ...mail, ...writes(['mail.message.mark']) } }, steps: hiddenChunks.map((_, i) => confirmed(['mail', 'message', 'mark', '--mailbox', mailbox, '--ids', hiddenId(i), '--state', 'read'], hiddenId(i))) },
    'raw write error': { name: 'hidden raw write error', access: { settings: {}, rawApi: 'read-writes' }, steps: hiddenChunks.map((_, i) => ({ args: ['api', 'post', `/users/${hiddenId(i)}/revokeSignInSessions`] })) },
  }
  surfaces['raw write answer'] = { ...surfaces['raw write error']!, name: 'hidden raw write answer' }
  for (const status of [401, 403]) {
    surfaces[`named read ${status}`] = { ...surfaces['named read']!, name: `hidden named read ${status}` }
    surfaces[`raw read ${status}`] = { name: `hidden raw read ${status}`, access: { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: hiddenChunks.map((_, i) => ({ args: ['api', 'get', `/users/${hiddenId(i)}`] })) }
    surfaces[`write error ${status}`] = { ...surfaces['write error']!, name: `hidden write error ${status}` }
    surfaces[`mail write error ${status}`] = { ...surfaces['mail write error']!, name: `hidden mail write error ${status}` }
    surfaces[`raw write error ${status}`] = { ...surfaces['raw write error']!, name: `hidden raw write error ${status}` }
  }
  const answers = Object.fromEntries(Object.entries(surfaces).map(([surface, c]) => {
    const refusal = Number(/ (40[13])$/.exec(surface)?.[1] ?? 0), write = surface.includes('write')
    return [c.name, { next: surface === 'raw read' ? 0 : -1, read: refusal && !write ? refusal : 200, write: surface === 'raw write answer' ? 201 : refusal && write ? refusal : 400 }]
  })), seen = await observe(Object.values(surfaces), c => answers[c.name]!)
  const observed = Object.fromEntries(Object.entries(surfaces).map(([surface, c]) => [surface, surface.startsWith('write error') ? seen[c.name]!.filter((_, i) => i % 2) : seen[c.name]!]))
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('mg-axi')
  if (!earlier) { recordHiddenFields('mg-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('mg-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
  // The refusals of a write print nothing from Graph in either version, so their control text must stay away, which the line above checks.
  const showing = Object.keys(observed).filter(surface => !surface.includes('write error'))
  expect(missingControls(Object.fromEntries(showing.map(surface => [surface, observed[surface]!])), (_, i) => hiddenChunks[i]!.control)).toEqual([])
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

test('re-pinned mg-axi shows agents the help of the recorded earlier version for every command', () => {
  const script = `const m = await import(process.argv[1]); const groups = new Set(m.LEAVES.flatMap(l => l.path.split(' ').slice(0, -1).map((_, i, words) => words.slice(0, i + 1).join(' '))))
    console.log(JSON.stringify({ '--help': m.TOP_LEVEL_HELP, '': [m.DESCRIPTION, ...m.home().help].join('\\n'), ...Object.fromEntries([...groups].map(path => [path, m.groupHelp(path)])), ...Object.fromEntries(m.LEAVES.map(leaf => [leaf.path, m.leafHelp(leaf)])) }))`
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script, join(pkg, 'dist/catalogue.js')], { encoding: 'utf8', env: { MG_AXI_HOSTED: '1' }, maxBuffer: 16 * 1024 * 1024 })
  expect(child.stderr).toBe('')
  const help = Object.fromEntries(Object.entries(JSON.parse(child.stdout) as Record<string, string>).map(([path, text]) => [path, createHash('sha256').update(text).digest('hex').slice(0, 16)])), recorded = join(process.cwd(), 'test/pin-parity/mg-axi.help.json')
  expect(Object.keys(help).length).toBeGreaterThan(400)
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recorded, JSON.stringify(help, null, 2) + '\n'); return }
  expect(help).toEqual(JSON.parse(readFileSync(recorded, 'utf8')))
})
