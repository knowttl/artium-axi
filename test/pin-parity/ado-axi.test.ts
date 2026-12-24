import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import type Database from 'better-sqlite3'
import inventory from '../../tools/inventories/ado-axi.json' with { type: 'json' }
import { adoCredentialSchema, adoProfile, createAdoAdapter } from '../../src/server/adapters/ado.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { replaceRoleAccess, setPersonRole } from '../../src/server/store/role-access.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { FakeTokenTransport } from '../fixtures/azure-token-transport.js'
import { earlierRecording, parityHarness, type Access, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

vi.mock('../../src/server/config.js', async importOriginal => ({ ...await importOriginal<typeof import('../../src/server/config.js')>(), adoPathPrefix: join(process.cwd(), 'libexec/ado-axi') }))
// `delegated` calls the tool with a delegated token in place of the person's own. `level` lets the role model decide, with a role of that level.
type Caller = { delegated?: { readOnly: boolean, tool: Record<string, unknown> }, level?: 'read' | 'write' }
const caller = vi.hoisted(() => ({ next: {} as Caller }))
vi.mock('../fixtures/tokens.js', async importOriginal => {
  const original = await importOriginal<typeof import('../fixtures/tokens.js')>()
  return { ...original, issueTestAccessToken: (db: Database.Database, userId: string) => {
    const { delegated, level } = caller.next
    if (level) {
      const { id } = db.prepare("SELECT id FROM credentials WHERE tool = 'ado-axi'").get() as { id: string }
      db.exec("INSERT INTO roles (id, name) VALUES ('synthetic-level', 'Synthetic Level')")
      replaceRoleAccess(db, 'synthetic-level', { tools: { 'ado-axi': { laterLevel: 'none', rawApi: true, instances: { [id]: level } } }, sshHosts: {} }, null, Date.now())
      setPersonRole(db, userId, { roleId: 'synthetic-level', ruleId: null })
      db.exec("UPDATE access_settings SET access_model = 'final'")
    }
    if (!delegated) return original.issueTestAccessToken(db, userId)
    db.exec("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = '{\"get\":[],\"write\":[]}' WHERE name = 'ado-axi'; UPDATE role_tools SET raw_api = 1, writes = 1 WHERE tool = 'ado-axi'")
    const { readOnly, tool } = delegated, input = { label: 'Synthetic', readOnly, reusable: true, expiresAt: Date.now() + 600_000, scope: { tools: [{ tool: 'ado-axi', ...tool }] } }
    return (exchangeDelegation(db, createDelegation(db, userId, input as Parameters<typeof createDelegation>[2], [createAdoAdapter({ getCredential: async () => credential }) as Adapter<unknown>]).token) as { accessToken: string }).accessToken
  } }
})

const pat = 'CANARYpat+/7Zq9kLmNoPqRsTuVwXyZ0123456789', base64 = (text: string) => Buffer.from(text).toString('base64')
const credential = { org: 'synthetic-org', project: 'Synthetic Project', auth: 'pat', token: pat }
const guid = '22222222-2222-4222-8222-222222222222', approver = '33333333-3333-4333-8333-333333333333'

// Vendor answers. Each holds secrets under a name, in a link and in free text, so a change in what is hidden shows.
const link = 'https://git:CANARY-link-pw@scm.example.test/repo?sig=CANARY-link-sig#CANARY-fragment'
const secretText = `password=CANARY-text-pw ${link} Authorization: Bearer CANARY-text-bearer AccountKey=CANARY-text-key==`
const person = { id: guid, displayName: 'Synthetic Person', uniqueName: 'person@example.test' }
const thing = (id: string | number) => ({ id, name: 'Synthetic', displayName: 'Synthetic', path: '\\Team', type: 'azurerm', status: 'inProgress', state: 'completed', result: 'failed', rev: 3, revision: 3, isReady: true, description: secretText, content: secretText, url: link, remoteUrl: link,
  authorization: { scheme: 'Token', parameters: { apitoken: 'CANARY-endpoint-token' } }, data: { note: 'CANARY-endpoint-data' }, userCapabilities: { HOME: 'CANARY-capability' }, apiKey: 'CANARY-api-key', dbPassword: 'CANARY-db-pw', isSecret: false,
  variables: { region: { value: 'north' }, db: { value: 'CANARY-variable', isSecret: true } }, _links: { web: { href: link } }, artifacts: [{ alias: '_CI', definitionReference: { artifactSourceVersionUrl: { id: link } } }],
  pullRequestId: 42, title: 'Synthetic title', isDraft: false, createdBy: person, sourceRefName: 'refs/heads/topic', targetRefName: 'refs/heads/main', lastMergeSourceCommit: { commitId: 'c0ffee' }, repository: { id: 'r1', name: 'web', project: { id: 'p1', name: 'Synthetic Project' } }, reviewers: [{ ...person, vote: 10 }],
  fields: { 'System.WorkItemType': 'Task', 'System.Title': 'Synthetic item', 'System.State': 'Active', 'System.Description': `<p>${secretText}</p>`, 'System.CommentCount': 1, 'Custom.Password': 'CANARY-field-pw', 'Custom.Note': secretText },
  relations: [{ rel: 'System.LinkTypes.Related', url: 'https://dev.azure.com/synthetic-org/_apis/wit/workItems/8', attributes: { comment: secretText } }], comments: [{ id: 1, text: secretText, content: secretText, author: person, createdBy: person, commentType: 'text' }],
  records: [{ id: 't1', type: 'Task', name: 'Build', state: 'completed', result: 'failed', log: { id: 5 }, issues: [{ type: 'error', message: secretText }] }], workItems: [{ id: 7 }], authenticatedUser: { id: guid, providerDisplayName: 'Synthetic Service', descriptor: 'synthetic' },
  totalTests: 3, passedTests: 1, unanalyzedTests: 2, testCaseTitle: 'Synthetic test', errorMessage: secretText, token: 'repoV2/p1', resource: { type: 'Container', downloadUrl: link, properties: { artifactsize: '14' } }, acesDictionary: { synthetic: { allow: 1, secret: 'CANARY-ace' } }, objectId: 'a'.repeat(40), containerDescriptor: 'aadgp.group', memberDescriptor: 'aad.user', identity: person, user: person })
const answers: Record<string, unknown> = {
  own: { id: 1, note: `plain ${pat} basic ${base64(`:${pat}`)} end`, inner: { [`key ${pat}`]: 'kept' } }, 'own-embedded': { id: 1, note: `with a name ${base64(`user:${pat}`)} and in a JWT eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({ aud: pat })).toString('base64url')}.sig` },
}
// Refusals: the first three digits of the id give the status, the last one the body.
const reason = 'Refused CANARY-refusal'
const bodies = [JSON.stringify({ message: `${reason} ${secretText}`, typeKey: 'SyntheticException' }), `${reason} text ${secretText}`, `<html><body>${reason} html</body></html>`, JSON.stringify(`${reason} string`), `{"message": "${reason} cut`, JSON.stringify([{ message: `${reason} list` }]), JSON.stringify({ message: { reason: `${reason} nested` } }), '',
  JSON.stringify({ message: `${reason} own ${pat} ${base64(`user:${pat}`)} end` }), `${'x'.repeat(380)} ${reason} beyond the cut ${'y'.repeat(200)}`]

const chunkBase = { count: 1, visible: 'shown-control' }
const chunks = hiddenFieldChunks('P', 1200, chunkBase)
// Seeded texts that mix secret names, signatures, keys, tokens, links, JSON and quotes in random order.
function randomTexts(seed: number, amount: number): string[] {
  let state = seed, n = 0
  const random = (size: number) => { state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff; return (state >> 8) % size }, pick = <T>(list: readonly T[]) => list[random(list.length)]!
  const names = ['password', 'dbPassword', 'DB_PASSWORD', 'api-key', 'access_token', 'client.secret', 'sessionToken', 'isSecret', 'credentialType', 'Authorization', 'X-Auth-Token', 'privateKey', 'sig', 'region']
  return Array.from({ length: amount }, () => Array.from({ length: 1 + random(4) }, () => {
    const value = `R${(n++).toString(36)}canary`, name = pick(names), quote = pick(['', '"', "'", '\\"'])
    return pick([`${quote}${name}${quote}${pick([': ', ':', '=', ' = '])}${quote}${value}${quote}`, `sig=${value}`, `AccountName=x;AccountKey=${value}==;EndpointSuffix=y`, `Authorization: ${pick(['Bearer', 'basic', 'Digest'])} ${value}`, `bearer ${value}`, `Basic ${base64(`u:${value}`)}`,
      `eyJhbGciOi.${Buffer.from(JSON.stringify({ a: value })).toString('base64url')}.${value}`, `-----BEGIN PRIVATE KEY-----\n${value}\n-----END PRIVATE KEY-----`, `-----BEGIN RSA PRIVATE KEY-----\n${value}`, `https://u:${value}@host.example.test/p?sig=${value}#token=${value}`,
      JSON.stringify({ [name]: value }), JSON.stringify(JSON.stringify({ [name]: value })), `${name}: |\n  ${value}\n`, value]) + pick([' ', '\n', ',', ';', '&', '}', '"', "'"])
  }).join(''))
}
const texts = randomTexts(20261224, 480), textChunks = Array.from({ length: 8 }, (_, i) => texts.slice(i * 60, (i + 1) * 60))
const withChunk = (n: number) => n >= 500 ? { visible: 'shown-control', ...Object.fromEntries(textChunks[n - 500]!.map((t, i) => [`note_${i}`, t])) } : chunks[n]!.body

const vendor: Vendor = ({ method, path, body }, res) => {
  const [, , , ...rest] = new URL(path, 'https://vendor.invalid').pathname.split('/'), p = decodeURIComponent(rest.join('/')), api = p.slice(Math.max(0, p.indexOf('_apis/')))
  const answer = (status: number, body?: unknown) => { res.statusCode = status; res.end(body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body)) }
  // Ids 8xxxy refuse every request, ids 9xxxy only what follows the reads of a write.
  const refused = /\b([89])(\d{3})(\d)\b/.exec(api)
  if (refused && (refused[1] === '8' || method !== 'GET')) { if (refused[3] === '2') res.setHeader('content-type', 'text/html'); answer(Number(refused[2]), bodies[Number(refused[3])]); return }
  const hidden = /\b70(\d{3})(-error|-text)?\b/.exec(api), generated = hidden && withChunk(Number(hidden[1]))
  if (hidden && generated) {
    const joined = `shown-control\n${Object.values(generated).filter(v => typeof v === 'string').join('\n')}`
    if (hidden[2] === '-error' || method === 'PATCH') { answer(400, { message: joined }); return }
    if (hidden[2] === '-text' || /\/logs\/\d+$/.test(api)) { answer(200, joined); return }
    if (/\/logs$/.test(api)) { answer(200, { value: [{ id: 5 }] }); return }
    answer(200, { ...thing(Number(hidden[1])), ...generated, content: joined, description: joined, fields: { 'System.Title': 'shown-control', 'System.Description': joined, ...generated } }); return
  }
  if (/\/logs$/.test(api)) { answer(200, { value: [{ id: 5 }] }); return }
  if (/\/refs$/.test(api)) { answer(200, { value: method === 'GET' ? [{ name: 'refs/heads/main', objectId: 'b'.repeat(40) }, { name: 'refs/heads/topic', objectId: 'a'.repeat(40) }] : [{ success: true }] }); return }
  if (/\/connectionData$/.test(api)) { answer(200, { authenticatedUser: { id: approver, providerDisplayName: 'Synthetic Service' } }); return }
  if (/\/pullrequests\/\d+$/i.test(api)) { answer(200, { ...thing(42), status: method === 'GET' ? 'active' : (JSON.parse(body) as { status?: string }).status ?? 'active', mergeStatus: 'succeeded' }); return }
  if (/\/logs\/5$/.test(api)) { res.setHeader('content-type', 'text/plain'); answer(200, ['line one', secretText, '-----BEGIN RSA PRIVATE KEY-----', 'CANARY-key-line-1', 'CANARY-key-line-2', '-----END RSA PRIVATE KEY-----', 'last line'].join('\n')); return }
  if (/artifacts$/.test(api) && /format=zip/i.test(path)) { if (path.includes('missing')) { answer(404, bodies[0]); return } res.setHeader('content-type', 'application/zip'); res.end(Buffer.from([0x50, 0x4b, 0x05, 0x06, ...Buffer.from('synthetic zip')])); return }
  const named = answers[api.split('/').at(-1)!]
  if (named) { answer(200, named); return }
  if (/\/pages$/.test(api) && path.includes('New')) { if (method === 'GET') { answer(404, bodies[0]); return } }
  res.setHeader('etag', '"synthetic-etag"')
  if (method === 'DELETE') { answer(204); return }
  const id = /\/(\d+)$/.exec(api)?.[1]
  if (/\/iterations$/.test(api)) { answer(200, { value: [{ id: 1 }] }); return }
  answer(method === 'POST' ? 201 : 200, { ...thing(id ? Number(id) : 7), count: 1, value: [thing(id ? Number(id) : 7)], members: [thing(1)], changeEntries: [{ changeType: 'edit', item: { path: '/src/a.ts' } }], runStatistics: [{ outcome: 'Aborted', count: 1 }] })
}

const steps = (...all: string[][]): Step[] => all.map(args => ({ args }))
const writes = { allowWrites: true }
// Every named write once, from the inventory, so a write without a case fails the coverage check below.
const writeArguments: Record<string, string[]> = {
  'work-item create': ['--type', 'Task', '--title', 'Synthetic', '--description', 'Text', '--parent', '8'], 'work-item update': ['7', '--title', 'Renamed', '--if-rev', '3'], 'work-item delete': ['7', '--if-rev', '3'], 'work-item comment': ['7', 'Synthetic comment'],
  'work-item link add': ['7', '--related', '9'], 'work-item link remove': ['7', '--index', '0', '--if-rev', '3'], 'pr create': ['--repo', 'web', '--source', 'topic', '--target', 'main', '--title', 'Synthetic'], 'pr update': ['42', '--title', 'Renamed'], 'pr complete': ['42', '--squash'], 'pr abandon': ['42'],
  'pr reviewer add': ['42', '--reviewer', approver], 'pr reviewer remove': ['42', '--reviewer', guid], 'pr approve': ['42'], 'pr comment': ['42', '--body', 'Synthetic'], 'pr thread resolve': ['42', '3'], 'pr thread reopen': ['42', '3'], 'pr thread reply': ['42', '3', '--body', 'Synthetic'],
  'pipeline run': ['--pipeline', '7', '--branch', 'main'], 'pipeline create': ['--definition', '{"name":"Synthetic"}'], 'pipeline update': ['7', '--definition', '{"name":"Renamed"}', '--if-rev', '3'], 'pipeline delete': ['7', '--if-rev', '3', '--confirm-delete'], 'pipeline build cancel': ['7'],
  'pipeline build tag add': ['7', '--tag', 'green'], 'pipeline build tag remove': ['7', '--tag', 'green'], 'pipeline folder create': ['--path', '\\New'], 'pipeline folder delete': ['--path', '\\Team', '--confirm-delete'], 'pipeline release create': ['--definition', '7'],
  'repo create': ['--name', 'new'], 'repo update': ['--repo', 'web', '--name', 'renamed'], 'repo delete': ['--repo', 'web', '--confirm-delete'], 'repo import': ['--repo', 'web', '--source-url', 'https://scm.example.test/repo.git'],
  'repo policy create': ['--policy-json', `{"type":{"id":"${guid}"},"isEnabled":true,"isBlocking":true,"settings":{"scope":[]}}`], 'repo policy update': ['7', '--policy-json', '{"isEnabled":false}', '--if-rev', '3'], 'repo policy delete': ['7', '--if-rev', '3', '--confirm-delete'],
  'ref create': ['--repo', 'web', '--name', 'new', '--source', 'main'], 'ref delete': ['--repo', 'web', '--name', 'topic', '--old-object-id', 'a'.repeat(40)], 'wiki page create': ['--wiki', 'w', '--path', '/New', '--content', '# New'], 'wiki page update': ['--wiki', 'w', '--path', '/Home', '--content', '# Home'],
}
const write = (command: string, ...extra: string[]) => [...command.split(' '), ...writeArguments[command]!, ...extra]
// One write per command group, for the settings that decide about all of them alike.
const eachGroup = steps(...['work-item update', 'pr abandon', 'pipeline run', 'repo delete', 'ref create', 'wiki page update'].map(c => write(c)))
const reads = [[], ['doctor'], ['work-item', 'list'], ['work-item', 'get', '7', '--comments', '--relations'], ['work-item', 'link', 'list', '7'], ['work-item', 'link', 'types'], ['query', 'run', guid], ['area', 'list'], ['iteration', 'list'], ['pr', 'list'], ['pr', 'get', '42', '--threads'], ['pr', 'checks', '42'], ['pr', 'diff', '42'],
  ['pr', 'reviewers', '42'], ['pr', 'thread', 'list', '42'], ['pipeline', 'list'], ['pipeline', 'runs'], ['pipeline', 'logs', '7'], ['pipeline', 'logs', '7', '--failed-only', '--tail', '3'], ['pipeline', 'timeline', '7'], ['pipeline', 'folder', 'list'], ['pipeline', 'runs', 'artifact', 'list', '7'], ['test', 'results', '7'], ['repo', 'list'], ['repo', 'branches', 'web'], ['repo', 'file', '/a.md', '--repo', 'web'],
  ['ref', 'list', '--repo', 'web'], ['wiki', 'list'], ['wiki', 'page', 'get', '--wiki', 'w', '--path', '/Home'], ['project', 'list'], ['project', 'show', 'p1']]
const auditReads = [['service-endpoint', 'show', '7', '--full'], ['service-endpoint', 'list', '--fields', 'name,authorization,data,url'], ['variable-group', 'show', '7', '--full'], ['agent', 'show', '7', '--pool', '1', '--full'], ['pool', 'list'], ['queue', 'show', '7'], ['user', 'show', '7', '--full'], ['team', 'list'], ['team', 'member', 'list', '--team', 't'],
  ['security', 'group', 'list'], ['security', 'membership', 'list', '7'], ['security', 'permission', 'list', '--namespace', guid], ['pipeline', 'show', '7', '--full'], ['pipeline', 'variable', 'list', '7'], ['pipeline', 'release', 'show', '7', '--full'], ['pipeline', 'release', 'list'], ['repo', 'show', 'r1', '--full'], ['repo', 'policy', 'show', '7', '--full'], ['service-endpoint', 'show', '84030']]
const rawOn: Pick<Access, 'rawApi'> = { rawApi: 'read-writes' }
const rawBody = ['--body', '{"name":"Synthetic"}']
const rawWrites = steps(...['POST', 'PATCH', 'PUT', 'DELETE'].map(m => ['api', m, '_apis/projects/7', ...rawBody]))
// A token answer is what 0.6.0 refuses outside hosted runs, and OPTIONS what it counts as a write.
const rawRoutes = steps(['api', '_apis/tokens/pats', '-X', 'POST', ...rawBody], ['api', 'POST', '_apis/distributedtask/hubs/build/plans/1/jobs/2/oidctoken', ...rawBody], ['api', 'OPTIONS', '_apis/projects'], ['api', 'HEAD', '_apis/projects'], ['api', '_apis/%2e%2e/projects'], ['api', 'POST', '_apis/%2e%2e/projects', ...rawBody], ['api', '_apis/build/folders/%5CTeam'],
  ['api', '_apis/a%5Cb'], ['api', '_apis/projects', '--host', 'vssps'], ['api', '_apis/projects', '--input', 'x'], ['api', 'POST', '_apis/projects', ...rawBody, '--query', 'a=b'], ['api', 'POST', '_apis/projects'])
const statuses = ['401', '403', '400', '404', '409', '412', '429', '500', '503']
const bodyNumbers = bodies.map((_, i) => i).filter(i => i !== 8)
const servicePrincipal = { auth: 'client-secret', token: undefined, tenantId: '11111111-1111-4111-8111-111111111111', clientId: guid, clientSecret: 'CANARY-client-secret' }
const oddOrgs = ['synthetic-org ', ' synthetic-org', 'synthetic\torg', 'synthetic-org\n', 'https://dev.azure.com/synthetic-org', 'https://dev.azure.com/synthetic-org/ ', 'https://dev.azure.com/synth\tetic-org', 'https://dev.azure.com/synthetic-org\n', 'https://@dev.azure.com/synthetic-org', 'https://:@dev.azure.com/synthetic-org', 'https://user@dev.azure.com/synthetic-org',
  'https://synthetic-org.visualstudio.com', 'https://synthetic-org.visualstudio.com ', 'HTTPS://DEV.AZURE.COM/synthetic-org', 'http://dev.azure.com/synthetic-org', 'https://dev.azure.com:443/synthetic-org', 'https://dev.azure.com/synthetic-org?x=1', 'https://dev.azure.com/synthetic-org/project', 'https://other.example.test/synthetic-org']
const oddProjects = [' Synthetic Project ', 'tab\tproject', 'line\nproject', 'a/../b', '..', '@', 'Projekt-äö', 'a%2Fb', 'a\\b', '-']
const oddTokens = [` ${pat} `, `${pat}\n`, 'CANARY pat with spaces', 'CANARY-tök€n-value', 'CANARY"quoted\\token', 'CANARY%41token', '']

const cases: ParityCase[] = [
  { name: 'reads', access: { settings: {} }, steps: steps(...reads) },
  { name: 'reads of connections, variables and permissions', access: { settings: {} }, steps: steps(...auditReads) },
  ...Object.keys(writeArguments).map((c): ParityCase => ({ name: `allowed ${c}`, access: { settings: writes }, steps: steps(write(c)) })),
  { name: 'writes that end in a refusal by the tool', access: { settings: writes }, steps: steps(['pipeline', 'delete', '7', '--if-rev', '3'], ['repo', 'delete', '--repo', 'web'], write('work-item update', '--fields', 'id').map(a => a === '3' ? '2' : a), ['work-item', 'delete', '7', '--destroy']) },
  { name: 'writes without a setting', access: { settings: {} }, steps: steps(...Object.keys(writeArguments).map(c => write(c))) },
  { name: 'writes switched off', access: { settings: { allowWrites: false } }, steps: eachGroup },
  { name: 'writes on the credential only', access: { settings: {}, credential: writes }, steps: eachGroup },
  { name: 'writes on the settings but off on the credential', access: { settings: writes, credential: { allowWrites: false } }, steps: eachGroup },
  { name: 'writes on a read-only credential', access: { settings: writes, readOnlyCredential: true }, steps: eachGroup },
  { name: 'raw calls with raw API off', access: { settings: writes }, steps: [...steps(['api', '_apis/projects/7']), ...rawWrites] },
  { name: 'raw calls with raw API read', access: { settings: writes, rawApi: 'read' }, steps: [...steps(['api', '_apis/projects/7']), ...rawWrites] },
  { name: 'raw calls with writes off', access: { settings: {}, ...rawOn }, steps: [...steps(['api', '_apis/projects/7', '--full'], ['api', '_apis/projects', '--raw'], ['api', '_apis/projects', '--paginate', '--fields', 'id,name']), ...rawWrites] },
  { name: 'raw calls with writes on', access: { settings: writes, ...rawOn }, steps: rawWrites },
  { name: 'raw calls on a read-only credential', access: { settings: writes, readOnlyCredential: true, ...rawOn }, steps: [...steps(['api', '_apis/projects/7']), ...rawWrites] },
  { name: 'raw calls for a role without raw API', access: { settings: writes, roleRawApi: false, ...rawOn }, steps: [...steps(['api', '_apis/projects/7']), ...rawWrites] },
  { name: 'raw calls outside the configured routes', access: { settings: writes, ...rawOn, rawRoutes: { get: [], write: ['POST _apis/wit/**'] } }, steps: rawWrites },
  { name: 'raw routes and methods', access: { settings: {}, ...rawOn }, steps: rawRoutes },
  { name: 'vendor refuses or fails a named write', access: { settings: writes }, steps: steps(...statuses.map(s => ['work-item', 'update', `9${s}0`, '--title', 'x']), ['pipeline', 'delete', '94030', '--if-rev', '3', '--confirm-delete'], ['repo', 'policy', 'delete', '95030', '--if-rev', '3', '--confirm-delete']) },
  { name: 'vendor refuses a named write with an unusual body', access: { settings: writes }, steps: steps(...['401', '403', '500'].flatMap(s => bodyNumbers.map(b => ['work-item', 'update', `9${s}${b}`, '--title', 'x']))) },
  { name: 'vendor refuses a raw write with an unusual body', access: { settings: {}, ...rawOn }, steps: steps(...['401', '403', '503'].flatMap(s => bodyNumbers.map(b => ['api', 'PATCH', `_apis/projects/9${s}${b}`, ...rawBody]))) },
  { name: 'vendor refuses a read', access: { settings: {}, ...rawOn }, steps: steps(...statuses.map(s => ['work-item', 'get', `8${s}0`]), ['pipeline', 'logs', '84040'], ['wiki', 'page', 'get', '--wiki', '84030', '--path', '/a'], ['api', '_apis/projects/84001', '--raw']) },
  { name: 'network failure', access: { settings: writes, ...rawOn }, steps: steps(['api', '_apis/unreachable'], ['api', 'POST', '_apis/unreachable', ...rawBody], ['repo', 'show', 'unreachable'], ['repo', 'update', '--repo', 'unreachable', '--name', 'x']) },
  { name: 'pipeline artifact download', access: { settings: {} }, steps: steps(['pipeline', 'runs', 'artifact', 'download', '7', '--name', 'drop'], ['pipeline', 'runs', 'artifact', 'download', '7', '--name', 'missing'], ['pipeline', 'runs', 'artifact', 'download', '84030', '--name', 'drop'], ['pipeline', 'runs', 'artifact', 'download', '7', '--name', 'drop', '--out', 'x.zip'], ['pipeline', 'runs', 'artifact', 'download', '7', '--help']) },
  { name: 'service principal', access: { settings: writes, ...rawOn, credential: servicePrincipal }, steps: [...steps([], ['project', 'list'], ['pipeline', 'runs', 'artifact', 'download', '7', '--name', 'drop'], ['work-item', 'update', '94030', '--title', 'x']), ...eachGroup.slice(0, 2), ...rawWrites.slice(0, 1)] },
  { name: 'service principal with writes off', access: { settings: {}, credential: servicePrincipal }, steps: [...steps(['project', 'list']), ...eachGroup.slice(0, 2)] },
  ...oddOrgs.map((org): ParityCase => ({ name: `stored organization ${JSON.stringify(org)}`, access: { settings: {}, credential: { org } }, steps: steps(['project', 'list']) })),
  ...oddTokens.map((token): ParityCase => ({ name: `stored token ${JSON.stringify(token)}`, access: { settings: writes, credential: { token } }, steps: steps(['project', 'list'], ['pr', 'abandon', '42']) })),
  ...oddProjects.map((project): ParityCase => ({ name: `stored project ${JSON.stringify(project)}`, access: { settings: {}, credential: { project } }, steps: steps(['project', 'list'], ['pr', 'list'], ['pipeline', 'show', '7']) })),
  { name: 'stored without a project', access: { settings: {}, credential: { project: undefined } }, steps: steps([], ['project', 'list'], ['pr', 'list']) },
  { name: 'stored with showSecrets', access: { settings: {}, credential: { showSecrets: true } }, steps: steps(['project', 'list']) },
  { name: 'own token in an answer', access: { settings: {}, ...rawOn }, steps: steps(['api', '_apis/x/own']) },
  { name: 'own token in an error', access: { settings: writes }, steps: steps(['work-item', 'get', '84038'], ['work-item', 'update', '95008', '--title', 'x']) },
  { name: 'own token inside longer base64', access: { settings: {}, ...rawOn }, steps: steps(['api', '_apis/x/own-embedded']) },
  { name: 'commands and overrides Artium blocks', access: { settings: writes }, steps: steps(['config', 'list'], ['config', 'init', '--org', 'x'], ['update'], ['work-item', 'attach', '7', '--file', 'x'], ['project', 'list', '--org', 'other'], ['project', 'list', '--profile=other'], ['project', 'list', '--config', 'x'], ['project', 'list', '--show-secrets'], ['effects']) },
  { name: 'agent-visible help', access: { settings: {}, ...rawOn }, steps: steps(['--help'], ...inventory.discovery.commands.map(c => [c, ...c === 'query' ? ['run'] : c === 'area' || c === 'iteration' || c === 'security' ? [...c === 'security' ? ['group'] : [], 'list'] : [], ...['service-endpoint', 'variable-group', 'agent', 'pool', 'queue', 'user', 'team', 'wiki'].includes(c) ? ['list'] : [], '--help']), ['pipeline', 'release', 'create', '--help'], ['api', 'POST', '_apis/x', '--help'], ['--version']) },
]
// Callers other than a person whose old role allows everything, each on its own harness.
const callerCases: [Caller, ParityCase][] = [
  [{ delegated: { readOnly: true, tool: {} } }, { name: 'delegated read-only token', access: { settings: writes, ...rawOn }, steps: [...steps(['project', 'list'], ['api', '_apis/projects/7']), ...eachGroup.slice(0, 2), ...rawWrites.slice(0, 1)] }],
  [{ delegated: { readOnly: false, tool: {} } }, { name: 'delegated token with writes', access: { settings: writes, ...rawOn }, steps: [...steps(['project', 'list']), ...eachGroup.slice(0, 2), ...rawWrites.slice(0, 1)] }],
  [{ delegated: { readOnly: false, tool: { commands: ['api', 'project list'] } } }, { name: 'delegated token with a read grant on raw calls', access: { settings: writes, ...rawOn }, steps: [...steps(['project', 'list'], ['api', '_apis/projects/7']), ...eachGroup.slice(0, 1), ...rawWrites.slice(0, 1)] }],
  [{ level: 'read' }, { name: 'role with read access only', access: { settings: writes, ...rawOn }, steps: [...steps(['project', 'list'], ['api', '_apis/projects/7']), ...eachGroup, ...rawWrites] }],
  [{ level: 'write' }, { name: 'role with write access', access: { settings: writes, ...rawOn }, steps: [...steps(['project', 'list']), ...eachGroup.slice(0, 2), ...rawWrites.slice(0, 1)] }],
]

type Ran = Extract<Observation, { outcome: 'ran' }>
type Difference = (recorded: Observation[], cases: Record<string, Observation[]>) => Observation[]
const swap = (o: Observation, from: string, to: string): Observation => { if (o.outcome !== 'ran' || !o.stdout.includes(from)) throw new Error(`Recorded output lacks ${from}`); return { ...o, stdout: o.stdout.replaceAll(from, () => to) } }
/** Artium now names the write setting on every path: 1 where it already gave the write switch, otherwise 0. */
const named = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, environment: { ...h.environment, ADO_AXI_WRITES: h.environment.ADO_AXI_WRITES ?? '0' } })) }
/** Reads can go out side by side, so their order says nothing. */
const ordered = (o: Observation): Observation => o.requests.every(r => r.method === 'GET' || /_apis\/wit\/(?:wiql|workitemsbatch)/i.test(r.path)) ? { ...o, requests: [...o.requests].sort((a, b) => a.path < b.path ? -1 : 1) } : o
const auditHelp = (o: Observation) => swap(o, 'Secret variables are masked; endpoint authorization, data, URLs, and agent capabilities are withheld, including --full.', 'Secret variables, endpoint authorization, data and URLs, and agent capabilities are shown as ***, including with --full.')
const pipelineHelp = (o: Observation) => swap(auditHelp(o), '  Artifact upload is not exposed: the Build Artifacts create API registers resources, not local file bytes.', '  release create is a write, and non-draft releases may trigger deployments\n  Artifact upload is not exposed: the Build Artifacts create API registers resources, not local file bytes.')
const overviewHelp = (o: Observation) => [['# definition administration (writes default off)', '# definition administration'], ['# Classic releases; create requires writes enabled', '# Classic releases, create is a write'], ['repo create|update|delete|import\n', 'repo create|update|delete|import # all mutations are writes\n']].reduce((x, [from, to]) => swap(x, from!, to!), o)
/** A call Artium refused because the tool printed its own token. The tool hides the token now, so the rest prints. `like` is a step that was handed the same. */
const printsWithoutToken = (o: Observation, code: string, like: Observation | undefined, exitCode: number, stdout: string): Observation => {
  if (o.outcome !== 'refused' || o.code !== code || like?.outcome !== 'ran') throw new Error(`Expected a recorded ${code}`)
  return { outcome: 'ran', exitCode, stdout, stderr: '', requests: o.requests, handed: like.handed }
}
/** Each place where the re-pinned output may differ from the recorded output. None changes what reaches the vendor. */
const expectedDifferences: Record<string, Difference> = {
  // The help says the same in other words. A hosted run hides what it hid before.
  'agent-visible help': recorded => recorded.map((o, i, { length }) => {
    if (i === 0) return overviewHelp(o)
    if (i === length - 1) return swap(o, '0.5.4', installedVersion())
    if (o.outcome !== 'ran') throw new Error('Recorded help was refused')
    return o.stdout.includes('Artifact upload is not exposed') ? pipelineHelp(o) : o.stdout.includes('Secret variables are masked;') ? auditHelp(o) : o
  }),
  'pipeline artifact download': recorded => recorded.map((o, i) => i === 4 ? pipelineHelp(o) : o),
  // The tool hides its own token, so Artium no longer has to refuse the whole answer.
  'own token in an answer': ([o], cases) => [printsWithoutToken(o!, 'SECRET_IN_OUTPUT', cases['own token inside longer base64']![0], 0, 'request:\n  method: GET\n  url: "https://dev.azure.com/synthetic-org/Synthetic%20Project/_apis/x/own?api-version=7.1"\nresponse:\n  id: 1\n  note: plain *** basic *** end\n  inner:\n    "key ***": kept\n')],
  'own token in an error': ([read, sent], cases) => [printsWithoutToken(read!, 'SECRET_IN_OUTPUT', cases.reads![0], 2, 'error: "access denied: Refused CANARY-refusal own *** dXNlcjp***Q== end"\ncode: FORBIDDEN\nhelp[2]: The identity is authenticated but lacks permission for this resource,Check the PAT scopes\n'),
    printsWithoutToken(sent!, 'UNKNOWN_OUTCOME', cases['allowed work-item update']![0], 1, 'error: Refused CANARY-refusal own *** dXNlcjp***Q== end\ncode: API_ERROR\nhelp[1]: HTTP 500 from /synthetic-org/_apis/wit/workitems/95008\n')],
  // 0.5.4 printed the token when it was part of a longer base64 text. This hides more than before.
  'own token inside longer base64': ([o]) => [swap(swap(o!, base64(`user:${pat}`), 'dXNlcjp***Q=='), Buffer.from(JSON.stringify({ aud: pat })).toString('base64url'), 'eyJhdWQiOiJ***SJ9')],
}

const start = (as: Caller = {}) => {
  caller.next = as
  return parityHarness({ tool: 'ado-axi', adapter: source => createAdoAdapter(source, new AzureTokenCache(new FakeTokenTransport())), bin: 'dist/bin/ado-axi.js', transport: 'test/fake-service/ado-parity-transport.mjs', vendor, credential })
}
// Closing one harness restores the mocks of all, so all stay open until the end.
const lanes: Awaited<ReturnType<typeof start>>[] = [], others: typeof lanes = []
beforeAll(async () => {
  for (let i = 0; i < Math.max(2, Math.min(4, Math.floor(availableParallelism() / 3))); i++) lanes.push(await start())
  for (const [as] of callerCases) others.push(await start(as))
}, 60_000)
afterAll(async () => { for (const l of [...lanes, ...others]) await l.close() })
/** Runs the cases across the lanes, each in one piece, and gives them back in their own order. */
async function observe(all: readonly ParityCase[]): Promise<Record<string, Observation[]>> {
  const queue = [...all].sort((a, b) => b.steps.length - a.steps.length), observed: Record<string, Observation[]> = {}
  await Promise.all(lanes.map(async l => { for (let c = queue.shift(); c; c = queue.shift()) Object.assign(observed, await l.observe([c])) }))
  return Object.fromEntries(all.map(c => [c.name, observed[c.name]!]))
}

const recordedPackage = process.env.ARTIUM_PARITY_RECORD_PACKAGE, recordedPath = join(process.cwd(), 'test/pin-parity/ado-axi.recorded.json')
const installedVersion = () => (JSON.parse(readFileSync(join(recordedPackage ?? join(process.cwd(), 'tools/node_modules/@knowttl/ado-axi'), 'package.json'), 'utf8')) as { version: string }).version
const digest = (o: Observation) => createHash('sha256').update(JSON.stringify(o.outcome === 'ran' ? [o.exitCode, o.stdout, o.stderr] : o.code)).digest('hex')

test('every named write has a case', () => {
  expect(Object.keys(writeArguments).sort()).toEqual(inventory.commands.filter(c => c.effect === 'write').map(c => c.command).sort())
})

test('re-pinned ado-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const [own, ...byCaller] = await Promise.all([observe(cases), ...callerCases.map(([, c], i) => others[i]!.observe([c]))]), observed = Object.fromEntries(Object.entries<Observation[]>(Object.assign({}, own, ...byCaller)).map(([name, list]) => [name, list.map(ordered)]))
  if (recordedPackage) { writeFileSync(recordedPath, JSON.stringify({ tool: 'ado-axi', version: installedVersion(), cases: observed }, null, 1) + '\n'); return }
  const { recording } = earlierRecording('ado-axi')!
  expect(installedVersion()).not.toBe(recording.version)
  expect(Object.keys(observed).filter(name => !recording.cases[name])).toEqual([])
  expect(observed).toEqual(Object.fromEntries(Object.entries(recording.cases).map(([name, recorded]) => [name, (expectedDifferences[name] ?? (r => r))(recorded, recording.cases).map(named)])))
}, 300_000)

// Each surface prints generated answers: fields of every type under secret and harmless names, then the random texts.
const surfaceArguments: Record<string, (n: string) => string[]> = {
  'raw read': n => ['api', `_apis/70${n}`, '--full'], 'raw text': n => ['api', `_apis/70${n}-text`, '--raw', '--full'], 'raw error': n => ['api', `_apis/70${n}-error`], 'raw write': n => ['api', 'POST', `_apis/70${n}`, ...rawBody, '--full'],
  'service endpoint': n => ['service-endpoint', 'show', `70${n}`, '--full'], 'variable group': n => ['variable-group', 'show', `70${n}`, '--full'], release: n => ['pipeline', 'release', 'show', `70${n}`, '--full'], 'work item': n => ['work-item', 'get', `70${n}`, '--full'],
  'write error': n => ['work-item', 'update', `70${n}`, '--title', 'x'], 'pipeline log': n => ['pipeline', 'logs', `70${n}`, '--full'],
}
const surfaceIds = [...chunks.map((_, i) => i), ...textChunks.map((_, i) => 500 + i)].map(n => String(n).padStart(3, '0'))
// Surfaces whose counts per value are recorded as well, so a new leak is named.
const counted = ['raw read', 'raw error', 'service endpoint']

test('re-pinned ado-axi prints generated answers exactly as the earlier version, with the same values hidden', async () => {
  const all = Object.entries(surfaceArguments).flatMap(([surface, args]) => surfaceIds.map((n): ParityCase => ({ name: `${surface} ${n}`, access: { settings: writes, ...rawOn }, steps: steps(args(n)) })))
  const observed = await observe(all), surfaces = Object.fromEntries(Object.keys(surfaceArguments).map(surface => [surface, surfaceIds.map(n => observed[`${surface} ${n}`]![0]!)]))
  expect(missingControls(surfaces, () => 'shown-control')).toEqual([])
  const digests = Object.fromEntries(Object.entries(surfaces).map(([surface, list]) => [surface, list.map(digest)]))
  const fields = Object.fromEntries(counted.map(surface => [surface, surfaces[surface]!.slice(0, chunks.length)])), counts = hiddenFieldCounts(fields, chunks), runs = hiddenFieldRuns(surfaces)
  if (recordedPackage) { recordHiddenFields('ado-axi', { version: installedVersion(), runs, counts, digests } as Parameters<typeof recordHiddenFields>[1]); return }
  const before = earlierHiddenFields('ado-axi') as ReturnType<typeof earlierHiddenFields> & { digests: typeof digests }
  expect(before.version).toBe(earlierRecording('ado-axi')!.recording.version)
  expect(Object.values(before.counts['service endpoint']!)).toEqual(expect.arrayContaining([0, 2]))
  expect(newlyShown(before.counts, counts, chunks)).toEqual([])
  expect(runs).toEqual(before.runs)
  expect(digests).toEqual(before.digests)
}, 300_000)

test('the credential form has no showSecrets and refuses it as an unknown field', () => {
  expect(adoProfile.fields().map(f => f.name)).not.toContain('showSecrets')
  expect(adoCredentialSchema.safeParse(credential).success).toBe(true)
  for (const showSecrets of [true, false, 'true']) {
    expect(adoCredentialSchema.safeParse({ ...credential, showSecrets }).success).toBe(false)
    expect(() => adoProfile.parseInput({ ...credential, showSecrets })).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  }
})

test('re-pinned ado-axi serves agents the skill text of the recorded earlier version', () => {
  const served = loadToolSkill('ado-axi', join(recordedPackage ?? join(process.cwd(), 'tools/node_modules/@knowttl/ado-axi'), 'SKILL.md')), recorded = join(process.cwd(), 'test/pin-parity/ado-axi.skill.md')
  if (recordedPackage) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
