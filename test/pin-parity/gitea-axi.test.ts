import { readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createGiteaAdapter, giteaProfile } from '../../src/server/adapters/gitea.js'
import { Audit } from '../../src/server/audit/audit.js'
import { earlierRecording, parityHarness, previewField, record, type Access, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const origin = 'https://localhost:46361', token = 'CANARY-gitea-token-0451', repo = 'example/project', base = `/api/v1/repos/${repo}`
const user = { id: 1, login: 'alice', full_name: 'Alice', email: 'alice@example.test' }
const issue = { id: 101, number: 42, title: 'Synthetic issue', body: 'Synthetic body', state: 'open', labels: [], assignees: [], user, comments: 0, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' }
const repository = { id: 10, name: 'project', full_name: repo, owner: user, private: false, default_branch: 'main', permissions: { admin: true, push: true, pull: true } }
const label = { id: 7, name: 'bug', color: 'aabbcc', description: '', exclusive: false, is_archived: false, url: '' }
const file = Buffer.from('synthetic attachment'), asset = { id: 77, uuid: '99999999-9999-4999-8999-999999999999', name: 'build.txt', size: file.length, download_count: 0, created_at: '2026-01-01T00:00:00Z', browser_download_url: `${origin}/attachments/99999999-9999-4999-8999-999999999999` }
const release = { id: 3, tag_name: 'v1', target_commitish: 'main', name: 'v1', body: 'Synthetic notes', draft: false, prerelease: false, created_at: '2026-01-01T00:00:00Z', assets: [asset] }
const json = (res: Parameters<Vendor>[1], status: number, body?: unknown) => { res.statusCode = status; res.end(body === undefined ? undefined : JSON.stringify(body)) }

// Bodies of a refused write. Every one but the first is something other than Gitea's JSON object.
const vendorText = 'VENDOR-refusal-text'
const refusalBodies: Record<string, [string, string]> = { json: ['application/json', JSON.stringify({ message: vendorText })], text: ['text/plain', vendorText], html: ['text/html', `<html>${vendorText}</html>`],
  string: ['application/json', JSON.stringify(vendorText)], cut: ['application/json', `{"message":"${vendorText}`], list: ['application/json', JSON.stringify([{ message: vendorText }])] }
// Texts where one hidden part once uncovered another: a JWT that carries the stored token in base64, and a private key right after AccountKey=.
const claims = Buffer.from(JSON.stringify({ sub: 'claims-of-alice', k: token })).toString('base64url')
const hiddenTexts = { jwt: `CONTROL eyJhbGciOiJIUzI1NiJ9.${claims}.c2lnbmF0dXJlLXBhcnQ END`, 'account key': 'CONTROL AccountKey=-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY----- END',
  known: `CONTROL ${token} https://u:PASSWORD-1@example.test/x?token=QUERY-1&a=1 AccountKey=KEY-1;x END` }
// The own token as Gitea could repeat it, and the text that is left once it is hidden. Up to four bits at an end of the token stay visible.
// Artium's own check finds the first two forms. In the third the token does not start on a three byte boundary, which that check does not look for.
const base64 = Buffer.from(token).toString('base64'), pair = Buffer.from(`bob:${token}`).toString('base64')
const echoes: Record<string, [string, string]> = { base64: [base64, `[REDACTED]${base64.slice(30)}`], base64url: [Buffer.from(token).toString('base64url'), `[REDACTED]${Buffer.from(token).toString('base64url').slice(30)}`], pair: [pair, `${pair.slice(0, 6)}[REDACTED]`] }
const echoComments: Record<string, Record<string, unknown>[]> = {}
const hiddenChunks = hiddenFieldChunks('T', 600)
const control = (i: number) => `CONTROL-chunk-${i}-end`
// While set, the vendor answers the next generated chunk on the marked routes.
const hidden = { next: -1, status: 200 }
// While set, issue 45 has a field more or less than before.
let drift: Record<string, unknown> = {}
let nextLink: string | undefined, labels: Record<string, unknown>[] = [label], comments: Record<string, unknown>[] = []

const vendor = ({ method, path, body }: Parameters<Vendor>[0], res: Parameters<Vendor>[1], actualOrigin: string) => {
  const url = new URL(path, actualOrigin), p = url.pathname, sent = body.startsWith('{') ? JSON.parse(body) as Record<string, unknown> : {}
  const actualAsset = { ...asset, browser_download_url: `${actualOrigin}/attachments/99999999-9999-4999-8999-999999999999` }
  const actualRelease = { ...release, assets: [actualAsset] }
  const refusal = /refuse (\d+) (\w+)/.exec(body)
  if (refusal) { const [type, text] = refusalBodies[refusal[2]!]!; res.setHeader('content-type', type); res.statusCode = Number(refusal[1]); res.end(text); return }
  if (/fail 5\d\d/.test(body)) return json(res, 502, { message: 'Synthetic gateway failure' })
  const echo = /^\/api\/v1\/repos\/example\/echo-([a-z0-9]+)(_masked)?\/(.*)/.exec(p)
  if (echo) {
    const key = `${echo[1]}${echo[2] ?? ''}`, value = `CONTROL ${echoes[echo[1]!]![echo[2] ? 1 : 0]} END`, stored = echoComments[key] ??= []
    if (echo[3] === 'issues/42') return json(res, 200, { ...issue, body: value })
    if (echo[3] === 'labels') return json(res, 500, { message: value })
    if (echo[3] === 'issues/43/comments' && method === 'POST') { const added = { id: 5 + stored.length, user, ...sent }; stored.push(added); return json(res, 201, { ...added, html_url: value, user: { ...user, full_name: value } }) }
    if (echo[3] === 'issues/43/comments') return json(res, 200, stored)
    if (echo[3] === 'issues/43') return json(res, 200, { ...issue, id: 102, number: 43 })
    return method === 'POST' ? json(res, 403, { message: value }) : json(res, 200, [])
  }
  const text = /^\/api\/v1\/repos\/example\/hidden-(\w+)/.exec(p)?.[1]
  if (text) {
    const value = Object.entries(hiddenTexts).find(([name]) => name.replace(' ', '_') === text)![1]
    if (p.endsWith('/issues')) return json(res, 200, [{ ...issue, title: value }])
    if (p.endsWith('/issues/42')) return json(res, 200, { ...issue, body: value })
    if (p.endsWith('/labels')) return json(res, 500, { message: value })
    if (p.endsWith('/pulls/42.diff')) { res.setHeader('content-type', 'text/plain'); res.end(`+${value}\n`); return }
    return json(res, 200, p.endsWith(`/hidden-${text}`) ? repository : [])
  }
  if (hidden.next >= 0 && (p === `${base}/issues/42` || p === `${base}/issues/42/comments` || p === base)) {
    const index = hidden.next, chunk = { ...hiddenChunks[index]!.body, control: control(index) }
    if (hidden.status !== 200) return json(res, hidden.status, { message: `${control(index)} ${JSON.stringify(hiddenChunks[index]!.body).slice(0, 900)}`, ...chunk })
    return json(res, 200, { ...chunk, ...p === base ? repository : p.endsWith('comments') ? { id: 5, body: 'Done', user } : { ...issue, title: control(index), body: JSON.stringify(hiddenChunks[index]!.body.deep) } })
  }
  if (p === `${base}/issues/404`) return json(res, 404, { message: 'Synthetic missing issue' })
  if (p === '/api/v1/version') return json(res, 200, { version: '1.23.4' })
  if (p === '/swagger.v1.json') return json(res, 200, { swagger: '2.0', info: { version: '1.23.4' }, paths: { '/version': {} } })
  if (p === '/api/v1/user') return json(res, 200, user)
  if (p === '/api/v1/repos/search') return json(res, 200, { ok: true, data: [repository] })
  if (p === '/api/v1/user/repos') return json(res, 200, [repository])
  if (p === '/api/v1/settings/api') return json(res, 200, { max_response_items: 50, default_paging_num: 30, default_git_trees_per_page: 1000, default_max_blob_size: 10485760 })
  if (p === base) return json(res, 200, method === 'PATCH' ? { ...repository, ...sent } : repository)
  if (p === `${base}/issues`) { if (nextLink) res.setHeader('link', `<${nextLink.replace(origin, actualOrigin)}>; rel="next"`); return method === 'GET' ? json(res, 200, [issue]) : json(res, 201, { ...issue, id: 102, number: 43, ...sent }) }
  if (p === `${base}/issues/42`) return json(res, 200, { ...issue, ...sent })
  if (p === `${base}/issues/45`) return json(res, 200, { ...issue, id: 105, number: 45, ...drift, ...sent })
  if (p === `${base}/issues/43`) return json(res, 200, { ...issue, id: 102, number: 43 })
  if (p === `${base}/issues/44`) return json(res, 200, { ...issue, id: 104, number: 44, ...sent })
  if (p === `${base}/issues/44/comments`) return json(res, method === 'GET' ? 200 : 201, method === 'GET' ? [] : { id: 6, body: 'Done', user, ...sent })
  if (p === `${base}/issues/42/comments`) { if (method === 'GET') return json(res, 200, comments); const added = { id: 5, body: 'Done', user, ...sent }; comments = [...comments, added]; return json(res, 201, added) }
  if (p === `${base}/labels`) { if (method === 'GET') return json(res, 200, labels); const added = { ...label, ...sent, id: 8 + labels.length }; labels = [...labels, added]; return json(res, 201, added) }
  if (p === `${base}/releases`) return json(res, 200, [actualRelease])
  if (p === `${base}/releases/3` || p === `${base}/releases/tags/v1`) return json(res, 200, actualRelease)
  if (p === `${base}/releases/3/assets`) return json(res, 200, [actualAsset])
  if (p === `${base}/releases/3/assets/77`) return json(res, 200, actualAsset)
  if (p.startsWith('/attachments/')) { res.setHeader('content-type', 'application/octet-stream'); res.end(file); return }
  if (p === `${base}/actions/tasks`) return json(res, 200, { total_count: 1, workflow_runs: [{ id: 5, name: 'build', status: 'success' }] })
  if (/\/actions\/secrets\/REFUSED_\d+$/.test(p) && method === 'PUT') return json(res, Number(p.slice(-3)), { message: vendorText })
  if (/\/actions\/secrets\/\w+$/.test(p)) return json(res, method === 'DELETE' ? 204 : 201)
  if (method === 'GET') return json(res, 200, [])
  if (method === 'DELETE') return json(res, 204)
  json(res, 201, { id: 900, ...sent })
}

const named = (operations: string[]) => ({ writes: { allowWrites: true, operations } })
const create = (title: string, operations = 'issueCreateIssue') => ['issue', 'create', '--repo', repo, '--title', title, '--body', 'Text', '--allow-write', operations]
const comment = (body: string) => ['issue', 'comment', '42', '--repo', repo, '--body', body, '--allow-write', 'issueCreateComment']
const close = (body: string, number = '42') => ['issue', 'close', number, '--repo', repo, '--comment', body, '--allow-write', 'issueEditIssue,issueCreateComment']
const labelCreate = (name: string) => ['label', 'create', '--repo', repo, '--name', name, '--color', 'ff0000', '--allow-write', 'issueCreateLabel']
const retitle = ['issue', 'edit', '45', '--repo', repo, '--title', 'Retitled', '--allow-write', 'issueEditIssue'], missing = ['issue', 'edit', '404', '--repo', repo, '--title', 'Retitled', '--allow-write', 'issueEditIssue']
const secretFile = ['--repo', repo, '--input', 'secret.txt', '--allow-write', 'updateRepoSecret']
const preview = (args: string[]): Step => ({ args: [...args, '--preview'] })
// The first step of a case is its preview, so its confirmation is the one to repeat and to reconcile.
const confirmation = (stdout: string[]) => previewField(stdout.slice(0, 1), 'confirmation')
const confirmed = (args: string[]): Step => ({ args: stdout => [...args, '--confirm', /^[a-f0-9-]{36}$/.test(confirmation(stdout)) ? confirmation(stdout) : '11111111-1111-4111-8111-111111111111'] })
const reconcile: Step = { args: stdout => ['write', 'reconcile', /^[a-f0-9-]{36}$/.test(confirmation(stdout)) ? confirmation(stdout) : '11111111-1111-4111-8111-111111111111'] }
const written = (args: string[]) => [preview(args), confirmed(args), reconcile]

/** Raw writes with the operation the route belongs to, which Artium now names to the tool. */
const rawWrites: [string, string, string, string[]?][] = [['POST', `repos/${repo}/issues`, 'issueCreateIssue', ['--raw-field', 'title=Raw']], ['PATCH', `repos/${repo}/issues/42`, 'issueEditIssue', ['--field', 'state=closed']],
  ['DELETE', `repos/${repo}/labels/7`, 'issueDeleteLabel'], ['DELETE', `/api/v1/repos/${repo}`, 'repoDelete'], ['POST', `repos/${repo}/transfer`, 'repoTransfer', ['--raw-field', 'new_owner=other']],
  ['PUT', `repos/${repo}/topics/x`, 'repoAddTopic'], ['POST', 'orgs', 'orgCreate', ['--raw-field', 'username=synthetic']], ['DELETE', 'user/hooks/7', 'userDeleteHook']]
const rawCall = ([method, path, , extra = []]: typeof rawWrites[number]): Step => ({ args: ['api', method, path, ...extra] })
const rawReads = ['version', '/swagger.v1.json', `repos/${repo}`, `/api/v1/repos/${repo}/issues?state=open&limit=5`, 'user', 'user/repos', 'settings/api', `repos/${repo}/labels`, `repos/${repo}/git/refs/heads/main`, `repos/${repo}/contents/src/main.ts`,
  `repos/${repo}/collaborators`, 'user/emails', 'user/keys', `repos/${repo}/keys`, `repos/${repo}/actions/secrets`, `repos/${repo}/hooks/git`]
const spellings = ['/', '//', '%20', '.json', '?', '??x=1', '?x=1?y=2', ';a', '/.', '/%2e', '?token=x', '#x'].map(form => `repos/${repo}/issues${form}`).concat([`repos//${repo}/issues`, `repos/${repo.replace('/', '%2f')}/issues`, `repos/${repo}/%69ssues`, `//localhost/api/v1/repos/${repo}/issues`, `${origin}${base}/issues`, `REPOS/${repo}/issues`])
/** Every route 0.1 refused as an admin, credential or download route. */
const closedRoutes = ['GET admin/cron', 'POST admin/cron/x', 'GET admin/emails', 'GET admin/hooks', 'POST admin/hooks', 'GET admin/hooks/7', 'DELETE admin/hooks/7', 'PATCH admin/hooks/7', 'GET admin/orgs', 'GET admin/runners/registration-token', 'GET admin/unadopted',
  'POST admin/unadopted/a/b', 'DELETE admin/unadopted/a/b', 'GET admin/users', 'POST admin/users', 'DELETE admin/users/x', 'PATCH admin/users/x', 'POST admin/users/x/badges', 'POST admin/users/x/keys', 'DELETE admin/users/x/keys/7', 'POST admin/users/x/orgs',
  'POST admin/users/x/rename', 'POST admin/users/x/repos', 'GET orgs/x/hooks', 'POST orgs/x/hooks', 'GET orgs/x/actions/runners/registration-token', 'POST repos/migrate', `GET repos/${repo}/archive/main.zip`, `GET repos/${repo}/git/commits/abc.diff`,
  `GET repos/${repo}/hooks`, `POST repos/${repo}/hooks`, `GET repos/${repo}/hooks/7`, `PATCH repos/${repo}/hooks/7`, `GET repos/${repo}/media/a.txt`, `GET repos/${repo}/raw/a.txt`, `GET repos/${repo}/raw/src/a.txt`, `GET repos/${repo}/pulls/42.diff`,
  `POST repos/${repo}/push_mirrors`, `GET repos/${repo}/signing-key.gpg`, 'GET signing-key.gpg', 'GET user/gpg_key_token', 'GET user/actions/runners/registration-token', 'PUT user/actions/secrets/X', 'DELETE user/actions/secrets/X', 'GET user/applications/oauth2',
  'POST user/applications/oauth2', 'GET user/applications/oauth2/7', 'PATCH user/applications/oauth2/7', 'GET user/hooks', 'POST user/hooks', 'GET user/hooks/7', 'GET users/x/tokens', 'POST users/x/tokens', 'DELETE users/x/tokens/7']
const secretInput = { files: { 'secret.json': JSON.stringify({ data: 'CANARY-actions-secret' }) } }
const artifactPath = '/tmp/artium-parity-gitea-artifact.bin'
const downloadArgs = ['release', 'download', '--repo', repo, '--asset-id', '77', '--output', artifactPath, '--', 'v1']
// The tool never overwrites a file, so each download starts without the last one's.
const download: Step = { args: () => { rmSync(artifactPath, { force: true }); return downloadArgs }, artifact: { operation: 'gitea.release.download', selector: `${repo}/v1/77` } }
const stored = (operations: string[], allowWrites = true) => ({ writes: { allowWrites, operations } })
const allRoutes = { get: ['**'], write: ['POST **', 'PATCH **', 'PUT **', 'DELETE **'] }
// Addresses a credential could have been stored with before the save check refused them.
const oddAddresses = [`${origin} `, ` ${origin}`, 'https://loc\talhost:46361', 'https://localhost:46\n361', `${origin}\n`, 'https://@localhost:46361', 'https://:@localhost:46361', `${origin}/`, 'HTTPS://localhost:46361', 'https://LOCALHOST:46361', `${origin}?`, `${origin}#`, 'http://localhost:46361']
const refusals = Object.keys(refusalBodies).map((kind, i) => ({ status: i % 2 ? 401 : 403, kind }))

const cases: ParityCase[] = [
  { name: 'reads with default settings', access: { settings: {} }, steps: [['--repo', repo], ['doctor'], ['repo', 'view', '--repo', repo], ['repo', 'list'], ['issue', 'list', '--repo', repo], ['issue', 'view', '42', '--repo', repo], ['label', 'list', '--repo', repo], ['release', 'list', '--repo', repo],
    ['release', 'view', 'v1', '--repo', repo], ['run', 'list', '--repo', repo], ['pr', 'list', '--repo', repo], ['secret', 'list', '--repo', repo], ['write', 'reconcile', '11111111-1111-4111-8111-111111111111']].map(args => ({ args })) },
  { name: 'listed writes', access: { settings: named(['issueCreateLabel', 'issueCreateComment']) }, steps: written(labelCreate('listed')) },
  { name: 'listed comment', access: { settings: named(['issueCreateLabel', 'issueCreateComment']) }, steps: written(comment('Listed comment')) },
  { name: 'unlisted write', access: { settings: named(['issueCreateComment']) }, steps: written(labelCreate('unlisted')) },
  { name: 'partly listed write', access: { settings: named(['issueCreateComment']) }, steps: written(close('Partly')) },
  { name: 'write settings without a list', access: { settings: { writes: { allowWrites: true } } }, steps: [...written(labelCreate('no-list')), { args: ['issue', 'list', '--repo', repo] }] },
  { name: 'write settings with an empty list', access: { settings: named([]) }, steps: written(labelCreate('empty-list')) },
  { name: 'write settings with a repeated operation', access: { settings: named(['issueCreateLabel', 'issueCreateLabel']) }, steps: written(labelCreate('repeated')) },
  { name: 'writes off', access: { settings: { writes: { allowWrites: false, operations: ['issueCreateLabel'] } } }, steps: written(labelCreate('off')) },
  { name: 'writes removed from the settings', access: { settings: {} }, steps: written(labelCreate('removed')) },
  { name: 'write on a read-only credential', access: { settings: named(['issueCreateLabel']), readOnlyCredential: true }, steps: written(labelCreate('read-only')) },
  { name: 'write for a role without writes', access: { settings: named(['issueCreateLabel']), roleWrites: false }, steps: written(labelCreate('role')) },
  { name: 'credential with its own list', access: { settings: named(['issueCreateLabel', 'issueCreateComment']), credential: stored(['issueCreateLabel']), rawApi: 'read-writes' }, steps: [...written(labelCreate('own-list')), rawCall(rawWrites[0]!)] },
  { name: 'credential whose list lacks the operation', access: { settings: named(['issueCreateLabel', 'issueCreateComment']), credential: stored(['issueCreateComment']), rawApi: 'read-writes' }, steps: [...written(labelCreate('own-other')), rawCall(rawWrites[0]!)] },
  { name: 'credential with writes off', access: { settings: named(['issueCreateLabel']), credential: stored(['issueCreateLabel'], false), rawApi: 'read-writes' }, steps: [...written(labelCreate('own-off')), rawCall(rawWrites[0]!), { args: ['api', 'version'] }] },
  { name: 'credential with an empty list', access: { settings: named(['issueCreateLabel']), credential: stored([]), rawApi: 'read-writes' }, steps: [...written(labelCreate('own-empty')), rawCall(rawWrites[0]!)] },
  { name: 'credential list without write settings', access: { settings: {}, credential: stored(['issueCreateLabel']), rawApi: 'read-writes' }, steps: [...written(labelCreate('own-only')), rawCall(rawWrites[0]!), { args: ['doctor'] }] },
  { name: 'credential without an operation list', access: { settings: named(['issueCreateLabel']), credential: { writes: { allowWrites: true } } }, steps: [preview(labelCreate('own-partial')), { args: ['doctor'] }] },
  { name: 'credential with showSecrets', access: { settings: {}, credential: { showSecrets: true } }, steps: [{ args: ['doctor'] }] },
  { name: 'write settings with showSecrets', access: { settings: { showSecrets: true }, rawApi: 'read', rawRoutes: allRoutes }, steps: [{ args: ['issue', 'view', '42', '--repo', repo] }, { args: ['api', `repos/${repo}/hooks`] }] },
  { name: 'Actions secret', access: { settings: named(['updateRepoSecret']) }, steps: [{ args: ['secret', 'set', 'SYNTHETIC', '--repo', repo, '--input', 'secret.txt', '--allow-write', 'updateRepoSecret', '--preview'], files: { 'secret.txt': 'CANARY-actions-secret' } }] },
  ...[401, 403].map((status): ParityCase => ({ name: `Actions secret refused with ${status}`, access: { settings: named(['updateRepoSecret']), rawApi: 'read-writes', rawRoutes: allRoutes }, steps: [
    { ...preview(['secret', 'set', `REFUSED_${status}`, ...secretFile]), files: { 'secret.txt': 'CANARY-actions-secret' } }, { ...confirmed(['secret', 'set', `REFUSED_${status}`, ...secretFile]), files: { 'secret.txt': 'CANARY-actions-secret' } }, reconcile,
    { args: ['api', 'PUT', `repos/${repo}/actions/secrets/REFUSED_${status}`, '--input', 'secret.json'], ...secretInput }] })),
  // A field that appears or disappears after the preview.
  ...[[{}, { due_date: '2026-02-01T00:00:00Z' }], [{ due_date: '2026-02-01T00:00:00Z' }, {}]].map(([before, after], i): ParityCase => ({ name: `issue that ${i ? 'loses' : 'gains'} a field after the preview`, access: { settings: named(['issueEditIssue']) }, steps: [
    { args: () => { drift = before!; return [...retitle, '--preview'] } }, { args: stdout => { drift = after!; return [...retitle, '--confirm', confirmation(stdout)] } }] })),
  { name: 'write to a missing issue', access: { settings: named(['issueEditIssue']) }, steps: [preview(missing)] },
  { name: 'write to a missing issue with writes off', access: { settings: {} }, steps: [preview(missing)] },
  { name: 'write that Gitea fails', access: { settings: named(['issueCreateIssue']) }, steps: [...written(create('fail 502')), preview(create('fail 502'))] },
  ...refusals.flatMap(({ status, kind }): ParityCase[] => [
    { name: `write refused with ${status} ${kind}`, access: { settings: named(['issueCreateIssue']) }, steps: [...written(create(`refuse ${status} ${kind}`)), confirmed(create(`refuse ${status} ${kind}`)), preview(create(`refuse ${status} ${kind}`))] }]),
  // Each closes its own issue, because an unresolved attempt blocks the next close of the same one.
  ...refusals.slice(0, 2).map(({ status, kind }, i): ParityCase => { const args = close(`later refuse ${status} ${kind}`, ['42', '44'][i]); return { name: `second step refused with ${status} ${kind}`, access: { settings: named(['issueEditIssue', 'issueCreateComment']) }, steps: [...written(args), confirmed(args), preview(args)] } }),
  { name: 'raw reads', access: { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } }, steps: [...rawReads, ...spellings].map(path => ({ args: ['api', path] })) },
  { name: 'raw reads with an empty route list', access: { settings: {}, rawApi: 'read', rawRoutes: { get: [], write: [] } }, steps: [{ args: ['api', 'version'] }, { args: ['api', 'user'] }] },
  { name: 'raw reads without the role grant', access: { settings: {}, rawApi: 'read', roleRawApi: false }, steps: [{ args: ['api', 'version'] }] },
  { name: 'raw API off', access: { settings: named(['issueCreateIssue']) }, steps: [{ args: ['api', 'version'] }, rawCall(rawWrites[0]!)] },
  { name: 'raw writes', access: { settings: {}, rawApi: 'read-writes' }, steps: rawWrites.map(rawCall) },
  { name: 'raw writes with other named writes on', access: { settings: named(['issueCreateLabel']), rawApi: 'read-writes' }, steps: [rawCall(rawWrites[0]!), rawCall(rawWrites[2]!)] },
  { name: 'raw writes with an empty route list', access: { settings: named(['issueCreateIssue']), rawApi: 'read-writes', rawRoutes: { get: [], write: [] } }, steps: [rawCall(rawWrites[0]!)] },
  { name: 'raw writes in read mode', access: { settings: named(['issueCreateIssue']), rawApi: 'read' }, steps: [rawCall(rawWrites[0]!)] },
  { name: 'raw writes on a read-only credential', access: { settings: named(['issueCreateIssue']), rawApi: 'read-writes', readOnlyCredential: true }, steps: [rawCall(rawWrites[0]!)] },
  { name: 'raw writes for a role without writes', access: { settings: named(['issueCreateIssue']), rawApi: 'read-writes', roleWrites: false }, steps: [rawCall(rawWrites[0]!)] },
  { name: 'raw writes that Gitea refuses or fails', access: { settings: {}, rawApi: 'read-writes' }, steps: [...refusals.map(({ status, kind }) => `refuse ${status} ${kind}`), 'fail 502'].map(title => ({ args: ['api', 'POST', `repos/${repo}/issues`, '--raw-field', `title=${title}`] })) },
  { name: 'raw write with a value under a secret name', access: { settings: {}, rawApi: 'read-writes' }, steps: [{ args: ['api', 'POST', `repos/${repo}/issues`, '--input', 'issue.json'], files: { 'issue.json': JSON.stringify({ title: 'Named value', api_key: 'plain-value-77' }) } }] },
  { name: 'pages', access: { settings: {}, rawApi: 'read', rawRoutes: allRoutes }, steps: [...[`${origin}${base}/issues?page=2&limit=5`, `${origin}${base}//issues?page=2`, `${origin}${base}/issues/?page=2`, 'https://other.example.test/api/v1/repos?page=2'].map((link): Step => ({ args: () => { nextLink = link; return ['api', `repos/${repo}/issues?limit=5`] } })),
    { args: () => { nextLink = undefined; return ['api', `repos/${repo}/issues?page=2&limit=5`] } }, { args: ['issue', 'list', '--repo', repo, '--limit', '1'] }] },
  { name: 'raw root', access: { settings: {}, rawApi: 'read-writes', rawRoutes: allRoutes }, steps: ['', '/', '/api', '/api/v1', '/api/v1/', 'swagger.v1.json', '.', '?page=1'].flatMap(path => [{ args: ['api', path] }, { args: ['api', 'POST', path] }]) },
  { name: 'raw write spellings', access: { settings: {}, rawApi: 'read-writes', rawRoutes: allRoutes }, steps: spellings.map(path => ({ args: ['api', 'POST', path, '--raw-field', 'title=Raw'] })) },
  { name: 'raw method forms', access: { settings: {}, rawApi: 'read-writes', rawRoutes: allRoutes }, steps: [['api', '-X', 'POST', `repos/${repo}/issues`, '--raw-field', 'title=Raw'], ['api', '--method=DELETE', `repos/${repo}/labels/7`], ['api', '-X', 'post', `repos/${repo}/issues`], ['api', '--method', '', `repos/${repo}/issues`],
    ['api', '--method=', 'POST', `repos/${repo}/issues`], ['api', '--method', 'GET', 'POST', `repos/${repo}/issues`], ['api', 'HEAD', 'version'], ['api', 'POST', `repos/${repo}/issues`, '--allow-write', 'issueCreateIssue'], ['api', 'POST', `repos/${repo}/issues`, '--preview']].map(args => ({ args })) },
  { name: 'closed raw routes', access: { settings: named(['issueCreateIssue']), rawApi: 'read-writes', rawRoutes: allRoutes }, steps: closedRoutes.map(route => ({ args: ['api', ...route.split(' ')] })) },
  { name: 'writes that set a credential', access: { settings: named(['issueCreateIssue', 'updateRepoSecret']), rawApi: 'read-writes', rawRoutes: allRoutes }, steps: [...['POST admin/users', 'PATCH admin/users/x', 'POST admin/users/x/keys', 'POST repos/migrate', 'PUT user/actions/secrets/X', 'POST user/applications/oauth2', `POST repos/${repo}/hooks`]
    .map(route => ({ args: ['api', ...route.split(' '), '--input', 'secret.json'], ...secretInput })), { args: ['api', 'PATCH', 'user/settings', '--field', 'must_change_password=true'] }, { args: ['api', 'PUT', `repos/${repo}/actions/secrets/X`, '--input', 'secret.json'], ...secretInput }] },
  { name: 'downloads', access: { settings: named(['gitea.release.download']) }, steps: [{ args: downloadArgs }, { args: ['release', 'download', 'v1', '--repo', repo] }, download] },
  { name: 'download without its grant', access: { settings: named(['issueCreateIssue']) }, steps: [download] },
  { name: 'download with writes off', access: { settings: { writes: { allowWrites: false, operations: ['gitea.release.download'] } } }, steps: [download] },
  { name: 'download with a credential list', access: { settings: named(['gitea.release.download']), credential: stored(['issueCreateIssue'], false) }, steps: [download] },
  { name: 'blocked flags and commands', access: { settings: named(['issueCreateIssue']) }, steps: [['setup', 'hooks'], ['setup', 'hooks', '--help'], ['update'], ['capabilities'], ['auth', 'status'], ['profile', 'list'], ['config', 'path'], ['run', 'download', '1', '--repo', repo], ['workflow', 'list'], ['stack', 'list'], ['repo', 'clone', repo],
    ['issue', 'list', '--repo', repo, '--profile', 'other'], ['issue', 'list', '--repo', repo, '--config', '/tmp/x.json'], ['issue', 'list', '--repo', repo, '--show-secrets'], ['pr', 'checkout', '42', '--repo', repo], ['search', 'code', 'x']].map(args => ({ args })) },
  { name: 'agent-visible help', access: { settings: {} }, steps: [['--help'], ['--version'], ['api', '--help'], ['issue', '--help'], ['issue', 'create', '--help'], ['secret', 'set', '--help'], ['write', 'reconcile', '--help'], ['release', 'download', '--help']].map(args => ({ args })) },
  ...Object.keys(hiddenTexts).map((name): ParityCase => { const at = `example/hidden-${name.replace(' ', '_')}`; return { name: `hidden text ${name}`, access: { settings: {} }, steps: [['issue', 'list', '--repo', at], ['issue', 'view', '42', '--repo', at], ['label', 'list', '--repo', at], ['--repo', at], ['pr', 'diff', '42', '--repo', at]].map(args => ({ args })) } }),
  ...Object.keys(echoes).flatMap(form => [form, `${form}_masked`]).map((key): ParityCase => { const at = `example/echo-${key}`, args = ['issue', 'comment', '43', '--repo', at, '--body', 'Echo', '--allow-write', 'issueCreateComment']; return { name: `own token repeated as ${key}`, access: { settings: named(['issueCreateComment']), rawApi: 'read-writes', rawRoutes: allRoutes },
    steps: [...written(args), ...[['issue', 'view', '42', '--repo', at], ['label', 'list', '--repo', at], ['api', `repos/${at}/issues/42`], ['api', 'POST', `repos/${at}/issues/43/comments`, '--raw-field', 'body=Raw'], ['api', 'POST', `repos/${at}/issues`, '--raw-field', 'title=Refused']].map(args => ({ args }))] } }),
  ...oddAddresses.map((address): ParityCase => ({ name: `stored address ${JSON.stringify(address)}`, access: { settings: {}, credential: { origin: address, tokenOrigin: address } }, steps: [{ args: ['issue', 'view', '42', '--repo', repo] }] })),
]

const credential = { origin, tokenOrigin: origin, token }
let harness: Awaited<ReturnType<typeof parityHarness>>
/** What the audit log keeps of each call: how it ended and its error code. */
type Audited = Observation & { audit: string[] }
const audited = new Map<string, string[]>()
beforeAll(async () => {
  const change = Audit.prototype.change
  vi.spyOn(Audit.prototype, 'change').mockImplementation(function (this: Audit, event, mutation) {
    for (const e of [event].flat()) if (['run-terminal', 'raw-api-result', 'denial'].includes(e.event)) audited.set(e.requestId, [...audited.get(e.requestId) ?? [], [e.event, 'outcome' in e ? e.outcome : '', 'errorCode' in e ? e.errorCode ?? '' : ''].join(' ').trim()])
    return change.call(this, event, mutation) as never
  })
  harness = await parityHarness({ tool: 'gitea-axi', adapter: (source, writeLog) => createGiteaAdapter(source, writeLog), bin: 'dist/cli.js', vendor, credential: actualOrigin => ({ ...credential, origin: actualOrigin, tokenOrigin: actualOrigin }), recordedPort: 46361 })
}, 30_000)
afterAll(async () => { await harness?.close(); rmSync(artifactPath, { force: true }) })

// The tool prints its own start command in help and hints. Recordings keep the command name, not this machine's paths.
const local = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, stdout: o.stdout.replace(/[^\s"']*\/dist\/cli\.js/g, 'gitea-axi') }

/** Each place where the re-pinned output may differ from the recorded output. None allows a request 0.1 refused or prints a value it hid. */
const text = (from: string, to: string, value: string) => { expect(value).toContain(from); return value.replace(from, to) }
const replaced = (steps: Record<number, [string, string][]>) => (recorded: Audited[]): Audited[] => recorded.map((o, i) => !steps[i] || o.outcome !== 'ran' ? o
  : { ...o, stdout: steps[i]!.reduce((t, [from, to]) => text(from, to, t), o.stdout) })
const code = (status: number) => status === 401 ? 'AUTH_REQUIRED' : 'PERMISSION_DENIED'
const uncertain = 'code: WRITE_OUTCOME_UNKNOWN', reconcileHint = 'reconcile with gitea-axi write reconcile <uuid>'
const ended = (steps: Record<number, string[]>, change: (recorded: Audited[]) => Audited[] = r => r) => (recorded: Audited[]): Audited[] => change(recorded).map((o, i) => steps[i] ? { ...o, audit: steps[i]! } : o)
const nothingChanged = (o: Audited): Audited => o.outcome !== 'ran' ? o : { ...o, stdout: o.stdout.replace(/^( {2}reason: )"?(.*?)"?$/m, '$1"Gitea refused the write, so nothing changed: $2"') }
const expectedDifferences: Record<string, (recorded: Audited[]) => Audited[]> = {
  // 0.1 reported every failed named write as uncertain. 0.2 says that a refused one changed nothing, and still refuses a repeat. Gitea's own text stays out of both.
  // The audit log no longer calls it an unknown outcome.
  ...Object.fromEntries(refusals.map(({ status, kind }) => [`write refused with ${status} ${kind}`, ended({ 1: [`run-terminal completed ${code(status)}`] }, replaced({
    1: [[uncertain, `code: ${code(status)}`], [`reason: Write may have applied; steps=dispatched; ${reconcileHint}`, `reason: "Gitea refused the write, so nothing changed: HTTP ${status}"`]], 2: [['states[1]: dispatched', 'states[1]: refused']] }))])),
  // Artium's audit log keeps the unknown outcome here, with the new code.
  ...Object.fromEntries(refusals.slice(0, 2).map(({ status, kind }) => [`second step refused with ${status} ${kind}`, ended({ 1: ['run-terminal UNKNOWN_OUTCOME WRITE_INCOMPLETE'] }, replaced({
    1: [[uncertain, 'code: WRITE_INCOMPLETE'], ['"Write may have applied; steps=completed,dispatched;', `"Earlier steps were applied and step 2 was refused (HTTP ${status}). steps=completed,refused;`]], 2: [['states[2]: completed,dispatched', 'states[2]: completed,refused']] }))])),
  // The code and Gitea's reason stay the same. 0.2 adds that nothing changed.
  'raw writes that Gitea refuses or fails': recorded => recorded.map((o, i) => i < refusals.length ? nothingChanged(o) : o),
  // 0.1 ignored an empty --method beside a positional method and sent the write. 0.2 refuses the call.
  'raw method forms': recorded => recorded.map((o, i) => i !== 4 || o.outcome !== 'ran' ? o
    : { ...o, exitCode: 2, requests: [], stdout: 'error:\n  code: USAGE\n  operation: api\n  reason: Choose -X or a positional method once\nhelp: artium-axi gitea-axi api --help\n', audit: ['raw-api-result failure', 'run-terminal completed USAGE'] }),
  // A refused secret write changes like every other refused write. Gitea's text stays out of both.
  ...Object.fromEntries([401, 403].map(status => [`Actions secret refused with ${status}`, ended({ 1: [`run-terminal completed ${code(status)}`] }, recorded => replaced({
    1: [[uncertain, `code: ${code(status)}`], [`reason: Write may have applied; steps=dispatched; ${reconcileHint}`, `reason: "Gitea refused the write, so nothing changed: HTTP ${status}"`]], 2: [['states[1]: dispatched', 'states[1]: refused']] })(recorded).map((o, i) => i === 3 ? nothingChanged(o) : o))])),
  // 0.1 hid returned values by a few field names only. 0.2 also hides a value the caller sent under a secret name, wherever Gitea returns it.
  'raw write with a value under a secret name': replaced({ 0: [['plain-value-77', '"[REDACTED]"']] }),
  // The own token in base64. The case is compared with the one where Gitea sends the text already hidden.
  ...Object.fromEntries(Object.keys(echoes).flatMap(form => [form, `${form}_masked`]).map(key => [`own token repeated as ${key}`, (recorded: Audited[]) => recorded.map((o, i) => i === 7 ? nothingChanged(o) : o)])),
}
/** The recorded case a case is compared with. */
const comparedWith = (name: string): string => name.startsWith('own token repeated as ') && !name.endsWith('_masked') ? `${name}_masked` : name

// 0.2 allows every write a profile leaves out, and it applies the profile setting and the host list to raw writes too.
// So Artium now always hands over a write setting: the stored one, the administrator's grants, nothing for a download, and exactly the admitted operation for a raw write.
const rawOperation = (method: string, path: string) => Object.entries({ [`POST ${base}/issues`]: 'issueCreateIssue', [`PUT ${base}/actions/secrets/X`]: 'updateRepoSecret', [`POST ${base}/issues/43/comments`]: 'issueCreateComment',
  ...Object.fromEntries(rawWrites.map(([m, p, operation]) => [`${m} /api/v1/${p.replace(/^\/(?:api\/v1\/)?/, '')}`, operation])) }).find(([route]) => route === `${method} ${path.split('?')[0]!.replace(/example\/echo-\w+/, repo).replace(/REFUSED_\d+$/, 'X')}`)?.[1]
const withWrites = (o: Audited, access: Access, step: Step): Audited => {
  if (o.outcome !== 'ran') return o
  const settings = access.settings.writes as { allowWrites?: boolean, operations?: string[] } | undefined, sent = o.requests.find(r => r.method !== 'GET')
  const raw = Array.isArray(step.args) && step.args[0] === 'api' && sent ? rawOperation(sent.method, sent.path) ?? 'unknown' : undefined
  return { ...o, handed: o.handed.map(h => ({ environment: { ...h.environment, ...raw ? { GITEA_AXI_HOST_WRITE_OPERATIONS: raw } : {} }, files: Object.fromEntries(Object.entries(h.files).map(([name, content]) => {
    const { profiles, ...rest } = content as { profiles: { artium: Record<string, unknown> } }
    const writes = raw ? { allowWrites: true, operations: [raw] } : step.artifact ? { allowWrites: false, operations: [] } : profiles.artium.writes ?? { allowWrites: settings?.allowWrites === true, operations: settings?.operations ?? [] }
    return [name, { ...rest, profiles: { artium: { ...profiles.artium, writes } } }]
  })) })) }
}

test('re-pinned gitea-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  let run = 0
  const steps = await harness.observe(cases), earlier = earlierRecording('gitea-axi')
  // The harness numbers its calls, and a download is not one of them.
  const observed = Object.fromEntries(cases.map(c => [c.name, steps[c.name]!.map((o, i): Audited => ({ ...local(o), audit: c.steps[i]!.artifact ? [] : audited.get(`synthetic-parity-${run++}`) ?? [] }))]))
  if (record('gitea-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  const recorded = earlier.recording.cases as Record<string, Audited[]>
  // 0.1 printed the token in base64, and Artium's own check then ended the call, for a write that was sent as an unknown outcome.
  for (const form of ['base64', 'base64url']) expect(recorded[`own token repeated as ${form}`]!.map(o => o.outcome === 'refused' ? o.code : o.exitCode)).toEqual([0, 'UNKNOWN_OUTCOME', 0, 'SECRET_IN_OUTPUT', 'SECRET_IN_OUTPUT', 'SECRET_IN_OUTPUT', 'UNKNOWN_OUTCOME', 'UNKNOWN_OUTCOME'])
  expect(JSON.stringify(recorded['own token repeated as pair'])).toContain(pair)
  // A stored showSecrets made the settings invalid. It is now the choice of the "Show secrets" switch, which changes nothing while Restrict commands is on, so the read answers as with default settings.
  const shown = 'write settings with showSecrets', view = cases.find(c => c.name === 'reads with default settings')!.steps.findIndex(step => Array.isArray(step.args) && step.args.join(' ') === `issue view 42 --repo ${repo}`)
  const revision = /\\"revision\\":\d+/, own = revision.exec(JSON.stringify(observed[shown]![0]))![0]
  expect(recorded[shown]![0]).toMatchObject({ outcome: 'refused', code: 'CREDENTIAL_INVALID' })
  recorded[shown]![0] = JSON.parse(JSON.stringify(recorded['reads with default settings']![view]).replaceAll(new RegExp(revision, 'g'), own)) as Audited
  const versioned = (o: Audited): Audited => o.outcome === 'ran' && o.stdout === earlier.recording.version + '\n' ? { ...o, stdout: earlier.version + '\n' } : o
  expect(observed).toEqual(Object.fromEntries(cases.map(c => {
    const before = JSON.parse(JSON.stringify(recorded[comparedWith(c.name)]!).replaceAll('_masked', c.name.endsWith('_masked') ? '_masked' : '')) as Audited[]
    return [c.name, (expectedDifferences[c.name] ?? (r => r))(before.map((o, i) => versioned(withWrites(o, c.access, c.steps[i]!))))]
  })))
}, 900_000)

test('re-pinned gitea-axi prints no returned value the earlier version hid', async () => {
  const get = { settings: {}, rawApi: 'read', rawRoutes: { get: ['**'], write: [] } } as const satisfies Access, write = { settings: {}, rawApi: 'read-writes' } as const satisfies Access
  const surfaces: Record<string, { status: number, access: Access, args: string[] }> = {
    'raw read': { status: 200, access: get, args: ['api', `repos/${repo}`] },
    'named read': { status: 200, access: { settings: {} }, args: ['issue', 'view', '42', '--repo', repo, '--full'] },
    'read error': { status: 500, access: { settings: {} }, args: ['issue', 'view', '42', '--repo', repo] },
    'partial result error': { status: 500, access: { settings: {} }, args: ['--repo', repo] },
    'raw write': { status: 200, access: write, args: ['api', 'POST', `repos/${repo}/issues/42/comments`, '--raw-field', 'body=Raw'] },
    'raw write error': { status: 403, access: write, args: ['api', 'POST', `repos/${repo}/issues/42/comments`, '--raw-field', 'body=Raw'] },
  }
  const observed: Record<string, Observation[]> = {}
  for (const [surface, { status, access, args }] of Object.entries(surfaces)) {
    observed[surface] = []
    for (const index of hiddenChunks.keys()) {
      Object.assign(hidden, { next: index, status })
      const [o] = (await harness.observe([{ name: surface, access, steps: [{ args }] }]))[surface]!
      observed[surface]!.push(o!)
    }
  }
  hidden.next = -1
  expect(missingControls(observed, (_surface, index) => control(index))).toEqual([])
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('gitea-axi')
  if (!earlier) { recordHiddenFields('gitea-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('gitea-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 900_000)

test('re-pinned gitea-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('gitea-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'gitea-axi')
  expect(giteaProfile.fields()).toEqual(before.fields())
  expect(giteaProfile.fields().map(f => f.name)).not.toContain('showSecrets')
  for (const v of [credential, { ...credential, showSecrets: true }, { ...credential, showSecrets: false }, { ...credential, allowInsecureHttp: true }, { ...credential, tokenOrigin: 'https://other.example.test' }, { origin, token },
    ...[{}, { allowWrites: true }, { allowWrites: false }, { operations: [] }, { allowWrites: true, operations: [] }, { allowWrites: true, operations: ['issueCreateIssue'] }, { allowWrites: true, operations: ['x', 'x'] }, { allowWrites: true, operations: [''] },
      { allowWrites: true, operations: ['x'], other: 1 }, { allowWrites: 'true', operations: ['x'] }, null].map(writes => ({ ...credential, writes })), ...oddAddresses.map(address => ({ ...credential, origin: address, tokenOrigin: address }))]) {
    const now = giteaProfile.credentialSchema.safeParse(v), then = before.credentialSchema.safeParse(v)
    expect([now.success, now.error?.issues], JSON.stringify(v)).toEqual([then.success, then.error?.issues])
  }
})
