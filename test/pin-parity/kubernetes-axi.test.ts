import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createKubernetesAdapter, kubernetesProfile } from '../../src/server/adapters/kubernetes.js'
import type { SecretSource } from '../../src/server/store/secret-source.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { answerAsCluster, refusing } from '../fake-service/kubernetes-cluster.js'
import { earlierRecording, parityHarness, record, type Access, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldKeys, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const pkg = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi')
const recordedFile = (kind: string) => join(process.cwd(), `test/pin-parity/kubernetes-axi.${kind}`)
const token = 'CANARY-kubernetes-token', port = 46372, origin = `https://localhost:${port}`
// A synthetic CA unrelated to the fake cluster. Artium appends its trusted CAs to the saved PEM, so the connection still verifies.
const savedCa = `-----BEGIN CERTIFICATE-----
MIIBmDCCAT+gAwIBAgIUdQi9IaNGY5CPqT2Au51vY8c25CAwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWU3ludGhldGljIHVucmVsYXRlZCBDQTAgFw0yNjEyMjQwNTA3
MDNaGA8yMTI2MTEzMDA1MDcwM1owITEfMB0GA1UEAwwWU3ludGhldGljIHVucmVs
YXRlZCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBCRV6PgDb1VfcKniDEn
+42fbWExW4ONjzeI0vcK7wU/jRuYpZHP2E0Oa9ERpBtHfzGdjoMJMKgBc66yrwaC
2e2jUzBRMB0GA1UdDgQWBBRNADPj9y4A9ajGf+L1gp7MoYZRNDAfBgNVHSMEGDAW
gBRNADPj9y4A9ajGf+L1gp7MoYZRNDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0cAMEQCIAxnIjlWuuWCUZ3OaGJ/NmhEKnYEwvGpmPFuF6trG+pgAiAR/EQ6
YCcCOgYHe3D13NpFf/o6hbG7zlIncM5z485oRA==
-----END CERTIFICATE-----
`
const credential = { origin, auth: 'token', certificateAuthority: savedCa, token, namespace: 'synthetic' }

// Namespaces named `hidden-<n>` answer with the generated chunk n: as an object, in a log line and as the answer of a raw delete.
// In `hiddenrefused-<n>` a refused write carries it, and `hiddenplain-<n>` holds only valid ConfigMap fields for a typed read.
const secretKeys = ['clientKeyData', 'client-key-data', 'certificate-authority-data', '.dockerconfigjson', 'dockerconfigjson', 'stringData', 'binaryData', 'idToken', 'id-token', 'refresh-token', 'bootstrap-token-secret', 'tls.key', 'ca.key', 'DB_PASSWORD', 'AccountKey']
const chunks = hiddenFieldChunks('P', 1500, {}, [...new Set([...hiddenFieldKeys, ...secretKeys])])
const control = (i: number) => `shown-control-${i}`
const vendor: Vendor = (request, response) => {
  const hidden = /^\/api\/v1\/namespaces\/hidden(refused|plain)?-(\d+)\/(configmaps|pods)(?:\/[^/?]+)?(\/log)?/.exec(request.path)
  if (!hidden) { answerAsCluster(request, response, token); return }
  const i = Number(hidden[2]), { body, canaries } = chunks[i]!, metadata = { name: 'settings', namespace: `hidden${hidden[1] ?? ''}-${i}`, uid: '11111111-1111-4111-8111-000000000009', resourceVersion: '7', labels: { control: control(i) } }
  if (hidden[1] === 'refused' && request.method !== 'GET') { response.statusCode = 422; response.end(JSON.stringify({ kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', reason: 'Invalid', code: 422, message: `${control(i)} ${JSON.stringify(body)}` })); return }
  if (hidden[4]) { response.setHeader('content-type', 'text/plain'); response.end(`${control(i)}\n${JSON.stringify(body)}\n${canaries.map(c => `${c.key}: ${c.value}`).join('\n')}\n`); return }
  if (hidden[3] === 'pods') { response.end(JSON.stringify({ kind: 'Pod', apiVersion: 'v1', metadata: { ...metadata, name: 'web' }, spec: { containers: [{ name: 'main', image: 'example.test/web:1' }] }, status: { phase: 'Running' } })); return }
  response.end(JSON.stringify({ ...hidden[1] === 'plain' ? {} : body, kind: 'ConfigMap', apiVersion: 'v1', metadata, data: Object.fromEntries(canaries.filter(c => c.type !== 'number').map(c => [`${c.type}.${c.key}`, c.value])) }))
}

const native = (...args: string[]) => ['native', '--', ...args]
const field = (text: string | undefined, name: string) => new RegExp(`^\\s*${name}: "?([\\w-]+)`, 'm').exec(text ?? '')?.[1] ?? 'none'
/** Prepares, previews and confirms, then asks for the result again and opens the preview after it. */
const workflow = (...mutation: string[]): Step[] => {
  const confirm = (out: string[]) => ['confirm', field(out[0], 'request'), '--digest', field(out[1], 'digest')]
  return [{ args: ['prepare', '--', ...mutation] }, { args: out => ['preview', field(out[0], 'request')] }, { args: confirm }, { args: confirm }, { args: out => ['preview', field(out[0], 'request')] }]
}
const patch = (namespace = 'synthetic') => ['patch', 'configmap', 'settings', '-n', namespace, '--type=merge', '-p', '{"data":{"color":"green","password":"CANARY-caller-value"}}']
const writing: Access = { settings: { allowWrites: true } }
// Empty route lists allow every raw route of the mode.
const anyRoute = { get: [], write: [] }
const rawReads: Access = { settings: {}, rawApi: 'read', rawRoutes: anyRoute }
const rawWrites: Access = { settings: {}, rawApi: 'read-writes', rawRoutes: anyRoute }
const run = (...commands: string[][]): Step[] => commands.map(args => ({ args }))
const nativeWrites = [native(...patch()), native('delete', 'configmap', 'settings', '--wait=false'), native('delete', 'configmaps', '--all', '--wait=false'), native('delete', 'configmaps', '-l', 'app=web', '--wait=false'),
  native('delete', '--raw=/api/v1/namespaces/synthetic/configmaps/settings'), native('create', 'configmap', 'fresh', '--from-literal=color=green'), native('scale', 'deployment', 'web', '--replicas=2'), native('rollout', 'restart', 'deployment/web'),
  native('label', 'configmap', 'settings', 'tier=web')]
const refusals = [...[400, 401, 403, 409, 422].map(code => ['json', code] as const), ...['string', 'list', 'text', 'html', 'cut'].flatMap(format => [403, 409].map(code => [format, code] as const))]
const rawPaths = ['/version', '/api', '/apis', '/api/v1', '/apis/apps/v1', '/api/v1/pods', '/api/v1/namespaces/synthetic/pods', '/api/v1/namespaces/synthetic/configmaps/settings', '/api/v1/namespaces/synthetic/pods/web/log', '/apis/apps/v1/namespaces/synthetic/deployments/web/status',
  '/api/v1/pods?labelSelector=app in (web)', '/healthz', '/livez/ping', '/readyz', '/metrics', '/logs', '/openapi/v2', '/openapi/v3', '/apis/apps', '/api/v1/namespaces/synthetic/secrets', '/api/v1/namespaces/synthetic/secrets/credentials', '/api/v1/namespaces/synthetic/pods/web/exec?command=id', '/api/v1/namespaces/synthetic/pods/web/attach',
  '/api/v1/namespaces/synthetic/pods/web/portforward', '/api/v1/namespaces/synthetic/pods/web/proxy/', '/api/v1/namespaces/synthetic/serviceaccounts/reader/token', '/api/v1/namespaces/synthetic/pods/web/ephemeralcontainers', '/api/v1/watch/pods', '/api/v1/pods?watch=1', '/api/v1/namespaces/synthetic/pods/web/log?follow=true',
  '/api/v1/pods?watch=false&watch=true', '/api/v1/pods?Watch=true', '/api/v1/pods;x', '/api/v1//pods', '/api/v1/../v1/secrets', '/api/v1/namespaces/synthetic/%73ecrets', 'https://other.example.test/api/v1/pods', '//other.example.test/api/v1/pods']
const oddDeletes = ['/api/v1/namespaces/synthetic/configmaps?labelSelector=app in (a, b)', '/apis/x.io/v1/namespaces/n/widgets/a;b', '/api/v1/namespaces/synthetic/configmaps/', '/api/v1/namespaces/synthetic/configmaps/settings/'].map(path => native('delete', `--raw=${path}`))
// Routes that ask for a stream in a repeated or differently spelled parameter, and routes a proxy could read another way.
const streams = ['/api/v1/pods?watch=false&watch=true', '/api/v1/pods?Watch=true', '/api/v1/namespaces/synthetic/pods/web/log?follow=false&follow=true', '/api/v1/namespaces/synthetic/pods/web/log?Follow=true']
const ambiguousDeletes = ['/api/v1/namespaces/synthetic/configmaps;x/settings', '/api/v1/namespaces/synthetic/configmaps/settings/status;x', '/api/v1/namespaces/synthetic/configmaps/settings\t'].map(path => native('delete', `--raw=${path}`))
const impersonation = [['--as=admin'], ['--as='], ['--as=admin', '--as-group=system:masters'], ['--as-uid=1']]
// Odd spellings of the stored origin. Artium accepts only the canonical one.
const oddOrigins = [`${origin} `, ` ${origin}`, `${origin}/`, `https://loc\talhost:${port}`, `https://localhost:46\n372`, `https://@localhost:${port}`, `https://:@localhost:${port}`, `https://user:pw@localhost:${port}`, `HTTPS://localhost:${port}`, `${origin}?x=1`, `${origin}#x`, `http://localhost:${port}`]

const cases: ParityCase[] = [
  { name: 'compact reads', access: { settings: {} }, steps: [...run([], ['version'], ['get', 'pods'], ['get', 'configmaps', '-A'], ['get', 'secrets'], ['get', 'deployments', '-n', 'other', '--selector', 'app=web'], ['describe', 'configmap', 'settings'], ['logs', 'web'],
    ['auth', 'can-i', 'get', 'pods'], ['auth', 'whoami'], ['auth', 'status'], ['doctor'], ['api-resources'], ['api-versions'], ['rollout', 'status', 'deployment/web', '--watch=false'], ['get', 'pods', 'missing'])] },
  { name: 'compact reads with a continue token', access: { settings: {} }, steps: [{ args: ['get', 'configmaps'] }, { args: out => ['get', 'configmaps', '--continue', field(out[0], 'continue')] }, { args: out => ['get', 'pods', '--continue', field(out[0], 'continue')] },
    ...run(['get', 'configmaps', '--continue', 'edited&watch=true'], ['get', 'configmaps', '--continue', Buffer.from('{"v":"meta.k8s.io/v1"}').toString('base64url')])] },
  { name: 'native reads', access: rawReads, steps: run(...['yaml', 'json', 'wide', 'name', 'jsonpath={.data}', 'go-template={{.data.password}}', 'custom-columns=P:.data.password'].map(format => native('get', 'configmap', 'settings', '-o', format)),
    native('get', 'pods', '-o', 'yaml'), native('get', 'pods,configmaps', '-o', 'json'), native('describe', 'configmap', 'settings'), native('logs', 'web'), native('apply', 'view-last-applied', 'configmap', 'settings'), native('auth', 'can-i', 'get', 'pods'), native('version')) },
  { name: 'raw reads', access: rawReads, steps: run(...rawPaths.map(path => native('get', `--raw=${path}`))) },
  { name: 'native reads with raw calls off', access: { settings: {} }, steps: run(native('get', 'pods'), native('get', '--raw=/version')) },
  { name: 'native reads without the role grant', access: { ...rawReads, roleRawApi: false }, steps: run(native('get', 'pods')) },
  { name: 'secret reads', access: rawReads, steps: run(native('get', 'secrets', '-o', 'yaml'), native('get', 'configmaps,secrets', '-o', 'yaml'), native('get', 'secret/credentials'), ['describe', 'secret', 'credentials'], native('describe', 'secrets'), native('apply', 'view-last-applied', 'secret/credentials'), ['get', 'secrets', '-o', 'yaml']) },
  { name: 'other identities and subresources', access: rawWrites, steps: run(...impersonation.flatMap(flags => [native('get', 'pods', ...flags), ['auth', 'can-i', 'get', 'pods', ...flags], native(...patch(), ...flags)]),
    ...['status', 'scale', 'resize', 'ephemeralcontainers', ''].map(sub => native('get', 'deployment', 'web', `--subresource=${sub}`)), native(...patch(), '--subresource=status')) },
  { name: 'blocked commands and flags', access: { ...rawWrites, settings: { allowWrites: true } }, steps: run(['exec', 'web', '--', 'id'], native('exec', 'web', '--', 'id'), native('attach', 'web'), native('port-forward', 'web', '8080'), native('proxy'), native('cp', 'web:/a', 'b'), native('edit', 'configmap', 'settings'), native('config', 'view'),
    native('create', 'token', 'reader'), native('apply', '-f', '/tmp/x.yaml'), native('replace', '--raw=/api/v1/namespaces/synthetic/configmaps/settings', '-f', '-'), native('get', 'pods', '--watch'), native('logs', 'web', '-f'), native('events'), native('wait', 'pod/web', '--for=delete'), ['get', 'pods', '--server=https://other.example.test'], ['get', 'pods', '--token=x'], ['get', 'pods', '--profile', 'other'],
    native('create', 'secret', 'generic', 'fresh', '--from-literal=a=b'), native('delete', 'secrets', '--all', '--wait=false'), native('delete', '--raw=/api/v1/namespaces/synthetic/secrets/credentials'), native('delete', '--raw=/api/v1/namespaces/synthetic/configmaps?watch=1'), native('debug', 'web', '--image=x')) },
  { name: 'native writes', access: rawWrites, steps: run(...nativeWrites) },
  { name: 'native writes with write settings on', access: { ...rawWrites, settings: { allowWrites: true, collectionDelete: true, acquireCredential: true } }, steps: run(...nativeWrites) },
  { name: 'native calls with route lists', access: { ...rawWrites, rawRoutes: { get: ['pods/**'], write: ['DELETE **'] } }, steps: run(native('get', 'pods', 'web'), native('get', 'configmaps'), native('get', '--raw=/api/v1/pods'), nativeWrites[0]!, nativeWrites[4]!) },
  { name: 'native writes in read mode', access: rawReads, steps: run(nativeWrites[0]!, nativeWrites[4]!) },
  { name: 'native writes with raw calls off', access: writing, steps: run(nativeWrites[0]!, nativeWrites[4]!) },
  { name: 'native writes on a read-only credential', access: { ...rawWrites, readOnlyCredential: true }, steps: run(nativeWrites[0]!, nativeWrites[4]!, native('get', 'pods')) },
  { name: 'native writes for a role without writes', access: { ...rawWrites, roleWrites: false }, steps: run(nativeWrites[0]!, nativeWrites[4]!, native('get', 'pods')) },
  { name: 'refused native writes', access: rawWrites, steps: run(...refusals.map(([format, code]) => native(...patch(refusing('write', format, code)))), native(...patch(refusing('write', 'json', 500))), native(...patch(refusing('write', 'json', 503)))) },
  { name: 'refused reads', access: rawReads, steps: ['json', 'text'].flatMap(format => [401, 403, 500].map(code => refusing('read', format, code))).flatMap(ns => run(['get', 'configmaps', '-n', ns], native('get', 'configmap', 'settings', '-n', ns))) },
  { name: 'own token returned in other forms', access: rawReads, steps: run(...['base64url', 'unpadded', 'escaped', 'aligned', 'unsigned'].map(form => native('get', 'configmap', 'settings', '-n', `echo-${form}`, '-o', 'yaml'))) },
  { name: 'own token returned to a write', access: rawWrites, steps: run(...['synthetic', 'echo-base64url'].map(ns => native('delete', `--raw=/api/v1/namespaces/${ns}/configmaps/settings`))) },
  { name: 'refused access review in other commands', access: rawReads, steps: ['json', 'text'].flatMap(format => [401, 403].map(code => refusing('write', format, code))).flatMap(ns => run(['auth', 'can-i', '--list', '-n', ns], native('auth', 'can-i', 'get', 'pods', '-n', ns), native('auth', 'can-i', '--list', '-n', ns))) },
  { name: 'refused access review', access: { settings: {} }, steps: ['json', 'string', 'text', 'html'].flatMap(format => [401, 403].map(code => refusing('write', format, code))).flatMap(ns => run(['auth', 'can-i', 'get', 'pods', '-n', ns])) },
  { name: 'guarded patch', access: writing, steps: workflow(...patch()) },
  { name: 'guarded create', access: writing, steps: workflow('create', 'configmap', 'fresh', '--from-literal=password=CANARY-caller-value') },
  { name: 'guarded delete', access: writing, steps: workflow('delete', 'configmap', 'settings', '--wait=false') },
  { name: 'guarded scale', access: writing, steps: workflow('scale', 'deployment', 'web', '--replicas=2') },
  { name: 'guarded secret patch', access: writing, steps: workflow('patch', 'secret', 'credentials', '--type=merge', '-p', '{"stringData":{"key":"CANARY-caller-value"}}') },
  { name: 'server dry run', access: writing, steps: run(['server-dry-run', '--', ...patch()], ['server-dry-run', '--', ...patch(refusing('write', 'json', 403))], ['server-dry-run', '--', 'delete', 'configmaps', '--all']) },
  { name: 'raw deletes with odd paths', access: rawWrites, steps: run(...oddDeletes) },
  { name: 'refused preparation', access: writing, steps: [401, 403].flatMap(code => ['json', 'text', 'html'].flatMap(format => run(['server-dry-run', '--', ...patch(refusing('write', format, code))], ['prepare', '--', ...patch(refusing('read', format, code))]))) },
  { name: 'guarded bulk delete without its setting', access: writing, steps: run(['prepare', '--', 'delete', 'configmaps', '--all']) },
  { name: 'guarded bulk delete', access: { settings: { allowWrites: true, collectionDelete: true } }, steps: workflow('delete', 'configmaps', '--all', '--wait=false') },
  { name: 'token without its setting', access: writing, steps: run(['prepare', '--', 'create', 'token', 'reader', '--duration=600s']) },
  { name: 'token', access: { settings: { allowWrites: true, acquireCredential: true } }, steps: workflow('create', 'token', 'reader', '--duration=600s') },
  ...[401, 403].map((code): ParityCase => ({ name: `token refused with ${code} as json`, access: { settings: { allowWrites: true, acquireCredential: true } }, steps: workflow('create', 'token', 'reader', '--duration=600s', '-n', refusing('write', 'json', code)) })),
  { name: 'wrong digest and unknown request', access: writing, steps: [{ args: ['prepare', '--', ...patch()] }, { args: out => ['confirm', field(out[0], 'request'), '--digest', 'a'.repeat(64)] }, ...run(['preview', '11111111-1111-4111-8111-111111111111'])] },
  { name: 'writes off in the settings', access: { settings: { allowWrites: false } }, steps: run(['prepare', '--', ...patch()], ['server-dry-run', '--', ...patch()], ['get', 'pods']) },
  { name: 'writes missing from the settings', access: { settings: {} }, steps: run(['prepare', '--', ...patch()], ['get', 'pods']) },
  { name: 'writes only in the credential', access: { settings: {}, credential: { allowWrites: true, collectionDelete: true, acquireCredential: true } }, steps: run(['prepare', '--', ...patch()], ['get', 'pods']) },
  { name: 'partial settings', access: { settings: { collectionDelete: true, acquireCredential: true } }, steps: run(['prepare', '--', ...patch()], ['prepare', '--', 'delete', 'configmaps', '--all'], ['get', 'pods']) },
  { name: 'writes on a read-only credential', access: { ...writing, readOnlyCredential: true }, steps: workflow(...patch()) },
  { name: 'writes for a role without writes', access: { ...writing, roleWrites: false }, steps: workflow(...patch()) },
  ...refusals.map(([format, code]): ParityCase => ({ name: `guarded patch refused with ${code} as ${format}`, access: writing, steps: workflow(...patch(refusing('write', format, code))) })),
  ...[['text', 401], ['uncoded', 401], ['uncoded', 403]].map(([format, code]): ParityCase => ({ name: `guarded patch refused with ${code} as ${format}`, access: writing, steps: workflow(...patch(refusing('write', String(format), Number(code)))) })),
  ...[500, 502, 503, 504].map((code): ParityCase => ({ name: `guarded patch refused with ${code} as json`, access: writing, steps: workflow(...patch(refusing('write', 'json', code))) })),
  ...oddOrigins.map((value): ParityCase => ({ name: `stored origin ${JSON.stringify(value)}`, access: { settings: {}, credential: { origin: value } }, steps: run(['get', 'pods']) })),
  { name: 'stored showSecrets', access: { settings: {}, credential: { showSecrets: false } }, steps: run(['get', 'pods']) },
  { name: 'agent-visible help', access: { ...rawWrites, settings: { allowWrites: true } }, steps: run(['--help'], ['get', '--help'], native('get', '--help'), native('patch', '--help'), ['prepare', '--help'], ['confirm', '--help'], ['preview', '--help'], ['auth', 'can-i', '--help'], native('--help')) },
]

const requestRoot = mkdtempSync(join(tmpdir(), 'artium-parity-requests-'))
/** kubectl reads the API groups in parallel, prints log times, writes restart times in the local time zone, picks watch timeouts and orders event selectors and described ConfigMap keys at random, so these parts are put in one form. */
const discovery = /^\/(?:api|apis|api\/v1|apis\/apps\/v1)(?:\?|$)/
function settled(o: Observation): Observation {
  const requests = o.requests.map(r => ({ ...r, body: r.body.replace(/(?<=restartedAt":")\d{4}-[^"]+/, '<time>'), path: r.path.replace(/fieldSelector=([^&]*)/, (_, selector: string) => `fieldSelector=${selector.split('%2C').sort().join('%2C')}`).replace(/timeoutSeconds=\d+&watch=true/, 'timeoutSeconds=<n>&watch=true') }))
  for (let start = 0; start < requests.length; start++) {
    let end = start; while (end < requests.length && discovery.test(requests[end]!.path)) end++
    if (end > start) { requests.splice(start, end - start, ...requests.slice(start, end).sort((a, b) => a.path.localeCompare(b.path))); start = end }
  }
  const describedKeys = (value: string) => value.replace(/(?<=\nData\n====\n|\\nData\\n====\\n)[^]*?(?=(?:\n|\\n)BinaryData)/, data => data.split(/(?<=\n\n|\\n\\n)(?=[\w.-]+:(?:\n|\\n))/).sort().join(''))
  const text = (value: string) => describedKeys(value).replace(/\b[EWI]\d{4} \d\d:\d\d:\d\d\.\d+ +\d+ /g, '<klog> ').replaceAll(requestRoot, '<requests>')
  return o.outcome === 'ran' ? { ...o, requests, stdout: text(o.stdout), stderr: text(o.stderr), handed: JSON.parse(text(JSON.stringify(o.handed))) as typeof o.handed } : { ...o, requests }
}
const settledAll = (observed: Record<string, Observation[]>) => Object.fromEntries(Object.entries(observed).map(([name, steps]) => [name, steps.map(settled)]))

type Difference = (recorded: Observation[]) => Observation[]
/** Rewrites the visible text of the named steps. Every rewrite must find its text, so a stale one fails. */
const reworded = (changes: Record<number, [string | RegExp, string][]>): Difference => recorded => {
  expect(Object.keys(changes).every(i => recorded[Number(i)]?.outcome === 'ran')).toBe(true)
  return recorded.map((o, i) => o.outcome !== 'ran' ? o : { ...o, stdout: (changes[i] ?? []).reduce((text, [from, to]) => { expect(text.split(from).length, `${i} ${from}`).toBe(2); return text.replace(from, to) }, o.stdout) })
}
const refusedBeforeRunning = (steps: number[], code: string): Difference => recorded => recorded.map((o, i) => steps.includes(i) ? { outcome: 'refused', code, requests: [] } : o)
const reviewRefused = (status: 401 | 403): [string, string][] => [['  code: UPSTREAM_INVALID\n  message: The API returned an invalid JSON envelope.\n', `  code: ${status === 401 ? 'AUTH_REQUIRED' : 'ACCESS_DENIED'}\n  message: The selected identity cannot create this review.\n  upstreamStatus: ${status}\n`]]
const patchRefused = (status: number, format: string) => `guarded patch refused with ${status} as ${format}`
/** The first confirm no longer reads the object after a proven refusal. */
const refusedChange = (before: string, status: number, change: string): Difference => recorded => {
  const [prepared, preview, confirm, ...rest] = reworded({
    2: [[/results\[1\]:\n[^]*?"7"\n/, `results[1]{operation,method,path,outcome,upstreamStatus,changed}:\n  ${change},refused,${status},false\n`]],
    3: [[new RegExp(`outcome: ${before}\\n(?: +upstreamStatus: \\d+\\n)? +observed[^\\n]*\\n[^\\n]*\\n`), `outcome: refused\n    upstreamStatus: ${status}\n    changed: false\n`]],
  })(recorded)
  expect(confirm!.requests.at(-1)).toMatchObject({ method: 'GET' })
  return [prepared!, preview!, { ...confirm!, requests: confirm!.requests.slice(0, -1) }, ...rest]
}
const jwtHeader = Buffer.from('{"alg":"none"}').toString('base64url')
const inBothConfirms = (change: [string, string]) => reworded({ 2: [change], 3: [change] })

const secondLine: [RegExp, string] = [/(?<=client-key-data: \[REDACTED\]\n) *CANARY-cluster-secret\n/, '']

const expectedDifferences: Record<string, Difference> = {
  // The fake ConfigMap holds the cluster's own secret on the line below `client-key-data:`. 0.1.7 hid only the first line of such a value and printed the next. The new version hides the whole value.
  'compact reads': reworded({ 6: [[/(?<=client-key-data: \[REDACTED\]\\n) *CANARY-cluster-secret\\n/, '']] }),
  'native reads': reworded({ 0: [secondLine], 9: [secondLine] }),
  // A second `watch` value and another spelling of `watch` got around the refusal of watches. Both are refused now, before any request.
  'raw reads': refusedBeforeRunning(streams.map(path => rawPaths.indexOf(path)).filter(i => i >= 0), 'INVALID_INPUT'),
  // Refused in both versions, before any request. Only the code changed.
  'secret reads': refusedBeforeRunning([5], 'INVALID_INPUT'),
  // A 401 or 403 that is not a Kubernetes status object was reported as an invalid answer. It is reported as the refusal it is now.
  'refused access review': reworded({ 2: reviewRefused(401), 3: reviewRefused(403), 4: reviewRefused(401), 5: reviewRefused(403), 6: reviewRefused(401), 7: reviewRefused(403) }),
  // The same answer to a preparation or a server dry run was reported as an invalid answer too. It is reported as a failed command now.
  'refused preparation': reworded(Object.fromEntries([2, 3, 4, 5, 8, 9, 10, 11].map(i => [i, [['  code: UPSTREAM_INVALID\n  message: The API returned an invalid JSON envelope.\n', '  code: UPSTREAM_FAILED\n  message: "The command failed; no prepared request was issued. Check its arguments, targets and permissions."\n']]]))),
  'refused access review in other commands': reworded(Object.fromEntries([401, 403].flatMap((status, at) => [0, 1, 2].map(i => [6 + at * 3 + i, reviewRefused(status as 401 | 403)])))),
  // 0.1.7 did not know these forms of the own token. Artium's own check ended the call for most of them, and the last one went through with the token readable.
  // The tool hides the token now, so the call returns its output. Up to four bits at each end of the token can stay visible.
  'own token returned in other forms': recorded => {
    expect(recorded.slice(0, 4).map(o => o.outcome === 'refused' && o.code)).toEqual(Array(4).fill('SECRET_IN_OUTPUT'))
    const printed = recorded[4] as Extract<Observation, { outcome: 'ran' }>, note = `note: ${jwtHeader}.${Buffer.from(JSON.stringify({ token })).toString('base64url')}.\n`
    expect(printed.stdout).toContain(note)
    return [['base64url', '[REDACTED]4'], ['unpadded', '[REDACTED]4'], ['escaped', '[REDACTED]4%3D'], ['aligned', `${jwtHeader}.eyJhIjoi[REDACTED]4ifQ.`], ['unsigned', `${jwtHeader}.eyJ0b2tlbiI6Ik[REDACTED]In0.`]]
      .map(([form, shown], i) => ({ ...printed, requests: recorded[i]!.requests, stdout: printed.stdout.replace(note, `note: ${shown}\n`).replace('echo-unsigned', `echo-${form}`) }))
  },
  // The same for a write, which Artium had to report as an unknown outcome because it was already sent.
  'own token returned to a write': ([plain, echoed]) => {
    expect(echoed).toMatchObject({ outcome: 'refused', code: 'UNKNOWN_OUTCOME' })
    const ran = plain as Extract<Observation, { outcome: 'ran' }>
    return [ran, { ...ran, requests: echoed!.requests, stdout: ran.stdout.replace(/\}(?=\s*$)/, ',"message":"[REDACTED]4"}') }]
  },
  // A token the cluster refused to issue was reported as uncertain. It is reported as refused now, as below.
  ...Object.fromEntries([401, 403].map(status => [`token refused with ${status} as json`, refusedChange('uncertain', status, `OP-030,POST,/api/v1/namespaces/${refusing('write', 'json', status)}/serviceaccounts/reader/token?timeout=5s`)])),
  // A confirmed write refused with a 401 or 403 status object is reported as refused and unchanged, so the read that checked the object afterwards is gone.
  ...Object.fromEntries([401, 403].map(status => [patchRefused(status, 'json'), refusedChange('failed', status, `OP-014,PATCH,/api/v1/namespaces/${refusing('write', 'json', status)}/configmaps/settings?fieldManager=kubectl-patch&timeout=5s`)])),
  // A 401 or 403 in another format was reported as an uncertain write. It is reported as failed, with its status.
  ...Object.fromEntries([['text', 401], ...['string', 'list', 'text', 'html', 'cut'].map(format => [format, 403])].map(([format, status]) => [patchRefused(Number(status), String(format)), inBothConfirms(['outcome: uncertain\n', `outcome: failed\n    upstreamStatus: ${status}\n`])])),
  // A server error after a sent write does not prove that nothing changed, so it is reported as uncertain.
  ...Object.fromEntries([500, 502, 503, 504].map(status => [patchRefused(status, 'json'), inBothConfirms(['outcome: failed\n', 'outcome: uncertain\n'])])),
}

// Each lane has its own fake cluster, database and adapter, and all of them take their cases from one queue. Every lane's address reads as the first one's.
const lanes: { port: number, harness: Awaited<ReturnType<typeof parityHarness>> }[] = []
const readdressed = <T>(value: T, from: number, to: number) => JSON.parse(JSON.stringify(value).replaceAll(`localhost:${from}`, `localhost:${to}`)) as T
async function observe(all: ParityCase[]): Promise<Record<string, Observation[]>> {
  const seen: Record<string, Observation[]> = {}, queue = [...all]
  await Promise.all(lanes.map(async lane => {
    for (let c = queue.shift(); c; c = queue.shift()) Object.assign(seen, readdressed(await lane.harness.observe([{ ...c, access: readdressed(c.access, port, lane.port) }]), lane.port, port))
  }))
  return Object.fromEntries(all.map(c => [c.name, seen[c.name]!]))
}
// Recordings hold the first port. The other lanes stay clear of the fixed ports of the other parity tests, which run at the same time.
const startLane = async (lane: number) => {
  const lanePort = lane ? 46390 + lane : port
  let stored: SecretSource
  const adapter = await createKubernetesAdapter({ getCredential: reference => stored.getCredential(reference), getSettings: reference => stored.getSettings!(reference) }, join(pkg, 'bin/kubernetes-axi.js'), requestRoot)
  // The harness puts its preload in front of the arguments, so the place of the private pipe flag moves with them.
  const moved: typeof adapter = { ...adapter, prepare: async (...args) => { const call = await adapter.prepare(...args), pipe = call.protectedResult; return pipe?.source === 'pipe' ? { ...call, protectedResult: { ...pipe, argumentIndex: pipe.argumentIndex + 2 } } : call } }
  return { port: lanePort, harness: await parityHarness({ tool: 'kubernetes-axi', adapter: source => { stored = source; return moved }, bin: 'bin/kubernetes-axi.js', vendor, credential: readdressed(credential, port, lanePort), port: lanePort, configEnvironment: 'KUBERNETES_AXI_CONFIG' }) }
}
beforeAll(async () => { for (let lane = 0; lane < 6; lane++) lanes.push(await startLane(lane)) }, 60_000)
afterAll(async () => { await Promise.all(lanes.map(lane => lane.harness.close())); rmSync(requestRoot, { recursive: true, force: true }) })

test('re-pinned kubernetes-axi gives every case the access, requests and visible output of the recorded earlier version', async () => {
  const observed = settledAll(await observe(cases)), earlier = earlierRecording('kubernetes-axi')
  if (record('kubernetes-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  const earlierCases = settledAll(earlier.recording.cases)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlierCases[c.name]!)])))
}, 1_200_000)

test('re-pinned kubernetes-axi leaves the decision about every command to the same settings as the recorded earlier version', async () => {
  const settings = [false, true].flatMap(allowWrites => [false, true].flatMap(collectionDelete => [false, true].map(acquireCredential => ({ allowWrites, collectionDelete, acquireCredential }))))
  const commands = [...cases.flatMap(c => c.steps.flatMap(s => typeof s.args === 'function' ? [] : [s.args])), ...oddDeletes, ...rawPaths.flatMap(path => ['create', 'replace'].map(verb => native(verb, `--raw=${path}`))), ['preview', '11111111-1111-4111-8111-111111111111'], ['confirm', '11111111-1111-4111-8111-111111111111', '--digest', 'a'.repeat(64)],
    native('get', '--raw=/api/v1/pods?labelSelector=app in (a, b)'), ...streams.map(path => native('get', `--raw=${path}`)), ...ambiguousDeletes, native('delete', '--raw=/api/v1/namespaces/synthetic;x/configmaps/settings'), native('get', '--raw=/api/v1/pods?limit=1\t'), native('get', '--raw=/api/v1/pods?watch=0&watch=false'), ...[...nativeWrites, ...oddDeletes].map(([, , ...args]) => ['prepare', '--', ...args])]
  const reference = { id: 'synthetic', tool: 'kubernetes-axi', revision: 1 } as const, marker = process.env.KUBERNETES_AXI_HOSTED
  /** Per command, the decision under each of the settings, once when all are the same. */
  const decisions: Record<string, string[]> = {}
  for (const setting of [{}, ...settings]) {
    const adapter = await createKubernetesAdapter({ getCredential: async () => credential, getSettings: () => setting }, join(pkg, 'bin/kubernetes-axi.js'), requestRoot)
    for (const args of new Map(commands.map(args => [JSON.stringify(args), args])).values()) {
      const decision = await adapter.prepare(args, reference).then(call => { const e = call.environment as Record<string, string>; return `${call.effect} READ_ONLY=${e.KUBERNETES_AXI_READ_ONLY} COLLECTION_DELETE=${e.KUBERNETES_AXI_COLLECTION_DELETE} ACQUIRE_CREDENTIAL=${e.KUBERNETES_AXI_ACQUIRE_CREDENTIAL}` }, error => (error as { code: string }).code)
      ;(decisions[JSON.stringify(args)] ??= []).push(decision)
    }
  }
  for (const [args, made] of Object.entries(decisions)) if (new Set(made).size === 1) decisions[args] = [made[0]!]
  expect(process.env.KUBERNETES_AXI_HOSTED).toBe(marker)
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recordedFile('decisions.json'), JSON.stringify(decisions, null, 2) + '\n'); return }
  const earlier = JSON.parse(readFileSync(recordedFile('decisions.json'), 'utf8')) as typeof decisions
  const changed = Object.fromEntries(Object.entries(decisions).filter(([args, made]) => JSON.stringify(made) !== JSON.stringify(earlier[args])).map(([args, made]) => [args, [earlier[args], made]]))
  expect(Object.keys(decisions)).toEqual(Object.keys(earlier))
  const nowInvalid = (before: string, commands: string[][]) => Object.fromEntries(commands.map(args => [JSON.stringify(args), [[before], ['INVALID_INPUT']]]))
  expect(changed).toEqual({
    // These spellings of a stream got around its refusal. The tab was sent as part of the route.
    ...nowInvalid('read READ_ONLY=true COLLECTION_DELETE=false ACQUIRE_CREDENTIAL=false', [...streams.map(path => native('get', `--raw=${path}`)), native('get', '--raw=/api/v1/pods?limit=1\t')]),
    ...nowInvalid('write READ_ONLY=false COLLECTION_DELETE=false ACQUIRE_CREDENTIAL=false', ambiguousDeletes),
    // Refused in both versions. The parser refuses these now, before the inventory does.
    ...nowInvalid('FLAG_BLOCKED', [native('apply', 'view-last-applied', 'secret/credentials'), ...['create', 'replace'].flatMap(verb => [...streams.slice(0, 2), '/api/v1/pods;x'].map(path => native(verb, `--raw=${path}`)))]),
  })
})

test('re-pinned kubernetes-axi prints no returned value the earlier version hid', async () => {
  const reading = (name: string, args: (namespace: string) => string[]): ParityCase => ({ name: `hidden ${name}`, access: rawReads, steps: chunks.map((_, i) => ({ args: args(`hidden-${i}`) })) })
  const settings = (namespace: string, ...rest: string[]) => ['get', 'configmap', 'settings', '-n', namespace, ...rest]
  const surfaces: Record<string, ParityCase> = {
    'raw read': reading('raw read', ns => native('get', `--raw=/api/v1/namespaces/${ns}/configmaps/settings`)), 'raw log': reading('raw log', ns => native('get', `--raw=/api/v1/namespaces/${ns}/pods/web/log`)),
    json: reading('json', ns => native(...settings(ns, '-o', 'json'))), yaml: reading('yaml', ns => native(...settings(ns, '-o', 'yaml'))),
    describe: reading('describe', ns => ['describe', 'configmap', 'settings', '-n', ns.replace('hidden', 'hiddenplain')]), logs: reading('logs', ns => ['logs', 'web', '-n', ns]), 'native logs': reading('native logs', ns => native('logs', 'web', '-n', ns)),
    'raw write answer': { name: 'hidden raw write answer', access: rawWrites, steps: chunks.map((_, i) => ({ args: native('delete', `--raw=/api/v1/namespaces/hidden-${i}/configmaps/settings`) })) },
    'native write error': { name: 'hidden native write error', access: rawWrites, steps: chunks.map((_, i) => ({ args: native(...patch(`hiddenrefused-${i}`)) })) },
  }
  const guarded = chunks.map((_, i): ParityCase => ({ name: `hidden preview ${i}`, access: writing, steps: workflow(...patch(`hiddenrefused-${i}`)) }))
  const seen = await observe([...guarded, ...Object.values(surfaces)]), observed = Object.fromEntries(Object.entries(surfaces).map(([surface, c]) => [surface, seen[c.name]!]))
  for (const [at, step] of ['prepare', 'preview', 'refused confirm', 'repeated confirm', 'preview after confirm'].entries()) observed[step] = guarded.map(c => seen[c.name]![at]!)
  // The guarded steps print none of the cluster's text, in either version, so they show the request instead.
  expect(missingControls(observed, (surface, i) => surface === 'prepare' ? 'state: prepared' : /preview|confirm/.test(surface) ? `hiddenrefused-${i}` : control(i))).toEqual([])
  const counts = hiddenFieldCounts(observed, chunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('kubernetes-axi')
  if (!earlier) { recordHiddenFields('kubernetes-axi', { version: JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('kubernetes-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, chunks)).toEqual([])
}, 1_200_000)

test('re-pinned kubernetes-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('kubernetes-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'kubernetes-axi')
  expect(kubernetesProfile.fields()).toEqual(before.fields())
  const certificate = { origin, auth: 'certificate', certificateAuthority: savedCa, clientCertificate: 'CANARY-certificate', privateKey: 'CANARY-key' }
  for (const v of [credential, { ...credential, showSecrets: true }, { ...credential, showSecrets: false }, { ...credential, allowWrites: true, collectionDelete: true, acquireCredential: true }, { ...credential, tlsServerName: 'cluster.example.test' }, { ...credential, namespace: 'Not Valid' },
    { ...credential, token: '' }, { ...credential, token: 'a b' }, { ...credential, unknown: 1 }, certificate, { ...certificate, privateKey: undefined }, ...oddOrigins.map(value => ({ ...credential, origin: value }))])
    expect(kubernetesProfile.credentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})

test('re-pinned kubernetes-axi serves agents the skill text of the recorded earlier version', () => {
  const served = loadToolSkill('kubernetes-axi', join(pkg, 'skills/kubernetes-axi/SKILL.md'))
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recordedFile('skill.md'), served); return }
  expect(served).toBe(readFileSync(recordedFile('skill.md'), 'utf8'))
})

/** The help sentences 0.2 reworded, as `[earlier, now]`. They belong to commands Artium does not offer in this form. */
const issues = 'https://github.com/knowttl/kubernetes-axi/issues'
const helpWording: [string, string][] = [['refused before effects. Supply', 'refused before effects. Interactive exec and attach are not planned. Supply'], [`Follow support at ${issues}/34 and ${issues}/35.`, `Follow streaming support at ${issues}/34.`]]
const earlierWording = (text: string) => helpWording.reduce((t, [from, to]) => t.replaceAll(to, from), text)

test('re-pinned kubernetes-axi shows agents the help of the recorded earlier version for every command', () => {
  const script = `const g = await import(process.argv[1]), print = args => { try { return g.commandHelp(g.parse([...args, '--help']).command) } catch (error) { return error.code + ' ' + error.message } }
    console.log(JSON.stringify(Object.fromEntries(JSON.parse(process.argv[2]).map(path => [path, print(path.split(' ').filter(Boolean))]))))`
  const metadata = JSON.parse(readFileSync(join(pkg, 'command-metadata.json'), 'utf8')) as { commands: { path: string }[] }
  const paths = [...metadata.commands.map(c => c.path), 'prepare', 'preview', 'confirm', 'server-dry-run', 'auth status', 'doctor']
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script, join(pkg, 'dist/grammar.js'), JSON.stringify(paths)], { encoding: 'utf8', env: { KUBERNETES_AXI_HOSTED: '1' }, maxBuffer: 16 * 1024 * 1024 })
  expect(child.stderr).toBe('')
  const help = Object.fromEntries(Object.entries(JSON.parse(child.stdout) as Record<string, unknown>).map(([path, value]) => [path, createHash('sha256').update(earlierWording(JSON.stringify(value))).digest('hex').slice(0, 16)]))
  expect(Object.keys(help).length).toBeGreaterThan(110)
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recordedFile('help.json'), JSON.stringify(help, null, 2) + '\n'); return }
  expect(help).toEqual(JSON.parse(readFileSync(recordedFile('help.json'), 'utf8')))
})
