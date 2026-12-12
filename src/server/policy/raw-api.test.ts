import { join } from 'node:path'
import { expect, test } from 'vitest'
import type { Adapter } from '../adapters/types.js'
import { createAdoAdapter } from '../adapters/ado.js'
import { createAwxAdapter } from '../adapters/awx.js'
import { createAzAdapter } from '../adapters/az.js'
import { createFalconAdapter } from '../adapters/falcon.js'
import { createGhAdapter } from '../adapters/gh.js'
import { createGiteaAdapter } from '../adapters/gitea.js'
import { createHybridAdapter } from '../adapters/hybrid.js'
import { createKubernetesAdapter } from '../adapters/kubernetes.js'
import { createMgAdapter } from '../adapters/mg.js'
import { createTenableAdapter } from '../adapters/tenable.js'
import { createVectraAdapter } from '../adapters/vectra.js'
import type { RunnerInput } from '../runner/input.js'
import { matchRawApiRoute, readRawApiCall, upstreamStatus, validateRawApiRoutes } from './raw-api.js'
import type { RawApiCall } from './raw-api.js'

const source = { getCredential: async () => ({}) }
const log = join(process.cwd(), 'synthetic-raw-api.log')
const adapters: Adapter<unknown>[] = [createAdoAdapter(source), createGhAdapter(source), createGiteaAdapter(source, log),
  createAzAdapter(source, log), createAwxAdapter(source), createMgAdapter(source, log), createVectraAdapter(source, log),
  createHybridAdapter(source, log), createFalconAdapter(source, log), createTenableAdapter(source, log),
  await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))]
const emptySha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
const objectSha = '44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a'
const a1Sha = '015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862'
const twoSha = 'd4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35'
const file = (name: string, content: string) => ({ name, contentBase64: Buffer.from(content).toString('base64') })

test('readRawApiCall normalizes methods, paths, query/body hashes, traversal, and ignores help/non-raw calls', async () => {
  const cases: [string, string[], RunnerInput, RawApiCall][] = [
    ['ado-axi', ['api', 'PATCH', '_apis/wit/workitems/1', '--body', '{"a":1}'], {}, { method: 'PATCH', path: '_apis/wit/workitems/1', query: [], bodySha256: a1Sha, bodyBytes: 7 }],
    ['ado-axi', ['api', 'PATCH', '_apis/%2e%2e/projects', '--body', '{}'], {}, { method: 'PATCH', path: null, query: [], bodySha256: objectSha, bodyBytes: 2 }],
    ['ado-axi', ['api', 'PATCH', '_apis/wit/a%2Fb', '--body', '{}'], {}, { method: 'PATCH', path: null, query: [], bodySha256: objectSha, bodyBytes: 2 }],
    ['gh-axi', ['api', '/repos/s/s/issues?per_page=5'], {}, { method: 'GET', path: 'repos/s/s/issues', query: [{ name: 'per_page', sha256: 'ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d' }], bodySha256: emptySha, bodyBytes: 0 }],
    ['gitea-axi', ['api', '-XPUT', 'user/starred/s/s'], {}, { method: 'PUT', path: 'api/v1/user/starred/s/s', query: [], bodySha256: emptySha, bodyBytes: 0 }],
    ['gitea-axi', ['api', 'PATCH', 'repos/s/s', '--input', '-', '--help=false'], { stdin: '{}' }, { method: 'PATCH', path: 'api/v1/repos/s/s', query: [], bodySha256: objectSha, bodyBytes: 2 }],
    ['az-axi', ['api', 'PUT', 'https://management.azure.com/subscriptions/s?api-version=2', '--body', '{}'], {}, { method: 'PUT', path: 'subscriptions/s', query: [{ name: 'api-version', sha256: twoSha }], bodySha256: objectSha, bodyBytes: 2 }],
    ['az-axi', ['api', 'POST', '/subscriptions/s/tags', '--body-file', 'b.json'], { files: [file('b.json', '{}')] }, { method: 'POST', path: 'subscriptions/s/tags', query: [], bodySha256: objectSha, bodyBytes: 2 }],
    ['az-axi', ['api', 'PATCH', '/subscriptions/s/tags'], { stdin: '{"a":1}' }, { method: 'PATCH', path: 'subscriptions/s/tags', query: [], bodySha256: a1Sha, bodyBytes: 7 }],
    ['awx-axi', ['api', 'post', 'jobs/1/cancel/', '--body-file', 'b.json'], { files: [file('b.json', '{}')] }, { method: 'POST', path: 'jobs/1/cancel', query: [], bodySha256: objectSha, bodyBytes: 2 }],
    ['mg-axi', ['api', 'get', '/users', '--query', '$top=2'], {}, { method: 'GET', path: 'users', query: [{ name: '$top', sha256: twoSha }], bodySha256: emptySha, bodyBytes: 0 }],
    ['vectra-axi', ['api', 'post', '/api/v2.5/detections/42/notes', '--body', '{}', '--query', 'limit=2'], {}, { method: 'POST', path: 'api/v2.5/detections/42/notes', query: [{ name: 'limit', sha256: twoSha }], bodySha256: objectSha, bodyBytes: 2 }],
    ['hybrid-axi', ['api', 'patch', 'hunting/yara-rules/s', '--labs', '--body', '{}'], {}, { method: 'PATCH', path: 'api/labs/hunting/yara-rules/s', query: [], bodySha256: objectSha, bodyBytes: 2 }],
    ['hybrid-axi', ['api', 'post', 'search/terms?limit=2', '--form', '{}'], {}, { method: 'POST', path: 'api/v2/search/terms', query: [{ name: 'limit', sha256: twoSha }], bodySha256: objectSha, bodyBytes: 2 }],
    ['tenable-axi', ['raw', 'write', '--method', 'patch', '--path', '/api/v1/t1/tags', '--body-file', '-'], { stdin: '{}' }, { method: 'PATCH', path: 'api/v1/t1/tags', query: [], bodySha256: objectSha, bodyBytes: 2 }],
    ['falcon-axi', ['raw', 'get', '--path', '/s/v1', '--query-file', 'q.json'], { files: [file('q.json', '{"limit":"2","ids":["2"]}')] }, { method: 'GET', path: 's/v1', query: [{ name: 'limit', sha256: twoSha }, { name: 'ids', sha256: twoSha }], bodySha256: emptySha, bodyBytes: 0 }],
    ['kubernetes-axi', ['native', '--', 'get', 'pods', 's', '-n', 'ns'], {}, { method: 'GET', path: 'pods/s', query: [{ name: 'namespace', sha256: '7bfba6e0021f1fd1183dfefe60216f13140365788780f2a26fd8fc1f08b2aa2c' }], bodySha256: emptySha, bodyBytes: 0 }],
    ['kubernetes-axi', ['native', '--', 'patch', 'deployment', 's', '-p={"a":1}'], {}, { method: 'PATCH', path: null, query: [], bodySha256: a1Sha, bodyBytes: 7 }],
    ['kubernetes-axi', ['native', '--', 'get', 'pods', '-Ah', '--help=false'], {}, { method: 'GET', path: 'pods', query: [], bodySha256: emptySha, bodyBytes: 0 }],
  ]
  for (const [tool, args, input, expected] of cases) expect(readRawApiCall(adapters.find(a => a.name === tool)!, args, input)).toEqual(expected)
  for (const [tool, args] of [['ado-axi', ['api', '--help']], ['ado-axi', ['work-item', 'list']], ['gh-axi', ['api', 'repos/s/s', '-h']], ['falcon-axi', ['raw', 'get', '--path', '/s', '--help']], ['kubernetes-axi', ['native', '--', 'get', '--help']]] as const) {
    expect(readRawApiCall(adapters.find(a => a.name === tool)!, [...args])).toBeUndefined()
  }
  for (const [version, cred] of [['2.5', { kind: 'qux', apiVersion: '2.5', auth: 'token', token: 'CANARY-token' }], ['3.4', { kind: 'rux', apiVersion: '3.4', auth: 'oauth', clientId: 's', clientSecret: 'CANARY-s' }]] as const) {
    const adapter = createVectraAdapter({ getCredential: async () => ({ origin: 'https://synthetic.invalid', ...cred }) }, '/data/writes.log')
    const prefix = await adapter.rawApi!.pathPrefix!({ id: 's', tool: 'vectra-axi', revision: 1 })
    expect(readRawApiCall(adapter, ['api', 'post', '--body={}', 'detections/42/notes'], {}, prefix)).toMatchObject({ method: 'POST', path: `api/v${version}/detections/42/notes` })
  }
})

test('matchRawApiRoute, validateRawApiRoutes, and upstreamStatus enforce route semantics', () => {
  for (const [list, write, method, path, expected] of [
    [['PATCH _apis/wit/workitems/*'], true, 'PATCH', '_apis/wit/workitems/1', 'PATCH _apis/wit/workitems/*'],
    [['PATCH _apis/wit/workitems/*'], true, 'PATCH', '_apis/wit/workitems/1/comments', undefined],
    [['PATCH _apis/wit/workitems/*'], true, 'DELETE', '_apis/wit/workitems/1', undefined],
    [['POST _apis/wit/**'], true, 'POST', '_apis/wit/workitems/1/comments', 'POST _apis/wit/**'],
    [['POST _apis/wit/**'], true, 'POST', '_apis/wit', 'POST _apis/wit/**'],
    [['PUT a/*/c'], true, 'PUT', 'a/c', undefined],
    [['PATCH _apis/items/%2A'], true, 'PATCH', '_apis/items/42', undefined],
    [['PATCH _apis/items/%2A'], true, 'PATCH', '_apis/items/*', 'PATCH _apis/items/%2A'],
    [['PUT **'], true, 'PUT', null, undefined],
    [['users/*'], false, 'GET', 'users/1', 'users/*'],
    [['users/**'], false, 'GET', 'users/1/memberOf', 'users/**'],
  ] as const) expect(matchRawApiRoute(list, write, { method, path })).toBe(expected)

  expect(() => validateRawApiRoutes({ get: ['_apis/projects/*', 'users/**'], write: ['PATCH _apis/wit/workitems/*', 'DELETE a/b/**'] })).not.toThrow()
  for (const bad of [{ get: [], write: ['_apis/wit/*'] }, { get: [], write: ['GET _apis/wit/*'] }, { get: ['/users'], write: [] }, { get: ['users//1'], write: [] }, { get: [], write: ['PUT a/../b'] }, { get: ['a/**/b'], write: [] }]) {
    expect(() => validateRawApiRoutes(bad)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  }
  expect(upstreamStatus('api_response:\n  method: PATCH\n  status: 200\n  body:\n    status: 500\n')).toBe(200)
  expect(upstreamStatus('api_response:\n  body:\n    status: 500\n')).toBeNull()
  expect(upstreamStatus('jobs[1]:\n  status: 200\n')).toBeNull()
})
