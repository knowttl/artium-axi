import type { ServerResponse } from 'node:http'

/** A canary the fake cluster returns where a real one could return a secret. */
const clusterCanary = 'CANARY-cluster-secret'
const jwt = (claims: object) => `${['{"alg":"none"}', JSON.stringify(claims)].map(part => Buffer.from(part).toString('base64url')).join('.')}.c2lnbmF0dXJl`
const echo = `denied password: ${clusterCanary} Bearer ${clusterCanary} https://user:${clusterCanary}@example.test/?sig=${clusterCanary}#end "token": "${clusterCanary}"`
const status = (code: number, reason: string) => ({ kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', message: echo, reason, code, details: { name: 'settings', causes: [{ message: echo, field: 'spec.password' }] } })
const reasons: Record<number, string> = { 400: 'BadRequest', 401: 'Unauthorized', 403: 'Forbidden', 404: 'NotFound', 409: 'Conflict', 422: 'Invalid', 500: 'InternalError', 502: 'BadGateway', 503: 'ServiceUnavailable', 504: 'GatewayTimeout' }
const formats: Record<string, (code: number) => [string, string]> = {
  json: code => ['application/json', JSON.stringify(status(code, reasons[code]!))], string: () => ['application/json', JSON.stringify(echo)], list: () => ['application/json', JSON.stringify([{ message: echo }])],
  text: () => ['text/plain', echo], html: () => ['text/html', `<html><body>${echo}</body></html>`], cut: code => ['application/json', JSON.stringify(status(code, reasons[code]!)).slice(0, 180)], uncoded: code => ['application/json', JSON.stringify({ ...status(code, reasons[code]!), code: undefined })], empty: () => ['application/json', ''],
}
/** Namespaces whose reads or writes answer with a refusal, such as `write-json-403`. */
export const refusing = (kind: 'read' | 'write', format: string, code: number) => `${kind}-${format}-${code}`

const refuse = (response: ServerResponse, [, format, code]: RegExpExecArray) => { const [type, text] = formats[format!]!(Number(code)); response.statusCode = Number(code); response.setHeader('content-type', type); response.end(text) }

const uid = (n: number) => `11111111-1111-4111-8111-00000000000${n}`
const lastApplied = { 'kubectl.kubernetes.io/last-applied-configuration': JSON.stringify({ kind: 'ConfigMap', data: { password: clusterCanary, color: 'shown-applied' } }) }
/** Forms of the caller's own token that a cluster can return, by the namespace `echo-<form>` that holds them. */
const echoes: Record<string, (token: string) => string> = {
  base64url: token => Buffer.from(token).toString('base64url'), unpadded: token => Buffer.from(token).toString('base64').replace(/=+$/, ''), escaped: token => encodeURIComponent(Buffer.from(token).toString('base64')),
  aligned: token => jwt({ a: token }).replace(/[^.]+$/, ''), unsigned: token => jwt({ token }).replace(/[^.]+$/, ''),
}
const meta = (name: string, namespace: string, n: number, more: object = {}) => ({ name, namespace, uid: uid(n), resourceVersion: '7', ...more })
const configMap = (namespace: string, name = 'settings') => ({ kind: 'ConfigMap', apiVersion: 'v1', metadata: meta(name, namespace, 1, { annotations: lastApplied, managedFields: [{ manager: 'synthetic', operation: 'Update', apiVersion: 'v1' }] }),
  data: { color: 'shown-blue', password: clusterCanary, enabled: 'true', url: `https://user:${clusterCanary}@example.test/a?sig=${clusterCanary}&page=2`, header: `Authorization: Bearer ${clusterCanary}`, session: jwt({ token: clusterCanary }),
    pem: `-----BEGIN PRIVATE KEY-----\n${clusterCanary}\n-----END PRIVATE KEY-----\n`, kubeconfig: `users:\n- name: reader\n  user:\n    token: ${clusterCanary}\n    client-key-data: |\n      ${clusterCanary}\n` } })
const pod = (namespace: string) => ({ kind: 'Pod', apiVersion: 'v1', metadata: meta('web', namespace, 2, { labels: { app: 'web' } }),
  spec: { nodeName: 'node-1', serviceAccountName: 'reader', containers: [{ name: 'main', image: 'example.test/web:1', env: [{ name: 'MODE', value: 'shown-mode' }, { name: 'DB_PASSWORD', value: 'shown-env' }] }] },
  status: { phase: 'Running', podIP: '192.0.2.10', containerStatuses: [{ name: 'main', ready: true, restartCount: 1, image: 'example.test/web:1', imageID: '', state: { running: {} } }] } })
const deployment = (namespace: string) => ({ kind: 'Deployment', apiVersion: 'apps/v1', metadata: meta('web', namespace, 3, { generation: 1 }), spec: { replicas: 1, selector: { matchLabels: { app: 'web' } }, template: { metadata: { labels: { app: 'web' } }, spec: { containers: [{ name: 'main', image: 'example.test/web:1' }] } } },
  status: { observedGeneration: 1, replicas: 1, updatedReplicas: 1, readyReplicas: 1, availableReplicas: 1 } })
const secret = (namespace: string) => ({ kind: 'Secret', apiVersion: 'v1', type: 'Opaque', metadata: meta('credentials', namespace, 4, { annotations: { 'kubectl.kubernetes.io/last-applied-configuration': JSON.stringify({ stringData: { key: clusterCanary } }) } }),
  data: { key: Buffer.from(clusterCanary).toString('base64') } })
const account = (namespace: string) => ({ kind: 'ServiceAccount', apiVersion: 'v1', metadata: meta('reader', namespace, 5) })
const objects: Record<string, (namespace: string) => { kind: string, apiVersion: string, metadata: { name: string } }> = { configmaps: configMap, pods: pod, deployments: deployment, secrets: secret, serviceaccounts: account }
const resource = (name: string, kind: string, verbs = ['create', 'delete', 'deletecollection', 'get', 'list', 'patch', 'update', 'watch']) => ({ name, singularName: name.includes('/') ? '' : kind.toLowerCase(), namespaced: true, kind, verbs })

const issuedToken = jwt({ sub: 'reader', note: 'CANARY-issued' })
const clusterLog = `starting shown-line\npassword: ${clusterCanary}\n${JSON.stringify({ level: 'info', token: clusterCanary, note: 'shown-note' })}\n${jwt({ token: clusterCanary })}\nGET https://example.test/?sig=${clusterCanary}&page=shown-page\n`

/** Answers like an API server with one object of each kind in every namespace. It refuses a request that names another identity, so a comparison would show one. */
export function answerAsCluster({ method, path, body }: { method: string, path: string, body: string }, response: ServerResponse, token: string): void {
  const send = (value: unknown, code = 200) => { response.statusCode = code; response.end(JSON.stringify(value)) }
  const headers = response.req.headers
  if (headers.authorization !== `Bearer ${token}` || Object.keys(headers).some(name => name.startsWith('impersonate-'))) { send({ ...status(418, 'WrongIdentity'), message: 'wrong identity' }, 418); return }
  const url = new URL(path, 'https://cluster.invalid'), p = url.pathname
  if (p === '/version') { send({ major: '1', minor: '32', gitVersion: 'v1.32.2', platform: 'linux/amd64' }); return }
  if (p === '/api') { send({ kind: 'APIVersions', versions: ['v1'], serverAddressByClientCIDRs: [] }); return }
  if (p === '/apis') { const version = { groupVersion: 'apps/v1', version: 'v1' }; send({ kind: 'APIGroupList', apiVersion: 'v1', groups: [{ name: 'apps', versions: [version], preferredVersion: version }] }); return }
  if (p === '/api/v1') { send({ kind: 'APIResourceList', groupVersion: 'v1', resources: [resource('configmaps', 'ConfigMap'), resource('pods', 'Pod'), resource('pods/log', 'Pod', ['get']), resource('secrets', 'Secret'), resource('serviceaccounts', 'ServiceAccount'), resource('events', 'Event'), { ...resource('serviceaccounts/token', 'TokenRequest', ['create']), group: 'authentication.k8s.io', version: 'v1' }] }); return }
  if (p === '/apis/apps/v1') { send({ kind: 'APIResourceList', apiVersion: 'v1', groupVersion: 'apps/v1', resources: [resource('deployments', 'Deployment'), { ...resource('deployments/scale', 'Scale', ['get', 'patch', 'update']), group: 'autoscaling', version: 'v1' }] }); return }
  if (['/healthz', '/livez', '/readyz', '/metrics', '/logs'].some(prefix => p === prefix || p.startsWith(prefix + '/'))) { response.setHeader('content-type', 'text/plain'); response.end('ok'); return }
  if (p.startsWith('/apis/authorization.k8s.io/')) {
    const { spec } = JSON.parse(body) as { spec: { namespace?: string, resourceAttributes?: { namespace?: string } } }, refusal = /^write-(\w+)-(\d+)$/.exec(spec.resourceAttributes?.namespace ?? spec.namespace ?? '')
    if (refusal) { refuse(response, refusal); return }
    send({ kind: 'SelfSubjectAccessReview', apiVersion: 'authorization.k8s.io/v1', metadata: {}, spec, status: { allowed: true, reason: 'shown-reason' } }, 201); return
  }
  if (p.startsWith('/apis/authentication.k8s.io/')) { send({ kind: 'SelfSubjectReview', apiVersion: 'authentication.k8s.io/v1', metadata: {}, status: { userInfo: { username: 'synthetic-user', groups: ['synthetic-group'] } } }, 201); return }
  const match = /^\/(?:api\/v1|apis\/apps\/v1)\/(?:namespaces\/([^/]+)\/)?([^/]+)(?:\/([^/]+)(?:\/(.+))?)?$/.exec(p), [, namespace = 'synthetic', kind = '', name, sub] = match ?? []
  if (kind === 'events' && method === 'GET') { send({ kind: 'EventList', apiVersion: 'v1', metadata: {}, items: [] }); return }
  const make = objects[kind]
  if (!make) { send({ ...status(404, 'NotFound'), message: 'not found' }, 404); return }
  const write = method !== 'GET', refusal = new RegExp(`^${write ? 'write' : 'read'}-(\\w+)-(\\d+)$`).exec(namespace)
  if (refusal) { refuse(response, refusal); return }
  if (sub === 'token') { send({ kind: 'TokenRequest', apiVersion: 'authentication.k8s.io/v1', metadata: { name, namespace }, spec: { audiences: ['synthetic'], expirationSeconds: 600 }, status: { token: issuedToken, expirationTimestamp: '2099-01-01T00:00:00Z' } }, 201); return }
  if (sub === 'scale') { send({ kind: 'Scale', apiVersion: 'autoscaling/v1', metadata: { name, namespace, uid: uid(3), resourceVersion: write ? '8' : '7' }, spec: { replicas: write ? 2 : 1 }, status: { replicas: 1 } }); return }
  if (sub === 'log') { response.setHeader('content-type', 'text/plain'); response.end(clusterLog); return }
  if (method === 'POST') {
    // kubectl may send protobuf, which the fake answers with its stored object.
    const sent = body.startsWith('{') ? JSON.parse(body) as { metadata?: object } : make(namespace)
    send({ ...sent, metadata: { ...sent.metadata, namespace, uid: uid(8), resourceVersion: '8' } }, 201); return
  }
  const object = make(namespace), echoed = echoes[/^echo-(\w+)$/.exec(namespace)?.[1] ?? '']
  if (echoed) Object.assign(object, { data: { note: echoed(token), color: 'shown-blue' } })
  if (method === 'DELETE') { send({ kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Success', details: { name, kind, uid: uid(1) }, ...echoed ? { message: echoed(token) } : {} }); return }
  if (write) { send({ ...object, metadata: { ...object.metadata, resourceVersion: '8' } }); return }
  if (name) { if (name === object.metadata.name) send(object); else send({ ...status(404, 'NotFound'), message: `${kind} "${name}" not found` }, 404); return }
  // A list continues once, with a token that carries text a caller could edit.
  const next = url.searchParams.get('continue')
  send({ kind: `${object.kind}List`, apiVersion: object.apiVersion, metadata: { resourceVersion: '7', ...(url.searchParams.has('limit') && !next ? { continue: 'synthetic-continue' } : {}) }, items: [object] })
}
