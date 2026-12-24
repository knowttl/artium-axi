import { X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { request, type IncomingMessage } from 'node:http'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { decode } from '@toon-format/toon'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'
import { createInspectionCertificates, createTestClientCertificate } from '../../../test/fake-service/certificates.js'
import { createGhAdapter } from '../adapters/gh.js'
import { createKubernetesAdapter } from '../adapters/kubernetes.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { pinnedHttp, type PinnedHttpUpstream } from './pinned-http.js'
import { Runner } from './runner.js'
import { preflight, preflightEndpoint } from '../health/preflight.js'

const directory = mkdtempSync(join(tmpdir(), 'artium-go-pin-'))
const gh = join(directory, 'gh')
const linuxX64 = process.platform === 'linux' && process.arch === 'x64'
const runnerRoot = linuxX64 ? mkdtempSync('/tmp/artium-pin-') : join(directory, 'calls')
const nativeTest = linuxX64 ? test : test.skip
const pem = (name: string) => readFileSync(join(directory, name + '.crt'), 'utf8')
let endpoint: string
let applicationRequests: string[] = []
let methods: string[] = []
let kubernetes = false
let storedIdentity: { certificate: string, privateKey: string }
let otherIdentity: { certificate: string, privateKey: string }

const server = createServer((incoming, response) => {
  applicationRequests.push(incoming.headers.authorization ?? '')
  methods.push(incoming.method!)
  if (incoming.url?.split('?')[0].endsWith('/held')) return
  response.setHeader('content-type', 'application/json')
  if (kubernetes) {
    const path = incoming.url!.split('?')[0]
    if (path === '/version') return response.end('{"major":"1","minor":"32","gitVersion":"v1.32.2"}')
    if (path === '/api') return response.end('{"kind":"APIVersions","apiVersion":"v1","versions":["v1"]}')
    if (path === '/apis') return response.end('{"kind":"APIGroupList","apiVersion":"v1","groups":[]}')
    if (path === '/api/v1') return response.end(JSON.stringify({ kind: 'APIResourceList', apiVersion: 'v1', groupVersion: 'v1', resources: [{ name: 'configmaps', singularName: '', namespaced: true, kind: 'ConfigMap', verbs: ['get', 'list', 'create'] }] }))
    if (incoming.method === 'POST' && path === '/api/v1/namespaces/default/configmaps') {
      incoming.resume()
      return response.end('{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"synthetic-new","namespace":"default","uid":"uid","resourceVersion":"1"},"data":{"mode":"prepared"}}')
    }
    response.writeHead(404)
    return response.end('{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}')
  }
  response.end('{"remaining":4999}')
})

const trust = (): CredentialTrust[] => [{ endpoint, pem: pem('intermediate'), fingerprint: new X509Certificate(pem('intermediate')).fingerprint256,
  leafFingerprint: new X509Certificate(pem('leaf')).fingerprint256, mode: 'pin' }]
const serve = (name: string) => server.setSecureContext({ key: readFileSync(join(directory, 'server.key')), cert: pem(name) + pem('intermediate') })

beforeAll(async () => {
  if (linuxX64) {
    const { installGh } = await import(new URL('../../../scripts/install-gh.mjs', import.meta.url).href) as { installGh: (s: string, d: string) => Promise<unknown> }
    await installGh('tools/gh-source.json', gh)
  }
  createInspectionCertificates(directory, 'http://localhost:1/unused-issuer')
  createTestClientCertificate(directory)
  storedIdentity = { certificate: pem('client'), privateKey: readFileSync(join(directory, 'client.key'), 'utf8') }
  otherIdentity = { certificate: pem('client-only'), privateKey: readFileSync(join(directory, 'server.key'), 'utf8') }
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  endpoint = `https://localhost:${(server.address() as { port: number }).port}`
}, 120_000)

beforeEach(() => { applicationRequests = []; methods = []; kubernetes = false; serve('leaf') })
afterAll(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
  rmSync(runnerRoot, { recursive: true, force: true })
  rmSync(directory, { recursive: true, force: true })
})

function requestRelay(socketPath: string, target = endpoint, headers: Record<string, string> = {}) {
  return new Promise<{ status: number, body: string }>((resolve, reject) => {
    const req = request({ socketPath, agent: false, path: '/api/v3/rate_limit', headers: { ...headers, host: new URL(target).host, authorization: 'token CANARY-managed-token' } }, res => {
      let body = ''
      res.on('data', c => { body += c })
      res.once('end', () => resolve({ status: res.statusCode!, body }))
    })
    req.once('error', reject)
    req.end()
  })
}

async function relayRequest(saved: readonly CredentialTrust[], ca?: string, options?: PinnedHttpUpstream) {
  const socketPath = join(directory, 'relay.sock')
  const relay = await pinnedHttp(socketPath, saved, ca, options)
  try { return await requestRelay(socketPath) } finally { await relay.close() }
}

test('pinned relay enforces exact leaf, rejects rotated/expired/mismatch/unrelated pins, and supports SNI override', async () => {
  expect(await relayRequest(trust())).toEqual({ status: 200, body: '{"remaining":4999}' })
  expect(applicationRequests).toEqual(['token CANARY-managed-token'])
  expect((await relayRequest([{ ...trust()[0], endpoint: 'https://unrelated.invalid' }])).status).toBe(502)
  expect((await relayRequest([{ ...trust()[0], endpoint: 'https://unrelated.invalid' }], pem('ca'))).status).toBe(200)

  const socketPath = join(directory, 'recovery.sock')
  const relay = await pinnedHttp(socketPath, trust())
  try {
    for (const bad of ['rotated', 'other-ca-leaf', 'mismatch', 'expired']) {
      applicationRequests = []
      serve(bad)
      expect((await requestRelay(socketPath)).status).toBe(502)
      expect(applicationRequests).toEqual([])
    }
    serve('leaf')
    expect(await requestRelay(socketPath)).toEqual({ status: 200, body: '{"remaining":4999}' })
  } finally { await relay.close() }

  serve('mismatch')
  const saved = [{ ...trust()[0], pem: pem('ca'), leafFingerprint: new X509Certificate(pem('mismatch')).fingerprint256 }]
  expect(await relayRequest(saved, undefined, { endpoint, serverName: 'other.synthetic.test' })).toEqual({ status: 200, body: '{"remaining":4999}' })
})

test('an expired CA or leaf is rejected for expiry while its valid counterpart is accepted', async () => {
  const target = new URL(endpoint), expired = { code: 'UPSTREAM_TLS_FAILED', diagnostic: { toolCode: 'CERT_HAS_EXPIRED' } }
  serve('server')
  await expect(preflightEndpoint(target, pem('ca'))).resolves.toBeUndefined()
  await expect(preflightEndpoint(target, pem('expired-ca'))).rejects.toMatchObject(expired)
  serve('expired')
  await expect(preflightEndpoint(target, pem('ca'))).rejects.toMatchObject(expired)
})

test('mutual TLS enforces client identity, leaf pin, malformed identity refusal, and header isolation', async () => {
  const badIdRelay = await pinnedHttp(join(directory, 'bad-id.sock'), trust(), undefined, { endpoint, clientIdentity: { certificate: 'invalid', privateKey: storedIdentity.privateKey } })
  try { expect((await requestRelay(join(directory, 'bad-id.sock'))).status).toBe(502) } finally { await badIdRelay.close() }

  const received: string[] = []
  const mutual = createServer({ requestCert: true, rejectUnauthorized: true, ca: pem('ca'),
    key: readFileSync(join(directory, 'server.key')), cert: pem('leaf') + pem('intermediate') }, (inc, res) => {
    received.push((inc.socket as import('node:tls').TLSSocket).getPeerCertificate().subject.CN as string)
    res.end('authenticated')
  })
  mutual.listen(0, '127.0.0.1')
  await once(mutual, 'listening')
  const target = `https://127.0.0.1:${(mutual.address() as { port: number }).port}`
  const saved = [{ ...trust()[0], endpoint: target, pem: pem('ca'), leafFingerprint: new X509Certificate(pem('leaf')).fingerprint256 }]
  const okSock = join(directory, 'm-ok.sock')
  const okRelay = await pinnedHttp(okSock, saved, undefined, { endpoint: target, serverName: 'localhost', clientIdentity: storedIdentity })
  const badSock = join(directory, 'm-bad.sock')
  const badRelay = await pinnedHttp(badSock, saved, undefined, { endpoint: target, serverName: 'wrong.test', clientIdentity: storedIdentity })
  try {
    expect(await requestRelay(okSock, target)).toEqual({ status: 200, body: 'authenticated' })
    expect(received).toEqual(['synthetic-kubernetes-client'])
    expect((await requestRelay(badSock, target, { 'x-tls-server-name': 'localhost' })).status).toBe(502)
  } finally {
    await okRelay.close(); await badRelay.close()
    mutual.closeAllConnections(); await new Promise<void>(r => mutual.close(() => r()))
  }
})

nativeTest('native gh and bundled gh-axi enforce saved pin and cancel cleanly', async () => {
  const call = await createGhAdapter({ getCredential: async () => ({ origin: endpoint, auth: 'token', token: 'CANARY-managed-token' }) })
    .prepare(['api', '/rate_limit'], { id: 'synthetic-credential', tool: 'gh-axi', revision: 1 })
  const runner = await Runner.create(runnerRoot)
  try {
    const runBundled = () => runner.run('hybrid-axi', 'synthetic-user', process.execPath,
      [join(process.cwd(), 'tools/node_modules/gh-axi/dist/bin/gh-axi.js'), ...call.args],
      { ...call.environment, GH_BIN: gh }, call.secrets, { ...call.limits, credentialTrust: [...trust(), { ...trust()[0], mode: 'ca' }] })
    expect(decode((await runBundled()).stdout)).toMatchObject({ remaining: 4999 })
    applicationRequests = []
    serve('rotated')
    expect((await runBundled()).exitCode).not.toBe(0)
    expect(applicationRequests).toEqual([])
    serve('leaf')
    const heldCall = await createGhAdapter({ getCredential: async () => ({ origin: endpoint, auth: 'token', token: 'CANARY-managed-token' }) })
      .prepare(['api', '/held'], { id: 'synthetic-credential', tool: 'gh-axi', revision: 1 })
    const controller = new AbortController()
    const reached = once(server, 'request')
    const running = runner.run('hybrid-axi', 'synthetic-user', gh, heldCall.args, heldCall.environment, heldCall.secrets, { ...heldCall.limits, credentialTrust: trust(), signal: controller.signal })
    const cancelled = expect(running).rejects.toMatchObject({ code: 'CANCELLED' })
    const [inc] = await reached
    const closed = once(inc.socket, 'close')
    controller.abort()
    await cancelled; await closed
    expect(readdirSync(runnerRoot)).toEqual([])
  } finally { await runner.shutdown() }
})

const kubernetesBinary = join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js')
async function kubernetesCall(runner: Runner, args: string[], saved = trust(), token = 'CANARY-kubernetes-token', signal?: AbortSignal, identity?: Record<string, string>) {
  const adapter = await createKubernetesAdapter({ getCredential: async () => ({ origin: endpoint,
    ...(identity ?? { auth: 'token', token }), certificateAuthority: pem('ca') }), getSettings: () => ({ allowWrites: true }) }, kubernetesBinary, join(directory, 'workflow'))
  const call = await adapter.prepare(args, { id: 'synthetic-credential', tool: 'kubernetes-axi', revision: 1 })
  return runner.run('hybrid-axi', 'synthetic-user', call.executable, [call.args[0], '--json', ...call.args.slice(1)], call.environment, call.secrets,
    { ...call.limits, signal, credentialTrust: saved, kubernetesRequests: { root: join(directory, 'workflow'), scope: 'a'.repeat(64) } }, {}, call.files)
}

nativeTest('pinned kubectl enforces pins, tlsServerName guard, workflow identity binding, byte-session refusal, and cancellation', async () => {
  kubernetes = true
  const runner = await Runner.create(runnerRoot)
  try {
    expect(() => runner.caBundleFor({ endpoint, transport: 'kubectl' }, trust())).toThrow('hosted byte sessions require issuing CA trust')
    const cred = { origin: endpoint, auth: 'token', token: 'CANARY-kubernetes-token', certificateAuthority: pem('ca'), tlsServerName: 'localhost' }
    await expect(kubernetesCall(runner, ['version'], [], undefined, undefined, cred)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
    await expect(preflight('kubernetes-axi', cred, [])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
    expect(JSON.parse((await kubernetesCall(runner, ['version'])).stdout)).toMatchObject({ gitVersion: 'v1.32.2' })
    serve('rotated')
    expect((await kubernetesCall(runner, ['version'])).exitCode).not.toBe(0)
    serve('leaf')

    const prepare = ['prepare', '--', 'create', 'configmap', 'synthetic-new', '--from-literal=mode=prepared']
    const id = { auth: 'certificate', clientCertificate: storedIdentity.certificate, privateKey: storedIdentity.privateKey }
    const prepared = await kubernetesCall(runner, prepare, trust(), undefined, undefined, id)
    const { request: reqId } = JSON.parse(prepared.stdout)
    const { digest } = JSON.parse((await kubernetesCall(runner, ['preview', reqId], trust(), undefined, undefined, id)).stdout)
    const wrongId = { auth: 'certificate', clientCertificate: otherIdentity.certificate, privateKey: otherIdentity.privateKey }
    expect(JSON.parse((await kubernetesCall(runner, ['confirm', reqId, '--digest', digest], trust(), undefined, undefined, wrongId)).stdout).error.code).toBe('PREVIEW_MISMATCH')
    expect(JSON.parse((await kubernetesCall(runner, ['confirm', reqId, '--digest', digest], trust(), undefined, undefined, id)).stdout)).toMatchObject({ state: 'complete', results: [{ outcome: 'committed' }] })

    const controller = new AbortController()
    let reached!: (i: IncomingMessage) => void
    const held = new Promise<IncomingMessage>(r => { reached = r })
    const onReq = (i: IncomingMessage) => { if (i.url?.split('?')[0].endsWith('/held')) reached(i) }
    server.on('request', onReq)
    try {
      const running = kubernetesCall(runner, ['native', '--', 'get', '--raw=/api/v1/namespaces/default/configmaps/held'], trust(), 'CANARY-kubernetes-token', controller.signal)
      const cancelled = expect(running).rejects.toMatchObject({ code: 'CANCELLED' })
      const inc = await Promise.race([held, running.then(r => { throw new Error(r.stdout + r.stderr) })])
      const closed = once(inc.socket, 'close')
      controller.abort()
      await cancelled; await closed
    } finally { controller.abort(); server.off('request', onReq) }
    expect(readdirSync(runnerRoot)).toEqual([])
  } finally { await runner.shutdown() }
})
