import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { decode, encode } from '@toon-format/toon'
import { expect, test } from 'vitest'
import { createKubernetesAdapter, kubernetesProfile } from './kubernetes.js'
import { toolAllowsWrites } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { rewriteSuggestions } from '../../cli/rewrite.js'
import { hostedStatus } from './hosted-status.js'

const native = join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js')
const credential = { origin: 'https://cluster.example', auth: 'token', certificateAuthority: 'CANARY-CA-PEM', token: 'CANARY-kubernetes-token' }
const reference = { id: 'synthetic', tool: 'kubernetes-axi', revision: 1 } as const
const adapter = await createKubernetesAdapter({ getCredential: async () => credential }, native)

test('read arguments, SecretRef/CA projection, and certificate identity', async () => {
  for (const args of [
    ['get', 'pods', '-n', 'synthetic', '--selector=app=synthetic'], ['describe', 'deployment/secret'],
    ['native', '--', 'get', '--raw=/version'], ['native', '--', 'apply', 'view-last-applied', 'deployment/secret'],
    ['rollout', 'status', 'deployment/synthetic', '--watch=false'], ['auth', 'whoami'],
  ]) {
    const call = await adapter.prepare(args, reference)
    expect(call).toMatchObject({ args: [native, ...args], effect: 'read', environment: { KUBERNETES_AXI_READ_ONLY: 'true' } })
  }
  const call = await adapter.prepare(['get', 'pods'], reference)
  expect(call.args.join(' ')).not.toContain(credential.token)
  expect(JSON.parse(String(call.files[0].content)).profiles.artium.token).toEqual({ env: 'ARTIUM_SECRET_0' })
  expect(call.files[0].appendTrustedCaAt).toEqual(['profiles', 'artium', 'certificateAuthority'])
  expect(call.limits.systemCaBundle).toEqual({ endpoint: credential.origin, transport: 'kubectl', hostModule: new URL('../dist/cli.js', pathToFileURL(native)).href })
  expect(toolAllowsWrites('kubernetes-axi', { allowWrites: true })).toBe(true)

  const cert = { origin: credential.origin, auth: 'certificate', certificateAuthority: credential.certificateAuthority, clientCertificate: 'CANARY-cert', privateKey: 'CANARY-key' }
  const certCall = await (await createKubernetesAdapter({ getCredential: async () => cert }, native)).prepare(['get', 'pods'], reference)
  expect(JSON.parse(String(certCall.files[0].content)).profiles.artium.privateKey).toEqual({ env: 'ARTIUM_SECRET_0' })
  for (const bad of [{ origin: 'http://cluster.example' }, { token: { env: 'AMBIENT' } }, { writes: { allowWrites: true } }, { auth: 'certificate', token: undefined }]) {
    expect(kubernetesProfile.credentialSchema.safeParse({ ...credential, ...bad }).success).toBe(false)
  }
})

test('refuses secret reads, file-only writes, identity overrides, and ungranted workflows before credentials', async () => {
  const guarded = await createKubernetesAdapter({ getCredential: async () => { throw new Error('must not read') } }, native, '/synthetic/requests')
  for (const args of [
    ['native', '--', 'get', 'secrets'], ['describe', 'secret', 'synthetic-token'], ['describe', 'configmaps,secrets', '--all-namespaces'],
    ['native', '--', 'get', '--raw=/api/v1/namespaces/default/secrets'], ['native', '--', 'get', '--raw=/api/v1/namespaces/default/pods/s/exec'],
    ['native', '--', 'apply', '-f', '/tmp/input'], ['native', '--', 'create', 'token', 's'], ['native', '--', 'create', 'secret', 'docker-registry', '--help'],
    ['native', '--', 'replace', '--raw=/api/v1/namespaces/default/configmaps'], ['get', 'pods', '--token=CANARY'],
    ['get', 'pods', '--insecure-skip-tls-verify', '--help'], ['get', 'pods', '--watch'], ['logs', 's', '--follow'],
    ['get', 'pods', '--user=synthetic-user'], ['native', '--', 'get', 'pods', '--', '--token=CANARY'],
    ['prepare', '--', 'create', 'configmap', 's', '--from-literal=a=b'], ['confirm', '11111111-1111-4111-8111-111111111111', '--digest', 'a'.repeat(64)],
  ]) await expect(guarded.prepare(args, reference)).rejects.toBeInstanceOf(ArtiumError)
})

test('native passthrough writes, guarded mutation workflows, and RBAC --user subject admission', async () => {
  const open = await createKubernetesAdapter({ getCredential: async () => credential, getSettings: () => ({}) }, native)
  for (const args of [
    ['native', '--', 'delete', 'pod', 'synthetic'],
    ['native', '--', 'patch', 'deployment', 'synthetic', '--type=merge', '-p', '{"spec":{"replicas":2}}'],
  ]) {
    const call = await open.prepare(args, reference)
    expect(call).toMatchObject({ effect: 'write', environment: { KUBERNETES_AXI_READ_ONLY: 'false', KUBERNETES_AXI_COLLECTION_DELETE: 'false' } })
  }
  expect((await adapter.prepare(['native', '--', 'delete', '--help'], reference)).effect).toBe('read')

  const writable = await createKubernetesAdapter({ getSettings: () => ({ allowWrites: true }),
    getCredential: async () => ({ ...credential, allowWrites: true }) }, native, '/synthetic/requests')
  for (const [args, readOnly, effect] of [
    [['prepare', '--', 'create', 'configmap', 's', '--from-literal=a=b'], 'false', 'read'],
    [['preview', '11111111-1111-4111-8111-111111111111'], 'true', 'read'],
    [['confirm', '11111111-1111-4111-8111-111111111111', '--digest', 'a'.repeat(64)], 'false', 'write'],
    [['prepare', '--', 'create', 'rolebinding', 's', '--clusterrole=view', '--user=synthetic-user'], 'false', 'read'],
  ] as const) {
    const call = await writable.prepare([...args], reference)
    expect(call).toMatchObject({ effect, kubernetesWorkflowRoot: '/synthetic/requests', environment: { KUBERNETES_AXI_READ_ONLY: readOnly } })
  }
  expect(writable.blockedFlags).not.toContain('--user')
})

test('hostedStatus rewrites workflow suggestions while preserving resource data byte for byte', async () => {
  const resource = JSON.stringify({ apiVersion: 'example.test/v1', kind: 'Task', command: 'get', flags: ['server'], help: ['Keep this.'] }) + '\n'
  expect(rewriteSuggestions(resource, 'kubernetes-axi', false, { command: 'native --', help: false })).toBe(resource)
  const doc = { request: '11111111-1111-4111-8111-111111111111', help: ['kubernetes-axi preview 11111111-1111-4111-8111-111111111111'], data: { help: ['kubernetes-axi preview resource'] } }
  const toon = encode(doc) + '\n'
  const hosted = hostedStatus('kubernetes-axi', { command: 'prepare -- create rolebinding', help: false },
    { stdout: toon, stderr: toon, exitCode: 0, durationMs: 1, timedOut: false, outputBytes: { stdout: toon.length, stderr: toon.length }, truncated: { stdout: false, stderr: false } })
  expect(decode(hosted.stdout)).toEqual({ ...doc, help: ['artium-axi kubernetes-axi preview 11111111-1111-4111-8111-111111111111'] })
  const nonHelp = await adapter.prepare(['native', '--', 'get', 'pods', '-Ah', '--help=false'], reference)
  expect(hostedStatus('kubernetes-axi', nonHelp.invocation, { stdout: resource, stderr: '', exitCode: 0, durationMs: 1, timedOut: false, outputBytes: { stdout: resource.length, stderr: 0 }, truncated: { stdout: false, stderr: false } }).stdout).toBe(resource)
})
