import { execFileSync } from 'node:child_process'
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

test.each([
  ['get', 'pods', '-n', 'synthetic', '--selector=app=synthetic'],
  ['get', 'secrets'], ['get', 'deployments', '--continue=opaque'],
  ['describe', 'deployment', 'synthetic'],
  ['describe', 'deployment', 'secret'],
  ['describe', 'deployment', 'secret.example'],
  ['describe', 'deployment/secret'],
  ['native', '--', 'describe', 'deployments,configmaps'],
  ['native', '--', 'describe', 'deployment', 'secret'],
  ['native', '--', 'describe', 'deployment', 'secret.example'],
  ['native', '--', 'describe', 'deployment/secret'],
  ['native', '--', 'get', 'deploy', '-o', 'json'],
  ['native', '--', 'get', 'pods', 'secret'],
  ['native', '--', 'get', 'pods', 'secret.example'],
  ['native', '--', 'get', 'pods/secret'],
  ['native', '--', 'get', '--raw=/version'],
  ['native', '--', 'apply', 'view-last-applied', 'deployment/synthetic'],
  ['native', '--', 'apply', 'view-last-applied', 'deployment', 'secret'],
  ['native', '--', 'apply', 'view-last-applied', 'deployment', 'secret.example'],
  ['native', '--', 'apply', 'view-last-applied', 'deployment/secret'],
  ['rollout', 'status', 'deployment/synthetic', '--watch=false'],
  ['auth', 'can-i', 'get', 'pods'], ['auth', 'whoami'],
])('Kubernetes read arguments reach the pinned grammar unchanged: %j', async (...args) => {
  const call = await adapter.prepare(args, reference)
  expect(call.args).toEqual([native, ...args])
  expect(call.effect).toBe('read')
  expect(call.environment.KUBERNETES_AXI_READ_ONLY).toBe('true')
})

test.each([
  ['prepare', '--', 'delete', 'pod', 'synthetic'], ['preview', 'synthetic'], ['confirm', 'synthetic'],
  ['native', '--', 'apply', '-f', '/tmp/input'], ['native', '--', 'create', 'token', 'synthetic'],
  ['native', '--', 'debug', 'synthetic', '--attach=false', '--custom', '/tmp/spec'],
  ['native', '--', 'patch', 'deployment', 'synthetic', '--patch-file', '/tmp/patch'],
  ['native', '--', 'get', 'secrets'],
  ['native', '--', 'apply', 'view-last-applied', 'secret/synthetic'],
  ['describe', 'secret', 'synthetic-token'],
  ['describe', 'secrets.v1', 'synthetic-token'],
  ['describe', 'configmaps,secrets', '--all-namespaces'],
  ['native', '--', 'describe', 'configmap/synthetic', 'secret/synthetic-token'],
  ['native', '--', 'get', 'configmaps,secrets', '--help'],
  ['native', '--', 'get', 'configmap/synthetic', 'secret/synthetic-token', '--help'],
  ['native', '--', 'apply', 'view-last-applied', 'secrets,configmaps', '--all'],
  ['native', '--', 'apply', 'view-last-applied', 'configmap/synthetic', 'secrets.v1/synthetic-token'],
  ['native', '--', 'get', '--raw=/api/v1/namespaces/default/secrets'],
  ['native', '--', 'get', '--raw=/api/v1/namespaces/default/pods/synthetic/exec'],
  ['native', '--', 'get', 'pods', '-s', 'https://other.example', '--help'],
  ['get', 'pods', '--token=CANARY-forbidden'], ['get', 'pods', '--profile=other'],
  ['get', 'pods', '--insecure-skip-tls-verify', '--help'],
  ['get', 'pods', '-f', '/tmp/input'], ['get', 'pods', '--watch'],
  ['logs', 'synthetic', '--follow'], ['rollout', 'status', 'deployment/synthetic'],
  ['native', '--', 'get', 'pods', '--', '--token=CANARY-forbidden'],
])('Kubernetes refuses operations outside the read boundary before credentials: %j', async (...args) => {
  const guarded = await createKubernetesAdapter({ getCredential: async () => { throw new Error('Credential acquisition must not happen') } }, native)
  await expect(guarded.prepare(args, reference)).rejects.toBeInstanceOf(ArtiumError)
})

test.each([
  ['native', '--', 'delete', 'pod', 'synthetic'],
  ['native', '--', 'patch', 'deployment', 'synthetic', '--type=merge', '-p', '{"spec":{"replicas":2}}'],
  ['native', '--', 'delete', '--raw=/api/v1/namespaces/default/configmaps/synthetic'],
])('Kubernetes native writes are open passthroughs sent without a write setting: %j', async (...args) => {
  const open = await createKubernetesAdapter({ getCredential: async () => credential, getSettings: () => ({}) }, native)
  expect(open.classify(args)).toEqual({ command: `native -- ${args[2]}`, effect: 'write' })
  expect(open.executesWrite?.(args)).toBe(true)
  const call = await open.prepare(args, reference)
  expect(call.args).toEqual([native, ...args])
  expect(call.effect).toBe('write')
  expect(call.environment.KUBERNETES_AXI_READ_ONLY).toBe('false')
  expect(call.environment.KUBERNETES_AXI_COLLECTION_DELETE).toBe('false')
})

test.each(['apply', 'apply set-last-applied', 'auth reconcile', 'create', 'create secret tls', 'replace'])('Kubernetes refuses the file-only native write %s', command => {
  expect(() => adapter.validateArgs(['native', '--', ...command.split(' '), '--help']))
    .toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test.each(['create', 'replace'])('Kubernetes refuses file-only native %s even with a raw path', command => {
  expect(() => adapter.validateArgs(['native', '--', command, '--raw=/api/v1/namespaces/default/configmaps']))
    .toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test.each(['certificate', 'create secret', 'create service', 'rollout', 'set'])('Kubernetes refuses group-only native write pick %s', command => {
  expect(() => adapter.validateArgs(['native', '--', ...command.split(' '), '--help']))
    .toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test('Kubernetes refuses native registry secret help at admission', () => {
  expect(() => adapter.validateArgs(['native', '--', 'create', 'secret', 'docker-registry', '--help']))
    .toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
})

test.each(['certificate', 'create secret', 'create secret docker-registry', 'create service', 'rollout', 'set'])('Kubernetes serves guarded help for %s', async command => {
  for (const workflow of ['prepare', 'server-dry-run']) {
    const call = await adapter.prepare([workflow, '--', ...command.split(' '), '--help'], reference)
    expect(call).toMatchObject({ effect: 'read', invocation: { command: `${workflow} -- ${command}`, help: true } })
    const stdout = execFileSync(process.execPath, call.args, { encoding: 'utf8' })
    const result = hostedStatus('kubernetes-axi', call.invocation, { stdout, stderr: '', exitCode: 0,
      durationMs: 1, outputBytes: { stdout: Buffer.byteLength(stdout), stderr: 0 }, timedOut: false,
      truncated: { stdout: false, stderr: false } })
    expect(decode(result.stdout)).toMatchObject({ usage: `artium-axi kubernetes-axi ${workflow} -- ${command} [flags]` })
  }
})

test('Kubernetes native write help stays a read', async () => {
  const call = await adapter.prepare(['native', '--', 'delete', '--help'], reference)
  expect(call.effect).toBe('read')
  expect(call.environment.KUBERNETES_AXI_READ_ONLY).toBe('true')
  expect(adapter.executesWrite?.(['native', '--', 'delete', '--help'])).toBe(false)
})

test('Kubernetes uses a private SecretRef and owned CA projection', async () => {
  const call = await adapter.prepare(['get', 'pods'], reference)
  expect(call.args.join(' ')).not.toContain(credential.token)
  const profile = JSON.parse(String(call.files[0].content)).profiles.artium
  expect(profile.token).toEqual({ env: 'ARTIUM_SECRET_0' })
  expect(call.environment.ARTIUM_SECRET_0).toBe(credential.token)
  expect(call.files[0].appendTrustedCaAt).toEqual(['profiles', 'artium', 'certificateAuthority'])
  expect(call.limits.systemCaBundle).toEqual({ endpoint: credential.origin, transport: 'kubectl',
    hostModule: new URL('../dist/cli.js', pathToFileURL(native)).href })
  expect(toolAllowsWrites('kubernetes-axi', { allowWrites: true })).toBe(true)
})

test.each([
  { origin: 'http://cluster.example' }, { origin: 'https://cluster.example/path' },
  { token: { env: 'AMBIENT_TOKEN' } }, { writes: { allowWrites: true } },
  { auth: 'certificate', token: undefined, clientCertificate: 'CANARY-client-cert' },
])('Kubernetes rejects unsafe or incomplete managed identity: %j', change => {
  expect(kubernetesProfile.credentialSchema.safeParse({ ...credential, ...change }).success).toBe(false)
})

test('Kubernetes certificate identity stores its private key as a SecretRef', async () => {
  const certificate = { origin: credential.origin, auth: 'certificate', certificateAuthority: credential.certificateAuthority,
    clientCertificate: 'CANARY-client-cert', privateKey: 'CANARY-client-key' }
  const client = await createKubernetesAdapter({ getCredential: async () => certificate }, native)
  const call = await client.prepare(['get', 'pods'], reference)
  expect(JSON.parse(String(call.files[0].content)).profiles.artium.privateKey).toEqual({ env: 'ARTIUM_SECRET_0' })
  expect(call.environment.ARTIUM_SECRET_0).toBe(certificate.privateKey)
})

test.each([
  ['prepare', '--', 'create', 'configmap', 'synthetic', '--from-literal=mode=synthetic'],
  ['server-dry-run', '--', 'label', 'configmap', 'synthetic', 'mode=synthetic'],
  ['confirm', '11111111-1111-4111-8111-111111111111', '--digest', 'a'.repeat(64)],
])('Kubernetes workflow requires administrator permission before credentials: %j', async (...args) => {
  const denied = await createKubernetesAdapter({ getCredential: async () => { throw new Error('Unexpected credential acquisition') } }, native, '/synthetic/requests')
  await expect(denied.prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
})

test.each([
  { args: ['prepare', '--', 'create', 'configmap', 'synthetic', '--from-literal=mode=synthetic'], readOnly: 'false', effect: 'read' },
  { args: ['server-dry-run', '--', 'label', 'configmap', 'synthetic', 'mode=synthetic'], readOnly: 'false', effect: 'read' },
  { args: ['preview', '11111111-1111-4111-8111-111111111111'], readOnly: 'true', effect: 'read' },
  { args: ['confirm', '11111111-1111-4111-8111-111111111111', '--digest', 'a'.repeat(64)], readOnly: 'false', effect: 'write' },
])('Kubernetes preserves the native workflow and SecretRef profile: $args', async ({ args, readOnly, effect }) => {
  const writable = await createKubernetesAdapter({ getSettings: () => ({ allowWrites: true }),
    getCredential: async () => ({ ...credential, allowWrites: true }) }, native, '/synthetic/requests')
  const prepared = await writable.prepare(args, reference)
  expect(prepared).toMatchObject({ args: [native, ...args], effect, kubernetesWorkflowRoot: '/synthetic/requests',
    environment: { KUBERNETES_AXI_READ_ONLY: readOnly } })
  expect(JSON.parse(String(prepared.files[0].content)).profiles.artium).toEqual({
    ...credential, token: { env: 'ARTIUM_SECRET_0' } })
})

test('Kubernetes managed native help describes supported strict leaf pins', async () => {
  const call = await adapter.prepare(['native', '--', 'get', '--help'], reference)
  const stdout = execFileSync(process.execPath, call.args, { encoding: 'utf8' })
  const result = hostedStatus('kubernetes-axi', call.invocation, { stdout, stderr: '', exitCode: 0,
    durationMs: 1, outputBytes: { stdout: Buffer.byteLength(stdout), stderr: 0 }, timedOut: false,
    truncated: { stdout: false, stderr: false } })
  const document = decode(rewriteSuggestions(result.stdout, 'kubernetes-axi', false,
    { command: 'native --', help: true })) as { help: string[] }
  expect(document.help.join('\n')).toContain('Managed token and client-certificate reads and mutation workflows also support saved strict leaf pins.')
  expect(document.help.join('\n')).toContain('Native kubeconfig certificates, credential helpers, TLS server-name overrides and hosted byte sessions remain refused with pins.')
})

test('Kubernetes native resource data with help-shaped fields is preserved byte for byte', () => {
  const output = JSON.stringify({ apiVersion: 'example.test/v1', kind: 'Task', metadata: { name: 'synthetic' },
    command: 'get', flags: ['server'], help: ['Keep this resource field exactly.'] }) + '\n'
  expect(rewriteSuggestions(output, 'kubernetes-axi', false, { command: 'native --', help: false })).toBe(output)
})

test.each(['prepare', 'server-dry-run'].flatMap(workflow => [
  ['create', 'rolebinding', 'synthetic', '--clusterrole=view', '--user=synthetic-user'],
  ['create', 'clusterrolebinding', 'synthetic', '--clusterrole=view', '--user', 'synthetic-user'],
  ['set', 'subject', 'rolebinding', 'synthetic', '--user=synthetic-user'],
].map(mutation => [workflow, '--', ...mutation])))('Kubernetes admits RBAC subject users through each mutation workflow (R1): %j', async (...args) => {
  const writable = await createKubernetesAdapter({ getSettings: () => ({ allowWrites: true }),
    getCredential: async () => credential }, native, '/synthetic/requests')
  writable.validateArgs(args)
  const call = await writable.prepare(args, reference)
  expect(call.args).toEqual([native, ...args])
  expect(writable.blockedFlags).not.toContain('--user')
})

test.each([
  ['get', 'pods', '--user=synthetic-user'],
  ['native', '--', 'get', 'pods', '--user=synthetic-user'],
  ['prepare', '--', 'create', 'rolebinding', 'synthetic', '--clusterrole=view', '--token=CANARY-forbidden'],
  ['server-dry-run', '--', 'set', 'subject', 'rolebinding', 'synthetic', '--user=synthetic-user', '--context=other'],
])('Kubernetes still refuses identity overrides by command (R1): %j', async (...args) => {
  await expect(adapter.prepare(args, reference)).rejects.toBeInstanceOf(ArtiumError)
})

test.each([
  { format: 'JSON', serialize: JSON.stringify, parse: JSON.parse },
  { format: 'TOON', serialize: encode, parse: decode },
].flatMap(format => [
  { command: 'prepare -- create rolebinding', suggestion: 'kubernetes-axi preview 11111111-1111-4111-8111-111111111111' },
  { command: 'preview', suggestion: `kubernetes-axi confirm 11111111-1111-4111-8111-111111111111 --digest ${'a'.repeat(64)}` },
].map(workflow => ({ ...format, ...workflow }))))('Kubernetes $command suggestions retain managed context in $format (R2)', ({ serialize, parse, command, suggestion }) => {
  const document = { request: '11111111-1111-4111-8111-111111111111', help: [suggestion],
    data: { help: ['kubernetes-axi preview resource-owned-value'] } }
  const output = serialize(document) + '\n'
  const result = { stdout: output, stderr: output, exitCode: 0, durationMs: 1, timedOut: false,
    outputBytes: { stdout: output.length, stderr: output.length }, truncated: { stdout: false, stderr: false } }
  const hosted = hostedStatus('kubernetes-axi', { command, help: false }, result)
  expect(parse(hosted.stdout)).toEqual({ ...document, help: ['artium-axi ' + suggestion] })
  expect(parse(hosted.stderr)).toEqual({ ...document, help: ['artium-axi ' + suggestion] })
  expect(rewriteSuggestions(hosted.stdout, 'kubernetes-axi')).toBe(hosted.stdout)
})

test.each([
  ['native', '--', 'get', 'pods', '-Ah', '--help=false'],
  ['native', '--', 'get', 'pods', '--help=true', '-Ah=false'],
  ['native', '--', 'get', 'pods', '-l', '-h'],
  ['native', '--', 'get', 'pods', '-lAh'],
])('Kubernetes non-help output follows the pinned grammar: %j', async (...args) => {
  const call = await adapter.prepare(args, reference)
  const output = JSON.stringify({ command: 'get', flags: ['--server'], help: ['Keep this resource field exactly.'] }) + '\n'
  const result = { stdout: output, stderr: output, exitCode: 0, durationMs: 1, timedOut: false,
    outputBytes: { stdout: output.length, stderr: output.length }, truncated: { stdout: false, stderr: false } }
  const hosted = hostedStatus('kubernetes-axi', call.invocation, result)
  expect(hosted).toEqual(result)
  expect(rewriteSuggestions(hosted.stdout, 'kubernetes-axi')).toBe(output)
  expect(rewriteSuggestions(hosted.stderr, 'kubernetes-axi')).toBe(output)
})
