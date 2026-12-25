import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { expect, test } from 'vitest'
import { createGiteaAdapter, giteaProfile } from './gitea.js'
import { validateFileInput } from '../../shared/file-input.js'
import { createTransferScope, transferTargetDigest } from '../transfer.js'

const reference = { id: 'synthetic', tool: 'gitea-axi', revision: 7 } as const
const operation = 'issueEditIssue'
const confirmation = '11111111-1111-4111-8111-111111111111'
const secret = 'CANARY-protected-value'
const command = ['issue', 'edit', '42', '--repo', 'example/project', '--title', 'Updated', '--allow-write', operation]

function adapter(operations: string[] = [operation], enabled = true) {
  const settings = { writes: { allowWrites: enabled, operations } }
  return createGiteaAdapter({ getSettings: () => settings,
    getCredential: async () => ({ origin: 'https://forge.example', tokenOrigin: 'https://forge.example', token: 'CANARY-gitea-token', ...settings }),
  }, join(tmpdir(), 'synthetic-gitea-writes.log'))
}

test('credential schema refuses insecure HTTP, paths, mismatched tokenOrigin, and allowInsecureHttp', () => {
  for (const bad of [
    { origin: 'http://forge.example', tokenOrigin: 'http://forge.example' },
    { origin: 'https://forge.example/path', tokenOrigin: 'https://forge.example/path' },
    { origin: 'https://forge.example', tokenOrigin: 'https://other.example' },
    { origin: 'https://forge.example', tokenOrigin: 'https://forge.example', allowInsecureHttp: true },
  ]) expect(giteaProfile.credentialSchema.safeParse({ ...bad, token: 'CANARY' }).success).toBe(false)
})

test('metadata reads preserve query values and enforce pathname/secret boundaries', async () => {
  const tool = adapter([], false)
  for (const args of [['api', 'repos/search?q=hello%20world'], ['api', 'GET', 'repos/search?q=100%25'], ['api', 'repos/search?q=hello?world']]) {
    const call = await tool.prepare(args, reference)
    expect(call.args.slice(1)).toEqual(args)
    expect(call.invocation).toEqual({ command: 'api', help: false })
  }
  for (const [path, code] of [
    ['repos/search?q=a&to%6ben=CANARY', 'FLAG_BLOCKED'], ['repos/search?q=a&password=CANARY', 'FLAG_BLOCKED'],
    ['repos/%2e%2e/search', 'INVALID_INPUT'], ['repos/example%2fproject', 'INVALID_INPUT'], ['repos/search?q=a#frag', 'INVALID_INPUT'],
  ] as const) expect(() => tool.validateArgs(['api', path])).toThrow(expect.objectContaining({ code }))
})

test('rejects unavailable code search, unsupported groups, and out-of-budget watch timeouts', async () => {
  const tool = adapter([], false)
  for (const args of [['search', 'code', 's'], ['issue'], ['workflow', '--help'], ['-x'],
    ['pr', 'checks', '42', '--repo', 'example/project', '--watch', '--timeout=51'],
    ['pr', 'checks', '42', '--repo', 'example/project', '--watch', '--timeout=0']]) {
    expect(() => tool.validateArgs(args)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  }
  const watch = await tool.prepare(['pr', 'checks', '42', '--repo', 'example/project', '--watch=true', '--timeout', '50'], reference)
  expect(watch.limits.timeoutMs).toBe(60_000)
})

test('native preview, confirmation, revision binding, reconciliation, and policy enforcement', async () => {
  const tool = adapter()
  const preview = await tool.prepare([...command, '--preview'], reference)
  expect(preview.effect).toBe('read')
  expect(preview.environment).toMatchObject({ GITEA_AXI_READ_ONLY: 'false', GITEA_AXI_HOST_WRITE_OPERATIONS: operation })
  expect(JSON.parse(preview.environment.GITEA_AXI_CREDENTIAL_REVISION)).toEqual({ reference, settings: { writes: { allowWrites: true, operations: [operation] } } })
  const confirmed = await tool.prepare([...command, '--preview=false', '--confirm', confirmation], reference)
  expect(confirmed.effect).toBe('write')
  expect(confirmed.write?.checkArgs).toEqual(['write', 'reconcile', confirmation])
  expect((await adapter([operation], false).prepare(['write', 'reconcile', confirmation], reference)).effect).toBe('read')
  await expect(adapter([operation], false).prepare([...command, '--preview'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  await expect(adapter(['issueCreateIssue'], true).prepare([...command, '--preview'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  const credOnly = createGiteaAdapter({ getCredential: async () => ({ origin: 'https://forge.example', tokenOrigin: 'https://forge.example', token: 'CANARY', writes: { allowWrites: true, operations: [operation] } }) })
  await expect(credOnly.prepare([...command, '--preview'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
})

test('file uploads, clustered release flags, secret scanning, and unsafe input refusal', async () => {
  const input = { files: [{ name: 'notes.md', contentBase64: Buffer.from('Synthetic notes').toString('base64') }] }
  const args = ['release', 'create', 'v1', '--repo', 'example/project', '-dpF', 'notes.md', '--allow-write', 'repoCreateRelease', '--confirm', confirmation]
  expect(() => validateFileInput('gitea-axi', args, input)).not.toThrow()
  const release = await adapter(['repoCreateRelease']).prepare(args, reference, input)
  expect(release.args.slice(1)).toEqual(['release', 'create', 'v1', '--repo', 'example/project', '--draft', '--prerelease', '--notes-file', 'notes.md', '--allow-write', 'repoCreateRelease', '--confirm', confirmation])
  expect(release.fileArguments?.map(i => release.args[i])).toEqual(['notes.md'])
  const stdinRelease = await adapter(['repoCreateRelease']).prepare(['release', 'create', 'v1', '--repo', 'example/project', '-dpF-', '--allow-write', 'repoCreateRelease', '--preview'], reference, { stdin: 'Notes' })
  expect(stdinRelease.fileArguments).toEqual([])
  const secArgs = ['secret', 'set', 'SYNTHETIC', '--repo', 'example/project', '--input', '-', '--allow-write', 'updateRepoSecret', '--preview']
  const secCall = await adapter(['updateRepoSecret']).prepare(secArgs, reference, { stdin: secret })
  expect(secCall.secrets).toContain(secret)
  expect(secCall.args.join(' ')).not.toContain(secret)
  expect(adapter(['updateRepoSecret']).sensitiveInput?.(secArgs, { stdin: secret })).toBe(true)
  const jsonSec = await adapter(['updateRepoSecret']).prepare(['api', 'PUT', 'repos/example/project/actions/secrets/SYNTHETIC', '--input', '-'], reference, { stdin: JSON.stringify({ data: secret }) })
  expect(jsonSec.secrets).toContain(secret)
  const varCall = await adapter(['createRepoVariable']).prepare(['variable', 'set', 'SYNTHETIC', '--repo', 'example/project', '--body=', '--allow-write', 'createRepoVariable', '--preview'], reference)
  expect(varCall.args).toContain('--body=')
  for (const bad of [
    ['secret', 'set', 'SYNTHETIC', '--repo', 'example/project', '--body', secret, '--allow-write', 'updateRepoSecret', '--preview'],
    ['api', 'PUT', 'repos/example/project/actions/secrets/SYNTHETIC', '--raw-field', 'data=' + secret],
    ['api', 'GET', 'repos/example/project', '--input', '-'],
    ['repo', 'create', 'example/project', '--source', '/tmp/repo', '--allow-write', 'createCurrentUserRepo', '--preview'],
  ]) expect(() => adapter(['updateRepoSecret']).validateArgs(bad, { stdin: secret })).toThrow()
  await expect(adapter().prepare([...command, '--preview', '--body-file', '/tmp/other'], reference)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test('API passthrough writes, admin hook blocks, and managed release downloads', async () => {
  const off = adapter([], false)
  for (const [method, path, id] of [['POST', 'repos/example/project/labels', 'issueCreateLabel'], ['DELETE', 'repos/example/project/labels/7', 'issueDeleteLabel']] as const) {
    const call = await off.prepare(['api', method, path], reference)
    expect(call).toMatchObject({ effect: 'write', environment: { GITEA_AXI_READ_ONLY: 'false', GITEA_AXI_HOST_WRITE_OPERATIONS: id } })
    expect(JSON.parse(String(call.files!.find(f => f.name === 'gitea-axi/config.json')!.content)).profiles.artium.writes).toEqual({ allowWrites: true, operations: [id] })
  }
  for (const [method, path] of [['POST', 'admin/hooks'], ['POST', 'repos/example/project/hooks'], ['POST', 'repos/migrate']] as const) {
    await expect(adapter([], true).prepare(['api', method, path], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }
  const dlOp = 'gitea.release.download'
  const scope = createTransferScope({ userId: 'synthetic', sessionFamilyId: 'f' }, { id: 'c', revision: 7 },
    { selection: { operation: dlOp, selector: 'example/project/releases/v1+build/77', type: 'attachment' }, targetDigest: transferTargetDigest('/controlled/new.bin') })
  const dlArgs = ['release', 'download', '--repo', 'example/project', '--asset-id', '77', '--output', '/controlled/archive', '--', 'releases/v1+build']
  await expect(adapter([dlOp], false).prepareArtifact!(dlArgs, reference, scope)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  await expect(adapter([dlOp]).prepareArtifact!(dlArgs, { ...reference, revision: 8 }, scope)).rejects.toMatchObject({ code: 'REVISION_CONFLICT' })
  expect((await adapter([dlOp]).prepareArtifact!(dlArgs, reference, scope)).environment.GITEA_AXI_READ_ONLY).toBe('true')
})
