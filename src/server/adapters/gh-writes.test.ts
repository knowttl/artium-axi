import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { expect, test, vi } from 'vitest'
import { decode } from '@toon-format/toon'
import inventory from '../../../tools/inventories/gh-axi.json' with { type: 'json' }
import { nativeSettingsSchemas } from '../../shared/api.js'
import { createGhAdapter, ghWritePolicy } from './gh.js'
import { prepareRunJournal } from './run-journal.js'
import { writeInput } from '../runner/input.js'
import { redactArguments } from '../audit/redact.js'
import { GithubAppTokenCache } from './github-app-tokens.js'
import { hostedStatus } from './hosted-status.js'
import type { PreparedCall } from './types.js'

const reference = { id: 'synthetic-github', tool: 'gh-axi' as const, revision: 1 }
const credential = { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }

function executeWrite(call: PreparedCall, input?: { stdin?: string }, environment: Record<string, string> = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'artium-gh-write-'))
  try {
    const fake = join(directory, 'gh.ts')
    writeFileSync(fake, readFileSync('test/fixtures/fake-gh.ts', 'utf8').replace('#!/usr/bin/env node', `#!${process.execPath}`))
    chmodSync(fake, 0o755)
    const log = join(directory, 'calls.jsonl')
    const child = spawnSync(process.execPath, [call.invocation?.nativeGh ? fake : resolve('tools/node_modules/gh-axi/dist/bin/gh-axi.js'), ...call.args], {
      cwd: directory, encoding: 'utf8', input: input?.stdin,
      env: { PATH: process.env.PATH, ...call.environment, GH_BIN: fake, ARTIUM_TEST_GH_WRITES: '1', ARTIUM_TEST_GH_LOG: log, ...environment },
    })
    expect(child.status, child.stdout + child.stderr).toBe(0)
    expect(child.stdout + child.stderr).not.toContain(credential.token)
    const result = hostedStatus('gh-axi', call.invocation, { stdout: child.stdout, stderr: child.stderr,
      exitCode: child.status!, durationMs: 1, outputBytes: { stdout: Buffer.byteLength(child.stdout), stderr: Buffer.byteLength(child.stderr) },
      timedOut: false, truncated: { stdout: false, stderr: false } })
    return { result, calls: readFileSync(log, 'utf8').trim().split('\n').map(line => JSON.parse(line) as string[]) }
  } finally { rmSync(directory, { recursive: true, force: true }) }
}

async function confirmed(args: string[], operation = args.slice(0, 2).join(' ')) {
  const adapter = createGhAdapter({ getCredential: async () => credential,
    getSettings: () => ({ writes: { allowWrites: true, operations: [operation] } }) })
  const confirm = (await adapter.prepare(args, reference)).preview!.confirm
  return adapter.prepare([...args, '--confirm', confirm], reference)
}

test.each([
  ['issue comment', ['1'], ['--body=content']],
  ['pr merge', ['1'], ['--method=squash']],
  ['workflow run', ['123'], ['--ref=main', '--field=message=synthetic']],
  ['gist create', [], ['--filename=synthetic.txt', '--secret']],
  ['project create', [], ['--owner=canary', '--title=synthetic']],
  ['issue transfer', ['1'], ['--to-repo=canary/destination']],
] satisfies [string, string[], string[]][])('%s requires exact admin op, host confirmation, journal, and secret isolation', async (operation, rest, flags) => {
  const route = inventory.commands.find(r => r.command === operation)!
  const args = [...operation.split(' '), ...rest, ...flags, ...(route.repository ? ['-R', 'canary/repo'] : [])]
  const input = operation.startsWith('gist ') ? { stdin: 'synthetic' } : undefined
  const getCredential = vi.fn(async () => credential)
  let settings: Record<string, unknown> = {}
  const adapter = createGhAdapter({ getCredential, getSettings: () => settings })
  await expect(adapter.prepare(args, reference, input)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
  settings = { writes: { allowWrites: true, operations: [operation] } }
  const preview = await adapter.prepare(args, reference, input)
  expect(preview).toMatchObject({ effect: 'read', preview: { operation, confirm: expect.stringMatching(/^[a-f0-9]{64}$/) }, secrets: [] })
  const call = await adapter.prepare([...args, '--confirm', preview.preview!.confirm], reference, input)
  expect(call).toMatchObject({ effect: 'write', environment: { GH_TOKEN: credential.token }, write: { operation } })
  expect(call.args).not.toContain('--confirm')
  expect((await adapter.prepare(call.write!.checkArgs, reference)).effect).toBe('read')
  expect(await (await prepareRunJournal(call.environment, 'gh-axi', call.effect)).action(true)).toBe('write')
  expect(await (await prepareRunJournal(call.environment, 'gh-axi', call.effect)).action(false)).toBe('unknown')
  executeWrite(call, input)
})

test('release upload binds client files to confirmation, stages uploads, and refuses bad file inputs', async () => {
  const file = { name: 'checksums.txt', size: 3, contentBase64: Buffer.from('one').toString('base64') }
  const args = ['release', 'upload', 'v1', file.name, '-R', 'canary/repo']
  const adapter = createGhAdapter({ getCredential: async () => credential,
    getSettings: () => ({ writes: { allowWrites: true, operations: ['release upload', 'issue comment'] } }) })
  const confirm = (await adapter.prepare(args, reference, { files: [file] })).preview!.confirm
  await expect(adapter.prepare([...args, '--confirm', confirm], reference, { files: [{ ...file, contentBase64: Buffer.from('two').toString('base64') }] }))
    .rejects.toMatchObject({ code: 'INVALID_INPUT' })
  const call = await adapter.prepare([...args, '--confirm', confirm], reference, { files: [file] })
  expect(call.fileArguments).toEqual([3])
  const dir = mkdtempSync(join(tmpdir(), 'artium-gh-upload-'))
  try {
    const resolved = await writeInput(dir, call.args, { files: [file], fileArguments: call.fileArguments })
    expect(executeWrite({ ...call, args: resolved }).calls).toEqual([['release', 'upload', 'v1', join(dir, 'inputs', file.name), '--repo', 'canary/repo']])
  } finally { rmSync(dir, { recursive: true, force: true }) }
  for (const [badArgs, names] of [
    [['release', 'upload', 'v1', 'a.txt', '-R', 'canary/repo'], []],
    [['release', 'upload', 'v1', 'a.txt', '-R', 'canary/repo'], ['a.txt', 'b.txt']],
    [['issue', 'comment', '1', '-R', 'canary/repo', '--body=x'], ['a.txt']],
  ] as const) {
    await expect(adapter.prepare([...badArgs], reference, { files: names.map(name => ({ name, size: 1, contentBase64: 'eA==' })) }))
      .rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  }
})

test('confirmation invalidates on arg/input/revision/policy change and GitHub App preview mints no token', async () => {
  let settings = { writes: { allowWrites: true, operations: ['gist edit'] } }
  const adapter = createGhAdapter({ getCredential: async () => credential, getSettings: () => settings })
  const args = ['gist', 'edit', 'abc123', '--filename=synthetic.txt']
  const input = { stdin: 'original' }
  const confirm = (await adapter.prepare(args, reference, input)).preview!.confirm
  await expect(adapter.prepare([...args, '--desc=x', '--confirm', confirm], reference, input)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(adapter.prepare([...args, '--confirm', confirm], reference, { stdin: 'changed' })).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await expect(adapter.prepare([...args, '--confirm', confirm], { ...reference, revision: 2 }, input)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  settings = { writes: { allowWrites: false, operations: ['gist edit'] } }
  await expect(adapter.prepare([...args, '--confirm', confirm], reference, input)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  const tokens = new GithubAppTokenCache()
  const acquire = vi.spyOn(tokens, 'acquire').mockResolvedValue('ghs_CANARY-install')
  const appAdapter = createGhAdapter({ getCredential: async () => ({ origin: 'https://github.com', auth: 'github-app',
    appId: '123', installationId: '456', privateKey: 'CANARY-pk' }),
  getSettings: () => ({ writes: { allowWrites: true, operations: ['issue comment'] } }) }, tokens)
  const cArgs = ['issue', 'comment', '1', '-R', 'canary/repo', '--body=- first\nsecond']
  const preview = await appAdapter.prepare(cArgs, reference)
  expect(acquire).not.toHaveBeenCalled()
  const call = await appAdapter.prepare([...cArgs, '--confirm', preview.preview!.confirm], reference)
  expect(acquire).toHaveBeenCalledOnce()
  expect(call.secrets).toEqual(['ghs_CANARY-install', 'CANARY-pk'])
  expect(call.args).toContain('--body=- first\nsecond')
})

test('permanent refusals, host overrides, removed options, and incompatible issue lock/unlock stay blocked', async () => {
  const getCredential = vi.fn(async () => credential)
  const allOps = createGhAdapter({ getCredential, getSettings: () => ({ writes: { allowWrites: true, operations: inventory.commands.map(r => r.command) } }) })
  for (const args of [
    ['issue', 'delete', '1'], ['secret', 'set', 'NAME'], ['pr', 'merge', '1', '--admin'], ['pr', 'merge', '1', '--delete-branch'],
    ['repo', 'create', 'canary/s', '--source=/tmp/src'], ['workflow', 'run', '123', '--field=x=@/tmp/secret'], ['api', 'PATCH', '/user'],
  ]) await expect(allOps.prepare([...args, '-R', 'canary/repo', '--confirm=x'], reference)).rejects.toThrow()
  for (const args of [
    ['repo', 'create', 'other.example/canary/repo', '--private'],
    ['issue', 'view', '1', '-R', 'other.example/canary/repo'],
    ['issue', 'transfer', '1', '-R', 'canary/repo', '--to-repo=other.example/canary/dest'],
  ]) await expect(allOps.prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  for (const args of [
    ['repo', 'edit', '-R', 'canary/repo', '--visibility=private'], ['pr', 'merge', '1', '-R', 'canary/repo', '--squash'],
    ['release', 'create', 'v1', '-R', 'canary/repo', '--body=notes'], ['project', 'item-edit', '--owner=@me', '--id=s', '--title=s'],
    ['issue', 'lock', '1', '-R', 'canary/repo'],
  ]) await expect(allOps.prepare(args, reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
  expect(() => ghWritePolicy.update({}, { enabled: true, operations: ['*'], expectedRevision: 1 })).toThrow()
  expect(nativeSettingsSchemas['gh-axi'].safeParse({ writes: { allowWrites: true, operations: ['secret set'] } }).success).toBe(false)
})

test('hostedStatus classifies revoked device writes, pre-send refusals, and uncertain multi-step failures', async () => {
  const base = { stdout: '', stderr: '', exitCode: 1, durationMs: 42, outputBytes: { stdout: 10, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
  expect(() => hostedStatus('gh-axi', { command: 'issue comment', help: false, nativeGh: true, credentialAuth: 'device' }, { ...base, stderr: 'gh: Bad credentials (HTTP 401)' }))
    .toThrow(expect.objectContaining({ code: 'CREDENTIAL_EXPIRED' }))
  const comment = await confirmed(['issue', 'comment', '1', '-R', 'canary/repo', '--body=s'])
  expect(hostedStatus('gh-axi', comment.invocation, { ...base, stderr: 'HTTP 403: Resource not accessible' }).exitCode).toBe(1)
  const create = await confirmed(['issue', 'create', '-R', 'canary/repo', '--title=s', '--body=c'])
  expect(() => hostedStatus('gh-axi', { ...create.invocation!, credentialAuth: 'device' }, { ...base, stdout: 'error: upstream closed\ncode: UNKNOWN\n' }))
    .toThrow(expect.objectContaining({ code: 'UNKNOWN_OUTCOME', processStarted: true }))
})

test('audit redaction preserves resource numbers/repos while redacting bodies, confirmations, and search terms', async () => {
  const adapter = createGhAdapter({ getCredential: async () => credential })
  for (const [args, expected] of [
    [['issue', 'comment', '42', '-R', 'canary/repo', '--body', 'CANARY', '--confirm=CANARY'], ['issue', 'comment', '42', '-R', 'canary/repo', '--body', '[redacted]', '--confirm=[redacted]']],
    [['search', 'code', '123456', 'CANARY', '--limit', '1'], ['search', 'code', '[redacted]', '[redacted]', '--limit', '[redacted]']],
    [['pr', 'view', '42', '-R', 'canary/repo'], ['pr', 'view', '42', '-R', 'canary/repo']],
    [['gist', 'view', '123'], ['gist', 'view', '[redacted]']],
  ]) expect(redactArguments(args, adapter.sensitiveArguments(args))).toEqual(expected)
  const { result } = executeWrite(await confirmed(['issue', 'transfer', '42', '-R', 'canary/repo', '--to-repo=canary/destination']))
  expect(decode(result.stdout)).toMatchObject({ status: 'transferred' })
})
