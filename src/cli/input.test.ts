import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { closeSync, constants, mkdtempSync, openSync, rmSync, writeFileSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough, Readable } from 'node:stream'
import { pathToFileURL } from 'node:url'
import { build } from 'esbuild'
import { afterAll, afterEach, expect, test, vi } from 'vitest'
import tenable from '../../tools/inventories/tenable-axi.json' with { type: 'json' }
import { inputLimits } from '../shared/api.js'
import { toolInput } from './input.js'

const directory = mkdtempSync(join(tmpdir(), 'artium-input-'))
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers() })
afterAll(() => rmSync(directory, { recursive: true, force: true }))

test.each([
  { inline: false, position: 5, bytes: 65537 },
  { inline: true, position: 4, bytes: 65544 },
])('managed ADO preflight names the limit for body argument $position', async ({ inline, position, bytes }) => {
  const body = '"CANARY-' + 'é'.repeat(32764) + '"'
  const args = ['api', 'POST', '_apis/projects', ...(inline ? [`--body=${body}`] : ['--body', body])]
  await expect(toolInput('ado-axi', args)).rejects.toMatchObject({
    code: 'INVALID_INPUT', message: `Argument ${position} is ${bytes} bytes, over the 65536-byte (64 KiB) limit.`,
    next: 'Shorten that argument and run the command again.',
  })
})

test('Technitium uploads typed inputs and local configuration bytes without forwarding local paths', async () => {
  const config = join(directory, 'technitium.config')
  const path = join(directory, 'technitium.json')
  const bytes = Buffer.from(' { "opaque": "CANARY-private" }\r\n')
  writeFileSync(config, bytes, { mode: 0o600 })
  writeFileSync(path, JSON.stringify({ parameters: { name: 'synthetic-app', config: { file: config } } }), { mode: 0o600 })
  const request = await toolInput('technitium-axi', ['app', 'config', 'set', '--input-file=' + path])
  expect(request.args).toEqual(['app', 'config', 'set', '--input-file', 'input.json'])
  expect(JSON.parse(Buffer.from(request.files![0].contentBase64, 'base64').toString('utf8'))).toEqual({
    parameters: { name: 'synthetic-app', config: { file: 'config.bin' } }, secrets: {},
  })
  expect(Buffer.from(request.files![1].contentBase64, 'base64')).toEqual(bytes)
})

test('Technitium local operation SecretRefs become explicit private input values', async () => {
  const secret = join(directory, 'technitium-secret')
  const path = join(directory, 'technitium-secret.json')
  writeFileSync(secret, 'CANARY-exact-secret\n', { mode: 0o600 })
  writeFileSync(path, JSON.stringify({ parameters: { user: 'synthetic-user', pass: { file: secret } } }), { mode: 0o600 })
  const request = await toolInput('technitium-axi', ['admin', 'user', 'create', '--input-file', path])
  expect(JSON.parse(Buffer.from(request.files![0].contentBase64, 'base64').toString('utf8'))).toEqual({
    parameters: { user: 'synthetic-user', pass: { env: 'TECHNITIUM_INPUT_FILE_0' } },
    secrets: { TECHNITIUM_INPUT_FILE_0: 'CANARY-exact-secret\n' },
  })
  expect(request.args).toEqual(['admin', 'user', 'create', '--input-file', 'input.json'])
})

test.each(['user', 'pass', 'totp'])('Technitium refuses create-token acquisition field %s before resolving its SecretRef', async field => {
  const path = join(directory, `technitium-acquisition-${field}.json`)
  writeFileSync(path, JSON.stringify({ parameters: { tokenName: 'synthetic-token', [field]: { file: '/unavailable/private-file' } } }), { mode: 0o600 })
  await expect(toolInput('technitium-axi', ['user', 'create-token', '--input-file', path])).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
})

test.each([
  { name: 'TECHNITIUM_INPUT_FILE_0', parametersFirst: true, envelope: false },
  { name: 'TECHNITIUM_INPUT_FILE_1', parametersFirst: false, envelope: false },
  { name: 'TECHNITIUM_INPUT_FILE_0', parametersFirst: true, envelope: true },
  { name: 'TECHNITIUM_INPUT_FILE_1', parametersFirst: false, envelope: true },
])('Technitium preserves caller secret names across parameters and baseline (R1): %j', async ({ name, parametersFirst, envelope }) => {
  const secret = join(directory, 'technitium-collision-secret')
  const path = join(directory, 'technitium-collision.json')
  writeFileSync(secret, 'CANARY-file-secret', { mode: 0o600 })
  vi.stubEnv(name, 'CANARY-caller-secret')
  const caller = { env: name }
  const local = { file: secret }
  writeFileSync(path, JSON.stringify({
    parameters: { tsigKeys: [{ sharedSecret: parametersFirst ? local : caller }] },
    baseline: { tsigKeys: [{ sharedSecret: parametersFirst ? caller : local }] },
    ...(envelope ? { secrets: { [name]: 'CANARY-caller-secret' } } : {}),
  }), { mode: 0o600 })
  try {
    const request = await toolInput('technitium-axi', ['settings', 'set', '--input-file', path])
    const body = JSON.parse(Buffer.from(request.files![0].contentBase64, 'base64').toString('utf8'))
    expect(body.secrets[name]).toBe('CANARY-caller-secret')
    expect(body.secrets[body.parameters.tsigKeys[0].sharedSecret.env]).toBe(parametersFirst ? 'CANARY-file-secret' : 'CANARY-caller-secret')
    expect(body.secrets[body.baseline.tsigKeys[0].sharedSecret.env]).toBe(parametersFirst ? 'CANARY-caller-secret' : 'CANARY-file-secret')
  } finally { vi.unstubAllEnvs() }
})

test('Gitea uploads opaque attachment bytes with a managed leaf', async () => {
  const path = join(directory, 'asset.bin')
  const bytes = Buffer.from([0, 255, 13, 10])
  writeFileSync(path, bytes)
  expect(await toolInput('gitea-axi', ['issue', 'upload', '42', '--file=' + path])).toEqual({ args: ['issue', 'upload', '42', '--file=asset.bin'],
    files: [{ name: 'asset.bin', size: bytes.length, contentBase64: bytes.toString('base64') }] })
})

test('Technitium retains empty environment and file secrets in parameters and baseline (R3)', async () => {
  const secret = join(directory, 'technitium-empty-secret')
  const path = join(directory, 'technitium-empty.json')
  writeFileSync(secret, '', { mode: 0o600 })
  vi.stubEnv('TECHNITIUM_INPUT_EMPTY', '')
  writeFileSync(path, JSON.stringify({
    parameters: { proxyPassword: { env: 'TECHNITIUM_INPUT_EMPTY' }, tsigKeys: [{ sharedSecret: { file: secret } }] },
    baseline: { proxyPassword: { file: secret }, tsigKeys: [{ sharedSecret: { env: 'TECHNITIUM_INPUT_EMPTY' } }] },
  }), { mode: 0o600 })
  try {
    const request = await toolInput('technitium-axi', ['settings', 'set', '--input-file', path])
    expect(JSON.parse(Buffer.from(request.files![0].contentBase64, 'base64').toString('utf8'))).toEqual({
      parameters: { proxyPassword: { env: 'TECHNITIUM_INPUT_EMPTY' }, tsigKeys: [{ sharedSecret: { env: 'TECHNITIUM_INPUT_FILE_0' } }] },
      baseline: { proxyPassword: { env: 'TECHNITIUM_INPUT_FILE_1' }, tsigKeys: [{ sharedSecret: { env: 'TECHNITIUM_INPUT_EMPTY' } }] },
      secrets: { TECHNITIUM_INPUT_EMPTY: '', TECHNITIUM_INPUT_FILE_0: '', TECHNITIUM_INPUT_FILE_1: '' },
    })
  } finally { vi.unstubAllEnvs() }
})
test('Gitea secret stdin remains a separate payload', async () => {
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['CANARY-protected-value']) as typeof process.stdin)
  const args = ['secret', 'set', 'SYNTHETIC', '--input', '-']
  expect(await toolInput('gitea-axi', args)).toEqual({ args, stdin: 'CANARY-protected-value' })
})
test('Gitea binary upload flags refuse unsupported stdin', async () => {
  await expect(toolInput('gitea-axi', ['issue', 'upload', '42', '--file', '-'])).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test.each(['--notes-file', '-F'])('Gitea uploads a release file selected by %s', async flag => {
  const path = join(directory, 'notes.md')
  writeFileSync(path, 'Synthetic release notes')
  expect(await toolInput('gitea-axi', ['release', 'edit', 'v1', flag, path])).toEqual({
    args: ['release', 'edit', 'v1', '--notes-file', 'notes.md'],
    files: [{ name: 'notes.md', size: 23, contentBase64: Buffer.from('Synthetic release notes').toString('base64') }],
  })
})
test('Gitea uploads inline short file selectors', async () => {
  const path = join(directory, 'inline.md')
  writeFileSync(path, 'Synthetic notes')
  expect(await toolInput('gitea-axi', ['release', 'edit', 'v1', '-F' + path])).toEqual({
    args: ['release', 'edit', 'v1', '--notes-file=inline.md'],
    files: [{ name: 'inline.md', size: 15, contentBase64: Buffer.from('Synthetic notes').toString('base64') }],
  })
})
test.each([
  { cluster: '-dF', options: ['--draft'], inline: true },
  { cluster: '-pF', options: ['--prerelease'], inline: true },
  { cluster: '-dpF', options: ['--draft', '--prerelease'], inline: false },
])('Gitea preserves release options when uploading $cluster (R1)', async ({ cluster, options, inline }) => {
  const path = join(directory, 'cluster.md')
  writeFileSync(path, 'Synthetic notes')
  const prefix = ['release', 'create', 'v1', '--repo', 'example/project']
  const suffix = ['--allow-write', 'repoCreateRelease', '--preview']
  expect(await toolInput('gitea-axi', [...prefix, ...(inline ? [cluster + path] : [cluster, path]), ...suffix])).toEqual({
    args: [...prefix, ...options, ...(inline ? ['--notes-file=cluster.md'] : ['--notes-file', 'cluster.md']), ...suffix],
    files: [{ name: 'cluster.md', size: 15, contentBase64: Buffer.from('Synthetic notes').toString('base64') }],
  })
})
test('Gitea preserves clustered release options with explicit stdin (R1)', async () => {
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['Synthetic notes']) as typeof process.stdin)
  expect(await toolInput('gitea-axi', ['release', 'create', 'v1', '-dpF-'])).toEqual({
    args: ['release', 'create', 'v1', '--draft', '--prerelease', '--notes-file=-'], stdin: 'Synthetic notes',
  })
})
test('Gitea explicit stdin works when help is false', async () => {
  const args = ['issue', 'edit', '42', '--body-file=-', '--help=false']
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['Synthetic body']) as typeof process.stdin)
  expect(await toolInput('gitea-axi', args)).toEqual({ args, stdin: 'Synthetic body' })
})
test.each([
  ['issue', 'create', '--body=--input=missing.json', '--label', 'one', '--label', 'two'],
  ['release', 'edit', 'v1', '-Fmissing.md', '--help'],
])('Gitea consumes only file option tokens: %j', async (...args) => {
  expect(await toolInput('gitea-axi', args)).toEqual({ args })
})

test.each([
  ['credential', 'create', 'Synthetic', '--inputs-file'],
  ['inventory', 'host-create', 'synthetic-host', '--variables'],
  ['notification-template', 'edit', '42', '--configuration-file'],
  ['notification-template', 'create', 'Synthetic', '--configuration-file'],
  ['notification-template', 'create', 'Synthetic', '--config-file'],
  ['notification-template', 'edit', '42', '--config-file'],
  ['notification-template', 'create', 'Synthetic', '--messages-file'],
  ['notification-template', 'edit', '42', '--messages-file'],
])('AWX uploads exact caller bytes through %j', async (...prefix) => {
  const path = join(directory, 'awx-input.yml')
  const content = 'password: CANARY-upload\r\nkey: é\n'
  writeFileSync(path, content)
  const structured = prefix.at(-1) === '--variables'
  const result = await toolInput('awx-axi', [...prefix, `${structured ? '@' : ''}${path}`])
  expect(result).toEqual({ args: [...prefix, 'awx-input.yml'],
    files: [{ name: 'awx-input.yml', size: Buffer.byteLength(content), contentBase64: Buffer.from(content).toString('base64') }] })
})

test.each([
  ['credential', 'edit', '42', '--inputs-file', '-'],
  ['user', 'edit', '42', '--password-file', '-'],
])('AWX preserves explicit stdin for %j', async (...args) => {
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['CANARY-stdin\r\né\n']) as typeof process.stdin)
  expect(await toolInput('awx-axi', args)).toEqual({ args, stdin: 'CANARY-stdin\r\né\n' })
})

test.each(['create', 'update'])('mail rule %s uploads a local file as the fixed rule.json leaf', async action => {
  const path = join(directory, 'local-rule.json')
  const text = '{"isEnabled":true}'
  writeFileSync(path, text)
  expect(await toolInput('mg-axi', ['mail', 'rule', action, `--file=${path}`])).toEqual({
    args: ['mail', 'rule', action, '--file=rule.json'],
    files: [{ name: 'rule.json', size: Buffer.byteLength(text), contentBase64: Buffer.from(text).toString('base64') }],
  })
})

test.each([
  ['--file', '-'], ['--file', '../rule.json'], ['--file', 'missing.json', '--file', 'extra.json'],
])('mail rule upload refuses unsupported input %j', async (...flags) => {
  await expect(toolInput('mg-axi', ['mail', 'rule', 'create', ...flags])).rejects.toBeDefined()
})

test('mail rule help does not read a local file', async () => {
  const args = ['mail', 'rule', 'update', '--file', 'missing.json', '--help']
  expect(await toolInput('mg-axi', args)).toEqual({ args })
})

test('mail rule upload enforces the byte cap before an API request', async () => {
  const path = join(directory, 'large-rule.json')
  writeFileSync(path, 'x'.repeat(65537))
  await expect(toolInput('mg-axi', ['mail', 'rule', 'create', '--file', path])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test.each([
  ['gist', 'create', '--filename=synthetic.txt', '--secret'],
  ['gist', 'edit', 'abc123', '--filename', 'synthetic.txt', '--confirm=synthetic-confirm'],
])('GitHub captures explicit gist content for %j', async (...args) => {
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['synthetic content']) as typeof process.stdin)
  expect(await toolInput('gh-axi', args)).toEqual({ args, stdin: 'synthetic content' })
})

test('GitHub release upload sends client file bytes and forwards only file names', async () => {
  const first = join(directory, 'checksums.txt')
  const second = join(directory, 'notes.md')
  writeFileSync(first, 'one')
  writeFileSync(second, 'two')
  const request = await toolInput('gh-axi', ['release', 'upload', 'v1', first, '-R', 'canary/repo', second, '--confirm', 'synthetic-confirm'])
  expect(request.args).toEqual(['release', 'upload', 'v1', 'checksums.txt', '-R', 'canary/repo', 'notes.md', '--confirm', 'synthetic-confirm'])
  expect(request.files).toEqual([{ name: 'checksums.txt', size: 3, contentBase64: Buffer.from('one').toString('base64') },
    { name: 'notes.md', size: 3, contentBase64: Buffer.from('two').toString('base64') }])
})

test.each([
  ['help', ['release', 'upload', '--help']],
  ['another command', ['release', 'view', 'v1', '-R', 'canary/repo']],
])('GitHub %s reads no local file', async (_, args) => {
  expect(await toolInput('gh-axi', args)).toEqual({ args })
})

test('GitHub release upload refuses files over the upload limit', async () => {
  const path = join(directory, 'large-asset.bin')
  writeFileSync(path, Buffer.alloc(inputLimits.fileBytes + 1))
  await expect(toolInput('gh-axi', ['release', 'upload', 'v1', path, '-R', 'canary/repo'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test.each([
  ['gist', 'create', '--filename=synthetic.txt', '--secret', '--help'],
  ['gist', 'edit', 'abc123', '--desc=synthetic'], ['issue', 'list', '-R', 'canary/repo'],
])('GitHub leaves unrelated stdin unread for %j', async (...args) => {
  const pipe = new PassThrough()
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(pipe as unknown as typeof process.stdin)
  const reading = vi.spyOn(pipe, Symbol.asyncIterator)
  try {
    expect(await toolInput('gh-axi', args)).toEqual({ args })
    expect(reading).not.toHaveBeenCalled()
  } finally { pipe.destroy() }
})

test.each([
  ['logs', 'query', '--workspace', 'synthetic', 'Heartbeat | count'],
  ['rg', 'query', '--limit', '1', 'Resources | count'],
  ['--subscription', 'synthetic', 'rg', 'query', '--full', 'true', 'Resources'],
  ['graph', 'query', 'Resources'],
  ['monitor', 'log-analytics', 'query', 'Heartbeat'],
  ['graph', 'query', '--graph-query', 'Resources'],
  ['graph', 'query', '--graph-query=Resources'],
  ['graph', 'query', '-q', 'Resources'],
  ['graph', 'query', '-q=Resources'],
  ['monitor', 'log-analytics', 'query', '--analytics-query', 'Heartbeat'],
  ['monitor', 'log-analytics', 'query', '--analytics-query=Heartbeat'],
  ['api', 'POST', '/synthetic', '--body', '{}'],
  ['api', 'POST', '/synthetic', '--body={}'],
  ['api', 'POST', '/synthetic', '--data', '{}'],
  ['api', 'POST', '/synthetic', '--data={}'],
  ['logs', 'query', '--', 'Heartbeat'],
  ['rg', 'query', 'Resources', '--'],
  ['logs', 'query', 'Resources', '--'],
  ['graph', 'query', 'Resources', '--'],
  ['monitor', 'log-analytics', 'query', 'Heartbeat', '--'],
  ['rg', 'query', '--subscription', 'synthetic', 'Resources'],
  ['logs', 'query', '--fields', 'name', 'Heartbeat'],
  ['api', '--fields', 'name', 'POST', '/synthetic', '--body', '{}'],
  ['logs', 'query', '-'],
].map(args => ({ args })))('Azure explicit input leaves an open pipe unread: $args', async ({ args }) => {
  const pipe = new PassThrough()
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(pipe as unknown as typeof process.stdin)
  const reading = vi.spyOn(pipe, Symbol.asyncIterator)
  try {
    expect(await toolInput('az-axi', args)).toEqual({ args })
    expect(reading).not.toHaveBeenCalled()
  } finally { pipe.destroy() }
}, 1000)

test.each([
  ['logs', 'query', '--file'],
  ['rg', 'query', '--file'],
  ['graph', 'query', '--file'],
  ['monitor', 'log-analytics', 'query', '--file'],
  ['api', 'POST', '/synthetic', '--body-file'],
])('Azure uploads a file without reading an open stdin pipe: %j', async (...prefix) => {
  const path = join(directory, 'query.kql')
  writeFileSync(path, 'Heartbeat')
  const pipe = new PassThrough()
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(pipe as unknown as typeof process.stdin)
  const reading = vi.spyOn(pipe, Symbol.asyncIterator)
  try {
    expect(await toolInput('az-axi', [...prefix, path]))
      .toEqual({ args: [...prefix, 'query.kql'],
        files: [{ name: 'query.kql', size: 9, contentBase64: Buffer.from('Heartbeat').toString('base64') }] })
    expect(reading).not.toHaveBeenCalled()
  } finally { pipe.destroy() }
}, 1000)

test.each([
  ['logs', 'query', '--workspace', 'synthetic'],
  ['rg', 'query', '--limit=1'],
  ['rg', 'query', '--'],
  ['logs', 'query', '--'],
  ['api'],
  ['api', 'POST', '/synthetic'],
  ['graph', 'query', '--first', '1'],
  ['graph', 'query', '--first=1'],
  ['graph', 'query', '--subscriptions', 'sub-a', 'sub-b'],
  ['graph', 'query', '--subscription', 'sub-a', 'sub-b'],
  ['graph', 'query', '-s', 'sub-a', 'sub-b'],
  ['graph', 'query', '-s=sub-a'],
  ['graph', 'query', '--fields', 'id', 'name'],
  ['graph', 'query', '--management-groups', 'group-a', 'group-b'],
  ['graph', 'query', '--subscriptions=sub-a', '--fields', 'id', 'name', '--full', 'false'],
  ['monitor', 'log-analytics', 'query', '--subscription', 'sub-a', 'sub-b'],
  ['monitor', 'log-analytics', 'query', '-s', 'sub-a', 'sub-b'],
  ['monitor', 'log-analytics', 'query', '--fields', 'id', 'name'],
  ['graph', 'query', '--first', '-1'],
])(
  'Azure reads piped input when only flag values were supplied: %j', async (...args) => {
    vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['Heartbeat']) as typeof process.stdin)
    expect(await toolInput('az-axi', args)).toEqual({ args, stdin: 'Heartbeat' })
  })

test.each([
  { tool: 'az-axi', args: ['logs', 'query'], alternative: '--file' },
  { tool: 'az-axi', args: ['rg', 'query'], alternative: '--file' },
  { tool: 'az-axi', args: ['graph', 'query'], alternative: '--file' },
  { tool: 'az-axi', args: ['monitor', 'log-analytics', 'query'], alternative: '--file' },
  { tool: 'az-axi', args: ['api', 'POST', '/synthetic'], alternative: '--data' },
  { tool: 'hybrid-axi', args: ['hunting', 'yara', 'create', '--body-file', '-'], alternative: '--body-file' },
  ...tenable.adapterBoundary.inputFileFlags.map(flag => ({ tool: 'tenable-axi', args: [...tenable.commands.find(route => Object.hasOwn(route.flags, flag))!.command.split(' '), `--${flag}`, '-'], alternative: `--${flag}` })),
])('$tool fails at the stdin deadline: $args', async ({ tool, args, alternative }) => {
  vi.useFakeTimers()
  const pipe = new PassThrough()
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(pipe as unknown as typeof process.stdin)
  const rejected = expect(toolInput(tool, args)).rejects.toMatchObject({ code: 'INVALID_INPUT',
    message: expect.stringContaining(`no stdin EOF after 5 s; close stdin or pass ${alternative}`) })
  await vi.advanceTimersByTimeAsync(5000)
  await rejected
  expect(pipe.destroyed).toBe(true)
})

test('Azure accepts closed empty stdin', async () => {
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from([]) as typeof process.stdin)
  expect(await toolInput('az-axi', ['logs', 'query'])).toEqual({ args: ['logs', 'query'] })
})

test.each(tenable.adapterBoundary.inputFileFlags)('Tenable uploads only declared --%s inputs', async flag => {
  const command = tenable.commands.find(route => Object.hasOwn(route.flags, flag))!.command.split(' ')
  const path = join(directory, 'input.json')
  writeFileSync(path, '{}')
  expect(await toolInput('tenable-axi', [...command, `--${flag}`, path]))
    .toEqual({ args: [...command, `--${flag}`, 'input.json'],
      files: [{ name: 'input.json', size: 2, contentBase64: Buffer.from('{}').toString('base64') }] })
})

test.each(tenable.adapterBoundary.inputFileFlags)('Tenable reads bounded stdin for --%s -', async flag => {
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['{}']) as typeof process.stdin)
  const args = [...tenable.commands.find(route => Object.hasOwn(route.flags, flag))!.command.split(' '), `--${flag}=-`]
  expect(await toolInput('tenable-axi', args)).toEqual({ args, stdin: '{}' })
})

test('Tenable refuses files above the existing upload limit', async () => {
  const path = join(directory, 'large.json')
  writeFileSync(path, Buffer.alloc(inputLimits.fileBytes + 1))
  await expect(toolInput('tenable-axi', ['asset', 'list', '--filter-file', path]))
    .rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test('Tenable refuses stdin above the existing byte limit', async () => {
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from([Buffer.alloc(inputLimits.stdinBytes + 1)]) as typeof process.stdin)
  await expect(toolInput('tenable-axi', ['asset', 'list', '--filter-file', '-']))
    .rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test('Tenable leaves undeclared paths untouched', async () => {
  const args = ['asset', 'list', '--query', '/missing/input.json']
  expect(await toolInput('tenable-axi', args)).toEqual({ args })
})

test('Falcon identity graphql uploads a local query file under its basename', async () => {
  const text = 'query { synthetic }'
  const path = join(directory, 'query.graphql')
  writeFileSync(path, text)
  expect(await toolInput('falcon-axi', ['identity', 'graphql', '--query', `@${path}`, '--all']))
    .toEqual({ args: ['identity', 'graphql', '--query', '@query.graphql', '--all'],
      files: [{ name: 'query.graphql', size: text.length, contentBase64: Buffer.from(text).toString('base64') }] })
})

test('Falcon identity graphql fails when the named query file is missing', async () => {
  await expect(toolInput('falcon-axi', ['identity', 'graphql', '--query', `@${join(directory, 'missing.graphql')}`]))
    .rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test.each([
  { args: ['identity', 'graphql', '--query', 'query { synthetic }'] },
  { args: ['raw', 'get', '--path', '/synthetic/v1', '--query', '@query.graphql'] },
])('Falcon leaves $args untouched without a graphql file upload', async ({ args }) => {
  expect(await toolInput('falcon-axi', args)).toEqual({ args })
})

async function waitForChildExit(child: ChildProcess, timeoutMs: number): Promise<{ code: number | null, signal: NodeJS.Signals | null }> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return { code: child.exitCode, signal: child.signalCode }
  }
  return new Promise((resolve, reject) => {
    const onClose = (code: number | null, signal: NodeJS.Signals | null) => {
      clearTimeout(timer)
      resolve({ code, signal })
    }
    const timer = setTimeout(() => {
      child.off('close', onClose)
      reject(new Error(`Timed out after ${timeoutMs}ms waiting for child process to exit`))
    }, timeoutMs)
    child.once('close', onClose)
  })
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return
  await new Promise<void>(resolve => {
    const done = () => {
      clearTimeout(forceKill)
      resolve()
    }
    child.once('close', done)
    try { child.kill('SIGTERM') } catch {}
    const forceKill = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill('SIGKILL') } catch {}
      }
    }, 1_000)
  })
}

async function raceWithDeadline<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Timed out after ${timeoutMs}ms waiting for ${label}`)), timeoutMs)
      }),
    ])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

test.skipIf(process.platform === 'win32')('ordinary file input without a signal waits for delayed FIFO data', async () => {
  const fifo = join(directory, 'delayed-body.json')
  const readerModule = join(directory, 'delayed-fifo-input.mjs')
  execFileSync('mkfifo', [fifo])
  await build({
    entryPoints: ['src/cli/input.ts'],
    outfile: readerModule,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node24.11',
  })
  const payload = JSON.stringify({ entity_id: 'light.synthetic' })
  const child = spawn(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      'const { toolInput } = await import(process.argv[1]); const result = await toolInput("ha-axi", ["api", "POST", "services/light/turn_on", "--body-file", process.argv[2]]); process.stdout.write(JSON.stringify(result));',
      pathToFileURL(readerModule).href,
      fifo,
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  )
  let stdout = ''
  let stderr = ''
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.stdout.on('data', chunk => { stdout += chunk })
  child.stderr.on('data', chunk => { stderr += chunk })
  const childExit = waitForChildExit(child, 5_000)
  childExit.catch(() => {})
  let writerFd: number | undefined
  try {
    writerFd = await new Promise<number>((resolve, reject) => {
      const deadline = Date.now() + 2_000
      let settled = false
      const finish = (error: Error | null, fd?: number) => {
        if (settled) return
        settled = true
        clearInterval(interval)
        child.off('close', onEarlyExit)
        if (error) reject(error)
        else resolve(fd!)
      }
      const onEarlyExit = (code: number | null, signal: NodeJS.Signals | null) => {
        finish(new Error(`FIFO reader exited before opening FIFO (code=${code ?? 'null'}, signal=${signal ?? 'null'}): ${stderr}`))
      }
      child.once('close', onEarlyExit)
      const interval = setInterval(() => {
        try {
          const fd = openSync(fifo, constants.O_WRONLY | constants.O_NONBLOCK)
          finish(null, fd)
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENXIO') {
            finish(error as Error)
          } else if (Date.now() >= deadline) {
            finish(new Error('Timed out waiting for ordinary toolInput to open FIFO'))
          }
        }
      }, 10)
    })
    writeSync(writerFd, payload)
    closeSync(writerFd)
    writerFd = undefined
    const exit = await childExit
    expect({ code: exit.code, signal: exit.signal, stderr }).toEqual({ code: 0, signal: null, stderr: '' })
    expect(JSON.parse(stdout)).toEqual({
      args: ['api', 'POST', 'services/light/turn_on', '--body-file', 'delayed-body.json'],
      files: [{ name: 'delayed-body.json', size: Buffer.byteLength(payload), contentBase64: Buffer.from(payload).toString('base64') }],
    })
  } finally {
    if (writerFd !== undefined) {
      try { closeSync(writerFd) } catch {}
    }
    await stopChild(child)
    rmSync(fifo, { force: true })
    rmSync(readerModule, { force: true })
  }
})

test.skipIf(process.platform === 'win32')('cancellable file input with an AbortSignal aborts a stalled FIFO read', async () => {
  const fifo = join(directory, 'stalled-body.json')
  execFileSync('mkfifo', [fifo])
  const keeperFd = openSync(fifo, constants.O_RDWR | constants.O_NONBLOCK)
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 50)
  const reading = toolInput('ha-axi', ['api', 'POST', 'services/light/turn_on', '--body-file', fifo], controller.signal)
  reading.catch(() => {})
  try {
    const outcome = await raceWithDeadline(
      reading.then(
        () => { throw new Error('Expected cancellable toolInput to reject on abort') },
        error => error,
      ),
      1_000,
      'cancellable toolInput to abort stalled FIFO read',
    )
    expect(outcome).toMatchObject({ code: 'CANCELLED' })
  } finally {
    clearTimeout(timer)
    controller.abort()
    try { closeSync(keeperFd) } catch {}
    await raceWithDeadline(reading.then(() => {}, () => {}), 500, 'FIFO reader cleanup').catch(() => {})
    rmSync(fifo, { force: true })
  }
})
