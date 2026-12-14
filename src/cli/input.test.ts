import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough, Readable } from 'node:stream'
import { afterAll, afterEach, expect, test, vi } from 'vitest'
import tenable from '../../tools/inventories/tenable-axi.json' with { type: 'json' }
import { inputLimits } from '../shared/api.js'
import { toolInput } from './input.js'

const directory = mkdtempSync(join(tmpdir(), 'artium-input-'))
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); vi.useRealTimers() })
afterAll(() => rmSync(directory, { recursive: true, force: true }))

test('ADO preflight enforces 64 KiB body argument limit for split and inline flags', async () => {
  const body = '"CANARY-' + 'é'.repeat(32764) + '"'
  await expect(toolInput('ado-axi', ['api', 'POST', '_apis/projects', '--body', body])).rejects.toMatchObject({
    code: 'INVALID_INPUT', message: 'Argument 5 is 65537 bytes, over the 65536-byte (64 KiB) limit.',
  })
  await expect(toolInput('ado-axi', ['api', 'POST', '_apis/projects', `--body=${body}`])).rejects.toMatchObject({
    code: 'INVALID_INPUT', message: 'Argument 4 is 65544 bytes, over the 65536-byte (64 KiB) limit.',
  })
})

test('Technitium stages config bytes and SecretRefs, refuses acquisition fields, avoids env collisions, and retains empty secrets', async () => {
  const config = join(directory, 'tech.config'), cfgJson = join(directory, 'tech.json')
  const bytes = Buffer.from(' { "opaque": "CANARY-private" }\r\n')
  writeFileSync(config, bytes, { mode: 0o600 })
  writeFileSync(cfgJson, JSON.stringify({ parameters: { name: 'app', config: { file: config } } }), { mode: 0o600 })
  const r1 = await toolInput('technitium-axi', ['app', 'config', 'set', '--input-file=' + cfgJson])
  expect(r1.args).toEqual(['app', 'config', 'set', '--input-file', 'input.json'])
  expect(JSON.parse(Buffer.from(r1.files![0].contentBase64, 'base64').toString())).toEqual({ parameters: { name: 'app', config: { file: 'config.bin' } }, secrets: {} })
  expect(Buffer.from(r1.files![1].contentBase64, 'base64')).toEqual(bytes)

  const sec = join(directory, 'tech-sec'), secJson = join(directory, 'tech-sec.json')
  writeFileSync(sec, 'CANARY-exact-secret\n', { mode: 0o600 })
  writeFileSync(secJson, JSON.stringify({ parameters: { user: 'u', pass: { file: sec } } }), { mode: 0o600 })
  const r2 = await toolInput('technitium-axi', ['admin', 'user', 'create', '--input-file', secJson])
  expect(JSON.parse(Buffer.from(r2.files![0].contentBase64, 'base64').toString())).toEqual({
    parameters: { user: 'u', pass: { env: 'TECHNITIUM_INPUT_FILE_0' } }, secrets: { TECHNITIUM_INPUT_FILE_0: 'CANARY-exact-secret\n' },
  })

  for (const field of ['user', 'pass', 'totp']) {
    const p = join(directory, `tech-acq-${field}.json`)
    writeFileSync(p, JSON.stringify({ parameters: { tokenName: 't', [field]: { file: '/unavailable/private' } } }), { mode: 0o600 })
    await expect(toolInput('technitium-axi', ['user', 'create-token', '--input-file', p])).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }

  vi.stubEnv('TECHNITIUM_INPUT_FILE_0', 'CANARY-caller')
  const colJson = join(directory, 'tech-col.json')
  writeFileSync(colJson, JSON.stringify({
    parameters: { tsigKeys: [{ sharedSecret: { file: sec } }] },
    baseline: { tsigKeys: [{ sharedSecret: { env: 'TECHNITIUM_INPUT_FILE_0' } }] },
  }), { mode: 0o600 })
  const colBody = JSON.parse(Buffer.from((await toolInput('technitium-axi', ['settings', 'set', '--input-file', colJson])).files![0].contentBase64, 'base64').toString())
  expect(colBody.secrets.TECHNITIUM_INPUT_FILE_0).toBe('CANARY-caller')
  expect(colBody.secrets[colBody.parameters.tsigKeys[0].sharedSecret.env]).toBe('CANARY-exact-secret\n')

  const emptyFile = join(directory, 'tech-empty'), emptyJson = join(directory, 'tech-empty.json')
  writeFileSync(emptyFile, '', { mode: 0o600 })
  vi.stubEnv('TECHNITIUM_INPUT_EMPTY', '')
  writeFileSync(emptyJson, JSON.stringify({ parameters: { proxyPassword: { env: 'TECHNITIUM_INPUT_EMPTY' }, tsigKeys: [{ sharedSecret: { file: emptyFile } }] } }), { mode: 0o600 })
  expect(JSON.parse(Buffer.from((await toolInput('technitium-axi', ['settings', 'set', '--input-file', emptyJson])).files![0].contentBase64, 'base64').toString()).secrets)
    .toEqual({ TECHNITIUM_INPUT_EMPTY: '', TECHNITIUM_INPUT_FILE_0: '' })
})

test('Gitea handles binary uploads, clustered release flags, explicit stdin, and non-file options', async () => {
  const asset = join(directory, 'asset.bin'), notes = join(directory, 'notes.md')
  const bytes = Buffer.from([0, 255, 13, 10])
  writeFileSync(asset, bytes); writeFileSync(notes, 'Synthetic notes')
  expect(await toolInput('gitea-axi', ['issue', 'upload', '42', '--file=' + asset])).toEqual({
    args: ['issue', 'upload', '42', '--file=asset.bin'], files: [{ name: 'asset.bin', size: 4, contentBase64: bytes.toString('base64') }],
  })
  await expect(toolInput('gitea-axi', ['issue', 'upload', '42', '--file', '-'])).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  expect(await toolInput('gitea-axi', ['release', 'create', 'v1', '-dpF', notes])).toEqual({
    args: ['release', 'create', 'v1', '--draft', '--prerelease', '--notes-file', 'notes.md'],
    files: [{ name: 'notes.md', size: 15, contentBase64: Buffer.from('Synthetic notes').toString('base64') }],
  })
  expect(await toolInput('gitea-axi', ['release', 'edit', 'v1', '-F' + notes])).toMatchObject({ args: ['release', 'edit', 'v1', '--notes-file=notes.md'] })
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['CANARY-val']) as typeof process.stdin)
  expect(await toolInput('gitea-axi', ['secret', 'set', 'S', '--input', '-'])).toEqual({ args: ['secret', 'set', 'S', '--input', '-'], stdin: 'CANARY-val' })
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['Notes']) as typeof process.stdin)
  expect(await toolInput('gitea-axi', ['release', 'create', 'v1', '-dpF-'])).toEqual({
    args: ['release', 'create', 'v1', '--draft', '--prerelease', '--notes-file=-'], stdin: 'Notes',
  })
  expect(await toolInput('gitea-axi', ['release', 'edit', 'v1', '-Fmissing.md', '--help'])).toEqual({ args: ['release', 'edit', 'v1', '-Fmissing.md', '--help'] })
})

test('AWX, Graph mail rules, GitHub releases/gists, and Falcon graphql handle uploads, stdin, and byte caps', async () => {
  const awxFile = join(directory, 'awx.yml')
  writeFileSync(awxFile, 'password: CANARY\r\n')
  for (const [prefix, ref] of [[['credential', 'create', 'S', '--inputs-file'], awxFile], [['inventory', 'host-create', 'h', '--variables'], `@${awxFile}`]] as const) {
    expect(await toolInput('awx-axi', [...prefix, ref])).toMatchObject({ args: [...prefix, 'awx.yml'], files: [{ name: 'awx.yml' }] })
  }
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['CANARY-stdin']) as typeof process.stdin)
  expect(await toolInput('awx-axi', ['user', 'edit', '42', '--password-file', '-'])).toEqual({ args: ['user', 'edit', '42', '--password-file', '-'], stdin: 'CANARY-stdin' })

  const rule = join(directory, 'local-rule.json'), bigRule = join(directory, 'big-rule.json')
  writeFileSync(rule, '{"isEnabled":true}'); writeFileSync(bigRule, 'x'.repeat(65537))
  expect(await toolInput('mg-axi', ['mail', 'rule', 'create', `--file=${rule}`])).toMatchObject({ args: ['mail', 'rule', 'create', '--file=rule.json'], files: [{ name: 'rule.json' }] })
  await expect(toolInput('mg-axi', ['mail', 'rule', 'create', '--file', '-'])).rejects.toBeDefined()
  await expect(toolInput('mg-axi', ['mail', 'rule', 'create', '--file', bigRule])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(await toolInput('mg-axi', ['mail', 'rule', 'update', '--file', 'missing.json', '--help'])).toEqual({ args: ['mail', 'rule', 'update', '--file', 'missing.json', '--help'] })

  const asset = join(directory, 'checksums.txt'), bigAsset = join(directory, 'big.bin')
  writeFileSync(asset, 'one'); writeFileSync(bigAsset, Buffer.alloc(inputLimits.fileBytes + 1))
  expect(await toolInput('gh-axi', ['release', 'upload', 'v1', asset, '-R', 'canary/repo'])).toEqual({
    args: ['release', 'upload', 'v1', 'checksums.txt', '-R', 'canary/repo'], files: [{ name: 'checksums.txt', size: 3, contentBase64: Buffer.from('one').toString('base64') }],
  })
  await expect(toolInput('gh-axi', ['release', 'upload', 'v1', bigAsset, '-R', 'canary/repo'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['gist-body']) as typeof process.stdin)
  expect(await toolInput('gh-axi', ['gist', 'create', '--filename=s.txt', '--secret'])).toEqual({ args: ['gist', 'create', '--filename=s.txt', '--secret'], stdin: 'gist-body' })

  const gql = join(directory, 'query.graphql')
  writeFileSync(gql, 'query { synthetic }')
  expect(await toolInput('falcon-axi', ['identity', 'graphql', '--query', `@${gql}`, '--all'])).toMatchObject({
    args: ['identity', 'graphql', '--query', '@query.graphql', '--all'], files: [{ name: 'query.graphql' }],
  })
  await expect(toolInput('falcon-axi', ['identity', 'graphql', '--query', `@${join(directory, 'missing.graphql')}`])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(await toolInput('falcon-axi', ['raw', 'get', '--path', '/v1', '--query', '@query.graphql'])).toEqual({ args: ['raw', 'get', '--path', '/v1', '--query', '@query.graphql'] })
})

test('Azure, Hybrid, and Tenable handle explicit input vs piped stdin, file uploads, limits, and 5s stdin deadline', async () => {
  const kql = join(directory, 'query.kql')
  writeFileSync(kql, 'Heartbeat')
  const pipe = new PassThrough()
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(pipe as unknown as typeof process.stdin)
  const reading = vi.spyOn(pipe, Symbol.asyncIterator)
  try {
    for (const args of [['logs', 'query', '--workspace', 's', 'Heartbeat'], ['graph', 'query', '-q', 'Resources'], ['api', 'POST', '/s', '--body={}'], ['logs', 'query', '-']]) {
      expect(await toolInput('az-axi', args)).toEqual({ args })
    }
    expect(await toolInput('az-axi', ['logs', 'query', '--file', kql])).toMatchObject({ args: ['logs', 'query', '--file', 'query.kql'], files: [{ name: 'query.kql' }] })
    expect(await toolInput('gh-axi', ['issue', 'list', '-R', 'canary/repo'])).toEqual({ args: ['issue', 'list', '-R', 'canary/repo'] })
    expect(reading).not.toHaveBeenCalled()
  } finally { pipe.destroy() }

  for (const args of [['logs', 'query', '--workspace', 's'], ['api', 'POST', '/s'], ['graph', 'query', '--subscriptions', 'a', 'b'], ['rg', 'query', '--']]) {
    vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['Heartbeat']) as typeof process.stdin)
    expect(await toolInput('az-axi', args)).toEqual({ args, stdin: 'Heartbeat' })
  }
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from([]) as typeof process.stdin)
  expect(await toolInput('az-axi', ['logs', 'query'])).toEqual({ args: ['logs', 'query'] })

  const tFlag = tenable.adapterBoundary.inputFileFlags[0]
  const tCmd = tenable.commands.find(r => Object.hasOwn(r.flags, tFlag))!.command.split(' ')
  const tFile = join(directory, 'input.json')
  writeFileSync(tFile, '{}')
  expect(await toolInput('tenable-axi', [...tCmd, `--${tFlag}`, tFile])).toMatchObject({ args: [...tCmd, `--${tFlag}`, 'input.json'], files: [{ name: 'input.json' }] })
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from([Buffer.alloc(inputLimits.stdinBytes + 1)]) as typeof process.stdin)
  await expect(toolInput('tenable-axi', ['asset', 'list', '--filter-file', '-'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(await toolInput('tenable-axi', ['asset', 'list', '--query', '/missing.json'])).toEqual({ args: ['asset', 'list', '--query', '/missing.json'] })

  vi.useFakeTimers()
  for (const [tool, args, alt] of [['az-axi', ['logs', 'query'], '--file'], ['az-axi', ['api', 'POST', '/s'], '--data'],
    ['hybrid-axi', ['hunting', 'yara', 'create', '--body-file', '-'], '--body-file'], ['tenable-axi', [...tCmd, `--${tFlag}`, '-'], `--${tFlag}`]] as const) {
    const p = new PassThrough()
    vi.spyOn(process, 'stdin', 'get').mockReturnValue(p as unknown as typeof process.stdin)
    const rej = expect(toolInput(tool, [...args])).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringContaining(`no stdin EOF after 5 s; close stdin or pass ${alt}`) })
    await vi.advanceTimersByTimeAsync(5000)
    await rej
    expect(p.destroyed).toBe(true)
  }
})
