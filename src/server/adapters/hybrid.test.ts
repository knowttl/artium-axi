import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { expect, test } from 'vitest'
import { rewriteSuggestions } from '../../cli/rewrite.js'
import { credentialEditor } from '../admin/credential-form.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { toolFailure } from '../health/diagnostic.js'
import { createHybridAdapter, hybridCredentialSchema, hybridProfile, hybridWritePolicy } from './hybrid.js'
import { transferSelectionSchema } from '../../shared/api.js'

const credential = { apiKey: 'CANARY-hybrid-key' }
const reference = { id: 'synthetic-hybrid', tool: 'hybrid-axi' as const, revision: 1 }
const adapter = createHybridAdapter({ getCredential: async () => credential }, '/tmp/synthetic-hybrid/writes.log')

test('offline home passes validation and preparation without a flag value', async () => {
  const args = ['home', '--offline']
  adapter.validateArgs(args)
  const call = await adapter.prepare(args, reference)
  expect(call.args).toEqual(args)
  expect(call.invocation).toEqual({ command: 'home', help: false })
  expect(call.effect).toBe('read')
})

test('one required secret and the fixed origin form the managed credential', async () => {
  const { controls } = credentialEditor('hybrid-axi', hybridProfile, {}, false)
  expect(controls.filter(control => control.secret).map(control => control.name)).toEqual(['apiKey'])
  expect(controls.find(control => control.name === 'origin')!.help).toContain('https://hybrid-analysis.com')
  const call = await adapter.prepare(['quota'], reference)
  expect(call.secrets).toEqual([credential.apiKey])
  expect(call.environment).toMatchObject({ ARTIUM_SECRET_0: credential.apiKey, HYBRID_AXI_READ_ONLY: 'true' })
  expect(JSON.parse(String(call.files[0].content))).toMatchObject({ profiles: { artium: { apiKey: { env: 'ARTIUM_SECRET_0' } } } })
  expect(hybridProfile.metadata(credential)).toEqual({})
  expect(toolEndpoints('hybrid-axi', credential).map(url => url.origin)).toEqual(['https://hybrid-analysis.com'])
})

test.each([{}, { apiKey: ' ' }, { apiKey: 'CANARY;key' }, { apiKey: 'CANARY key' },
  { ...credential, origin: 'https://appliance.example' }])('invalid credentials are refused: %j', value => {
  expect(hybridCredentialSchema.safeParse(value).success).toBe(false)
})

test.each([
  { args: ['setup'], code: 'FLAG_BLOCKED' },
  { args: ['setup', 'hooks'], code: 'FLAG_BLOCKED' },
  { args: ['profile', 'list'], code: 'FLAG_BLOCKED' },
  { args: ['quota', '--config=/tmp/config'], code: 'FLAG_BLOCKED' },
  { args: ['quota', '--profile', 'other'], code: 'FLAG_BLOCKED' },
  { args: ['quota', '--origin', 'https://appliance.example'], code: 'FLAG_BLOCKED' },
  { args: ['quota', '--'], code: 'INVALID_INPUT' },
  { args: ['quota', '--unknown'], code: 'INVALID_INPUT' },
  { args: ['quota', '--help=true'], code: 'INVALID_INPUT' },
  { args: ['home', '--offline=true'], code: 'INVALID_INPUT' },
  { args: ['submit', 'file', '--file=/tmp/sample'], code: 'UNSUPPORTED_INPUT' },
  { args: ['hunting', 'yara', 'create', '--body-file=/tmp/body'], code: 'UNSUPPORTED_INPUT' },
])('managed boundary refuses $args with $code', async ({ args, code }) => {
  await expect(adapter.prepare(args, reference)).rejects.toMatchObject({ code })
})

test.each([['hash', 'file', 'a'.repeat(64)], ['report', 'file', 'synthetic-job']].map(args => ({ args })))('download refusal names the authenticated save command: $args', async ({ args }) => {
  await expect(adapter.prepare(args, reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED',
    message: 'Use artium-axi download for authenticated archive saving.' })
})

test('uploaded leaves and explicit JSON stdin normalize without server file access', async () => {
  const files = [{ name: 'sample.bin', contentBase64: Buffer.from('inert synthetic sample').toString('base64') }]
  const call = await adapter.prepare(['submit', 'file', '--file=sample.bin', '--environment-id', '160'], reference, { files })
  expect(call.args).toEqual(['submit', 'file', '--file', '/proc/self/cwd/hybrid-axi/uploads/sample.bin', '--environment-id', '160'])
  expect(call.files[1]).toEqual({ name: 'hybrid-axi/uploads/sample.bin', content: Buffer.from('inert synthetic sample') })
  const stdin = await adapter.prepare(['hunting', 'yara', 'create', '--body-file', '-'], reference, { stdin: '{}' })
  expect(stdin.args).toEqual(['hunting', 'yara', 'create', '--body-file', '-'])
  expect(stdin.fileArguments).toEqual([])
  expect(stdin.files.map(file => file.name)).toEqual(['hybrid-axi/config.json'])
  await expect(adapter.prepare(['quota'], reference, { stdin: '{}' })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
})

test.each([
  ['submit', 'file', '--custom-cmd-line=--silent', '--document-password=-password', '--comment=-comment', '--submit-name=-name'],
  ['submit', 'url', '--custom-cmd-line=--silent', '--document-password=-password', '--comment=-comment', '--submit-name=-name'],
  ['quick-scan', 'submit', '--custom-cmd-line=--silent', '--document-password=-password', '--comment=-comment', '--submit-name=-name'],
  ['quick-scan', 'file', '--comment=-comment', '--submit-name=-name'],
  ['quick-scan', 'url', '--comment=-comment', '--submit-name=-name'],
  ['hunting', 'yara', 'list', '--search=-search'],
].map(args => ({ args })))('inline values retain their native representation: $args', async ({ args }) => {
  expect((await adapter.prepare(args, reference)).args).toEqual(args)
})

test('inline hash search is normalized for the native parser', async () => {
  const hash = 'a'.repeat(64)
  const call = await adapter.prepare(['hash', 'search', `--hash=${hash}`], reference)
  expect(call.args).toEqual(['hash', 'search', '--hash', hash])
  const result = spawnSync(process.execPath, ['--input-type=module', '-e',
    "import { parseSearch } from './tools/node_modules/@knowttl/hybrid-axi/dist/src/search.js'; console.log(JSON.stringify(parseSearch(process.argv.slice(1))))",
    ...call.args], { encoding: 'utf8' })
  expect(result.status, result.stderr).toBe(0)
  expect(JSON.parse(result.stdout)).toMatchObject({ command: 'hash search', flags: { '--hash': hash } })
})

test('dash-leading submission values remain inline for the native parser', async () => {
  const call = await adapter.prepare(['submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160',
    '--custom-cmd-line=--silent'], reference)
  expect(call.args).toContain('--custom-cmd-line=--silent')
  const result = spawnSync(process.execPath, ['--input-type=module', '-e',
    "import { parseSubmission } from './tools/node_modules/@knowttl/hybrid-axi/dist/src/submissions.js'; console.log(JSON.stringify(parseSubmission(process.argv.slice(1))))",
    ...call.args], { encoding: 'utf8' })
  expect(result.status, result.stderr).toBe(0)
  expect(JSON.parse(result.stdout)).toMatchObject({ command: 'submit url', body: { custom_cmd_line: '--silent' } })
})

test('write switch exposes only hosted operations and source policy can force read-only', async () => {
  const settings = hybridWritePolicy.update({}, { enabled: true, operations: ['submitFile', 'yaraCreate', 'huntingMatches'], expectedRevision: 1 })
  expect(hybridWritePolicy.read(settings)).toMatchObject({ enabled: true, allowedOperations: ['submitFile', 'yaraCreate', 'huntingMatches'] })
  expect(hybridWritePolicy.read({}).enabled).toBe(false)
  expect(() => hybridWritePolicy.update({}, { enabled: true, operations: ['report-download-arbitrary'], expectedRevision: 1 })).toThrow()
  const gated = createHybridAdapter({ getCredential: async () => ({ ...credential, ...settings }), getSettings: () => ({}) }, '/tmp/synthetic-hybrid/writes.log')
  expect((await gated.prepare(['hunting', 'matches', '--execute'], reference)).environment.HYBRID_AXI_READ_ONLY).toBe('true')
})

test.each(['hash-download-bin', 'report-download-bin', 'report-download-dropped-files', 'report-download-memory'])(
  'download selection enables only %s and matches the transfer schema', operation => {
    const initial = hybridWritePolicy.read({})
    expect(initial).toMatchObject({ capable: true, enabled: false, allowedOperations: [] })
    expect(initial.supportedOperations!.filter(name => name.includes('-download-')).sort())
      .toEqual(transferSelectionSchema.options.map(selection => selection.shape.operation.value).filter(operation => operation.includes('-download-')).sort())
    const settings = hybridWritePolicy.update({}, { enabled: true, operations: [operation], expectedRevision: 1 })
    expect(hybridWritePolicy.read(settings)).toMatchObject({ enabled: true, allowedOperations: [operation] })
    expect(hybridCredentialSchema.safeParse({ ...credential, ...settings }).success).toBe(true)
  })

test.each([['--help'], ['quota', '--help'], ['submit', 'file', '--help'], ['hunting', 'matches', '--help']].map(args => ({ args })))('published help is adapted for managed use: $args', ({ args }) => {
  const result = spawnSync(process.execPath, ['tools/node_modules/@knowttl/hybrid-axi/bin/hybrid-axi.js', ...args], { encoding: 'utf8' })
  expect(result.status, result.stderr).toBe(0)
  const help = rewriteSuggestions(result.stdout, 'hybrid-axi')
  expect(help).not.toMatch(/--config|--profile|HYBRID_AXI_|setup hooks|config path/)
  expect(rewriteSuggestions(help, 'hybrid-axi')).toBe(help)
})

test('restricted-key 403 retains upstream denial and vetted-download advice in diagnostics', () => {
  const error = toolFailure('error:\n  code: PERMISSION_DENIED\n  status: 403\n  message: Restricted key cannot download\nhelp[1]: Request vetted download access\n', '', 1, 'hybrid-axi')
  expect(error).toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { toolCode: 'PERMISSION_DENIED', upstreamStatus: 403 } })
  expect(error.diagnostic?.message).toContain('Request vetted download access')
})

test.each([
  ['api', 'post', 'search/terms', '--form', '{"filename":"synthetic.exe"}'],
  ['api', 'patch', 'hunting/yara-rules/synthetic-rule', '--labs', '--body', '{"active":true}'],
  ['api', 'delete', 'hunting/yara-rules/synthetic-rule', '--labs'],
].map(args => ({ args })))('API writes are open passthrough writes while the write switch is off: $args', async ({ args }) => {
  const call = await adapter.prepare(args, reference)
  expect(call).toMatchObject({ args, effect: 'write', invocation: { command: args.slice(0, 2).join(' '), help: false } })
  expect(call.environment.HYBRID_AXI_READ_ONLY).toBe('false')
  expect(adapter.openPassthroughs).toContain(args.slice(0, 2).join(' '))
  expect(adapter.rawApi).toMatchObject({ commands: expect.arrayContaining([args.slice(0, 2).join(' ')]), writes: true })
})

test('the pinned CLI refuses an API write under the explicit read-only override before sending', async () => {
  const call = await adapter.prepare(['api', 'post', 'search/terms', '--form', '{}'], reference)
  const directory = mkdtempSync(join(tmpdir(), 'artium-hybrid-'))
  try {
    for (const file of call.files) {
      mkdirSync(dirname(join(directory, file.name)), { recursive: true })
      writeFileSync(join(directory, file.name), file.content, { mode: 0o600 })
    }
    const egress = join(directory, 'egress.log')
    const result = spawnSync(process.execPath, ['--import', join(process.cwd(), 'test/fake-service/no-egress.mjs'),
      join(process.cwd(), 'tools/node_modules/@knowttl/hybrid-axi/bin/hybrid-axi.js'), ...call.args],
    { cwd: directory, encoding: 'utf8', env: { PATH: process.env.PATH, HOME: directory, ...call.environment, HYBRID_AXI_READ_ONLY: 'true', ARTIUM_TEST_EGRESS_LOG: egress } })
    expect(result.status).not.toBe(0)
    expect(result.stdout + result.stderr).toContain('WRITES_DISABLED')
    expect(existsSync(egress)).toBe(false)
  } finally { rmSync(directory, { recursive: true, force: true }) }
})
