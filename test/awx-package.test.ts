import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { decode } from '@toon-format/toon'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { createAwxAdapter } from '../src/server/adapters/awx.js'
import { toolPaths } from '../src/server/config.js'
import { Runner } from '../src/server/runner/runner.js'

type AwxMain = (options?: {
  argv?: string[]
  env?: NodeJS.ProcessEnv
  stdout?: { write: (chunk: string) => void }
  stderr?: { write: (chunk: string) => void }
}) => Promise<void>

let directory: string
let awxMain: AwxMain
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-awx-package-'))
  const tools = join(directory, 'opt/tools')
  mkdirSync(tools, { recursive: true })
  cpSync('tools/package.json', join(tools, 'package.json'))
  cpSync('tools/pnpm-lock.yaml', join(tools, 'pnpm-lock.yaml'))
  const installed = spawnSync('pnpm', ['--dir', tools, 'install', '--offline', '--frozen-lockfile', '--ignore-scripts'], {
    encoding: 'utf8', timeout: 30_000,
  })
  expect(installed.status, installed.stdout + installed.stderr).toBe(0)
  ;({ main: awxMain } = await import(pathToFileURL(join(tools, 'node_modules/@knowttl/awx-axi/dist/cli.js')).href) as { main: AwxMain })
})
afterAll(() => rmSync(directory, { recursive: true, force: true }))

async function runAwxInProcess(argv: string[], env: NodeJS.ProcessEnv = {}) {
  let stdout = ''
  let stderr = ''
  const savedExitCode = process.exitCode
  process.exitCode = undefined
  try {
    await awxMain({
      argv,
      env,
      stdout: { write: chunk => { stdout += chunk } },
      stderr: { write: chunk => { stderr += chunk } },
    })
    return { exitCode: Number(process.exitCode ?? 0), stdout, stderr }
  } finally {
    process.exitCode = savedExitCode
  }
}

test.each([
  { command: ['inventory', 'host-create'], flag: 'variables' },
  { command: ['template', 'create'], flag: 'extra-vars' },
  { command: ['inventory', 'source-create'], flag: 'source-vars' },
  { command: ['ad-hoc', 'launch'], flag: 'module-args' },
  { command: ['ad-hoc', 'launch'], flag: 'args' },
  { command: ['project', 'create'], flag: 'scm-url' },
].flatMap(route => ['{}', '@synthetic-not-read.yml'].flatMap(value => [true, false].map(attached => ({ ...route, value, attached })))))(
  'AWX native help ignores unused --$flag input $value, attached=$attached (R8)', async ({ command, flag, value, attached }) => {
    const adapter = createAwxAdapter({ getCredential: async () => ({ origin: 'https://controller.example', token: 'CANARY-awx-token' }) })
    const call = await adapter.prepare([...command, 'synthetic', ...(attached ? [`--${flag}=${value}`] : [`--${flag}`, value]), '--confirm', '--help'],
      { id: 'synthetic', tool: 'awx-axi' })
    const useRunner = command[0] === 'inventory' && command[1] === 'host-create' && value === '{}' && attached
    if (useRunner) {
      const previousToolPath = toolPaths['awx-axi']
      const packagedBin = join(directory, 'opt/tools/node_modules/.bin/awx-axi')
      Object.assign(toolPaths, { 'awx-axi': packagedBin })
      const runner = await Runner.create(join(directory, 'opt/artium/calls'))
      try {
        const runnerCall = await adapter.prepare([...command, 'synthetic', ...(attached ? [`--${flag}=${value}`] : [`--${flag}`, value]), '--confirm', '--help'],
          { id: 'synthetic', tool: 'awx-axi' })
        const expected = spawnSync(packagedBin, [...command, '--help'], { encoding: 'utf8' })
        const result = await runner.run('synthetic', runnerCall.executable, runnerCall.args, runnerCall.environment, runnerCall.secrets, runnerCall.limits, {}, runnerCall.files)
        expect(expected.status, expected.stderr).toBe(0)
        expect(result.exitCode, result.stderr).toBe(0)
        expect(result.stdout).toBe(expected.stdout)
        expect(result.stdout).toContain(`awx-axi ${command.join(' ')}`)
        expect(runnerCall.effect).toBe('read')
        expect(runnerCall.args).toEqual([...command, '--help'])
      } finally {
        Object.assign(toolPaths, { 'awx-axi': previousToolPath })
        await runner.shutdown()
      }
      return
    }
    const expected = await runAwxInProcess([...command, '--help'])
    const result = await runAwxInProcess(call.args, call.environment)
    expect(expected.exitCode, expected.stderr).toBe(0)
    expect(result.exitCode, result.stderr).toBe(0)
    expect(result.stdout).toBe(expected.stdout)
    expect(result.stdout).toContain(`awx-axi ${command.join(' ')}`)
    expect(call.effect).toBe('read')
    expect(call.args).toEqual([...command, '--help'])
  },
)

test.each([
  { args: ['project', 'create', 'synthetic', '--scm-type', 'git', '--scm-url', 'scm.txt', '--scm-branch', 'main', '--credential', '9', '--dry-run'],
    input: { files: [{ name: 'scm.txt', contentBase64: Buffer.from('https://scm.example/repo').toString('base64') }] },
    expected: { action: 'create', type: 'project', payload: { scm_type: 'git', scm_url: '[SCM URL redacted]', scm_branch: 'main', credential: 9 } } },
  { args: ['inventory', 'host-create', 'synthetic', '--inventory', '7', '--variables', '{"mode":"run"}', '--dry-run'],
    input: {}, expected: { action: 'create', type: 'host', would_send: 'POST hosts/', payload: '[structured input redacted, 14 bytes]' } },
  { args: ['inventory', 'host-create', 'synthetic', '--inventory', '7', '--variables', '{"ansible_password":12345678}', '--dry-run'],
    input: {}, expected: { payload: '[structured input redacted, 29 bytes]' } },
  { args: ['inventory', 'host-create', 'synthetic', '--inventory', '7', '--variables', 'variables.yml', '--dry-run'],
    input: { files: [{ name: 'variables.yml', contentBase64: Buffer.from('common: &pw CANARY-alias\nansible_password: *pw\n').toString('base64') }] },
    expected: { payload: '[structured input redacted, 47 bytes]' } },
  { args: ['template', 'create', 'synthetic', '--inventory', '7', '--project', '8', '--playbook', 'synthetic.yml', '--extra-vars', '{"ansible_password": 12345678}', '--dry-run'],
    input: {}, expected: { payload: '[structured input redacted, 30 bytes]' } },
  { args: ['workflow', 'node-create', '42', '--template', '8', '--extra-vars', 'password: CANARY-node\n', '--dry-run'],
    input: {}, expected: { payload: '[structured input redacted, 22 bytes]' } },
  { args: ['inventory', 'source-create', 'synthetic', '--inventory', '7', '--source', 'scm', '--source-vars', '{"ansible_password":12345678}', '--dry-run'],
    input: {}, expected: { payload: '[structured input redacted, 29 bytes]' } },
  { args: ['credential', 'edit', '42', '--inputs-file', '-', '--dry-run'],
    input: { stdin: '{"password":"a"}' }, expected: { action: 'edit', credential: 42, payload: '[structured input redacted, 16 bytes]' } },
  { args: ['ad-hoc', 'launch', '7', '--module-name', 'uri', '--module-args', 'url=https://synthetic.invalid url_password=CANARY-module-password', '--dry-run'],
    input: {}, expected: { module_args: '[structured input redacted, 65 bytes]' } },
  { args: ['ad-hoc', 'launch', '7', '--args', 'args', '--module-args', 'redacted', '--dry-run'],
    input: {}, expected: { module_args: '[structured input redacted, 8 bytes]' } },
  { args: ['ad-hoc', 'launch', '7', '--args', 'echo héllo', '--dry-run'],
    input: {}, expected: { module_args: '[structured input redacted, 11 bytes]' } },
  { args: ['ad-hoc', 'launch', '7', '--module-args=', '--dry-run'],
    input: {}, expected: { module_args: '[structured input redacted, 0 bytes]' } },
  { args: ['ad-hoc', 'launch', '7', '--args', '--help', '--dry-run'],
    input: {}, expected: { module_args: '[structured input redacted, 6 bytes]' } },
])('packaged AWX private input works with separate application and tools roots: $args', async ({ args, input, expected }) => {
  const adapter = createAwxAdapter({ getCredential: async () => ({ origin: 'https://controller.example',
    token: 'CANARY-awx-token', allowWrites: true }) })
  const call = await adapter.prepare(args, { id: 'synthetic', tool: 'awx-axi' }, input)
  call.args[3] = join(directory, 'opt/tools/node_modules/.bin/awx-axi')
  const runner = await Runner.create(join(directory, 'opt/artium/calls'))
  try {
    const result = await runner.run('synthetic', call.executable, call.args, call.environment, call.secrets,
      call.limits, { ...input, fileArguments: call.fileArguments }, call.files)
    expect(result.exitCode, result.stdout + result.stderr).toBe(0)
    expect(decode(result.stdout)).toMatchObject({ dry_run: expected })
    expect(result.stdout).not.toContain('CANARY-')
  } finally { await runner.shutdown() }
})
