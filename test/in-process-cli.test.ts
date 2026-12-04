import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { copyFileSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { afterAll, expect, inject, test } from 'vitest'
import { cliVersion } from '../src/shared/version.js'
import { copyClientInput } from './fixtures/client-inputs.js'
import { execInProcessCli, executeInProcessCli, runInProcessCli } from './fixtures/in-process-cli.js'

const execute = promisify(execFile)
const directory = mkdtempSync(join(tmpdir(), 'artium-in-process-cli-'))
const bundle = copyClientInput('bundle', join(directory, 'artium-axi.mjs'))

afterAll(() => {
  rmSync(directory, { recursive: true, force: true })
})

test('cold commands import leaves process stdout and stderr error listeners unchanged', async () => {
  const coldCommands = join(directory, 'cold-artium-axi-commands.mjs')
  copyFileSync(inject('clientInputs').commands, coldCommands)
  const beforeStdoutErrors = [...process.stdout.rawListeners('error')]
  const beforeStderrErrors = [...process.stderr.rawListeners('error')]

  const result = await executeInProcessCli(coldCommands, bundle, ['--help'], {
    cwd: directory,
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory },
  })
  expect(result.code).toBe(0)
  expect(result.stdout).toContain('usage: artium-axi')
  expect(process.stdout.rawListeners('error')).toEqual(beforeStdoutErrors)
  expect(process.stderr.rawListeners('error')).toEqual(beforeStderrErrors)
})

test('captures stdout, stderr and exit codes for normal and failing in-process CLI calls', async () => {
  const help = await runInProcessCli(['--help'], {
    cwd: directory,
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory },
  })
  expect(help.code).toBe(0)
  expect(help.stderr).toBe('')
  expect(help.stdout).toContain('usage: artium-axi')

  const failing = await runInProcessCli(['not-a-command'], {
    cwd: directory,
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory },
  })
  expect(failing.code).toBe(2)
  expect(failing.stdout).toContain('INVALID_INPUT')

  await expect(execInProcessCli(['not-a-command'], {
    cwd: directory,
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory },
  })).rejects.toMatchObject({ code: 2, stdout: expect.stringContaining('INVALID_INPUT') })
})

test('restores argv, env, cwd, exitCode and stdio in finally when runCli throws', async () => {
  const targetDir = mkdtempSync(join(directory, 'cwd-'))
  const syntheticModule = join(directory, 'throwing-cli.mjs')
  writeFileSync(syntheticModule, [
    'export async function runCli(args) {',
    '  process.stdout.write("partial-out:" + args.join(",") + "\\n")',
    '  process.stderr.write("partial-err\\n")',
    '  process.env.SYNTHETIC_LEAK = "leaked"',
    '  process.exitCode = 42',
    '  process.chdir(process.env.TARGET_DIR)',
    '  throw new Error("synthetic-cli-boom")',
    '}',
  ].join('\n'))

  const beforeEnv = { ...process.env }
  const beforeArgv = process.argv
  const beforeCwd = process.cwd()
  const beforeExitCode = process.exitCode
  const beforeStdoutWrite = process.stdout.write
  const beforeStderrWrite = process.stderr.write
  const beforeStdoutWriteDescriptor = Object.getOwnPropertyDescriptor(process.stdout, 'write')
  const beforeStderrWriteDescriptor = Object.getOwnPropertyDescriptor(process.stderr, 'write')
  const beforeStdin = process.stdin

  await expect(executeInProcessCli(syntheticModule, bundle, ['alpha'], {
    cwd: directory,
    env: { PATH: process.env.PATH, TARGET_DIR: targetDir },
  })).rejects.toThrow('synthetic-cli-boom')

  expect(process.env).toEqual(beforeEnv)
  expect(process.env.SYNTHETIC_LEAK).toBeUndefined()
  expect(process.argv).toBe(beforeArgv)
  expect(process.cwd()).toBe(beforeCwd)
  expect(process.exitCode).toBe(beforeExitCode)
  expect(process.stdout.write).toBe(beforeStdoutWrite)
  expect(process.stderr.write).toBe(beforeStderrWrite)
  expect(Object.getOwnPropertyDescriptor(process.stdout, 'write')).toEqual(beforeStdoutWriteDescriptor)
  expect(Object.getOwnPropertyDescriptor(process.stderr, 'write')).toEqual(beforeStderrWriteDescriptor)
  expect(process.stdin).toBe(beforeStdin)
})

test('serializes concurrent in-process calls without interleaving process-global state', async () => {
  const events: string[] = []
  let releaseFirst!: () => void
  let markFirstEntered!: () => void
  const firstEntered = new Promise<void>(resolve => { markFirstEntered = resolve })
  const firstGate = new Promise<void>(resolve => { releaseFirst = resolve })

  const stateKey = '__artiumInProcessCliSerialTest'
  ;(globalThis as Record<string, unknown>)[stateKey] = { events, firstGate, markFirstEntered }
  const syntheticModule = join(directory, 'serial-cli.mjs')
  writeFileSync(syntheticModule, [
    `const state = globalThis[${JSON.stringify(stateKey)}]`,
    'export async function runCli(args) {',
    '  const label = args[0]',
    '  state.events.push("start:" + label + ":" + process.env.CALL_LABEL)',
    '  process.stdout.write("out:" + label + ":" + process.env.CALL_LABEL + "\\n")',
    '  if (label === "first") {',
    '    state.markFirstEntered()',
    '    await state.firstGate',
    '  }',
    '  state.events.push("end:" + label + ":" + process.env.CALL_LABEL)',
    '}',
  ].join('\n'))

  let first: Promise<Awaited<ReturnType<typeof executeInProcessCli>>> | undefined
  let second: Promise<Awaited<ReturnType<typeof executeInProcessCli>>> | undefined
  try {
    first = executeInProcessCli(syntheticModule, bundle, ['first'], {
      cwd: directory,
      env: { CALL_LABEL: 'one' },
    })
    second = executeInProcessCli(syntheticModule, bundle, ['second'], {
      cwd: directory,
      env: { CALL_LABEL: 'two' },
    })
    await firstEntered
    expect(events).toEqual(['start:first:one'])
    releaseFirst()
    const [firstResult, secondResult] = await Promise.all([first, second])
    expect(firstResult).toMatchObject({ code: 0, stdout: 'out:first:one\n', stderr: '' })
    expect(secondResult).toMatchObject({ code: 0, stdout: 'out:second:two\n', stderr: '' })
    expect(events).toEqual([
      'start:first:one',
      'end:first:one',
      'start:second:two',
      'end:second:two',
    ])
  } finally {
    releaseFirst()
    await Promise.allSettled([first, second])
    delete (globalThis as Record<string, unknown>)[stateKey]
  }
})

test('subprocess smoke: startup boundary runs the built bundle --version', async () => {
  const result = await execute(process.execPath, [bundle, '--version'], {
    cwd: directory,
    timeout: 10_000,
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory },
  })
  expect(result.stdout).toBe(`${cliVersion}\n`)
  expect(result.stderr).toBe('')
})

test('subprocess smoke: exit code boundary preserves non-zero status on invalid command', async () => {
  const child = spawn(process.execPath, [bundle, 'not-a-command'], {
    cwd: directory,
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', chunk => { stdout += chunk })
  child.stderr.on('data', chunk => { stderr += chunk })
  const [code] = await once(child, 'close')
  expect(code).toBe(2)
  expect(stdout).toContain('INVALID_INPUT')
  expect(stderr).toBe('')
})

test('subprocess smoke: stdio boundary reads piped stdin and writes stdout', async () => {
  const child = spawn(process.execPath, [bundle, 'login', '--token-stdin'], {
    cwd: directory,
    env: {
      PATH: process.env.PATH,
      HOME: directory,
      XDG_CONFIG_HOME: directory,
      ARTIUM_AXI_URL: 'https://localhost:1',
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', chunk => { stdout += chunk })
  child.stderr.on('data', chunk => { stderr += chunk })
  child.stdin.end('\n')
  const [code] = await once(child, 'close')
  expect(code).toBe(2)
  expect(stdout).toContain('INVALID_INPUT')
})

test('subprocess smoke: shell boundary executes the built bundle through the OS shell', async () => {
  const shellCommand = process.platform === 'win32'
    ? `& '${process.execPath}' '${bundle}' --help`
    : `'${process.execPath}' '${bundle}' --help`
  const result = await execute(
    process.platform === 'win32' ? 'powershell.exe' : 'sh',
    process.platform === 'win32' ? ['-NoProfile', '-Command', shellCommand] : ['-c', shellCommand],
    {
      cwd: realpathSync(directory),
      timeout: 10_000,
      env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory },
    },
  )
  expect(result.stderr).toBe('')
  expect(result.stdout).toContain('usage: artium-axi')
})
