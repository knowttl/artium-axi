import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { afterAll, expect, test } from 'vitest'
import { cliVersion } from '../src/shared/version.js'
import { copyClientInput } from './fixtures/client-inputs.js'

const execute = promisify(execFile)
const directory = mkdtempSync(join(tmpdir(), 'artium-in-process-cli-'))
const bundle = copyClientInput('bundle', join(directory, 'artium-axi.mjs'))

afterAll(() => {
  rmSync(directory, { recursive: true, force: true })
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
