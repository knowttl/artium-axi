import { copyFileSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, expect, inject, test } from 'vitest'
import { cliVersion } from '../src/shared/version.js'
import { copyClientInput } from './fixtures/client-inputs.js'
import { execInProcessCli, executeInProcessCli, runInProcessCli } from './fixtures/in-process-cli.js'

const directory = mkdtempSync(join(tmpdir(), 'artium-in-process-cli-'))
const bundle = copyClientInput('bundle', join(directory, 'artium-axi.mjs'))

afterAll(() => { rmSync(directory, { recursive: true, force: true }) })

test('cold commands import leaves stdout/stderr error listeners unchanged and restores env/cwd', async () => {
  const coldCommands = join(directory, 'cold-artium-axi-commands.mjs')
  copyFileSync(inject('clientInputs').commands, coldCommands)
  const beforeStdout = [...process.stdout.rawListeners('error')]
  const beforeStderr = [...process.stderr.rawListeners('error')]
  const beforeCwd = process.cwd()

  const result = await executeInProcessCli(coldCommands, bundle, ['--help'], {
    cwd: directory,
    env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory, ARTIUM_TEMP_MARKER: '1' },
  })
  expect(result.code).toBe(0)
  expect(result.stdout).toContain('usage: artium-axi')
  expect(process.stdout.rawListeners('error')).toEqual(beforeStdout)
  expect(process.stderr.rawListeners('error')).toEqual(beforeStderr)
  expect(process.cwd()).toBe(beforeCwd)
  expect(process.env.ARTIUM_TEMP_MARKER).toBeUndefined()
})

test('runInProcessCli and execInProcessCli capture stdout, stderr, and non-zero exit codes', async () => {
  const env = { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory }
  const ver = await execInProcessCli(['--version'], { cwd: directory, env })
  expect(ver.stdout.trim()).toContain(cliVersion)

  const failing = await runInProcessCli(['not-a-command'], { cwd: directory, env })
  expect(failing.code).not.toBe(0)
  await expect(execInProcessCli(['not-a-command'], { cwd: directory, env })).rejects.toThrow(/exited with code/)
})
