import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { randomUUID } from 'node:crypto'
import { expect, test } from 'vitest'
import { runInProcessCli } from './fixtures/in-process-cli.js'

test('runInProcessCli restores process state when cwd setup fails', async () => {
  const savedEnv = { ...process.env }
  const savedArgv = [...process.argv]
  const savedCwd = process.cwd()
  const savedExitCode = process.exitCode
  const savedStdoutWrite = process.stdout.write
  const savedStderrWrite = process.stderr.write
  const savedStdin = process.stdin
  const missingDirectory = join(tmpdir(), `artium-missing-cwd-${randomUUID()}`)
  const markerKey = 'ARTIUM_IN_PROCESS_CLI_RESTORE_MARKER'
  process.env[markerKey] = 'original-value'
  process.exitCode = 7
  try {
    await expect(runInProcessCli(['--help'], {
      env: { [markerKey]: 'failed-invocation-value', EXTRA_LEAK: 'leaked' },
      cwd: missingDirectory,
    })).rejects.toMatchObject({ code: 'ENOENT' })
    expect(process.env[markerKey]).toBe('original-value')
    expect(process.env.EXTRA_LEAK).toBeUndefined()
    expect(process.argv).toEqual(savedArgv)
    expect(process.cwd()).toBe(savedCwd)
    expect(process.exitCode).toBe(7)
    expect(process.stdout.write).toBe(savedStdoutWrite)
    expect(process.stderr.write).toBe(savedStderrWrite)
    expect(process.stdin).toBe(savedStdin)
  } finally {
    process.exitCode = savedExitCode
    for (const key of Object.keys(process.env)) delete process.env[key]
    Object.assign(process.env, savedEnv)
  }
})
