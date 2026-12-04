import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { randomUUID } from 'node:crypto'
import { expect, test } from 'vitest'
import { SessionStore } from '../src/cli/session.js'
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

test('runInProcessCli cancels an in-flight call when its deadline expires and restores process state', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-in-process-timeout-'))
  let closed = false
  let markClosed!: () => void
  const requestClosed = new Promise<void>(resolve => { markClosed = resolve })
  const server = createServer(request => {
    request.on('close', () => {
      closed = true
      markClosed()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  const url = `http://127.0.0.1:${typeof address === 'object' && address ? address.port : 0}`
  const savedEnv = { ...process.env }
  const savedArgv = [...process.argv]
  const savedExitCode = process.exitCode
  const savedStdoutWrite = process.stdout.write
  const savedStderrWrite = process.stderr.write
  const savedStdin = process.stdin
  try {
    new SessionStore(url, join(directory, 'artium-axi/session.json')).write({
      status: 'authenticated',
      accessToken: 'CANARY-access',
      refreshToken: 'CANARY-refresh',
      accessExpiresAt: Date.now() + 3_600_000,
      familyExpiresAt: Date.now() + 43_200_000,
    })
    await expect(runInProcessCli(['whoami'], {
      timeout: 100,
      env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' },
    })).rejects.toThrow(/timed out after 100ms: artium-axi whoami/)
    await requestClosed
    expect(closed).toBe(true)
    expect(process.argv).toEqual(savedArgv)
    expect(process.exitCode).toBe(savedExitCode)
    expect(process.stdout.write).toBe(savedStdoutWrite)
    expect(process.stderr.write).toBe(savedStderrWrite)
    expect(process.stdin).toBe(savedStdin)
  } finally {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(directory, { recursive: true, force: true })
    process.exitCode = savedExitCode
    for (const key of Object.keys(process.env)) delete process.env[key]
    Object.assign(process.env, savedEnv)
  }
})
