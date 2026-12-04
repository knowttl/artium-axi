import { execFileSync } from 'node:child_process'
import { createServer } from 'node:http'
import { closeSync, constants, mkdtempSync, openSync, rmSync } from 'node:fs'
import { open, type FileHandle } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { randomUUID } from 'node:crypto'
import { expect, test, vi } from 'vitest'
import { findMarkedProcesses, testWorkerMarkerPrefix } from '../scripts/test-gate.js'
import { SessionStore } from '../src/cli/session.js'
import { createWatchedInProcessCli, preloadInProcessCli, runInProcessCli } from './fixtures/in-process-cli.js'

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

async function waitWithBound<T>(
  promise: Promise<T>,
  ms: number,
  label: string,
  schedule: typeof globalThis.setTimeout = globalThis.setTimeout,
  cancel: typeof globalThis.clearTimeout = globalThis.clearTimeout,
): Promise<T> {
  let timer: ReturnType<typeof globalThis.setTimeout> | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = schedule(() => reject(new Error(`Timed out after ${ms}ms waiting for ${label}`)), ms)
      }),
    ])
  } finally {
    if (timer !== undefined) cancel(timer)
  }
}

test('runInProcessCli cancels an in-flight call when its deadline expires and restores process state', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-in-process-timeout-'))
  let observed = false
  let closed = false
  let markObserved!: (connection: { socketClosed: Promise<void> }) => void
  const requestObserved = new Promise<{ socketClosed: Promise<void> }>(resolve => { markObserved = resolve })
  const server = createServer(request => {
    observed = true
    const { socket } = request
    const socketClosed = new Promise<void>((resolve, reject) => {
      socket.once('close', () => {
        closed = true
        resolve()
      })
      socket.once('error', error => {
        if ((error as NodeJS.ErrnoException).code !== 'ECONNRESET') reject(error)
      })
    })
    socketClosed.catch(() => {})
    markObserved({ socketClosed })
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
  const realSetTimeout = globalThis.setTimeout
  const realClearTimeout = globalThis.clearTimeout
  try {
    new SessionStore(url, join(directory, 'artium-axi/session.json')).write({
      status: 'authenticated',
      accessToken: 'CANARY-access',
      refreshToken: 'CANARY-refresh',
      accessExpiresAt: Date.now() + 3_600_000,
      familyExpiresAt: Date.now() + 43_200_000,
    })
    await preloadInProcessCli()
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const invocation = runInProcessCli(['whoami'], {
      timeout: 500,
      env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' },
    })
    invocation.catch(() => {})
    const { socketClosed } = await waitWithBound(
      Promise.race([
        requestObserved,
        invocation.then(
          () => { throw new Error('CLI invocation resolved before server observed request') },
          error => { throw new Error(`CLI invocation failed before server observed request: ${(error as Error).message}`) },
        ),
      ]),
      5_000,
      'loopback server to observe request',
      realSetTimeout,
      realClearTimeout,
    )
    vi.advanceTimersByTime(500)
    const [outcome] = await Promise.all([
      waitWithBound(
        invocation.then(
          () => { throw new Error('Expected CLI invocation to reject on deadline') },
          error => error as Error,
        ),
        1_000,
        'timed out invocation to settle',
        realSetTimeout,
        realClearTimeout,
      ),
      waitWithBound(socketClosed, 1_000, 'cancelled socket to close', realSetTimeout, realClearTimeout),
    ])
    expect(outcome.message).toMatch(/timed out after 500ms: artium-axi whoami/)
    expect(observed).toBe(true)
    expect(closed).toBe(true)
    expect(process.argv).toEqual(savedArgv)
    expect(process.exitCode).toBe(savedExitCode)
    expect(process.stdout.write).toBe(savedStdoutWrite)
    expect(process.stderr.write).toBe(savedStderrWrite)
    expect(process.stdin).toBe(savedStdin)
  } finally {
    vi.useRealTimers()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(directory, { recursive: true, force: true })
    process.exitCode = savedExitCode
    for (const key of Object.keys(process.env)) delete process.env[key]
    Object.assign(process.env, savedEnv)
  }
})

test('runInProcessCli rejects an over-budget invocation when a synchronous phase delays the timer callback', async () => {
  const savedEnv = { ...process.env }
  const savedArgv = [...process.argv]
  const savedExitCode = process.exitCode
  const savedStdoutWrite = process.stdout.write
  const savedStderrWrite = process.stderr.write
  const savedStdin = process.stdin
  try {
    await preloadInProcessCli()
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    vi.spyOn(performance, 'now').mockReturnValueOnce(1_000).mockReturnValue(6_000)
    await expect(runInProcessCli(['--help'], {
      timeout: 5_000,
      env: { PATH: process.env.PATH },
    })).rejects.toMatchObject({
      code: 'ETIMEDOUT',
      killed: true,
      signal: 'SIGTERM',
      message: 'CLI invocation timed out after 5000ms: artium-axi --help',
      stdout: expect.stringContaining('usage: artium-axi'),
    })
    expect(process.argv).toEqual(savedArgv)
    expect(process.exitCode).toBe(savedExitCode)
    expect(process.stdout.write).toBe(savedStdoutWrite)
    expect(process.stderr.write).toBe(savedStderrWrite)
    expect(process.stdin).toBe(savedStdin)
  } finally {
    vi.restoreAllMocks()
    vi.useRealTimers()
    process.exitCode = savedExitCode
    for (const key of Object.keys(process.env)) delete process.env[key]
    Object.assign(process.env, savedEnv)
  }
})

test.skipIf(process.platform === 'win32')('runInProcessCli cancels a stalled --body-file FIFO upload at its deadline and restores process state', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-in-process-body-file-'))
  const fifo = join(directory, 'body.json')
  execFileSync('mkfifo', [fifo])
  const savedEnv = { ...process.env }
  const savedArgv = [...process.argv]
  const savedExitCode = process.exitCode
  const savedStdoutWrite = process.stdout.write
  const savedStderrWrite = process.stderr.write
  const savedStdin = process.stdin
  let writer: FileHandle | undefined
  const writerOpen = open(fifo, 'w').then(handle => {
    writer = handle
    return handle
  })
  try {
    await preloadInProcessCli()
    const invocation = runInProcessCli(['ha-axi', 'api', 'POST', 'services/light/turn_on', '--body-file', fifo], {
      timeout: 250,
      env: { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory, ARTIUM_AXI_URL: 'http://127.0.0.1:1', ARTIUM_AXI_TEST_HTTP: '1' },
    })
    invocation.catch(() => {})
    await waitWithBound(writerOpen, 2_000, 'CLI to open --body-file FIFO')
    const outcome = await waitWithBound(
      invocation.then(
        () => { throw new Error('Expected stalled --body-file invocation to reject on deadline') },
        error => error as NodeJS.ErrnoException & { killed?: boolean, signal?: string },
      ),
      1_500,
      'stalled --body-file invocation to settle after deadline',
    )
    expect(outcome).toMatchObject({
      code: 'ETIMEDOUT',
      killed: true,
      signal: 'SIGTERM',
    })
    expect(outcome.message).toMatch(/timed out after 250ms: artium-axi ha-axi api POST services\/light\/turn_on --body-file/)
    expect(process.argv).toEqual(savedArgv)
    expect(process.exitCode).toBe(savedExitCode)
    expect(process.stdout.write).toBe(savedStdoutWrite)
    expect(process.stderr.write).toBe(savedStderrWrite)
    expect(process.stdin).toBe(savedStdin)
    const followUp = await runInProcessCli(['--help'], { env: { PATH: process.env.PATH } })
    expect(followUp.code).toBe(0)
  } finally {
    if (writer) {
      await writer.close()
    } else {
      let reader: number | undefined
      try {
        reader = openSync(fifo, constants.O_RDONLY | constants.O_NONBLOCK)
        const handle = await waitWithBound(writerOpen, 1_000, 'FIFO writer open to settle during cleanup').catch(() => undefined)
        await handle?.close()
      } catch {} finally {
        if (reader !== undefined) {
          try { closeSync(reader) } catch {}
        }
      }
    }
    rmSync(directory, { recursive: true, force: true })
    process.exitCode = savedExitCode
    for (const key of Object.keys(process.env)) delete process.env[key]
    Object.assign(process.env, savedEnv)
  }
})

test.skipIf(process.platform !== 'linux')('createWatchedInProcessCli registers its worker with the gate stray-process marker and awaits exit on close', async () => {
  const marker = `watched-marker-${randomUUID()}`
  const runner = createWatchedInProcessCli({ fixtureMarker: marker })
  try {
    await runner.warm()
    const visible = findMarkedProcesses(`${testWorkerMarkerPrefix}${marker}-`, { exact: false, platform: 'linux' })
    expect(visible).toHaveLength(1)
  } finally {
    await runner.close()
  }
  expect(runner.activeCount()).toBe(0)
  expect(findMarkedProcesses(`${testWorkerMarkerPrefix}${marker}-`, { exact: false, platform: 'linux' })).toEqual([])
})
