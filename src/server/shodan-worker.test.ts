import { spawn } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { runPackagedShodanWorkerCase } from '../../test/fake-service/shodan-worker.cases.js'
import { shodanProfile } from './adapters/shodan.js'
import { toolPaths } from './config.js'
import { ShodanWorker } from './shodan-worker.js'

const processBoundary = vi.hoisted(() => ({
  spawned: undefined as ((child: import('node:child_process').ChildProcess) => void) | undefined,
  workerScript: undefined as string | undefined,
}))
vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) => {
    const rewrittenArgs = processBoundary.workerScript && args[0]?.endsWith('shodan-stream-worker.js')
      ? [processBoundary.workerScript, ...args.slice(1)]
      : args
    const child = original.spawn(command, rewrittenArgs, options)
    child.once('spawn', () => processBoundary.spawned?.(child))
    return child
  } }
})

const repoRoot = fileURLToPath(new URL('../..', import.meta.url))
const realShodanPackageRoot = fileURLToPath(new URL('../../tools/node_modules/@knowttl/shodan-axi', import.meta.url))
const packagedCasesUrl = new URL('../../test/fake-service/shodan-worker.cases.ts', import.meta.url).href
let root: string
const activeWorkers: Array<{ stop: () => Promise<void>; running: Promise<unknown> }> = []
const previous = toolPaths['shodan-axi']
const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 5000 },
  limits: {}, acceptUnknownCost: true as const }

function startWorker(worker: ShodanWorker) {
  const running = worker.start()
  let stopping: Promise<void> | undefined
  const stop = () => {
    if (!stopping) {
      stopping = worker.stop()
      stopping.catch(() => {})
    }
    return stopping
  }
  activeWorkers.push({ stop, running })
  return { running, stop }
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'shodan-worker-'))
  mkdirSync(join(root, 'bin'))
  copyFileSync(fileURLToPath(new URL('../../test/fake-service/shodan-stream-worker.mjs', import.meta.url)), join(root, 'bin/shodan-stream-worker.js'))
  Object.assign(toolPaths, { 'shodan-axi': join(root, 'bin/shodan-axi.js') })
  process.env.CANARY_AMBIENT = 'must-not-inherit'
  onTestFinished(async () => {
    while (activeWorkers.length > 0) {
      const entry = activeWorkers.pop()!
      await entry.stop().catch(() => {})
      await entry.running.catch(() => {})
    }
    processBoundary.spawned = undefined
    processBoundary.workerScript = undefined
    Object.assign(toolPaths, { 'shodan-axi': previous })
    delete process.env.CANARY_AMBIENT
    delete process.env.NODE_EXTRA_CA_CERTS
    delete process.env.SSL_CERT_FILE
    rmSync(root, { recursive: true, force: true })
  })
})

test.each([
  { configuredCaPem: undefined, expected: 'no-configured-ca' },
  { configuredCaPem: 'synthetic-configured-ca', expected: 'synthetic-configured-ca' },
])('worker uses only its configured CA bundle', async ({ configuredCaPem, expected }) => {
  process.env.NODE_EXTRA_CA_CERTS = join(root, 'ambient-ca')
  process.env.SSL_CERT_FILE = join(root, 'ambient-ca')
  const directory = join(root, 'private'), events: unknown[] = []
  let ready!: () => void
  const started = new Promise<void>(resolve => { ready = resolve })
  const worker = new ShodanWorker({ directory, input, confirmation: 'trust', configuredCaPem, profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: ready })
  const { running, stop } = startWorker(worker)
  await started
  await stop()
  await running
  expect(events).toEqual([{ profile: 'artium', isolated: true, value: expected }])
  expect(existsSync(directory)).toBe(false)
})

const profile = () => shodanProfile.prepare('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, undefined, false)

test('extension acknowledgements do not exhaust the upstream byte budget', async () => {
  let ready!: () => void
  const started = new Promise<void>(resolve => { ready = resolve })
  const events: unknown[] = []
  const worker = new ShodanWorker({ directory: join(root, 'private'), input: { ...input, bounds: { ...input.bounds, maxBytes: 512 } },
    confirmation: 'synthetic', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: ready })
  const { running, stop } = startWorker(worker)
  try {
    await started
    for (let index = 0; index < 300; index++) await worker.extend(Date.now() + 10000 + index)
    await stop()
    await running
    expect(events).toEqual([{ profile: 'artium', isolated: true, value: 'synthetic' }])
  } finally { await stop() }
})

test.each(['idle-timeout', 'max-seconds'])('worker retains a %s summary before readiness', async reason => {
  const summaries: unknown[] = []
  const worker = new ShodanWorker({ directory: join(root, 'private'), input, confirmation: reason, profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => { throw new Error('Unexpected readiness') },
    onClosed: summary => summaries.push(summary) })
  await startWorker(worker).running
  expect(summaries).toEqual([{ stopReason: reason, count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0 }])
})

test('worker accepts loss records within the upstream byte bound', async () => {
  const losses: number[] = []
  const worker = new ShodanWorker({ directory: join(root, 'private'), input: { ...input, bounds: { ...input.bounds, limit: 1, maxBytes: 65536 } },
    confirmation: 'many-losses', profile: profile(), signal: new AbortController().signal, authorize: () => {},
    onEvent: () => {}, onLoss: count => losses.push(count), onReady: () => {} })
  await startWorker(worker).running
  expect(losses).toEqual(Array(1100).fill(1))
})

test('stop before readiness preserves the cancellation summary without starting production', async () => {
  const directory = join(root, 'private'), events: unknown[] = [], summaries: unknown[] = []
  const spawned = new Promise<void>(resolve => { processBoundary.spawned = () => resolve() })
  const worker = new ShodanWorker({ directory, input, confirmation: 'wait-for-stop', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: () => { throw new Error('Unexpected readiness') },
    onClosed: summary => summaries.push(summary) })
  const { running, stop } = startWorker(worker)
  await spawned
  await stop()
  await running
  expect(summaries).toEqual([{ stopReason: 'cancelled', count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0 }])
  expect(events).toEqual([])
  expect(existsSync(directory)).toBe(false)
})

test('stop before spawn cancels startup and cleans the private profile', async () => {
  const directory = join(root, 'private')
  const worker = new ShodanWorker({ directory, input, confirmation: 'synthetic', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => {} })
  const { running: started, stop } = startWorker(worker)
  const running = expect(started).rejects.toMatchObject({ code: 'CANCELLED' })
  await expect(stop()).rejects.toMatchObject({ code: 'CANCELLED' })
  await running
  expect(existsSync(directory)).toBe(false)
})

test('worker uses the isolated profile and removes it before stop completes', async () => {
  const directory = join(root, 'private')
  let ready!: () => void
  const started = new Promise<void>(resolve => { ready = resolve })
  const events: unknown[] = []
  const worker = new ShodanWorker({ directory, input, confirmation: 'synthetic', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: ready })
  const { running, stop } = startWorker(worker)
  await started
  await stop()
  await running
  expect(events).toEqual([{ profile: 'artium', isolated: true, value: 'synthetic' }])
  expect(existsSync(directory)).toBe(false)
})

test('worker output containing a managed secret is withheld and cleaned', async () => {
  const directory = join(root, 'private')
  const events: unknown[] = []
  const worker = new ShodanWorker({ directory, input, confirmation: 'leak', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: () => {} })
  await expect(startWorker(worker).running).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  expect(events).toEqual([])
  expect(existsSync(directory)).toBe(false)
})

test('worker failure removes its private profile before returning', async () => {
  const directory = join(root, 'private')
  const worker = new ShodanWorker({ directory, input, confirmation: 'crash', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => {} })
  await expect(startWorker(worker).running).rejects.toThrow()
  expect(existsSync(directory)).toBe(false)
})

test('packaged worker case timeout teardown awaits worker shutdown before tearing down the fixture and awaits fixture teardown in finish hook', async () => {
  const serviceDir = join(root, 'service')
  mkdirSync(serviceDir)
  writeFileSync(join(serviceDir, 'ca.crt'), 'synthetic-ca')
  const evidencePath = join(root, 'timeout-evidence.json')
  const workerPidPath = join(root, 'timeout-worker.pid')
  const waitWorkerPath = join(root, 'wait-for-stop-worker.mjs')
  writeFileSync(waitWorkerPath, [
    "import { Socket } from 'node:net'",
    'const channel = new Socket({ fd: 3, readable: true, writable: true })',
    "let pending = ''",
    'let bounds',
    "const send = value => channel.write(JSON.stringify({ version: 1, ...value }) + '\\n')",
    "channel.on('data', chunk => {",
    "  pending += chunk.toString('utf8')",
    '  for (;;) {',
    "    const end = pending.indexOf('\\n')",
    '    if (end < 0) break',
    '    const message = JSON.parse(pending.slice(0, end)); pending = pending.slice(end + 1)',
    "    if (message.type === 'start') bounds = message.bounds",
    "    else if (message.type === 'stop') {",
    "      send({ type: 'closed', requestId: message.requestId, stopReason: 'cancelled', count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0, bounds })",
    '      channel.end()',
    '    }',
    '  }',
    '})',
  ].join('\n'))
  const childTestPath = join(root, 'timeout-case.test.ts')
  const childConfigPath = join(root, 'timeout-case.config.mjs')
  writeFileSync(childConfigPath, `export default { test: { include: [${JSON.stringify(childTestPath)}] } }\n`)
  writeFileSync(childTestPath, [
    "import { existsSync, writeFileSync } from 'node:fs'",
    "import { join } from 'node:path'",
    "import { onTestFinished, test, vi } from 'vitest'",
    `import { runPackagedShodanWorkerCase } from ${JSON.stringify(packagedCasesUrl)}`,
    'const boundary = vi.hoisted(() => ({ spawned: undefined as ((child: import("node:child_process").ChildProcess) => void) | undefined }))',
    "vi.mock('node:child_process', async importOriginal => {",
    "  const original = await importOriginal<typeof import('node:child_process')>()",
    '  return { ...original, spawn: (command: string, args: string[], options: import("node:child_process").SpawnOptions) => {',
    `    const rewritten = args[0]?.endsWith('shodan-stream-worker.js') ? [${JSON.stringify(waitWorkerPath)}, ...args.slice(1)] : args`,
    '    const child = original.spawn(command, rewritten, options)',
    "    if (args[0]?.endsWith('shodan-stream-worker.js')) child.once('spawn', () => boundary.spawned?.(child))",
    '    return child',
    '  } }',
    '})',
    "test('timeout triggers packaged finish hook', async () => {",
    '  let spawnedChild: import("node:child_process").ChildProcess | undefined',
    '  let childExited = false',
    '  let workerStoppedBeforeFixtureTeardown = false',
    '  let profileRemovedBeforeFixtureTeardown = false',
    '  let fixtureTornDown = false',
    '  boundary.spawned = child => {',
    '    spawnedChild = child',
    `    if (child.pid) writeFileSync(${JSON.stringify(workerPidPath)}, String(child.pid))`,
    "    child.once('exit', () => { childExited = true })",
    '  }',
    '  onTestFinished(ctx => {',
    '    try {',
    `      writeFileSync(${JSON.stringify(evidencePath)}, JSON.stringify({`,
    '        state: ctx.task.result?.state,',
    '        error: ctx.task.result?.errors?.[0]?.message ?? null,',
    '        workerSpawned: Boolean(spawnedChild?.pid),',
    '        childPid: spawnedChild?.pid ?? null,',
    '        childExited,',
    '        workerStoppedBeforeFixtureTeardown,',
    '        profileRemovedBeforeFixtureTeardown,',
    '        fixtureTornDown,',
    '      }))',
    '    } finally {',
    "      if (spawnedChild?.pid) { try { process.kill(-spawnedChild.pid, 'SIGKILL') } catch {} }",
    '    }',
    '  })',
    '  await runPackagedShodanWorkerCase({',
    `    packageRoot: ${JSON.stringify(realShodanPackageRoot)},`,
    '    withService: async callback => {',
    '      try {',
    `        await callback({ directory: ${JSON.stringify(serviceDir)}, port: 443, send: async () => JSON.stringify({ requests: [] }) })`,
    '      } finally {',
    '        workerStoppedBeforeFixtureTeardown = childExited',
    `        profileRemovedBeforeFixtureTeardown = !existsSync(join(${JSON.stringify(serviceDir)}, 'worker'))`,
    '        await new Promise<void>(resolve => setImmediate(resolve))',
    '        fixtureTornDown = true',
    '      }',
    '    },',
    '  })',
    '}, 4000)',
  ].join('\n'))

  const vitestBin = join(repoRoot, 'node_modules/vitest/vitest.mjs')
  let nestedChild: import('node:child_process').ChildProcess | undefined
  let nestedClosed: Promise<number | null> | undefined
  let nestedExited = false
  onTestFinished(async () => {
    const killPid = (pid: number) => {
      try {
        process.kill(-pid, 'SIGKILL')
      } catch (groupError) {
        if ((groupError as NodeJS.ErrnoException).code !== 'ESRCH') throw groupError
        try {
          process.kill(pid, 'SIGKILL')
        } catch (pidError) {
          if ((pidError as NodeJS.ErrnoException).code !== 'ESRCH') throw pidError
        }
      }
    }
    if (nestedChild?.pid && !nestedExited) {
      killPid(nestedChild.pid)
      await Promise.race([
        nestedClosed?.catch(() => {}),
        new Promise<void>(resolve => setTimeout(resolve, 2_000)),
      ])
    }
    if (existsSync(workerPidPath)) {
      const workerPid = Number(readFileSync(workerPidPath, 'utf8').trim())
      if (Number.isInteger(workerPid) && workerPid > 0) {
        killPid(workerPid)
        const deadline = Date.now() + 2_000
        while (Date.now() < deadline) {
          try {
            process.kill(workerPid, 0)
            await new Promise<void>(resolve => setImmediate(resolve))
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code === 'ESRCH') break
            throw error
          }
        }
      }
    }
  })
  const child = spawn(process.execPath, [vitestBin, 'run', '--config', childConfigPath, childTestPath], {
    cwd: repoRoot,
    detached: true,
    env: { ...process.env },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  nestedChild = child
  nestedClosed = new Promise<number | null>((resolve, reject) => {
    child.once('error', error => { nestedExited = true; reject(error) })
    child.once('close', code => { nestedExited = true; resolve(code) })
  })
  const exitCode = await nestedClosed
  expect(exitCode).toBe(1)
  expect(existsSync(evidencePath)).toBe(true)
  const evidence = JSON.parse(readFileSync(evidencePath, 'utf8')) as {
    state: string
    error: string | null
    workerSpawned: boolean
    childPid: number | null
    childExited: boolean
    workerStoppedBeforeFixtureTeardown: boolean
    profileRemovedBeforeFixtureTeardown: boolean
    fixtureTornDown: boolean
  }
  expect(evidence.state).toBe('fail')
  expect(evidence.error).toContain('Test timed out')
  expect(evidence.workerSpawned).toBe(true)
  expect(evidence.childExited).toBe(true)
  expect(evidence.workerStoppedBeforeFixtureTeardown).toBe(true)
  expect(evidence.profileRemovedBeforeFixtureTeardown).toBe(true)
  expect(evidence.fixtureTornDown).toBe(true)
  expect(() => process.kill(evidence.childPid!, 0)).toThrow()
}, 30_000)

test('packaged worker case shares in-flight event-path shutdown with concurrent finish hook without starting a second stop', async () => {
  const serviceDir = join(root, 'service')
  mkdirSync(serviceDir)
  writeFileSync(join(serviceDir, 'ca.crt'), 'synthetic-ca')
  let spawnedChild: import('node:child_process').ChildProcess | undefined
  let childExited = false
  let fixtureTornDown = false
  let stopMessages = 0
  let runError: unknown
  let notifyStopStarted!: () => void
  const stopBegan = new Promise<void>(resolve => { notifyStopStarted = resolve })

  processBoundary.workerScript = join(root, 'bin/shodan-stream-worker.js')
  processBoundary.spawned = child => {
    if (!child.spawnargs.includes(processBoundary.workerScript!)) return
    spawnedChild = child
    child.once('exit', () => { childExited = true })
    const pipe = child.stdio[3] as import('node:stream').Duplex
    const originalWrite = pipe.write.bind(pipe)
    pipe.write = ((chunk: unknown, ...rest: unknown[]) => {
      const text = typeof chunk === 'string' ? chunk : Buffer.isBuffer(chunk) ? chunk.toString('utf8') : ''
      if (text.includes('"type":"stop"')) {
        stopMessages += 1
        if (stopMessages === 1) {
          notifyStopStarted()
          return true
        }
      }
      return (originalWrite as (...args: unknown[]) => boolean)(chunk, ...rest)
    }) as typeof pipe.write
  }

  let runSettled!: Promise<void>
  onTestFinished(async () => {
    try {
      await runSettled
      expect(stopMessages).toBe(1)
      expect(runError).toMatchObject({ code: 'CANCELLED' })
      expect(childExited).toBe(true)
      expect(fixtureTornDown).toBe(true)
    } finally {
      if (spawnedChild?.pid) {
        try { process.kill(-spawnedChild.pid, 'SIGKILL') } catch {}
      }
    }
  })

  const run = runPackagedShodanWorkerCase({
    packageRoot: realShodanPackageRoot,
    withService: async callback => {
      try {
        await callback({ directory: serviceDir, port: 443, send: async () => JSON.stringify({ requests: [] }) })
      } finally {
        fixtureTornDown = true
      }
    },
  })

  runSettled = run.catch(error => { runError = error })
  await stopBegan
})
