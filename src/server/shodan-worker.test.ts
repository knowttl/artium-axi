import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { cleanupOwnedProcesses, findOwnedProcesses, runPackagedShodanWorkerCase, signalOwnedProcess, withOwnedSignals } from '../../test/fake-service/shodan-worker.cases.js'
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
let ownerMarker: string
const teardownOverrides: { options?: Parameters<typeof cleanupOwnedProcesses>[1] } = {}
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

async function teardownShodanFixture(
  fixtureMarker: string,
  fixtureRoot: string,
  options: Parameters<typeof cleanupOwnedProcesses>[1] = {},
) {
  const deadlineMs = options.deadlineMs ?? 5_000
  const now = options.now ?? Date.now
  const deadline = now() + deadlineMs
  try {
    await withOwnedSignals(fixtureMarker, async () => {
      while (activeWorkers.length > 0) {
        const entry = activeWorkers.pop()!
        const remaining = deadline - now()
        const graceMs = Math.max(0, Math.min(remaining, 1_500, Math.floor(deadlineMs / 2)))
        const stopPromise = entry.stop().catch(() => {})
        const runningPromise = entry.running.catch(() => {})
        if (graceMs > 0) {
          await Promise.race([
            Promise.all([stopPromise, runningPromise]),
            new Promise<void>(resolve => setTimeout(resolve, graceMs).unref()),
          ])
        }
      }
      await cleanupOwnedProcesses(fixtureMarker, {
        ...options,
        deadlineMs: Math.max(0, deadline - now()),
      })
      rmSync(fixtureRoot, { recursive: true, force: true })
    }, options)
  } finally {
    teardownOverrides.options = undefined
    processBoundary.spawned = undefined
    processBoundary.workerScript = undefined
    Object.assign(toolPaths, { 'shodan-axi': previous })
    delete process.env.CANARY_AMBIENT
    delete process.env.NODE_EXTRA_CA_CERTS
    delete process.env.SSL_CERT_FILE
  }
}

beforeEach(() => {
  ownerMarker = `artium-shodan-owner-${randomUUID()}`
  root = mkdtempSync(join(tmpdir(), `${ownerMarker}-`))
  mkdirSync(join(root, 'bin'))
  copyFileSync(fileURLToPath(new URL('../../test/fake-service/shodan-stream-worker.mjs', import.meta.url)), join(root, 'bin/shodan-stream-worker.js'))
  Object.assign(toolPaths, { 'shodan-axi': join(root, 'bin/shodan-axi.js') })
  process.env.CANARY_AMBIENT = 'must-not-inherit'
  const fixtureMarker = ownerMarker
  const fixtureRoot = root
  onTestFinished(() => teardownShodanFixture(fixtureMarker, fixtureRoot, teardownOverrides.options))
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
  writeFileSync(childConfigPath, `export default { test: { include: [${JSON.stringify(childTestPath)}], pool: 'threads' } }\n`)
  writeFileSync(childTestPath, [
    "import { existsSync, readFileSync, writeFileSync } from 'node:fs'",
    "import { join } from 'node:path'",
    "import { onTestFinished, test, vi } from 'vitest'",
    `import { runPackagedShodanWorkerCase, signalOwnedProcess } from ${JSON.stringify(packagedCasesUrl)}`,
    'const boundary = vi.hoisted(() => ({ spawned: undefined as ((child: import("node:child_process").ChildProcess) => void) | undefined, previewed: undefined as ((child: import("node:child_process").ChildProcess) => void) | undefined }))',
    "vi.mock('node:child_process', async importOriginal => {",
    "  const original = await importOriginal<typeof import('node:child_process')>()",
    '  return { ...original, spawn: (command: string, args: string[], options: import("node:child_process").SpawnOptions) => {',
    `    const rewritten = args[0]?.endsWith('shodan-stream-worker.js') ? [${JSON.stringify(waitWorkerPath)}, ...args.slice(1)] : args`,
    '    const child = original.spawn(command, rewritten, options)',
    "    if (args[0]?.endsWith('shodan-stream-worker.js')) child.once('spawn', () => boundary.spawned?.(child))",
    "    if (args[0]?.endsWith('shodan-axi.js')) child.once('spawn', () => boundary.previewed?.(child))",
    '    return child',
    '  } }',
    '})',
    "test('timeout triggers packaged finish hook', async () => {",
    '  let spawnedChild: import("node:child_process").ChildProcess | undefined',
    '  let previewCmdline = ""',
    '  let workerCmdline = ""',
    '  let childExited = false',
    '  let workerStoppedBeforeFixtureTeardown = false',
    '  let profileRemovedBeforeFixtureTeardown = false',
    '  let fixtureTornDown = false',
    '  boundary.previewed = child => {',
    '    if (child.pid) {',
    '      try { previewCmdline = readFileSync(`/proc/${child.pid}/cmdline`, "utf8").split("\\0").filter(Boolean).join(" ") } catch {}',
    '    }',
    '  }',
    '  boundary.spawned = child => {',
    '    spawnedChild = child',
    '    if (child.pid) {',
    '      try { workerCmdline = readFileSync(`/proc/${child.pid}/cmdline`, "utf8").split("\\0").filter(Boolean).join(" ") } catch {}',
    '    }',
    "    child.once('exit', () => { childExited = true })",
    '  }',
    '  onTestFinished(ctx => {',
    '    try {',
    `      writeFileSync(${JSON.stringify(evidencePath)}, JSON.stringify({`,
    '        state: ctx.task.result?.state,',
    '        error: ctx.task.result?.errors?.[0]?.message ?? null,',
    '        workerSpawned: Boolean(spawnedChild?.pid),',
    '        previewCmdline,',
    '        workerCmdline,',
    '        childPid: spawnedChild?.pid ?? null,',
    '        childExited,',
    '        workerStoppedBeforeFixtureTeardown,',
    '        profileRemovedBeforeFixtureTeardown,',
    '        fixtureTornDown,',
    '      }))',
    '    } finally {',
    `      if (spawnedChild?.pid) signalOwnedProcess(spawnedChild.pid, ${JSON.stringify(ownerMarker)}, 'SIGKILL')`,
    '    }',
    '  })',
    '  await runPackagedShodanWorkerCase({',
    `    packageRoot: ${JSON.stringify(realShodanPackageRoot)},`,
    `    ownerMarker: ${JSON.stringify(ownerMarker)},`,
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
  const child = spawn(process.execPath, [vitestBin, 'run', '--config', childConfigPath, childTestPath], {
    cwd: repoRoot,
    detached: true,
    env: { ...process.env },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const exitCode = await new Promise<number | null>((resolve, reject) => {
    child.once('error', reject)
    child.once('close', code => resolve(code))
  })
  expect(exitCode).toBe(1)
  expect(readdirSync(root).some(name => name.endsWith('.pid'))).toBe(false)
  expect(existsSync(evidencePath)).toBe(true)
  const evidence = JSON.parse(readFileSync(evidencePath, 'utf8')) as {
    state: string
    error: string | null
    workerSpawned: boolean
    previewCmdline: string
    workerCmdline: string
    childPid: number | null
    childExited: boolean
    workerStoppedBeforeFixtureTeardown: boolean
    profileRemovedBeforeFixtureTeardown: boolean
    fixtureTornDown: boolean
  }
  expect(evidence.state).toBe('fail')
  expect(evidence.error).toContain('Test timed out')
  expect(evidence.workerSpawned).toBe(true)
  expect(evidence.previewCmdline).toContain(ownerMarker)
  expect(evidence.workerCmdline).toContain(ownerMarker)
  expect(evidence.childExited).toBe(true)
  expect(evidence.workerStoppedBeforeFixtureTeardown).toBe(true)
  expect(evidence.profileRemovedBeforeFixtureTeardown).toBe(true)
  expect(evidence.fixtureTornDown).toBe(true)
  expect(findOwnedProcesses(ownerMarker)).toEqual({ owned: [], transientEmpty: [] })
  expect(signalOwnedProcess(evidence.childPid!, ownerMarker, 'SIGKILL')).toBe(false)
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
      if (spawnedChild?.pid) signalOwnedProcess(spawnedChild.pid, ownerMarker, 'SIGKILL')
    }
  })

  const run = runPackagedShodanWorkerCase({
    packageRoot: realShodanPackageRoot,
    ownerMarker,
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

test('marker ownership stops a stalled nested Vitest runner and its detached worker without any PID file', async () => {
  const waitWorkerPath = join(root, 'wait-for-stop-worker.mjs')
  writeFileSync(waitWorkerPath, 'setInterval(() => {}, 60000)\n')
  const childTestPath = join(root, 'stall-case.test.ts')
  const childConfigPath = join(root, 'stall-case.config.mjs')
  writeFileSync(childConfigPath, `export default { test: { include: [${JSON.stringify(childTestPath)}], pool: 'threads' } }\n`)
  writeFileSync(childTestPath, [
    "import { spawn } from 'node:child_process'",
    "import { test } from 'vitest'",
    "test('stalls with detached worker', async () => {",
    `  const worker = spawn(process.execPath, [${JSON.stringify(waitWorkerPath)}], { detached: true, stdio: 'ignore' })`,
    '  await new Promise<void>((resolve, reject) => {',
    "    worker.once('spawn', () => resolve())",
    "    worker.once('error', reject)",
    '  })',
    '  worker.unref()',
    "  process.stdout.write('STALLED_WORKER_READY\\n')",
    '  await new Promise(() => {})',
    '}, 30000)',
  ].join('\n'))

  const vitestBin = join(repoRoot, 'node_modules/vitest/vitest.mjs')
  const child = spawn(process.execPath, [vitestBin, 'run', '--config', childConfigPath, childTestPath], {
    cwd: repoRoot,
    detached: true,
    env: { ...process.env },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const closed = new Promise<number | null>((resolve, reject) => {
    child.once('error', reject)
    child.once('close', code => resolve(code))
  })
  await new Promise<void>((resolve, reject) => {
    let stdout = ''
    child.stdout.on('data', chunk => {
      stdout += chunk.toString('utf8')
      if (stdout.includes('STALLED_WORKER_READY')) resolve()
    })
    child.once('error', reject)
    child.once('close', code => reject(new Error(`Nested runner exited early (${code})`)))
  })

  expect(readdirSync(root).some(name => name.endsWith('.pid'))).toBe(false)
  const discovered = findOwnedProcesses(ownerMarker)
  expect(discovered.owned.some(entry => entry.cmdline.includes('stall-case.test.ts'))).toBe(true)
  expect(discovered.owned.some(entry => entry.cmdline.includes('wait-for-stop-worker.mjs'))).toBe(true)

  await cleanupOwnedProcesses(ownerMarker)
  await closed
  expect(findOwnedProcesses(ownerMarker)).toEqual({ owned: [], transientEmpty: [] })
}, 30_000)

if (process.env.ARTIUM_TEST_SURVIVOR_PROBE === '1') {
  test('finish hook survivor probe', () => {
    const procRoot = process.env.ARTIUM_TEST_SURVIVOR_PROC_ROOT!
    const reportPath = process.env.ARTIUM_TEST_SURVIVOR_REPORT!
    const pidDir = join(procRoot, '3001')
    mkdirSync(pidDir, { recursive: true })
    writeFileSync(join(pidDir, 'stat'), '3001 (node) S 1 3001 3001 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0')
    writeFileSync(join(pidDir, 'cmdline'), `node\0${join(root, 'wait-for-stop-worker.mjs')}\0`)
    writeFileSync(reportPath, JSON.stringify({ root, ownerMarker }))
    activeWorkers.push({
      stop: () => new Promise<void>(() => {}),
      running: new Promise<void>(() => {}),
    })
    teardownOverrides.options = { procRoot, kill: () => {}, deadlineMs: 50 }
  })
}

test('teardown fails with surviving PIDs and cmdlines before removing the fixture directory', async () => {
  const procRoot = join(root, 'proc-surviving')
  const reportPath = join(root, 'survivor-report.json')
  const probeConfigPath = join(root, 'survivor-probe.config.mjs')
  const selfTestPath = fileURLToPath(import.meta.url)
  writeFileSync(probeConfigPath, `export default { test: { include: [${JSON.stringify(selfTestPath)}], pool: 'threads' } }\n`)
  const vitestBin = join(repoRoot, 'node_modules/vitest/vitest.mjs')
  const child = spawn(process.execPath, [vitestBin, 'run', '--config', probeConfigPath, selfTestPath, '-t', 'finish hook survivor probe'], {
    cwd: repoRoot,
    detached: true,
    env: {
      ...process.env,
      ARTIUM_TEST_SURVIVOR_PROBE: '1',
      ARTIUM_TEST_SURVIVOR_PROC_ROOT: procRoot,
      ARTIUM_TEST_SURVIVOR_REPORT: reportPath,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let output = ''
  child.stdout.on('data', chunk => { output += chunk.toString('utf8') })
  child.stderr.on('data', chunk => { output += chunk.toString('utf8') })
  const exitCode = await new Promise<number | null>((resolve, reject) => {
    child.once('error', reject)
    child.once('close', code => resolve(code))
  })
  expect(exitCode).toBe(1)
  expect(existsSync(reportPath)).toBe(true)
  const report = JSON.parse(readFileSync(reportPath, 'utf8')) as { root: string; ownerMarker: string }
  try {
    expect(output).toMatch(new RegExp(`3001.*${report.ownerMarker}.*wait-for-stop-worker\\.mjs`))
    expect(existsSync(report.root)).toBe(true)
  } finally {
    rmSync(report.root, { recursive: true, force: true })
  }
}, 30_000)
