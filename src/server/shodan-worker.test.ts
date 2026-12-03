import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { withManagedShodanWorker } from '../../test/fake-service/shodan-worker-teardown.js'
import { shodanProfile } from './adapters/shodan.js'
import { toolPaths } from './config.js'
import { ShodanWorker } from './shodan-worker.js'

const processBoundary = vi.hoisted(() => ({ spawned: undefined as (() => void) | undefined }))
vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return { ...original, spawn: (command: string, args: string[], options: import('node:child_process').SpawnOptions) => {
    const child = original.spawn(command, args, options)
    child.once('spawn', () => processBoundary.spawned?.())
    return child
  } }
})

let root: string
const activeWorkers: Array<{ worker: ShodanWorker; running: Promise<unknown> }> = []
const previous = toolPaths['shodan-axi']
const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 5000 },
  limits: {}, acceptUnknownCost: true as const }

function startWorker(worker: ShodanWorker) {
  const running = worker.start()
  activeWorkers.push({ worker, running })
  return running
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'shodan-worker-'))
  mkdirSync(join(root, 'bin'))
  copyFileSync(fileURLToPath(new URL('../../test/fake-service/shodan-stream-worker.mjs', import.meta.url)), join(root, 'bin/shodan-stream-worker.js'))
  Object.assign(toolPaths, { 'shodan-axi': join(root, 'bin/shodan-axi.js') })
  process.env.CANARY_AMBIENT = 'must-not-inherit'
})
afterEach(async () => {
  while (activeWorkers.length > 0) {
    const entry = activeWorkers.pop()!
    await entry.worker.stop().catch(() => {})
    await entry.running.catch(() => {})
  }
  processBoundary.spawned = undefined
  Object.assign(toolPaths, { 'shodan-axi': previous })
  delete process.env.CANARY_AMBIENT
  delete process.env.NODE_EXTRA_CA_CERTS
  delete process.env.SSL_CERT_FILE
  rmSync(root, { recursive: true, force: true })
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
  const running = startWorker(worker)
  await started
  await worker.stop()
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
  const running = startWorker(worker)
  try {
    await started
    for (let index = 0; index < 300; index++) await worker.extend(Date.now() + 10000 + index)
    await worker.stop()
    await running
    expect(events).toEqual([{ profile: 'artium', isolated: true, value: 'synthetic' }])
  } finally { await worker.stop() }
})

test.each(['idle-timeout', 'max-seconds'])('worker retains a %s summary before readiness', async reason => {
  const summaries: unknown[] = []
  const worker = new ShodanWorker({ directory: join(root, 'private'), input, confirmation: reason, profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => { throw new Error('Unexpected readiness') },
    onClosed: summary => summaries.push(summary) })
  await startWorker(worker)
  expect(summaries).toEqual([{ stopReason: reason, count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0 }])
})

test('worker accepts loss records within the upstream byte bound', async () => {
  const losses: number[] = []
  const worker = new ShodanWorker({ directory: join(root, 'private'), input: { ...input, bounds: { ...input.bounds, limit: 1, maxBytes: 65536 } },
    confirmation: 'many-losses', profile: profile(), signal: new AbortController().signal, authorize: () => {},
    onEvent: () => {}, onLoss: count => losses.push(count), onReady: () => {} })
  await startWorker(worker)
  expect(losses).toEqual(Array(1100).fill(1))
})

test('stop before readiness preserves the cancellation summary without starting production', async () => {
  const directory = join(root, 'private'), events: unknown[] = [], summaries: unknown[] = []
  const spawned = new Promise<void>(resolve => { processBoundary.spawned = resolve })
  const worker = new ShodanWorker({ directory, input, confirmation: 'wait-for-stop', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: () => { throw new Error('Unexpected readiness') },
    onClosed: summary => summaries.push(summary) })
  const running = startWorker(worker)
  await spawned
  await worker.stop()
  await running
  expect(summaries).toEqual([{ stopReason: 'cancelled', count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0 }])
  expect(events).toEqual([])
  expect(existsSync(directory)).toBe(false)
})

test('stop before spawn cancels startup and cleans the private profile', async () => {
  const directory = join(root, 'private')
  const worker = new ShodanWorker({ directory, input, confirmation: 'synthetic', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => {} })
  const running = expect(startWorker(worker)).rejects.toMatchObject({ code: 'CANCELLED' })
  await expect(worker.stop()).rejects.toMatchObject({ code: 'CANCELLED' })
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
  const running = startWorker(worker)
  await started
  await worker.stop()
  await running
  expect(events).toEqual([{ profile: 'artium', isolated: true, value: 'synthetic' }])
  expect(existsSync(directory)).toBe(false)
})

test('worker output containing a managed secret is withheld and cleaned', async () => {
  const directory = join(root, 'private')
  const events: unknown[] = []
  const worker = new ShodanWorker({ directory, input, confirmation: 'leak', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: () => {} })
  await expect(startWorker(worker)).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  expect(events).toEqual([])
  expect(existsSync(directory)).toBe(false)
})

test('worker failure removes its private profile before returning', async () => {
  const directory = join(root, 'private')
  const worker = new ShodanWorker({ directory, input, confirmation: 'crash', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => {} })
  await expect(startWorker(worker)).rejects.toThrow()
  expect(existsSync(directory)).toBe(false)
})

test('timeout teardown awaits worker shutdown before tearing down the fixture and awaits fixture teardown in finish hook', async () => {
  const directory = join(root, 'private')
  const spawned = new Promise<void>(resolve => { processBoundary.spawned = resolve })
  let finishHook!: () => Promise<void>
  let workerStopped = false
  let workerStoppedBeforeFixtureTeardown = false
  let profileRemovedBeforeFixtureTeardown = false
  let fixtureTornDown = false
  let releaseFixtureTeardown!: () => void
  const fixtureTeardownGate = new Promise<void>(resolve => { releaseFixtureTeardown = resolve })
  let notifyFixtureTeardown!: () => void
  const fixtureTeardownBegan = new Promise<void>(resolve => { notifyFixtureTeardown = resolve })

  const run = withManagedShodanWorker(
    async callback => {
      try {
        await callback(undefined)
      } finally {
        workerStoppedBeforeFixtureTeardown = workerStopped
        profileRemovedBeforeFixtureTeardown = !existsSync(directory)
        notifyFixtureTeardown()
        await fixtureTeardownGate
        fixtureTornDown = true
      }
    },
    hook => { finishHook = hook },
    async (_context, controls) => {
      const worker = new ShodanWorker({
        directory,
        input,
        confirmation: 'wait-for-stop',
        profile: profile(),
        signal: new AbortController().signal,
        authorize: () => {},
        onEvent: () => {},
        onLoss: () => {},
        onReady: () => {},
      })
      const running = startWorker(worker).finally(() => { workerStopped = true })
      controls.start(worker, running)
      await spawned
      await Promise.race([
        new Promise<void>(() => {}),
        controls.aborted,
      ])
    },
  )

  const runSettled = run.catch(() => {})
  await spawned
  let finishResolved = false
  const finishDone = finishHook().then(() => { finishResolved = true })
  try {
    await fixtureTeardownBegan
    expect(workerStoppedBeforeFixtureTeardown).toBe(true)
    expect(profileRemovedBeforeFixtureTeardown).toBe(true)
    expect(finishResolved).toBe(false)
  } finally {
    releaseFixtureTeardown()
    await finishDone
    await runSettled
  }
  expect(fixtureTornDown).toBe(true)
})

test('concurrent finish hook shares the in-flight event-path shutdown without starting a second stop', async () => {
  let finishHook!: () => Promise<void>
  let stopStarted = false
  let releaseStop!: () => void
  const stopGate = new Promise<void>(resolve => { releaseStop = resolve })
  let notifyStopStarted!: () => void
  const stopBegan = new Promise<void>(resolve => { notifyStopStarted = resolve })
  const stopFailure = new Error('synthetic stop failure')
  let duplicateStop = false
  const worker = {
    stop: async () => {
      if (stopStarted) {
        duplicateStop = true
        throw new Error('duplicate stop')
      }
      stopStarted = true
      notifyStopStarted()
      await stopGate
      throw stopFailure
    },
  }

  const run = withManagedShodanWorker(
    async callback => { await callback(undefined) },
    hook => { finishHook = hook },
    async (_context, controls) => {
      controls.start(worker, Promise.resolve())
      await controls.shutdown()
    },
  )

  await stopBegan
  const finishDone = finishHook()
  releaseStop()
  await expect(run).rejects.toBe(stopFailure)
  await finishDone
  expect(duplicateStop).toBe(false)
})
