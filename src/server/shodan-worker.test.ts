import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { runPackagedShodanWorkerCase } from '../../test/fake-service/shodan-worker.cases.js'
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
})
afterEach(async () => {
  while (activeWorkers.length > 0) {
    const entry = activeWorkers.pop()!
    await entry.stop().catch(() => {})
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
  const spawned = new Promise<void>(resolve => { processBoundary.spawned = resolve })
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
  const spawned = new Promise<void>(resolve => { processBoundary.spawned = resolve })
  let finishHook: (() => Promise<void>) | undefined
  let workerStopped = false
  let workerStoppedBeforeFixtureTeardown = false
  let profileRemovedBeforeFixtureTeardown = false
  let fixtureTornDown = false
  let releaseFixtureTeardown!: () => void
  const fixtureTeardownGate = new Promise<void>(resolve => { releaseFixtureTeardown = resolve })
  let notifyFixtureTeardown!: () => void
  const fixtureTeardownBegan = new Promise<void>(resolve => { notifyFixtureTeardown = resolve })

  const run = runPackagedShodanWorkerCase({
    packageRoot: root,
    registerFinish: hook => { finishHook = hook },
    inspectStream: async () => [],
    preview: async () => 'wait-for-stop',
    withService: async callback => {
      try {
        await callback({ directory: serviceDir, port: 443, send: async () => JSON.stringify({ requests: [] }) })
      } finally {
        workerStoppedBeforeFixtureTeardown = workerStopped
        profileRemovedBeforeFixtureTeardown = !existsSync(join(serviceDir, 'worker'))
        notifyFixtureTeardown()
        await fixtureTeardownGate
        fixtureTornDown = true
      }
    },
    createWorker: options => {
      const worker = new ShodanWorker(options)
      const managed = {
        start: () => {
          const { running, stop } = startWorker(worker)
          managed.stop = stop
          return running.finally(() => { workerStopped = true })
        },
        stop: () => worker.stop(),
      }
      return managed
    },
  })

  const runSettled = run.catch(() => {})
  await spawned
  expect(finishHook).toBeTypeOf('function')
  let finishResolved = false
  const finishDone = finishHook!().then(() => { finishResolved = true })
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

test('packaged worker case shares in-flight event-path shutdown with concurrent finish hook without starting a second stop', async () => {
  const serviceDir = join(root, 'service')
  mkdirSync(serviceDir)
  writeFileSync(join(serviceDir, 'ca.crt'), 'synthetic-ca')
  let finishHook: (() => Promise<void>) | undefined
  let stopStarted = false
  let duplicateStop = false
  let releaseStop!: () => void
  const stopGate = new Promise<void>(resolve => { releaseStop = resolve })
  let notifyStopStarted!: () => void
  const stopBegan = new Promise<void>(resolve => { notifyStopStarted = resolve })
  const stopFailure = new Error('synthetic stop failure')

  const run = runPackagedShodanWorkerCase({
    packageRoot: root,
    registerFinish: hook => { finishHook = hook },
    inspectStream: async () => [],
    preview: async () => 'synthetic',
    withService: async callback => {
      await callback({ directory: serviceDir, port: 443, send: async () => JSON.stringify({ requests: [] }) })
    },
    createWorker: options => ({
      start: async () => {
        options.onEvent({ ip_str: '192.0.2.1', port: 443 })
        await stopGate
      },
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
    }),
  })

  await stopBegan
  expect(finishHook).toBeTypeOf('function')
  const finishDone = finishHook!()
  releaseStop()
  await expect(run).rejects.toBe(stopFailure)
  await finishDone
  expect(duplicateStop).toBe(false)
})
