import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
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
const previous = toolPaths['shodan-axi']
const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 5000 },
  limits: {}, acceptUnknownCost: true as const }

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'shodan-worker-'))
  mkdirSync(join(root, 'bin'))
  copyFileSync(fileURLToPath(new URL('../../test/fake-service/shodan-stream-worker.mjs', import.meta.url)), join(root, 'bin/shodan-stream-worker.js'))
  Object.assign(toolPaths, { 'shodan-axi': join(root, 'bin/shodan-axi.js') })
  process.env.CANARY_AMBIENT = 'must-not-inherit'
})
afterEach(() => {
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
  const running = worker.start()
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
  const running = worker.start()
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
  await worker.start()
  expect(summaries).toEqual([{ stopReason: reason, count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0 }])
})

test('worker accepts loss records within the upstream byte bound', async () => {
  const losses: number[] = []
  const worker = new ShodanWorker({ directory: join(root, 'private'), input: { ...input, bounds: { ...input.bounds, limit: 1, maxBytes: 65536 } },
    confirmation: 'many-losses', profile: profile(), signal: new AbortController().signal, authorize: () => {},
    onEvent: () => {}, onLoss: count => losses.push(count), onReady: () => {} })
  await worker.start()
  expect(losses).toEqual(Array(1100).fill(1))
})

test('stop before readiness preserves the cancellation summary without starting production', async () => {
  const directory = join(root, 'private'), events: unknown[] = [], summaries: unknown[] = []
  const spawned = new Promise<void>(resolve => { processBoundary.spawned = resolve })
  const worker = new ShodanWorker({ directory, input, confirmation: 'wait-for-stop', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: event => events.push(event), onLoss: () => {}, onReady: () => { throw new Error('Unexpected readiness') },
    onClosed: summary => summaries.push(summary) })
  const running = worker.start()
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
  const running = expect(worker.start()).rejects.toMatchObject({ code: 'CANCELLED' })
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
  const running = worker.start()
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
  await expect(worker.start()).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  expect(events).toEqual([])
  expect(existsSync(directory)).toBe(false)
})

test('worker failure removes its private profile before returning', async () => {
  const directory = join(root, 'private')
  const worker = new ShodanWorker({ directory, input, confirmation: 'crash', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => {} })
  await expect(worker.start()).rejects.toThrow()
  expect(existsSync(directory)).toBe(false)
})

test('managed shodan worker keeps fake service up during real onTestFinished teardown', () => {
  const evidenceFile = join(root, 'teardown-evidence.json')
  const specFile = join(root, 'teardown.test.ts')
  const helperUrl = pathToFileURL(resolve('test/fake-service/shodan-worker-stop.ts')).href
  const workerUrl = pathToFileURL(resolve('src/server/shodan-worker.ts')).href
  const profileUrl = pathToFileURL(resolve('src/server/adapters/shodan.ts')).href
  const configUrl = pathToFileURL(resolve('src/server/config.ts')).href
  writeFileSync(specFile, `import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { onTestFinished, test } from 'vitest'
import { startWorkerAndWait, withManagedShodanWorker } from ${JSON.stringify(helperUrl)}
import { ShodanWorker } from ${JSON.stringify(workerUrl)}
import { shodanProfile } from ${JSON.stringify(profileUrl)}
import { toolPaths } from ${JSON.stringify(configUrl)}
test('finish hooks run while stop is pending', async () => {
  Object.assign(toolPaths, { 'shodan-axi': ${JSON.stringify(join(root, 'bin/shodan-axi.js'))} })
  let markStopEntered!: () => void, failStopEntered!: (error: unknown) => void
  const stopEntered = new Promise<void>((r, j) => { markStopEntered = r; failStopEntered = j })
  const managed = withManagedShodanWorker(async ({ directory, send, setActiveWorker, getActiveWorker, stopActiveWorker }) => {
    const privateDir = join(directory, 'worker')
    let ready!: () => void
    const started = new Promise<void>(r => { ready = r })
    const worker = new ShodanWorker({ directory: privateDir, input: { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 5000 }, limits: {}, acceptUnknownCost: true },
      confirmation: 'synthetic', profile: shodanProfile.prepare('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, undefined, false),
      signal: new AbortController().signal, authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: ready })
    let releaseStop!: () => void
    const gate = new Promise<void>(r => { releaseStop = r })
    const gated = { stop: async () => { await gate; await worker.stop() } }
    setActiveWorker(gated)
    let probeRegistered = false
    try {
      const { running } = await startWorkerAndWait(worker, started)
      const bodyStop = stopActiveWorker()
      onTestFinished(() => {
        setImmediate(() => {
          void send('/__evidence').then(body => {
            writeFileSync(${JSON.stringify(evidenceFile)}, JSON.stringify({ serviceUp: Array.isArray(JSON.parse(body).requests), activeDuringStop: getActiveWorker() === gated, sameStop: stopActiveWorker() === bodyStop }))
          }, () => {
            writeFileSync(${JSON.stringify(evidenceFile)}, JSON.stringify({ serviceUp: false, activeDuringStop: getActiveWorker() === gated, sameStop: false }))
          }).finally(() => { releaseStop(); void bodyStop.then(() => { if (existsSync(privateDir)) writeFileSync(${JSON.stringify(evidenceFile)}, JSON.stringify({ serviceUp: false })) }) })
        })
      })
      probeRegistered = true
      markStopEntered()
      await bodyStop
      await running
    } finally {
      if (!probeRegistered) releaseStop()
    }
  }, { port: 0, hosts: ['localhost'] })
  managed.catch(failStopEntered)
  await stopEntered
})
`)
  const run = spawnSync(process.execPath, [resolve('node_modules/vitest/vitest.mjs'), 'run', '--root', root, specFile], { encoding: 'utf8', timeout: 20_000 })
  expect(run.error).toBeUndefined()
  expect(run.status, `${run.stdout}\n${run.stderr}`).toBe(0)
  expect(JSON.parse(readFileSync(evidenceFile, 'utf8'))).toEqual({ serviceUp: true, activeDuringStop: true, sameStop: true })
})
