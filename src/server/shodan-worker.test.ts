import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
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
const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 5000 }, limits: {}, acceptUnknownCost: true as const }
const profile = () => shodanProfile.prepare('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, undefined, false)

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
  delete process.env.CANARY_AMBIENT; delete process.env.NODE_EXTRA_CA_CERTS; delete process.env.SSL_CERT_FILE
  rmSync(root, { recursive: true, force: true })
})

test('worker isolates CA bundle and profile, cleans up on stop/secret-leak/crash, and handles extensions', async () => {
  process.env.NODE_EXTRA_CA_CERTS = join(root, 'ambient-ca')
  process.env.SSL_CERT_FILE = join(root, 'ambient-ca')
  for (const [configuredCaPem, expected] of [[undefined, 'no-configured-ca'], ['synthetic-configured-ca', 'synthetic-configured-ca']] as const) {
    const dir = join(root, expected), events: unknown[] = []
    let ready!: () => void; const started = new Promise<void>(r => { ready = r })
    const worker = new ShodanWorker({ directory: dir, input, confirmation: 'trust', configuredCaPem, profile: profile(), signal: new AbortController().signal,
      authorize: () => {}, onEvent: e => events.push(e), onLoss: () => {}, onReady: ready })
    const running = worker.start(); await started; await worker.stop(); await running
    expect(events).toEqual([{ profile: 'artium', isolated: true, value: expected }])
    expect(existsSync(dir)).toBe(false)
  }

  let ready!: () => void; const started = new Promise<void>(r => { ready = r })
  const events: unknown[] = []
  const ext = new ShodanWorker({ directory: join(root, 'ext'), input: { ...input, bounds: { ...input.bounds, maxBytes: 512 } },
    confirmation: 'synthetic', profile: profile(), signal: new AbortController().signal, authorize: () => {}, onEvent: e => events.push(e), onLoss: () => {}, onReady: ready })
  const running = ext.start()
  try { await started; for (let i = 0; i < 300; i++) await ext.extend(Date.now() + 10000 + i); await ext.stop(); await running } finally { await ext.stop() }
  expect(events).toEqual([{ profile: 'artium', isolated: true, value: 'synthetic' }])

  const leakDir = join(root, 'leak'), leakEvents: unknown[] = []
  await expect(new ShodanWorker({ directory: leakDir, input, confirmation: 'leak', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: e => leakEvents.push(e), onLoss: () => {}, onReady: () => {} }).start()).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  expect(leakEvents).toEqual([])
  expect(existsSync(leakDir)).toBe(false)

  const crashDir = join(root, 'crash')
  await expect(new ShodanWorker({ directory: crashDir, input, confirmation: 'crash', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => {} }).start()).rejects.toThrow()
  expect(existsSync(crashDir)).toBe(false)
})

test('worker preserves pre-readiness summaries, loss records, and stop-before-spawn/readiness cancellation', async () => {
  for (const reason of ['idle-timeout', 'max-seconds']) {
    const summaries: unknown[] = []
    await new ShodanWorker({ directory: join(root, reason), input, confirmation: reason, profile: profile(), signal: new AbortController().signal,
      authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => { throw new Error('Unexpected') }, onClosed: s => summaries.push(s) }).start()
    expect(summaries).toEqual([{ stopReason: reason, count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0 }])
  }

  const losses: number[] = []
  await new ShodanWorker({ directory: join(root, 'losses'), input: { ...input, bounds: { ...input.bounds, limit: 1, maxBytes: 65536 } },
    confirmation: 'many-losses', profile: profile(), signal: new AbortController().signal, authorize: () => {}, onEvent: () => {}, onLoss: c => losses.push(c), onReady: () => {} }).start()
  expect(losses).toEqual(Array(1100).fill(1))

  const dir = join(root, 'pre-ready'), summaries: unknown[] = []
  const spawned = new Promise<void>(r => { processBoundary.spawned = r })
  const w1 = new ShodanWorker({ directory: dir, input, confirmation: 'wait-for-stop', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => { throw new Error('Unexpected') }, onClosed: s => summaries.push(s) })
  const r1 = w1.start(); await spawned; await w1.stop(); await r1
  expect(summaries).toEqual([{ stopReason: 'cancelled', count: 0, bytes: 0, partialRecordCount: 0, debugDiscarded: 0 }])
  expect(existsSync(dir)).toBe(false)

  const dir2 = join(root, 'pre-spawn')
  const w2 = new ShodanWorker({ directory: dir2, input, confirmation: 'synthetic', profile: profile(), signal: new AbortController().signal,
    authorize: () => {}, onEvent: () => {}, onLoss: () => {}, onReady: () => {} })
  const r2 = expect(w2.start()).rejects.toMatchObject({ code: 'CANCELLED' })
  await expect(w2.stop()).rejects.toMatchObject({ code: 'CANCELLED' })
  await r2
  expect(existsSync(dir2)).toBe(false)
})
