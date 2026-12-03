import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, onTestFinished, test } from 'vitest'
import { inspectShodanStream } from '../../src/server/adapters/shodan-stream.js'
import { shodanProfile } from '../../src/server/adapters/shodan.js'
import { toolPaths } from '../../src/server/config.js'
import { shodanNativePreview } from '../../src/server/shodan-preview.js'
import { ShodanWorker } from '../../src/server/shodan-worker.js'
import { withFakeService } from './fixture.js'

export interface PackagedShodanWorkerDeps {
  packageRoot?: string
  withService?: typeof withFakeService
  registerFinish?: (hook: () => Promise<void>) => void
  inspectStream?: typeof inspectShodanStream
  preview?: typeof shodanNativePreview
  createWorker?: (options: ConstructorParameters<typeof ShodanWorker>[0]) => Pick<ShodanWorker, 'start' | 'stop'>
}

export async function runPackagedShodanWorkerCase(deps: PackagedShodanWorkerDeps = {}) {
  const packageRoot = deps.packageRoot ?? process.env.SHODAN_AXI_PACKAGE_DIR
  if (!packageRoot) throw new Error('SHODAN_AXI_PACKAGE_DIR must name the installed package')
  const runService = deps.withService ?? withFakeService
  const registerFinish = deps.registerFinish ?? onTestFinished
  const inspectStream = deps.inspectStream ?? inspectShodanStream
  const preview = deps.preview ?? shodanNativePreview
  const createWorker = deps.createWorker ?? (options => new ShodanWorker(options))
  const controller = new AbortController()
  let cancelWait!: (error: Error) => void
  const aborted = new Promise<never>((_resolve, reject) => { cancelWait = reject })
  aborted.catch(() => {})
  let active: { worker: Pick<ShodanWorker, 'stop'>; running: Promise<unknown> } | undefined
  let cleanup: Promise<void> | undefined
  let stopped = false

  const shutdown = () => {
    if (cleanup) return cleanup
    const current = active
    if (!current) return Promise.resolve()
    cleanup = (async () => {
      try {
        await current.worker.stop()
        await current.running
      } finally {
        if (active === current) active = undefined
      }
    })()
    cleanup.catch(() => {})
    return cleanup
  }

  const stop = async () => {
    stopped = true
    controller.abort()
    cancelWait(new Error('Shodan worker stopped before delivering an event'))
    await shutdown().catch(() => {})
  }

  const fixtureRun = runService(async ({ directory, send }) => {
    const previous = toolPaths['shodan-axi'], privateDir = join(directory, 'worker')
    Object.assign(toolPaths, { 'shodan-axi': join(packageRoot, 'bin/shodan-axi.js') })
    const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 10000 },
      limits: {}, acceptUnknownCost: true as const }
    const profile = () => shodanProfile.prepare('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, undefined, false)
    const ca = readFileSync(join(directory, 'ca.crt'), 'utf8')
    const events: unknown[] = [], summaries: unknown[] = []
    let received!: () => void
    const event = new Promise<void>(resolve => { received = resolve })
    try {
      const args = await inspectStream(input)
      const confirmation = await preview(privateDir, args, input.operation, input.bounds, profile(), controller.signal, () => {}, ca)
      const worker = createWorker({ directory: privateDir, input, confirmation, profile: profile(), signal: controller.signal,
        configuredCaPem: ca, authorize: () => {}, onReady: () => {}, onLoss: () => {}, onClosed: summary => summaries.push(summary),
        onEvent: value => { events.push(value); received() } })
      const running = worker.start()
      active = { worker, running }
      cleanup = undefined
      if (stopped) void stop()
      await Promise.race([
        event,
        aborted,
        running.then(() => { throw new Error('Shodan worker exited before delivering an event') }),
      ])
      await shutdown()
      expect(events).toMatchObject([{ ip_str: '192.0.2.1', port: 443 }])
      expect(JSON.stringify(events)).not.toContain('CANARY-')
      expect(summaries).toMatchObject([{ stopReason: 'cancelled' }])
      expect(existsSync(privateDir)).toBe(false)
      expect(JSON.parse(await send('/__evidence')).requests).toEqual([
        { method: 'GET', path: '/shodan/banners', canaryReceived: true, parameters: ['key', 't', 'debug'] },
      ])
    } finally {
      await stop()
      Object.assign(toolPaths, { 'shodan-axi': previous })
    }
  }, undefined, { port: 443, hosts: ['localhost', 'api.shodan.io', 'stream.shodan.io'] })

  registerFinish(async () => {
    await stop()
    await fixtureRun.catch(() => {})
  })

  await fixtureRun
}

if (expect.getState().testPath?.endsWith('shodan-worker.cases.ts')) {
  test('packaged stream worker receives fake vendor events and cleans its private profile on stop', () => runPackagedShodanWorkerCase(), 120000)
}
