import { onTestFinished } from 'vitest'
import { withFakeService } from './fixture.js'

export type StoppableWorker = { stop: () => Promise<void> }

export function createMemoizedWorkerStop<T extends StoppableWorker>() {
  let activeWorker: T | undefined
  let stopPromise: Promise<void> | undefined
  const stop = () => {
    if (stopPromise) return stopPromise
    const worker = activeWorker
    if (!worker) return Promise.resolve()
    stopPromise = Promise.resolve(worker.stop()).finally(() => {
      if (activeWorker === worker) activeWorker = undefined
      stopPromise = undefined
    })
    return stopPromise
  }
  return { set(worker: T) { activeWorker = worker }, current() { return activeWorker }, stop }
}

export async function withManagedShodanWorker<T extends StoppableWorker>(
  run: (ctx: { directory: string; port: number; send: (path: string, method?: string, trusted?: boolean) => Promise<string>
    setActiveWorker: (worker: T) => void; getActiveWorker: () => T | undefined; stopActiveWorker: () => Promise<void> }) => Promise<void>,
  endpoint = { port: 443, hosts: ['localhost', 'api.shodan.io', 'stream.shodan.io'] },
  registerFinish: (fn: () => void | Promise<void>) => void = onTestFinished,
) {
  await withFakeService(async ({ directory, port, send }) => {
    const workerStop = createMemoizedWorkerStop<T>()
    registerFinish(workerStop.stop)
    try {
      await run({ directory, port, send, setActiveWorker: workerStop.set, getActiveWorker: workerStop.current, stopActiveWorker: workerStop.stop })
    } finally { await workerStop.stop() }
  }, undefined, endpoint)
}
