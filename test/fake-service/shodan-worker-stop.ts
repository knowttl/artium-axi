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
