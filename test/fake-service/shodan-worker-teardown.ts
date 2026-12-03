export interface StoppableWorker {
  stop: () => Promise<void>
}

export interface ManagedShodanWorkerControls {
  start: (worker: StoppableWorker, running: Promise<unknown>) => void
  shutdown: () => Promise<void>
  stop: () => Promise<void>
  aborted: Promise<never>
}

export function withManagedShodanWorker<T>(
  runFixture: (callback: (context: T) => Promise<void>) => Promise<void>,
  registerFinish: (hook: () => Promise<void>) => void,
  body: (context: T, controls: ManagedShodanWorkerControls) => Promise<void>,
  onAbort?: () => void,
): Promise<void> {
  let cancelWait!: (error: Error) => void
  const aborted = new Promise<never>((_resolve, reject) => {
    cancelWait = reject
  })
  aborted.catch(() => {})
  let active: { worker: StoppableWorker; running: Promise<unknown> } | undefined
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
    onAbort?.()
    cancelWait(new Error('Shodan worker stopped before delivering an event'))
    await shutdown().catch(() => {})
  }

  const fixtureRun = runFixture(async context => {
    try {
      await body(context, {
        start: (worker, running) => {
          active = { worker, running }
          cleanup = undefined
          if (stopped) void stop()
        },
        shutdown,
        stop,
        aborted,
      })
    } finally {
      await stop()
    }
  })

  registerFinish(async () => {
    await stop()
    await fixtureRun.catch(() => {})
  })

  return fixtureRun
}
