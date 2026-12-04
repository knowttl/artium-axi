import { spawn, type ChildProcess } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { afterAll, inject } from 'vitest'
import { testWorkerMarkerPrefix } from '../../scripts/test-gate.js'
import {
  executeInProcessCli,
  loadCliModule,
  type InProcessCliOptions,
  type InProcessCliResult,
} from './in-process-cli-core.js'

export type { InProcessCliOptions, InProcessCliResult }

export interface WatchedCliOptions extends InProcessCliOptions {
  timeout: number
  startDeadlineAfter?: Promise<void>
}

export interface WatchedCliRunner {
  warm: (timeoutMs?: number) => Promise<void>
  run: (args: string[], options: WatchedCliOptions) => Promise<InProcessCliResult>
  close: () => Promise<void>
  activeCount: () => number
}

const workerScriptPath = fileURLToPath(new URL('./in-process-cli-worker.mjs', import.meta.url))

function killProcessGroup(child: ChildProcess, signal: NodeJS.Signals = 'SIGTERM') {
  if (child.pid !== undefined && process.platform !== 'win32') {
    try { process.kill(-child.pid, signal) } catch {}
  }
  if (child.exitCode === null && child.signalCode === null) {
    try { child.kill(signal) } catch {}
  }
}

let sharedWatchedCli: WatchedCliRunner | undefined

function getSharedWatchedCli(): WatchedCliRunner {
  if (!sharedWatchedCli) {
    sharedWatchedCli = createWatchedInProcessCli({ fixtureMarker: 'in-process-cli' })
  }
  return sharedWatchedCli
}

afterAll(async () => {
  const runner = sharedWatchedCli
  sharedWatchedCli = undefined
  if (runner) await runner.close()
})

export async function preloadInProcessCli(): Promise<void> {
  await loadCliModule(inject('clientInputs').commands)
}

export async function warmWatchedInProcessCli(timeoutMs = 10_000): Promise<void> {
  await getSharedWatchedCli().warm(timeoutMs)
}

export function runInProcessCli(args: string[], options: InProcessCliOptions): Promise<InProcessCliResult> {
  if (options.timeout !== undefined) {
    return getSharedWatchedCli().run(args, { ...options, timeout: options.timeout })
  }
  const { commands, bundle } = inject('clientInputs')
  return executeInProcessCli(commands, bundle, args, options)
}

export function createWatchedInProcessCli(config: { fixtureMarker: string, cwd?: string }): WatchedCliRunner {
  const activeWorkers = new Set<ChildProcess>()
  let worker: Promise<ChildProcess> | undefined
  let queue = Promise.resolve()
  let nextRequestId = 0
  let nextWorkerId = 0
  const cleanupOnProcessExit = () => {
    for (const child of activeWorkers) killProcessGroup(child, 'SIGKILL')
    activeWorkers.clear()
  }
  process.once('exit', cleanupOnProcessExit)

  const ensureWorker = (startupBudgetMs: number): Promise<ChildProcess> => {
    if (!worker) {
      const { commands, bundle } = inject('clientInputs')
      const workerMarker = `${testWorkerMarkerPrefix}${config.fixtureMarker}-${process.pid}-${++nextWorkerId}`
      const started = new Promise<ChildProcess>((resolve, reject) => {
        const child = spawn(process.execPath, [workerScriptPath, commands, bundle, workerMarker], {
          cwd: config.cwd,
          detached: process.platform !== 'win32',
          env: { ...process.env, ARTIUM_TEST_FIXTURE: config.fixtureMarker },
          stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
        })
        activeWorkers.add(child)
        let stderr = ''
        let settled = false
        const startupTimer = setTimeout(() => {
          if (settled) return
          settled = true
          if (worker === started) worker = undefined
          killProcessGroup(child, 'SIGTERM')
          const forceKill = setTimeout(() => killProcessGroup(child, 'SIGKILL'), 1_000)
          child.once('close', (_code, signal) => {
            clearTimeout(forceKill)
            activeWorkers.delete(child)
            reject(Object.assign(
              new Error(`CLI worker startup timed out after ${startupBudgetMs}ms: ${stderr}`),
              { code: 'ETIMEDOUT', killed: true, deadline: 'timeout', timeoutMs: startupBudgetMs, signal: signal ?? 'SIGTERM' },
            ))
          })
        }, startupBudgetMs)
        child.stderr?.setEncoding('utf8')
        child.stderr?.on('data', chunk => { stderr += chunk })
        const onMessage = (message: { ready?: boolean }) => {
          if (!message?.ready || settled) return
          settled = true
          clearTimeout(startupTimer)
          child.off('message', onMessage)
          resolve(child)
        }
        child.on('message', onMessage)
        child.once('error', error => {
          if (worker === started) worker = undefined
          activeWorkers.delete(child)
          if (settled) return
          settled = true
          clearTimeout(startupTimer)
          reject(error)
        })
        child.once('close', code => {
          if (worker === started) worker = undefined
          activeWorkers.delete(child)
          if (settled) return
          settled = true
          clearTimeout(startupTimer)
          reject(new Error(`CLI worker exited during startup with code ${code ?? 'null'}: ${stderr}`))
        })
      })
      worker = started
    }
    return worker
  }

  const warm = async (timeoutMs = 10_000): Promise<void> => {
    await ensureWorker(timeoutMs)
  }

  const runOnce = async (args: string[], options: WatchedCliOptions): Promise<InProcessCliResult> => {
    const startedAt = performance.now()
    const totalBudgetMs = options.startDeadlineAfter ? 10_000 : options.timeout
    const child = await ensureWorker(totalBudgetMs)
    const elapsedStartupMs = performance.now() - startedAt
    const remainingBudgetMs = Math.max(0, totalBudgetMs - elapsedStartupMs)
    if (!options.startDeadlineAfter && remainingBudgetMs <= 0) {
      worker = undefined
      killProcessGroup(child, 'SIGTERM')
      await new Promise<void>(resolve => {
        const forceKill = setTimeout(() => killProcessGroup(child, 'SIGKILL'), 1_000)
        child.once('close', () => {
          clearTimeout(forceKill)
          activeWorkers.delete(child)
          resolve()
        })
      })
      throw Object.assign(
        new Error(`CLI invocation timed out after ${options.timeout}ms: artium-axi ${args.join(' ')}`),
        { code: 'ETIMEDOUT', killed: true, deadline: 'timeout', timeoutMs: options.timeout, signal: 'SIGTERM' },
      )
    }
    const id = ++nextRequestId
    return new Promise((resolve, reject) => {
      let settled = false
      let timedOut = false
      let postResponseStartedAt: number | undefined
      let deadlineTimer: NodeJS.Timeout | undefined
      let safetyTimer: NodeJS.Timeout | undefined
      let forceKillTimer: NodeJS.Timeout | undefined
      const clearTimers = () => {
        if (deadlineTimer !== undefined) clearTimeout(deadlineTimer)
        if (safetyTimer !== undefined) clearTimeout(safetyTimer)
        if (forceKillTimer !== undefined) clearTimeout(forceKillTimer)
      }
      const detach = () => {
        child.off('message', onMessage)
        child.off('close', onClose)
        child.off('error', onError)
      }
      const triggerTimeout = (reportedMs: number, deadline: 'post-response' | 'safety' | 'timeout') => {
        if (settled || timedOut) return
        timedOut = true
        detach()
        worker = undefined
        killProcessGroup(child, 'SIGTERM')
        forceKillTimer = setTimeout(() => killProcessGroup(child, 'SIGKILL'), 1_000)
        child.once('close', (_code, signal) => {
          if (settled) return
          settled = true
          clearTimers()
          activeWorkers.delete(child)
          const suffix = deadline === 'timeout' ? '' : ` (${deadline})`
          reject(Object.assign(
            new Error(`CLI invocation timed out after ${reportedMs}ms${suffix}: artium-axi ${args.join(' ')}`),
            { code: 'ETIMEDOUT', killed: true, deadline, timeoutMs: reportedMs, signal: signal ?? 'SIGTERM' },
          ))
        })
      }
      const onMessage = (message: {
        id?: number
        ok?: boolean
        result?: InProcessCliResult
        error?: { message: string, code?: string, killed?: boolean, signal?: string, stdout?: string, stderr?: string }
      }) => {
        if (message?.id !== id || settled || timedOut) return
        settled = true
        clearTimers()
        detach()
        const now = performance.now()
        const stdout = message.result?.stdout ?? message.error?.stdout
        const stderr = message.result?.stderr ?? message.error?.stderr
        if (options.startDeadlineAfter) {
          if (postResponseStartedAt !== undefined && now - postResponseStartedAt >= options.timeout) {
            reject(Object.assign(
              new Error(`CLI invocation timed out after ${options.timeout}ms (post-response): artium-axi ${args.join(' ')}`),
              { code: 'ETIMEDOUT', killed: true, deadline: 'post-response', timeoutMs: options.timeout, signal: 'SIGTERM', stdout, stderr },
            ))
            return
          }
          if (now - startedAt >= totalBudgetMs) {
            reject(Object.assign(
              new Error(`CLI invocation timed out after ${totalBudgetMs}ms (safety): artium-axi ${args.join(' ')}`),
              { code: 'ETIMEDOUT', killed: true, deadline: 'safety', timeoutMs: totalBudgetMs, signal: 'SIGTERM', stdout, stderr },
            ))
            return
          }
        } else if (now - startedAt >= options.timeout) {
          reject(Object.assign(
            new Error(`CLI invocation timed out after ${options.timeout}ms: artium-axi ${args.join(' ')}`),
            { code: 'ETIMEDOUT', killed: true, deadline: 'timeout', timeoutMs: options.timeout, signal: 'SIGTERM', stdout, stderr },
          ))
          return
        }
        if (message.ok && message.result) resolve(message.result)
        else reject(Object.assign(new Error(message.error?.message ?? 'CLI worker error'), message.error))
      }
      const onError = (error: Error) => {
        if (settled || timedOut) return
        settled = true
        clearTimers()
        detach()
        worker = undefined
        activeWorkers.delete(child)
        reject(error)
      }
      const onClose = (code: number | null, signal: NodeJS.Signals | null) => {
        if (settled || timedOut) return
        settled = true
        clearTimers()
        detach()
        worker = undefined
        activeWorkers.delete(child)
        reject(new Error(`CLI worker exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'})`))
      }
      child.on('message', onMessage)
      child.once('error', onError)
      child.once('close', onClose)
      if (options.startDeadlineAfter) {
        safetyTimer = setTimeout(() => triggerTimeout(10_000, 'safety'), Math.max(1, remainingBudgetMs))
        options.startDeadlineAfter.then(() => {
          if (settled || timedOut) return
          postResponseStartedAt = performance.now()
          deadlineTimer = setTimeout(() => triggerTimeout(options.timeout, 'post-response'), options.timeout)
        }, () => {})
      } else {
        deadlineTimer = setTimeout(() => triggerTimeout(options.timeout, 'timeout'), Math.max(1, remainingBudgetMs))
      }
      const workerOptions: InProcessCliOptions = {
        cwd: options.cwd,
        env: options.env,
        input: options.input,
        executable: options.executable,
        managedSessionInput: options.managedSessionInput,
        managedSessionSignIn: options.managedSessionSignIn,
        tokenFd: options.tokenFd,
      }
      child.send({ id, args, options: workerOptions })
    })
  }

  const run = (args: string[], options: WatchedCliOptions): Promise<InProcessCliResult> => {
    const result = queue.then(() => runOnce(args, options), () => runOnce(args, options))
    queue = result.then(() => {}, () => {})
    return result
  }

  const close = async (): Promise<void> => {
    process.off('exit', cleanupOnProcessExit)
    worker = undefined
    const children = [...activeWorkers]
    activeWorkers.clear()
    await Promise.all(children.map(child => {
      if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve()
      return new Promise<void>(resolve => {
        const done = () => {
          clearTimeout(forceKill)
          resolve()
        }
        child.once('close', done)
        killProcessGroup(child, 'SIGTERM')
        const forceKill = setTimeout(() => killProcessGroup(child, 'SIGKILL'), 1_000)
      })
    }))
  }

  return {
    warm,
    run,
    close,
    activeCount: () => activeWorkers.size,
  }
}
