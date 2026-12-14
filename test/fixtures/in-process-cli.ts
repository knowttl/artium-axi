import { AsyncLocalStorage } from 'node:async_hooks'
import { PassThrough } from 'node:stream'
import { pathToFileURL } from 'node:url'
import { ensureClientInput } from './client-inputs.js'

export interface InProcessCliOptions {
  env: NodeJS.ProcessEnv
  cwd?: string
  executable?: string
}

export interface InProcessCliResult {
  stdout: string
  stderr: string
  code: number
  argv: string[]
}

export type RunCli = (args?: string[]) => Promise<void>

const ioStorage = new AsyncLocalStorage<{ stdout: string, stderr: string }>()
const loadedModules = new Map<string, Promise<RunCli>>()
let inProcessQueue = Promise.resolve()

function loadCliModule(commandsPath: string): Promise<RunCli> {
  let loaded = loadedModules.get(commandsPath)
  if (!loaded) {
    loaded = import(pathToFileURL(commandsPath).href)
      .then(module => module.runCli as RunCli)
      .catch(error => {
        if (loadedModules.get(commandsPath) === loaded) loadedModules.delete(commandsPath)
        throw error
      })
    loadedModules.set(commandsPath, loaded)
  }
  return loaded
}

function restoreErrorListeners(stream: NodeJS.WriteStream, saved: Set<unknown>) {
  for (const listener of stream.rawListeners('error')) {
    if (!saved.has(listener)) {
      stream.off('error', listener as (...args: unknown[]) => void)
    }
  }
}

export function executeInProcessCli(
  commandsPath: string,
  defaultBundlePath: string,
  args: string[],
  options: InProcessCliOptions,
): Promise<InProcessCliResult> {
  const run = async (): Promise<InProcessCliResult> => {
    const savedStdoutErrorListeners = new Set<unknown>(process.stdout.rawListeners('error'))
    const savedStderrErrorListeners = new Set<unknown>(process.stderr.rawListeners('error'))
    const savedEnv = { ...process.env }
    const savedArgv = process.argv
    const savedExitCode = process.exitCode
    const savedCwd = process.cwd()
    const savedStdoutWrite = process.stdout.write
    const savedStderrWrite = process.stderr.write
    const savedStdoutWriteDescriptor = Object.getOwnPropertyDescriptor(process.stdout, 'write')
    const savedStderrWriteDescriptor = Object.getOwnPropertyDescriptor(process.stderr, 'write')
    const savedStdoutIsTty = Object.getOwnPropertyDescriptor(process.stdout, 'isTTY')
    const savedStderrIsTty = Object.getOwnPropertyDescriptor(process.stderr, 'isTTY')
    const savedStdinDescriptor = Object.getOwnPropertyDescriptor(process, 'stdin')
    let stdin: (PassThrough & { isTTY: boolean }) | undefined
    let stateMutated = false
    let changedCwd = false
    try {
      const runCli = await loadCliModule(commandsPath)
      const captured = { stdout: '', stderr: '' }
      stdin = Object.assign(new PassThrough(), { isTTY: false })
      stdin.on('error', () => {})
      stdin.end()
      const capture = (target: 'stdout' | 'stderr', original: typeof process.stdout.write) =>
        ((chunk: string | Uint8Array, encodingOrCallback?: BufferEncoding | ((error?: Error | null) => void), callback?: (error?: Error | null) => void) => {
          const active = ioStorage.getStore()
          if (!active) {
            return original.call(process[target], chunk, encodingOrCallback as BufferEncoding, callback)
          }
          const encoding = typeof encodingOrCallback === 'string' ? encodingOrCallback : 'utf8'
          const text = typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString(encoding)
          if (target === 'stdout') active.stdout += text
          else active.stderr += text
          const done = typeof encodingOrCallback === 'function' ? encodingOrCallback : callback
          done?.(null)
          return true
        }) as typeof process.stdout.write
      const argv = [process.execPath, options.executable ?? defaultBundlePath, ...args]
      stateMutated = true
      for (const key of Object.keys(process.env)) delete process.env[key]
      for (const [key, value] of Object.entries(options.env)) {
        if (value !== undefined) process.env[key] = value
      }
      process.argv = argv
      process.exitCode = undefined
      if (options.cwd !== undefined) {
        process.chdir(options.cwd)
        changedCwd = true
      }
      process.stdout.write = capture('stdout', savedStdoutWrite)
      process.stderr.write = capture('stderr', savedStderrWrite)
      Object.defineProperty(process.stdout, 'isTTY', { value: false, configurable: true })
      Object.defineProperty(process.stderr, 'isTTY', { value: false, configurable: true })
      Object.defineProperty(process, 'stdin', { value: stdin, configurable: true })
      await ioStorage.run(captured, () => runCli(args))
      return {
        stdout: captured.stdout,
        stderr: captured.stderr,
        code: Number(process.exitCode ?? 0),
        argv,
      }
    } finally {
      stdin?.destroy()
      if (stateMutated) {
        if (savedStdinDescriptor) Object.defineProperty(process, 'stdin', savedStdinDescriptor)
        if (savedStdoutIsTty) Object.defineProperty(process.stdout, 'isTTY', savedStdoutIsTty)
        else delete (process.stdout as { isTTY?: boolean }).isTTY
        if (savedStderrIsTty) Object.defineProperty(process.stderr, 'isTTY', savedStderrIsTty)
        else delete (process.stderr as { isTTY?: boolean }).isTTY
        if (savedStdoutWriteDescriptor) Object.defineProperty(process.stdout, 'write', savedStdoutWriteDescriptor)
        else delete (process.stdout as { write?: unknown }).write
        if (savedStderrWriteDescriptor) Object.defineProperty(process.stderr, 'write', savedStderrWriteDescriptor)
        else delete (process.stderr as { write?: unknown }).write
        if (changedCwd || process.cwd() !== savedCwd) process.chdir(savedCwd)
        process.exitCode = savedExitCode
        process.argv = savedArgv
        for (const key of Object.keys(process.env)) delete process.env[key]
        Object.assign(process.env, savedEnv)
      }
      restoreErrorListeners(process.stdout, savedStdoutErrorListeners)
      restoreErrorListeners(process.stderr, savedStderrErrorListeners)
    }
  }
  const result = inProcessQueue.then(run, run)
  inProcessQueue = result.then(() => {}, () => {})
  return result
}

export function runInProcessCli(args: string[], options: InProcessCliOptions): Promise<InProcessCliResult> {
  const commands = ensureClientInput('commands')
  const bundle = ensureClientInput('bundle')
  return executeInProcessCli(commands, bundle, args, options)
}

export async function execInProcessCli(args: string[], options: InProcessCliOptions): Promise<InProcessCliResult> {
  const result = await runInProcessCli(args, options)
  if (result.code !== 0) {
    throw Object.assign(new Error(`CLI exited with code ${result.code}`), {
      code: result.code,
      stdout: result.stdout,
      stderr: result.stderr,
    })
  }
  return result
}
