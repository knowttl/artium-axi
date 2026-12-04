import { AsyncLocalStorage } from 'node:async_hooks'
import { PassThrough } from 'node:stream'
import { pathToFileURL } from 'node:url'

export interface InProcessCliOptions {
  env: NodeJS.ProcessEnv
  cwd?: string
  input?: string
  executable?: string
  timeout?: number
  managedSessionInput?: string
  managedSessionSignIn?: boolean
  tokenFd?: number
}

export interface InProcessCliResult {
  stdout: string
  stderr: string
  code: number
  argv: string[]
  secret?: string
  managedOutput?: string
}

export interface InProcessCliIo {
  managedSession?: { input?: PassThrough, output: PassThrough }
  tokenWriters?: ReadonlyMap<number, (text: string) => void>
}

export type RunCli = (args?: string[], signal?: AbortSignal, io?: InProcessCliIo) => Promise<void>

const ioStorage = new AsyncLocalStorage<{ stdout: string, stderr: string }>()
const loadedModules = new Map<string, Promise<RunCli>>()
let inProcessQueue = Promise.resolve()

export function loadCliModule(commandsPath: string): Promise<RunCli> {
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

export function executeInProcessCli(
  commandsPath: string,
  defaultBundlePath: string,
  args: string[],
  options: InProcessCliOptions,
): Promise<InProcessCliResult> {
  const run = async (): Promise<InProcessCliResult> => {
    const captured = { stdout: '', stderr: '' }
    const command = ['artium-axi', ...args].join(' ')
    const controller = new AbortController()
    let stdin: (PassThrough & { isTTY: boolean }) | undefined
    let managedInput: PassThrough | undefined
    let managedOutput: PassThrough | undefined
    let timeoutError: Error | undefined
    let timer: NodeJS.Timeout | undefined
    let rejectTimeout: ((error: Error) => void) | undefined
    const createTimeoutError = () => Object.assign(
      new Error(`CLI invocation timed out after ${options.timeout}ms: ${command}`),
      { code: 'ETIMEDOUT', killed: true, signal: 'SIGTERM', stdout: captured.stdout, stderr: captured.stderr },
    )
    const triggerTimeout = () => {
      if (timeoutError) return timeoutError
      timeoutError = createTimeoutError()
      controller.abort(timeoutError)
      stdin?.destroy(timeoutError)
      managedInput?.destroy(timeoutError)
      managedOutput?.destroy(timeoutError)
      rejectTimeout?.(timeoutError)
      return timeoutError
    }
    const startedAt = options.timeout !== undefined ? performance.now() : undefined
    let timeoutPromise: Promise<never> | undefined
    if (options.timeout !== undefined) {
      timeoutPromise = new Promise<never>((_resolve, reject) => {
        rejectTimeout = reject
      })
      timeoutPromise.catch(() => {})
      timer = setTimeout(() => { triggerTimeout() }, options.timeout)
    }
    const checkDeadline = () => {
      if (timeoutError) return timeoutError
      if (options.timeout !== undefined && startedAt !== undefined && performance.now() - startedAt >= options.timeout) {
        return triggerTimeout()
      }
      return undefined
    }
    const savedEnv = { ...process.env }
    const savedArgv = process.argv
    const savedExitCode = process.exitCode
    const savedCwd = process.cwd()
    const savedStdoutWrite = process.stdout.write
    const savedStderrWrite = process.stderr.write
    const savedStdoutIsTty = Object.getOwnPropertyDescriptor(process.stdout, 'isTTY')
    const savedStderrIsTty = Object.getOwnPropertyDescriptor(process.stderr, 'isTTY')
    const savedStdinDescriptor = Object.getOwnPropertyDescriptor(process, 'stdin')
    let stateMutated = false
    let changedCwd = false
    try {
      if (options.timeout !== undefined && options.timeout <= 0) {
        throw triggerTimeout()
      }
      const loadPromise = loadCliModule(commandsPath)
      loadPromise.catch(() => {})
      const runCli = timeoutPromise ? await Promise.race([loadPromise, timeoutPromise]) : await loadPromise
      const overdueAfterLoad = checkDeadline()
      if (overdueAfterLoad) throw overdueAfterLoad
      stdin = Object.assign(new PassThrough(), { isTTY: false })
      stdin.on('error', () => {})
      if (options.input !== undefined) stdin.end(options.input)
      let managedOutputText = ''
      let tokenOutput = ''
      const io: InProcessCliIo | undefined = options.managedSessionInput !== undefined || options.managedSessionSignIn || options.tokenFd !== undefined ? {} : undefined
      if (io && (options.managedSessionInput !== undefined || options.managedSessionSignIn)) {
        managedOutput = new PassThrough()
        managedOutput.on('error', () => {})
        managedOutput.on('data', chunk => { managedOutputText += Buffer.from(chunk).toString('utf8') })
        if (options.managedSessionInput !== undefined) {
          managedInput = new PassThrough()
          managedInput.on('error', () => {})
          managedInput.end(options.managedSessionInput)
        }
        io.managedSession = { ...(managedInput ? { input: managedInput } : {}), output: managedOutput }
      }
      if (io && options.tokenFd !== undefined) {
        io.tokenWriters = new Map([[options.tokenFd, text => { tokenOutput += text }]])
      }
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
      if (timeoutError) throw timeoutError
      try {
        await ioStorage.run(captured, () => runCli(args, controller.signal, io))
      } catch (error) {
        const overdue = checkDeadline()
        if (overdue) throw overdue
        throw error
      }
      const overdue = checkDeadline()
      if (overdue) throw overdue
      return {
        stdout: captured.stdout,
        stderr: captured.stderr,
        code: Number(process.exitCode ?? 0),
        argv,
        ...(options.tokenFd !== undefined ? { secret: tokenOutput.trim() } : {}),
        ...(managedOutput ? { managedOutput: managedOutputText } : {}),
      }
    } finally {
      clearTimeout(timer)
      stdin?.destroy()
      managedInput?.destroy()
      managedOutput?.destroy()
      if (stateMutated) {
        if (savedStdinDescriptor) Object.defineProperty(process, 'stdin', savedStdinDescriptor)
        if (savedStdoutIsTty) Object.defineProperty(process.stdout, 'isTTY', savedStdoutIsTty)
        else delete (process.stdout as { isTTY?: boolean }).isTTY
        if (savedStderrIsTty) Object.defineProperty(process.stderr, 'isTTY', savedStderrIsTty)
        else delete (process.stderr as { isTTY?: boolean }).isTTY
        process.stdout.write = savedStdoutWrite
        process.stderr.write = savedStderrWrite
        if (changedCwd) process.chdir(savedCwd)
        process.exitCode = savedExitCode
        process.argv = savedArgv
        for (const key of Object.keys(process.env)) delete process.env[key]
        Object.assign(process.env, savedEnv)
      }
    }
  }
  const result = inProcessQueue.then(run, run)
  inProcessQueue = result.then(() => {}, () => {})
  return result
}
