import { executeInProcessCli, loadCliModule } from './in-process-cli-core.ts'

const [commandsPath, defaultBundlePath] = process.argv.slice(2)
await loadCliModule(commandsPath)

process.on('message', async message => {
  const { id, args, options } = message
  try {
    const result = await executeInProcessCli(commandsPath, defaultBundlePath, args, options)
    process.send?.({ id, ok: true, result })
  } catch (error) {
    const err = error instanceof Error ? error : new Error(String(error))
    process.send?.({
      id,
      ok: false,
      error: {
        message: err.message,
        code: err.code,
        killed: err.killed,
        signal: err.signal,
        stdout: err.stdout,
        stderr: err.stderr,
      },
    })
  }
})

process.send?.({ ready: true })
