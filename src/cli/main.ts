import { cliVersion } from '../shared/version.js'

for (const stream of [process.stdout, process.stderr]) {
  stream.on('error', (error: NodeJS.ErrnoException) => {
    if (error.code !== 'EPIPE') throw error
  })
}

const args = process.argv.slice(2)
if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) {
  process.stdout.write(`${cliVersion}\n`)
} else {
  const { runCli } = await import('./commands.js')
  await runCli(args)
}
