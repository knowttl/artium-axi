// Stands for the kubernetes-axi hosted session: it speaks the same IPC messages, contacts no cluster and runs until the host stops it.
const digest = 'a'.repeat(64)
if (!process.send) process.exit(2)
process.on('disconnect', () => process.exit(0))
process.on('message', message => {
  if (message.action === 'start' && message.args[0] === 'prepare') process.send({ event: 'prepared', preview: { digest } })
  else if (message.action === 'start' || (message.action === 'confirm' && message.digest === digest)) {
    process.send({ event: 'running' })
    process.send({ event: 'output', channel: 'stdout', base64: Buffer.from('Synthetic session output\n').toString('base64') })
  } else process.exit(1)
})
