// A loopback SSH server for the ssh-axi parity test. It uses the ssh2 package the pinned tool ships with,
// accepts the synthetic accounts only, and answers each command text from a fixed table.
import { generateKeyPairSync } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const rsa = options => generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem', ...options }, publicKeyEncoding: { type: 'pkcs1', format: 'pem' } }).privateKey

/** Ends a command with any signal name. ssh2's own exit() sends the names of RFC 4254 only, while a server may send others. */
function exitSignal(connection, stream, name) {
  const text = value => { const bytes = Buffer.from(value), length = Buffer.alloc(4); length.writeUInt32BE(bytes.length); return Buffer.concat([length, bytes]) }
  const channel = Buffer.alloc(4); channel.writeUInt32BE(stream.outgoing.id)
  const payload = Buffer.concat([Buffer.from([98]), channel, text('exit-signal'), Buffer.from([0]), text(name), Buffer.from([0]), text(''), text('')])
  const { _packetRW: { write }, _cipher: cipher } = connection._protocol, start = write.allocStart, packet = write.alloc(payload.length)
  payload.copy(packet, start); cipher.encrypt(write.finalize(packet))
}

export async function sshPeer(toolPackage, { password, passphrase }) {
  const ssh2 = createRequire(join(realpathSync(toolPackage), 'package.json'))('ssh2')
  const privateKey = rsa({ cipher: 'aes-256-cbc', passphrase }), hostPrivateKey = rsa({})
  const client = ssh2.utils.parseKey(privateKey, passphrase), host = ssh2.utils.parseKey(hostPrivateKey)
  const received = { commands: [], logins: [] }
  const base64 = text => Buffer.from(text).toString('base64')
  const large = 'plain log line 0123456789\n'.repeat(200_000)
  const answers = {
    'print password': { out: `before ${password} after` },
    'print encoded': { out: base64(password) },
    'print shifted': { out: base64(`user:${password}`) },
    'print shifted and an Artium token': { out: `${base64(`user:${password}`)} artd_${'a'.repeat(43)}` },
    'print an Artium token': { out: `artd_${'a'.repeat(43)}` },
    'print password on stderr': { out: 'plain', err: password },
    'print key': { out: privateKey },
    'print token': { out: 'Bearer abcdefghijklmnop0123456789' },
    'print colours': { out: '\x1b[31mred\x1b[0m plain' },
    'print large': { out: large },
    'print large with password': { out: `${large}${password}` },
    'end with a signal': { signal: 'TERM' },
    'end with a shifted signal': { signal: base64(`user:${password}`) },
    'exit 3': { out: 'partial', err: 'failed', code: 3 },
  }
  const connections = new Set()
  const server = new ssh2.Server({ hostKeys: [hostPrivateKey] }, connection => {
    connections.add(connection)
    connection.on('error', () => {}); connection.on('close', () => connections.delete(connection))
    connection.on('authentication', context => {
      const accepted = context.method === 'password' ? context.password === password
        : context.method === 'publickey' && context.key.data.equals(client.getPublicSSH()) && (!context.signature || client.verify(context.blob, context.signature, context.hashAlgo) === true)
      if (!accepted) { context.reject(['publickey', 'password']); return }
      if (context.method === 'password' || context.signature) received.logins.push(`${context.username} ${context.method}`)
      context.accept()
    })
    connection.on('session', accept => accept().on('exec', (acceptExec, _reject, { command }) => {
      received.commands.push(command)
      const stream = acceptExec()
      const reply = ({ out = 'ran', err = '', code = 0, signal }) => { if (err) stream.stderr.write(err); stream.write(out, () => { if (signal) exitSignal(connection, stream, signal); else stream.exit(code); stream.end() }) }
      const wrapped = /^sudo -S -k -p (\S+) -- \/bin\/sh -c 'printf %s (\S+); /.exec(command)
      const answer = Object.entries(answers).find(([text]) => command === text || command.endsWith(` ${text}'`))?.[1] ?? {}
      if (!wrapped) { reply(command.startsWith('sudo -n') && command.includes('needs a password') ? { out: '', err: 'sudo: a password is required', code: 1 } : answer); return }
      let input = ''
      stream.on('data', bytes => { input += bytes })
      stream.on('end', () => { if (input === `${password}\n` && !command.includes('sudo refuses')) reply({ ...answer, out: wrapped[2] + (answer.out ?? 'ran') }); else reply({ out: '', code: 1 }) })
      stream.stderr.write(wrapped[1])
    }))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return { port: server.address().port, hostKey: `${host.type} ${host.getPublicSSH().toString('base64')}`, privateKey, received,
    async close() { for (const connection of connections) connection.end(); await new Promise(resolve => server.close(resolve)) } }
}
