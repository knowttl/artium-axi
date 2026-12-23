import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createServer, type AddressInfo, type Server } from 'node:net'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { nonLoopbackInterfaces } from './fixtures/egress-isolation.js'

// Documentation-only destinations (RFC 5737, RFC 3849, RFC 6761) stand in for public endpoints.
const pythonProbe = String.raw`
import errno, json, socket, sys
def attempt(action):
    try:
        action()
        return 'reached'
    except socket.gaierror:
        return 'lookup-failed'
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error))
def tcp(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(address)
def dns(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as query:
        query.sendto(bytes(12), address)
print(json.dumps({
    'ipv4': attempt(lambda: tcp(socket.AF_INET, ('192.0.2.1', 443))),
    'ipv6': attempt(lambda: tcp(socket.AF_INET6, ('2001:db8::1', 443))),
    'dnsIpv4': attempt(lambda: dns(socket.AF_INET, ('192.0.2.1', 53))),
    'dnsIpv6': attempt(lambda: dns(socket.AF_INET6, ('2001:db8::1', 53))),
    'lookup': attempt(lambda: socket.getaddrinfo('egress-probe.example', 443)),
    'loopbackIpv4': attempt(lambda: tcp(socket.AF_INET, ('127.0.0.1', int(sys.argv[1])))),
    'loopbackIpv6': attempt(lambda: tcp(socket.AF_INET6, ('::1', int(sys.argv[2])))),
}))
`

const nodeProbe = String.raw`
const dgram = require('node:dgram')
const dns = require('node:dns')
const net = require('node:net')
const outcome = promise => promise.then(() => 'reached', error => error.code ?? String(error))
const tcp = (host, port) => new Promise((resolve, reject) => {
  const socket = net.connect({ host, port, timeout: 3000 })
  socket.once('connect', () => { socket.destroy(); resolve() })
  socket.once('timeout', () => { socket.destroy(); reject(Object.assign(new Error('timeout'), { code: 'TIMEOUT' })) })
  socket.once('error', reject)
})
const udp = (type, host) => new Promise((resolve, reject) => {
  const socket = dgram.createSocket(type)
  socket.send(Buffer.alloc(12), 53, host, error => { socket.close(); error ? reject(error) : resolve() })
})
const resolver = server => {
  const instance = new dns.promises.Resolver({ timeout: 3000, tries: 1 })
  instance.setServers([server])
  return instance.resolve4('egress-probe.example')
}
const [ipv4Port, ipv6Port] = process.argv.slice(1).map(Number)
Promise.all([
  outcome(tcp('192.0.2.1', 443)), outcome(tcp('2001:db8::1', 443)),
  outcome(udp('udp4', '192.0.2.1')), outcome(udp('udp6', '2001:db8::1')),
  outcome(resolver('192.0.2.1')), outcome(resolver('[2001:db8::1]')),
  outcome(dns.promises.lookup('egress-probe.example')),
  outcome(fetch('https://192.0.2.1/oauth2/token', { method: 'POST', signal: AbortSignal.timeout(3000) }).catch(error => { throw error.cause ?? error })),
  outcome(tcp('127.0.0.1', ipv4Port)), outcome(tcp('::1', ipv6Port)),
]).then(([ipv4, ipv6, dnsIpv4, dnsIpv6, resolverIpv4, resolverIpv6, lookup, https, loopbackIpv4, loopbackIpv6]) =>
  console.log(JSON.stringify({ ipv4, ipv6, dnsIpv4, dnsIpv6, resolverIpv4, resolverIpv6, lookup, https, loopbackIpv4, loopbackIpv6 })))
`

const servers: Server[] = []
const ports: string[] = []
beforeAll(async () => {
  for (const host of ['127.0.0.1', '::1']) {
    const server = createServer(socket => socket.destroy())
    servers.push(server.listen(0, host))
    await once(server, 'listening')
    ports.push(String((server.address() as AddressInfo).port))
  }
})
afterAll(() => { for (const server of servers) server.close() })

async function probe(command: string, args: string[]) {
  const child = spawn(command, [...args, ...ports], { stdio: ['ignore', 'pipe', 'inherit'], env: { PATH: process.env.PATH } })
  let output = ''
  child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk })
  const [code] = await once(child, 'close')
  expect(code).toBe(0)
  return JSON.parse(output) as Record<string, string>
}

test('the test process tree runs in a network namespace with loopback only', () => {
  expect(nonLoopbackInterfaces()).toEqual([])
})

test('an unmodified Python child is refused every public route before sending, but reaches loopback', async () => {
  expect(await probe('python3', ['-I', '-c', pythonProbe])).toEqual({
    ipv4: 'ENETUNREACH', ipv6: 'ENETUNREACH', dnsIpv4: 'ENETUNREACH', dnsIpv6: 'ENETUNREACH',
    lookup: 'lookup-failed', loopbackIpv4: 'reached', loopbackIpv6: 'reached',
  })
})

test('an unmodified Node child is refused every public route before sending, but reaches loopback', async () => {
  expect(await probe(process.execPath, ['-e', nodeProbe])).toEqual({
    ipv4: 'ENETUNREACH', ipv6: 'ENETUNREACH', dnsIpv4: 'ENETUNREACH', dnsIpv6: 'ENETUNREACH',
    resolverIpv4: 'ECONNREFUSED', resolverIpv6: 'ECONNREFUSED', lookup: expect.stringMatching(/^(EAI_AGAIN|ENOTFOUND)$/),
    https: 'ENETUNREACH', loopbackIpv4: 'reached', loopbackIpv6: 'reached',
  })
})

const launcher = ['-I', 'scripts/egress-isolation.py']
async function run(args: string[]) {
  const child = spawn('python3', args, { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH } })
  let stdout = '', stderr = ''
  child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk })
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk })
  const [code] = await once(child, 'close')
  return { code, stdout, stderr }
}

test('the launched command gets default SIGPIPE and SIGXFSZ handling, so a closed pipe ends a writer quietly', async () => {
  const r = await run([...launcher, 'sh', '-c', 'yes x | head -n 1; grep "^SigIgn:" /proc/self/status'])
  expect(r.stderr).toBe('')
  expect(r.code).toBe(0)
  const [first, ignored] = r.stdout.split('\n')
  expect(first).toBe('x')
  const mask = BigInt(`0x${ignored!.split(/\s+/)[1]}`), bit = (signal: number) => (mask >> BigInt(signal - 1)) & 1n
  expect({ SIGPIPE: bit(13), SIGXFSZ: bit(25) }).toEqual({ SIGPIPE: 0n, SIGXFSZ: 0n })
})

test.each(['pipe', 'fork'])('an os.%s failure stops through the refusal message before the command runs', async name => {
  const r = await run(['-I', '-c', `import os, runpy, sys
def fail(*args): raise OSError(11, os.strerror(11))
os.${name} = fail
sys.argv = ['egress-isolation.py', 'sh', '-c', 'echo command-ran']
runpy.run_path('scripts/egress-isolation.py', run_name='__main__')`])
  expect(r.code).toBe(1)
  expect(r.stdout).not.toContain('command-ran')
  expect(r.stderr).toMatch(/^egress-isolation: cannot start the namespace holder: .+\.\negress-isolation: tests and acceptance refuse to run without non-loopback egress isolation\.\n$/)
})
