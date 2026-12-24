import tls from 'node:tls'
import { syncBuiltinESMExports } from 'node:module'

// The published client keeps the credential's origin. Only this test preload redirects its sockets.
const target = new URL(process.env.ARTIUM_TEST_UNIFI_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local fake UniFi')
const synthetic = 'unifi.example.test', connect = tls.connect, checkServerIdentity = tls.checkServerIdentity
tls.connect = (options, ...rest) => {
  if (options.host !== synthetic || Number(options.port) !== 443) throw new Error('Unexpected fake UniFi origin')
  return connect({ ...options, host: target.hostname, port: Number(target.port), servername: target.hostname }, ...rest)
}
tls.checkServerIdentity = (host, certificate) => checkServerIdentity(host === synthetic ? target.hostname : host, certificate)
globalThis.fetch = () => { throw new Error('Unexpected fetch in fake UniFi') }
syncBuiltinESMExports()
