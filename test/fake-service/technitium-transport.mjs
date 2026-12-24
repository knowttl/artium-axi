import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'

// The published client keeps the credential's origin; only this test preload redirects sockets.
const target = new URL(process.env.ARTIUM_TEST_TECHNITIUM_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local fake Technitium')
const request = https.request
https.request = (origin, options, listener) => {
  if (new URL(origin).origin !== 'https://dns.example.test') throw new Error('Unexpected fake Technitium origin')
  return request(target, { ...options, servername: target.hostname, headers: { ...options.headers, host: 'dns.example.test' } }, listener)
}
globalThis.fetch = () => { throw new Error('Unexpected fetch in fake Technitium') }
syncBuiltinESMExports()
