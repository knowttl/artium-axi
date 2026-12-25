import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'

// The published client keeps the credential's origin; only this test preload redirects sockets.
const target = new URL(process.env.ARTIUM_TEST_AWX_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local fake AWX')
const request = https.request
https.request = (url, options, listener) => {
  const asked = new URL(url)
  if (asked.origin !== 'https://controller.example.test') throw new Error('Unexpected fake AWX origin')
  return request(new URL(asked.pathname + asked.search, target), { ...options, servername: target.hostname, headers: { ...options.headers, host: asked.host } }, listener)
}
globalThis.fetch = () => { throw new Error('Unexpected fetch in fake AWX') }
syncBuiltinESMExports()
