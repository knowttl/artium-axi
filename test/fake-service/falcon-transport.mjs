import { closeSync, mkdirSync, openSync, writeSync } from 'node:fs'
import https from 'node:https'
import Module, { syncBuiltinESMExports } from 'node:module'
import { dirname } from 'node:path'

// The published client keeps the credential's region; only this test preload redirects its requests to the loopback fake.
const target = new URL(process.env.ARTIUM_TEST_FALCON_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local fake Falcon')
const request = https.request
https.request = (options, listener) => {
  if (options?.hostname !== 'api.us-2.crowdstrike.com' || options.port !== 443) throw new Error('Unexpected fake Falcon origin')
  const { lookup: _, ...rest } = options
  return request({ ...rest, hostname: '127.0.0.1', port: target.port, servername: target.hostname, headers: { ...options.headers, host: options.hostname } }, listener)
}
globalThis.fetch = () => { throw new Error('Unexpected fetch in fake Falcon') }
syncBuiltinESMExports()

// The package's native file adapter requires root-owned ancestors, which egress isolation shows as the overflow uid.
// This stand-in writes the same files without that check. test/falcon-rtr-custody.test.ts covers the real adapter.
Module._extensions['.node'] = module => {
  module.exports = {
    open(path) { mkdirSync(dirname(path), { recursive: true, mode: 0o700 }); return openSync(path, 'a', 0o600) },
    append: (handle, data) => { writeSync(handle, data) },
    close: handle => { closeSync(handle) },
  }
}
