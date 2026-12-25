import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'

// Redirect the real pinned transport only at its HTTPS boundary, with the Shodan host as the first path segment.
// Unknown origins fail locally, so this preload cannot contact a real service.
// ARTIUM_TEST_SHODAN_WRITES=unreachable sends every write to a closed port, and =unstarted fails before a request exists.
const target = new URL(process.env.ARTIUM_TEST_SHODAN_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local Shodan fake')
const request = https.request
https.request = (input, options, listener) => {
  const url = new URL(input)
  if (url.protocol !== 'https:' || !/^[a-z0-9]+\.shodan\.io$/.test(url.host)) throw new Error('Unexpected Shodan origin')
  const { family: _, ...rest } = options
  if (rest.method !== 'GET' && process.env.ARTIUM_TEST_SHODAN_WRITES === 'unstarted') throw new Error('Synthetic request failure')
  if (rest.method !== 'GET' && process.env.ARTIUM_TEST_SHODAN_WRITES === 'unreachable') return request('https://localhost:1/', rest, listener)
  return request(new URL(`/${url.host}${url.pathname}${url.search}`, target), { ...rest, headers: { ...rest.headers, 'x-shodan-host': url.host } }, listener)
}
syncBuiltinESMExports()
