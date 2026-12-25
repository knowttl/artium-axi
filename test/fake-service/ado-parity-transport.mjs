import { createHash } from 'node:crypto'
import { request } from 'node:https'

// Sends every request to the loopback fake. The path also carries the host, method headers and a digest of the authorization, so a recording holds them.
const target = new URL(process.env.ARTIUM_TEST_ADO_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local fake Azure DevOps')
const hosts = ['dev', 'vsrm.dev', 'vssps.dev', 'almsearch.dev', 'vsaex.dev'].map(name => `${name}.azure.com`)
globalThis.fetch = (input, options = {}) => {
  const url = new URL(input), headers = new Headers(options.headers)
  if (url.protocol !== 'https:' || !hosts.includes(url.host)) throw new Error('Unexpected fake Azure DevOps origin')
  if (url.pathname.includes('unreachable')) throw new TypeError('fetch failed')
  const authorization = headers.get('authorization') ?? '', sent = [headers.get('accept'), headers.get('content-type'), headers.get('if-match'), authorization.split(' ')[0], createHash('sha256').update(authorization).digest('hex').slice(0, 8)]
  return new Promise((resolve, reject) => {
    const req = request({ hostname: target.hostname, port: target.port, servername: target.hostname, method: options.method ?? 'GET', signal: options.signal,
      path: `/${url.host}/${encodeURIComponent(sent.map(v => v ?? '').join(' '))}${url.pathname}${url.search}`, headers: options.body === undefined ? {} : { 'content-length': Buffer.byteLength(options.body) } }, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('error', reject)
      res.on('end', () => resolve(new Response([204, 304].includes(res.statusCode) ? null : Buffer.concat(chunks), { status: res.statusCode, headers: Object.entries(res.headers) })))
    })
    req.on('error', reject)
    req.end(options.body)
  })
}
