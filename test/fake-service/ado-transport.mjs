import { request } from 'node:https'

function fetchAdo(input, options, redirects = 0) {
  const url = new URL(input)
  if (url.protocol !== 'https:' || !['dev.azure.com', 'vsrm.dev.azure.com', 'vssps.dev.azure.com', 'almsearch.dev.azure.com', 'artifacts.dev.azure.com'].includes(url.hostname)) {
    throw new Error('Unexpected fake Azure DevOps origin')
  }
  // Node fetch rewrites Host to the redirected destination. Use HTTPS directly
  // so the fake service sees the original ADO host and still verifies its CA.
  const target = new URL(url.pathname + url.search, process.env.ARTIUM_TEST_ADO_ORIGIN)
  return new Promise((resolve, reject) => {
    const req = request(target, {
      servername: target.hostname,
      method: options?.method, signal: options?.signal, headers: { ...options?.headers, host: url.host,
        ...(options?.body !== undefined ? { 'content-length': Buffer.byteLength(options.body) } : {}) },
    }, res => {
      const location = res.headers.location
      if (location && [301, 302, 303, 307, 308].includes(res.statusCode) && options?.redirect !== 'manual') {
        res.resume()
        if (options?.redirect === 'error' || redirects === 20 || (options?.method ?? 'GET') !== 'GET') {
          return reject(new TypeError('Fake Azure DevOps redirect refused'))
        }
        const next = new URL(location, url)
        const headers = new Headers(options?.headers)
        if (next.origin !== url.origin) headers.delete('authorization')
        return resolve(fetchAdo(next, { ...options, headers: Object.fromEntries(headers) }, redirects + 1))
      }
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('error', reject)
      res.on('end', () => resolve(new Response(Buffer.concat(chunks), {
        status: res.statusCode, headers: Object.entries(res.headers).flatMap(([name, value]) =>
          value === undefined ? [] : Array.isArray(value) ? value.map(item => [name, item]) : [[name, value]]),
      })))
    })
    req.on('error', reject)
    req.end(options?.body)
  })
}

globalThis.fetch = fetchAdo
