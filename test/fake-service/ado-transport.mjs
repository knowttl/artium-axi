import { request } from 'node:https'

function requestAdo(url, options) {
  // Node fetch rewrites Host to the redirected destination. Use HTTPS directly
  // so the fake service sees the original ADO host and still verifies its CA.
  const target = new URL(process.env.ARTIUM_TEST_ADO_ORIGIN)
  target.pathname = url.pathname
  target.search = url.search
  return new Promise((resolve, reject) => {
    const req = request(target, {
      servername: target.hostname,
      method: options?.method, signal: options?.signal, headers: { ...options?.headers, host: url.host,
        ...(options?.body !== undefined ? { 'content-length': Buffer.byteLength(options.body) } : {}) },
    }, res => {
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

globalThis.fetch = async (input, options) => {
  const url = new URL(input)
  if (url.protocol !== 'https:' || !['dev.azure.com', 'vsrm.dev.azure.com', 'vssps.dev.azure.com', 'almsearch.dev.azure.com'].includes(url.hostname)) {
    throw new Error('Unexpected fake Azure DevOps origin')
  }
  const response = await requestAdo(url, options)
  const location = response.headers.get('location')
  if (url.hostname === 'dev.azure.com' && (options?.method ?? 'GET') === 'GET' && (options?.redirect ?? 'follow') === 'follow'
    && response.status === 302 && location?.startsWith('https://artifacts.dev.azure.com/')) {
    return requestAdo(new URL(location))
  }
  return response
}
