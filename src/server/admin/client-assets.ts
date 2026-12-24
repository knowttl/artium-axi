import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'
import { reauthCompleteMessage } from '../../views/reauth.js'
import type { PluginApp } from '../shell.js'

declare module 'fastify' {
  interface FastifyInstance {
    adminAssets: { hydrate: string, stylesheet: string, reauth: string }
  }
}

const fingerprint = (raw: Buffer | string) => createHash('sha256').update(raw).digest('base64url').slice(0, 16)

export function registerAdminClientAssets(app: PluginApp): void {
  function registerFile(name: string, type: string, compress = true) {
    const path = `/admin/assets/${name}`
    const raw = readFileSync(new URL(`./client/${name}`, import.meta.url))
    const gzipped = compress ? gzipSync(raw, { level: 9 }) : null
    const useGzip = gzipped !== null && gzipped.length < raw.length
    const version = fingerprint(raw)
    const etag = `"${version}"`
    app.get(path, async (request, reply) => {
      reply.header('Cache-Control', 'public, max-age=3600').header('ETag', etag).header('Vary', 'Accept-Encoding')
      if (request.headers['if-none-match'] === etag) return reply.code(304).send()
      const accept = String(request.headers['accept-encoding'] ?? '')
      if (useGzip && /\bgzip\b/i.test(accept)) {
        return reply.type(type).header('Content-Encoding', 'gzip').send(gzipped)
      }
      return reply.type(type).send(raw)
    })
    return `${path}?v=${version}`
  }

  const reauth = `window.opener?.postMessage('${reauthCompleteMessage}', location.origin);`
  const reauthPath = '/admin/assets/reauth-complete.js'
  app.get(reauthPath, async (_req, reply) => reply.type('application/javascript').send(reauth))
  app.decorate('adminAssets', {
    hydrate: registerFile('hydrate.js', 'application/javascript; charset=utf-8'),
    stylesheet: registerFile('astryx.css', 'text/css; charset=utf-8'),
    reauth: `${reauthPath}?v=${fingerprint(reauth)}`,
  })
  for (const weight of [400, 500, 600, 700]) registerFile(`fonts/figtree-${weight}.woff2`, 'font/woff2', false)
  registerFile('fonts/figtree-OFL.txt', 'text/plain; charset=utf-8')
}
