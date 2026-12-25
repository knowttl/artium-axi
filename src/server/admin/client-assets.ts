import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'
import type { PluginApp } from '../shell.js'

declare module 'fastify' {
  interface FastifyInstance {
    adminAssets: { hydrate: string, stylesheet: string }
  }
}

export function registerAdminClientAssets(app: PluginApp): void {
  function registerFile(name: string, type: string, compress = true) {
    const path = `/admin/assets/${name}`
    const raw = readFileSync(new URL(`./client/${name}`, import.meta.url))
    const gzipped = compress ? gzipSync(raw, { level: 9 }) : null
    const useGzip = gzipped !== null && gzipped.length < raw.length
    const version = createHash('sha256').update(raw).digest('base64url').slice(0, 16)
    const etag = `"${version}"`
    app.get<{ Querystring: { v?: unknown } }>(path, async (request, reply) => {
      reply.header('Vary', 'Accept-Encoding')
      const { v } = request.query
      if (v === undefined || v === version) {
        reply.header('Cache-Control', 'public, max-age=3600').header('ETag', etag)
        if (request.headers['if-none-match'] === etag) return reply.code(304).send()
      } else reply.header('Cache-Control', 'no-store')
      const accept = String(request.headers['accept-encoding'] ?? '')
      if (useGzip && /\bgzip\b/i.test(accept)) {
        return reply.type(type).header('Content-Encoding', 'gzip').send(gzipped)
      }
      return reply.type(type).send(raw)
    })
    return `${path}?v=${version}`
  }

  app.decorate('adminAssets', {
    hydrate: registerFile('hydrate.js', 'application/javascript; charset=utf-8'),
    stylesheet: registerFile('astryx.css', 'text/css; charset=utf-8'),
  })
  for (const weight of [400, 500, 600, 700]) registerFile(`fonts/figtree-${weight}.woff2`, 'font/woff2', false)
  registerFile('fonts/figtree-OFL.txt', 'text/plain; charset=utf-8')
}
