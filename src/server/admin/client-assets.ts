import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'
import type { PluginApp } from '../shell.js'

const figtree = [400, 500, 600, 700].map(weight => ({ name: `fonts/figtree-${weight}.woff2`, type: 'font/woff2', compress: false }))
const assets = [
  { name: 'hydrate.js', type: 'application/javascript; charset=utf-8', compress: true },
  { name: 'astryx.css', type: 'text/css; charset=utf-8', compress: true },
  ...figtree,
  { name: 'fonts/figtree-OFL.txt', type: 'text/plain; charset=utf-8', compress: true },
]

export function registerAdminClientAssets(app: PluginApp): void {
  for (const { name, type, compress } of assets) {
    const raw = readFileSync(new URL(`./client/${name}`, import.meta.url))
    const gzipped = compress ? gzipSync(raw, { level: 9 }) : null
    const useGzip = gzipped !== null && gzipped.length < raw.length
    const etag = `"${createHash('sha256').update(raw).digest('base64url').slice(0, 16)}"`
    app.get(`/admin/assets/${name}`, async (request, reply) => {
      reply.header('Cache-Control', 'public, max-age=3600').header('ETag', etag).header('Vary', 'Accept-Encoding')
      if (request.headers['if-none-match'] === etag) return reply.code(304).send()
      const accept = String(request.headers['accept-encoding'] ?? '')
      if (useGzip && /\bgzip\b/i.test(accept)) {
        return reply.type(type).header('Content-Encoding', 'gzip').send(gzipped)
      }
      return reply.type(type).send(raw)
    })
  }
}
