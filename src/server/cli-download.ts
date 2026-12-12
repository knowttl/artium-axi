import { createHash } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import type { PluginApp } from './shell.js'
import { cliVersion } from '../shared/version.js'

let cachedBundle: { mtimeNs: bigint, size: bigint, bundle: Buffer, digest: string } | undefined

export function registerCliDownload(app: PluginApp) {
  const bundlePath = new URL('../../cli/artium-axi.mjs', import.meta.url)
  const loadBundle = () => {
    const info = statSync(bundlePath, { bigint: true })
    if (cachedBundle && cachedBundle.mtimeNs === info.mtimeNs && cachedBundle.size === info.size) return cachedBundle
    const bundle = readFileSync(bundlePath)
    return (cachedBundle = { mtimeNs: info.mtimeNs, size: info.size, bundle, digest: createHash('sha256').update(bundle).digest('hex') })
  }
  for (const checksum of [false, true]) {
    app.get(`/cli/artium-axi.mjs${checksum ? '.sha256' : ''}`, async (_request, reply) => {
      const { bundle, digest } = loadBundle()
      reply.header('X-Artium-Cli-Version', cliVersion).header('X-Artium-Cli-Sha256', digest).header('Cache-Control', 'no-cache')
        .type(checksum ? 'text/plain; charset=utf-8' : 'text/javascript; charset=utf-8')
        .header('Content-Disposition', `attachment; filename="artium-axi.mjs${checksum ? '.sha256' : ''}"`)
      return checksum ? `${digest}  artium-axi.mjs\n` : bundle
    })
  }
}
