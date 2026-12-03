import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createServer } from 'node:tls'
import ts from 'typescript'
import { beforeAll, afterAll, expect, vi } from 'vitest'
import { createTestCertificates } from '../fake-service/certificates.js'
import { passwordDefaults } from '../../src/server/config.js'
import { ensureAdminClient } from './admin-client.js'

const appAssetTargets = new Set([
  resolve('src/server/app.ts'),
  resolve('src/server/admin/client-assets.ts'),
])
const resolutionOptions = { moduleResolution: ts.ModuleResolutionKind.NodeNext, resolveJsonModule: true, allowJs: true }

function fileReachesApp(entryPath: string): boolean {
  const visited = new Set<string>()
  const queue = [resolve(entryPath)]
  while (queue.length > 0) {
    const current = queue.pop()!
    if (appAssetTargets.has(current)) return true
    if (visited.has(current) || !existsSync(current)) continue
    visited.add(current)
    for (const imported of ts.preProcessFile(readFileSync(current, 'utf8'), true, true).importedFiles) {
      if (!imported.fileName.startsWith('.')) continue
      const resolved = ts.resolveModuleName(imported.fileName, current, resolutionOptions, ts.sys).resolvedModule
      const dependency = resolved?.resolvedFileName ?? resolve(dirname(current), imported.fileName)
      if (!visited.has(dependency)) queue.push(dependency)
    }
  }
  return false
}

Object.assign(passwordDefaults, { memoryCost: 1024, timeCost: 1 })

const transport = vi.hoisted(() => ({ port: 0, ca: '', sockets: new WeakSet<object>(),
  local: (host: string) => ['localhost', '127.0.0.1', '::1', '[::1]'].includes(host) }))

// Redirect only non-loopback preflight connections. Existing local transport
// fixtures keep their real DNS, TCP and certificate verification behavior.
vi.mock('node:dns/promises', async importOriginal => {
  const original = await importOriginal<typeof import('node:dns/promises')>()
  return { ...original, lookup: vi.fn((host, options) => transport.local(host)
    ? original.lookup(host, options) : Promise.resolve([{ address: '127.0.0.1', family: 4 }])) }
})
vi.mock('node:net', async importOriginal => {
  const original = await importOriginal<typeof import('node:net')>()
  return { ...original, connect: vi.fn((options: import('node:net').NetConnectOpts) => {
    if (!('host' in options) || !options.host || transport.local(options.host)) return original.connect(options)
    const socket = original.connect({ host: '127.0.0.1', port: transport.port })
    transport.sockets.add(socket)
    return socket
  }) }
})
vi.mock('node:tls', async importOriginal => {
  const original = await importOriginal<typeof import('node:tls')>()
  return { ...original, connect: vi.fn((options: import('node:tls').ConnectionOptions) => original.connect(
    options.socket && transport.sockets.has(options.socket)
      ? { ...options, servername: 'localhost', ca: transport.ca } : options)) }
})

let directory: string
let server: ReturnType<typeof createServer>
beforeAll(async () => {
  const filepath = expect.getState().testPath
  if (!filepath || fileReachesApp(filepath)) ensureAdminClient()
  directory = mkdtempSync(join(tmpdir(), 'artium-preflight-transport-'))
  if (process.env.ARTIUM_TEST_PREBUILT_CERTS) cpSync(process.env.ARTIUM_TEST_PREBUILT_CERTS, directory, { recursive: true })
  else createTestCertificates(directory, ['localhost'])
  transport.ca = readFileSync(join(directory, 'ca.crt'), 'utf8')
  server = createServer({ key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) })
  server.on('tlsClientError', () => {})
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  transport.port = (server.address() as { port: number }).port
})
afterAll(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
  rmSync(directory, { recursive: true, force: true })
})
