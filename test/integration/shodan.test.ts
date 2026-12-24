import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test, vi } from 'vitest'
import { createShodanAdapter } from '../../src/server/adapters/shodan.js'
import { toolPaths } from '../../src/server/config.js'
import { Runner } from '../../src/server/runner/runner.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { withFakeService } from '../fake-service/fixture.js'

function writeShodanBootstrap(directory: string, port: number) {
  const bootstrap = join(directory, 'shodan-fake-route.mjs')
  writeFileSync(bootstrap, `import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'
const request = https.request
https.request = (url, options, callback) => {
  if (url.origin !== 'https://api.shodan.io') throw new Error('Unexpected endpoint')
  return request(new URL(url.pathname + url.search, ${JSON.stringify(`https://localhost:${port}`)}), options, callback)
}
syncBuiltinESMExports()
`)
  return bootstrap
}

test('Shodan packaged reads and credit-spending queries route through managed profile without leaking API key', async () => {
  const packageRoot = process.env.SHODAN_AXI_PACKAGE_DIR ?? join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi')
  await withFakeService(async ({ directory, port, send }) => {
    const bootstrap = writeShodanBootstrap(directory, port)
    const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
    const previousPath = toolPaths['shodan-axi']
    Object.assign(toolPaths, { 'shodan-axi': join(packageRoot, 'bin/shodan-axi.js') })
    try {
      const adapter = createShodanAdapter({
        getCredential: async () => ({ auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key', queries: { maxQueryCredits: 2 } }),
      })
      for (const [args, path] of [
        [['host', '192.0.2.1'], '/shodan/host/192.0.2.1'],
        [['scan', 'protocols'], '/shodan/protocols'],
        [['search', 'port:443', '--allow-operation', 'OP-003', '--query-credit-budget', '1'], '/shodan/host/search'],
      ] as const) {
        const call = await adapter.prepare([...args, '--json'], { id: 'synthetic-credential', tool: 'shodan-axi', revision: 1 })
        const result = await runner.run('shodan-axi', 'synthetic-user', call.executable, ['--import', bootstrap, ...call.args], call.environment, call.secrets, { ...call.limits, publicContent: call.publicContent }, {}, call.files)
        expect(result.exitCode, result.stderr).toBe(0)
        expect(result.stdout + result.stderr).not.toContain('CANARY-')
        expect(JSON.parse(await send('/__evidence')).requests.some((r: { path: string }) => r.path === path)).toBe(true)
      }
    } finally {
      await runner.shutdown()
      Object.assign(toolPaths, { 'shodan-axi': previousPath })
    }
  })
})

test('Shodan write and export commands are gated before loading credentials when disabled', async () => {
  const getCredential = vi.fn(async () => ({ auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }))
  const adapter = createShodanAdapter({ getCredential })
  const ref = { id: 'synthetic-credential', tool: 'shodan-axi' as const, revision: 1 }
  expect(adapter.classify(['alert', 'create', '--name', 'x', '--ip', '192.0.2.1']).effect).toBe('write')
  await expect(adapter.prepare(['host', '192.0.2.1', '--api-key', 'CANARY-supplied'], ref)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(getCredential).not.toHaveBeenCalled()
})
