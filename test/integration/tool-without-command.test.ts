import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, onTestFinished, test, vi } from 'vitest'
import { createHaAdapter } from '../../src/server/adapters/ha.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { createTestCertificates } from '../fake-service/certificates.js'
import { homeAssistantController } from '../fake-service/home-assistant.js'
import { runInProcessCli } from '../fixtures/in-process-cli.js'
import { seedToolUser } from '../fixtures/tokens.js'

test('a signed-in user who names a tool without a home command gets its help, and the vendor receives nothing', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-without-command-')), requests: string[] = []
  onTestFinished(() => rmSync(directory, { recursive: true, force: true }))
  createTestCertificates(directory, ['localhost'])
  const controller = homeAssistantController(event => { requests.push(`${event.method} ${event.path}`) })
  const vendor = createServer({ key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) },
    (req, res) => { if (!controller(req, res, new URL(req.url!, 'https://localhost'))) { requests.push(`${req.method} ${req.url}`); res.writeHead(404).end('{}') } })
  vendor.on('upgrade', (req, socket, head) => { if (!controller.upgrade(req, socket, head)) socket.destroy() })
  await new Promise<void>(resolve => vendor.listen(0, '127.0.0.1', resolve))
  onTestFinished(() => new Promise<void>(resolve => { vendor.close(() => resolve()); vendor.closeAllConnections() }))

  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(directory, 'artium.db'), provider), store = createCredentialStore(db, provider)
  onTestFinished(() => { db.close() })
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'ha-axi'")
  store.replaceCredential('ha-axi', { origin: `https://localhost:${(vendor.address() as AddressInfo).port}`, token: 'CANARY-ha-token' }, 0, 'synthetic-development-user', Date.now())
  const adapter = createHaAdapter(new EmbeddedSecretSource(store)), prepare = adapter.prepare.bind(adapter)
  vi.spyOn(adapter, 'prepare').mockImplementation(async (...args) => {
    const call = await prepare(...args)
    return { ...call, args: [join(process.cwd(), 'tools/node_modules/@knowttl/ha-axi/dist/cli.js'), ...call.args.slice(1)] }
  })
  const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
  const app = createApp({ db, runner, audit: new Audit(db, Date.now, () => {}), adapters: [adapter], credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} })
  onTestFinished(async () => { await app.close() })

  const home = join(directory, 'home'), passwordFile = join(home, 'password')
  mkdirSync(home, { mode: 0o700 })
  writeFileSync(passwordFile, 'CANARY-local-password', { mode: 0o600 })
  const env = { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, 'cfg'), ARTIUM_AXI_URL: await app.listen({ host: '127.0.0.1', port: 0 }), ARTIUM_AXI_TEST_HTTP: '1' }
  const cli = (...args: string[]) => runInProcessCli(args, { env })
  expect((await cli('login', '--username', 'synthetic-user', '--password-file', passwordFile)).code).toBe(0)

  const help = await cli('ha-axi', '--help')
  expect(help.code, help.stdout).toBe(0)
  expect(help.stdout).toContain('commands[')
  const bare = await cli('ha-axi')
  expect({ code: bare.code, stdout: bare.stdout, requests }).toEqual({ code: 0, stdout: help.stdout, requests: [] })

  const live = await cli('ha-axi', 'status')
  expect(live.code, live.stdout).toBe(0)
  expect(requests).toEqual(['GET /api/config'])
})
