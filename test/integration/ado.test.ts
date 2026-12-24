import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect, test, vi } from 'vitest'
import { decode } from '@toon-format/toon'
import { createApp } from '../../src/server/app.js'
import { createAdoAdapter } from '../../src/server/adapters/ado.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import type { PreparedCall } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { withFakeService } from '../fake-service/fixture.js'
import { FakeTokenTransport, azureTestTenant, azureTestToken } from '../fixtures/azure-token-transport.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

vi.mock('../../src/server/config.js', async importOriginal => ({
  ...await importOriginal<typeof import('../../src/server/config.js')>(), adoPathPrefix: join(process.cwd(), 'libexec/ado-axi'),
}))

async function runPinned(runner: Runner, port: number, call: PreparedCall) {
  return runner.run('hybrid-axi', 'synthetic-user', process.execPath, [
    '--import', fileURLToPath(new URL('../fake-service/ado-transport.mjs', import.meta.url)),
    fileURLToPath(new URL('../../tools/node_modules/@knowttl/ado-axi/dist/bin/ado-axi.js', import.meta.url)), ...call.args,
  ], { ...call.environment, ARTIUM_TEST_ADO_ORIGIN: `https://localhost:${port}` }, call.secrets, call.limits, {}, call.files, undefined, call.pathPrefix)
}

test('ADO pinned binary executes read and write routes and never leaks PAT', async () => {
  await withFakeService(async ({ directory, port, send }) => {
    const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
    const adapter = createAdoAdapter({ getCredential: async () => ({ org: 'synthetic-org', project: 'Synthetic Project', auth: 'pat', token: 'CANARY-ado-pat', allowWrites: true }) })
    const ref = { id: 'synthetic-ado', tool: 'ado-axi' as const, revision: 1 }
    try {
      for (const [args, path] of [
        [['doctor'], '/synthetic-org/_apis/connectionData'],
        [['work-item', 'list'], '/synthetic-org/Synthetic%20Project/_apis/wit/wiql'],
        [['pr', 'list'], '/synthetic-org/Synthetic%20Project/_apis/git/pullrequests'],
        [['work-item', 'create', '--type', 'Task', '--title', 'Synthetic created item'], '/synthetic-org/Synthetic%20Project/_apis/wit/workitems/$Task'],
      ] as const) {
        const call = await adapter.prepare([...args], ref)
        const result = await runPinned(runner, port, call)
        expect(result.exitCode, result.stderr).toBe(0)
        expect(result.stdout + result.stderr).not.toContain('CANARY-ado-pat')
        expect(decode(result.stdout)).toBeDefined()
        expect(JSON.parse(await send('/__evidence')).requests.some((r: { path: string }) => r.path === path)).toBe(true)
      }
    } finally {
      await runner.shutdown()
    }
  })
})

test('ADO write-gate blocks writes when disabled and Entra auth acquires cached token', async () => {
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  await withFakeService(async ({ directory }) => {
    const db = openStore(join(directory, 'artium.db'), provider)
    await seedToolUser(db)
    db.exec("UPDATE tools SET enabled = 1 WHERE name = 'ado-axi'")
    const store = createCredentialStore(db, provider)
    store.replaceCredential('ado-axi', { org: 'synthetic-org', auth: 'pat', token: 'CANARY-ado-pat' }, 0, 'synthetic-development-user', Date.now())
    const network = new FakeTokenTransport()
    network.response = { access_token: azureTestToken, token_type: 'Bearer', expires_in: 3600 }
    const cache = new AzureTokenCache(network)
    const adapter = createAdoAdapter(new EmbeddedSecretSource(store), cache)
    const app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db, Date.now, () => {}),
      adapters: [adapter], resolver: new SharedIdentityResolver(store, db), credentialStore: store, environment: {} })
    const headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }
    try {
      const denied = await app.inject({ method: 'POST', url: '/v1/tools/ado-axi/run', headers,
        payload: { args: ['work-item', 'create', '--type', 'Task', '--title', 'Blocked'] } })
      expect(denied.statusCode).toBe(400)
      expect(denied.json().error.code).toBe('FLAG_BLOCKED')
      // Entra service principal credential prepares with token cache
      const entraAdapter = createAdoAdapter({ getCredential: async () => ({
        org: 'synthetic-org', auth: 'client-secret', tenantId: azureTestTenant,
        clientId: '22222222-2222-4222-8222-222222222222', clientSecret: 'CANARY-sp-secret',
      }) }, cache)
      const call = await entraAdapter.prepare(['doctor'], { id: 'sp', tool: 'ado-axi', revision: 1 })
      expect(call.secrets.length).toBeGreaterThan(0)
      expect(network.requests.length).toBe(1)
    } finally {
      await app.close()
      db.close()
    }
  })
})
