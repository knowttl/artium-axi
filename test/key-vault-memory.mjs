import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

execFileSync(process.execPath, ['scripts/build.mjs'], { cwd: fileURLToPath(new URL('..', import.meta.url)), stdio: 'ignore' })
const built = path => import(new URL(`../dist/${path}.js`, import.meta.url).href)
const { KeyVaultSecrets } = await built('src/server/key-vault')
const { openStore } = await built('src/server/store/db')
const { EnvironmentKeyProvider } = await built('src/server/store/key-provider')
const { KeyVaults } = await built('src/server/store/key-vaults')
const { FakeTokenTransport, azureTestTenant } = await built('test/fixtures/azure-token-transport')

test('refuses fetched values when scratch storage is on disk', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-key-vault-memory-'))
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(directory, 'artium.db'), provider)
  try {
    const vaults = new KeyVaults(db, provider)
    vaults.save('main', { url: 'https://synthetic-vault.vault.azure.net', tenantId: azureTestTenant,
      clientId: '22222222-2222-4222-8222-222222222222', auth: 'secret', clientSecret: 'CANARY-vault-client-secret' }, null)
    const secrets = new KeyVaultSecrets(vaults, { network: new FakeTokenTransport(),
      fetch: async () => Response.json({ value: 'CANARY-fetched-private-key' }), filesystemType: () => 0xef53 })
    await assert.rejects(async () => secrets.resolve({ privateKey: 'keyvault:main/client-key' }),
      { code: 'KEY_VAULT_FAILED', message: /Key Vault "main", secret "client-key": .*memory-backed/ })
  } finally {
    db.close()
    rmSync(directory, { recursive: true, force: true })
  }
})
