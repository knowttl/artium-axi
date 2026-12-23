import { dirname, join, resolve } from 'node:path'
import { createApp } from './app.js'
import { errorDiagnostic } from './error-diagnostic.js'
import { createServerAdapters } from './adapters/all.js'
import { retainKubernetesRequests } from './runner/kubernetes-requests.js'
import { SshHosts } from './store/ssh-hosts.js'
import { AzureTokenCache } from './adapters/azure-token-cache.js'
import { initializeNativeWriteLog, retainNativeWriteLog } from './adapters/native-log.js'
import { retainRunJournals } from './adapters/run-journal.js'
import { Audit } from './audit/audit.js'
import { checkAuthSettings } from './auth/settings.js'
import { bootstrapAdministrator } from './auth/bootstrap.js'
import { serverDefaults } from './config.js'
import { SharedIdentityResolver } from './policy/identity-resolver.js'
import { migrateAdoApiWritePaths } from './policy/raw-api-env-migration.js'
import { Runner } from './runner/runner.js'
import { createCredentialStore, openStore } from './store/db.js'
import { ProviderCredentials } from './store/provider-credentials.js'
import { EmbeddedSecretSource } from './store/secret-source.js'
import { KeyVaults } from './store/key-vaults.js'
import { KeyVaultSecrets } from './key-vault.js'
import { EnvironmentKeyProvider, saveMasterKey } from './store/key-provider.js'
import { acquireMaintenanceLock } from './store/maintenance-lock.js'
import { ArtiumError } from '../shared/errors.js'
import { cliVersion } from '../shared/version.js'
import { log } from './log.js'
import { toolManifests } from '../shared/tool-manifests.js'
import { installTrustedCa, loadTrustedCa } from './trusted-ca.js'

async function main() {
  log('info', 'startup', { version: cliVersion, port: serverDefaults.port, adapterCount: Object.keys(toolManifests).length, auditStream: process.env.ARTIUM_AXI_AUDIT_STDOUT === '1' })
  checkAuthSettings(process.env)
  const trustedCa = loadTrustedCa(); installTrustedCa(trustedCa)
  const database = resolve(process.env.ARTIUM_AXI_DATABASE_FILE ?? serverDefaults.database), release = acquireMaintenanceLock(database)
  let db: ReturnType<typeof openStore> | undefined, runner: Runner | undefined
  try {
    const key = new EnvironmentKeyProvider().getKey(), provider = { getKey: () => key }
    db = openStore(database, provider); saveMasterKey(database, key); await bootstrapAdministrator(db)
    const connection = db, store = createCredentialStore(db, provider), audit = new Audit(db)
    runner = await Runner.create(serverDefaults.temporaryDirectory, trustedCa)
    if (migrateAdoApiWritePaths(db, audit)) log('info', 'migrated-ado-api-write-paths')
    const keyVaults = new KeyVaultSecrets(new KeyVaults(db, provider)), source = new EmbeddedSecretSource(store, keyVaults)
    const toolLog = (tool: string, file = 'writes.log') => join(dirname(database), 'tool-logs', tool, file)
    const kubernetesRequests = toolLog('kubernetes-axi', 'workflow'), azureTokens = new AzureTokenCache(), writeLog = toolLog('vectra-axi')
    try { initializeNativeWriteLog(writeLog) } catch { log('error', 'retention', { code: 'AUDIT_UNAVAILABLE', target: 'vectra-axi-initialize' }) }
    const sshHosts = new SshHosts(db, provider)
    const app = createApp({
      db, audit, runner, credentialStore: store, sshHosts, keyVaults,
      sshExecution: { provider, writeLog: toolLog('ssh-axi') }, providerCredentials: new ProviderCredentials(db, provider), resolver: new SharedIdentityResolver(store, db),
      adapters: await createServerAdapters({ db, store, sshHosts, source, environment: process.env, azureTokens, toolLog, vectraWriteLog: writeLog, kubernetesRequests }),
      accessBackup: { databaseFile: database, keyProvider: provider },
    })
    const safe = async (target: string, fn: () => unknown) => { try { await fn() } catch { log('error', 'retention', { code: 'AUDIT_UNAVAILABLE', target }) } }
    const maintain = async () => {
      await safe('kubernetes-axi', () => retainKubernetesRequests(kubernetesRequests))
      await safe('audit', () => audit.maintain())
      await safe('vectra-axi-writes', () => retainNativeWriteLog(writeLog))
      for (const tool of ['az-axi', 'mg-axi', 'vectra-axi', 'falcon-axi', 'beyondtrust-axi'] as const) await safe(tool, () => retainRunJournals(toolLog(tool), tool))
    }
    await maintain()
    const retention = setInterval(() => { void maintain() }, 24 * 60 * 60 * 1000).unref()
    app.addHook('onClose', async () => { clearInterval(retention); connection.close(); release(); log('info', 'shutdown') })
    await app.listen({ host: serverDefaults.host, port: serverDefaults.port })
    log('info', 'listening', { port: serverDefaults.port })
    const shutdown = () => { void app.close().catch(error => { log('error', 'shutdown', { code: 'INTERNAL_ERROR', ...errorDiagnostic(error) }); process.exitCode = 1 }) }
    process.once('SIGTERM', shutdown); process.once('SIGINT', shutdown)
  } catch (error) { await runner?.shutdown(); if (db?.open) db.close(); release(); throw error }
}

main().catch(error => { log('error', 'startup', { code: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR', ...errorDiagnostic(error) }); process.exitCode = 1 })
