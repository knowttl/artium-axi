import { dirname, join, resolve } from 'node:path'
import { createApp } from './app.js'
import { errorDiagnostic } from './error-diagnostic.js'
import { createFalconAdapter } from './adapters/falcon.js'
import { createVectraAdapter } from './adapters/vectra.js'
import { createAzAdapter } from './adapters/az.js'
import { createMgAdapter } from './adapters/mg.js'
import { createLdapAdapter } from './adapters/ldap.js'
import { createAdoAdapter } from './adapters/ado.js'
import { createGhAdapter } from './adapters/gh.js'
import { createAwxAdapter } from './adapters/awx.js'
import { createTenableAdapter } from './adapters/tenable.js'
import { createHybridAdapter } from './adapters/hybrid.js'
import { createBeyondtrustAdapter } from './adapters/beyondtrust.js'
import { createCheckpointAdapter } from './adapters/checkpoint.js'
import { createTechnitiumAdapter } from './adapters/technitium.js'
import { createHaAdapter } from './adapters/ha.js'
import { createRestAdapter } from './adapters/rest.js'
import { createShodanAdapter } from './adapters/shodan.js'
import { createProxmoxAdapter } from './adapters/proxmox.js'
import { createUnifiAdapter } from './adapters/unifi.js'
import { createGiteaAdapter } from './adapters/gitea.js'
import { createKubernetesAdapter } from './adapters/kubernetes.js'
import { retainKubernetesRequests } from './runner/kubernetes-requests.js'
import { createSshAdapter } from './adapters/ssh.js'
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
  log('info', 'startup', { version: cliVersion, port: serverDefaults.port,
    adapterCount: Object.keys(toolManifests).length, auditStream: process.env.ARTIUM_AXI_AUDIT_STDOUT === '1' })
  checkAuthSettings(process.env)
  const trustedCa = loadTrustedCa()
  installTrustedCa(trustedCa)
  const database = resolve(process.env.ARTIUM_AXI_DATABASE_FILE ?? serverDefaults.database)
  const release = acquireMaintenanceLock(database)
  let db: ReturnType<typeof openStore> | undefined
  let runner: Runner | undefined
  try {
    const key = new EnvironmentKeyProvider().getKey()
    const provider = { getKey: () => key }
    db = openStore(database, provider)
    saveMasterKey(database, key)
    await bootstrapAdministrator(db)
    const connection = db
    const store = createCredentialStore(db, provider)
    runner = await Runner.create(serverDefaults.temporaryDirectory, trustedCa)
    const audit = new Audit(db)
    if (migrateAdoApiWritePaths(db, audit)) log('info', 'migrated-ado-api-write-paths')
    const keyVaults = new KeyVaultSecrets(new KeyVaults(db, provider))
    const source = new EmbeddedSecretSource(store, keyVaults)
    const kubernetesRequests = join(dirname(database), 'tool-logs', 'kubernetes-axi', 'workflow')
    const azureTokens = new AzureTokenCache()
    const writeLog = join(dirname(database), 'tool-logs', 'vectra-axi', 'writes.log')
    try { initializeNativeWriteLog(writeLog) }
    catch { log('error', 'retention', { code: 'AUDIT_UNAVAILABLE', target: 'vectra-axi-initialize' }) }
    const sshHosts = new SshHosts(db, provider)
    const app = createApp({ db, audit, runner, credentialStore: store, sshHosts, keyVaults,
      sshExecution: { provider, writeLog: join(dirname(database), 'tool-logs', 'ssh-axi', 'writes.log') },
      providerCredentials: new ProviderCredentials(db, provider), resolver: new SharedIdentityResolver(store, db),
      adapters: [createSshAdapter(sshHosts, join(dirname(database), 'tool-logs', 'ssh-axi', 'writes.log')),
        createFalconAdapter(source, join(dirname(database), 'tool-logs', 'falcon-axi', 'writes.log')),
        createVectraAdapter(source, writeLog),
        createAzAdapter(source, join(dirname(database), 'tool-logs', 'az-axi', 'writes.log'), azureTokens),
        createMgAdapter(source, join(dirname(database), 'tool-logs', 'mg-axi', 'writes.log')),
        createLdapAdapter(source), createAdoAdapter(source, azureTokens), createGhAdapter(source),
        createTechnitiumAdapter(source, join(dirname(database), 'tool-logs', 'technitium-axi', 'writes.log')),
        createHaAdapter(source, join(dirname(database), 'tool-logs', 'ha-axi', 'writes.log')),
        createRestAdapter(db, store, process.env, source),
        createShodanAdapter(source),
        createAwxAdapter(source), createTenableAdapter(source, join(dirname(database), 'tool-logs', 'tenable-axi', 'writes.log')),
        createHybridAdapter(source, join(dirname(database), 'tool-logs', 'hybrid-axi', 'writes.log')),
        createBeyondtrustAdapter(source, join(dirname(database), 'tool-logs', 'beyondtrust-axi', 'writes.log')),
        createCheckpointAdapter(source, join(dirname(database), 'tool-logs', 'checkpoint-axi', 'writes.log')),
        createUnifiAdapter(source, join(dirname(database), 'tool-logs', 'unifi-axi', 'writes.log')),
        createProxmoxAdapter(source, join(dirname(database), 'tool-logs', 'proxmox-axi', 'writes.log')),
        createGiteaAdapter(source, join(dirname(database), 'tool-logs', 'gitea-axi', 'writes.log')), await createKubernetesAdapter(source, undefined, kubernetesRequests)] })
    const maintain = async () => {
      try { await retainKubernetesRequests(kubernetesRequests) }
      catch { log('error', 'retention', { code: 'AUDIT_UNAVAILABLE', target: 'kubernetes-axi' }) }
      try { audit.maintain() }
      catch { log('error', 'retention', { code: 'AUDIT_UNAVAILABLE', target: 'audit' }) }
      try { retainNativeWriteLog(writeLog) }
      catch { log('error', 'retention', { code: 'AUDIT_UNAVAILABLE', target: 'vectra-axi-writes' }) }
      for (const tool of ['az-axi', 'mg-axi', 'vectra-axi', 'falcon-axi', 'beyondtrust-axi'] as const) {
        try { await retainRunJournals(join(dirname(database), 'tool-logs', tool, 'writes.log'), tool) }
        catch { log('error', 'retention', { code: 'AUDIT_UNAVAILABLE', target: tool }) }
      }
    }
    await maintain()
    const retention = setInterval(() => { void maintain() }, 24 * 60 * 60 * 1000)
    retention.unref()
    app.addHook('onClose', async () => {
      clearInterval(retention); connection.close(); release()
      log('info', 'shutdown')
    })
    await app.listen({ host: serverDefaults.host, port: serverDefaults.port })
    log('info', 'listening', { port: serverDefaults.port })
    const shutdown = () => { void app.close().catch(error => {
      log('error', 'shutdown', { code: 'INTERNAL_ERROR', ...errorDiagnostic(error) })
      process.exitCode = 1
    }) }
    process.once('SIGTERM', shutdown)
    process.once('SIGINT', shutdown)
  } catch (error) {
    await runner?.shutdown()
    if (db?.open) db.close()
    release()
    throw error
  }
}

main().catch(error => {
  log('error', 'startup', { code: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR', ...errorDiagnostic(error) })
  process.exitCode = 1
})
