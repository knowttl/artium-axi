import type Database from 'better-sqlite3'
import type { CredentialStore, SecretSource } from '../store/db.js'
import type { SshHosts } from '../store/ssh-hosts.js'
import { createAdoAdapter } from './ado.js'
import { createAwxAdapter } from './awx.js'
import { createAzAdapter } from './az.js'
import type { AzureTokenCache } from './azure-token-cache.js'
import { createBeyondtrustAdapter } from './beyondtrust.js'
import { createCheckpointAdapter } from './checkpoint.js'
import { createFalconAdapter } from './falcon.js'
import { createGhAdapter } from './gh.js'
import { createGiteaAdapter } from './gitea.js'
import { createHaAdapter } from './ha.js'
import { createHybridAdapter } from './hybrid.js'
import { createKubernetesAdapter } from './kubernetes.js'
import { createLdapAdapter } from './ldap.js'
import { createMgAdapter } from './mg.js'
import { createProxmoxAdapter } from './proxmox.js'
import { createRestAdapter } from './rest.js'
import { createShodanAdapter } from './shodan.js'
import { createSshAdapter } from './ssh.js'
import { createTechnitiumAdapter } from './technitium.js'
import { createTenableAdapter } from './tenable.js'
import { createUnifiAdapter } from './unifi.js'
import { createVectraAdapter } from './vectra.js'
import type { Adapter } from './types.js'

export interface ServerAdapterDependencies {
  db: Database.Database; store: Pick<CredentialStore, 'listInstances' | 'readCredential'>; sshHosts: SshHosts; source: SecretSource; environment: NodeJS.ProcessEnv
  azureTokens: AzureTokenCache; toolLog: (tool: string, file?: string) => string; vectraWriteLog: string; kubernetesRequests: string
}
/** Every adapter the server runs, in the server's order. The offline access export builds the same set to classify calls, and never runs a tool. */
export async function createServerAdapters(d: ServerAdapterDependencies): Promise<Adapter<unknown>[]> {
  const { source, toolLog } = d
  return [createSshAdapter(d.sshHosts, toolLog('ssh-axi')), createFalconAdapter(source, toolLog('falcon-axi')), createVectraAdapter(source, d.vectraWriteLog),
    createAzAdapter(source, toolLog('az-axi'), d.azureTokens), createMgAdapter(source, toolLog('mg-axi')), createLdapAdapter(source),
    createAdoAdapter(source, d.azureTokens), createGhAdapter(source), createTechnitiumAdapter(source, toolLog('technitium-axi')),
    createHaAdapter(source, toolLog('ha-axi')), createRestAdapter(d.db, d.store, d.environment, source), createShodanAdapter(source),
    createAwxAdapter(source), createTenableAdapter(source, toolLog('tenable-axi')), createHybridAdapter(source, toolLog('hybrid-axi')),
    createBeyondtrustAdapter(source, toolLog('beyondtrust-axi')), createCheckpointAdapter(source, toolLog('checkpoint-axi')),
    createUnifiAdapter(source, toolLog('unifi-axi')), createProxmoxAdapter(source, toolLog('proxmox-axi')),
    createGiteaAdapter(source, toolLog('gitea-axi')), await createKubernetesAdapter(source, undefined, d.kubernetesRequests)]
}
