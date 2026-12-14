import type { INetworkModule } from '@azure/msal-node'
import inventory from '../../../tools/inventories/az-axi.json' with { type: 'json' }
import { ArtiumError, errors } from '../../shared/errors.js'
import { safeDiagnostic } from '../health/diagnostic.js'
import { azureAudiences, azureCredentialSchema, mintAzureToken, type AzureCredential, type AzureResource, type AzureToken } from './azure-tokens.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'

export interface AzureTokenIdentity { id: string; revision: number; credential: AzureCredential; trust?: readonly CredentialTrust[] }
export interface AzureResourcePlan { required: readonly AzureResource[]; optional: readonly AzureResource[] }

export function azureCommandResources(command: string, flags: Readonly<Record<string, string>> = {}): AzureResourcePlan {
  const route = inventory.commands.find(r => r.command === command)
  if (!route || route.tokenResources === null) throw new ArtiumError('FLAG_BLOCKED')
  if (flags.help === 'true' || flags['show-query'] === 'true' && ['exposure', 'defender assessments'].includes(route.handlerCommand)) return { required: [], optional: [] }
  if (route.handlerCommand === 'doctor') return { required: ['arm', 'logs'], optional: ['graph'] }
  if (route.handlerCommand === 'api') { const r = flags.resource ?? 'arm'; if (!['arm', 'logs', 'graph'].includes(r)) throw new ArtiumError('FLAG_BLOCKED'); return { required: [r as AzureResource], optional: [] } }
  if (route.handlerCommand === 'rbac list') {
    const p = flags.principal?.trim(), lookup = Boolean(p && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(p))
    return flags['show-query'] === 'true' ? { required: lookup ? ['graph'] : [], optional: [] } : { required: lookup ? ['arm', 'graph'] : ['arm'], optional: lookup ? [] : ['graph'] }
  }
  return { required: route.tokenResources as AzureResource[], optional: [] }
}

export class AzureTokenCache {
  private readonly identities = new Map<string, { revision: number, entries: Map<string, { token?: AzureToken, pending?: Promise<AzureToken> }> }>()
  constructor(private readonly networkClient?: INetworkModule) {}
  replace(id: string, revision: number): void { const cur = this.identities.get(id); if (!cur || revision > cur.revision) this.identities.set(id, { revision, entries: new Map() }) }
  async acquire(identity: AzureTokenIdentity, plan: AzureResourcePlan): Promise<Partial<Record<AzureResource, AzureToken>>> {
    const cred = azureCredentialSchema.safeParse(identity.credential); if (!cred.success) throw new ArtiumError('CREDENTIAL_INVALID')
    this.replace(identity.id, identity.revision); const cur = this.identities.get(identity.id)!; if (cur.revision !== identity.revision) throw new ArtiumError('REVISION_CONFLICT')
    const req = new Set(plan.required), resources = [...new Set([...plan.required, ...plan.optional])]; if (resources.some(r => !Object.hasOwn(azureAudiences, r))) throw new ArtiumError('CREDENTIAL_INVALID')
    const tokens = await Promise.all(resources.map(async res => {
      const key = JSON.stringify([identity.id, identity.revision, cred.data.tenantId, cred.data.clientId, res, identity.trust ?? []]); let entry = cur.entries.get(key); if (!entry) cur.entries.set(key, entry = {})
      try {
        if (!entry.token || entry.token.expiresAt - Date.now() < 300_000) {
          entry.pending ??= this.mint(cred.data, res, identity.trust).then(t => { if (this.identities.get(identity.id) !== cur) throw new ArtiumError('REVISION_CONFLICT'); return entry!.token = t }).finally(() => { entry!.pending = undefined })
          await entry.pending
        }
        return [res, entry.token!] as const
      } catch (e) { if (req.has(res)) throw e; return undefined }
    }))
    if (this.identities.get(identity.id) !== cur) throw new ArtiumError('REVISION_CONFLICT')
    return Object.fromEntries(tokens.filter(t => t !== undefined))
  }
  private async mint(cred: AzureCredential, resource: AzureResource, trust?: readonly CredentialTrust[]): Promise<AzureToken> {
    const ctrl = new AbortController(); let timer: ReturnType<typeof setTimeout>
    const deadline = new Promise<never>((_, rej) => { timer = setTimeout(() => { ctrl.abort(); rej(new ArtiumError('UPSTREAM_NETWORK_FAILED')) }, 10_000) })
    const attempts = async () => {
      for (let i = 0; i < 3; i++) {
        if (ctrl.signal.aborted) throw new ArtiumError('UPSTREAM_NETWORK_FAILED')
        try { const t = await mintAzureToken(cred, resource, this.networkClient, ctrl.signal, trust); if (t.expiresAt <= Date.now()) throw new ArtiumError('UPSTREAM_AUTH_FAILED'); return t }
        catch (e) { if (i === 2 || ctrl.signal.aborted || e instanceof ArtiumError && e.code !== 'UPSTREAM_NETWORK_FAILED') throw e; await new Promise(r => setTimeout(r, 250 * 2 ** i)) }
      }
      throw new ArtiumError('UPSTREAM_NETWORK_FAILED')
    }
    try { return await Promise.race([attempts(), deadline]) }
    catch (e) { if (e instanceof ArtiumError) e.diagnostic = safeDiagnostic(e.diagnostic ?? { stage: 'token acquisition', host: 'login.microsoftonline.com', message: errors[e.code].message }, [cred.auth === 'secret' ? cred.clientSecret : cred.privateKey]); throw e }
    finally { clearTimeout(timer!) }
  }
}
