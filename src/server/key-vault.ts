import { statfsSync } from 'node:fs'
import { dirname } from 'node:path'
import type { INetworkModule } from '@azure/msal-node'
import { ArtiumError } from '../shared/errors.js'
import { isSecretReference, parseSecretReference, replaceSecretReferences, type SecretReference } from '../shared/key-vault.js'
import { mintAzureToken } from './adapters/azure-tokens.js'
import { serverDefaults } from './config.js'
import type { KeyVaultRecord, KeyVaults } from './store/key-vaults.js'

export interface KeyVaultTransport {
  network?: INetworkModule
  fetch?: typeof fetch
  filesystemType?: (path: string) => number
}

interface CacheEntry { value: Promise<string>, expiresAt: number }

const apiVersion = '7.4'
const timeoutMs = 15_000
const probeSecret = 'artium-access-check'
const memoryFilesystems = [0x01021994, 0x858458f6]

class SecretMissing extends Error {}

function tokenFailure(error: unknown): string {
  if (!(error instanceof ArtiumError)) return 'authentication failed'
  const provider = error.diagnostic?.providerCode
  if (error.code === 'UPSTREAM_NETWORK_FAILED') return 'the identity service is unreachable'
  if (error.code === 'UPSTREAM_TLS_FAILED') return 'TLS verification of the identity service failed'
  if (error.code === 'CREDENTIAL_INVALID') return 'the client secret or certificate is not valid'
  if (error.code !== 'UPSTREAM_AUTH_FAILED') return 'the identity service could not issue a token'
  if (['AADSTS90002', 'AADSTS900023', 'AADSTS700016'].includes(provider ?? '')) return `the tenant ID or client ID is wrong (${provider})`
  if (['AADSTS7000215', 'AADSTS7000222', 'AADSTS700027'].includes(provider ?? '') || error.diagnostic?.toolCode === 'invalid_client') {
    return `the client secret or certificate was rejected${provider ? ` (${provider})` : ''}`
  }
  return `the identity service rejected the app identity${provider ? ` (${provider})` : ''}`
}

async function responseFailure(response: Response): Promise<Error> {
  const body = await response.json().catch(() => undefined) as { error?: { innererror?: { code?: unknown } } } | undefined
  const code = body?.error?.innererror?.code
  if (response.status === 404) return new SecretMissing('the secret or version was not found')
  if (response.status === 401) return new Error('the vault rejected the access token; check the tenant ID')
  if (code === 'ForbiddenByFirewall') return new Error('the vault is unreachable because its firewall blocks this server')
  if (code === 'SecretDisabled') return new Error('the secret is disabled')
  if (response.status === 403) return new Error('access is denied; the app identity needs the Key Vault Secrets User role on the vault')
  return new Error(`the vault returned HTTP ${response.status}`)
}

export class KeyVaultSecrets {
  private readonly cache = new Map<string, CacheEntry>()

  constructor(readonly vaults: KeyVaults, private readonly transport: KeyVaultTransport = {}) {}

  clear(): void {
    this.cache.clear()
  }

  resolve(credential: unknown): Promise<unknown> {
    return replaceSecretReferences(credential, value => this.secret(this.reference(value)))
  }

  async assertReferences(credential: unknown): Promise<void> {
    await replaceSecretReferences(credential, async value => {
      const reference = this.reference(value)
      if (!this.vaults.find(reference.vault)) throw new ArtiumError('INVALID_INPUT', reference.vault
        ? `Key Vault "${reference.vault}" is not configured.` : 'No default Key Vault is configured.', 'Add the vault, then save the reference again.')
      return value
    })
  }

  async check(name: string): Promise<void> {
    const vault = this.vaults.find(name)
    if (!vault) throw new ArtiumError('NOT_FOUND')
    try { await this.read(vault, probeSecret, undefined) }
    catch (error) {
      if (error instanceof SecretMissing) return
      throw new ArtiumError('KEY_VAULT_FAILED', `Key Vault "${name}": ${(error as Error).message}.`)
    }
  }

  private reference(value: string): SecretReference {
    const reference = isSecretReference(value) ? parseSecretReference(value) : undefined
    if (!reference) throw new ArtiumError('INVALID_INPUT', 'The Key Vault reference is not valid.', 'Use keyvault:[vault/]secret-name[#version].')
    return reference
  }

  private secret({ vault: requested, name, version }: SecretReference): Promise<string> {
    const vault = this.vaults.find(requested)
    if (!vault) {
      return Promise.reject(new ArtiumError('KEY_VAULT_FAILED', requested
        ? `Key Vault "${requested}", secret "${name}": the vault is not configured.`
        : `Secret "${name}": no default Key Vault is configured.`))
    }
    if (!this.memoryBackedScratch()) {
      return Promise.reject(new ArtiumError('KEY_VAULT_FAILED',
        `Key Vault "${vault.name}", secret "${name}": temporary storage is not memory-backed.`, `Mount a tmpfs at ${dirname(serverDefaults.temporaryDirectory)}.`))
    }
    const key = JSON.stringify([vault.id, vault.revision, name, version])
    const cached = this.cache.get(key)
    if (cached && cached.expiresAt > Date.now()) return cached.value
    const entry: CacheEntry = { expiresAt: Infinity, value: this.read(vault, name, version).catch((error: Error) => {
      throw new ArtiumError('KEY_VAULT_FAILED', `Key Vault "${vault.name}", secret "${name}": ${error.message}.`)
    }) }
    this.cache.set(key, entry)
    const evict = () => { if (this.cache.get(key) === entry) this.cache.delete(key) }
    entry.value.then(() => {
      const ttlMs = vault.cacheSeconds * 1000
      entry.expiresAt = Date.now() + ttlMs
      if (ttlMs) setTimeout(evict, ttlMs).unref()
      else evict()
    }, evict)
    return entry.value
  }

  private memoryBackedScratch(): boolean {
    const filesystemType = this.transport.filesystemType ?? (path => statfsSync(path).type)
    try { return memoryFilesystems.includes(filesystemType(serverDefaults.temporaryDirectory)) }
    catch { return false }
  }

  private async read(vault: KeyVaultRecord, name: string, version: string | undefined): Promise<string> {
    const { tenantId, clientId } = vault
    let token: string
    try {
      token = (await mintAzureToken(vault.auth === 'secret'
        ? { tenantId, clientId, auth: vault.auth, clientSecret: vault.clientSecret }
        : { tenantId, clientId, auth: vault.auth, privateKey: vault.privateKey, thumbprintSha256: vault.thumbprintSha256 },
      'vault', this.transport.network, AbortSignal.timeout(timeoutMs))).accessToken
    } catch (error) { throw new Error(tokenFailure(error)) }
    let response: Response
    try {
      response = await (this.transport.fetch ?? fetch)(`${vault.url}/secrets/${name}${version ? `/${version}` : ''}?api-version=${apiVersion}`,
        { headers: { authorization: `Bearer ${token}` }, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) })
    } catch { throw new Error('the vault is unreachable') }
    if (!response.ok) throw await responseFailure(response)
    const body = await response.json().catch(() => undefined) as { value?: unknown } | undefined
    if (typeof body?.value !== 'string' || !body.value) throw new Error('the vault returned no secret value')
    return body.value
  }
}
