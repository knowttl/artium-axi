import { randomUUID } from 'node:crypto'
import { readFileSync, statfsSync } from 'node:fs'
import { dirname } from 'node:path'
import { parseArgs } from 'node:util'
import type { INetworkModule } from '@azure/msal-node'
import Database from 'better-sqlite3'
import { ArtiumError } from '../shared/errors.js'
import { isSecretReference, keyVaultCacheSeconds, parseSecretReference, replaceSecretReferences, type SecretReference } from '../shared/key-vault.js'
import { mintAzureToken } from './adapters/azure-tokens.js'
import { Audit } from './audit/audit.js'
import { serverDefaults } from './config.js'
import { stmt } from './shell.js'
import { openStore } from './store/db.js'
import type { KeyProvider } from './store/key-provider.js'
import { KeyVaults, type KeyVaultRecord } from './store/key-vaults.js'
import { acquireMaintenanceLock } from './store/maintenance-lock.js'

export interface KeyVaultTransport { network?: INetworkModule; fetch?: typeof fetch; filesystemType?: (path: string) => number }
interface CacheEntry { value: Promise<string>, expiresAt: number }
const apiVersion = '7.4', timeoutMs = 15_000, probeSecret = 'artium-access-check', memoryFilesystems = [0x01021994, 0x858458f6]
class SecretMissing extends Error {}

function tokenFailure(error: unknown): string {
  if (!(error instanceof ArtiumError)) return 'authentication failed'
  const p = error.diagnostic?.providerCode
  if (error.code === 'UPSTREAM_NETWORK_FAILED') return 'the identity service is unreachable'
  if (error.code === 'UPSTREAM_TLS_FAILED') return 'TLS verification of the identity service failed'
  if (error.code === 'CREDENTIAL_INVALID') return 'the client secret or certificate is not valid'
  if (error.code !== 'UPSTREAM_AUTH_FAILED') return 'the identity service could not issue a token'
  if (['AADSTS90002', 'AADSTS900023', 'AADSTS700016'].includes(p ?? '')) return `the tenant ID or client ID is wrong (${p})`
  if (['AADSTS7000215', 'AADSTS7000222', 'AADSTS700027'].includes(p ?? '') || error.diagnostic?.toolCode === 'invalid_client') return `the client secret or certificate was rejected${p ? ` (${p})` : ''}`
  return `the identity service rejected the app identity${p ? ` (${p})` : ''}`
}
async function responseFailure(res: Response): Promise<Error> {
  const code = ((await res.json().catch(() => undefined)) as { error?: { innererror?: { code?: unknown } } } | undefined)?.error?.innererror?.code
  if (res.status === 404) return new SecretMissing('the secret or version was not found')
  if (res.status === 401) return new Error('the vault rejected the access token; check the tenant ID')
  if (code === 'ForbiddenByFirewall') return new Error('the vault is unreachable because its firewall blocks this server')
  if (code === 'SecretDisabled') return new Error('the secret is disabled')
  if (res.status === 403) return new Error('access is denied; the app identity needs the Key Vault Secrets User role on the vault')
  return new Error(`the vault returned HTTP ${res.status}`)
}

export class KeyVaultSecrets {
  private readonly cache = new Map<string, CacheEntry>()
  private scratchMemory?: boolean
  constructor(readonly vaults: KeyVaults, private readonly transport: KeyVaultTransport = {}) {}
  clear(): void { this.cache.clear() }
  resolve = (credential: unknown) => replaceSecretReferences(credential, v => this.secret(this.reference(v)))
  async assertReferences(credential: unknown): Promise<void> {
    await replaceSecretReferences(credential, async v => {
      const ref = this.reference(v)
      if (!this.vaults.find(ref.vault)) throw new ArtiumError('INVALID_INPUT', ref.vault ? `Key Vault "${ref.vault}" is not configured.` : 'No default Key Vault is configured.', 'Add the vault, then save the reference again.')
      return v
    })
  }
  async check(name: string): Promise<void> {
    const vault = this.vaults.find(name); if (!vault) throw new ArtiumError('NOT_FOUND')
    try { await this.read(vault, probeSecret, undefined) } catch (e) { if (!(e instanceof SecretMissing)) throw new ArtiumError('KEY_VAULT_FAILED', `Key Vault "${name}": ${(e as Error).message}.`) }
  }
  private reference(v: string): SecretReference { const ref = isSecretReference(v) ? parseSecretReference(v) : undefined; if (!ref) throw new ArtiumError('INVALID_INPUT', 'The Key Vault reference is not valid.', 'Use keyvault:[vault/]secret-name[#version].'); return ref }
  private vaultMeta(requested: string | undefined): { id: string, name: string, revision: number } | undefined {
    const db = (this.vaults as unknown as { db?: Database.Database }).db
    if (db) return (requested === undefined ? stmt(db, 'SELECT id, name, revision FROM key_vaults WHERE is_default = 1').get() : stmt(db, 'SELECT id, name, revision FROM key_vaults WHERE name = ?').get(requested)) as { id: string, name: string, revision: number } | undefined
    const v = this.vaults.find(requested); return v && { id: v.id, name: v.name, revision: v.revision }
  }
  private secret({ vault: requested, name, version }: SecretReference): Promise<string> {
    const missing = () => Promise.reject(new ArtiumError('KEY_VAULT_FAILED', requested ? `Key Vault "${requested}", secret "${name}": the vault is not configured.` : `Secret "${name}": no default Key Vault is configured.`))
    const meta = this.vaultMeta(requested); if (!meta) return missing()
    if (!this.memoryBackedScratch()) return Promise.reject(new ArtiumError('KEY_VAULT_FAILED', `Key Vault "${meta.name}", secret "${name}": temporary storage is not memory-backed.`, `Mount a tmpfs at ${dirname(serverDefaults.temporaryDirectory)}.`))
    const key = JSON.stringify([meta.id, meta.revision, name, version]), cached = this.cache.get(key)
    if (cached && cached.expiresAt > Date.now()) return cached.value
    const vault = this.vaults.find(requested); if (!vault) return missing()
    const entry: CacheEntry = { expiresAt: Infinity, value: this.read(vault, name, version).catch((e: Error) => { throw new ArtiumError('KEY_VAULT_FAILED', `Key Vault "${vault.name}", secret "${name}": ${e.message}.`) }) }
    this.cache.set(key, entry)
    const evict = () => { if (this.cache.get(key) === entry) this.cache.delete(key) }
    entry.value.then(() => { const ttlMs = vault.cacheSeconds * 1000; entry.expiresAt = Date.now() + ttlMs; if (ttlMs) setTimeout(evict, ttlMs).unref(); else evict() }, evict)
    return entry.value
  }
  private memoryBackedScratch(): boolean {
    if (this.scratchMemory !== undefined) return this.scratchMemory
    const fsType = this.transport.filesystemType ?? (p => statfsSync(p).type)
    try { this.scratchMemory = memoryFilesystems.includes(fsType(serverDefaults.temporaryDirectory)) } catch { this.scratchMemory = false }
    return this.scratchMemory
  }
  private async read(vault: KeyVaultRecord, name: string, version: string | undefined): Promise<string> {
    const { tenantId, clientId } = vault; let token: string, response: Response
    try { token = (await mintAzureToken(vault.auth === 'secret' ? { tenantId, clientId, auth: vault.auth, clientSecret: vault.clientSecret } : { tenantId, clientId, auth: vault.auth, privateKey: vault.privateKey, thumbprintSha256: vault.thumbprintSha256 }, 'vault', this.transport.network, AbortSignal.timeout(timeoutMs))).accessToken }
    catch (e) { throw new Error(tokenFailure(e)) }
    try { response = await (this.transport.fetch ?? fetch)(`${vault.url}/secrets/${name}${version ? `/${version}` : ''}?api-version=${apiVersion}`, { headers: { authorization: `Bearer ${token}` }, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) }) }
    catch { throw new Error('the vault is unreachable') }
    if (!response.ok) throw await responseFailure(response)
    const body = await response.json().catch(() => undefined) as { value?: unknown } | undefined
    if (typeof body?.value !== 'string' || !body.value) throw new Error('the vault returned no secret value')
    return body.value
  }
}

export const keyVaultUsage = `artium-axi-server key-vault set <name> --url <vault-url> --tenant <id> --client <id> [--client-secret-file <path> | --certificate-file <path> [--certificate-password-file <path>]] [--cache-seconds <0-300>] [--default]\n  artium-axi-server key-vault <check|set-default|remove> <name>\n  artium-axi-server key-vault list`
export const keyVaultHelp = `description: Manage Azure Key Vaults that hold tool secrets\nusage: |\n  ${keyVaultUsage}\ncommands:\n  set: Add or update a vault; rerunning with the same settings changes nothing\n  check: Authenticate as the app identity and confirm secret read access\n  set-default: Use this vault for references that name no vault\n  remove: Delete a vault and its stored client secret or certificate\n  list: Show configured vaults without secrets\nnext: Stop the server before set, set-default or remove. check and list can run while it serves.\n`
const usageError = () => new ArtiumError('INVALID_INPUT', 'Invalid key-vault command.', 'Run artium-axi-server key-vault --help.')
const readInputFile = (path: string | undefined) => { if (path === undefined) return; try { return readFileSync(path, 'utf8').replace(/\r?\n$/, '') } catch { throw new ArtiumError('INVALID_INPUT', 'A key-vault input file could not be read.', 'Check the file path and permissions.') } }

export async function keyVaultCommand(args: string[], database: string, provider: KeyProvider, transport: KeyVaultTransport = {}): Promise<string> {
  let parsed: ReturnType<typeof parseArgs>
  try { parsed = parseArgs({ args, allowPositionals: true, strict: true, options: { url: { type: 'string' }, tenant: { type: 'string' }, client: { type: 'string' }, 'client-secret-file': { type: 'string' }, 'certificate-file': { type: 'string' }, 'certificate-password-file': { type: 'string' }, 'cache-seconds': { type: 'string' }, default: { type: 'boolean' } } }) }
  catch { throw usageError() }
  const values = parsed.values as Record<string, string | boolean | undefined>, [command, name, ...extra] = parsed.positionals
  if (extra.length || (command === 'list' ? name !== undefined : !name) || (command !== 'set' && Object.keys(values).length)) throw usageError()
  if (command === 'list' || command === 'check') {
    const db = new Database(database, { readonly: true, fileMustExist: true })
    try {
      const vaults = new KeyVaults(db, provider)
      if (command === 'list') return `vaults: ${JSON.stringify(vaults.list().map(({ revision: _, ...v }) => v))}\n`
      await new KeyVaultSecrets(vaults, transport).check(name!); return `check:\n  vault: ${name}\n  status: ok\n  access: secret read confirmed\n`
    } finally { db.close() }
  }
  if (command !== 'set' && command !== 'set-default' && command !== 'remove') throw usageError()
  const release = acquireMaintenanceLock(database)
  try {
    const db = openStore(database, provider)
    try {
      const vaults = new KeyVaults(db, provider)
      const status = new Audit(db, Date.now, () => {}).change({ event: 'admin-change', action: `key-vault-${command}`, targetId: name!, userId: null, tool: null, requestId: randomUUID(), clientAddress: null, outcome: 'success' }, () => {
        if (command === 'remove') return vaults.remove(name!)
        if (command === 'set-default') return vaults.setDefault(name!, null)
        const sf = values['client-secret-file'] as string | undefined, cf = values['certificate-file'] as string | undefined, cur = vaults.find(name)
        if (sf && cf) throw usageError()
        return vaults.save(name!, { url: (values.url as string | undefined) ?? cur?.url, tenantId: (values.tenant as string | undefined) ?? cur?.tenantId, clientId: (values.client as string | undefined) ?? cur?.clientId, auth: sf ? 'secret' : cf ? 'certificate' : cur?.auth, clientSecret: readInputFile(sf), certificatePem: readInputFile(cf), certificatePassword: readInputFile(values['certificate-password-file'] as string | undefined), cacheSeconds: values['cache-seconds'] === undefined ? cur?.cacheSeconds ?? keyVaultCacheSeconds : Number(values['cache-seconds']), default: Boolean(values.default) }, null)
      }).value
      return `key-vault:\n  vault: ${name}\n  status: ${status}\n`
    } finally { db.close() }
  } finally { release() }
}
