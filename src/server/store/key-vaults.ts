import { createPrivateKey, randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import { instanceNameSchema } from '../../shared/instance.js'
import { keyVaultInputSchema, type KeyVault } from '../../shared/key-vault.js'
import { certificateFields } from '../admin/certificate.js'
import { decryptCredential, encryptCredential, type EncryptedCredential } from './crypto.js'
import type { KeyProvider } from './key-provider.js'

interface Settings { url: string, tenantId: string, clientId: string, cacheSeconds: number }
export type StoredKeyVault = Settings & ({ auth: 'secret', clientSecret: string }
  | { auth: 'certificate', privateKey: string, thumbprintSha256: string })
export type KeyVaultRecord = StoredKeyVault & { id: string, name: string, default: boolean, revision: number }
type Row = EncryptedCredential & { name: string, is_default: number, revision: number }

const invalid = (message: string) => new ArtiumError('INVALID_INPUT', message, 'Correct the Key Vault settings and try again.')

function certificate(pem: string, password: string | undefined): { privateKey: string, thumbprintSha256: string } {
  const block = /-----BEGIN ((?:RSA |ENCRYPTED )?PRIVATE KEY)-----[\s\S]*?-----END \1-----/
  let unlocked = pem
  const key = block.exec(pem)?.[0]
  try {
    if (key && password) unlocked = pem.replace(key, () => createPrivateKey({ key, passphrase: password }).export({ type: 'pkcs8', format: 'pem' }).toString().trim())
    const fields = certificateFields(unlocked, true)
    if (createPrivateKey(fields.privateKey!).asymmetricKeyType !== 'rsa') throw new Error('RSA key required')
    return { privateKey: fields.privateKey!, thumbprintSha256: fields.thumbprintSha256! }
  } catch { throw invalid('The PEM must contain one certificate and its matching RSA private key, with the correct password when encrypted.') }
}

export class KeyVaults {
  private readonly key

  constructor(private readonly db: Database.Database, provider: KeyProvider) {
    this.key = provider.getKey()
  }

  private read(row: Row): KeyVaultRecord {
    const plaintext = decryptCredential(row, this.key)
    try {
      return { ...JSON.parse(plaintext.toString('utf8')) as StoredKeyVault, id: row.id, name: row.name, default: row.is_default === 1, revision: row.revision }
    } finally { plaintext.fill(0) }
  }

  find(name: string | undefined): KeyVaultRecord | undefined {
    const row = (name === undefined ? this.db.prepare('SELECT * FROM key_vaults WHERE is_default = 1').get()
      : this.db.prepare('SELECT * FROM key_vaults WHERE name = ?').get(name)) as Row | undefined
    return row && this.read(row)
  }

  list(): KeyVault[] {
    return (this.db.prepare('SELECT * FROM key_vaults ORDER BY name').all() as Row[]).map(row => {
      const vault = this.read(row)
      return { name: vault.name, url: vault.url, tenantId: vault.tenantId, clientId: vault.clientId, auth: vault.auth,
        cacheSeconds: vault.cacheSeconds, default: vault.default, revision: vault.revision }
    })
  }

  save(name: string, value: unknown, actor: string | null, expectedRevision?: number): 'created' | 'updated' | 'unchanged' {
    if (!instanceNameSchema.safeParse(name).success) throw invalid('The vault name must be 1 to 32 lowercase letters, digits or hyphens.')
    const parsed = keyVaultInputSchema.safeParse(value)
    if (!parsed.success) throw invalid(parsed.error.issues.map(issue => issue.message).join(' '))
    const input = parsed.data
    return this.db.transaction(() => {
      const current = this.find(name)
      if (expectedRevision !== undefined && (current?.revision ?? 0) !== expectedRevision) throw new ArtiumError('REVISION_CONFLICT')
      const kept = current && current.auth === input.auth && current.tenantId === input.tenantId && current.clientId === input.clientId ? current : undefined
      const identity = { url: input.url, tenantId: input.tenantId, clientId: input.clientId, cacheSeconds: input.cacheSeconds }
      let next: StoredKeyVault
      if (input.auth === 'secret') {
        const clientSecret = input.clientSecret ?? (kept?.auth === 'secret' ? kept.clientSecret : undefined)
        if (!clientSecret || input.certificatePem) throw invalid('Client secret authentication needs a client secret and no certificate.')
        next = { ...identity, auth: 'secret', clientSecret }
      } else {
        if (input.clientSecret) throw invalid('Certificate authentication does not use a client secret.')
        const material = input.certificatePem ? certificate(input.certificatePem, input.certificatePassword)
          : kept?.auth === 'certificate' ? { privateKey: kept.privateKey, thumbprintSha256: kept.thumbprintSha256 } : undefined
        if (!material) throw invalid('Certificate authentication needs a PEM certificate and private key.')
        next = { ...identity, auth: 'certificate', ...material }
      }
      const isDefault = input.default || (current ? current.default : !this.db.prepare('SELECT 1 FROM key_vaults WHERE is_default = 1').get()
        && !this.db.prepare('SELECT 1 FROM key_vaults').get())
      if (current) {
        const { id: _, name: __, default: wasDefault, revision: ___, ...stored } = current
        if (isDeepStrictEqual(stored, next) && wasDefault === isDefault) return 'unchanged'
      }
      if (isDefault) this.db.prepare('UPDATE key_vaults SET is_default = 0 WHERE name <> ?').run(name)
      const id = current?.id ?? randomUUID()
      const plaintext = Buffer.from(JSON.stringify(next))
      try {
        this.db.prepare(`INSERT INTO key_vaults (id, tool, name, is_default, schema_version, key_id, nonce, ciphertext, authentication_tag, revision, updated_at, updated_by)
          VALUES (@id, @tool, @name, @isDefault, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, @revision, @now, @actor)
          ON CONFLICT(id) DO UPDATE SET is_default = excluded.is_default, schema_version = excluded.schema_version, key_id = excluded.key_id,
          nonce = excluded.nonce, ciphertext = excluded.ciphertext, authentication_tag = excluded.authentication_tag,
          revision = excluded.revision, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
          .run({ ...encryptCredential(id, 'keyvault:' + id, plaintext, this.key), name, isDefault: Number(isDefault),
            revision: (current?.revision ?? 0) + 1, now: Date.now(), actor })
      } finally { plaintext.fill(0) }
      return current ? 'updated' : 'created'
    }).immediate()
  }

  setDefault(name: string, actor: string | null): 'updated' | 'unchanged' {
    return this.db.transaction(() => {
      const current = this.find(name)
      if (!current) throw new ArtiumError('NOT_FOUND')
      if (current.default) return 'unchanged'
      this.db.prepare('UPDATE key_vaults SET is_default = 0').run()
      this.db.prepare('UPDATE key_vaults SET is_default = 1, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?')
        .run(Date.now(), actor, name)
      return 'updated'
    }).immediate()
  }

  remove(name: string, expectedRevision?: number): 'removed' | 'unchanged' {
    return this.db.transaction(() => {
      const current = this.find(name)
      if (expectedRevision !== undefined && current?.revision !== expectedRevision) throw new ArtiumError('REVISION_CONFLICT')
      if (!current) return 'unchanged'
      this.db.prepare('DELETE FROM key_vaults WHERE id = ?').run(current.id)
      return 'removed'
    }).immediate()
  }
}
