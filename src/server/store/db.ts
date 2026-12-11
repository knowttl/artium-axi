import { chmodSync, mkdirSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import Database from 'better-sqlite3'
import { randomUUID, X509Certificate } from 'node:crypto'
import { decryptCredential, encryptCredential } from './crypto.js'
import type { EncryptedCredential } from './crypto.js'
import { EnvironmentKeyProvider, MasterKeyMismatch } from './key-provider.js'
import type { KeyProvider } from './key-provider.js'
import { ArtiumError } from '../../shared/errors.js'
import type { CredentialInstance, CredentialReference, MutableCredentialStore, ToolName } from './credential-store.js'
import { instanceNameSchema, nativeSettingsSchemas, toolSchema } from '../../shared/api.js'
import { readCredentialTrust, syncConfirmedLeaf } from './trusted-certificates.js'
import { certificateEndpoint } from '../certificate-endpoint.js'
import { savedCertificateTrust } from '../credential-tls-settings.js'
import { toolEndpoints } from '../tool-endpoints.js'

const migrationsDirectory = fileURLToPath(new URL('./migrations/', import.meta.url))

export function validateSchema(db: Database.Database, directory = migrationsDirectory): void {
  const files = readdirSync(directory).filter(file => /^\d+-.+\.sql$/.test(file)).sort()
  const supported = files.map(file => Number(file.split('-')[0]))
  const applied = db.prepare('SELECT version FROM migrations ORDER BY version').all() as { version: number }[]
  if (!applied.length || applied.some((row, index) => row.version !== supported[index])) {
    throw new ArtiumError('STORE_SCHEMA_INVALID')
  }
  const expected = new Database(':memory:')
  try {
    expected.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)')
    for (const file of files.slice(0, applied.length)) expected.exec(readFileSync(join(directory, file), 'utf8'))
    const definition = db.prepare('SELECT sql FROM sqlite_master WHERE name = ? AND type = ?')
    for (const row of expected.prepare('SELECT name, type, sql FROM sqlite_master').all() as { name: string, type: string, sql: string | null }[]) {
      const actual = definition.get(row.name, row.type) as { sql: string | null } | undefined
      if (!actual || actual.sql !== row.sql) throw new ArtiumError('STORE_SCHEMA_INVALID')
    }
  } finally { expected.close() }
}

const instanceSelect = 'SELECT id, tool, name, description, enabled, read_only, revision FROM credentials'
type InstanceRow = Omit<CredentialInstance, 'enabled' | 'readOnly'> & { enabled: number, read_only: number }

function toInstance({ enabled, read_only, ...row }: InstanceRow): CredentialInstance {
  return { ...row, enabled: enabled === 1, readOnly: read_only === 1 }
}

export function createCredentialStore(db: Database.Database, provider: KeyProvider): MutableCredentialStore {
  const key = provider.getKey()
  db.transaction(() => {
    const rows = db.prepare('SELECT * FROM credentials').all() as EncryptedCredential[]
    for (const row of rows) {
      const keys = Object.keys(nativeSettingsSchemas[toolSchema.parse(row.tool)].shape)
      if (keys.length === 0) continue
      const plaintext = decryptCredential(row, key)
      try {
        let value: Record<string, unknown>
        try { value = JSON.parse(plaintext.toString('utf8')) } catch { continue }
        if (!value || typeof value !== 'object') continue
        const settings = Object.fromEntries(Object.entries(value).filter(([name]) => keys.includes(name)))
        if (Object.keys(settings).length === 0) continue
        const current = db.prepare('SELECT native_settings FROM tools WHERE name = ?').get(row.tool) as { native_settings: string }
        db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?')
          .run(JSON.stringify({ ...settings, ...JSON.parse(current.native_settings) }), row.tool)
        const credential = Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(value).filter(([name]) => !keys.includes(name)))))
        try {
          const encrypted = encryptCredential(row.id, row.tool, credential, key)
          db.prepare(`UPDATE credentials SET schema_version = @schema_version, key_id = @key_id,
            nonce = @nonce, ciphertext = @ciphertext, authentication_tag = @authentication_tag WHERE id = @id`).run(encrypted)
        } finally { credential.fill(0) }
      } finally { plaintext.fill(0) }
    }
  }).immediate()
  const findInstance = (tool: ToolName, name: string) => {
    const row = db.prepare(`${instanceSelect} WHERE tool = ? AND name = ?`).get(tool, name) as InstanceRow | undefined
    return row && toInstance(row)
  }
  const requireInstance = (tool: ToolName, name: string, expectedId: string, expectedRevision: number) => {
    const current = findInstance(tool, name)
    if (current?.id !== expectedId || current.revision !== expectedRevision) throw new ArtiumError('REVISION_CONFLICT')
    return current
  }
  return {
    readCredentialTrust: reference => readCredentialTrust(db, reference),
    readToolSettings(tool) {
      const row = db.prepare('SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }
      return JSON.parse(row.native_settings)
    },
    findCredential(tool) {
      const rows = db.prepare('SELECT id, tool, revision FROM credentials WHERE tool = ? LIMIT 2').all(tool) as CredentialReference[]
      return rows.length === 1 ? rows[0] : undefined
    },
    readCredential(reference) {
      const row = db.prepare('SELECT * FROM credentials WHERE id = ? AND tool = ?').get(reference.id, reference.tool) as (EncryptedCredential & { revision: number }) | undefined
      if (!row) return undefined
      if (reference.revision !== undefined && row.revision !== reference.revision) return undefined
      const plaintext = decryptCredential(row, key)
      try {
        const value = JSON.parse(plaintext.toString('utf8')) as Record<string, unknown>
        const settings = db.prepare('SELECT native_settings FROM tools WHERE name = ?').get(reference.tool) as { native_settings: string }
        return { ...value, ...JSON.parse(settings.native_settings) }
      } catch {
        throw new ArtiumError('CREDENTIAL_INVALID')
      } finally { plaintext.fill(0) }
    },
    replaceCredential(tool, value, expectedRevision, actor, now, expectedId) {
      const rows = db.prepare('SELECT id, revision FROM credentials WHERE tool = ? LIMIT 2').all(tool) as { id: string, revision: number }[]
      if (rows.length > 1) throw new ArtiumError('INVALID_INPUT')
      const current = rows[0]
      if ((current?.revision ?? 0) !== expectedRevision || (expectedId !== undefined && current?.id !== expectedId)) throw new ArtiumError('REVISION_CONFLICT')
      const id = current?.id ?? randomUUID()
      const plaintext = Buffer.from(JSON.stringify(value))
      try {
        const encrypted = encryptCredential(id, tool, plaintext, key)
        const revision = (current?.revision ?? 0) + 1
        db.prepare(`INSERT INTO credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, revision, updated_at, updated_by)
          VALUES (@id, @tool, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, @revision, @now, @actor)
          ON CONFLICT DO UPDATE SET schema_version = excluded.schema_version, key_id = excluded.key_id,
          nonce = excluded.nonce, ciphertext = excluded.ciphertext, authentication_tag = excluded.authentication_tag,
          revision = excluded.revision, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
          .run({ ...encrypted, revision, now, actor })
        return { id, tool, revision }
      } finally { plaintext.fill(0) }
    },
    listInstances(tool) {
      return (db.prepare(`${instanceSelect} WHERE tool = ? ORDER BY name`).all(tool) as InstanceRow[]).map(toInstance)
    },
    findInstance,
    createInstance(tool, { name, description }, value, actor, now) {
      if (!instanceNameSchema.safeParse(name).success || description.length > 500) throw new ArtiumError('INVALID_INPUT')
      if (findInstance(tool, name)) throw new ArtiumError('REVISION_CONFLICT')
      const id = randomUUID()
      const plaintext = Buffer.from(JSON.stringify(value))
      try {
        db.prepare(`INSERT INTO credentials (id, tool, name, description, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at, updated_by)
          VALUES (@id, @tool, @name, @description, 1, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, @now, @actor)`)
          .run({ ...encryptCredential(id, tool, plaintext, key), name, description, now, actor })
      } finally { plaintext.fill(0) }
      return findInstance(tool, name)!
    },
    replaceInstance(tool, name, value, expectedId, expectedRevision, actor, now) {
      const current = requireInstance(tool, name, expectedId, expectedRevision)
      const plaintext = Buffer.from(JSON.stringify(value))
      try {
        db.prepare(`UPDATE credentials SET schema_version = @schema_version, key_id = @key_id, nonce = @nonce, ciphertext = @ciphertext,
          authentication_tag = @authentication_tag, revision = revision + 1, updated_at = @now, updated_by = @actor WHERE id = @id`)
          .run({ ...encryptCredential(current.id, tool, plaintext, key), now, actor })
      } finally { plaintext.fill(0) }
      return findInstance(tool, name)!
    },
    deleteInstance(tool, name, expectedId, expectedRevision) {
      db.prepare('DELETE FROM credentials WHERE id = ?').run(requireInstance(tool, name, expectedId, expectedRevision).id)
    },
    setInstanceFlags(tool, name, flags, expectedId, expectedRevision, actor, now) {
      if ((flags.description?.length ?? 0) > 500) throw new ArtiumError('INVALID_INPUT')
      const current = requireInstance(tool, name, expectedId, expectedRevision)
      db.prepare(`UPDATE credentials SET enabled = COALESCE(@enabled, enabled), read_only = COALESCE(@readOnly, read_only),
        description = COALESCE(@description, description), revision = revision + 1, updated_at = @now, updated_by = @actor WHERE id = @id`)
        .run({ id: current.id, enabled: flags.enabled === undefined ? null : Number(flags.enabled), readOnly: flags.readOnly === undefined ? null : Number(flags.readOnly),
          description: flags.description ?? null, now, actor })
      return findInstance(tool, name)!
    },
  }
}

export function migrate(db: Database.Database, directory = migrationsDirectory): number[] {
  // SQLite table rebuilds require FK enforcement off outside the transaction.
  // Check all references before commit, then restore the caller's enforcement.
  const foreignKeys = db.pragma('foreign_keys', { simple: true }) === 1
  if (foreignKeys && db.inTransaction) throw new ArtiumError('STORE_SCHEMA_INVALID')
  if (foreignKeys) db.pragma('foreign_keys = OFF')
  try {
    return db.transaction(() => {
      db.exec('CREATE TABLE IF NOT EXISTS migrations (version INTEGER PRIMARY KEY)')
      const applied = new Set(db.prepare('SELECT version FROM migrations').all().map(row => (row as { version: number }).version))
      const files = readdirSync(directory).filter(file => /^\d+-.+\.sql$/.test(file)).sort()
      const supported = new Set(files.map(file => Number(file.split('-')[0])))
      if ([...applied].some(version => !supported.has(version))) throw new ArtiumError('STORE_SCHEMA_INVALID')
      const upgraded: number[] = []
      for (const file of files) {
        const version = Number(file.split('-')[0])
        if (applied.has(version)) continue
        db.exec(readFileSync(join(directory, file), 'utf8'))
        if (file === '021-ca-trust.sql') {
          const pins = db.prepare(`SELECT t.id, t.pem, t.fingerprint, t.leaf_fingerprint, c.tool FROM trusted_certificates t
            JOIN credentials c ON c.id = t.credential_id WHERE t.mode = 'pin'`).all() as
            { id: string, pem: string, fingerprint: string, leaf_fingerprint: string, tool: string }[]
          for (const pin of pins) {
            const anchor = new X509Certificate(pin.pem)
            const convert = anchor.ca && anchor.fingerprint256 !== pin.leaf_fingerprint
            const selfSigned = anchor.subject === anchor.issuer && anchor.verify(anchor.publicKey)
            if (convert) db.prepare("UPDATE trusted_certificates SET mode = 'ca' WHERE id = ?").run(pin.id)
            db.prepare(`INSERT INTO audit (occurred_at, event, tool, request_id, outcome, action, target_id, subject)
              VALUES (?, 'admin-change', ?, ?, 'success', ?, ?, ?)`).run(Date.now(), pin.tool, randomUUID(),
              convert ? 'migrate-certificate-to-ca-trust' : selfSigned ? 'keep-self-signed-certificate-pin'
                : 'keep-certificate-pin-no-issuing-ca-stored', pin.fingerprint, anchor.subject)
            db.prepare('DELETE FROM tool_health WHERE tool = ?').run(pin.tool)
          }
        }
        db.prepare('INSERT INTO migrations (version) VALUES (?)').run(version)
        upgraded.push(version)
      }
      if ((db.pragma('foreign_key_check') as unknown[]).length) throw new ArtiumError('STORE_SCHEMA_INVALID')
      return upgraded
    }).immediate()
  } finally {
    if (foreignKeys) db.pragma('foreign_keys = ON')
  }
}

function reconcileConfirmedLeaf(db: Database.Database, { id, tool }: EncryptedCredential, plaintext: Buffer) {
  if (tool !== 'unifi-axi' && tool !== 'proxmox-axi') return
  let value: Record<string, unknown>
  let endpoint: string
  try {
    value = JSON.parse(plaintext.toString('utf8'))
    endpoint = certificateEndpoint(toolEndpoints(tool, value)[0]!).href
  } catch (error) {
    if (error instanceof TypeError || error instanceof SyntaxError) return
    throw error
  }
  const { fingerprint } = savedCertificateTrust(tool, value)
  if (typeof fingerprint === 'string' && fingerprint) syncConfirmedLeaf(db, id, endpoint, fingerprint)
}

// The returned connection is ready only after every stored credential authenticates.
export function openStore(file: string, provider: KeyProvider = new EnvironmentKeyProvider()): Database.Database {
  const key = provider.getKey()
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  chmodSync(dirname(file), 0o700)
  const db = new Database(file)
  try {
    chmodSync(file, 0o600)
    db.pragma('busy_timeout = 5000')
    // Keep schema upgrades and key validation in one rollback boundary.
    db.pragma('foreign_keys = OFF')
    db.pragma('journal_mode = WAL')
    db.pragma('synchronous = FULL')
    db.transaction(() => {
      const existingStore = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' LIMIT 1").get()
      const upgraded = migrate(db)
      const metadata = db.prepare('SELECT master_key_id FROM store_metadata WHERE id = 1').get() as { master_key_id: string } | undefined
      const rotation = db.prepare('SELECT new_key_id FROM key_rotations ORDER BY rowid DESC LIMIT 1').get() as { new_key_id: string } | undefined
      if (metadata && metadata.master_key_id !== key.id) {
        throw new MasterKeyMismatch(metadata.master_key_id)
      }
      if (rotation && rotation.new_key_id !== key.id) {
        throw new MasterKeyMismatch(rotation.new_key_id)
      }
      const rows = ['credentials', 'provider_credentials', 'ssh_credentials', 'ssh_execution_results', 'key_vaults'].flatMap(table =>
        db.prepare(`SELECT id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag FROM ${table}`).all() as EncryptedCredential[])
      if (!metadata && existingStore && !rotation && rows.length === 0) throw new ArtiumError('MASTER_KEY_INVALID')
      const caCredentials = new Set(upgraded.includes(39)
        ? db.prepare("SELECT DISTINCT credential_id FROM trusted_certificates WHERE mode = 'ca'").pluck().all() : [])
      for (const row of rows) {
        const plaintext = decryptCredential(row, key)
        try {
          if (caCredentials.has(row.id)) reconcileConfirmedLeaf(db, row, plaintext)
        } finally { plaintext.fill(0) }
      }
      if (!metadata) db.prepare('INSERT INTO store_metadata (id, master_key_id) VALUES (1, ?)').run(key.id)
      const insertTool = db.prepare("INSERT INTO tools (name, enabled, pinned_version) VALUES (?, 0, '') ON CONFLICT(name) DO NOTHING")
      for (const tool of toolSchema.options) insertTool.run(tool)
    }).immediate()
    db.pragma('foreign_keys = ON')
    return db
  } catch (error) {
    db.close()
    throw error
  }
}
