import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { parseEnv } from 'node:util'
import Database from 'better-sqlite3'
import type { z } from 'zod'
import { instanceNameSchema, nativeSettingsSchemas, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { Audit } from '../audit/audit.js'
import { serverDefaults } from '../config.js'
import type { KeyVaultSecrets } from '../key-vault.js'
import { ACCESS_FINAL_SQL, ACCESS_FINAL_VERSION, ACCESS_MIGRATION_SQL, ACCESS_MIGRATION_VERSION, ACCESS_MISMATCHES_SQL, ACCESS_MISMATCHES_VERSION, ACCESS_MODEL_SQL, ACCESS_MODEL_VERSION, ACCESS_RESTORE_REVIEW_SQL, ACCESS_RESTORE_REVIEW_VERSION, BASELINE_SCHEMA, COMMAND_RESTRICTIONS_SQL, COMMAND_RESTRICTIONS_VERSION, BASELINE_VERSIONS, OLD_ACCESS_MODEL_SQL, OLD_ACCESS_SETTINGS_SQL, PERF_INDEXES_SQL, SCHEMA_VERSIONS } from './schema.js'
import { copyLaterLevels } from './role-access.js'
import { readCredentialTrust, type CredentialTrust } from './trusted-certificates.js'
import { callToolSettings, callVendorDecidesScope, processToolSettings, readableSettings } from '../policy/call-settings.js'

export type ToolName = z.infer<typeof toolSchema>
export const isAwxOriginOnly = (tool: ToolName, value: unknown): boolean => tool === 'awx-axi' && value !== null && typeof value === 'object' && 'origin' in value && !('token' in value)
export interface CredentialReference { id: string; tool: ToolName; revision?: number }
export interface CredentialInstance extends CredentialReference { revision: number; name: string; description: string; enabled: boolean; readOnly: boolean }
export interface CredentialStore {
  findCredential(tool: ToolName): CredentialReference | undefined; listInstances(tool: ToolName): CredentialInstance[]; readCredential(reference: CredentialReference): unknown
  readToolSettings?(tool: ToolName): Record<string, unknown>; readCredentialTrust?(reference: CredentialReference): readonly CredentialTrust[]
}
export interface MutableCredentialStore extends CredentialStore {
  replaceCredential(tool: ToolName, value: unknown, expectedRevision: number, actor: string, now: number, expectedId?: string): CredentialReference
  findInstance(tool: ToolName, name: string): CredentialInstance | undefined
  createInstance(tool: ToolName, details: { name: string; description: string }, value: unknown, actor: string, now: number): CredentialInstance
  replaceInstance(tool: ToolName, name: string, value: unknown, expectedId: string, expectedRevision: number, actor: string, now: number): CredentialInstance
  deleteInstance(tool: ToolName, name: string, expectedId: string, expectedRevision: number): void
  setInstanceFlags(tool: ToolName, name: string, flags: { enabled?: boolean; readOnly?: boolean; description?: string }, expectedId: string, expectedRevision: number, actor: string, now: number): CredentialInstance
}

export interface MasterKey { bytes: Buffer; id: string }
export interface KeyProvider { getKey(): MasterKey }
export class MasterKeyMismatch extends ArtiumError {
  constructor(readonly requiredKeyId: string) { super('MASTER_KEY_INVALID', undefined, `Restart with the master key whose SHA-256 ID is ${requiredKeyId}.`) }
}
/** A store this release cannot upgrade yet. Its texts are written here and name only releases, access models and rule ids, so the startup log may show them. */
export class StoreUpgradeRefused extends ArtiumError {
  constructor(message: string, next: string) { super('STORE_SCHEMA_INVALID', message, next) }
}
export class EnvironmentKeyProvider implements KeyProvider {
  constructor(private readonly environment: NodeJS.ProcessEnv = process.env) {}
  getKey(): MasterKey {
    try {
      const file = this.environment.ARTIUM_AXI_MASTER_KEY_FILE
      const encoded = file ? undefined : this.environment.ARTIUM_AXI_MASTER_KEY ?? parseEnv(readFileSync(join(dirname(resolve(this.environment.ARTIUM_AXI_DATABASE_FILE ?? serverDefaults.database)), '.env'), 'utf8')).ARTIUM_AXI_MASTER_KEY
      const bytes = file ? readFileSync(file) : Buffer.from(encoded ?? '', 'base64')
      if (bytes.length !== 32 || (!file && bytes.toString('base64') !== encoded)) throw new Error()
      return { bytes, id: createHash('sha256').update(bytes).digest('hex') }
    } catch { throw new ArtiumError('MASTER_KEY_INVALID') }
  }
}
export function saveMasterKey(database: string, key: MasterKey): void {
  const file = join(dirname(database), '.env'), tmp = `${file}.${randomUUID()}`
  try {
    let contents = ''; try { contents = readFileSync(file, 'utf8') } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
    const remaining = contents.replace(/^[ \t]*(?:export[ \t]+)?([^#=\r\n]+?)[ \t]*=[ \t]*(?:"[^"]*"|'[^']*'|`[^`]*`|[^\r\n]*)[^\r\n]*(?:\r?\n|$)/gm, (a, n: string) => n.trim() === 'ARTIUM_AXI_MASTER_KEY' ? '' : a)
    writeFileSync(tmp, `${remaining}${remaining && !remaining.endsWith('\n') ? '\n' : ''}ARTIUM_AXI_MASTER_KEY=${key.bytes.toString('base64')}\n`, { mode: 0o600, flag: 'wx' })
    renameSync(tmp, file)
  } catch { throw new ArtiumError('MASTER_KEY_INVALID') } finally { rmSync(tmp, { force: true }) }
}

export const ENCRYPTED_TABLES = ['credentials', 'provider_credentials', 'ssh_credentials', 'ssh_execution_results', 'key_vaults'] as const
export interface EncryptedCredential { id: string; tool: string; schema_version: number; key_id: string; nonce: Buffer; ciphertext: Buffer; authentication_tag: Buffer }
const aad = (r: EncryptedCredential) => Buffer.from(JSON.stringify([r.schema_version, r.tool, r.id, r.key_id]))
export function encryptCredential(id: string, tool: string, plaintext: Buffer, key: MasterKey): EncryptedCredential {
  const row: EncryptedCredential = { id, tool, schema_version: 1, key_id: key.id, nonce: randomBytes(12), ciphertext: Buffer.alloc(0), authentication_tag: Buffer.alloc(0) }
  const cipher = createCipheriv('aes-256-gcm', key.bytes, row.nonce); cipher.setAAD(aad(row))
  row.ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]); row.authentication_tag = cipher.getAuthTag(); return row
}
export function decryptCredential(row: EncryptedCredential, key: MasterKey): Buffer {
  try {
    if (row.schema_version !== 1 || row.key_id !== key.id || row.nonce.length !== 12 || row.authentication_tag.length !== 16) throw new Error()
    const decipher = createDecipheriv('aes-256-gcm', key.bytes, row.nonce); decipher.setAAD(aad(row)); decipher.setAuthTag(row.authentication_tag)
    return Buffer.concat([decipher.update(row.ciphertext), decipher.final()])
  } catch { throw new ArtiumError('CREDENTIAL_INVALID') }
}
export function encryptJson(id: string, tool: string, value: unknown, key: MasterKey): EncryptedCredential { const pt = Buffer.from(JSON.stringify(value)); try { return encryptCredential(id, tool, pt, key) } finally { pt.fill(0) } }
export function decryptJson<T = Record<string, unknown>>(row: EncryptedCredential, key: MasterKey): T { const pt = decryptCredential(row, key); try { return JSON.parse(pt.toString('utf8')) as T } catch { throw new ArtiumError('CREDENTIAL_INVALID') } finally { pt.fill(0) } }

export function acquireMaintenanceLock(file: string): () => void {
  const dir = dirname(resolve(file)); mkdirSync(dir, { recursive: true, mode: 0o700 })
  const lockFile = join(realpathSync(dir), `${basename(file)}.maintenance`), lock = new Database(lockFile)
  try { chmodSync(lockFile, 0o600); lock.pragma('busy_timeout = 0'); lock.exec('BEGIN IMMEDIATE') }
  catch (e) { lock.close(); throw (e as { code?: string }).code === 'SQLITE_BUSY' ? new ArtiumError('MAINTENANCE_BUSY') : new ArtiumError('MAINTENANCE_UNAVAILABLE') }
  return () => { if (lock.open) lock.close() }
}

export interface SecretSource { getCredential(reference: CredentialReference): Promise<unknown>; getSettings?(reference: CredentialReference): Record<string, unknown>; vendorDecidesScope?(reference: CredentialReference): boolean; getTrust?(reference: CredentialReference): readonly CredentialTrust[] }
export class EmbeddedSecretSource implements SecretSource {
  constructor(private readonly store: Pick<CredentialStore, 'readCredential' | 'readToolSettings' | 'readCredentialTrust'>, private readonly keyVaults?: Pick<KeyVaultSecrets, 'resolve'>) {}
  getTrust = (ref: CredentialReference): readonly CredentialTrust[] => this.store.readCredentialTrust?.(ref) ?? []
  getSettings = (ref: CredentialReference): Record<string, unknown> => this.store.readToolSettings?.(ref.tool) ?? {}
  vendorDecidesScope = (ref: CredentialReference): boolean => callVendorDecidesScope(ref.tool)
  async getCredential(ref: CredentialReference): Promise<unknown> {
    // The credential carries the tool's settings, so it is read under the same rule as the settings themselves.
    this.store.readToolSettings?.(ref.tool)
    const credential = this.store.readCredential(ref); if (credential === undefined) throw new ArtiumError('REVISION_CONFLICT')
    if (isAwxOriginOnly(ref.tool, credential)) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    return this.keyVaults ? this.keyVaults.resolve(credential) : credential
  }
}

export class ProviderCredentials {
  private readonly key
  constructor(private readonly db: Database.Database, provider: KeyProvider) { this.key = provider.getKey() }
  read(id: string): { value: Record<string, unknown>; revision: number; updatedAt: number; updatedBy: string } | undefined {
    const row = stmt(this.db, 'SELECT * FROM provider_credentials WHERE id = ?').get(id) as (EncryptedCredential & { revision: number; updated_at: number; updated_by: string }) | undefined
    return row && { value: decryptJson(row, this.key), revision: row.revision, updatedAt: row.updated_at, updatedBy: row.updated_by }
  }
  replace(id: string, value: Record<string, unknown>, expectedRevision: number, actor: string, now: number): void {
    const cur = stmt(this.db, 'SELECT revision FROM provider_credentials WHERE id = ?').get(id) as { revision: number } | undefined
    if ((cur?.revision ?? 0) !== expectedRevision) throw new ArtiumError('REVISION_CONFLICT')
    upsertEncryptedRow(this.db, 'provider_credentials', id, 'sso:' + id, value, this.key, expectedRevision + 1, now, actor)
  }
}

export function rotateKey(file: string, oldProvider: KeyProvider, newProvider: KeyProvider) {
  const release = acquireMaintenanceLock(file)
  try {
    if (!existsSync(file)) throw new ArtiumError('CREDENTIAL_INVALID')
    const oldKey = oldProvider.getKey(), newKey = newProvider.getKey()
    if (oldKey.id === newKey.id) throw new ArtiumError('MASTER_KEY_INVALID', 'The new master key must differ from the old key.')
    const db = openStore(file, { getKey: () => oldKey })
    try {
      const receipt = { old_key_id: oldKey.id, new_key_id: newKey.id }
      new Audit(db, Date.now, () => {}).change({ event: 'admin-change', action: 'rotate-key', targetId: newKey.id, userId: null, tool: null, requestId: randomUUID(), clientAddress: null, outcome: 'success' }, () => {
        for (const table of ENCRYPTED_TABLES) {
          const update = stmt(db, `UPDATE ${table} SET schema_version=@schema_version, key_id=@key_id, nonce=@nonce, ciphertext=@ciphertext, authentication_tag=@authentication_tag WHERE id=@id AND tool=@tool`)
          for (const row of stmt(db, `SELECT * FROM ${table} ORDER BY id`).all() as EncryptedCredential[]) { const pt = decryptCredential(row, oldKey); try { update.run(encryptCredential(row.id, row.tool, pt, newKey)) } finally { pt.fill(0) } }
        }
        stmt(db, 'UPDATE store_metadata SET master_key_id = ? WHERE id = 1').run(newKey.id)
        stmt(db, 'INSERT INTO key_rotations (old_key_id, new_key_id) VALUES (@old_key_id, @new_key_id)').run(receipt)
      })
      return receipt
    } finally { db.close() }
  } catch (error) { throw error instanceof ArtiumError ? error : new ArtiumError('ROTATION_FAILED') } finally { release() }
}

const statementCache = new WeakMap<Database.Database, Map<string, Database.Statement>>(), nativeSettingsMigrated = new WeakSet<Database.Database>()
type SchemaEntry = { name: string, type: string, sql: string | null }
let cachedSchema: SchemaEntry[] | undefined
const cachedUpgradedSchemas = new Map<number, SchemaEntry[]>()

export function stmt(db: Database.Database, sql: string): Database.Statement {
  let cache = statementCache.get(db); if (!cache) statementCache.set(db, cache = new Map())
  let prepared = cache.get(sql); if (!prepared) cache.set(sql, prepared = db.prepare(sql)); return prepared
}
export function upsertEncryptedRow(db: Database.Database, table: 'credentials' | 'provider_credentials' | 'ssh_credentials', id: string, tool: string, value: unknown, key: MasterKey, revision: number, now: number, actor: string): void {
  stmt(db, `INSERT INTO ${table} (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, revision, updated_at, updated_by) VALUES (@id, @tool, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, @revision, @now, @actor) ON CONFLICT(id) DO UPDATE SET schema_version=excluded.schema_version, key_id=excluded.key_id, nonce=excluded.nonce, ciphertext=excluded.ciphertext, authentication_tag=excluded.authentication_tag, revision=excluded.revision, updated_at=excluded.updated_at, updated_by=excluded.updated_by`)
    .run({ ...encryptJson(id, tool, value, key), revision, now, actor })
}

const loadDirMigrations = (dir: string) => readdirSync(dir).filter(f => /^\d+-.+\.sql$/.test(f)).sort().map(f => ({ version: Number(f.split('-')[0]), sql: readFileSync(join(dir, f), 'utf8') }))
function baselineSchemaEntries(): SchemaEntry[] {
  if (cachedSchema) return cachedSchema
  const mem = new Database(':memory:')
  try { mem.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)'); mem.exec(BASELINE_SCHEMA); return (cachedSchema = mem.prepare('SELECT name, type, sql FROM sqlite_master').all() as SchemaEntry[]) } finally { mem.close() }
}
const migrationsAfterBaseline = [ACCESS_MODEL_SQL, ACCESS_MIGRATION_SQL, ACCESS_MISMATCHES_SQL, ACCESS_RESTORE_REVIEW_SQL, COMMAND_RESTRICTIONS_SQL, ACCESS_FINAL_SQL]
function upgradedSchemaEntries(applied: number): SchemaEntry[] {
  const cached = cachedUpgradedSchemas.get(applied); if (cached) return cached
  const mem = new Database(':memory:')
  try {
    mem.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)'); mem.exec(BASELINE_SCHEMA); for (const sql of migrationsAfterBaseline.slice(0, applied - BASELINE_VERSIONS.length)) mem.exec(sql)
    const entries = mem.prepare('SELECT name, type, sql FROM sqlite_master').all() as SchemaEntry[]; cachedUpgradedSchemas.set(applied, entries); return entries
  } finally { mem.close() }
}
function applyAccessModel(db: Database.Database): void {
  if (stmt(db, 'SELECT 1 FROM identities GROUP BY user_id HAVING COUNT(*) > 1 LIMIT 1').get()) throw new ArtiumError('STORE_SCHEMA_INVALID', 'A person has two linked SSO identities, which the role-based access model cannot carry over.', 'Keep one linked identity per person with the earlier image, then start this image again.')
  db.exec(ACCESS_MODEL_SQL); stmt(db, 'INSERT INTO migrations (version) VALUES (?)').run(ACCESS_MODEL_VERSION)
}
/**
 * Migration 48 removes the old access model, so it runs only on a store that has finished the move to the role model (proposal section 7.3).
 * Anything else is refused before any migration runs, and the store is left as it was.
 */
function requireFinishedMove(db: Database.Database): void {
  const settings = stmt(db, OLD_ACCESS_SETTINGS_SQL).get() ? stmt(db, OLD_ACCESS_MODEL_SQL).get() as { access_model: string } | undefined : undefined
  if (settings?.access_model === 'final') return
  // Release 0.0.66 knows migrations up to 41, and 0.0.70 opens a store that has that one.
  const direct = stmt(db, 'SELECT 1 FROM migrations WHERE version = 41').get() !== undefined, finish = 'finish the move to the role-based access model on its Access migration page, then start this image again.'
  throw settings
    ? new StoreUpgradeRefused(`This store has not finished the move to the role-based access model. Its access model is ${settings.access_model}.`, `Start release 0.0.70 with this store, ${finish}`)
    : new StoreUpgradeRefused('This store is from a release before the role-based access model.', `Start release ${direct ? '0.0.70 with this store' : '0.0.66 with this store first, then start release 0.0.70 with it'}, ${finish}`)
}
/**
 * In the role model the first rule by position wins, so a later rule for the same provider, claim and value gives nothing (proposal section 6.1).
 * Before the unique rule constraint is added those leftover duplicates are removed, each with an audit record. A duplicate that a person's role still names is refused instead,
 * because removing it would take that role away, and turning the role into one set by hand would keep it past the identity provider.
 */
function removeLeftoverDuplicateRules(db: Database.Database): void {
  const duplicates = stmt(db, `SELECT id, roleId, survivor, EXISTS (SELECT 1 FROM users u WHERE u.role_rule_id = ranked.id) AS named FROM (SELECT id, role_id AS roleId,
    row_number() OVER w AS rank, first_value(id) OVER w AS survivor FROM role_rules WINDOW w AS (PARTITION BY provider_id, claim, value ORDER BY position IS NULL, position, rowid)) ranked WHERE rank > 1 ORDER BY id`).all() as { id: string; roleId: string; survivor: string; named: number }[]
  const named = duplicates.filter(d => d.named)
  if (named.length) throw new StoreUpgradeRefused(`SSO rule${named.length === 1 ? '' : 's'} ${named.map(d => d.id).join(', ')} repeat${named.length === 1 ? 's' : ''} an earlier rule for the same claim value, and people still have the role ${named.length === 1 ? 'it' : 'they'} set.`,
    'Start release 0.0.70 with this store, delete or change those rules in Sign-in settings, then start this image again.')
  const now = Date.now()
  for (const d of duplicates) {
    stmt(db, 'DELETE FROM role_rules WHERE id = ?').run(d.id)
    stmt(db, "INSERT INTO audit (occurred_at, event, action, target_id, outcome, request_id, arguments) VALUES (?, 'admin-change', 'delete-role-rule', ?, 'success', ?, ?)").run(now, d.id, randomUUID(), JSON.stringify({ settings: [{ path: ['duplicateOf'], before: d.survivor, after: null }, { path: ['roleId'], before: d.roleId, after: null }] }))
  }
}
function applyAccessFinal(db: Database.Database): void {
  removeLeftoverDuplicateRules(db)
  db.exec(ACCESS_FINAL_SQL); stmt(db, 'INSERT INTO migrations (version) VALUES (?)').run(ACCESS_FINAL_VERSION)
}
export function validateSchema(db: Database.Database, directory?: string): void {
  const applied = stmt(db, 'SELECT version FROM migrations ORDER BY version').all() as { version: number }[]
  const expectedVersions = directory ? loadDirMigrations(directory).map(m => m.version) : [...SCHEMA_VERSIONS]
  if (!applied.length || applied.some((row, i) => row.version !== expectedVersions[i])) throw new ArtiumError('STORE_SCHEMA_INVALID')
  const expectedRows = !directory && applied.length > BASELINE_VERSIONS.length ? upgradedSchemaEntries(applied.length) : !directory && applied.length === BASELINE_VERSIONS.length ? baselineSchemaEntries() : (() => {
    const mem = new Database(':memory:')
    try { mem.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)'); for (const m of (directory ? loadDirMigrations(directory) : []).slice(0, applied.length)) mem.exec(m.sql); return mem.prepare('SELECT name, type, sql FROM sqlite_master').all() as SchemaEntry[] } finally { mem.close() }
  })()
  const def = stmt(db, 'SELECT sql FROM sqlite_master WHERE name = ? AND type = ?')
  for (const row of expectedRows) {
    const stored = def.get(row.name, row.type) as { sql: string | null } | undefined
    if (!stored || (stored.sql === null) !== (row.sql === null) || (row.sql !== null && !sameDefinition(stored.sql!, row.sql))) throw new ArtiumError('STORE_SCHEMA_INVALID')
  }
}

// A store upgraded through the per-file migrations that preceded the baseline keeps their comments, spacing and identifier quotes in its stored
// definitions, so definitions are compared as tagged tokens. A definition that cannot be read to its end never matches.
function sameDefinition(stored: string, expected: string): boolean {
  const tokens = schemaTokens(stored)
  return tokens !== null && tokens === schemaTokens(expected)
}

const sqlWhitespace = ' \t\n\f\r', operators = ['<=', '>=', '!=', '<>', '==', '||', '<<', '>>'], wordChar = /[A-Za-z0-9_$\u0080-\uffff]/
const asciiFold = (word: string) => word.replace(/[A-Z]/g, c => c.toLowerCase())
// SQLite's keywords (https://sqlite.org/lang_keywords.html). Quoting one makes it a name, so a quoted keyword never matches the keyword.
const sqlKeywords = new Set(`abort action add after all alter always analyze and as asc attach autoincrement before begin between by cascade case cast check collate column
  commit conflict constraint create cross current current_date current_time current_timestamp database default deferrable deferred delete desc detach distinct do drop each
  else end escape except exclude exclusive exists explain fail filter first following for foreign from full generated glob group groups having if ignore immediate in index
  indexed initially inner insert instead intersect into is isnull join key last left like limit match materialized natural no not nothing notnull null nulls of offset on or
  order others outer over partition plan pragma preceding primary query raise range recursive references regexp reindex release rename replace restrict returning right
  rollback row rows savepoint select set table temp temporary then ties to transaction trigger unbounded union unique update using vacuum values view virtual when where window
  with without`.split(/\s+/))
/** Names fold ASCII case and lose their quotes, as SQLite compares them, and an unquoted keyword is its own kind. String literals stay exact. Null when a quote or comment is never closed. */
function schemaTokens(sql: string): string | null {
  const tokens: string[] = []
  const closing = (start: number, close: string, doubledEscapes: boolean) => {
    for (let end = start + 1; end < sql.length; end++) if (sql[end] === close) { if (doubledEscapes && sql[end + 1] === close) end++; else return end }
    return -1
  }
  for (let i = 0; i < sql.length;) {
    const c = sql[i]!, pair = sql.slice(i, i + 2)
    if (sqlWhitespace.includes(c)) i++
    else if (pair === '--') { const end = sql.indexOf('\n', i); i = end < 0 ? sql.length : end }
    else if (pair === '/*') { const end = sql.indexOf('*/', i + 2); if (end < 0) return null; i = end + 2 }
    else if (c === "'") { const end = closing(i, "'", true); if (end < 0) return null; tokens.push(`s${sql.slice(i, end + 1)}`); i = end + 1 }
    else if (c === '"' || c === '`' || c === '[') {
      const close = c === '[' ? ']' : c, end = closing(i, close, c !== '['); if (end < 0) return null
      const name = sql.slice(i + 1, end); tokens.push(`i${asciiFold(c === '[' ? name : name.replaceAll(close + close, close))}`); i = end + 1
    } else if (wordChar.test(c)) { let end = i + 1; while (end < sql.length && wordChar.test(sql[end]!)) end++; const word = asciiFold(sql.slice(i, end)); tokens.push(`${/[0-9]/.test(c) ? 'n' : sqlKeywords.has(word) ? 'k' : 'i'}${word}`); i = end }
    else if (operators.includes(pair)) { tokens.push(`p${pair}`); i += 2 }
    else { tokens.push(`p${c}`); i++ }
  }
  return JSON.stringify(tokens)
}

const instanceSelect = 'SELECT id, tool, name, description, enabled, read_only, revision FROM credentials'
type InstanceRow = Omit<CredentialInstance, 'enabled' | 'readOnly'> & { enabled: number, read_only: number }
const toInstance = ({ enabled, read_only, ...row }: InstanceRow): CredentialInstance => ({ ...row, enabled: enabled === 1, readOnly: read_only === 1 })

function migrateNativeSettingsRow(db: Database.Database, row: EncryptedCredential, plaintext: Buffer, key: MasterKey): void {
  const parsed = toolSchema.safeParse(row.tool); if (!parsed.success) return
  const keys = Object.keys(nativeSettingsSchemas[parsed.data].shape); if (!keys.length) return
  let value: Record<string, unknown>; try { value = JSON.parse(plaintext.toString('utf8')) } catch { return }
  if (!value || typeof value !== 'object') return
  const settings = Object.fromEntries(Object.entries(value).filter(([k]) => keys.includes(k))); if (!Object.keys(settings).length) return
  const { native_settings: text } = stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(row.tool) as { native_settings: string }
  // Damaged stored settings stay as they are, so a limit that was lost never becomes settings that name none.
  let stored: Record<string, unknown> | undefined; try { stored = readableSettings(text) } catch { return }
  if (!stored) return
  stmt(db, 'UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify({ ...settings, ...stored }), row.tool)
  stmt(db, 'UPDATE credentials SET schema_version=@schema_version, key_id=@key_id, nonce=@nonce, ciphertext=@ciphertext, authentication_tag=@authentication_tag WHERE id=@id')
    .run(encryptJson(row.id, row.tool, Object.fromEntries(Object.entries(value).filter(([k]) => !keys.includes(k))), key))
}

export function createCredentialStore(db: Database.Database, provider: KeyProvider): MutableCredentialStore {
  const key = provider.getKey()
  if (!nativeSettingsMigrated.has(db)) {
    db.transaction(() => {
      for (const row of stmt(db, 'SELECT * FROM credentials').all() as EncryptedCredential[]) {
        const parsed = toolSchema.safeParse(row.tool)
        if (!parsed.success || !Object.keys(nativeSettingsSchemas[parsed.data].shape).length) continue
        const pt = decryptCredential(row, key); try { migrateNativeSettingsRow(db, row, pt, key) } finally { pt.fill(0) }
      }
    }).immediate(); nativeSettingsMigrated.add(db)
  }
  const findInstance = (tool: ToolName, name: string) => { const r = stmt(db, `${instanceSelect} WHERE tool = ? AND name = ?`).get(tool, name) as InstanceRow | undefined; return r && toInstance(r) }
  // Every path that creates an instance goes through this one step, so the roles' "added later" levels are copied in the same transaction.
  const insertInstance = (tool: ToolName, { name, description }: { name: string, description: string }, value: unknown, readOnly: boolean, actor: string, now: number) => {
    const row = encryptJson(randomUUID(), tool, value, key)
    stmt(db, 'INSERT INTO credentials (id, tool, name, description, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at, updated_by) VALUES (@id, @tool, @name, @description, @readOnly, @schema_version, @key_id, @nonce, @ciphertext, @authentication_tag, @now, @actor)').run({ ...row, name, description, readOnly: Number(readOnly), now, actor })
    copyLaterLevels(db, tool, row.id)
  }
  const requireInstance = (tool: ToolName, name: string, expectedId: string, expectedRevision: number) => { const cur = findInstance(tool, name); if (cur?.id !== expectedId || cur.revision !== expectedRevision) throw new ArtiumError('REVISION_CONFLICT'); return cur }
  return {
    readCredentialTrust: ref => readCredentialTrust(db, ref),
    readToolSettings: tool => callToolSettings(db, tool),
    findCredential: tool => { const r = stmt(db, 'SELECT id, tool, revision FROM credentials WHERE tool = ? LIMIT 2').all(tool) as CredentialReference[]; return r.length === 1 ? r[0] : undefined },
    readCredential(ref) {
      const row = stmt(db, 'SELECT * FROM credentials WHERE id = ? AND tool = ?').get(ref.id, ref.tool) as (EncryptedCredential & { revision: number }) | undefined
      if (!row || (ref.revision !== undefined && row.revision !== ref.revision)) return undefined
      return { ...decryptJson<Record<string, unknown>>(row, key), ...processToolSettings(db, ref.tool) }
    },
    replaceCredential(tool, value, expectedRevision, actor, now, expectedId) {
      const rows = stmt(db, 'SELECT id, revision FROM credentials WHERE tool = ? LIMIT 2').all(tool) as { id: string, revision: number }[]; if (rows.length > 1) throw new ArtiumError('INVALID_INPUT')
      const cur = rows[0]; if ((cur?.revision ?? 0) !== expectedRevision || (expectedId !== undefined && cur?.id !== expectedId)) throw new ArtiumError('REVISION_CONFLICT')
      if (cur) upsertEncryptedRow(db, 'credentials', cur.id, tool, value, key, cur.revision + 1, now, actor)
      else insertInstance(tool, { name: 'default', description: '' }, value, true, actor, now)
      nativeSettingsMigrated.delete(db); const row = stmt(db, 'SELECT id, revision FROM credentials WHERE tool = ?').get(tool) as { id: string, revision: number }; return { id: row.id, tool, revision: row.revision }
    },
    listInstances: tool => (stmt(db, `${instanceSelect} WHERE tool = ? ORDER BY name`).all(tool) as InstanceRow[]).map(toInstance),
    findInstance,
    createInstance(tool, { name, description }, value, actor, now) {
      if (!instanceNameSchema.safeParse(name).success || description.length > 500) throw new ArtiumError('INVALID_INPUT')
      if (findInstance(tool, name)) throw new ArtiumError('REVISION_CONFLICT')
      insertInstance(tool, { name, description }, value, true, actor, now); nativeSettingsMigrated.delete(db)
      return findInstance(tool, name)!
    },
    replaceInstance(tool, name, value, expectedId, expectedRevision, actor, now) {
      const cur = requireInstance(tool, name, expectedId, expectedRevision)
      stmt(db, 'UPDATE credentials SET schema_version=@schema_version, key_id=@key_id, nonce=@nonce, ciphertext=@ciphertext, authentication_tag=@authentication_tag, revision=revision+1, updated_at=@now, updated_by=@actor WHERE id=@id').run({ ...encryptJson(cur.id, tool, value, key), now, actor })
      nativeSettingsMigrated.delete(db)
      return findInstance(tool, name)!
    },
    deleteInstance(tool, name, expectedId, expectedRevision) { stmt(db, 'DELETE FROM credentials WHERE id = ?').run(requireInstance(tool, name, expectedId, expectedRevision).id) },
    setInstanceFlags(tool, name, flags, expectedId, expectedRevision, actor, now) {
      if ((flags.description?.length ?? 0) > 500) throw new ArtiumError('INVALID_INPUT')
      const cur = requireInstance(tool, name, expectedId, expectedRevision)
      stmt(db, 'UPDATE credentials SET enabled=COALESCE(@enabled, enabled), read_only=COALESCE(@readOnly, read_only), description=COALESCE(@description, description), revision=revision+1, updated_at=@now, updated_by=@actor WHERE id=@id')
        .run({ id: cur.id, enabled: flags.enabled === undefined ? null : Number(flags.enabled), readOnly: flags.readOnly === undefined ? null : Number(flags.readOnly), description: flags.description ?? null, now, actor })
      return findInstance(tool, name)!
    },
  }
}

export function migrate(db: Database.Database, directory?: string): number[] {
  const fk = db.pragma('foreign_keys', { simple: true }) === 1; if (fk && db.inTransaction) throw new ArtiumError('STORE_SCHEMA_INVALID')
  if (fk) db.pragma('foreign_keys = OFF')
  try {
    return db.transaction(() => {
      db.exec('CREATE TABLE IF NOT EXISTS migrations (version INTEGER PRIMARY KEY)')
      const applied = new Set((stmt(db, 'SELECT version FROM migrations').all() as { version: number }[]).map(r => r.version)), upgraded: number[] = []
      if (!directory) {
        const supported = new Set<number>(SCHEMA_VERSIONS); if ([...applied].some(v => !supported.has(v))) throw new ArtiumError('STORE_SCHEMA_INVALID')
        if (applied.size === 0) { db.exec(BASELINE_SCHEMA); upgraded.push(...BASELINE_VERSIONS) }
        else {
          if (!applied.has(ACCESS_FINAL_VERSION)) requireFinishedMove(db)
          if (!applied.has(41)) throw new ArtiumError('STORE_SCHEMA_INVALID')
          if (!applied.has(42)) { db.exec(PERF_INDEXES_SQL); stmt(db, 'INSERT INTO migrations (version) VALUES (42)').run(); upgraded.push(42) }
        }
        if (!applied.has(ACCESS_MODEL_VERSION)) { applyAccessModel(db); upgraded.push(ACCESS_MODEL_VERSION) }
        if (!applied.has(ACCESS_MIGRATION_VERSION)) { db.exec(ACCESS_MIGRATION_SQL); stmt(db, 'INSERT INTO migrations (version) VALUES (?)').run(ACCESS_MIGRATION_VERSION); upgraded.push(ACCESS_MIGRATION_VERSION) }
        if (!applied.has(ACCESS_MISMATCHES_VERSION)) { db.exec(ACCESS_MISMATCHES_SQL); stmt(db, 'INSERT INTO migrations (version) VALUES (?)').run(ACCESS_MISMATCHES_VERSION); upgraded.push(ACCESS_MISMATCHES_VERSION) }
        if (!applied.has(ACCESS_RESTORE_REVIEW_VERSION)) { db.exec(ACCESS_RESTORE_REVIEW_SQL); stmt(db, 'INSERT INTO migrations (version) VALUES (?)').run(ACCESS_RESTORE_REVIEW_VERSION); upgraded.push(ACCESS_RESTORE_REVIEW_VERSION) }
        if (!applied.has(COMMAND_RESTRICTIONS_VERSION)) { db.exec(COMMAND_RESTRICTIONS_SQL); stmt(db, 'INSERT INTO migrations (version) VALUES (?)').run(COMMAND_RESTRICTIONS_VERSION); upgraded.push(COMMAND_RESTRICTIONS_VERSION) }
        if (!applied.has(ACCESS_FINAL_VERSION)) { applyAccessFinal(db); upgraded.push(ACCESS_FINAL_VERSION) }
      } else {
        const files = loadDirMigrations(directory), supported = new Set(files.map(m => m.version))
        if ([...applied].some(v => !supported.has(v))) throw new ArtiumError('STORE_SCHEMA_INVALID')
        for (const { version, sql } of files) if (!applied.has(version)) { db.exec(sql); stmt(db, 'INSERT INTO migrations (version) VALUES (?)').run(version); upgraded.push(version) }
      }
      if ((db.pragma('foreign_key_check') as unknown[]).length) throw new ArtiumError('STORE_SCHEMA_INVALID')
      return upgraded
    }).immediate()
  } finally { if (fk) db.pragma('foreign_keys = ON') }
}

export function openStore(file: string, provider: KeyProvider = new EnvironmentKeyProvider()): Database.Database {
  const key = provider.getKey(); mkdirSync(dirname(file), { recursive: true, mode: 0o700 }); chmodSync(dirname(file), 0o700)
  const db = new Database(file)
  try {
    chmodSync(file, 0o600)
    for (const p of ['busy_timeout=5000', 'foreign_keys=OFF', 'cache_size=-64000', 'temp_store=MEMORY', 'mmap_size=268435456']) db.pragma(p)
    db.transaction(() => {
      const existingStore = stmt(db, "SELECT 1 FROM sqlite_master WHERE type = 'table' LIMIT 1").get(); migrate(db)
      const metadata = stmt(db, 'SELECT master_key_id FROM store_metadata WHERE id = 1').get() as { master_key_id: string } | undefined
      const rotation = stmt(db, 'SELECT new_key_id FROM key_rotations ORDER BY rowid DESC LIMIT 1').get() as { new_key_id: string } | undefined
      if (metadata && metadata.master_key_id !== key.id) throw new MasterKeyMismatch(metadata.master_key_id)
      if (rotation && rotation.new_key_id !== key.id) throw new MasterKeyMismatch(rotation.new_key_id)
      let totalRows = 0
      for (const table of ENCRYPTED_TABLES) {
        const rows = stmt(db, `SELECT id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag FROM ${table}`).all() as EncryptedCredential[]
        totalRows += rows.length
        for (const row of rows) { const pt = decryptCredential(row, key); try { if (table === 'credentials') migrateNativeSettingsRow(db, row, pt, key) } finally { pt.fill(0) } }
      }
      if (!metadata && existingStore && !rotation && totalRows === 0) throw new ArtiumError('MASTER_KEY_INVALID')
      if (!metadata) stmt(db, 'INSERT INTO store_metadata (id, master_key_id) VALUES (1, ?)').run(key.id)
      // A tool first seeded by this version starts with "Restrict commands" off. Every row that already exists keeps the value it has.
      const insertTool = stmt(db, "INSERT INTO tools (name, enabled, pinned_version, restrict_commands) VALUES (?, 0, '', 0) ON CONFLICT(name) DO NOTHING")
      for (const tool of toolSchema.options) insertTool.run(tool)
    }).immediate()
    // WAL mode is written into the file header, so it waits until nothing above has refused the store.
    for (const p of ['journal_mode=WAL', 'synchronous=NORMAL', 'foreign_keys=ON']) db.pragma(p)
    nativeSettingsMigrated.add(db); return db
  } catch (error) { db.close(); throw error }
}
