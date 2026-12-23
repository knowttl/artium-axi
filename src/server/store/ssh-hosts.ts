import type Database from 'better-sqlite3'
import type { KeyProvider } from './key-provider.js'
import { decryptJson, type EncryptedCredential } from './crypto.js'
import { stmt, upsertEncryptedRow } from './db.js'
import { ArtiumError } from '../../shared/errors.js'
import { sshCredentialValue, type SshCredentialValue } from '../../shared/ssh-admin.js'
import { decideAccessList, roleModelDecides, sshHostReached } from '../policy/policy.js'

export interface SshHost { id: string; address: string; port: number; username: string }
interface Binding extends SshHost { approved_host_keys: string; allowed_addresses: string; credential_id: string; host_revision: number; binding_revision: number; credential_revision: number; read_only: number; command_seconds: number; output_bytes: number; idle_minutes: number }

export function nextSshRevision(db: Database.Database, table: 'ssh_hosts' | 'ssh_credentials', id: string, revision: number, create = false): number {
  const row = stmt(db, `SELECT revision FROM ${table} WHERE id = ?`).get(id) as { revision: number } | undefined
  if (!row && !create) throw new ArtiumError('NOT_FOUND')
  if ((row?.revision ?? 0) !== revision) throw new ArtiumError('REVISION_CONFLICT')
  const retired = !row ? stmt(db, 'SELECT revision FROM ssh_retired_revisions WHERE kind=? AND id=?').get(table, id) as { revision: number } | undefined : undefined
  return (row?.revision ?? retired?.revision ?? 0) + 1
}

const bindingColumns = 'h.id, h.address, h.port, h.approved_host_keys, h.allowed_addresses, b.username, b.credential_id, h.revision AS host_revision, b.revision AS binding_revision, c.revision AS credential_revision, h.read_only, h.command_seconds, h.output_bytes, h.idle_minutes'
const usableHosts = (db: Database.Database, sudo: boolean) => stmt(db, `SELECT ${bindingColumns} FROM ssh_hosts h JOIN ssh_bindings b ON b.host_id = h.id JOIN ssh_credentials c ON c.id = b.credential_id WHERE h.enabled = 1 AND b.sudo = ? ORDER BY h.id`).all(Number(sudo)) as Binding[]
export const hasSshConfiguration = (db: Database.Database, userId: string | null = null): boolean => userId !== null && roleModelDecides(db) ? usableHosts(db, false).some(h => sshHostReached(db, userId, h.id, false)) : Boolean(stmt(db,
  'SELECT 1 FROM ssh_hosts h JOIN ssh_bindings b ON b.host_id = h.id WHERE h.enabled = 1 AND b.sudo = 0 AND (? IS NULL OR EXISTS (SELECT 1 FROM ssh_grants g WHERE g.host_id = h.id AND g.user_id = ? AND g.shell = 1)) LIMIT 1').get(userId, userId))

export class SshHosts {
  constructor(private readonly db: Database.Database, private readonly provider: KeyProvider) {}
  replaceCredential(id: string, value: SshCredentialValue, expectedRevision: number, actor: string): number {
    const revision = nextSshRevision(this.db, 'ssh_credentials', id, expectedRevision, true)
    upsertEncryptedRow(this.db, 'ssh_credentials', id, 'ssh-axi', value, this.provider.getKey(), revision, Date.now(), actor)
    return revision
  }
  private bindings(userId: string, sudo = false): Binding[] {
    return decideAccessList(this.db, { userId, tool: 'ssh-axi', kind: sudo ? 'ssh-list:sudo' : 'ssh-list' },
      () => stmt(this.db, 'SELECT h.id, h.address, h.port, h.approved_host_keys, h.allowed_addresses, b.username, b.credential_id, h.revision AS host_revision, b.revision AS binding_revision, c.revision AS credential_revision, h.read_only, h.command_seconds, h.output_bytes, h.idle_minutes FROM ssh_hosts h JOIN ssh_bindings b ON b.host_id = h.id JOIN ssh_credentials c ON c.id = b.credential_id JOIN ssh_grants g ON g.host_id = h.id WHERE g.user_id = ? AND g.shell = 1 AND h.enabled = 1 AND b.sudo = ? AND (? = 0 OR g.sudo = 1) ORDER BY h.id').all(userId, Number(sudo), Number(sudo)) as Binding[],
      () => usableHosts(this.db, sudo).filter(h => sshHostReached(this.db, userId, h.id, sudo)), h => h.id)
  }
  list = (userId: string): SshHost[] => this.bindings(userId).map(({ id, address, port, username }) => ({ id, address, port, username }))
  dispatchGuard(userId: string, hostId?: string): () => void {
    const read = () => JSON.stringify(this.bindings(userId).filter(h => !hostId || h.id === hostId)), snapshot = read()
    return () => { if (read() !== snapshot) throw new ArtiumError('CREDENTIAL_INVALID') }
  }
  executionBinding(userId: string, hostId: string, sudo = false): Binding {
    const b = this.bindings(userId, sudo).find(h => h.id === hostId)
    if (!b) throw new ArtiumError('NOT_FOUND')
    return b
  }
  profile(userId: string, hostId: string, sudo = false): Record<string, unknown> {
    const b = this.executionBinding(userId, hostId, sudo)
    const row = stmt(this.db, "SELECT * FROM ssh_credentials WHERE id = ? AND tool = 'ssh-axi'").get(b.credential_id) as EncryptedCredential | undefined
    if (!row) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    const secret = sshCredentialValue.safeParse(decryptJson(row, this.provider.getKey()))
    if (!secret.success) throw new ArtiumError('CREDENTIAL_INVALID')
    return { address: b.address, port: b.port, username: b.username, approvedHostKeys: JSON.parse(b.approved_host_keys), allowedAddresses: JSON.parse(b.allowed_addresses), ...secret.data }
  }
}
