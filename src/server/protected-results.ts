import { createHash, randomUUID } from 'node:crypto'
import { ArtiumError } from '../shared/errors.js'
import type { CredentialReference } from './store/credential-store.js'
import { protectedResultLimits } from './config.js'

/** `change` is set when a change produced the result, which then needs Read/write on the instance when it is collected. */
export interface ResultScope { userId: string, credential: CredentialReference, operation: string, familyId?: string, familyOnly?: boolean, delegated?: boolean, trustRevision?: string, change?: boolean }
type ResultOwner = Pick<ResultScope, 'userId' | 'operation' | 'familyId' | 'familyOnly'> & { tool: CredentialReference['tool'] }

export class ProtectedResults {
  private readonly entries = new Map<string, { scope: ResultScope, bytes?: Buffer, expires: number, timer: NodeJS.Timeout }>()
  private remove(id: string) { const e = this.entries.get(id); if (e) { clearTimeout(e.timer); e.bytes = undefined; this.entries.delete(id) } }
  clear() { for (const id of this.entries.keys()) this.remove(id) }
  invalidate(refused: (scope: ResultScope) => boolean) { for (const [id, e] of this.entries) if (refused(e.scope)) this.remove(id) }

  reserve(scope: ResultScope) {
    const now = Date.now()
    for (const [id, e] of this.entries) if (e.expires <= now) this.remove(id)
    const vals = [...this.entries.values()]
    if (this.entries.size >= protectedResultLimits.total || vals.filter(e => e.scope.userId === scope.userId).length >= protectedResultLimits.perUser
      || scope.delegated && vals.filter(e => e.scope.userId === scope.userId && e.scope.delegated).length >= 2) throw new ArtiumError('TOO_MANY_CALLS')
    const id = randomUUID()
    const entry: { scope: ResultScope, bytes?: Buffer, expires: number, timer: NodeJS.Timeout } = {
      scope: { ...scope, credential: { ...scope.credential } }, expires: now + protectedResultLimits.lifetimeMs,
      timer: setTimeout(() => this.remove(id), protectedResultLimits.lifetimeMs).unref(),
    }
    this.entries.set(id, entry)
    return {
      commit: (bytes: Buffer) => {
        if (bytes.length > protectedResultLimits.bytes) throw new ArtiumError('OUTPUT_LIMIT')
        if (this.entries.get(id) !== entry || entry.expires <= Date.now() || entry.bytes) throw new ArtiumError('NOT_FOUND')
        entry.bytes = Buffer.from(bytes)
        return { id, operation: scope.operation, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'),
          path: `/v1/results/${scope.credential.tool}/${encodeURIComponent(scope.operation)}/${id}` }
      },
      cancel: () => { this.remove(id) },
    }
  }

  private owned(id: string, owner: ResultOwner) {
    const e = this.entries.get(id)
    if (e && e.expires <= Date.now()) this.remove(id)
    if (!e?.bytes || e.expires <= Date.now() || e.scope.userId !== owner.userId
      || owner.familyOnly && e.scope.familyId !== owner.familyId || e.scope.familyId !== undefined && e.scope.familyId !== owner.familyId
      || e.scope.operation !== owner.operation || e.scope.credential.tool !== owner.tool) throw new ArtiumError('NOT_FOUND')
    return e
  }

  credential(id: string, owner: ResultOwner): CredentialReference { return { ...this.owned(id, owner).scope.credential } }
  madeByChange(id: string, owner: ResultOwner): boolean { return this.owned(id, owner).scope.change === true }

  take(id: string, scope: ResultScope, beforeTake?: () => void): Buffer {
    const e = this.owned(id, { ...scope, tool: scope.credential.tool })
    if (e.scope.trustRevision !== undefined && e.scope.trustRevision !== scope.trustRevision
      || e.scope.credential.id !== scope.credential.id || e.scope.credential.revision !== scope.credential.revision) throw new ArtiumError('NOT_FOUND')
    const bytes = e.bytes!
    beforeTake?.(); this.remove(id); return bytes
  }
}
