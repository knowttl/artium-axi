import { createHash, randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { z } from 'zod'
import { delegationScopeSchema, transferLimits, transferPrepareSchema, transferScopeSchema, transferTool } from '../shared/api.js'
import type { TransferScope } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import { hybridWritePolicy } from './adapters/hybrid.js'
import { beyondtrustWritePolicy } from './adapters/beyondtrust.js'
import { checkpointWritePolicy } from './adapters/checkpoint.js'
import { mgWritePolicy } from './adapters/mg.js'
import { giteaWritePolicy } from './adapters/gitea.js'
import { authDefaults } from './config.js'
import { checkToolPolicy } from './policy/policy.js'
import { verifyFamilyPrincipal } from './auth/tokens.js'

export interface TransferOwner {
  userId: string
  sessionFamilyId: string
  reauthenticatedAt?: number | null
}

// Hash the exact destination spelling; never normalize it into a different target
// or retain the absolute client destination in server metadata.
export function transferTargetDigest(destination: string): string {
  return createHash('sha256').update(destination, 'utf8').digest('hex')
}

export function transferAuditSelector(scope: TransferScope): string {
  return scope.selection.operation.startsWith('mail.') ? transferTargetDigest(scope.selection.selector) : scope.selection.selector
}

export function createTransferScope(owner: TransferOwner, credential: { id: string, revision: number },
  request: z.infer<typeof transferPrepareSchema>, now = Date.now()): TransferScope {
  const input = transferPrepareSchema.parse(request)
  const scope = transferScopeSchema.parse({ transferId: randomUUID(), userId: owner.userId,
    sessionFamilyId: owner.sessionFamilyId, credentialId: credential.id, credentialRevision: credential.revision, ...input,
    preparedAt: now, expiresAt: now + transferLimits.lifetimeMs })
  return Object.freeze({ ...scope, selection: Object.freeze(scope.selection) })
}

// These are metadata checks for the later dedicated bounded temporary store.
// Admission must serialize this check with reservation creation.
// The store must count every reservation, including partial files, until cleanup
// succeeds. Expiry alone must not free capacity or permit a disk fallback.
export function checkTransferCapacity(userId: string, reservations: readonly TransferScope[]): void {
  if (reservations.filter(scope => scope.userId === userId).length >= transferLimits.reservationsPerUser
    || reservations.length >= transferLimits.reservations
    || (reservations.length + 1) * transferLimits.artifactBytes > transferLimits.reservedBytes) {
    throw new ArtiumError('TOO_MANY_CALLS')
  }
}

export function checkTransferScope(scope: TransferScope, owner: TransferOwner, credentialRevision: number,
  request: z.infer<typeof transferPrepareSchema>, now = Date.now()): void {
  if (scope.expiresAt <= now) throw new ArtiumError('TOKEN_EXPIRED')
  if (scope.userId !== owner.userId || scope.sessionFamilyId !== owner.sessionFamilyId) throw new ArtiumError('TOKEN_INVALID')
  if (scope.credentialRevision !== credentialRevision) throw new ArtiumError('REVISION_CONFLICT')
  const input = transferPrepareSchema.parse(request)
  if (scope.targetDigest !== input.targetDigest || scope.selection.operation !== input.selection.operation
    || scope.selection.selector !== input.selection.selector || scope.selection.type !== input.selection.type) {
    throw new ArtiumError('INVALID_INPUT')
  }
}

// Call only with an authenticated owner, on preparation and again immediately
// before native execution/retrieval. This never grants upstream entitlement.
export function checkTransferAccess(db: Database.Database, owner: TransferOwner,
  operation: TransferScope['selection']['operation'], now = Date.now(), instanceId?: string): void {
  const family = db.prepare(`SELECT 1 FROM session_families WHERE id = ? AND user_id = ?
    AND revoked_at IS NULL AND expires_at > ?`).get(owner.sessionFamilyId, owner.userId, now)
  if (!family) throw new ArtiumError('TOKEN_INVALID')
  const principal = verifyFamilyPrincipal(db, owner.sessionFamilyId, now)
  if (principal.userId !== owner.userId) throw new ArtiumError('TOKEN_INVALID')
  if (principal.delegation) {
    const scope = delegationScopeSchema.parse(JSON.parse(principal.delegation.scopeJson))
    if (principal.delegation.readOnly || !scope.tools.some(item => item.tool === transferTool(operation) && item.commands?.includes(operation)
      && (instanceId === undefined || !item.instances || item.instances.includes(instanceId)))) {
      throw new ArtiumError('DELEGATED_SCOPE_DENIED')
    }
  } else if (principal.source === 'sso' && (owner.reauthenticatedAt == null || owner.reauthenticatedAt > now
    || owner.reauthenticatedAt + authDefaults.recentAuthMs <= now)) throw new ArtiumError('REAUTH_REQUIRED')
  checkTransferPolicy(db, owner.userId, operation)
}

export function checkTransferPolicy(db: Database.Database, userId: string, operation: TransferScope['selection']['operation']): void {
  const name = transferTool(operation)
  checkToolPolicy(db, userId, name)
  const tool = db.prepare('SELECT native_settings FROM tools WHERE name = ?').get(name) as { native_settings: string }
  const settings = JSON.parse(tool.native_settings)
  if (name === 'mg-axi' && !settings.enabledPacks?.includes('mail')) throw new ArtiumError('FLAG_BLOCKED')
  const state = (name === 'gitea-axi' ? giteaWritePolicy : name === 'beyondtrust-axi' ? beyondtrustWritePolicy : name === 'mg-axi' ? mgWritePolicy : name === 'checkpoint-axi' ? checkpointWritePolicy : hybridWritePolicy).read(settings)
  // A global write switch never enables an unselected download operation.
  if (!state.enabled || !state.supportedOperations?.includes(operation) || !state.allowedOperations.includes(operation)) {
    throw new ArtiumError('FLAG_BLOCKED')
  }
}
