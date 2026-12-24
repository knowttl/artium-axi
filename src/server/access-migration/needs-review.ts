import type Database from 'better-sqlite3'
import { stmt } from '../store/db.js'

// Who keeps a generated role on Needs review: its active people and its open invitations. An archived person cannot gain a role, so cannot be moved off one.
export const generatedRolePeopleSql = (role: string): string => `SELECT id FROM users WHERE role_id = ${role} AND archived_at IS NULL`
export const generatedRoleInvitationsSql = (role: string): string => `SELECT id FROM invitations WHERE role_id = ${role} AND claimed_at IS NULL AND revoked_at IS NULL`

/** Whether a generated role is still on Needs review. */
export const needsReviewPendingSql = `EXISTS (SELECT 1 FROM access_migration_generated_roles g WHERE EXISTS (${generatedRolePeopleSql('g.role_id')}) OR EXISTS (${generatedRoleInvitationsSql('g.role_id')}))`
/** Whether a restore review is open. */
export const restoreReviewOpenSql = 'EXISTS (SELECT 1 FROM access_restore_review)'

export interface GeneratedRole { id: string; name: string; sources: string[]; people: string[]; invitations: string[] }
/**
 * The generated roles with the roles they were built from, their active people and the open invitations that point at them. They stay on Needs review until none has either.
 * A role held only by archived people counts as resolved.
 */
export function readGeneratedRoles(db: Database.Database): GeneratedRole[] {
  const ids = (sql: string, id: string) => (stmt(db, sql).all(id) as { id: string }[]).map(r => r.id)
  return (stmt(db, 'SELECT r.id, r.name FROM access_migration_generated_roles g JOIN roles r ON r.id = g.role_id ORDER BY r.id').all() as { id: string; name: string }[])
    .map(g => ({ ...g, sources: ids('SELECT source_role_id AS id FROM generated_role_sources WHERE role_id = ? ORDER BY source_role_id', g.id), people: ids(`${generatedRolePeopleSql('?')} ORDER BY id`, g.id), invitations: ids(`${generatedRoleInvitationsSql('?')} ORDER BY id`, g.id) }))
}
