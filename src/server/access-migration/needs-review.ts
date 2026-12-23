// Who keeps a generated role on Needs review: its active people and its open invitations. An archived person cannot gain a role, so cannot be moved off one.
export const generatedRolePeopleSql = (role: string): string => `SELECT id FROM users WHERE role_id = ${role} AND archived_at IS NULL`
export const generatedRoleInvitationsSql = (role: string): string => `SELECT id FROM invitations WHERE role_id = ${role} AND claimed_at IS NULL AND revoked_at IS NULL`

/** Whether the migration pages still have work: the move is not final, a restore review is open, or a generated role is still on Needs review. */
export const accessMigrationPendingSql = `((SELECT access_model FROM access_settings WHERE id = 1) != 'final' OR EXISTS (SELECT 1 FROM access_restore_review)
  OR EXISTS (SELECT 1 FROM access_migration_generated_roles g WHERE EXISTS (${generatedRolePeopleSql('g.role_id')}) OR EXISTS (${generatedRoleInvitationsSql('g.role_id')})))`
