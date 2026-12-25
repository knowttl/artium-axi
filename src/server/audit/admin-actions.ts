/** What Overview calls each administration change. An `admin-change` audit event takes its action from this list or `recordedActivity`, so a new action without a name does not compile. */
export const adminChangeNames = {
  'create-user': 'Added a user', 'update-user': 'Updated a person', 'set-user-role': 'Changed a person’s role', 'archive-user': 'Archived a person', 'unlock-user': 'Unlocked a person',
  'reset-user-password': 'Reset a password', 'revoke-user-session': 'Revoked a session', 'revoke-user-sessions': 'Signed a person out everywhere',
  'designate-break-glass': 'Made a person a break-glass admin', 'remove-break-glass': 'Ended a person’s break-glass access', 'recover-admin': 'Recovered an administrator from the server',
  'create-role': 'Created a role', 'rename-role': 'Renamed a role', 'delete-role': 'Deleted a role', 'replace-role-access': 'Changed what a role gives', 'replace-role-members': 'Changed who has a role',
  'update-tool': 'Updated a tool', 'set-tool-raw-api-off': 'Turned Raw API off for a tool', 'set-tool-raw-api-read': 'Set a tool’s Raw API to read', 'set-tool-raw-api-read-writes': 'Set a tool’s Raw API to read and writes',
  'set-tool-raw-api-routes': 'Changed a tool’s Raw API routes', 'migrate-tool-raw-api-routes': 'Moved Raw API routes into a tool’s settings',
  'set-tool-restrict-commands-on': 'Turned Restrict commands on for a tool', 'set-tool-restrict-commands-off': 'Turned Restrict commands off for a tool',
  'set-tool-show-secrets-on': 'Turned Show secrets on for a tool', 'set-tool-show-secrets-off': 'Turned Show secrets off for a tool',
  'create-instance': 'Added an instance', 'enable-instance': 'Turned an instance on', 'disable-instance': 'Turned an instance off', 'set-instance-read-only': 'Locked an instance read only', 'set-instance-writable': 'Unlocked an instance', 'edit-instance-description': 'Changed an instance’s description', 'delete-instance': 'Deleted an instance', 'replace-credential': 'Saved a tool credential',
  'save-awx-origin': 'Saved the AWX address', 'connect-github-device': 'Connected GitHub',
  'trust-certificate': 'Trusted a certificate', 'use-certificate-name': 'Set the certificate name to verify', 'remove-trusted-certificate': 'Removed a trusted certificate',
  'ssh-host-save': 'Saved an SSH host', 'ssh-host-delete': 'Deleted an SSH host', 'ssh-binding-save': 'Saved an SSH host’s account',
  'ssh-credential-save': 'Saved an SSH credential', 'ssh-credential-delete': 'Deleted an SSH credential',
  'create-provider': 'Added an SSO provider', 'update-provider': 'Updated an SSO provider', 'replace-provider-credential': 'Saved an SSO credential',
  'create-role-rule': 'Added an SSO role rule', 'update-role-rule': 'Updated an SSO role rule', 'delete-role-rule': 'Removed an SSO role rule', 'update-local-policy': 'Changed sign-in policy',
  'save-key-vault': 'Saved a key vault', 'delete-key-vault': 'Removed a key vault', 'key-vault-set': 'Saved a key vault from the server', 'key-vault-set-default': 'Chose the default key vault from the server', 'key-vault-remove': 'Removed a key vault from the server',
  'rotate-key': 'Rotated the encryption key', 'token-settings': 'Changed access token settings',
  'secret-intake-create': 'Asked for a secret in the browser', 'secret-intake-complete': 'Entered a secret in the browser',
  'resolve-access-restore-line': 'Resolved a restore review line', 'close-access-restore-review': 'Closed the restore review',
} as const

/** Actions earlier releases recorded, named while the audit log can still hold them. A release that stops recording an action moves its name here. */
export const retiredChangeNames = {
  'assign-user-roles': 'Changed a person’s roles', 'replace-role-tools': 'Changed a role’s tools', 'replace-role-tool-instances': 'Changed a role’s instance access',
  'grant-role-raw-api': 'Allowed Raw API for a role', 'revoke-role-raw-api': 'Removed Raw API from a role', 'grant-role-writes': 'Allowed writes for a role', 'revoke-role-writes': 'Removed writes from a role',
  'update-tool-user-grants': 'Changed a person’s tool grants', 'ssh-grant-save': 'Changed a person’s access to an SSH host',
  'access-trial-start': 'Started the access model trial', 'access-trial-pause': 'Paused the access model trial', 'access-trial-resume': 'Resumed the access model trial', 'access-trial-finish': 'Finished the move to the new access model',
  'set-access-backup-directory': 'Set the backup directory of the access model move', 'set-access-migration-decision': 'Decided an access change in the migration review',
  'repair-certificate-chain': 'Repaired a certificate chain', 'migrate-certificate-to-ca-trust': 'Moved a trusted certificate to CA trust',
  'keep-self-signed-certificate-pin': 'Kept trust in a self-signed certificate', 'keep-certificate-pin-no-issuing-ca-stored': 'Kept trust in a certificate without a stored CA',
} as const

/** Reads, checks and the use of a tool that are recorded as `admin-change` but change no administration setting, so Overview does not list them. */
export const recordedActivity = [
  'check-key-vault', 'ssh-audit-read', 'ssh-audit-export', 'ssh-execution-list', 'ssh-execution-read', 'ssh-execution-cancel', 'ssh-connection-list', 'ssh-connection-show', 'ssh-connection-set', 'ssh-connection-close',
  'kubernetes-workspace-create', 'kubernetes-workspace-show', 'kubernetes-workspace-upload', 'kubernetes-workspace-download', 'kubernetes-workspace-retrieve', 'kubernetes-workspace-delete',
  'kubernetes-session-show', 'kubernetes-session-confirm', 'kubernetes-session-output', 'kubernetes-session-artifact', 'kubernetes-session-tunnel', 'kubernetes-session-cancel',
] as const

export type AdminChangeAction = keyof typeof adminChangeNames
export type RecordedActivity = typeof recordedActivity[number]
export type AdminAction = AdminChangeAction | RecordedActivity
