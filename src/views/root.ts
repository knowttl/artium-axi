import { html, type RawHtml } from './html.js'
import { renderAccount, renderProvider, renderSignIn, renderSignInMatches, renderTokens, type AccountProps, type ProviderProps, type SignInMatchesProps, type SignInProps, type TokensProps } from './pages-access.js'
import { renderInvitations, renderOverview, renderPeople, renderPerson, renderRole, renderRoles, type InvitationsProps, type OverviewProps, type PeopleProps, type PersonProps, type RoleProps, type RolesProps } from './pages-core.js'
import { renderAuditLog, renderKeyVaults, renderSshAudit, renderSshCredentials, renderSshHosts, type AuditProps, type KeyVaultsProps, type SshAuditProps, type SshCredentialsProps, type SshHostsProps } from './pages-ops.js'
import { renderInstance, renderTool, renderTools, type InstanceProps, type ToolProps, type ToolsProps } from './pages-tools.js'
import { renderRoleEditor, type RoleEditorProps } from './pages-role.js'
import { renderMigration, renderNeedsReview, renderRestoreReview, type MigrationProps, type NeedsReviewProps, type RestoreReviewProps } from './pages-migration.js'
import { renderAuth, renderFrame, type AuthProps, type FrameProps } from './shell.js'
import { confirmationDialog, leaveDialog, reauthDialog, toastRegion, withAccessModel, withConfirmations, type AccessModelName, type ConfirmationTokens, type ThemeMode } from './ui.js'

export interface ViewProps {
  overview: OverviewProps, auth: AuthProps, people: PeopleProps, person: PersonProps, roles: RolesProps, role: RoleProps, roleEditor: RoleEditorProps,
  invitations: InvitationsProps, tools: ToolsProps, tool: ToolProps, instance: InstanceProps, signIn: SignInProps,
  signInMatches: SignInMatchesProps, provider: ProviderProps, tokens: TokensProps, audit: AuditProps, sshAudit: SshAuditProps,
  sshHosts: SshHostsProps, sshCredentials: SshCredentialsProps, account: AccountProps, keyVaults: KeyVaultsProps,
  accessMigration: MigrationProps, accessNeedsReview: NeedsReviewProps, accessRestore: RestoreReviewProps,
}
export type ViewName = keyof ViewProps

const views: { [K in Exclude<ViewName, 'auth'>]: (props: ViewProps[K]) => RawHtml } = {
  overview: renderOverview, people: renderPeople, person: renderPerson, roles: renderRoles, role: renderRole, roleEditor: renderRoleEditor,
  invitations: renderInvitations, tools: renderTools, tool: renderTool, instance: renderInstance, signIn: renderSignIn,
  signInMatches: renderSignInMatches, provider: renderProvider, tokens: renderTokens, audit: renderAuditLog,
  sshAudit: renderSshAudit, sshHosts: renderSshHosts, sshCredentials: renderSshCredentials, account: renderAccount, keyVaults: renderKeyVaults,
  accessMigration: renderMigration, accessNeedsReview: renderNeedsReview, accessRestore: renderRestoreReview,
}

export function renderRoot<Name extends ViewName>({ name, props, frame, mode, confirmations, accessModel }: {
  name: Name, props: ViewProps[Name], frame?: FrameProps, mode: ThemeMode, confirmations: ConfirmationTokens, accessModel?: AccessModelName
}): string {
  return withAccessModel(accessModel, () => withConfirmations(confirmations, () => {
    const view = name === 'auth'
      ? renderAuth({ ...(props as AuthProps), mode })
      : (views[name as Exclude<ViewName, 'auth'>] as (p: ViewProps[Name]) => RawHtml)(props)
    if (!frame) return html`${toastRegion()}${view}`.value
    return html`${toastRegion()}${renderFrame({ ...frame, mode, children: view })}${confirmationDialog()}${leaveDialog()}${reauthDialog(frame.sso)}`.value
  }))
}
export const Root = renderRoot
