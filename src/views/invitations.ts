import { renderInvitations, type InvitationsProps } from './pages-core.js'
export type { InvitationsProps }; export function Invitations(props: InvitationsProps): string { return renderInvitations(props).value }
