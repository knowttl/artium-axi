import { renderSessions, type SessionsProps } from './pages-core.js'
export type { SessionsProps }; export function Sessions(props: SessionsProps): string { return renderSessions(props).value }
