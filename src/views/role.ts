import { renderRole, type RoleProps } from './pages-core.js'
export type { RoleProps }; export function Role(props: RoleProps): string { return renderRole(props).value }
