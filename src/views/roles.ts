import { renderRoles, type RolesProps } from './pages-core.js'
export type { RolesProps }; export function Roles(props: RolesProps): string { return renderRoles(props).value }
