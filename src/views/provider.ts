import { renderProvider, type ProviderProps } from './pages-access.js'
export type { ProviderProps }; export function Provider(props: ProviderProps): string { return renderProvider(props).value }
