import { renderTokens, type TokensProps } from './pages-access.js'
export type { TokensProps }; export function Tokens(props: TokensProps): string { return renderTokens(props).value }
