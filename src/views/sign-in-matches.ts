import { renderSignInMatches, type SignInMatchesProps } from './pages-access.js'
export type { SignInMatchesProps }; export function SignInMatches(props: SignInMatchesProps): string { return renderSignInMatches(props).value }
