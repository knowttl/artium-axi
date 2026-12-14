import { addProviderOpenerId, renderSignIn, type SignInProps } from './pages-access.js'
export { addProviderOpenerId, type SignInProps }; export function SignIn(props: SignInProps): string { return renderSignIn(props).value }
