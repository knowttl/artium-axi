import { renderAuth, type AuthBlock, type AuthButton, type AuthField, type AuthProps } from './shell.js'
import type { ThemeMode } from './ui.js'
export type { AuthBlock, AuthButton, AuthField, AuthProps }; export function Auth(props: AuthProps & { mode: ThemeMode }): string { return renderAuth(props).value }
