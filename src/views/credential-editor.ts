import { renderCredentialEditor, type CredentialControl, type CredentialEditorProps } from './credentials.js'
export type { CredentialControl, CredentialEditorProps }; export function CredentialEditor(props: CredentialEditorProps): string { return renderCredentialEditor(props).value }
