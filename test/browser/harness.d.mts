/** `fixture` 'role-editor' starts the server in the access trial with a role, three instances and its people. */
export function useAdminBrowser(name: string, fixture?: '' | 'role-editor'): {
  browser: (script: string) => string
  browserTarget: (path: string) => Promise<string>
  resize: (width: number, height: number) => string
}
