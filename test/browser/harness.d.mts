/**
 * `fixture` 'role-editor' starts the server in the access trial with a role, three instances and its people.
 * 'access-migration' adds a second person, a writable Gitea instance, a Kubernetes session grant and a backup directory outside the data directory.
 * 'access' starts it in the trial with Maya Okafor on SOC Analyst and Vectra instances no role gives (proposal section 2.3).
 */
export function useAdminBrowser(name: string, fixture?: '' | 'role-editor' | 'access' | 'access-migration'): {
  browser: (script: string) => string
  browserTarget: (path: string) => Promise<string>
  resize: (width: number, height: number) => string
  chrome: (args: string[], input?: string) => string
  served: { url?: string, backupDirectory?: string }
}
