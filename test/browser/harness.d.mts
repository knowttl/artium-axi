/**
 * `fixture` 'role-editor' starts the server in the access trial with a role, three instances and its people.
 * 'access-migration' adds a second person, a writable Gitea instance, a Kubernetes session grant and a backup directory outside the data directory.
 * 'access' starts it in the trial with Maya Okafor on SOC Analyst and Vectra instances no role gives (proposal section 2.3).
 * 'access-e2e' starts it in the trial with Hybrid Analysis and Tenable instances and Noor Haddad, a local user on Night Shift.
 * 'role-editor-scale' starts it in the trial with three instances of every tool, three SSH hosts and Operations, a role of 500 synthetic people.
 * 'tool-template' starts it in the trial with Vectra, Kubernetes and SSH instances, one locked on each, and SOC Analyst and Readers reaching them.
 */
export function useAdminBrowser(name: string, fixture?: '' | 'role-editor' | 'access' | 'access-migration' | 'access-e2e' | 'role-editor-scale' | 'tool-template'): {
  browser: (script: string) => string
  browserTarget: (path: string) => Promise<string>
  resize: (width: number, height: number) => string
  chrome: (args: string[], input?: string) => string
  served: { url?: string, ca?: string, backupDirectory?: string }
  /** The fixture's address and the CA file a client needs to trust it, once the fixture has started. */
  fixture: () => { base: string, ca: string }
}

/** The built CLI bundle, for journeys that call the server as a person does. */
export function clientBundle(): string
