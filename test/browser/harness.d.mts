/**
 * `fixture` 'role-editor' starts the server with a role, three instances and its people.
 * 'access' starts it with Maya Okafor on SOC Analyst and Vectra instances no role gives (proposal section 2.3).
 * 'access-e2e' starts it with Hybrid Analysis and Tenable instances and Noor Haddad, a local user on Night Shift.
 * 'role-editor-scale' starts it with three instances of every tool, three SSH hosts and Operations, a role of 500 synthetic people.
 * 'tool-template' starts it with Vectra, Kubernetes and SSH instances, one locked on each, and SOC Analyst and Readers reaching them.
 * 'controls' starts it with the Raw API mode of Vectra on, so a role can allow its raw API calls.
 */
export function useAdminBrowser(name: string, fixture?: '' | 'role-editor' | 'access' | 'access-e2e' | 'role-editor-scale' | 'tool-template' | 'controls'): {
  browser: (script: string) => string
  browserTarget: (path: string) => Promise<string>
  resize: (width: number, height: number) => string
  chrome: (args: string[], input?: string) => string
  served: { url?: string, ca?: string }
  /** The fixture's address and the CA file a client needs to trust it, once the fixture has started. */
  fixture: () => { base: string, ca: string }
}

/** The built CLI bundle, for journeys that call the server as a person does. */
export function clientBundle(): string
