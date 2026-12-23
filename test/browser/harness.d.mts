export function useAdminBrowser(name: string, fixture?: Record<string, string>): {
  browser: (script: string) => string
  browserTarget: (path: string) => Promise<string>
  chrome: (args: string[], input?: string) => string
  served: { url?: string, backupDirectory?: string }
}
