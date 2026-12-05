export function useAdminBrowser(name: string): {
  browser: (script: string) => string
  browserTarget: (path: string) => Promise<string>
}
