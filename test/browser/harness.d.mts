export function useAdminBrowser(name: string): {
  browser: (script: string) => string
  browserTarget: (path: string) => Promise<string>
  resize: (width: number, height: number) => string
}
