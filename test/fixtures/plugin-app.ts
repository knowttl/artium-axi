import { createServerShell, type ServerShell, type ShellOptions } from '../../src/server/shell.js'

export function createPluginApp(options: ShellOptions & { mount: (shell: ServerShell) => void }) {
  const shell = createServerShell(options)
  options.mount(shell)
  return shell.app
}
