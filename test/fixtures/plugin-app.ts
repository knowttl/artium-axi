import { createServerShell, type ServerShell, type ServerShellOptions } from '../../src/server/shell.js'

export function createPluginApp(options: ServerShellOptions & { mount: (shell: ServerShell) => void }) {
  const { mount, ...shellOptions } = options
  const shell = createServerShell(shellOptions)
  mount(shell)
  return shell.app
}
