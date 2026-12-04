import type Database from 'better-sqlite3'
import type { Adapter } from '../../src/server/adapters/types.js'
import type { Audit } from '../../src/server/audit/audit.js'
import type { IdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { toolRunPlugin } from '../../src/server/routes/tool-run.js'
import type { Runner } from '../../src/server/runner/runner.js'
import { createServerShell, type ServerShell, type ShellOptions } from '../../src/server/shell.js'

export function createPluginApp(options: ShellOptions & { mount: (shell: ServerShell) => void }) {
  const shell = createServerShell(options)
  options.mount(shell)
  return shell.app
}

export function createToolRunApp(options: {
  db: Database.Database
  audit: Audit
  runner: Runner
  resolver: IdentityResolver
  adapters: readonly Adapter<unknown>[]
  environment?: NodeJS.ProcessEnv
}) {
  return createPluginApp({
    db: options.db,
    audit: options.audit,
    environment: options.environment,
    mount(shell) {
      shell.mount(toolRunPlugin, {
        runner: options.runner,
        resolver: options.resolver,
        adapters: options.adapters,
      })
    },
  })
}
