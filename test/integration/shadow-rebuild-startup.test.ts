import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, test } from 'vitest'
import { createAppShell } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import type { AccessModel } from '../../src/server/store/role-access.js'
import { seedToolUser } from '../fixtures/tokens.js'

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 6).toString('base64') })
let cleanup: (() => Promise<void>) | undefined
afterEach(async () => { await cleanup?.(); cleanup = undefined })

// A fresh server on a store whose old-model grants changed since the last rebuild.
async function startOnOldGrants(model: AccessModel) {
  const directory = mkdtempSync(join(tmpdir(), 'artium-shadow-start-')), db = openStore(join(directory, 'artium.db'), key), store = createCredentialStore(db, key)
  await seedToolUser(db)
  db.prepare('UPDATE access_settings SET access_model = ?').run(model)
  const state = () => db.prepare('SELECT source_revision = rebuilt_revision AS current FROM access_migration_state WHERE id = 1').get() as { current: number }
  const roleTools = () => db.prepare("SELECT tool FROM role_tool_access WHERE role_id = 'synthetic-role' ORDER BY tool").all()
  const before = { current: state().current, roleTools: roleTools() }
  const runner = await Runner.create(join(directory, 'calls'))
  const { app } = createAppShell({ db, runner, audit: new Audit(db, Date.now, () => {}), adapters: [], credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} })
  cleanup = async () => { await app.close(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) }
  await app.ready()
  return { before, after: { current: state().current, roleTools: roleTools() },
    // SSH access rebuilds into host grants, not tool rows.
    oldTools: db.prepare("SELECT tool FROM role_tools WHERE role_id = 'synthetic-role' AND tool <> 'ssh-axi' ORDER BY tool").all() }
}

test('in shadow a fresh server rebuilds the role model from the old grants when it starts, so the shadow comparison runs from the first call', async () => {
  const { before, after, oldTools } = await startOnOldGrants('shadow')
  expect(before).toEqual({ current: 0, roleTools: [] })
  expect(oldTools.length).toBeGreaterThan(0)
  expect(after).toEqual({ current: 1, roleTools: oldTools })
})

test('outside shadow starting the server leaves the role model as it is', async () => {
  const { before, after } = await startOnOldGrants('trial')
  expect(after).toEqual(before)
})
