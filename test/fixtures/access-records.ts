import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { createAdoAdapter } from '../../src/server/adapters/ado.js'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createAzAdapter } from '../../src/server/adapters/az.js'
import { createGhAdapter } from '../../src/server/adapters/gh.js'
import { createKubernetesAdapter } from '../../src/server/adapters/kubernetes.js'
import { createProxmoxAdapter } from '../../src/server/adapters/proxmox.js'
import { createBeyondtrustAdapter, createCheckpointAdapter, createFalconAdapter, createGiteaAdapter, createHaAdapter, createHybridAdapter, createLdapAdapter, createMgAdapter, createShodanAdapter, createTechnitiumAdapter, createTenableAdapter, createUnifiAdapter, createVectraAdapter } from '../../src/server/adapters/standard.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import type { ToolName } from '../../src/server/store/db.js'

// Seeds access records with synthetic people, roles and instances only.

export async function accessAdapters(): Promise<Adapter<unknown>[]> {
  const source = { getCredential: async () => ({}) }, log = join(process.cwd(), 'synthetic-access-records.log')
  return [createAdoAdapter(source), createAwxAdapter(source), createAzAdapter(source, log), createBeyondtrustAdapter(source, log), createCheckpointAdapter(source, log),
    createFalconAdapter(source, log), createGhAdapter(source), createGiteaAdapter(source, log), createHaAdapter(source, log), createHybridAdapter(source, log), createLdapAdapter(source),
    createMgAdapter(source, log), createProxmoxAdapter(source, log), createShodanAdapter(source), createTechnitiumAdapter(source, log), createTenableAdapter(source, log), createUnifiAdapter(source, log), createVectraAdapter(source, log),
    await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))]
}
export function accessRecords(db: Database.Database) {
  const run = (sql: string, ...args: unknown[]) => db.prepare(sql).run(...args)
  const merge = (tool: ToolName, value: Record<string, unknown>) => {
    const cur = JSON.parse((db.prepare('SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings) as Record<string, unknown>
    run('UPDATE tools SET native_settings = ? WHERE name = ?', JSON.stringify({ ...cur, ...value }), tool)
  }
  return {
    person(id: string, { disabled = false, archived = false, sso = false } = {}) {
      run(`INSERT INTO users (id, username, display_name, source, password_hash, must_change, disabled, archived_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)`, id, id, id, sso ? 'sso' : 'local', sso ? null : 'h', Number(disabled || archived), archived ? 1 : null)
    },
    role(id: string) { run('INSERT INTO roles (id, name) VALUES (?, ?)', id, id) },
    /** Gives the role a level on each named instance, and Raw API on the tool when `rawApi` is set. */
    give(roleId: string, tool: ToolName, levels: Record<string, 'read' | 'write'>, { rawApi = false } = {}) {
      run('INSERT INTO role_tool_access (role_id, tool, raw_api) VALUES (?, ?, ?)', roleId, tool, Number(rawApi))
      for (const [c, level] of Object.entries(levels)) run('INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES (?, ?, ?, ?)', roleId, tool, c, level)
    },
    hold(userId: string, roleId: string, ruleId?: string) { run('UPDATE users SET role_id = ?, role_rule_id = ? WHERE id = ?', roleId, ruleId ?? null, userId) },
    instance(id: string, tool: ToolName, { locked = false, enabled = true } = {}) {
      run("INSERT INTO credentials (id, tool, name, enabled, read_only, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES (?, ?, ?, ?, ?, 1, 'k', zeroblob(12), x'00', zeroblob(16))", id, tool, id, Number(enabled), Number(locked))
    },
    rule(id: string, roleId: string, value = id) { run("INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES (?, 'idp', 'groups', ?, ?)", id, value, roleId) },
    invitation(id: string, roleId: string | null, state: 'pending' | 'expired' | 'claimed' | 'revoked' = 'pending') {
      const now = Date.now(), expires = state === 'expired' ? now - 1000 : now + 86_400_000
      run(`INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, created_at, created_by, expires_at, revoked_at, role_id) VALUES (?, ?, 'idp', ?, ?, ?, 'admin', ?, ?, ?)`, id, `CANARY-${id}`, `invitee-${id}`, id, now - 2000, expires, state === 'revoked' ? now : null, roleId)
      if (state === 'claimed') { run(`INSERT INTO users (id, username, display_name, source, must_change) VALUES (?, ?, ?, 'sso', 0)`, `claimer-${id}`, `claimer-${id}`, id); run('UPDATE invitations SET user_id = ?, claimed_at = ? WHERE id = ?', `claimer-${id}`, now, id) }
    },
    host(id: string, { locked = false, enabled = true, sudoAccount = true } = {}) {
      run("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES (?, '192.0.2.10', 22, '[]', '[]', ?, ?)", id, Number(enabled), Number(locked))
      for (const [account, sudo] of [['ordinary', 0], ...(sudoAccount ? [['root', 1]] : [])] as [string, number][]) {
        run("INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES (?, 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 1)", `${id}-${account}`)
        run('INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES (?, ?, ?, ?)', id, account, `${id}-${account}`, sudo)
      }
    },
    sshHost(roleId: string, hostId: string, sudo = false) { run('INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES (?, ?, ?)', roleId, hostId, Number(sudo)) },
    settings: merge,
    rawApi(tool: ToolName, mode: 'off' | 'read' | 'read-writes', routes?: { get: string[]; write: string[] }) { run('UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?', mode, routes ? JSON.stringify(routes) : null, tool) },
    toolOff(tool: ToolName) { run('UPDATE tools SET enabled = 0 WHERE name = ?', tool) },
  }
}
