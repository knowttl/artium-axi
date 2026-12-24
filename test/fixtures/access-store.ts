import { mkdirSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { restrictEveryTool } from './tool-settings.js'

// A file-backed store with synthetic people, roles, Gitea instances and SSH hosts, all with encrypted canary credentials so a real backup verifies.

export const storeKey = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 11).toString('base64') })
export const giteaRoutes = { get: ['repos/*/*'], write: ['DELETE repos/*/*'] }
export const moreTools = ['ha-axi', 'kubernetes-axi', 'shodan-axi', 'falcon-axi'] as const
export type MoreTool = typeof moreTools[number]
export interface AccessStore { directory: string; file: string; backups: string; db: Database.Database; instances: Record<'a' | 'b' | 'c', string>; more: Record<MoreTool, Record<'x' | 'y', string>>; hosts: ['h1', 'h2'] }
const moreCredentials: Record<MoreTool, (n: string) => Record<string, unknown>> = {
  'ha-axi': n => ({ origin: 'https://ha.example.test', token: `CANARY-ha-${n}` }),
  'kubernetes-axi': n => ({ origin: 'https://kubernetes.example.test', auth: 'token', namespace: 'synthetic', certificateAuthority: 'CANARY-CA-PEM', token: `CANARY-kubernetes-${n}` }),
  'shodan-axi': n => ({ auth: 'api-key', origin: 'https://api.shodan.example.test', apiKey: `CANARY-shodan-${n}` }),
  'falcon-axi': n => ({ clientId: `synthetic-client-${n}`, clientSecret: `CANARY-falcon-${n}`, region: 'us-2' }),
}

export function accessStore(prefix = 'artium-access-'): AccessStore {
  const directory = mkdtempSync(join(tmpdir(), prefix)), file = join(directory, 'data', 'artium.db'), backups = join(directory, 'backups')
  mkdirSync(backups, { mode: 0o700 })
  const db = openStore(file, storeKey), run = (sql: string, ...args: unknown[]) => db.prepare(sql).run(...args)
  restrictEveryTool(db)
  run("UPDATE tools SET enabled = 1")
  run("INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('admin', 'admin', 'Admin', 'CANARY-hash', 1, 0)")
  for (const p of ['p1', 'p2', 'p3', 'p4']) run("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, ?, 'CANARY-hash', 0)", p, p, p)
  const store = createCredentialStore(db, storeKey), origin = 'https://gitea.example.test'
  const instances = Object.fromEntries((['a', 'b', 'c'] as const).map(n => [n, store.createInstance('gitea-axi', { name: `g${n}`, description: '' }, { origin, tokenOrigin: origin, token: `CANARY-gitea-${n}` }, 'admin', 1000).id])) as AccessStore['instances']
  run('UPDATE credentials SET read_only = 0 WHERE id IN (?, ?)', instances.a, instances.b); run('UPDATE credentials SET read_only = 1 WHERE id = ?', instances.c)
  run('UPDATE tools SET native_settings = ?, raw_api_mode = ?, raw_api_routes = ? WHERE name = ?', JSON.stringify({ writes: { allowWrites: true, operations: ['issueCreateIssue'] } }), 'read-writes', JSON.stringify(giteaRoutes), 'gitea-axi')
  // Instances no role reaches, for tests that give them levels.
  const more = Object.fromEntries(moreTools.map(tool => [tool, Object.fromEntries((['x', 'y'] as const).map(n => [n, store.createInstance(tool, { name: `${tool.slice(0, 2)}${n}`, description: '' }, moreCredentials[tool](n), 'admin', 1000).id]))])) as AccessStore['more']
  run('UPDATE credentials SET read_only = 0 WHERE tool IN (?, ?, ?, ?)', ...moreTools)
  const hosts = new SshHosts(db, storeKey)
  for (const [host, accounts] of [['h1', ['ordinary', 'root']], ['h2', ['ordinary']]] as const) {
    run("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES (?, '192.0.2.20', 22, '[]', '[\"192.0.2.20\"]', 1, 0)", host)
    for (const account of accounts) {
      hosts.replaceCredential(`${host}-${account}`, { password: `CANARY-${host}-${account}` }, 0, 'admin')
      run('INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES (?, ?, ?, ?)', host, account, `${host}-${account}`, Number(account === 'root'))
    }
  }
  for (const role of ['r1', 'r2', 'r3']) run('INSERT INTO roles (id, name) VALUES (?, ?)', role, role)
  const gitea = (role: string, ids: string[], rawApi: number) => {
    run("INSERT INTO role_tool_access (role_id, tool, raw_api) VALUES (?, 'gitea-axi', ?)", role, rawApi)
    for (const id of ids) run("INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES (?, 'gitea-axi', ?, 'read')", role, id)
  }
  gitea('r1', Object.values(instances), 1); gitea('r2', [instances.a], 0); gitea('r3', Object.values(instances), 1)
  run("INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES ('r2', 'h1', 1), ('r3', 'h2', 0)")
  run("UPDATE users SET role_id = CASE id WHEN 'p1' THEN 'r1' WHEN 'p2' THEN 'r2' WHEN 'p3' THEN 'r3' END WHERE id IN ('p1', 'p2', 'p3')")
  for (const u of ['admin', 'p1', 'p2', 'p3', 'p4']) run('INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES (?, ?, 0, 9999999999999)', `family-${u}`, u)
  return { directory, file, backups, db, instances, more, hosts: ['h1', 'h2'] }
}
