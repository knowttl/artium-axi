import { mkdirSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { restrictEveryTool } from './tool-settings.js'

// A file-backed store in shadow with synthetic people, old-model roles, Gitea instances and SSH hosts, all with encrypted canary credentials so a real backup verifies.

export const trialKey = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 11).toString('base64') })
export const giteaRoutes = { get: ['repos/*/*'], write: ['DELETE repos/*/*'] }
export const moreTools = ['ha-axi', 'kubernetes-axi', 'shodan-axi', 'falcon-axi'] as const
export type MoreTool = typeof moreTools[number]
export interface TrialStore { directory: string; file: string; backups: string; db: Database.Database; instances: Record<'a' | 'b' | 'c', string>; more: Record<MoreTool, Record<'x' | 'y', string>>; hosts: ['h1', 'h2'] }
const moreCredentials: Record<MoreTool, (n: string) => Record<string, unknown>> = {
  'ha-axi': n => ({ origin: 'https://ha.example.test', token: `CANARY-ha-${n}` }),
  'kubernetes-axi': n => ({ origin: 'https://kubernetes.example.test', auth: 'token', namespace: 'synthetic', certificateAuthority: 'CANARY-CA-PEM', token: `CANARY-kubernetes-${n}` }),
  'shodan-axi': n => ({ auth: 'api-key', origin: 'https://api.shodan.example.test', apiKey: `CANARY-shodan-${n}` }),
  'falcon-axi': n => ({ clientId: `synthetic-client-${n}`, clientSecret: `CANARY-falcon-${n}`, region: 'us-2' }),
}

export function trialStore(prefix = 'artium-trial-'): TrialStore {
  const directory = mkdtempSync(join(tmpdir(), prefix)), file = join(directory, 'data', 'artium.db'), backups = join(directory, 'backups')
  mkdirSync(backups, { mode: 0o700 })
  const db = openStore(file, trialKey), run = (sql: string, ...args: unknown[]) => db.prepare(sql).run(...args)
  restrictEveryTool(db)
  run("UPDATE tools SET enabled = 1")
  run("INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('admin', 'admin', 'Admin', 'CANARY-hash', 1, 0)")
  for (const p of ['p1', 'p2', 'p3', 'p4']) run("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, ?, 'CANARY-hash', 0)", p, p, p)
  const store = createCredentialStore(db, trialKey), origin = 'https://gitea.example.test'
  const instances = Object.fromEntries((['a', 'b', 'c'] as const).map(n => [n, store.createInstance('gitea-axi', { name: `g${n}`, description: '' }, { origin, tokenOrigin: origin, token: `CANARY-gitea-${n}` }, 'admin', 1000).id])) as TrialStore['instances']
  run('UPDATE credentials SET read_only = 0 WHERE id IN (?, ?)', instances.a, instances.b); run('UPDATE credentials SET read_only = 1 WHERE id = ?', instances.c)
  run('UPDATE tools SET native_settings = ?, raw_api_mode = ?, raw_api_routes = ? WHERE name = ?', JSON.stringify({ writes: { allowWrites: true, operations: ['issueCreateIssue'] } }), 'read-writes', JSON.stringify(giteaRoutes), 'gitea-axi')
  // Instances with no old role reaching them, so the trial starts with them unused and the test gives them levels through the role model.
  const more = Object.fromEntries(moreTools.map(tool => [tool, Object.fromEntries((['x', 'y'] as const).map(n => [n, store.createInstance(tool, { name: `${tool.slice(0, 2)}${n}`, description: '' }, moreCredentials[tool](n), 'admin', 1000).id]))])) as TrialStore['more']
  run('UPDATE credentials SET read_only = 0 WHERE tool IN (?, ?, ?, ?)', ...moreTools)
  const hosts = new SshHosts(db, trialKey)
  for (const [host, accounts] of [['h1', ['ordinary', 'root']], ['h2', ['ordinary']]] as const) {
    run("INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES (?, '192.0.2.20', 22, '[]', '[\"192.0.2.20\"]', 1, 0)", host)
    for (const account of accounts) {
      hosts.replaceCredential(`${host}-${account}`, { password: `CANARY-${host}-${account}` }, 0, 'admin')
      run('INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES (?, ?, ?, ?)', host, account, `${host}-${account}`, Number(account === 'root'))
    }
  }
  for (const role of ['r1', 'r2', 'r3']) run('INSERT INTO roles (id, name) VALUES (?, ?)', role, role)
  run("INSERT INTO role_tools (role_id, tool, all_instances, raw_api) VALUES ('r1', 'gitea-axi', 1, 1), ('r2', 'gitea-axi', 0, 0), ('r2', 'ssh-axi', 1, 0)")
  run("INSERT INTO role_tool_instances (role_id, tool, credential_id) VALUES ('r2', 'gitea-axi', ?)", instances.a)
  run("INSERT INTO user_roles (user_id, role_id) VALUES ('p1', 'r1'), ('p2', 'r2'), ('p3', 'r1'), ('p3', 'r2')")
  run("INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES ('p2', 'h1', 1, 1), ('p3', 'h2', 1, 0)")
  for (const u of ['admin', 'p1', 'p2', 'p3', 'p4']) run('INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES (?, ?, 0, 9999999999999)', `family-${u}`, u)
  return { directory, file, backups, db, instances, more, hosts: ['h1', 'h2'] }
}
