import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { migrate } from '../store/db.js'
import type { Adapter } from '../adapters/types.js'
import { createAzAdapter } from '../adapters/az.js'
import { createGhAdapter } from '../adapters/gh.js'
import { createAdoAdapter } from '../adapters/ado.js'
import { createGiteaAdapter } from '../adapters/gitea.js'
import { createMgAdapter } from '../adapters/mg.js'
import { createVectraAdapter } from '../adapters/vectra.js'
import { createHybridAdapter } from '../adapters/hybrid.js'
import { createTenableAdapter } from '../adapters/tenable.js'
import { createFalconAdapter } from '../adapters/falcon.js'
import { createAwxAdapter } from '../adapters/awx.js'
import { createKubernetesAdapter } from '../adapters/kubernetes.js'
import { checkRawApiPolicy, checkToolPolicy } from './policy.js'

const source = { getCredential: async () => ({}) }
const log = join(process.cwd(), 'synthetic-policy.log')
const az = createAzAdapter(source, log), gh = createGhAdapter(source), mg = createMgAdapter(source, log)
const ado = createAdoAdapter(source), gitea = createGiteaAdapter(source, log), vectra = createVectraAdapter(source, log)
const hybrid = createHybridAdapter(source, log), tenable = createTenableAdapter(source, log), falcon = createFalconAdapter(source, log)
const awx = createAwxAdapter(source)
const kubernetes = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
const adapters: Adapter<unknown>[] = [az, gh, mg, ado, gitea, vectra, hybrid, tenable, falcon, awx, kubernetes]
const anyWriteRoutes = JSON.stringify({ get: [], write: ['POST **', 'PATCH **', 'PUT **', 'DELETE **'] })

let db: Database.Database
const addInstance = (tool: string, id: string) => db.prepare(`INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag)
  VALUES (?, ?, ?, 1, 'k', zeroblob(12), x'00', zeroblob(16))`).run(id, tool, id)
beforeEach(() => {
  db = new Database(':memory:')
  db.pragma('foreign_keys = ON')
  migrate(db)
  db.exec(`INSERT INTO roles (id, name) VALUES ('synthetic-role', 'R');
    INSERT INTO users (id, username, display_name, password_hash, administrator, role_id) VALUES ('synthetic-user', 'synthetic-user', 'S', 'h', 1, 'synthetic-role'), ('synthetic-admin-2', 'synthetic-admin-2', 'A', 'h', 1, NULL);`)
  for (const a of adapters) {
    db.prepare('INSERT OR IGNORE INTO tools (name, enabled, pinned_version) VALUES (?, 1, ?)').run(a.name, 'v')
    db.prepare("INSERT OR IGNORE INTO role_tool_access (role_id, tool, later_level) VALUES ('synthetic-role', ?, 'write')").run(a.name)
    addInstance(a.name, `${a.name}-default`)
    db.prepare("INSERT OR IGNORE INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('synthetic-role', ?, ?, 'write')").run(a.name, `${a.name}-default`)
  }
})
afterEach(() => { db.close() })

test('checkToolPolicy enforces user disabled, tool disabled, the role and its instances', () => {
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).not.toThrow()
  db.exec("DELETE FROM role_instance_levels WHERE tool = 'falcon-axi'")
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  db.exec("INSERT INTO role_instance_levels VALUES ('synthetic-role', 'falcon-axi', 'falcon-axi-default', 'read')")
  db.exec("UPDATE tools SET enabled = 0 WHERE name = 'falcon-axi'")
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).toThrow(expect.objectContaining({ code: 'TOOL_DISABLED' }))
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'; UPDATE users SET disabled = 1 WHERE id = 'synthetic-user'")
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).toThrow(expect.objectContaining({ code: 'USER_DISABLED' }))

  db.exec("UPDATE users SET disabled = 0 WHERE id = 'synthetic-user'")
  addInstance('falcon-axi', 'lab'); addInstance('falcon-axi', 'prod')
  db.exec(`INSERT INTO roles (id, name) VALUES ('role2', 'R2');
    INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('role2', 'falcon-axi', 'none');
    INSERT INTO role_instance_levels VALUES ('synthetic-role', 'falcon-axi', 'lab', 'read'), ('role2', 'falcon-axi', 'prod', 'read');`)
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi', 'lab')).not.toThrow()
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi', 'prod')).toThrow(expect.objectContaining({ code: 'INSTANCE_NOT_FOUND' }))
  db.exec("UPDATE users SET role_id = 'role2' WHERE id = 'synthetic-user'")
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi', 'prod')).not.toThrow()
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi', 'lab')).toThrow(expect.objectContaining({ code: 'INSTANCE_NOT_FOUND' }))
})

test('checkRawApiPolicy enforces off/read/read-writes modes, role grants, help exemptions, and unclassified fail-closed', () => {
  const run = (adapter: Adapter<unknown>, mode: string, grant: number, args: readonly string[]) => {
    db.prepare('UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(mode, anyWriteRoutes, adapter.name)
    db.prepare('UPDATE role_tool_access SET raw_api = ? WHERE tool = ?').run(grant, adapter.name)
    return checkRawApiPolicy(db, 'synthetic-user', adapter, [...args])
  }
  for (const [adapter, read, write] of [
    [az, ['api', 'GET', '/subscriptions'], ['api', 'PUT', '/subscriptions/s']],
    [mg, ['api', 'get', '/users'], ['api', 'post', '/users', '--body', '{}']],
    [falcon, ['raw', 'get', '--path', '/s/v1'], ['raw', 'write', '--method', 'POST', '--path', '/s/v1']],
    [tenable, ['raw', 'get', '--path', '/api/v1/t1/tags'], ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags']],
    [awx, ['api', 'get', 'jobs/'], ['api', 'post', 'jobs/1/cancel/']],
    [kubernetes, ['native', '--', 'get', 'pods'], ['native', '--', 'delete', '--raw=/api/v1/namespaces/default/pods/s']],
  ] as const) {
    expect(() => run(adapter, 'off', 1, read)).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
    expect(() => run(adapter, 'read', 0, read)).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
    expect(() => run(adapter, 'read', 1, read)).not.toThrow()
    expect(() => run(adapter, 'read', 1, write)).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
    expect(() => run(adapter, 'read-writes', 0, write)).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
    expect(() => run(adapter, 'read-writes', 1, write)).not.toThrow()
  }
  expect(() => run(gh, 'read-writes', 1, ['api', 'repos/s/s', '--method', 'POST'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  expect(() => run(gh, 'off', 0, ['api', 'repos/s/s', '--jq', '--help'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  expect(() => run(mg, 'read', 1, ['api', 'get', 'malformed', '--bogus', '--help'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  expect(run(mg, 'read-writes', 1, ['api', 'post', '/$batch', '--body', '{}']).readWrites).toBe(true)
  expect(run(mg, 'read-writes', 1, ['api', 'get', '/users', '--help']).readWrites).toBe(false)
  for (const [a, args] of [[gh, ['api', '--help']], [az, ['api', 'GET', '/subscriptions', '--help']], [kubernetes, ['native', '--', 'get', '--help']]] as const) {
    expect(() => checkRawApiPolicy(db, 'synthetic-user', a, [...args])).not.toThrow()
  }
})

test('raw route allow-lists match methods/paths, block traversal, and distinguish Hybrid stable vs Labs APIs', () => {
  const check = (adapter: Adapter<unknown>, routes: object | null, args: readonly string[]) => {
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = ?").run(routes && JSON.stringify(routes), adapter.name)
    db.prepare('UPDATE role_tool_access SET raw_api = 1 WHERE tool = ?').run(adapter.name)
    return checkRawApiPolicy(db, 'synthetic-user', adapter, [...args])
  }
  expect(check(ado, { get: ['_apis/projects/**'], write: ['PATCH _apis/wit/workitems/*'] }, ['api', 'PATCH', '_apis/wit/workitems/1', '--body', '{}']).route).toBe('PATCH _apis/wit/workitems/*')
  expect(() => check(ado, { get: ['_apis/projects/**'], write: ['PATCH _apis/wit/workitems/*'] }, ['api', 'POST', '_apis/wit/workitems/1', '--body', '{}'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  expect(() => check(ado, { get: ['_apis/**'], write: [] }, ['api', '_apis/%2e%2e/secrets'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  expect(check(gitea, { get: [], write: ['PUT api/v1/user/starred/*/*'] }, ['api', '-XPUT', 'user/starred/s/s']).route).toBe('PUT api/v1/user/starred/*/*')
  expect(check(kubernetes, { get: [], write: ['DELETE api/v1/namespaces/*/configmaps/*'] }, ['native', '--', 'delete', '--raw=/api/v1/namespaces/s/configmaps/s']).route).toBe('DELETE api/v1/namespaces/*/configmaps/*')
  expect(() => check(kubernetes, { get: [], write: ['PATCH deployment/*'] }, ['native', '--', 'patch', 'deployment', 's', '-p', '{}'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  expect(check(hybrid, { get: [], write: ['POST api/v2/hunting/yara-rules/*'] }, ['api', 'post', '/hunting/yara-rules/7']).route).toBe('POST api/v2/hunting/yara-rules/*')
  expect(() => check(hybrid, { get: [], write: ['POST api/v2/hunting/yara-rules/*'] }, ['api', 'post', 'hunting/yara-rules/7', '--labs'])).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  expect(check(vectra, null, ['api', 'post', '/api/v2.5/detections/42/notes', '--body', '{}']).route).toBeNull()
})
