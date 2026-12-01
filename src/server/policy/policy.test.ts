import { join } from 'node:path'
import Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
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

let db: Database.Database
beforeEach(() => {
  db = new Database(':memory:')
  db.pragma('foreign_keys = ON')
  migrate(db)
  db.exec(`
    INSERT INTO users (id, username, display_name, password_hash, administrator)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash', 1);
    INSERT INTO users (id, username, display_name, password_hash, administrator)
      VALUES ('synthetic-other-admin', 'synthetic-other-admin', 'Other Admin', 'unusable', 1);
    INSERT INTO tools (name, enabled, pinned_version) VALUES ('falcon-axi', 1, '0.6.0');
    INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
    INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role');
    INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'falcon-axi');
  `)
})
afterEach(() => { db.close() })

test('enabled user with a tool grant is allowed', () => {
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).not.toThrow()
})

test.each([
  ["UPDATE users SET disabled = 1 WHERE id = 'synthetic-user'", 'USER_DISABLED'],
  ['UPDATE tools SET enabled = 0', 'TOOL_DISABLED'],
  ['DELETE FROM role_tools', 'TOOL_NOT_GRANTED'],
  ['DELETE FROM user_roles', 'TOOL_NOT_GRANTED'],
])('policy applies current state: %s', (sql, code) => {
  db.exec(sql)
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).toThrow(expect.objectContaining({ code }))
})

test('role grant removal and restoration apply on the next call', () => {
  checkToolPolicy(db, 'synthetic-user', 'falcon-axi')
  db.exec('DELETE FROM role_tools')
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).toThrow(expect.objectContaining({ code: 'TOOL_NOT_GRANTED' }))
  db.exec("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'falcon-axi')")
  expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi')).not.toThrow()
})

const source = { getCredential: async () => ({}) }
const log = join(process.cwd(), 'synthetic-policy.log')
const az = createAzAdapter(source, log)
const gh = createGhAdapter(source)
const mg = createMgAdapter(source, log)
const tenable = createTenableAdapter(source, log)
const vectra = createVectraAdapter(source, log)
const hybrid = createHybridAdapter(source, log)
const falcon = createFalconAdapter(source, log)
const awx = createAwxAdapter(source)
const kubernetes = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
const adapters: Adapter<unknown>[] = [az, gh, mg, createAdoAdapter(source), createGiteaAdapter(source, log),
  vectra, hybrid, tenable, falcon, awx, kubernetes]

beforeEach(() => {
  for (const adapter of adapters) {
    db.prepare('INSERT OR IGNORE INTO tools (name, enabled, pinned_version) VALUES (?, 1, ?)').run(adapter.name, 'synthetic-version')
    db.prepare('INSERT OR IGNORE INTO role_tools (role_id, tool) VALUES (?, ?)').run('synthetic-role', adapter.name)
  }
})

const anyWriteRoutes = JSON.stringify({ get: [], write: ['POST **', 'PATCH **', 'PUT **', 'DELETE **'] })

test.each([
  ['a new tool and role grant', az, 'off', 0, ['api', 'GET', '/subscriptions'], 'RAW_API_DENIED'],
  ['mode off with a role grant', az, 'off', 1, ['api', 'GET', '/subscriptions'], 'RAW_API_DENIED'],
  ['mode read and a role grant allows a read', az, 'read', 1, ['api', 'GET', '/subscriptions'], undefined],
  ['mode read allows a Resource Graph query POST', az, 'read', 1, ['api', 'POST', '/providers/Microsoft.ResourceGraph/resources'], undefined],
  ['mode read denies an ARM POST outside the Resource Graph query route', az, 'read', 1, ['api', 'POST', '//synthetic/providers/Microsoft.ResourceGraph/resources'], 'RAW_API_DENIED'],
  ['mode read allows a Graph query POST', az, 'read', 1, ['api', 'POST', '/v1.0/directoryObjects/getByIds', '--resource=graph'], undefined],
  ['mode read denies an ARM write', az, 'read', 1, ['api', 'PUT', '/subscriptions/synthetic'], 'RAW_API_DENIED'],
  ['mode read denies a Graph write', az, 'read', 1, ['api', 'POST', '/v1.0/users', '--resource=graph'], 'RAW_API_DENIED'],
  ['mode read-writes allows an ARM write', az, 'read-writes', 1, ['api', 'PUT', '/subscriptions/synthetic'], undefined],
  ['mode read-writes allows a read-only route', gh, 'read-writes', 1, ['api', 'repos/synthetic/synthetic'], undefined],
  ['mode read-writes denies a write on a read-only adapter', gh, 'read-writes', 1, ['api', 'repos/synthetic/synthetic', '--method', 'POST'], 'RAW_API_DENIED'],
  ['mode read denies a Graph write', mg, 'read', 1, ['api', 'post', '/users', '--body', '{}'], 'RAW_API_DENIED'],
  ['mode read-writes allows a Graph write', mg, 'read-writes', 1, ['api', 'patch', '/users/synthetic', '--body', '{}', '--execute'], undefined],
  ['mode read-writes without a role grant denies a Graph write', mg, 'read-writes', 0, ['api', 'delete', '/users/synthetic'], 'RAW_API_DENIED'],
  ['mode read without a role grant', az, 'read', 0, ['api', 'GET', '/subscriptions'], 'RAW_API_DENIED'],
  ['mode off for a flag value of --help', gh, 'off', 0, ['api', 'repos/synthetic/synthetic', '--jq', '--help'], 'RAW_API_DENIED'],
  ['mode off for an inline flag value of --help', gh, 'off', 0, ['api', 'repos/synthetic/synthetic', '--jq=--help'], 'RAW_API_DENIED'],
  ['mode off for a path value of --help', adapters.find(adapter => adapter.name === 'vectra-axi')!, 'off', 0, ['api', 'get', '--path', '--help'], 'RAW_API_DENIED'],
  ['mode off for disabled help', az, 'off', 0, ['api', 'GET', '/subscriptions', '--help=false'], 'RAW_API_DENIED'],
  ['mode off for another command', az, 'off', 0, ['account', 'list'], undefined],
  ['kubernetes mode off denies native', kubernetes, 'off', 1, ['native', '--', 'get', 'pods'], 'RAW_API_DENIED'],
  ['kubernetes mode read without a role grant denies native', kubernetes, 'read', 0, ['native', '--', 'get', 'pods'], 'RAW_API_DENIED'],
  ['kubernetes mode read allows native', kubernetes, 'read', 1, ['native', '--', 'get', 'pods', '-o', 'json'], undefined],
  ['kubernetes mode read-writes allows native', kubernetes, 'read-writes', 1, ['native', '--', 'get', 'pods'], undefined],
  ['kubernetes mode off allows compact reads', kubernetes, 'off', 0, ['get', 'pods'], undefined],
  ['kubernetes mode off allows prepared mutations', kubernetes, 'off', 0, ['prepare', '--', 'delete', 'pod', 'synthetic'], undefined],
  ['kubernetes mode read denies a native write', kubernetes, 'read', 1, ['native', '--', 'delete', 'pod', 'synthetic'], 'RAW_API_DENIED'],
  ['kubernetes mode read-writes without a role grant denies a native write', kubernetes, 'read-writes', 0, ['native', '--', 'delete', 'pod', 'synthetic'], 'RAW_API_DENIED'],
  ['kubernetes mode read-writes still needs a resolvable route for a native write', kubernetes, 'read-writes', 1, ['native', '--', 'delete', 'pod', 'synthetic'], 'RAW_API_DENIED'],
  ['kubernetes mode read-writes allows a matching native raw write', kubernetes, 'read-writes', 1, ['native', '--', 'delete', '--raw=/api/v1/namespaces/default/pods/synthetic'], undefined],
  ...([
    [tenable, ['raw', 'get', '--path', '/api/v1/t1/tags/properties'], ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags']],
    [vectra, ['api', 'get', '--path', '/detections'], ['api', 'post', '/api/v2.5/detections/42/notes', '--body', '{}']],
    [hybrid, ['api', 'get', 'report/synthetic/summary'], ['api', 'post', 'search/terms', '--form', '{}']],
    [falcon, ['raw', 'get', '--path', '/synthetic/v1'], ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1']],
    [awx, ['api', 'get', 'jobs/'], ['api', 'post', 'jobs/1/cancel/']],
  ] as const).flatMap(([adapter, read, write]) => [
    [`${adapter.name} mode off denies a raw read`, adapter, 'off', 1, read, 'RAW_API_DENIED'],
    [`${adapter.name} mode read allows a raw read`, adapter, 'read', 1, read, undefined],
    [`${adapter.name} mode read denies a raw write`, adapter, 'read', 1, write, 'RAW_API_DENIED'],
    [`${adapter.name} mode read-writes without a role grant denies a raw write`, adapter, 'read-writes', 0, write, 'RAW_API_DENIED'],
    [`${adapter.name} mode read-writes allows a raw write`, adapter, 'read-writes', 1, write, undefined],
  ] as const),
] as const)('raw API policy: %s', (_name, adapter, mode, grant, args, code) => {
  db.prepare('UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(mode, anyWriteRoutes, adapter.name)
  db.prepare('UPDATE role_tools SET raw_api = ? WHERE tool = ?').run(grant, adapter.name)
  const check = () => checkRawApiPolicy(db, 'synthetic-user', adapter, args)
  if (code) expect(check).toThrow(expect.objectContaining({ code }))
  else expect(check).not.toThrow()
})

test.each([
  ['read-writes', ['api', 'get', '/users'], true],
  ['read-writes', ['api', 'post', '/$batch', '--body', '{}'], true],
  ['read-writes', ['api', 'get', '/users', '--help'], false],
  ['read-writes', ['entra', 'user', 'list'], false],
  ['read', ['api', 'get', '/users'], false],
] as const)('mode %s reports the raw read-writes grant for %j', (mode, args, expected) => {
  db.prepare('UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(mode, anyWriteRoutes, mg.name)
  db.prepare('UPDATE role_tools SET raw_api = 1 WHERE tool = ?').run(mg.name)
  expect(checkRawApiPolicy(db, 'synthetic-user', mg, [...args]).readWrites).toBe(expected)
})

const ado = adapters.find(adapter => adapter.name === 'ado-axi')!
test.each([
  ['a write with no write routes', null, ['api', 'PATCH', '_apis/wit/workitems/1', '--body', '{}'], undefined, null],
  ['a write with only GET routes', { get: ['_apis/**'], write: [] }, ['api', 'PATCH', '_apis/wit/workitems/1', '--body', '{}'], undefined, null],
  ['a write matching a write route', { get: [], write: ['PATCH _apis/wit/workitems/*'] }, ['api', 'PATCH', '_apis/wit/workitems/1', '--body', '{}'], undefined, 'PATCH _apis/wit/workitems/*'],
  ['a write with another method', { get: [], write: ['PATCH _apis/wit/workitems/*'] }, ['api', 'POST', '_apis/wit/workitems/1', '--body', '{}'], 'RAW_API_DENIED', null],
  ['a write outside the write routes', { get: [], write: ['PATCH _apis/wit/workitems/*'] }, ['api', 'PATCH', '_apis/git/repositories/1', '--body', '{}'], 'RAW_API_DENIED', null],
  ['a read with no GET routes', null, ['api', '_apis/projects'], undefined, null],
  ['a read matching a GET route', { get: ['_apis/projects/**'], write: [] }, ['api', '_apis/projects/1'], undefined, '_apis/projects/**'],
  ['a read outside the GET routes', { get: ['_apis/projects/**'], write: [] }, ['api', '_apis/git/repositories'], 'RAW_API_DENIED', null],
  ['a read with write routes only', { get: [], write: ['PATCH _apis/wit/workitems/*'] }, ['api', '_apis/git/repositories'], undefined, null],
  ['a read with an unsafe path under GET routes', { get: ['_apis/**'], write: [] }, ['api', '_apis/%2e%2e/secrets'], 'RAW_API_DENIED', null],
] as const)('raw routes: %s', (_name, routes, args, code, route) => {
  db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'ado-axi'").run(routes && JSON.stringify(routes))
  db.prepare("UPDATE role_tools SET raw_api = 1 WHERE tool = 'ado-axi'").run()
  const check = () => checkRawApiPolicy(db, 'synthetic-user', ado, args)
  if (code) expect(check).toThrow(expect.objectContaining({ code }))
  else expect(check().route).toBe(route)
})

test.each([
  ['Falcon opens a raw write with no write routes', falcon, null, ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1'], undefined],
  ['Falcon still limits a raw write to its listed write routes', falcon, { get: [], write: ['PATCH synthetic/v1'] }, ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1'], 'RAW_API_DENIED'],
  ['Falcon allows a raw write matching a listed write route', falcon, { get: [], write: ['POST synthetic/v1'] }, ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1'], undefined],
  ['Azure opens an ARM API write with no write routes', az, null, ['api', 'PUT', '/subscriptions/synthetic'], undefined],
  ['Azure still limits an ARM API write to its listed write routes', az, { get: [], write: ['PATCH subscriptions/**'] }, ['api', 'PUT', '/subscriptions/synthetic'], 'RAW_API_DENIED'],
  ['Azure allows an ARM API write matching a listed write route', az, { get: [], write: ['PUT subscriptions/*'] }, ['api', 'PUT', '/subscriptions/synthetic'], undefined],
  ['Tenable opens a raw write with no write routes', tenable, null, ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags'], undefined],
  ['Tenable still limits a raw write to its listed write routes', tenable, { get: [], write: ['DELETE api/v1/t1/tags'] }, ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags'], 'RAW_API_DENIED'],
  ['Vectra opens an API write with no write routes', vectra, null, ['api', 'post', '/api/v2.5/detections/42/notes', '--body', '{}'], undefined],
  ['Vectra allows an API write matching a listed write route', vectra, { get: [], write: ['POST api/v2.5/detections/*/notes'] }, ['api', 'post', '/api/v2.5/detections/42/notes', '--body', '{}'], undefined],
  ['Vectra requires a versioned path under configured write routes', vectra, { get: [], write: ['POST **'] }, ['api', 'post', 'detections/42/notes', '--body', '{}'], 'RAW_API_DENIED'],
  ['Vectra still limits an API write to its listed write routes', vectra, { get: [], write: ['POST api/v2.5/detections/*/notes'] }, ['api', 'delete', '/api/v2.5/detections/42/notes/7'], 'RAW_API_DENIED'],
  ['Gitea matches an attached short method option', adapters.find(adapter => adapter.name === 'gitea-axi')!, { get: [], write: ['PUT api/v1/user/starred/*/*'] }, ['api', '-XPUT', 'user/starred/synthetic/synthetic'], undefined],
  ['Hybrid opens an API write with no write routes', hybrid, null, ['api', 'post', 'search/terms', '--form', '{}'], undefined],
  ['Kubernetes opens a native write with no write routes', kubernetes, null, ['native', '--', 'patch', 'deployment', 'synthetic', '-p', '{}'], undefined],
  ['Kubernetes refuses a positional patch under an HTTP method and resource pattern', kubernetes, { get: [], write: ['PATCH deployment/*'] }, ['native', '--', 'patch', 'deployment', 'synthetic', '-p', '{}'], 'RAW_API_DENIED'],
] as const)('open raw passthrough: %s', (_name, adapter, routes, args, code) => {
  db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = ?").run(routes && JSON.stringify(routes), adapter.name)
  db.prepare('UPDATE role_tools SET raw_api = 1 WHERE tool = ?').run(adapter.name)
  const check = () => checkRawApiPolicy(db, 'synthetic-user', adapter, [...args])
  if (code) expect(check).toThrow(expect.objectContaining({ code }))
  else expect(check).not.toThrow()
})

test.each([['create', 'POST'], ['replace', 'PUT'], ['delete', 'DELETE']])('Kubernetes native %s matches its raw HTTP route', (verb, method) => {
  const path = '/api/v1/namespaces/synthetic/configmaps'
  const route = `${method} api/v1/namespaces/*/configmaps`
  db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'kubernetes-axi'")
    .run(JSON.stringify({ get: [], write: [route] }))
  db.prepare("UPDATE role_tools SET raw_api = 1 WHERE tool = 'kubernetes-axi'").run()
  expect(checkRawApiPolicy(db, 'synthetic-user', kubernetes, ['native', '--', verb, `--raw=${path}`]).route).toBe(route)
  expect(() => checkRawApiPolicy(db, 'synthetic-user', kubernetes, ['native', '--', 'patch', 'configmap', 'synthetic', '-p', '{}']))
    .toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
})

test.each(['post', 'put', 'patch', 'delete'])('Hybrid %s write routes distinguish the stable and Labs APIs', method => {
  db.prepare("UPDATE tools SET raw_api_mode = 'read-writes' WHERE name = 'hybrid-axi'").run()
  db.prepare("UPDATE role_tools SET raw_api = 1 WHERE tool = 'hybrid-axi'").run()
  const configure = (route: string) => db.prepare("UPDATE tools SET raw_api_routes = ? WHERE name = 'hybrid-axi'")
    .run(JSON.stringify({ get: [], write: [route] }))
  const stable = () => checkRawApiPolicy(db, 'synthetic-user', hybrid, ['api', method, '/hunting/yara-rules/7'])
  const labs = () => checkRawApiPolicy(db, 'synthetic-user', hybrid, ['api', method, 'hunting/yara-rules/7', '--labs'])
  const stableRoute = `${method.toUpperCase()} api/v2/hunting/yara-rules/*`
  const labsRoute = `${method.toUpperCase()} api/labs/hunting/yara-rules/*`
  configure(stableRoute)
  expect(stable().route).toBe(stableRoute)
  expect(labs).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
  configure(labsRoute)
  expect(labs().route).toBe(labsRoute)
  expect(stable).toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
})

test('Falcon raw writes still need the read-writes mode', () => {
  db.prepare("UPDATE tools SET raw_api_mode = 'read' WHERE name = 'falcon-axi'").run()
  db.prepare("UPDATE role_tools SET raw_api = 1 WHERE tool = 'falcon-axi'").run()
  expect(() => checkRawApiPolicy(db, 'synthetic-user', falcon, ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1']))
    .toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
})

test('a raw route call the adapter cannot classify is treated as a write', () => {
  db.prepare('UPDATE tools SET raw_api_mode = ? WHERE name = ?').run('read', mg.name)
  db.prepare('UPDATE role_tools SET raw_api = 1 WHERE tool = ?').run(mg.name)
  expect(() => checkRawApiPolicy(db, 'synthetic-user', mg, ['api', 'get', 'malformed', '--bogus', '--help']))
    .toThrow(expect.objectContaining({ code: 'RAW_API_DENIED' }))
})

test.each([
  ['gh-axi', ['api', '--help']],
  ['gh-axi', ['api', '-h']],
  ['gh-axi', ['api', 'repos/synthetic/synthetic', '--help']],
  ['az-axi', ['api', 'GET', '/subscriptions', '--help']],
  ['az-axi', ['api', 'GET', '/subscriptions', '-h']],
  ['ado-axi', ['api', '--help']],
  ['gitea-axi', ['api', '--help']],
  ['mg-axi', ['api', 'get', '/users', '--help']],
  ['vectra-axi', ['api', 'get', '--path', '/detections', '--help']],
  ['hybrid-axi', ['api', 'get', '/report', '--help']],
  ['tenable-axi', ['raw', 'get', '--help']],
  ['tenable-axi', ['raw', 'write', '--help']],
  ['falcon-axi', ['raw', 'get', '--help']],
  ['falcon-axi', ['raw', 'write', '--help']],
  ['awx-axi', ['api', 'get', '--help']],
  ['awx-axi', ['api', 'post', '--help']],
  ['kubernetes-axi', ['native', '--', 'get', '--help']],
] as const)('%s local help %j needs no raw permission', (tool, args) => {
  const adapter = adapters.find(adapter => adapter.name === tool)!
  adapter.validateArgs(args)
  expect(() => checkRawApiPolicy(db, 'synthetic-user', adapter, args)).not.toThrow()
})

test('a raw API grant on any one role allows the call', () => {
  db.exec(`UPDATE tools SET raw_api_mode = 'read' WHERE name = 'az-axi';
    INSERT INTO roles (id, name) VALUES ('second-role', 'Second Role');
    INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'second-role');
    INSERT INTO role_tools (role_id, tool, raw_api) VALUES ('second-role', 'az-axi', 1)`)
  expect(() => checkRawApiPolicy(db, 'synthetic-user', az, ['api', 'GET', '/subscriptions'])).not.toThrow()
})

describe('instance grants', () => {
  beforeEach(() => {
    db.exec(`
      INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag)
        VALUES ('synthetic-lab', 'falcon-axi', 'lab', 1, 'k', zeroblob(12), x'00', zeroblob(16)),
               ('synthetic-production', 'falcon-axi', 'production', 1, 'k', zeroblob(12), x'00', zeroblob(16));
      INSERT INTO roles (id, name) VALUES ('synthetic-second-role', 'Second Role');
      INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-second-role', 'falcon-axi');
    `)
  })

  test.each([
    ['all instances', '', 'synthetic-production', undefined],
    ['listed instance', "UPDATE role_tools SET all_instances = 0; INSERT INTO role_tool_instances VALUES ('synthetic-role', 'falcon-axi', 'synthetic-lab')", 'synthetic-lab', undefined],
    ['unlisted instance', "UPDATE role_tools SET all_instances = 0; INSERT INTO role_tool_instances VALUES ('synthetic-role', 'falcon-axi', 'synthetic-lab')", 'synthetic-production', 'INSTANCE_NOT_FOUND'],
    ['selected scope without instances', 'UPDATE role_tools SET all_instances = 0', 'synthetic-lab', 'INSTANCE_NOT_FOUND'],
    ['instance of a role the user lacks', "UPDATE role_tools SET all_instances = 0; INSERT INTO role_tool_instances VALUES ('synthetic-role', 'falcon-axi', 'synthetic-lab'); INSERT INTO role_tool_instances VALUES ('synthetic-second-role', 'falcon-axi', 'synthetic-production')", 'synthetic-production', 'INSTANCE_NOT_FOUND'],
  ])('%s', (_name, setup, credentialId, code) => {
    db.exec(setup)
    const check = () => checkToolPolicy(db, 'synthetic-user', 'falcon-axi', credentialId)
    if (code) expect(check).toThrow(expect.objectContaining({ code }))
    else expect(check).not.toThrow()
  })

  test('grants add up across a user\'s roles', () => {
    db.exec(`UPDATE role_tools SET all_instances = 0;
      INSERT INTO role_tool_instances VALUES ('synthetic-role', 'falcon-axi', 'synthetic-lab');
      INSERT INTO role_tool_instances VALUES ('synthetic-second-role', 'falcon-axi', 'synthetic-production');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-second-role')`)
    expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi', 'synthetic-lab')).not.toThrow()
    expect(() => checkToolPolicy(db, 'synthetic-user', 'falcon-axi', 'synthetic-production')).not.toThrow()
  })

  test('removing the tool from a role removes its instance grants', () => {
    db.exec(`UPDATE role_tools SET all_instances = 0 WHERE role_id = 'synthetic-role';
      INSERT INTO role_tool_instances VALUES ('synthetic-role', 'falcon-axi', 'synthetic-lab')`)
    db.exec("DELETE FROM role_tools WHERE role_id = 'synthetic-role'")
    expect(db.prepare('SELECT COUNT(*) AS n FROM role_tool_instances').get()).toEqual({ n: 0 })
  })
})
