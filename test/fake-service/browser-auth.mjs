import { createServer } from 'node:https'
import { request as httpRequest } from 'node:http'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { tmpdir } from 'node:os'
import { getCACertificates, setDefaultCACertificates } from 'node:tls'
import { createApp } from '../../dist/src/server/app.js'
import { Audit } from '../../dist/src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../dist/src/server/policy/identity-resolver.js'
import { Runner } from '../../dist/src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../dist/src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../dist/src/server/store/key-provider.js'
import { seedToolUser } from '../../dist/test/fixtures/tokens.js'
import { EmbeddedSecretSource } from '../../dist/src/server/store/secret-source.js'
import { replaceRoleAccess, setPersonRole } from '../../dist/src/server/store/role-access.js'
import { createGhAdapter } from '../../dist/src/server/adapters/gh.js'
import { createMgAdapter } from '../../dist/src/server/adapters/mg.js'
import { createVectraAdapter } from '../../dist/src/server/adapters/vectra.js'
import { createHybridAdapter } from '../../dist/src/server/adapters/hybrid.js'
import { createTenableAdapter } from '../../dist/src/server/adapters/tenable.js'
import { loadCredentialProfile } from '../../dist/src/server/adapters/credential-profile.js'
import { createTestCertificates } from './certificates.ts'

const directory = mkdtempSync(join(tmpdir(), 'artium-browser-'))
createTestCertificates(directory, ['localhost'], 1)
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const db = openStore(join(directory, 'artium.db'), key)
// Every journey starts from today's restricted tools, as an upgraded store does. A new store would start with Restrict commands off.
db.exec('UPDATE tools SET restrict_commands = 1')
await seedToolUser(db)
db.exec('UPDATE users SET administrator = 1, must_change = 1')
const store = createCredentialStore(db, key)
const profile = loadCredentialProfile('vectra-axi', join(process.cwd(), 'tools/node_modules/@knowttl/vectra-axi/axi-credential.schema.json'))
const source = new EmbeddedSecretSource(store)
const graphProfile = loadCredentialProfile('mg-axi', join(process.cwd(), 'tools/node_modules/@knowttl/mg-axi/axi-credential.schema.json'))
const adapters = [
  createVectraAdapter(source, join(directory, 'writes.log'), profile),
  createGhAdapter(source),
  createMgAdapter(source, join(directory, 'mg-writes.log'), graphProfile),
]
const accessE2e = process.env.ARTIUM_BROWSER_FIXTURE === 'access-e2e'
if (accessE2e) adapters.push(createHybridAdapter(source, join(directory, 'hybrid-writes.log')), createTenableAdapter(source, join(directory, 'tenable-writes.log')))
for (const adapter of adapters) {
  const prepare = adapter.prepare.bind(adapter)
  adapter.prepare = async (...args) => ({
    ...await prepare(...args), executable: process.execPath,
    args: [fileURLToPath(new URL('../fake-tool/fake-axi.mjs', import.meta.url)), 'exit', '0'],
    limits: { timeoutMs: 5000 },
  })
}
// The access journey's fixture (proposal section 2.3): a local user on a role that gives Vectra production Read/write and lab Read only, in the trial.
// No role gives the restricted instance, so the person must never see its name.
if (process.env.ARTIUM_BROWSER_FIXTURE === 'access') {
  const hash = db.prepare("SELECT password_hash FROM users WHERE id = 'synthetic-development-user'").get().password_hash
  const now = Date.now()
  for (const name of ['production', 'lab', 'eu-prod', 'restricted']) store.createInstance('vectra-axi', { name, description: '' }, { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example.test', auth: 'token', token: `CANARY-vectra-${name}` }, 'synthetic-development-user', now)
  const id = name => store.findInstance('vectra-axi', name).id
  db.prepare("UPDATE credentials SET read_only = 0 WHERE tool = 'vectra-axi'").run()
  db.prepare("UPDATE tools SET enabled = 1, native_settings = ?, raw_api_mode = 'read' WHERE name = 'vectra-axi'").run(JSON.stringify({ writes: { allowWrites: true, operations: ['qux.account.note.add'] } }))
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES ('synthetic-maya', 'maya.okafor', 'Maya Okafor', ?, 0)").run(hash)
  db.prepare("INSERT INTO roles (id, name, description) VALUES ('soc-analyst', 'SOC Analyst', 'Investigates detections.'), ('responder', 'Responder', 'Contains incidents.')").run()
  replaceRoleAccess(db, 'soc-analyst', { tools: { 'vectra-axi': { laterLevel: 'none', rawApi: true, instances: { [id('production')]: 'write', [id('lab')]: 'read' } } }, sshHosts: {} }, null, now)
  replaceRoleAccess(db, 'responder', { tools: { 'vectra-axi': { laterLevel: 'none', rawApi: true, instances: { [id('production')]: 'write', [id('lab')]: 'write', [id('eu-prod')]: 'read' } } }, sshHosts: {} }, null, now)
  setPersonRole(db, 'synthetic-maya', { roleId: 'soc-analyst', ruleId: null })
  setPersonRole(db, 'synthetic-development-user', { roleId: 'responder', ruleId: null })
  db.prepare("UPDATE access_settings SET access_model = 'trial'").run()
}
// The role editor journeys run in the access trial, where the role page is the live editor (proposal section 7.3).
const roleEditor = process.env.ARTIUM_BROWSER_FIXTURE === 'role-editor'
if (roleEditor) {
  const repo = name => store.createInstance('gh-axi', { name, description: `Synthetic ${name} repositories` }, { origin: 'https://github.com', auth: 'token', token: `CANARY-github-${name}` }, 'synthetic-development-user', 1000).id
  const ids = { production: repo('production'), lab: repo('lab'), 'eu-prod': repo('eu-prod') }
  db.exec(`UPDATE credentials SET read_only = 0; UPDATE tools SET enabled = 1; UPDATE tools SET native_settings = '{"writes":{"allowWrites":true,"operations":["issue comment"]}}' WHERE name = 'gh-axi';
    INSERT INTO roles (id, name) VALUES ('soc-analyst', 'SOC Analyst'), ('night-shift', 'Night Shift');
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('ssh-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('ssh-sudo-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('bastion-01', '192.0.2.10', 22, '[]', '[]', 1, 0), ('build-02', '192.0.2.11', 22, '[]', '[]', 1, 1);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('bastion-01', 'synthetic', 'ssh-key', 0), ('bastion-01', 'synthetic-root', 'ssh-sudo-key', 1), ('build-02', 'synthetic', 'ssh-key', 0)`)
  for (const [id, displayName] of [['maya', 'Maya Okafor'], ['tessa', 'Tessa Brandt'], ['lee', 'Lee Tanaka'], ['noor', 'Noor Haddad']])
    db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, ?, 'CANARY-hash', 0)").run(id, id, displayName)
  replaceRoleAccess(db, 'soc-analyst', { tools: { 'gh-axi': { laterLevel: 'none', rawApi: false, instances: Object.fromEntries(Object.values(ids).map(id => [id, 'read'])) } }, sshHosts: {} }, null, Date.now())
  for (const id of ['maya', 'tessa', 'lee']) setPersonRole(db, id, { roleId: 'soc-analyst', ruleId: null })
  db.exec("UPDATE access_settings SET access_model = 'trial'")
}
// The role editor closeout journeys (proposal section 8, phase 2) run in the trial on every tool with three instances each, three SSH hosts of which two have a sudo account,
// and Operations, a role of 500 synthetic people.
const roleEditorScale = process.env.ARTIUM_BROWSER_FIXTURE === 'role-editor-scale'
if (roleEditorScale) {
  const { toolSchema } = await import('../../dist/src/shared/cli-api.js')
  for (const tool of toolSchema.options.filter(t => t !== 'ssh-axi'))
    for (const name of ['production', 'lab', 'eu-prod']) store.createInstance(tool, { name, description: `Synthetic ${name}` }, { token: `CANARY-${tool}-${name}` }, 'synthetic-development-user', 1000)
  db.exec(`UPDATE credentials SET read_only = 0; UPDATE tools SET enabled = 1; UPDATE tools SET raw_api_mode = 'read' WHERE name = 'vectra-axi';
    UPDATE tools SET native_settings = '{"writes":{"allowWrites":true,"operations":["issue comment"]}}' WHERE name = 'gh-axi';
    INSERT INTO roles (id, name) VALUES ('operations', 'Operations');
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('ssh-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('ssh-sudo-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('bastion-01', '192.0.2.10', 22, '[]', '[]', 1, 0), ('build-02', '192.0.2.11', 22, '[]', '[]', 1, 0), ('jump-03', '192.0.2.12', 22, '[]', '[]', 1, 0);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('bastion-01', 'synthetic', 'ssh-key', 0), ('bastion-01', 'synthetic-root', 'ssh-sudo-key', 1), ('build-02', 'synthetic', 'ssh-key', 0), ('jump-03', 'synthetic', 'ssh-key', 0), ('jump-03', 'synthetic-root', 'ssh-sudo-key', 1)`)
  const person = db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change, role_id) VALUES (?, ?, ?, 'CANARY-hash', 0, 'operations')")
  db.transaction(() => { for (let n = 1; n <= 500; n++) { const id = String(n).padStart(3, '0'); person.run(`member-${id}`, `member-${id}`, `Synthetic Member ${id}`) } })()
  db.exec("UPDATE access_settings SET access_model = 'trial'")
}
// The access migration journey adds a second person, a writable Gitea instance, a per-person Kubernetes session grant for its decision card, and a backup directory outside the data directory.
const accessMigration = process.env.ARTIUM_BROWSER_FIXTURE === 'access-migration'
const backupDirectory = accessMigration ? mkdtempSync(join(tmpdir(), 'artium-browser-backups-')) : undefined
if (accessMigration) {
  const { oldRecords } = await import('../../dist/test/fixtures/access-migration.js'), origin = 'https://gitea.example.test'
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES ('synthetic-member', 'synthetic-member', 'Synthetic Member', 'CANARY-hash', 0)").run()
  db.prepare("INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-member', 'synthetic-role')").run()
  const gitea = store.createInstance('gitea-axi', { name: 'ga', description: '' }, { origin, tokenOrigin: origin, token: 'CANARY-gitea-a' }, 'synthetic-development-user', 1000)
  db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(gitea.id)
  db.prepare("UPDATE tools SET enabled = 1, native_settings = ? WHERE name = 'gitea-axi'").run(JSON.stringify({ writes: { allowWrites: true, operations: ['issueCreateIssue'] } }))
  oldRecords(db).kubernetesSessions({ 'synthetic-member': ['logs'] })
}
// The local-user acceptance journeys (proposal sections 2.3, 5.2 to 5.5 and 7.5) run in the trial on Hybrid Analysis and Tenable, whose fake tool exits 0.
// The administrator creates the journey's own local user, and Noor Haddad is a local user on Night Shift whose access each journey sets first.
if (accessE2e) {
  const hash = db.prepare("SELECT password_hash FROM users WHERE id = 'synthetic-development-user'").get().password_hash
  for (const name of ['production', 'lab', 'eu-prod']) store.createInstance('hybrid-axi', { name, description: '' }, { apiKey: `CANARY-hybrid-${name}` }, 'synthetic-development-user', 1000)
  store.createInstance('tenable-axi', { name: 'scanner', description: '' }, { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, 'synthetic-development-user', 1000)
  db.exec(`UPDATE credentials SET read_only = 0; UPDATE tools SET enabled = 1 WHERE name IN ('hybrid-axi', 'tenable-axi', 'ssh-axi');
    UPDATE tools SET native_settings = '{"writes":{"allowWrites":true,"operations":["submitUrl"]}}' WHERE name = 'hybrid-axi';
    UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = '{"get":[],"write":["POST api/v1/t1/tags"]}' WHERE name = 'tenable-axi';
    INSERT INTO roles (id, name) VALUES ('soc-analyst', 'SOC Analyst'), ('night-shift', 'Night Shift');
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('ssh-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('ssh-sudo-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('bastion-01', '192.0.2.10', 22, '[]', '[]', 1, 0);
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('bastion-01', 'synthetic', 'ssh-key', 0)`)
  db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES ('synthetic-noor', 'noor.haddad', 'Noor Haddad', ?, 0)").run(hash)
  setPersonRole(db, 'synthetic-noor', { roleId: 'night-shift', ruleId: null })
  db.exec("UPDATE access_settings SET access_model = 'trial'")
}
// The tool template journeys (proposal sections 2.5 and 8, phase 3) run in the trial on Vectra, an ordinary tool, on SSH and on Kubernetes.
// lab and build-02 are locked. SOC Analyst gives Read/write and gets new Vectra instances at Read/write, Readers gives lab Read only.
const toolTemplate = process.env.ARTIUM_BROWSER_FIXTURE === 'tool-template'
if (toolTemplate) {
  const vectra = name => store.createInstance('vectra-axi', { name, description: `Synthetic ${name} appliance` }, { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example.test', auth: 'token', token: `CANARY-vectra-${name}` }, 'synthetic-development-user', 1000).id
  const cluster = name => store.createInstance('kubernetes-axi', { name, description: `Synthetic ${name} cluster` }, { origin: 'https://cluster.example.test', auth: 'token', token: `CANARY-kubernetes-${name}` }, 'synthetic-development-user', 1000).id
  const v = { production: vectra('production'), lab: vectra('lab'), 'eu-prod': vectra('eu-prod') }, k = { 'cluster-a': cluster('cluster-a'), 'cluster-b': cluster('cluster-b') }
  db.exec(`UPDATE credentials SET read_only = 0; UPDATE credentials SET read_only = 1 WHERE name = 'lab'; UPDATE tools SET enabled = 1 WHERE name IN ('vectra-axi', 'ssh-axi', 'kubernetes-axi');
    UPDATE tools SET raw_api_mode = 'read', native_settings = '{"writes":{"allowWrites":true,"operations":["qux.account.note.add"]}}' WHERE name = 'vectra-axi';
    UPDATE tools SET native_settings = '{"allowWrites":true,"allowedSessionKinds":["logs","exec"]}' WHERE name = 'kubernetes-axi';
    INSERT INTO roles (id, name) VALUES ('soc-analyst', 'SOC Analyst'), ('readers', 'Readers');
    INSERT INTO ssh_credentials (id, tool, schema_version, key_id, nonce, ciphertext, authentication_tag, updated_at) VALUES ('ssh-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0), ('ssh-sudo-key', 'ssh-axi', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0);
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only, trust_verification) VALUES ('bastion-01', '192.0.2.10', 22, '["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISyntheticBastion"]', '["192.0.2.10"]', 1, 0, 'Synthetic console record'), ('build-02', '192.0.2.11', 22, '["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISyntheticBuild"]', '["192.0.2.11"]', 1, 1, 'Synthetic console record');
    INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('bastion-01', 'synthetic', 'ssh-key', 0), ('bastion-01', 'synthetic-root', 'ssh-sudo-key', 1), ('build-02', 'synthetic', 'ssh-key', 0)`)
  for (const [id, displayName] of [['maya', 'Maya Okafor'], ['lee', 'Lee Tanaka']]) db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES (?, ?, ?, 'CANARY-hash', 0)").run(id, id, displayName)
  replaceRoleAccess(db, 'soc-analyst', { tools: { 'vectra-axi': { laterLevel: 'write', rawApi: true, instances: { [v.production]: 'write', [v.lab]: 'write' } }, 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { [k['cluster-a']]: 'write' } } },
    sshHosts: { 'bastion-01': { sudo: true }, 'build-02': { sudo: false } } }, null, Date.now())
  replaceRoleAccess(db, 'readers', { tools: { 'vectra-axi': { laterLevel: 'read', rawApi: false, instances: { [v.lab]: 'read' } }, 'kubernetes-axi': { laterLevel: 'none', rawApi: false, instances: { [k['cluster-b']]: 'read' } } }, sshHosts: {} }, null, Date.now())
  setPersonRole(db, 'maya', { roleId: 'soc-analyst', ruleId: null }); setPersonRole(db, 'lee', { roleId: 'readers', ruleId: null })
  db.exec("UPDATE access_settings SET access_model = 'trial'")
}
const server = createApp({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'calls')), adapters,
  credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: { ARTIUM_AXI_TRUSTED_PROXIES: '127.0.0.1' },
  ...(accessMigration ? { accessBackup: { databaseFile: join(directory, 'artium.db'), keyProvider: key } } : {}) })
if (accessMigration) {
  const { readRoleAccess, replaceRoleAccess } = await import('../../dist/src/server/store/role-access.js')
  const { writeOldModelCopy } = await import('../../dist/src/server/access-migration/copy.js')
  // Stands in for an administrator lowering the role on the role editor during the trial: Read only on a writable instance, which the old model's copy cannot hold.
  server.post('/test/lower-role', async () => {
    const access = readRoleAccess(db, 'synthetic-role'), gitea = access.tools['gitea-axi'], id = Object.keys(gitea.instances)[0]
    db.transaction(() => { replaceRoleAccess(db, 'synthetic-role', { ...access, tools: { ...access.tools, 'gitea-axi': { ...gitea, instances: { ...gitea.instances, [id]: 'read' } } } }, 'synthetic-development-user', Date.now()); writeOldModelCopy(db) })()
    return { lowered: id }
  })
}
const realNow = Date.now.bind(Date)
let offset = 0
let denyGithub = false
Date.now = () => realNow() + offset
server.post('/test/clock', async request => {
  offset += request.body.advanceMs
  return { now: Date.now() }
})
// Locks a Vectra instance between a preview and its save, so the journey sees the save refused as stale.
if (process.env.ARTIUM_BROWSER_FIXTURE === 'access') server.post('/test/lock-instance', async request => {
  db.prepare("UPDATE credentials SET read_only = 1 WHERE tool = 'vectra-axi' AND name = ?").run(request.body.name)
  return { locked: request.body.name }
})
server.post('/test/github-deny', async request => {
  denyGithub = request.body?.denied ?? true
  return { denied: denyGithub }
})
server.post('/login/device/code', async request => ({
  device_code: 'CANARY-browser-device', user_code: 'ABCD-EFGH',
  verification_uri: `https://${request.headers.host}/login/device`, expires_in: 900, interval: 1,
}))
server.post('/login/oauth/access_token', async request => {
  if (new URLSearchParams(request.body).get('device_code') !== 'CANARY-browser-device') throw new Error('Unexpected device code')
  return denyGithub ? { error: 'access_denied' } : { access_token: 'gho_CANARY-browser-device', token_type: 'bearer' }
})
server.get('/api/v3/user', async request => {
  if (request.headers.authorization !== 'Bearer gho_CANARY-browser-device') throw new Error('Unexpected device token')
  return { login: 'synthetic-machine' }
})
server.post('/test/retired-operation', async request => {
  const { tool, operation } = request.body, settings = JSON.parse(db.prepare('SELECT native_settings FROM tools WHERE name = ?').get(tool).native_settings)
  settings.writes = { ...settings.writes, operations: [...settings.writes?.operations ?? [], operation] }
  db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(settings), tool)
  return { saved: true }
})
server.post('/test/trust-ca', async () => {
  setDefaultCACertificates([...getCACertificates('default'), readFileSync(join(directory, 'ca.crt'), 'utf8')])
  return { trusted: true }
})
// Stands for another administrator changing the role's people while a review is open.
if (roleEditor || accessE2e) server.post('/test/role-member', async request => { setPersonRole(db, request.body.userId, request.body.roleId ? { roleId: request.body.roleId, ruleId: null } : null); return { ok: true } })
// Each journey sets the role access and the access model it starts from, so it passes on its own.
if (roleEditor || accessE2e || roleEditorScale) server.post('/test/role-access', async request => {
  const { roleId, tools = {}, sshHosts = {} } = request.body, byName = (tool, levels) => Object.fromEntries(Object.entries(levels).map(([name, level]) => [store.findInstance(tool, name).id, level]))
  replaceRoleAccess(db, roleId, { tools: Object.fromEntries(Object.entries(tools).map(([tool, t]) => [tool, { laterLevel: 'none', rawApi: false, ...t, instances: byName(tool, t.instances ?? {}) }])), sshHosts }, null, Date.now())
  return { ok: true }
})
if (roleEditor || accessE2e) server.post('/test/access-model', async request => { db.prepare('UPDATE access_settings SET access_model = ?').run(request.body.model); return { ok: true } })
// Each access journey sets the locks, switches and call count it starts from.
if (accessE2e) {
  server.post('/test/instance', async request => {
    const { tool, name, locked = false, enabled = true } = request.body
    db.prepare('UPDATE credentials SET read_only = ?, enabled = ? WHERE tool = ? AND name = ?').run(Number(locked), Number(enabled), tool, name)
    return { ok: true }
  })
  server.post('/test/ssh-sudo-binding-removed', async () => { db.prepare('DELETE FROM ssh_bindings WHERE sudo = 1').run(); return { ok: true } })
  server.post('/test/person', async request => { db.prepare('UPDATE users SET disabled = ? WHERE id = ?').run(Number(request.body.disabled), request.body.userId); return { ok: true } })
  server.post('/test/tool', async request => { db.prepare('UPDATE tools SET enabled = ? WHERE name = ?').run(Number(request.body.enabled), request.body.tool); return { ok: true } })
  server.get('/test/runs', async () => ({ runs: db.prepare("SELECT id, user_id AS user, tool, instance, request_id AS request FROM audit WHERE event = 'run-start' ORDER BY id").all() }))
}
const address = new URL(await server.listen({ host: '127.0.0.1', port: 0 }))
const proxy = createServer({ key: readFileSync(join(directory, 'server.key')),
  cert: readFileSync(join(directory, 'server.crt'), 'utf8') + readFileSync(join(directory, 'ca.crt'), 'utf8') }, (request, response) => {
  const upstream = httpRequest({ hostname: '127.0.0.1', port: address.port, path: request.url, method: request.method,
    headers: { ...request.headers, 'x-forwarded-proto': 'https' } }, reply => {
    response.writeHead(reply.statusCode, reply.headers)
    reply.pipe(response)
  })
  upstream.on('error', () => { response.writeHead(502); response.end() })
  request.pipe(upstream)
})
proxy.listen(0, '127.0.0.1', () => {
  console.log(JSON.stringify({ url: `https://localhost:${proxy.address().port}`, ca: join(directory, 'ca.crt'), ...(backupDirectory ? { backupDirectory } : {}) }))
})
const connections = new Set()
proxy.on('connection', socket => {
  connections.add(socket)
  socket.once('close', () => connections.delete(socket))
})
async function close() {
  const closed = new Promise(resolve => proxy.close(resolve))
  for (const socket of connections) socket.destroy()
  await closed
  await server.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
  if (backupDirectory) rmSync(backupDirectory, { recursive: true, force: true })
}
process.once('SIGTERM', () => { void close() })
process.once('SIGINT', () => { void close() })
