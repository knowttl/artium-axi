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
import { createGhAdapter } from '../../dist/src/server/adapters/gh.js'
import { createMgAdapter } from '../../dist/src/server/adapters/mg.js'
import { createVectraAdapter } from '../../dist/src/server/adapters/vectra.js'
import { loadCredentialProfile } from '../../dist/src/server/adapters/credential-profile.js'
import { createTestCertificates } from './certificates.ts'

const directory = mkdtempSync(join(tmpdir(), 'artium-browser-'))
createTestCertificates(directory, ['localhost'], 1)
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const db = openStore(join(directory, 'artium.db'), key)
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
for (const adapter of adapters) {
  const prepare = adapter.prepare.bind(adapter)
  adapter.prepare = async (...args) => ({
    ...await prepare(...args), executable: process.execPath,
    args: [fileURLToPath(new URL('../fake-tool/fake-axi.mjs', import.meta.url)), 'exit', '0'],
    limits: { timeoutMs: 5000 },
  })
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
server.post('/test/trust-ca', async () => {
  setDefaultCACertificates([...getCACertificates('default'), readFileSync(join(directory, 'ca.crt'), 'utf8')])
  return { trusted: true }
})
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
  console.log(JSON.stringify({ url: `https://localhost:${proxy.address().port}`, ...(backupDirectory ? { backupDirectory } : {}) }))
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
