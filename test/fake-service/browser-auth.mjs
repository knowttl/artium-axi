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
// The access journey's fixture (proposal section 2.3): a local user on a role that gives Vectra production Read/write and lab Read only, in the trial.
// No role gives the restricted instance, so the person must never see its name.
if (process.env.ARTIUM_BROWSER_ACCESS_FIXTURE === '1') {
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
const server = createApp({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'calls')), adapters,
  credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: { ARTIUM_AXI_TRUSTED_PROXIES: '127.0.0.1' } })
const realNow = Date.now.bind(Date)
let offset = 0
let denyGithub = false
Date.now = () => realNow() + offset
server.post('/test/clock', async request => {
  offset += request.body.advanceMs
  return { now: Date.now() }
})
// Locks a Vectra instance between a preview and its save, so the journey sees the save refused as stale.
if (process.env.ARTIUM_BROWSER_ACCESS_FIXTURE === '1') server.post('/test/lock-instance', async request => {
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
  console.log(JSON.stringify({ url: `https://localhost:${proxy.address().port}` }))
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
}
process.once('SIGTERM', () => { void close() })
process.once('SIGINT', () => { void close() })
