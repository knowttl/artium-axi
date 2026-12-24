import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'
import { createHybridAdapter } from '../src/server/adapters/hybrid.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type InstanceLevel } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { runInProcessCli } from './fixtures/in-process-cli.js'
import { seedToolUser } from './fixtures/tokens.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'

// Proposal section 2.2, "Denied messages say what decided": a blocked change names what blocked it and the right next step.
// The expected words come from that table. Each call goes through the real CLI client to a real server in the trial, where the role model decides.

const user = 'synthetic-development-user'
const write = ['hybrid-axi', 'submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160', '--execute', '--confirm', 'synthetic']
let directory: string, db: ReturnType<typeof openStore>, app: ReturnType<typeof createAppShell>['app'], server: ReturnType<typeof createServer>, env: NodeJS.ProcessEnv
let ids: Record<'lab' | 'production' | 'restricted', string>

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-denials-cli-'))
  const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 5).toString('base64') })
  db = openStore(join(directory, 'artium.db'), key); await seedToolUser(db); restrictEveryTool(db)
  const store = createCredentialStore(db, key)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'hybrid-axi'; INSERT INTO roles (id, name) VALUES ('analyst', 'Analyst')")
  for (const name of ['lab', 'production', 'restricted'] as const) store.createInstance('hybrid-axi', { name, description: '' }, { apiKey: `CANARY-hybrid-${name}` }, user, 1000)
  ids = { lab: store.findInstance('hybrid-axi', 'lab')!.id, production: store.findInstance('hybrid-axi', 'production')!.id, restricted: store.findInstance('hybrid-axi', 'restricted')!.id }
  setPersonRole(db, user, { roleId: 'analyst', ruleId: null })
  db.prepare("UPDATE access_settings SET access_model = 'trial'").run()
  const adapter = createHybridAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [adapter], credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} }).app
  await app.ready()
  server = createServer(async (req, res) => {
    const chunks: Buffer[] = []; for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const response = await app.inject({ method: req.method as 'GET', url: req.url!, headers: req.headers, payload: chunks.length ? Buffer.concat(chunks) : undefined })
    res.writeHead(response.statusCode, response.headers as Record<string, string>); res.end(response.rawPayload)
  })
  server.listen(0, '127.0.0.1'); await once(server, 'listening')
  env = { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: join(directory, 'cfg'), ARTIUM_AXI_URL: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, ARTIUM_AXI_TEST_HTTP: '1' }
  const password = join(directory, 'password'); writeFileSync(password, 'CANARY-local-password', { mode: 0o600 })
  const login = await runInProcessCli(['login', '--username', 'synthetic-user', '--password-file', password], { env })
  expect(login.code, login.stdout + login.stderr).toBe(0)
})
afterAll(async () => { await new Promise(r => server.close(r)); await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const levels = (instances: Partial<Record<'lab' | 'production', InstanceLevel>>) => replaceRoleAccess(db, 'analyst', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: false,
  instances: Object.fromEntries(Object.entries(instances).map(([n, l]) => [ids[n as 'lab' | 'production'], l])) } }, sshHosts: {} }, null, 1000)
const writeSwitch = (operations: string[]) => db.prepare("UPDATE tools SET native_settings = ? WHERE name = 'hybrid-axi'").run(JSON.stringify({ writes: { allowWrites: true, operations } }))
const lock = (name: 'lab' | 'production', locked: boolean) => db.prepare('UPDATE credentials SET read_only = ? WHERE id = ?').run(Number(locked), ids[name])
/** The error the CLI prints, as its fields. */
async function denial(instance: string, args = write) {
  const out = await runInProcessCli(['--instance', instance, ...args], { env })
  expect(out.code, out.stdout + out.stderr).not.toBe(0)
  const field = (name: string) => JSON.parse(new RegExp(`^  ${name}: (.*)$`, 'm').exec(out.stdout)?.[1] ?? 'null') as string | null
  return { code: field('code'), message: field('message'), next: field('next'), printed: out.stdout + out.stderr }
}

beforeEach(() => { levels({ lab: 'read', production: 'write' }); writeSwitch(['submitUrl']); lock('lab', false); lock('production', false) })

test('the role gives Read only: READ_ONLY_ACCESS, and the next step is to ask for Read/write on this instance through the role', async () => {
  const d = await denial('lab')
  expect(d.code).toBe('READ_ONLY_ACCESS')
  expect(d.message).toMatch(/role gives Read only on this instance/)
  expect(d.next).toMatch(/Ask an administrator for Read\/write on this instance through your role/)
})

test('the instance is locked read only: FLAG_BLOCKED says the lock decided and that a role change will not help', async () => {
  lock('production', true)
  const d = await denial('production')
  expect(d.code).toBe('FLAG_BLOCKED')
  expect(d.message).toMatch(/locked read only/)
  expect(d.next).toBe('Ask an administrator. A role change will not help.')
})

test("the tool's Safety limits do not list the action: FLAG_BLOCKED says the tool allows it for no one", async () => {
  writeSwitch(['submitFile'])
  const d = await denial('production')
  expect(d.code).toBe('FLAG_BLOCKED')
  expect(d.message).toMatch(/Safety limits/)
  expect(d.next).toBe('Ask an administrator. The tool does not allow this action for anyone.')
})

test('an instance the role does not give is reported exactly like one that does not exist, so its existence is not confirmed', async () => {
  const hidden = await denial('restricted'), missing = await denial('nosuchinstance')
  expect(hidden.code).toBe('INSTANCE_NOT_FOUND')
  expect({ ...hidden, printed: undefined }).toEqual({ ...missing, printed: undefined })
  expect(hidden.printed).not.toMatch(/restricted.*(locked|role gives|Read only)/)
})
