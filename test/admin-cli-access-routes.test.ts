import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { accessChangingCommands } from '../src/cli/admin/access-change.js'
import { adminCommand } from '../src/cli/admin/index.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createFalconAdapter } from '../src/server/adapters/falcon.js'
import { createGhAdapter } from '../src/server/adapters/gh.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { ProviderCredentials } from '../src/server/store/provider-credentials.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { isAccessChangeRoute, previewPath } from '../src/shared/access-change-routes.js'
import { falconWriteOperations } from '../src/shared/api.js'
import { ArtiumError } from '../src/shared/errors.js'
import { accessRecords } from './fixtures/access-records.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { seedToolUser } from './fixtures/tokens.js'

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 31).toString('base64') })
const admin = 'synthetic-development-user', id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const hostKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

const directory = mkdtempSync(join(tmpdir(), 'artium-cli-access-routes-')), file = (name: string) => join(directory, name)
const secret = (field: string) => ['--secret-file', `${field}=${file('secret.txt')}`]

// The smallest valid arguments of each command, so that it sends its last request. A command with two save methods has one entry for each.
const commandArguments: Record<string, string[][]> = {
  'overview': [[]],
  'reauth': [['--status']],
  'users list': [[]],
  'users show': [['alice']],
  'users create': [['--username', 'bob', '--display-name', 'Bob', ...secret('temporaryPassword')]],
  'users update': [['alice', '--disable']],
  'users unlock': [['alice']],
  'users reset-password': [['alice', ...secret('temporaryPassword')]],
  'users archive': [['alice', '--confirm', 'alice']],
  'users sessions': [['alice']],
  'users revoke-session': [['alice', id(2)]],
  'users revoke-sessions': [['alice']],
  'roles list': [[]],
  'roles show': [['viewer']],
  'roles members': [['viewer']],
  'roles create': [['analyst']],
  'roles rename': [['viewer', '--name', 'reader']],
  'roles delete': [['unused', '--confirm', 'unused']],
  'tools list': [[]],
  'tools show': [['falcon-axi']],
  'tools schema': [['falcon-axi']],
  'tools enable': [['falcon-axi']],
  'tools disable': [['gitea-axi']],
  'tools settings': [['falcon-axi', '--config-json', '{"allowWrites":true}']],
  'tools write-access': [['falcon-axi', '--enable', '--add', falconWriteOperations[0]!]],
  'tools raw-api': [['gh-axi', '--mode', 'read']],
  'tools raw-api-routes': [['gh-axi', '--add-get', 'GET /rate_limit']],
  'tools test': [['gitea-axi']],
  'instances list': [['gitea-axi']],
  'instances show': [['gitea-axi', 'lab']],
  'instances create': [['falcon-axi', 'new', '--field', 'clientId=cid-1', '--field', 'region=us-1', ...secret('clientSecret')]],
  'instances update': [['gitea-axi', 'lab', '--disable']],
  'instances credential': [[], ['--replace']].map(mode => ['gitea-axi', 'lab', ...mode, '--field', 'origin=https://git.example.test', '--field', 'tokenOrigin=https://git.example.test', ...secret('token')]),
  'instances delete': [['gitea-axi', 'lab', '--confirm', 'lab']],
  'instances test': [['gitea-axi', 'lab']],
  'instances awx-origin': [['controller', '--origin', 'https://awx.example.test']],
  'instances gh-connect': [['lab']],
  'certs list': [['gitea-axi', 'lab']],
  'certs inspect': [['gitea-axi', 'lab']],
  'certs trust': [['gitea-axi', 'lab', '--inspection', id(9), '--fingerprint', 'a'.repeat(64), '--mode', 'pin']],
  'certs use-name': [['gitea-axi', 'lab', '--inspection', id(9)]],
  'certs remove': [['gitea-axi', 'lab', id(9)]],
  'sso providers list': [[]],
  'sso providers schema': [[]],
  'sso providers create': [['--name', 'Other', '--kind', 'oidc', '--issuer', 'https://other.example.test']],
  'sso providers update': [['Synthetic', '--name', 'Renamed']],
  'sso providers credential': [['Synthetic', '--field', 'auth=secret', '--field', 'clientId=synthetic-client', ...secret('clientSecret')]],
  'sso providers enable': [['Configured']],
  'sso providers disable': [['Enabled']],
  'sso rules list': [[]],
  'sso rules create': [['--provider', 'Synthetic', '--claim', 'groups', '--value', 'analysts', '--role', 'viewer']],
  'sso rules update': [['rule', '--value', 'analysts']],
  'sso rules delete': [['rule', '--confirm', 'readers']],
  'sso rules matches': [['rule']],
  'sso invitations list': [[]],
  'sso invitations create': [['--provider', 'Synthetic', '--username', 'invited', '--display-name', 'Invited', '--print-claim-url']],
  'sso invitations resend': [['invitation', '--print-claim-url']],
  'sso invitations revoke': [['invitation']],
  'tokens settings': [['--max-lifetime-hours', '1']],
  'tokens list': [[]],
  'tokens revoke': [['delegation']],
  'tokens revoke-all': [['--confirm', 'revoke-all']],
  'ssh hosts list': [[]],
  'ssh hosts save': [['new-host', '--address', '192.0.2.20', '--host-key', hostKey, '--allowed-address', '192.0.2.20', '--verification', 'Checked on the console']],
  'ssh hosts delete': [['bastion', '--confirm', 'bastion']],
  'ssh credentials list': [[]],
  'ssh credentials save': [['new-key', ...secret('password')]],
  'ssh credentials delete': [['spare', '--confirm', 'spare']],
  'ssh bindings save': [['--host', 'bastion', '--username', 'operator', '--credential', 'spare']],
  'ssh audit list': [[]],
  'ssh audit export': [['--output', file('ssh-audit.jsonl')]],
  'audit list': [[]],
  'audit export': [['--format', 'jsonl', '--output', file('audit.jsonl')]],
}

interface Write { method: string, path: string, body: Record<string, unknown> }
interface Result { stdout: string, printed: string, code?: string, writes: Write[] }
interface Run { command: string, args: string[], help: string, dry?: Result, save: Result }

let db: Database.Database, app: ReturnType<typeof createAppShell>['app'], server: ReturnType<typeof createServer>, environment: NodeJS.ProcessEnv, reset: () => void
let writes: Write[] = []

// The fake refuses a request that would reach a vendor and cancels a browser intake at its first poll. Artium itself answers the rest.
const vendorRefusal = 'UPSTREAM_UNREACHABLE'
const reachesVendor = (path: string) => /\/(test|certificates(\/[a-z-]+)?|gh-axi\/device(\/[a-z]+)?)$/.test(path)
function fakeAnswer(method: string, path: string): { status: number, body: object } | undefined {
  if (method === 'GET') return undefined
  if (reachesVendor(path)) return { status: 503, body: { error: { code: vendorRefusal, message: 'Synthetic refusal.', next: 'None.', requestId: id(1) } } }
  if (path === '/v1/admin/secret-intake') return { status: 200, body: { intakeToken: 'CANARY-intake', userCode: 'ABCD-2345', verificationUri: `${environment.ARTIUM_AXI_URL}/admin/secret-intake`, expiresAt: Date.now() + 60_000, intervalMs: 1 } }
  return path === '/v1/admin/secret-intake/poll' ? { status: 200, body: { status: 'cancelled' } } : undefined
}

async function run(args: string[]): Promise<Result> {
  let stdout = '', printed = ''
  writes = []
  try { await adminCommand(args, (stream, text) => { printed += text; if (stream === 'stdout') stdout += text }, undefined, environment) }
  catch (error) {
    if (!(error instanceof ArtiumError)) throw error
    return { stdout, printed: `${printed}\n${error.message}\n${error.next}`, code: error.code, writes }
  }
  return { stdout, printed, writes }
}
const fingerprintOf = (dry: Result) => dry.code ? undefined : (JSON.parse(dry.stdout) as { accessFingerprint?: string }).accessFingerprint

/** The commands under a path of the CLI, from its help. A group that refuses an unknown command names the same ones. */
async function commandsUnder(path: string[] = []): Promise<string[]> {
  const named = [...(await run([...path, '--help'])).stdout.matchAll(/^ {2}([a-z-]+),"/gm)].map(m => m[1]!)
  if (!named.length) return [path.join(' ')]
  const refused = /Valid subcommands: ([a-z, -]+)\./.exec((await run([...path, 'no-such-command'])).printed)?.[1]
  expect(refused?.split(', ').sort(), `the help and the refusal of admin ${path.join(' ')} name the same commands`).toEqual([...named].sort())
  return (await Promise.all(named.map(name => commandsUnder([...path, name])))).flat()
}

let commands: string[], runs: Run[]
const saves = (result: Result) => result.writes.filter(w => isAccessChangeRoute(w.method, w.path))

beforeAll(async () => {
  writeFileSync(file('secret.txt'), 'CANARY-synthetic-secret\n', { mode: 0o600 })
  db = openStore(file('artium.db'), key)
  await seedToolUser(db, { withRole: false })
  const store = createCredentialStore(db, key), source = new EmbeddedSecretSource(store), records = accessRecords(db), providerCredentials = new ProviderCredentials(db, key), now = Date.now()
  store.createInstance('gitea-axi', { name: 'lab', description: '' }, { origin: 'https://git.example.test', tokenOrigin: 'https://git.example.test', token: 'CANARY-token' }, admin, now)
  db.exec(`UPDATE users SET administrator = 1, break_glass = 1 WHERE id = '${admin}'; UPDATE tools SET enabled = name IN ('gitea-axi', 'awx-axi', 'gh-axi');
    INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES ('${id(1)}', 'alice', 'Alice', 'x', 0), ('admin', 'admin', 'Admin', 'x', 0);
    INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('${id(2)}', '${id(1)}', ${now}, ${now + 3_600_000});
    INSERT INTO roles (id, name) VALUES ('${id(3)}', 'viewer'), ('${id(4)}', 'unused');
    INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('idp', 'Synthetic', 'oidc', 'https://idp.example.test', 0), ('configured', 'Configured', 'oidc', 'https://configured.example.test', 0), ('enabled', 'Enabled', 'oidc', 'https://enabled.example.test', 1);
    INSERT INTO delegations (id, creator_id, token_hash, label, scope_json, read_only, single_use, created_at, expires_at) VALUES ('delegation', '${admin}', x'01', 'Synthetic', '{"tools":[{"tool":"gitea-axi"}]}', 1, 0, ${now}, ${now + 3_600_000})`)
  records.rule('rule', id(3), 'readers'); records.invitation('invitation', id(3)); records.host('bastion', { sudoAccount: false })
  providerCredentials.replace('configured', { clientId: 'synthetic-client', auth: 'secret', clientSecret: 'CANARY-client-secret' }, 0, admin, now)
  const sshHosts = new SshHosts(db, key)
  sshHosts.replaceCredential('spare', { password: 'CANARY-ssh-password' }, 0, admin)
  app = createAppShell({ db, runner: await Runner.create(file('calls')), audit: new Audit(db), adapters: [createFalconAdapter(source), createGhAdapter(source)], credentialStore: store, providerCredentials, sshHosts,
    sshExecution: { provider: key, writeLog: file('ssh-writes.log') }, resolver: new SharedIdentityResolver(store, db), environment: {} }).app
  await app.ready()

  server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const body = Buffer.concat(chunks), method = req.method!, path = req.url!.split('?')[0]!, answer = fakeAnswer(method, path)
    if (method !== 'GET') writes.push({ method, path, body: body.length ? JSON.parse(body.toString('utf8')) as Record<string, unknown> : {} })
    if (answer) { res.writeHead(answer.status, { 'content-type': 'application/json' }); res.end(JSON.stringify(answer.body)); return }
    const response = await app.inject({ method: method as 'GET', url: req.url!, headers: req.headers, payload: body.length ? body : undefined })
    res.writeHead(response.statusCode, response.headers as Record<string, string | string[]>); res.end(response.rawPayload)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`, login = issueLoginTokens(db, admin)
  if (login.status !== 'authenticated') throw new Error('expected authenticated')
  environment = { XDG_CONFIG_HOME: file('config'), ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  const { loginGeneration } = new SessionStore(url, join(file('config'), 'artium-axi', 'session.json')).write(login)
  writeReauthTicket({ ...issueRecentAuthTicket(db, login.accessToken), serverUrl: url, loginGeneration }, environment)
  reset = createStoreSnapshot(db)

  commands = await commandsUnder()
  runs = []
  for (const command of commands) for (const args of commandArguments[command] ?? []) {
    const line = [...command.split(' '), ...args], help = (await run([...command.split(' '), '--help'])).stdout
    reset()
    const dry = help.includes('--dry-run') ? await run([...line, '--dry-run', '--json']) : undefined, fingerprint = dry && fingerprintOf(dry)
    reset()
    runs.push({ command, args, help, dry, save: await run([...line, ...fingerprint ? ['--access-fingerprint', fingerprint] : []]) })
  }
}, 60_000)

afterAll(async () => {
  await new Promise(resolve => server.close(resolve))
  await app.close(); db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('the table above has arguments for every admin command of the CLI', () => {
  expect(Object.keys(commandArguments).sort()).toEqual([...commands].sort())
})

test('the commands that save through an access-changing route are exactly the ones that need its fingerprint', () => {
  expect([...new Set(runs.filter(r => saves(r.save).length).map(r => r.command))].sort()).toEqual([...accessChangingCommands].sort())
})

test('every command ran to its last request', () => {
  const stopped = (result: Result | undefined) => result !== undefined && (result.printed.includes('no-op') || (result.code !== undefined && !(result.code === vendorRefusal && result.writes.some(w => reachesVendor(w.path)))))
  expect(runs.filter(r => stopped(r.dry) || stopped(r.save)).map(r => ({ command: r.command, dry: r.dry?.printed, save: r.save.printed }))).toEqual([])
})

test('a dry run calls only the preview twin of its save, and the save sends the fingerprint of that preview', () => {
  const changing = runs.filter(r => saves(r.save).length)
  expect(changing.length).toBeGreaterThanOrEqual(accessChangingCommands.length)
  for (const { command, dry, save } of changing) {
    expect(save.writes.map(w => w.body.accessFingerprint), command).toEqual([expect.stringMatching(/^[A-Za-z0-9_-]{43}$/)])
    expect(save.writes[0]!.body.accessFingerprint, command).toBe(fingerprintOf(dry!))
    expect(dry!.writes.map(w => `${w.method} ${w.path}`), command).toEqual([`POST ${previewPath(save.writes[0]!)}`])
  }
})

test('no other dry run sends a change', () => {
  expect(runs.filter(r => r.dry?.writes.length && !saves(r.save).length).map(r => r.command)).toEqual([])
})

test('a browser secret intake saves in the browser, so the command sends no save and no fingerprint', async () => {
  const taking = runs.filter(r => r.help.includes('--browser-secret-intake'))
  expect(taking.length).toBeGreaterThan(0)
  for (const { command, args, dry, save } of taking) {
    const line = [...command.split(' '), ...args.filter((a, i) => a !== '--secret-file' && args[i - 1] !== '--secret-file'), '--browser-secret-intake']
    reset()
    const started = await run(line)
    expect(started.code, started.printed).toBe('INTAKE_CODE_INVALID')
    expect(started.writes.map(w => w.path), command).toEqual(['/v1/admin/secret-intake', '/v1/admin/secret-intake/poll'])
    expect(JSON.stringify(started.writes), command).not.toContain('accessFingerprint')
    const previewed = await run([...line, '--dry-run', '--json'])
    expect(previewed.code, previewed.printed).toBeUndefined()
    expect(previewed.writes.map(w => w.path), command).toEqual(saves(save).length ? dry!.writes.map(w => w.path) : [])
  }
})

test('cancelling a GitHub connection changes no access and needs no fingerprint', async () => {
  const cancel = ['instances', 'gh-connect', '--cancel', id(8)]
  expect((await run([...cancel, '--dry-run', '--json'])).writes).toEqual([])
  expect((await run(cancel)).writes).toEqual([{ method: 'POST', path: '/v1/admin/tools/gh-axi/device/cancel', body: { connectionId: id(8) } }])
})
