import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { accessChangingCommands } from '../src/cli/admin/access-change.js'
import { adminCommand } from '../src/cli/admin/index.js'
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { ProviderCredentials } from '../src/server/store/provider-credentials.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import type { ArtiumError } from '../src/shared/errors.js'
import { previewThenSave } from './fixtures/admin-cli.js'
import { seedToolUser } from './fixtures/tokens.js'

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 29).toString('base64') })
const fingerprint = 'A'.repeat(43)

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let adminEnv: NodeJS.ProcessEnv
let requests: { url: string, body: string }[]
let onRequest: (path: string) => object | undefined

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-dry-run-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1, break_glass = 1 WHERE id = 'synthetic-development-user'; UPDATE tools SET enabled = 1 WHERE name IN ('falcon-axi', 'awx-axi', 'gh-axi', 'gitea-axi')")
  const store = createCredentialStore(db, key)
  app = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    providerCredentials: new ProviderCredentials(db, key),
    sshHosts: new SshHosts(db, key),
    sshExecution: { provider: key, writeLog: join(directory, 'ssh-writes.log') },
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  }).app
  await app.ready()

  requests = []
  onRequest = () => undefined
  server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    requests.push({ url: req.url!, body: Buffer.concat(chunks).toString('utf8') })
    const answer = onRequest(req.url!)
    if (answer) { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(answer)); return }
    const response = await app.inject({ method: req.method as 'GET', url: req.url!, headers: req.headers, payload: chunks.length ? Buffer.concat(chunks) : undefined })
    res.writeHead(response.statusCode, response.headers as Record<string, string | string[]>)
    res.end(response.rawPayload)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  const login = issueLoginTokens(db, 'synthetic-development-user')
  if (login.status !== 'authenticated') throw new Error('expected authenticated')
  const cfg = join(directory, 'cfg')
  adminEnv = { ...process.env, XDG_CONFIG_HOME: cfg, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  const { loginGeneration } = new SessionStore(url, join(cfg, 'artium-axi', 'session.json')).write(login)
  writeReauthTicket({ ...issueRecentAuthTicket(db, login.accessToken), serverUrl: url, loginGeneration }, adminEnv)
})

afterEach(async () => {
  vi.restoreAllMocks()
  await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

/** Everything a command prints, with the refusal it ends in, if any. */
async function run(args: string[]): Promise<{ stdout: string, printed: string, code?: string }> {
  let stdout = '', printed = ''
  try { await adminCommand(args, (stream, text) => { printed += text; if (stream === 'stdout') stdout += text }, undefined, adminEnv) }
  catch (error) { const { code, message, next } = error as ArtiumError; return { stdout, printed: `${printed}\n${message}\n${next}`, code } }
  return { stdout, printed }
}
const save = (args: string[]) => previewThenSave(run, args)

// The expected markers are those docs/commands.md gives each kind of source. A prompt asks only for a required secret, and an SSH credential has none.
const secretCommands: [string, string[], { secret: string, prompt: string, none: string }][] = [
  ['users create', ['--username', 'alice', '--display-name', 'Alice'], { secret: 'temporaryPassword', prompt: '[provided]', none: '[required]' }],
  ['users reset-password', ['synthetic-user'], { secret: 'temporaryPassword', prompt: '[provided]', none: '[required]' }],
  ['instances create', ['falcon-axi', 'lab', '--field', 'clientId=cid-1'], { secret: 'clientSecret', prompt: '[provided]', none: '[required]' }],
  ['instances credential', ['falcon-axi', 'saved', '--field', 'clientId=cid-2'], { secret: 'clientSecret', prompt: '[provided]', none: '[unchanged]' }],
  ['sso providers credential', ['Acme', '--field', 'auth=secret', '--field', 'clientId=acme-client'], { secret: 'clientSecret', prompt: 'none', none: 'none' }],
  ['ssh credentials save', ['key-1'], { secret: 'privateKey', prompt: '[required]', none: '[required]' }],
]

test('the table below holds every admin command whose help takes a secret file', async () => {
  const taking: string[] = []
  const visit = async (path: string[]): Promise<void> => {
    const { stdout } = await run([...path, '--help']), commands = [...stdout.matchAll(/^ {2}([a-z-]+),"/gm)].map(m => m[1]!)
    if (stdout.includes('--secret-file')) taking.push(path.join(' '))
    for (const command of commands) await visit([...path, command])
  }
  for (const group of ['users', 'roles', 'tools', 'instances', 'certs', 'sso', 'tokens', 'ssh', 'audit']) await visit([group])
  expect(taking.sort()).toEqual(secretCommands.map(([command]) => command).sort())
})

test.each(secretCommands)('a dry run of %s reads no secret source and marks the secret from the flags', async (command, args, { secret, prompt, none }) => {
  const saved = join(directory, 'saved.txt'), missing = join(directory, 'never-written'); writeFileSync(saved, 'CANARY-saved-secret\n', { mode: 0o600 })
  await save(['instances', 'create', 'falcon-axi', 'saved', '--field', 'clientId=cid-1', '--field', 'region=us-1', '--secret-file', `clientSecret=${saved}`])
  await run(['sso', 'providers', 'create', '--name', 'Acme', '--kind', 'oidc', '--issuer', 'https://idp.example.test'])
  const stdin = vi.spyOn(process, 'stdin', 'get').mockImplementation(() => new PassThrough().end(JSON.stringify({ [secret]: 'CANARY-stdin' })) as never)
  const sources: [string[], string][] = [
    [['--secret-file', `${secret}=${missing}`], '[provided]'], [['--secret-fd', `${secret}=97`], '[provided]'], [['--secret-stdin', secret], '[provided]'],
    [['--secrets-json-file', missing], '[if in JSON]'], [['--secrets-json-stdin'], '[if in JSON]'], [['--prompt-secrets'], prompt], [[], none],
  ]
  const marked: [string, string][] = []
  requests = []
  for (const [flags] of sources) {
    const dry = await run([...command.split(' '), ...args, ...flags, '--dry-run', '--json'])
    expect(dry.code, `${flags.join(' ')}: ${dry.printed}`).toBeUndefined()
    const { changes } = JSON.parse(dry.stdout) as { changes: { field: string, after: string }[] }
    marked.push([flags[0] ?? 'none', changes.find(c => c.field === secret)?.after ?? 'none'])
  }
  expect(marked).toEqual(sources.map(([flags, marker]) => [flags[0] ?? 'none', marker]))
  expect(stdin).not.toHaveBeenCalled()
  expect(JSON.stringify(requests)).not.toContain('CANARY')
})

const login = 'https://CANARY-user:CANARY-password@api.example.test'

test.each([
  ['instances create', ['gitea-axi', 'lab'], `{"origin":${JSON.stringify(login)},"origin":"https://git.example.test"}`, '{"origin":"https://git.example.test"}'],
  ['tools settings', ['falcon-axi'], '{"allowWrites":"CANARY-first","allowWrites":true}', '{"allowWrites":true}'],
])('a dry run of %s prints the checked value of a key given twice and not the other', async (command, args, config, shown) => {
  for (const flags of [['--config-json', config], [`--config-json=${config}`]]) {
    const dry = await run([...command.split(' '), ...args, ...flags, '--dry-run', '--json'])
    expect(dry.code, dry.printed).toBeUndefined()
    expect((JSON.parse(dry.stdout) as { next: string }).next).toContain(shown)
    expect(dry.printed + JSON.stringify(requests)).not.toContain('CANARY')
  }
})

test.each(['gitea-axi origin', 'gitea-axi tokenOrigin', 'beyondtrust-axi host', 'ldap-axi url', 'ado-axi org', 'kubernetes-axi tlsServerName'])('an address that is not text, %s, is refused before any request and never repeated', async target => {
  const [tool, field] = target.split(' ') as [string, string], file = join(directory, 'config.json')
  for (const value of [[login], { [login]: true }]) for (const input of [['--config-json', JSON.stringify({ [field]: value })], ['--config-json-file', file]]) for (const mode of [['--dry-run'], ['--access-fingerprint', fingerprint], []]) {
    writeFileSync(file, JSON.stringify({ [field]: value }))
    for (const command of ['create', 'credential']) {
      const refused = await run(['instances', command, tool, 'lab', ...input, ...mode])
      expect(refused).toMatchObject({ code: 'INVALID_INPUT', printed: expect.stringContaining(field) })
      expect(refused.printed).not.toContain('CANARY')
    }
  }
  expect(requests).toEqual([])
})

test('a config file that changes after its check is neither shown nor sent', async () => {
  const file = join(directory, 'config.json'), token = join(directory, 'token.txt'); writeFileSync(token, 'CANARY-token\n', { mode: 0o600 })
  onRequest = () => { writeFileSync(file, JSON.stringify({ origin: login })); return undefined }
  const checked = (args: string[]) => { writeFileSync(file, '{"origin":"https://git.example.test","tokenOrigin":"https://git.example.test"}'); return run(['instances', 'create', 'gitea-axi', 'lab', '--config-json-file', file, '--secret-file', `token=${token}`, ...args]) }
  const dry = await checked(['--dry-run', '--json'])
  expect(dry.code, dry.printed).toBeUndefined()
  const plan = JSON.parse(dry.stdout) as { changes: object[], accessFingerprint: string }
  expect(plan.changes).toContainEqual({ field: 'origin', before: null, after: 'https://git.example.test' })
  const saved = await checked(['--access-fingerprint', plan.accessFingerprint])
  expect(saved.code, saved.printed).toBeUndefined()
  expect(dry.printed + saved.printed + JSON.stringify(requests)).not.toMatch(/CANARY-(user|password)/)
})

test('an SSH host address that holds a login is refused before any request and never repeated', async () => {
  const host = (address: string, allowed: string) => ['ssh', 'hosts', 'save', 'bastion', '--address', address, '--allowed-address', '10.0.0.9', '--allowed-address', allowed]
  for (const [flag, args] of [['--address', host('CANARY-user:CANARY-password@bastion.example.test', '10.0.0.10')], ['--allowed-address', host('10.0.0.10', 'CANARY-user:CANARY-password@10.0.0.10')]] as const) for (const mode of [['--dry-run'], ['--access-fingerprint', fingerprint], []]) {
    const refused = await run([...args, ...mode])
    expect(refused).toMatchObject({ code: 'INVALID_INPUT', printed: expect.stringContaining(`${flag} was refused`) })
    expect(refused.printed).not.toContain('CANARY')
  }
  expect(requests).toEqual([])
})

// A save without the fingerprint of its dry run is refused, so a printed command that changes access is a dry run or carries one.
test('every printed command that changes access is a dry run or carries a fingerprint', async () => {
  const printed = (await Promise.all([
    ['users', 'create'], ['instances', 'awx-origin', 'ctrl'], ['tools', 'settings', 'falcon-axi', '--config-json', '{"unknown":true}'],
    ['tools', 'disable', 'falcon-axi'], ['tools', 'disable', 'falcon-axi', '--access-fingerprint', fingerprint],
    ['tools', 'disable', 'falcon-axi', '--dry-run'], ['tools', 'disable', 'falcon-axi', '--dry-run', '--access-fingerprint', fingerprint],
    ...accessChangingCommands.flatMap(command => [[], ['a'], ['falcon-axi', 'a']].map(names => [...command.split(' '), ...names])),
  ].map(run))).map(r => r.printed)
  printed.push((await save(['instances', 'awx-origin', 'ctrl', '--origin', 'https://awx.example.test'])).printed)
  const dry = JSON.parse((await run(['instances', 'gh-connect', 'lab', '--dry-run', '--json'])).stdout) as { accessFingerprint: string }
  onRequest = path => path.endsWith('/gh-axi/device') ? { connectionId: '00000000-0000-4000-8000-000000000099', userCode: 'ABCD-1234', verificationUri: 'https://github.example.test/login/device', expiresAt: 1, interval: 1 } : undefined
  const expired = await run(['instances', 'gh-connect', 'lab', '--access-fingerprint', dry.accessFingerprint])
  expect(expired.code, expired.printed).toBe('DEVICE_CODE_EXPIRED')
  printed.push(expired.printed)

  const lines = printed.flatMap(text => text.split('artium-axi admin ').slice(1)).filter(line => accessChangingCommands.some(c => line === c || line.startsWith(`${c} `)))
  for (const command of ['users create', 'instances awx-origin', 'instances credential awx-axi ctrl', 'instances credential falcon-axi', 'instances gh-connect']) expect(lines.some(line => line.startsWith(command)), command).toBe(true)
  expect(lines.filter(line => !/--dry-run|--access-fingerprint/.test(line))).toEqual([])
})
