import { execFileSync, type ChildProcess, type ForkOptions, type SpawnOptions } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import inventory from '../../tools/inventories/ssh-axi.json' with { type: 'json' }
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { sshExecution } from '../../src/cli/ssh.js'
import { rewriteSuggestions } from '../../src/cli/rewrite.js'
import { createSshAdapter } from '../../src/server/adapters/ssh.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation, delegatedDiscovery } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { sshPeer, type SshPeer } from '../fake-service/ssh-peer.mjs'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// Runs the pinned ssh-axi through Artium's SSH routes against a loopback SSH server and compares it with ssh-axi 0.2.0 on the earlier Artium.
// SSH keeps its own hosts, credentials and sessions behind /v1/ssh, which test/pin-parity/harness.ts does not reach, so this test stands alone.
// To record, copy this file and test/fake-service/ssh-peer.* into a checkout of the earlier pin and run it with ARTIUM_PARITY_RECORD_SSH=1.

type Handed = { module: string, args: string[], environment: Record<string, string>, profile: unknown, messages: unknown[] }
type Observation = { answer: unknown, commands: string[], logins: string[], handed: Handed[] }
const { handed } = vi.hoisted(() => ({ handed: [] as unknown[] }))

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>(), { readFileSync: read } = await import('node:fs'), { join: path, basename } = await import('node:path')
  const preload = ['--import', new URL('../fixtures/namespace-root-owner.mjs', import.meta.url).href]
  const watch = (child: ChildProcess, script: string, args: readonly string[], env: NodeJS.ProcessEnv = {}) => {
    const messages: unknown[] = [], send = child.send.bind(child) as (...a: unknown[]) => boolean
    let profile: unknown = null
    try { profile = JSON.parse(read(path(env.XDG_CONFIG_HOME!, 'ssh-axi/config.json'), 'utf8')) } catch { /* no profile was handed over */ }
    child.send = ((message: unknown, ...rest: unknown[]) => { messages.push(message); return send(message, ...rest) }) as ChildProcess['send']
    handed.push({ module: basename(script), args, profile, messages, environment: Object.fromEntries(Object.entries(env).filter(([name]) => /^(SSH_AXI_|ARTIUM_SECRET_|NODE_OPTIONS$)/.test(name)).sort(([a], [b]) => a.localeCompare(b)) as [string, string][]) })
    return child
  }
  return { ...original,
    spawn: (command: string, args: string[], options: SpawnOptions) => args[0]?.includes('/ssh-axi/dist/')
      ? watch(original.spawn(command, [...preload, ...args], options), args[0], args.slice(1), options.env) : original.spawn(command, args, options),
    fork: (script: string, args: string[], options: ForkOptions) => script.includes('/ssh-axi/dist/')
      ? watch(original.fork(script, args, { ...options, execArgv: [...options.execArgv ?? [], ...preload] }), script, args, options.env) : original.fork(script, args, options) }
})

const recorded = join(process.cwd(), 'test/pin-parity/ssh-axi.recorded.json'), tool = join(process.cwd(), 'tools/node_modules/@knowttl/ssh-axi')
const executable = join(tool, 'dist/hosted.js')
const password = 'CANARY-parity-password', passphrase = 'CANARY-parity-passphrase', user = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 6).toString('base64') })
const shifted = Buffer.from(`user:${password}`).toString('base64')
let directory: string, db: ReturnType<typeof openStore>, hosts: SshHosts, peer: SshPeer, headers: { authorization: string }
const environment: NodeJS.ProcessEnv = {}
let app: ReturnType<typeof createApp>

const wrongKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ4bVbLhCqXj5cVvZ8Uu0qk5sJ1o0bZ7hV1cQ2m3n4p5'
beforeAll(async () => {
  if (!existsSync('src/server/admin/client/hydrate.js')) execFileSync(process.execPath, ['scripts/build-admin-client.mjs'], { stdio: 'inherit' })
  directory = mkdtempSync(join(tmpdir(), 'artium-ssh-parity-'))
  peer = await sshPeer(tool, { password, passphrase })
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'ssh-axi'")
  hosts = new SshHosts(db, provider)
  // A host's ordinary and sudo accounts must use different stored credentials.
  for (const id of ['password', 'sudo-password']) hosts.replaceCredential(id, { password }, 0, user)
  for (const id of ['key', 'sudo-key']) hosts.replaceCredential(id, { privateKey: peer.privateKey, passphrase }, 0, user)
  for (const id of ['wrong', 'sudo-wrong']) hosts.replaceCredential(id, { password: 'CANARY-parity-wrong' }, 0, user)
  const host = (id: string, options: { address?: string, key?: string, allowed?: string, locked?: boolean, ordinary?: string, sudo?: string }) => {
    db.prepare('INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES (?, ?, ?, ?, ?, 1, ?)')
      .run(id, options.address ?? '127.0.0.1', peer.port, JSON.stringify([options.key ?? peer.hostKey]), JSON.stringify([options.allowed ?? '127.0.0.1']), Number(options.locked ?? false))
    for (const [sudo, credential] of [[0, options.ordinary], [1, options.sudo]] as const) if (credential) db.prepare('INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES (?, ?, ?, ?)').run(id, sudo ? 'admin' : 'ordinary', credential, sudo)
    db.prepare("INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES ('synthetic-role', ?, 1)").run(id)
  }
  host('password-host', { ordinary: 'password', sudo: 'sudo-password' })
  host('key-host', { ordinary: 'key', sudo: 'sudo-key' })
  host('locked-host', { ordinary: 'password', sudo: 'sudo-password', locked: true })
  host('locked-sudo-only', { sudo: 'sudo-password', locked: true })
  host('changed-host-key', { ordinary: 'password', sudo: 'sudo-password', key: wrongKey })
  host('outside-address', { ordinary: 'password', sudo: 'sudo-password', allowed: '127.0.0.2' })
  host('odd-address', { address: '0x7f000001', ordinary: 'password' })
  host('wrong-password', { ordinary: 'wrong', sudo: 'sudo-wrong' })
  const store = createCredentialStore(db, provider), log = join(directory, 'writes.log')
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')), credentialStore: store, sshHosts: hosts,
    sshExecution: { provider, writeLog: log, executable }, resolver: new SharedIdentityResolver(store, db), adapters: [createSshAdapter(hosts, log, executable)], environment })
  headers = { authorization: `Bearer ${issueTestAccessToken(db, user)}` }
})
afterAll(async () => { await app.close(); db.close(); await peer.close(); rmSync(directory, { recursive: true, force: true }) })

/** Masks what changes between runs: the generated keys, the port, sudo markers, IDs, times and durations. */
const mask = (text: string) => text.replaceAll(peer.privateKey, '<key>').replaceAll(peer.hostKey, '<host-key>').replaceAll(directory, '<dir>')
  .replace(new RegExp(`\\b${peer.port}\\b`, 'g'), '<port>').replace(/(sudo -S -k -p )\S+( -- \/bin\/sh -c 'printf %s )[^;]+/g, '$1<prompt>$2<success>')
  .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '<uuid>').replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, '<time>')
const stable = <T>(value: T): T => JSON.parse(JSON.stringify(value), (key, v: unknown) => key === 'durationMs' ? 0 : v === peer.port ? '<port>' : typeof v === 'string' ? mask(v) : v) as T
const post = async (route: string, payload: object, as = headers) => { const r = await app.inject({ method: 'POST', url: route, headers: as, payload }); return { status: r.statusCode, body: r.json() as Record<string, any> } }
const execute = async (input: object, as?: typeof headers) => {
  const full = { confirm: true, timeout: 20, ...input }, prepared = await post('/v1/ssh/prepare', full, as)
  if (prepared.status !== 200) return { prepare: { status: prepared.status, code: prepared.body.error.code, message: prepared.body.error.message } }
  let result = await post('/v1/ssh/submit', { requestKey: prepared.body.requestKey, input: full }, as)
  while (result.body.outcome === 'running') { await new Promise(r => setTimeout(r, 25)); result = await post('/v1/ssh/show', { id: result.body.id }, as) }
  if (typeof result.body.stdout?.text === 'string' && result.body.stdout.text.length > 1000) result.body.stdout.text = `${result.body.stdout.text.length} characters`
  return result
}
const run = async (...args: string[]) => {
  const { status, body } = await post('/v1/tools/ssh-axi/run', { args })
  return status === 200 ? { exitCode: body.exitCode, stdout: rewriteSuggestions(body.stdout, 'ssh-axi'), stderr: body.stderr } : { status, code: body.error.code, message: body.error.message }
}
const connection = async (host: string, sudo: boolean, commands: string[] = [], as?: typeof headers) => {
  const opened = await post('/v1/ssh/connection/open', { host, sudo }, as), answers: unknown[] = [opened]
  if (opened.status !== 200) return answers
  answers.push(await post('/v1/ssh/connection/set', { id: opened.body.id, idle: 5 }, as))
  for (const command of commands) answers.push(await execute({ host, sudo, command, connection: opened.body.id }, as))
  answers.push(await post('/v1/ssh/connection/close', { id: opened.body.id, confirm: true }))
  return answers
}
// The client's own argument check, which imports the tool's parser. The stub shows what the client would send.
const client = async (...args: string[]) => {
  const sent: unknown[] = [], text: string[] = []
  const stub = { executionReceiptDirectory: directory, serverUrl: 'https://artium.example', authenticated: async (route: string, _method: string, body: unknown) => { sent.push([route, body]); throw new Error('stopped before sending') } }
  try { await sshExecution(args, () => stub as never, line => { text.push(line) }); return { sent, text } } catch (error) { return { sent, text, code: (error as { code?: string }).code ?? (error as Error).message, message: (error as Error).message } }
}
// The pick a token needs before it may run commands.
const execPick = ['exec', 'execution cancel']
const delegated = (readOnly: boolean, apiWrites?: string[]) => {
  const tools = apiWrites ? [{ tool: 'ssh-axi' as const }, { tool: 'ssh-axi' as const, commands: apiWrites, apiWrites: true as const }] : [{ tool: 'ssh-axi' as const }]
  const created = createDelegation(db, user, { label: 'Synthetic', scope: { tools }, readOnly, reusable: true, expiresAt: Date.now() + 600_000 }, [createSshAdapter(hosts, join(directory, 'writes.log'), executable)])
  return { authorization: `Bearer ${exchangeDelegation(db, created.token).accessToken}` }
}
/** Gives the role less on password-host for one case: the host without sudo, or not at all. */
const withRole = async (level: 'without sudo' | 'no access', call: () => Promise<unknown>) => {
  db.prepare(level === 'no access' ? "DELETE FROM role_ssh_hosts WHERE host_id = 'password-host'" : "UPDATE role_ssh_hosts SET sudo = 0 WHERE host_id = 'password-host'").run()
  try { return await call() } finally { db.prepare("INSERT OR REPLACE INTO role_ssh_hosts (role_id, host_id, sudo) VALUES ('synthetic-role', 'password-host', 1)").run() }
}

const managed = ['exec', 'connection open', 'connection list', 'connection show', 'connection set', 'connection close', 'execution list', 'execution show', 'execution cancel']
const cases: Record<string, () => Promise<unknown>> = {
  'home': () => run(), 'host list': () => run('host', 'list', '--json'), 'host show': () => run('host', 'show', 'password-host'), 'version': async () => ({ exitCode: (await run('--version') as { exitCode: number }).exitCode }),
  ...Object.fromEntries(['host list', 'host show', 'doctor', ...managed].flatMap(c => [[`help: ${c}`, () => run(...c.split(' '), '--help')], [`client help: ${c}`, () => client(...c.split(' '), '--help')]])),
  'help: exec --json': () => run('exec', '--help', '--json'),
  ...Object.fromEntries(['auth status', 'profile list', 'config path'].map(c => [`not offered: ${c}`, () => run(...c.split(' '))])),
  ...Object.fromEntries(['600s', '601s', '3600', '86400s', '86401', '0'].flatMap(t => [
    [`client: --timeout ${t}`, () => client('exec', 'password-host', '--command', 'id', '--confirm', '--timeout', t)],
    [`server parser: --timeout ${t}`, async () => createSshAdapter(hosts, join(directory, 'writes.log'), executable).classify(['exec', 'password-host', '--command', 'id', '--confirm', '--timeout', t])]])),
  ...Object.fromEntries([600, 601, 3600].map(timeout => [`exec: timeout ${timeout}`, () => execute({ host: 'password-host', command: 'id', timeout })])),
  ...Object.fromEntries(['changed-host-key', 'outside-address', 'odd-address', 'wrong-password'].flatMap(host => [
    [`exec: ${host}`, () => execute({ host, command: 'id' })], [`connection: ${host}`, () => connection(host, false, ['id'])]])),
  ...Object.fromEntries(['changed-host-key', 'wrong-password'].map(host => [`sudo: ${host}`, () => execute({ host, command: 'id', sudo: true })])),
  ...Object.fromEntries(['id', 'exit 3', "echo 'open", 'print password', 'print encoded', 'print shifted', 'print password on stderr', 'print token', 'print colours', 'print large', 'print large with password', 'end with a signal', 'end with a shifted signal'].map(command => [`exec: ${command}`, () => execute({ host: 'password-host', command })])),
  'exec: print key': () => execute({ host: 'key-host', command: 'print key' }),
  'exec: command with the password': () => execute({ host: 'password-host', command: `echo ${password}` }),
  'exec: command with the encoded password': () => execute({ host: 'password-host', command: `echo ${Buffer.from(password).toString('base64')}` }),
  'exec: command with the password inside longer base64': () => execute({ host: 'password-host', command: `echo ${shifted}` }),
  'exec: longest command': () => execute({ host: 'password-host', command: ':'.repeat(16384) }), 'exec: command one byte too long': () => execute({ host: 'password-host', command: ':'.repeat(16385) }),
  ...Object.fromEntries([['id'], ["printf '%s' \"$1\"\nid"], ['print shifted'], ['sudo refuses'], ['exit 3']].map(([command]) => [`password sudo: ${command}`, () => execute({ host: 'password-host', command, sudo: true })])),
  ...Object.fromEntries(["echo 'id'", 'needs a password'].map(command => [`key sudo: ${command}`, () => execute({ host: 'key-host', command, sudo: true })])),
  'connection: ordinary': () => connection('password-host', false, ['id', 'print password', 'print shifted', 'print large', 'print large with password', `echo ${shifted}`]),
  ...Object.fromEntries(['print an Artium token', 'print shifted and an Artium token'].flatMap(command => [[`exec: ${command}`, () => execute({ host: 'password-host', command })], [`connection: ${command}`, () => connection('password-host', false, [command, 'id'])]])),
  'connection: password sudo': () => connection('password-host', true, ['id', "echo 'two'"]), 'connection: key sudo': () => connection('key-host', true, ['id']),
  // A locked host refuses commands and still opens connections, with sudo too, as effectiveAccess in src/server/policy/policy.ts says.
  'locked host: ordinary connection': () => connection('locked-host', false, ['id']), 'locked host: sudo connection': () => connection('locked-host', true, ['id']), 'locked host: exec': () => execute({ host: 'locked-host', command: 'id' }),
  'locked host without an ordinary account: sudo connection': () => connection('locked-sudo-only', true, ['id']), 'locked host without an ordinary account: ordinary connection': () => connection('locked-sudo-only', false),
  ...Object.fromEntries((['without sudo', 'no access'] as const).map(level => [`role: ${level} on the host`, () => withRole(level, async () => [await run('host', 'list', '--json'), await execute({ host: 'password-host', command: 'id' }),
    await execute({ host: 'password-host', command: 'id', sudo: true }), await connection('password-host', false, ['id']), await connection('password-host', true, ['id'])])])),
  'SSH_AXI_READ_ONLY': async () => { environment.SSH_AXI_READ_ONLY = 'true'; try { return [await execute({ host: 'password-host', command: 'id' }), await connection('password-host', true, ['id'])] } finally { delete environment.SSH_AXI_READ_ONLY } },
  'read-only token': async () => { const as = delegated(true); return [await execute({ host: 'password-host', command: 'id' }, as), await connection('password-host', false, [], as), await connection('password-host', true, [], as)] },
  'token without API writes': async () => { const as = delegated(false); return [await execute({ host: 'password-host', command: 'id' }, as), await connection('password-host', true, ['id'], as)] },
  'token with the exec pick': async () => { const as = delegated(false, execPick); return [await execute({ host: 'password-host', command: 'id' }, as), await connection('password-host', true, ['id'], as)] },
  'commands, effects and credential settings Artium offers': async () => { const { commands, managedCommands, credentialSchema } = inventory; return { commands, managedCommands, credentialSchema } },
  'commands offered to tokens': async () => {
    const adapter = createSshAdapter(hosts, join(directory, 'writes.log'), executable)
    const scopes = { all: [{ tool: 'ssh-axi' }], exec: [{ tool: 'ssh-axi' }, { tool: 'ssh-axi', commands: execPick, apiWrites: true }] }
    const offered = () => Object.fromEntries(Object.entries(scopes).flatMap(([name, tools]) => [false, true].map(readOnly => [`${name}${readOnly ? ', read-only' : ''}`,
      delegatedDiscovery(db, user, { scopeJson: JSON.stringify({ tools }), readOnly }, [adapter]).map(d => ({ commands: d.commands, readOnly: d.readOnly }))])))
    const restrict = (value: number) => db.prepare("UPDATE tools SET restrict_commands = ? WHERE name = 'ssh-axi'").run(value)
    try { return [0, 1].map(value => { restrict(value); return offered() }) } finally { restrict(0) }
  },
}

async function observe(): Promise<Record<string, Observation>> {
  const observed: Record<string, Observation> = {}
  for (const [name, call] of Object.entries(cases)) {
    handed.length = 0; peer.received.commands.length = 0; peer.received.logins.length = 0
    const answer = await call()
    observed[name] = stable({ answer, commands: peer.received.commands, logins: peer.received.logins, handed: handed as Handed[] })
  }
  return observed
}

const withheld = (text: string) => ({ text: '', retainedBytes: 0, truncated: false, encodingLoss: false, withheld: true, unit: 'bytes', receivedBytes: text.length })
type Body = Record<string, unknown> & { stdout: unknown, stderr: unknown }
// Output that holds the password inside longer base64 text was shown. It is now withheld as the password itself always was, so the execution reports failed.
const nowWithheld = (body: Body) => Object.assign(body, { outcome: 'failed', diagnostic: 'Protected output withheld.', stdout: withheld(shifted), stderr: withheld('') })
// With an Artium token in the same output, Artium's own scan dropped the whole answer and the run ended as unknown. The tool now withholds it first.
const nowKnown = (body: Body) => Object.assign(nowWithheld(body), { address: '127.0.0.1', remoteExit: 0, termination: 'remote-exit', durationMs: 0, stdout: withheld(`${shifted} artd_${'a'.repeat(43)}`) })
const expectedDifferences: Record<string, (earlier: Observation, cases: Record<string, Observation>) => void> = {
  'exec: print shifted': o => { nowWithheld((o.answer as { body: Body }).body) },
  // A remote signal name that holds the password this way was shown too. The run had already failed, and it now ends without the name and the output.
  'exec: end with a shifted signal': o => { const { body } = o.answer as { body: Body }; Object.assign(nowWithheld(body), { remoteSignal: null, termination: 'unknown', stdout: withheld('ran') }) },
  'password sudo: print shifted': o => { nowWithheld((o.answer as { body: Body }).body) },
  'exec: print shifted and an Artium token': o => { nowKnown((o.answer as { body: Body }).body) },
  // Artium's scan also closed the connection, so its next command was refused with CONNECTION_CLOSED. The connection now stays open and the command runs, as after
  // output with the plain password. No secret shows either way, and the same person could open a new connection. With only an Artium token it still closes, see above.
  'connection: print shifted and an Artium token': (o, cases) => {
    const answer = o.answer as { body: Body }[], ordinary = cases['connection: ordinary']!
    nowKnown(answer[2]!.body); answer[3] = structuredClone((ordinary.answer as { body: Body }[])[2]!)
    o.commands.push('id'); o.handed[0]!.messages.splice(-1, 0, structuredClone(ordinary.handed[0]!.messages[1]))
  },
  'connection: ordinary': o => { nowWithheld((o.answer as { body: Body }[])[4]!.body) },
}

test('ssh-axi keeps every allow, refusal, remote command, output, handover and help text of the earlier pin', async () => {
  const observed = await observe()
  // A run that never reached the tool or the server would match any other such run.
  expect(Object.entries(observed).filter(([, o]) => JSON.stringify(o.answer).includes('INTERNAL_ERROR')).map(([name]) => name)).toEqual([])
  expect(observed['exec: id']!.commands).toEqual(['id'])
  if (process.env.ARTIUM_PARITY_RECORD_SSH) {
    writeFileSync(recorded, JSON.stringify({ tool: 'ssh-axi', version: (JSON.parse(readFileSync(join(tool, 'package.json'), 'utf8')) as { version: string }).version, cases: observed }, null, 1) + '\n')
    return
  }
  const earlier = JSON.parse(readFileSync(recorded, 'utf8')) as { version: string, cases: Record<string, Observation> }
  expect(earlier.version).toBe('0.2.0')
  expect(Object.keys(observed)).toEqual(Object.keys(earlier.cases))
  for (const [name, change] of Object.entries(expectedDifferences)) change(earlier.cases[name]!, earlier.cases)
  for (const [name, observation] of Object.entries(observed)) expect.soft(observation, name).toEqual(earlier.cases[name])
  expect(JSON.stringify(Object.values(observed).map(o => o.answer))).not.toContain(password)
}, 240_000)
