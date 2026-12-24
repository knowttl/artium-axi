import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { createBeyondtrustAdapter } from '../../src/server/adapters/beyondtrust.js'
import { createGiteaAdapter } from '../../src/server/adapters/gitea.js'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { createTechnitiumAdapter } from '../../src/server/adapters/technitium.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { authorizeDelegatedCall, exactPick } from '../../src/server/auth/delegations.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { toolProcessSettings } from '../../src/server/policy/call-settings.js'
import { requestToolSettings } from '../../src/server/policy/tool-limits.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import { SecretScanner } from '../../src/server/runner/scan.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type InstanceLevel, type InstanceTool } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// "Show secrets" and "Restrict commands" in all four combinations, through the real call path with stored settings that refuse every write.
// A command that returns a secret opens only with both switches set for it, one that only sets a secret opens with Restrict commands off,
// and a command on the account Artium signs in with stays as today whatever both say.

const user = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 5).toString('base64') })
const confirmation = `00000000-0000-4000-8000-000000000000.${'a'.repeat(64)}`
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, source: EmbeddedSecretSource, runner: Runner, audit: Audit, resolver: SharedIdentityResolver
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-show-secrets-'))
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider); source = new EmbeddedSecretSource(store)
  await seedToolUser(db)
  db.exec(`INSERT INTO roles (id, name) VALUES ('call-role', 'Call role'); UPDATE access_settings SET access_model = 'final';
    INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES ('family-call', '${user}', 0, 9999999999999)`)
  setPersonRole(db, user, { roleId: 'call-role', ruleId: null })
  audit = new Audit(db, Date.now, () => {}); resolver = new SharedIdentityResolver(store, db); runner = await Runner.create(join(directory, 'calls'))
})
afterEach(async () => { vi.restoreAllMocks(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const instanceId = (tool: InstanceTool) => store.findCredential(tool)!.id
const level = (tool: InstanceTool, l: InstanceLevel) => replaceRoleAccess(db, 'call-role', { tools: { [tool]: { laterLevel: 'none', rawApi: false, instances: { [instanceId(tool)]: l } } }, sshHosts: {} }, null, 1000)
function configure(tool: InstanceTool, credential: Record<string, unknown>) {
  store.replaceCredential(tool, credential, store.findCredential(tool)?.revision ?? 0, user, Date.now())
  db.prepare("UPDATE credentials SET read_only = 0 WHERE tool = ?").run(tool)
  db.prepare("UPDATE tools SET enabled = 1, native_settings = '{}' WHERE name = ?").run(tool)
  level(tool, 'write')
}
/** Sets both switches. `show` undefined leaves "Show secrets" out of the stored settings, as every tool has it today. */
function switches(tool: string, restrict: boolean, show: boolean | undefined) {
  db.prepare('UPDATE tools SET restrict_commands = ?, native_settings = ? WHERE name = ?').run(Number(restrict), JSON.stringify(show === undefined ? {} : { showSecrets: show }), tool)
}
const combinations = [[true, undefined], [true, false], [true, true], [false, undefined], [false, false], [false, true]] as const
let requests = 0
/** The profiles in the files a prepared call hands the tool process, by file name. */
const profilesOf = (files: Parameters<Runner['run']>[8]) => (files ?? []).filter(f => f.name.endsWith('.json')).map(f => JSON.parse(String(f.content)) as { profiles?: Record<string, Record<string, unknown>> })
type CallInput = { files?: { name: string; contentBase64: string }[]; stdin?: string }
/** A call through `runTool`, with the native tool replaced by a runner that records the profiles handed to the tool process. */
async function realCall(adapter: Adapter<unknown>, args: string[], handed: Record<string, unknown>[] = [], input: CallInput = {}, errors: string[] = []) {
  const started = vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { handed.push(...profilesOf(a[8]).flatMap(c => Object.values(c.profiles ?? {}))); a[9]?.(); return nativeResult })
  try {
    const result = await runTool(db, audit, runner, issueTestAccessToken(db, user), { args, ...input }, adapter, resolver, { requestId: `show-secrets-${requests++}`, clientAddress: '192.0.2.1' })
    return started.mock.calls.length === 1 && result.exitCode === 0 ? 'allowed' : `not run: exit ${result.exitCode}`
  } catch (e) { errors.push(JSON.stringify({ message: (e as Error).message, ...e as object })); return `denied:${(e as { code?: string }).code}` } finally { started.mockRestore() }
}
const denial = async (call: () => Promise<unknown> | unknown) => { try { await call(); return 'allowed' } catch (e) { return `denied:${(e as { code?: string }).code}` } }

describe('Vectra', () => {
  const adapter = () => createVectraAdapter(source, join(directory, 'writes.log'))
  const returning = ['notification', 'destination', 'create', '--execute', '--confirm', confirmation], setOnly = ['setting', 'syslog', 'set', '--execute', '--confirm', confirmation]
  // Notification destinations exist only on a RUX deployment and the syslog export only on QUX, so each test sets the deployment its command needs.
  const rux = () => configure('vectra-axi', { kind: 'rux', apiVersion: '3.4', origin: 'https://vectra.example.test', auth: 'oauth', clientId: 'synthetic-id', clientSecret: 'CANARY-vectra-secret' })
  const qux = () => configure('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example.test', auth: 'token', token: 'CANARY-vectra-token' })

  test('a command that returns a secret opens only with Restrict commands off and Show secrets on, and never for a Read only role', async () => {
    rux()
    const answers: string[] = []
    for (const [restrict, show] of combinations) { switches('vectra-axi', restrict, show); answers.push(`${restrict ? 'restricted' : 'unrestricted'} ${show ?? 'absent'}: ${await realCall(adapter(), returning)}`) }
    expect(answers).toEqual(['restricted absent: denied:FLAG_BLOCKED', 'restricted false: denied:FLAG_BLOCKED', 'restricted true: denied:FLAG_BLOCKED',
      'unrestricted absent: denied:FLAG_BLOCKED', 'unrestricted false: denied:FLAG_BLOCKED', 'unrestricted true: allowed'])
    level('vectra-axi', 'read')
    expect(await realCall(adapter(), returning)).toBe('denied:READ_ONLY_ACCESS')
  })

  test('a command that only sets a secret opens for Read/write with Restrict commands off, whatever Show secrets says, and stays a write', async () => {
    qux()
    const answers: string[] = []
    for (const [restrict, show] of combinations) { switches('vectra-axi', restrict, show); answers.push(`${restrict ? 'restricted' : 'unrestricted'} ${show ?? 'absent'}: ${await realCall(adapter(), setOnly)}`) }
    expect(answers).toEqual(['restricted absent: denied:FLAG_BLOCKED', 'restricted false: denied:FLAG_BLOCKED', 'restricted true: denied:FLAG_BLOCKED',
      'unrestricted absent: allowed', 'unrestricted false: allowed', 'unrestricted true: allowed'])
    level('vectra-axi', 'read')
    expect(await realCall(adapter(), setOnly)).toBe('denied:READ_ONLY_ACCESS')
  })

  test('a delegated token gets a command that returns a secret only with an exact pick of it', async () => {
    rux()
    switches('vectra-axi', false, true)
    const delegated = (scope: unknown) => denial(() => authorizeDelegatedCall(db, user, { scopeJson: JSON.stringify(scope), readOnly: false }, adapter(), returning, undefined, undefined, instanceId('vectra-axi')))
    expect(await delegated({ tools: [{ tool: 'vectra-axi' }] })).toMatch(/^denied:/)
    expect(await delegated({ tools: [{ tool: 'vectra-axi', commands: ['notification destination edit'] }] })).toMatch(/^denied:/)
    expect(await delegated({ tools: [{ tool: 'vectra-axi', commands: ['notification destination create'] }] })).toBe('allowed')
    switches('vectra-axi', true, true)
    expect(await delegated({ tools: [{ tool: 'vectra-axi', commands: ['notification destination create'] }] })).toMatch(/^denied:/)
  })

  test('Show secrets opens no Raw API route: the mode, the role checkbox and the stored routes still decide', async () => {
    qux()
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'vectra-axi'").run(JSON.stringify({ get: [], write: ['POST api/v2.5/detections'] }))
    replaceRoleAccess(db, 'call-role', { tools: { 'vectra-axi': { laterLevel: 'none', rawApi: true, instances: { [instanceId('vectra-axi')]: 'write' } } }, sshHosts: {} }, null, 1000)
    const post = (path: string) => ['api', 'post', path, '--body', '{}']
    for (const [restrict, show] of combinations) {
      switches('vectra-axi', restrict, show)
      expect(await realCall(adapter(), post('notification/receivers')), `${restrict} ${show}`).toMatch(/^denied:/)
      expect(await realCall(adapter(), post('detections')), `${restrict} ${show}`).toBe('allowed')
    }
  })
})

describe('Technitium', () => {
  const adapter = () => createTechnitiumAdapter(source, join(directory, 'writes.log'))
  beforeEach(() => configure('technitium-axi', { origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' }))

  test('the commands on the account Artium signs in with answer as today whatever both switches say', async () => {
    const input = { files: [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({ parameters: {} })).toString('base64') }] }
    const own = [...[['user', 'create-token'], ['user', 'change-password'], ['user', '2fa', 'init'], ['admin', 'user', 'set']].map(c => [...c, '--input-file', 'input.json']), ['user', 'session', 'get']]
    const answersNow = async () => { const answers: string[] = []; for (const args of own) answers.push(await realCall(adapter(), args, [], input)); return answers }
    switches('technitium-axi', true, undefined)
    const today = await answersNow()
    expect(today.slice(0, 4)).toEqual(Array(4).fill('denied:FLAG_BLOCKED'))
    for (const [restrict, show] of combinations) {
      switches('technitium-axi', restrict, show)
      expect(await answersNow(), `${restrict} ${show}`).toEqual(today)
    }
    expect(await realCall(adapter(), ['admin', 'user', 'create', '--input-file', 'input.json'], [], input), 'a command that only sets a password opens').toBe('allowed')
  })
})

describe('BeyondTrust, whose pinned version knows showSecrets', () => {
  const adapter = () => createBeyondtrustAdapter(source, join(directory, 'writes.log'))
  beforeEach(() => configure('beyondtrust-axi', { host: 'example.pm.beyondtrustcloud.com', clientId: 'c', clientSecret: 'CANARY-beyondtrust-secret' }))

  test('the tool process is told to show secrets only with Restrict commands off and Show secrets on, and the setting is never handed as false', async () => {
    const told: string[] = []
    for (const [restrict, show] of combinations) {
      switches('beyondtrust-axi', restrict, show)
      const handed: Record<string, unknown>[] = []
      expect(await realCall(adapter(), ['about'], handed)).toBe('allowed')
      expect(handed.length, 'one profile').toBe(1)
      expect(JSON.stringify(handed), 'the stored client secret is handed by reference only').not.toContain('CANARY-beyondtrust-secret')
      told.push(`${restrict ? 'restricted' : 'unrestricted'} ${show ?? 'absent'}: ${handed.map(s => s.showSecrets ?? 'not told').join()}`)
    }
    expect(told).toEqual(['restricted absent: not told', 'restricted false: not told', 'restricted true: not told', 'unrestricted absent: not told', 'unrestricted false: not told', 'unrestricted true: true'])
  })

  test('with Show secrets on, the credential Artium stores is still a secret the output scanner refuses, in every form it checks', async () => {
    switches('beyondtrust-axi', false, true)
    const secrets: (readonly string[])[] = []
    const started = vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { secrets.push(a[5]); a[9]?.(); return nativeResult })
    await runTool(db, audit, runner, issueTestAccessToken(db, user), { args: ['about'] }, adapter(), resolver, { requestId: 'show-secrets-scanner', clientAddress: '192.0.2.1' })
    started.mockRestore()
    expect(secrets).toHaveLength(1)
    const secret = 'CANARY-beyondtrust-secret'
    for (const form of [secret, Buffer.from(secret).toString('base64'), encodeURIComponent(secret)]) expect(new SecretScanner(secrets[0]!).scan('stdout', Buffer.from(`{"clientSecret":"${form}"}`)), form).toBe(true)
    expect(new SecretScanner(secrets[0]!).scan('stdout', Buffer.from(`{"token":"artd_${'A'.repeat(43)}"}`)), 'a delegated token').toBe(true)
    expect(new SecretScanner(secrets[0]!).scan('stdout', Buffer.from('{"password":"a vendor secret the caller may see"}'))).toBe(false)
  })

  test('a delegated token is told to show secrets only for a call whose every command it picked', () => {
    switches('beyondtrust-axi', false, true)
    const told = (scope: unknown) => toolProcessSettings('beyondtrust-axi', requestToolSettings(db, adapter(), ['about'], undefined, exactPick(JSON.stringify(scope), 'beyondtrust-axi', instanceId('beyondtrust-axi')))).showSecrets
    expect(told({ tools: [{ tool: 'beyondtrust-axi' }] })).toBeUndefined()
    expect(told({ tools: [{ tool: 'beyondtrust-axi', commands: ['audit activity list'] }] })).toBeUndefined()
    expect(told({ tools: [{ tool: 'beyondtrust-axi', commands: ['about'] }] })).toBe(true)
  })
})

describe('the caller\'s secret input, on a command the switches open', () => {
  // Every table Artium writes, the audit log and the run history among them, and every file it keeps next to them.
  const everything = () => [
    ...(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map(t => JSON.stringify(db.prepare(`SELECT * FROM "${t.name}"`).all())),
    ...readdirSync(directory, { recursive: true, withFileTypes: true }).filter(f => f.isFile() && !f.name.startsWith('artium.db')).map(f => readFileSync(join(f.parentPath, f.name), 'utf8')),
  ].join('\n')
  const file = (name: string, content: string) => [{ name, contentBase64: Buffer.from(content).toString('base64') }]
  /** Runs the preview and the change of a command with the canary in one input, for a Read/write and a Read only holder, and looks for it everywhere. */
  async function noCanary(tool: InstanceTool, adapter: Adapter<unknown>, canary: string, preview: string[], change: string[], input: CallInput = {}) {
    switches(tool, false, true)
    const errors: string[] = [], answers = [await realCall(adapter, preview, [], input, errors), await realCall(adapter, change, [], input, errors)]
    level(tool, 'read'); answers.push(await realCall(adapter, change, [], input, errors))
    expect(answers[0], 'the preview ran').toBe('allowed')
    expect(answers[2], 'a Read only holder is refused').toMatch(/^denied:/)
    expect(errors.join('\n')).not.toContain(canary)
    expect(everything()).not.toContain(canary)
    expect(db.prepare("SELECT count(*) AS n FROM audit WHERE event = 'run-start'").get()).not.toEqual({ n: 0 })
  }

  test('an argument', async () => {
    configure('awx-axi', { origin: 'https://awx.example.test', token: 'CANARY-awx-token' })
    const canary = 'CANARY-caller-argument-secret'
    await noCanary('awx-axi', createAwxAdapter(source), canary, ['user', 'create', canary, '--password-file', 'pw.txt', '--dry-run'], ['user', 'create', canary, '--password-file', 'pw.txt', '--confirm'], { files: file('pw.txt', 'synthetic-password') })
  })

  test('an input file', async () => {
    configure('awx-axi', { origin: 'https://awx.example.test', token: 'CANARY-awx-token' })
    const canary = 'CANARY-caller-file-secret'
    await noCanary('awx-axi', createAwxAdapter(source), canary, ['user', 'create', 'synthetic', '--password-file', 'pw.txt', '--dry-run'], ['user', 'create', 'synthetic', '--password-file', 'pw.txt', '--confirm'], { files: file('pw.txt', canary) })
  })

  test('stdin', async () => {
    configure('gitea-axi', { origin: 'https://forge.example.test', tokenOrigin: 'https://forge.example.test', token: 'CANARY-gitea-token' })
    const canary = 'CANARY-caller-stdin-secret'
    await noCanary('gitea-axi', createGiteaAdapter(source, join(directory, 'writes.log')), canary, ['secret', 'set', 'DEPLOY', '--repo', 'synthetic/repo', '--input', '-', '--allow-write', 'updateRepoSecret', '--preview'], ['secret', 'set', 'DEPLOY', '--repo', 'synthetic/repo', '--input', '-', '--allow-write', 'updateRepoSecret', '--confirm', confirmation], { stdin: canary })
  })
})

