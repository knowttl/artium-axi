import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createServerAdapters } from '../../src/server/adapters/all.js'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import { createBeyondtrustAdapter } from '../../src/server/adapters/beyondtrust.js'
import { createGiteaAdapter } from '../../src/server/adapters/gitea.js'
import { createProxmoxAdapter } from '../../src/server/adapters/proxmox.js'
import { createVectraAdapter } from '../../src/server/adapters/vectra.js'
import { createTechnitiumAdapter } from '../../src/server/adapters/technitium.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { authorizeDelegatedCall, exactPick } from '../../src/server/auth/delegations.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { confidentialReads, credentialCommands, moreCredentialCommands, ownCredentialCommands } from '../../src/server/policy/credential-commands.js'
import { withCallSettings, withStoredSettings, type AppliedToolSettings } from '../../src/server/policy/call-settings.js'
import { ProtectedResults } from '../../src/server/protected-results.js'
import { requestToolSettings } from '../../src/server/policy/tool-limits.js'
import { toolSettings, withAppliedSettings } from '../../src/server/policy/tool-settings.js'
import { runTool } from '../../src/server/runner/run.js'
import { toolManifests } from '../../src/shared/tool-manifests.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import { SecretScanner } from '../../src/server/runner/scan.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type InstanceLevel, type InstanceTool } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { azureTestTenant, FakeTokenTransport } from '../fixtures/azure-token-transport.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// The adapters use the packages this repository installs, as the server uses the ones in its image.
vi.mock('../../src/server/config.js', async original => {
  const config = await original<typeof import('../../src/server/config.js')>()
  const installed = (paths: Record<string, string | undefined>) => Object.fromEntries(Object.entries(paths).map(([tool, path]) => [tool, path?.replace('/opt/tools/', join(process.cwd(), 'tools/'))]))
  return { ...config, toolPaths: installed(config.toolPaths), toolCredentialSchemaPaths: installed(config.toolCredentialSchemaPaths) }
})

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
  db.exec(`INSERT INTO roles (id, name) VALUES ('call-role', 'Call role');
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
/** The profiles a prepared call hands the tool process, in its files or, for Tenable, in the kept file its environment names. */
const profilesOf = (files: Parameters<Runner['run']>[8], environment: Readonly<Record<string, string>> = {}) => [...(files ?? []).filter(f => f.name.endsWith('.json')).map(f => String(f.content)), ...Object.entries(environment).filter(([k, v]) => k.endsWith('_CONFIG') && existsSync(v)).map(([, v]) => readFileSync(v, 'utf8'))]
  .map(text => JSON.parse(text) as { profiles?: Record<string, Record<string, unknown>> })
type CallInput = { files?: { name: string; contentBase64: string }[]; stdin?: string }
/** A call through `runTool`, with the native tool replaced by a runner that records the profiles handed to the tool process. */
async function realCall(adapter: Adapter<unknown>, args: string[], handed: Record<string, unknown>[] = [], input: CallInput = {}, errors: string[] = [], environments: Readonly<Record<string, string>>[] = [], protectedResults?: ProtectedResults) {
  const started = vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { environments.push(a[4]); handed.push(...profilesOf(a[8], a[4]).flatMap(c => Object.values(c.profiles ?? {}))); a[9]?.(); return { ...nativeResult, ...(protectedResults ? { stdout: '{}' } : {}) } })
  try {
    const result = await runTool(db, audit, runner, issueTestAccessToken(db, user), { args, ...input }, adapter, resolver, { requestId: `show-secrets-${requests++}`, clientAddress: '192.0.2.1', ...(protectedResults ? { protectedResults } : {}) })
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

// The lists are read from docs/safety.md, so a command the page calls limited or open must answer that way, and a command that joins or leaves a list is covered without a change here.
describe('the commands docs/safety.md lists', () => {
  const safety = readFileSync(join(process.cwd(), 'docs/safety.md'), 'utf8'), names = (text: string) => [...text.matchAll(/`([^`]+)`/g)].map(m => m[1]!)
  const limitedSection = safety.slice(safety.indexOf('These writes stay limited whatever both switches say'), safety.indexOf('"Limited" means'))
  const limited = (product: string) => names(limitedSection.split('\n').find(l => l.startsWith(`- ${product}: `)) ?? '')
  const openFor = (label: string) => names(safety.split('\n').find(l => l.startsWith(`These Technitium reads run for **${label}** `))!.split(': ')[1]!)
  const readOnly = openFor('Read only'), readWrite = openFor('Read/write'), reads = [...readOnly, ...readWrite]
  const inputFile = (body: unknown) => ({ files: [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify(body)).toString('base64') }] })
  const tools = {
    'technitium-axi': { product: 'Technitium', adapter: () => createTechnitiumAdapter(source, join(directory, 'writes.log')), credential: { origin: 'https://dns.example.test', auth: 'token', tokenKind: 'api', token: 'CANARY-technitium-token' }, args: (c: string) => [...c.split(' '), '--input-file', 'input.json'], input: inputFile({ parameters: {} }) },
    'proxmox-axi': { product: 'Proxmox', adapter: () => createProxmoxAdapter(source, join(directory, 'writes.log')), credential: { origin: 'https://pve.example.test:8006', auth: 'token', tokenId: 'reader@pve!artium', tokenSecret: '00000000-0000-4000-8000-00000000000a' }, args: (c: string) => [...c.split(' '), '--preview'], input: {} },
    'awx-axi': { product: 'AWX', adapter: () => createAwxAdapter(source), credential: { origin: 'https://awx.example.test', token: 'CANARY-awx-token' }, args: (c: string) => [...c.split(' '), 'synthetic', '--dry-run'], input: {} },
  } as const
  const tunnels = Object.keys(ownCredentialCommands['proxmox-axi']!).filter(c => /proxy|shell|mtunnel/.test(c))

  test('name every write on the account Artium signs in with, and every read in the credential command list', () => {
    for (const [tool, { product }] of Object.entries(tools)) {
      const own = Object.keys(ownCredentialCommands[tool as keyof typeof tools]!)
      expect([...limited(product), ...tool === 'proxmox-axi' ? tunnels : [], ...tool === 'technitium-axi' ? reads.filter(c => own.includes(c)) : []].sort(), tool).toEqual([...own].sort())
    }
    const listed = [...credentialCommands['technitium-axi']!, ...Object.keys(moreCredentialCommands['technitium-axi']!), ...Object.keys(confidentialReads['technitium-axi']!)]
    const { commands } = toolManifests['technitium-axi'] as { commands: readonly { command: string; effect?: string }[] }
    expect([...reads].sort()).toEqual(commands.filter(r => r.effect === 'read' && listed.includes(r.command)).map(r => r.command).sort())
    expect(Object.keys(ownCredentialCommands).sort()).toEqual([...Object.keys(tools), 'kubernetes-axi'].sort())
  })

  test.each(Object.entries(tools))('%s refuses every command it calls limited with empty stored limits, whatever both switches say', async (tool, t) => {
    configure(tool as InstanceTool, t.credential)
    const listed = limited(t.product), errors: string[] = []; expect(listed.length).toBeGreaterThan(0)
    for (const [restrict, show] of combinations) {
      switches(tool, restrict, show)
      for (const c of listed) expect(await realCall(t.adapter(), t.args(c), [], t.input, errors), `${c}, ${restrict} ${show}, ${errors.at(-1)}`).toBe('denied:FLAG_BLOCKED')
    }
  })

  test('Technitium runs the reads it calls open with empty stored limits, for the level it names, whatever both switches say', async () => {
    const t = tools['technitium-axi']; configure('technitium-axi', t.credential)
    const answer = async (c: string) => { const results = new ProtectedResults(); try { return await realCall(t.adapter(), c.split(' '), [], {}, [], [], results) } finally { results.clear() } }
    expect([readOnly.length, readWrite.length]).not.toContain(0)
    for (const [restrict, show] of combinations) {
      switches('technitium-axi', restrict, show)
      level('technitium-axi', 'read'); for (const c of reads) expect(await answer(c), `${c}, Read only, ${restrict} ${show}`).toBe(readOnly.includes(c) ? 'allowed' : 'denied:READ_ONLY_ACCESS')
      level('technitium-axi', 'write'); for (const c of reads) expect(await answer(c), `${c}, Read/write, ${restrict} ${show}`).toBe('allowed')
    }
  })
})

describe('BeyondTrust', () => {
  const adapter = () => createBeyondtrustAdapter(source, join(directory, 'writes.log'))
  beforeEach(() => configure('beyondtrust-axi', { host: 'example.pm.beyondtrustcloud.com', clientId: 'c', clientSecret: 'CANARY-beyondtrust-secret' }))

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
})

/** A saved credential and a read for every installed tool that has a `showSecrets` setting. */
const id = '00000000-0000-4000-8000-000000000001', token = 'CANARY-stored-secret'
const everyTool: Record<string, { credential: Record<string, unknown>, read: string[] }> = {
  'awx-axi': { credential: { origin: 'https://awx.example.test', token }, read: ['job', 'list'] },
  'az-axi': { credential: { auth: 'secret', tenantId: azureTestTenant, clientId: '22222222-2222-4222-8222-222222222222', clientSecret: token, subscriptions: [id] }, read: ['account', 'list'] },
  'beyondtrust-axi': { credential: { host: 'example.pm.beyondtrustcloud.com', clientId: 'c', clientSecret: token }, read: ['about'] },
  'falcon-axi': { credential: { clientId: 'c', clientSecret: token, region: 'us-2' }, read: ['detection', 'list'] },
  'gitea-axi': { credential: { origin: 'https://forge.example.test', tokenOrigin: 'https://forge.example.test', token }, read: ['repo', 'list'] },
  'ha-axi': { credential: { origin: 'https://home.example.test', token }, read: ['status'] },
  'hybrid-axi': { credential: { apiKey: token }, read: ['system', 'stats'] },
  'kubernetes-axi': { credential: { origin: 'https://cluster.example.test', auth: 'token', certificateAuthority: 'CANARY-CA-PEM', token }, read: ['auth', 'status'] },
  'ldap-axi': { credential: { url: 'ldaps://directory.example.test:636', auth: 'simple', bindDn: 'uid=reader', bindPassword: token }, read: ['user', 'list'] },
  'mg-axi': { credential: { mode: 'application', auth: 'client-secret', clientSecret: token, tenantId: id, clientId: id }, read: ['entra', 'user', 'list'] },
  'shodan-axi': { credential: { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: token }, read: ['notifier', 'list'] },
  'tenable-axi': { credential: { accessKey: 'CANARY-stored-access', secretKey: token }, read: ['asset', 'list'] },
  'unifi-axi': { credential: { origin: 'https://network.example.test', apiKey: token }, read: ['site', 'list'] },
  'vectra-axi': { credential: { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example.test', auth: 'token', token }, read: ['detection', 'list'] },
}

describe('every installed tool that has the setting', () => {
  const serverAdapters = async () => new Map((await createServerAdapters({ db, store, sshHosts: new SshHosts(db, provider), source, environment: {}, azureTokens: new AzureTokenCache(new FakeTokenTransport()),
    toolLog: (tool, file = 'writes.log') => join(directory, tool, file), vectraWriteLog: join(directory, 'vectra.log'), kubernetesRequests: join(directory, 'kubernetes') })).map(a => [a.name as string, a]))

  test('is covered here', async () => {
    expect([...await serverAdapters()].filter(([, a]) => a.knowsShowSecrets ?? a.credentialProfile?.knowsShowSecrets).map(([t]) => t).sort()).toEqual(Object.keys(everyTool).sort())
  })

  test.each(Object.keys(everyTool))('%s is told to show secrets only with Restrict commands off and Show secrets on, and otherwise the setting is left out of its profile and environment, never false', async name => {
    const tool = name as InstanceTool, { credential, read } = everyTool[name]!, adapter = (await serverAdapters()).get(name)!, told: string[] = []
    configure(tool, credential)
    for (const [restrict, show] of combinations) {
      switches(tool, restrict, show)
      const handed: Record<string, unknown>[] = [], environments: Readonly<Record<string, string>>[] = [], errors: string[] = []
      expect(await realCall(adapter, read, handed, {}, errors, environments), errors.join()).toBe('allowed')
      expect(handed.length, 'one profile').toBe(1)
      expect(JSON.stringify(handed), 'the stored credential is handed by reference only').not.toContain(token)
      expect(Object.keys(environments[0]!).filter(k => /SHOW_SECRETS/i.test(k))).toEqual([])
      told.push(`${restrict ? 'restricted' : 'unrestricted'} ${show ?? 'absent'}: ${Object.hasOwn(handed[0]!, 'showSecrets') ? handed[0]!.showSecrets : 'left out'}`)
    }
    // Kubernetes keeps every stored limit whatever its switches say, and LDAP would show the password attributes of the entry Artium binds as, so neither is ever told.
    expect(told).toEqual(['restricted absent: left out', 'restricted false: left out', 'restricted true: left out', 'unrestricted absent: left out', 'unrestricted false: left out', `unrestricted true: ${['kubernetes-axi', 'ldap-axi'].includes(name) ? 'left out' : 'true'}`])
  })

  test('is told nothing by a session, stream, transfer or check of Artium\'s own, which run outside a person\'s call', async () => {
    const adapter = (await serverAdapters()).get('gitea-axi')!, { credential, read } = everyTool['gitea-axi']!
    configure('gitea-axi', credential); switches('gitea-axi', false, true)
    const settings: AppliedToolSettings = toolSettings(db, 'gitea-axi', ['repo list']), reference = await resolver.resolve(user, 'gitea-axi')
    expect(settings.showSecrets).toBe(true)
    const prepared = [await withAppliedSettings(db, adapter).prepare(read, reference), await withStoredSettings(db, 'gitea-axi', () => adapter.prepare(read, reference)), await withCallSettings('gitea-axi', settings, () => adapter.prepare(read, reference))]
    expect(prepared.flatMap(p => profilesOf(p.files)).flatMap(c => Object.values(c.profiles ?? {})).map(p => Object.hasOwn(p, 'showSecrets'))).toEqual([false, false, false])
  })

  test('is told by a delegated token only for a call whose every command the token picked', async () => {
    const adapter = (await serverAdapters()).get('gitea-axi')!
    configure('gitea-axi', everyTool['gitea-axi']!.credential); switches('gitea-axi', false, true)
    const told = (scope: unknown) => requestToolSettings(db, adapter, ['repo', 'list'], undefined, exactPick(JSON.stringify(scope), 'gitea-axi', instanceId('gitea-axi'))).showSecrets
    expect(told({ tools: [{ tool: 'gitea-axi' }] })).toBeUndefined()
    expect(told({ tools: [{ tool: 'gitea-axi', commands: ['issue list'] }] })).toBeUndefined()
    expect(told({ tools: [{ tool: 'gitea-axi', commands: ['repo list'] }] })).toBe(true)
  })

  test('is not told for a raw Graph POST, which can issue a new password for the app Artium signs in with', async () => {
    const adapter = (await serverAdapters()).get('mg-axi')!
    configure('mg-axi', everyTool['mg-axi']!.credential); switches('mg-axi', false, true)
    expect(requestToolSettings(db, adapter, ['api', 'post', `applications/${id}/addPassword`, '--body', '{}'], undefined, undefined).showSecrets).toBeUndefined()
    expect(requestToolSettings(db, adapter, ['api', 'get', 'users'], undefined, undefined).showSecrets).toBe(true)
  })

  test('is not told for any raw Hybrid Analysis call, which can read an API key', async () => {
    const adapter = (await serverAdapters()).get('hybrid-axi')!
    configure('hybrid-axi', everyTool['hybrid-axi']!.credential); switches('hybrid-axi', false, true)
    for (const verb of ['get', 'post', 'patch', 'delete']) expect(requestToolSettings(db, adapter, ['api', verb, 'key/current'], undefined, undefined).showSecrets, verb).toBeUndefined()
    expect(requestToolSettings(db, adapter, ['system', 'stats'], undefined, undefined).showSecrets).toBe(true)
  })

  test('is not told for a raw Home Assistant call, which can return a webhook that acts as the account', async () => {
    const adapter = (await serverAdapters()).get('ha-axi')!
    configure('ha-axi', everyTool['ha-axi']!.credential); switches('ha-axi', false, true)
    for (const args of [['api', 'POST', '/api/mobile_app/registrations'], ['api', 'GET', '/api/states'], ['ws', 'webhook/list']]) expect(requestToolSettings(db, adapter, args, undefined, undefined).showSecrets, args.join(' ')).toBeUndefined()
    expect(requestToolSettings(db, adapter, ['automations', 'get', 'synthetic'], undefined, undefined).showSecrets).toBe(true)
  })

  test('is not told for a raw Azure call on the publishing user of the account, or one whose path Artium cannot read, and is told for the others', async () => {
    const adapter = (await serverAdapters()).get('az-axi')!, group = `/subscriptions/${id}/resourceGroups/synthetic/providers`
    configure('az-axi', everyTool['az-axi']!.credential); switches('az-axi', false, true)
    const told = (...args: string[]) => requestToolSettings(db, adapter, ['api', ...args], undefined, undefined).showSecrets
    for (const path of ['/providers/Microsoft.Web/publishingUsers/web', 'providers/microsoft.web/PUBLISHINGUSERS/web', '/providers/Microsoft.Web/publishing%55sers/web', '/providers/Microsoft.Web/%70%75blishingusers/web/', '/providers/Microsoft.Web/publishing%2555sers/web', '/providers/Microsoft.Web%2FpublishingUsers%2Fweb',
      '/providers/Microsoft.Web/publishing\tUsers/web', '/providers/x/../Microsoft.Web/publishingUsers/web', '/providers/Microsoft.Web/publishingUsers;a=b/web', 'https://management.azure.com/providers/Microsoft.Web/publishingUsers/web', 'https://management.azure.com/providers/Microsoft.Web/publishing%75sers/web?api-version=2022-03-01',
      '/providers/Microsoft.Web/%zz/web', '/providers//Microsoft.Web', '']) for (const args of [['GET', path], [path], ['PUT', path, '--body', '{}'], ['GET', path, '--resource', 'arm', '--full']]) expect(told(...args), args.join(' ')).toBeUndefined()
    for (const path of ['/batch', '/batch/', 'batch', '/BATCH', '/%62atch', 'https://management.azure.com/batch?api-version=2020-06-01', '/batch?api-version=2020-06-01']) expect(told('POST', path, '--api-version', '2020-06-01', '--body', '{"requests":[{"httpMethod":"GET","relativeUrl":"/providers/Microsoft.Web/publishingUsers/web"}]}'), path).toBeUndefined()
    for (const args of [['POST', `${group}/Microsoft.Storage/storageAccounts/synthetic/listKeys`], ['POST', `${group}/Microsoft.Web/sites/synthetic/config/publishingcredentials/list`], ['GET', `${group}/Microsoft.Batch/batchAccounts/batch`], ['GET', 'v1.0/users', '--resource', 'graph']]) expect(told(...args), args.join(' ')).toBe(true)
    expect(requestToolSettings(db, adapter, ['account', 'list'], undefined, undefined).showSecrets).toBe(true)
    // The same decision through a whole call, on the profile handed to the tool process.
    const handedTo = async (path: string) => { const handed: Record<string, unknown>[] = []; await realCall(adapter, ['api', 'GET', path, '--api-version', '2022-03-01'], handed); return handed }
    db.prepare("UPDATE tools SET raw_api_mode = 'read' WHERE name = 'az-axi'").run()
    replaceRoleAccess(db, 'call-role', { tools: { 'az-axi': { laterLevel: 'none', rawApi: true, instances: { [instanceId('az-axi')]: 'write' } } }, sshHosts: {} }, null, 1000)
    expect((await handedTo('/providers/Microsoft.Web/publishingUsers/web')).map(p => Object.hasOwn(p, 'showSecrets'))).toEqual([false])
    expect((await handedTo(`/subscriptions/${id}/resourceGroups`)).map(p => p.showSecrets)).toEqual([true])
  })

  test.each([['Show secrets is turned off', false, false], ['Restrict commands is turned on', true, true]])('a call prepared with both switches set for it is refused before the tool starts once %s, and the message names neither switch', async (_, restrict, show) => {
    const adapter = (await serverAdapters()).get('gitea-axi')!, errors: string[] = []
    configure('gitea-axi', everyTool['gitea-axi']!.credential); switches('gitea-axi', false, true)
    const changed: Adapter<unknown> = { ...adapter, prepare: async (...a) => { const prepared = await adapter.prepare(...a); switches('gitea-axi', restrict, show); return prepared } }
    expect(await realCall(changed, ['repo', 'list'], [], {}, errors)).toBe('denied:FLAG_BLOCKED')
    expect(errors.join()).toContain('The tool\'s safety settings changed while this call was prepared.')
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

  test('an option the command does not have, which Artium passes on to Vectra\'s own tool', async () => {
    configure('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example.test', auth: 'token', token: 'CANARY-vectra-token' })
    const canary = 'CANARY-caller-unknown-option-secret', adapter = createVectraAdapter(source, join(directory, 'writes.log'))
    switches('vectra-axi', false, true)
    for (const words of [['--password', canary], [`--password=${canary}`], ['-p', canary], [`-p${canary}`], ['--password', 'synthetic', canary]]) expect(await realCall(adapter, ['setting', 'kafka', 'set', ...words, '--preview']), words.join(' ').replace(canary, '…')).toBe('allowed')
    const rows = db.prepare("SELECT * FROM audit WHERE event = 'run-start'").all()
    expect(rows).toHaveLength(5)
    expect(JSON.stringify(rows)).toContain('--password')
    expect(everything()).not.toContain(canary)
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

