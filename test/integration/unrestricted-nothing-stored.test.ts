import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createServerAdapters } from '../../src/server/adapters/all.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { healthDefaults } from '../../src/server/config.js'
import { ToolHealth } from '../../src/server/health/health.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { callVendorDecidesScope, toolSettings, withCallSettings } from '../../src/server/policy/tool-settings.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { toolSchema } from '../../src/shared/cli-api.js'
import { azureTestTenant, FakeTokenTransport } from '../fixtures/azure-token-transport.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// The adapters use the packages this repository installs, as the server uses the ones in its image.
vi.mock('../../src/server/config.js', async original => {
  const config = await original<typeof import('../../src/server/config.js')>()
  const installed = (paths: Record<string, string | undefined>) => Object.fromEntries(Object.entries(paths).map(([tool, path]) => [tool, path?.replace('/opt/tools/', join(process.cwd(), 'tools/'))]))
  return { ...config, toolPaths: installed(config.toolPaths), toolCredentialSchemaPaths: installed(config.toolCredentialSchemaPaths) }
})

// A new install: "Restrict commands" is off for every tool and no tool setting is stored. An administrator only adds an instance, enables the tool and unlocks the instance.

const user = 'synthetic-development-user', id = '00000000-0000-4000-8000-000000000001', token = 'CANARY-stored-secret', origin = 'https://synthetic.invalid'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
const execute = ['--execute', '--confirm']
const azureWrite = ['tag', 'update', '--subscription', id, '--resource-id', `/subscriptions/${id}/resourceGroups/rg`, '--operation', 'merge', '--tags', 'a=b', '--execute']

type Sample = { credential?: Record<string, unknown>, read: string[], write?: string[], stdin?: string }
/** The least credential each tool can be saved with, a read, and a named write where a plain call can send one. */
const samples: Record<string, Sample> = {
  'ado-axi': { credential: { org: 'synthetic-org', auth: 'pat', token }, read: ['project', 'list'], write: ['wi', 'comment', '1', '--body', 'x'] },
  'awx-axi': { credential: { origin, token }, read: ['job', 'list'], write: ['project', 'create', '--name', 'x', '--organization', '1', '--dry-run'] },
  'az-axi': { credential: { auth: 'secret', tenantId: azureTestTenant, clientId: id, clientSecret: token }, read: ['account', 'list'], write: azureWrite },
  'beyondtrust-axi': { credential: { host: 'example.pm.beyondtrustcloud.com', clientId: 'c', clientSecret: token }, read: ['computer', 'list'], write: ['computer', 'archive', id, ...execute, id] },
  'checkpoint-axi': { credential: { region: 'ca', clientId: 'c', clientSecret: token }, read: ['email', 'search'], write: ['email', 'quarantine', '--ids', 'synthetic', ...execute, 'email.quarantine synthetic'] },
  'falcon-axi': { credential: { clientId: 'c', clientSecret: token, region: 'us-2' }, read: ['detection', 'list'], write: ['rtr', 'run', 'a'.repeat(32), '--command', 'ps', ...execute, `${'a'.repeat(32)}:ps`] },
  'gh-axi': { credential: { origin: 'https://github.com', auth: 'token', token }, read: ['issue', 'list', '-R', 'canary/repo'], write: ['issue', 'comment', '1', '--body=content', '-R', 'canary/repo'] },
  'gitea-axi': { credential: { origin, tokenOrigin: origin, token }, read: ['repo', 'list'], write: ['issue', 'comment', '42', '--repo', 'canary/repo', '--body', 'x', '--allow-write', 'issueCreateComment', '--preview'] },
  'ha-axi': { credential: { origin, token }, read: ['states', 'list'], write: ['actions', 'call', 'light.turn_on'] },
  'hybrid-axi': { credential: { apiKey: token }, read: ['quota'], write: ['submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160', ...execute, 'synthetic'] },
  // Kubernetes keeps every stored limit, and its writes run as prepared operations.
  'kubernetes-axi': { credential: { origin, auth: 'token', certificateAuthority: 'CANARY-CA-PEM', token }, read: ['auth', 'status'] },
  'ldap-axi': { credential: { url: 'ldaps://directory.example.test:636', auth: 'simple', bindDn: 'uid=reader', bindPassword: token }, read: ['user', 'list'] },
  'mg-axi': { credential: { mode: 'application', auth: 'client-secret', clientSecret: token, tenantId: id, clientId: id }, read: ['entra', 'user', 'list'], write: ['mail', 'message', 'trash', '--mailbox', 'mailbox@contoso.example', '--ids', 'synthetic', ...execute, 'synthetic'] },
  'proxmox-axi': { credential: { origin, auth: 'api-token', tokenId: 'synthetic@pve!reader', token }, read: ['home'], write: ['create', '/nodes/{node}/qemu/{vmid}/status/start', '--api-node', 'n1', '--api-vmid', '100', '--preview'] },
  'rest-axi': { credential: { baseUrl: origin, auth: { type: 'none' } }, read: ['list'] },
  // Shodan's scans and writes run as sessions, which stay closed until their budgets are stored.
  'shodan-axi': { credential: { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: token }, read: ['info'] },
  // SSH commands run as prepared executions on hosts, not on an instance.
  'ssh-axi': { read: ['host', 'list'] },
  'technitium-axi': { credential: { origin, auth: 'token', tokenKind: 'api', token }, read: ['status'], write: ['allowed', 'add', '--input-file', 'input.json'] },
  'tenable-axi': { credential: { accessKey: 'CANARY-stored-access', secretKey: token }, read: ['asset', 'list'], write: ['tag', 'value', 'delete', '--id', id, ...execute, 'synthetic'] },
  'unifi-axi': { credential: { origin, apiKey: token }, read: ['site', 'list'], write: ['device', 'remove', '--site', id, '--device-id', id] },
  'vectra-axi': { credential: { kind: 'qux', apiVersion: '2.5', origin, auth: 'token', token }, read: ['detection', 'list'], write: ['detection', 'close', '--id', '42', '--reason', 'remediated', ...execute, 'detection 42'] },
}

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, runner: Runner, audit: Audit, resolver: SharedIdentityResolver, adapters: Map<string, Adapter<unknown>>
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-nothing-stored-'))
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider)
  await seedToolUser(db)
  audit = new Audit(db, Date.now, () => {}); resolver = new SharedIdentityResolver(store, db); runner = await Runner.create(join(directory, 'calls'))
  adapters = new Map((await createServerAdapters({ db, store, sshHosts: new SshHosts(db, provider), source: new EmbeddedSecretSource(store), environment: {}, azureTokens: new AzureTokenCache(new FakeTokenTransport()),
    toolLog: (tool, file = 'writes.log') => join(directory, tool, file), vectraWriteLog: join(directory, 'vectra.log'), kubernetesRequests: join(directory, 'kubernetes') })).map(a => [a.name, a]))
})
afterEach(async () => { vi.restoreAllMocks(); vi.unstubAllEnvs(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

let requests = 0
/** What the native process of the last call would have started with. */
let started: { environment: Record<string, string>, files: { content: string | Buffer }[] } | undefined
function install(tool: string, extra: Record<string, unknown> = {}) {
  const credential = samples[tool]!.credential && { ...samples[tool]!.credential, ...extra }
  if (credential) db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(store.createInstance(tool as 'az-axi', { name: 'one', description: '' }, credential, user, Date.now()).id)
  if (tool === 'ssh-axi') {
    db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('synthetic-host', '127.0.0.1', 22, '["ssh-ed25519 YWJj"]', '["127.0.0.1"]', 1, 0)`)
    new SshHosts(db, provider).replaceCredential('synthetic-key', { privateKey: 'CANARY-private-key' }, 0, user)
    db.exec("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('synthetic-host', 'ordinary', 'synthetic-key', 0); INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES ('synthetic-role', 'synthetic-host', 0)")
  }
  db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool)
}
/** A call through `runTool` and the real adapter, with the native process replaced after the call's last check. */
async function call(tool: string, args: string[], token = issueTestAccessToken(db, user)) {
  started = undefined
  vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { a[9]?.(); started = { environment: a[4], files: (a[8] ?? []) as unknown as { content: string | Buffer }[] }; return nativeResult })
  const files = args.includes('input.json') ? { files: [{ name: 'input.json', contentBase64: Buffer.from('{"parameters":{}}').toString('base64') }] } : {}
  try {
    const result = await runTool(db, audit, runner, token, { args, ...files }, adapters.get(tool)!, resolver,
      { requestId: `nothing-stored-${requests++}`, clientAddress: '192.0.2.1', proxmox: { execute: (_o: unknown, _p: unknown, invoke: () => Promise<RunnerResult>) => invoke() } as never })
    return result.exitCode === 0 ? 'allowed' : `not run: exit ${result.exitCode}`
  } catch (e) { return `denied:${(e as { code?: string }).code}` }
}

test('every tool is covered here', () => { expect(Object.keys(samples).sort()).toEqual([...toolSchema.options].sort()) })

test.each(Object.keys(samples))('%s runs with Restrict commands off and nothing stored', async tool => {
  expect(db.prepare('SELECT restrict_commands AS restrict, native_settings AS stored FROM tools WHERE name = ?').get(tool)).toEqual({ restrict: 0, stored: '{}' })
  install(tool)
  const { read, write } = samples[tool]!
  expect(await call(tool, read), 'read').toBe('allowed')
  if (write) expect(await call(tool, write), 'write').toBe('allowed')
})

describe('Azure', () => {
  const storeSettings = (restrict: boolean, stored: string) => db.prepare("UPDATE tools SET restrict_commands = ?, native_settings = ? WHERE name = 'az-axi'").run(Number(restrict), stored)
  const both = async () => [await call('az-axi', samples['az-axi']!.read), await call('az-axi', azureWrite)]
  const scopes = (list: string[]) => ({ allowWrites: true, subscriptions: list, writeManagementGroups: [], writeTenant: false })
  const azureLimits = { tenantId: azureTestTenant }
  /** The settings the tool process was given, without the sign-in fields. */
  const given = () => { const { armToken: _token, auth: _, ...profile } = (JSON.parse(String(started!.files[0]!.content)) as { profiles: { artium: Record<string, unknown> } }).profiles.artium; return profile }

  test.each([
    ['nothing', {}, {}],
    ['only Show secrets', { showSecrets: true }, { showSecrets: true }],
    ['only the write switch, off', { allowWrites: false }, {}],
    ['only settings that limit no write', { managementGroup: 'mg-synthetic', description: 'synthetic' }, { managementGroup: 'mg-synthetic', description: 'synthetic' }],
  ])('decides every scope itself with Restrict commands off and %s stored', async (_name, stored, kept) => {
    install('az-axi'); storeSettings(false, JSON.stringify(stored))
    for (const args of [samples['az-axi']!.read, azureWrite]) {
      expect(await call('az-axi', args)).toBe('allowed')
      expect(given()).toEqual({ ...azureLimits, ...kept, allowWrites: true })
      expect(started!.environment.AZ_AXI_READ_ONLY).toBe('false')
    }
  })

  test.each([
    ['off with a stored list', false, { subscriptions: [id] }, ['allowed', 'allowed'], scopes([id])],
    ['off with a stored list and the write switch off', false, { subscriptions: [id], allowWrites: false }, ['allowed', 'allowed'], scopes([id])],
    ['on with writes and a stored list', true, { allowWrites: true, subscriptions: [id] }, ['allowed', 'allowed'], scopes([id])],
    ['on with nothing stored', true, {}, ['allowed', 'denied:FLAG_BLOCKED'], { allowWrites: false, writeManagementGroups: [], writeTenant: false }],
    ['on with a stored list', true, { subscriptions: [id] }, ['allowed', 'denied:FLAG_BLOCKED'], { ...scopes([id]), allowWrites: false }],
    ['on with an empty list', true, { subscriptions: [] }, ['allowed', 'denied:FLAG_BLOCKED'], { ...scopes([]), allowWrites: false }],
  ])('keeps the stored limits with Restrict commands %s', async (_name, restrict, native, answers, handed) => {
    install('az-axi'); storeSettings(restrict, JSON.stringify(native))
    for (const [i, args] of [samples['az-axi']!.read, azureWrite].entries()) {
      expect(await call('az-axi', args)).toBe(answers[i])
      if (answers[i] === 'allowed') expect(given()).toEqual({ ...azureLimits, ...handed }); else expect(started).toBeUndefined()
    }
  })

  // A limit that is empty, damaged or misspelled must never read as one nobody stored.
  const damaged = ['{"showSecrets":true,"subscriptions":[]}', '{"subscriptions":[]}', '{"subscriptions":null}', '{"subscriptions":""}', `{"subscriptions":"${id}"}`, '{"subscriptions":{}}', '{"subscriptions":[null]}', '{"subscriptions":[""]}', '{"subscriptions":false}', `{"Subscriptions":["${id}"]}`,
    '{"writeManagementGroups":[]}', '{"writeTenant":false}', '{"allowWrites":true,"subscriptions":[]}', 'null', '[]', `["${id}"]`, '"x"', '0', 'false', '', '{', '{"subscriptions":["']
  test.each(damaged)('refuses every call with Restrict commands off and %s stored', async stored => {
    install('az-axi'); storeSettings(false, stored)
    for (const answer of await both()) expect(answer).toMatch(/^denied:(?:CREDENTIAL_INVALID|undefined)$/)
    expect(started).toBeUndefined()
  })
  test.each(['{"allowWrites":true}', '{"allowWrites":true,"subscriptions":[]}', '{"allowWrites":true,"subscriptions":null}'])('refuses every call with Restrict commands on and %s stored', async stored => {
    install('az-axi'); storeSettings(true, stored)
    expect(await both()).toEqual(['denied:CREDENTIAL_INVALID', 'denied:CREDENTIAL_INVALID'])
    expect(started).toBeUndefined()
  })

  test.each([
    ['a list', { subscriptions: [id] }, ['allowed', 'allowed']],
    ['an empty list', { subscriptions: [] }, ['denied:CREDENTIAL_INVALID', 'denied:CREDENTIAL_INVALID']],
    ['a list of the wrong type', { subscriptions: null }, ['denied:CREDENTIAL_INVALID', 'denied:CREDENTIAL_INVALID']],
  ])('keeps %s saved with the instance itself', async (_name, limit, answers) => {
    install('az-axi', limit); storeSettings(false, '{}')
    expect(await both()).toEqual(answers)
    if (answers[0] === 'allowed') expect(given()).toEqual({ ...azureLimits, ...scopes([id]) })
  })

  test('sends no write for a Read only role, a read-only instance or a read-only delegated token', async () => {
    install('az-axi'); storeSettings(false, '{}')
    const readsOnly = async (refusal: string, token?: string) => {
      expect(await call('az-axi', azureWrite, token)).toBe(`denied:${refusal}`)
      expect(started).toBeUndefined()
      expect(await call('az-axi', samples['az-axi']!.read, token)).toBe('allowed')
      expect(started!.environment.AZ_AXI_READ_ONLY).toBe('true')
    }
    db.exec('UPDATE delegation_settings SET minting_enabled = 1')
    const delegation = createDelegation(db, user, { label: 'Synthetic', scope: { tools: [{ tool: 'az-axi' }] } as never, readOnly: true, reusable: false, expiresAt: Date.now() + 600_000 }, [adapters.get('az-axi')!])
    await readsOnly('DELEGATED_SCOPE_DENIED', exchangeDelegation(db, delegation.token).accessToken)
    db.exec("UPDATE role_instance_levels SET level = 'read' WHERE tool = 'az-axi'"); await readsOnly('READ_ONLY_ACCESS')
    db.exec("UPDATE role_instance_levels SET level = 'write' WHERE tool = 'az-axi'"); expect(await call('az-axi', azureWrite)).toBe('allowed')
    db.exec("UPDATE credentials SET read_only = 1 WHERE tool = 'az-axi'"); await readsOnly('FLAG_BLOCKED')
  })

  const healthOf = async () => {
    vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    try { return { status: (await new ToolHealth(db, audit, runner, [adapters.get('az-axi')!], store).check('az-axi', healthDefaults.actor, 'nothing-stored-health', null)).status, stage: undefined } }
    catch (e) { const { code, diagnostic } = e as { code?: string, diagnostic?: { stage: string } }; return { status: code, stage: diagnostic?.stage } }
  }
  test.each([
    ['nothing stored', false, '{}', 'ok'], ['a stored list', false, JSON.stringify({ subscriptions: [id] }), 'ok'], ['an empty list', false, '{"subscriptions":[]}', 'configuration'], ['unreadable settings', false, 'null', 'configuration'],
    ['an empty list and Restrict commands on', true, '{"subscriptions":[]}', 'ok'], ['writes on, no list and Restrict commands on', true, '{"allowWrites":true}', 'refused'],
  ])('a health check, which the connection test shares, answers as calls do with %s', async (_name, restrict, stored, expected) => {
    install('az-axi'); storeSettings(restrict, stored)
    const health = await healthOf()
    expect(health.status).toBe(expected === 'ok' ? 'ok' : 'CREDENTIAL_INVALID')
    if (expected === 'configuration') expect(health.stage).toBe('configuration')
    expect(await call('az-axi', samples['az-axi']!.read)).toBe(expected === 'ok' ? 'allowed' : 'denied:CREDENTIAL_INVALID')
  })

  const undamaged = ['{}', '{"allowWrites":false}', '{"allowWrites":true}', '{"allowWrites":true,"managementGroup":"mg-synthetic"}', '{"managementGroup":"mg-synthetic"}', '{"description":"synthetic"}',
    `{"subscriptions":["${id}"]}`, `{"allowWrites":true,"subscriptions":["${id}"]}`, `{"allowWrites":false,"subscriptions":["${id}"]}`]
  test.each([true, false].flatMap(restrict => [...undamaged, ...damaged].map(stored => [restrict ? 'on' : 'off', stored, restrict] as const)))('a health check with Restrict commands %s and %s stored works exactly when a call does', async (_switch, stored, restrict) => {
    install('az-axi'); storeSettings(restrict, stored)
    const answer = await call('az-axi', samples['az-axi']!.read)
    expect((await healthOf()).status === 'ok', answer).toBe(answer === 'allowed')
  })
  test('a health check names the settings as the reason for an empty list saved with the instance itself', async () => {
    install('az-axi', { subscriptions: [] }); storeSettings(false, '{}')
    expect(await healthOf()).toEqual({ status: 'CREDENTIAL_INVALID', stage: 'configuration' })
  })

  test.each(damaged.filter(s => !s.startsWith('{"')))('an old setting still saved with the instance does not turn %s into settings that name no limit', async stored => {
    install('az-axi', { allowWrites: false }); storeSettings(false, stored)
    createCredentialStore(db, provider)
    expect(db.prepare("SELECT native_settings FROM tools WHERE name = 'az-axi'").pluck().get()).toBe(stored)
    for (const answer of await both()) expect(answer).toMatch(/^denied:(?:CREDENTIAL_INVALID|undefined)$/)
    expect(started).toBeUndefined()
  })

  test('another tool\'s call never says that Azure decides the scope, and neither does code outside a call', () => {
    const during = (tool: 'az-axi' | 'ado-axi') => withCallSettings(tool, toolSettings(db, tool), () => callVendorDecidesScope('az-axi'))
    expect([during('az-axi'), during('ado-axi'), callVendorDecidesScope('az-axi')]).toEqual([true, false, false])
  })

  test('the installed az-axi itself accepts a hosted profile that allows writes and names no scope, and refuses one whose scopes name nothing', async () => {
    const { validateProfile } = await import(join(process.cwd(), 'tools/node_modules/@knowttl/az-axi/dist/lib/config.js')) as { validateProfile: (name: string, profile: Record<string, unknown>) => void }
    const check = (scope: Record<string, unknown>) => () => validateProfile('artium', { auth: 'token', allowWrites: true, ...scope })
    vi.stubEnv('AZ_AXI_HOSTED', '1')
    expect(check({})).not.toThrow()
    for (const scope of [{ subscriptions: [] }, { subscriptions: null }, { writeManagementGroups: [], writeTenant: false }]) expect(check(scope), JSON.stringify(scope)).toThrow(expect.objectContaining({ code: 'CONFIG_INVALID' }))
  })
})
