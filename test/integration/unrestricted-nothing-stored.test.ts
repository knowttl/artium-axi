import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createServerAdapters } from '../../src/server/adapters/all.js'
import { AzureTokenCache } from '../../src/server/adapters/azure-token-cache.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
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
/** az-axi refuses a hosted profile that allows writes without naming a scope, so no Azure call runs until a subscription list is stored. Remove this entry once the pinned tool accepts one. */
const cannotRun: Record<string, string> = { 'az-axi': 'denied:CREDENTIAL_INVALID' }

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
function install(tool: string) {
  const { credential } = samples[tool]!
  if (credential) db.prepare('UPDATE credentials SET read_only = 0 WHERE id = ?').run(store.createInstance(tool as 'az-axi', { name: 'one', description: '' }, credential, user, Date.now()).id)
  if (tool === 'ssh-axi') {
    db.exec(`INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('synthetic-host', '127.0.0.1', 22, '["ssh-ed25519 YWJj"]', '["127.0.0.1"]', 1, 0)`)
    new SshHosts(db, provider).replaceCredential('synthetic-key', { privateKey: 'CANARY-private-key' }, 0, user)
    db.exec("INSERT INTO ssh_bindings (host_id, username, credential_id, sudo) VALUES ('synthetic-host', 'ordinary', 'synthetic-key', 0); INSERT INTO role_ssh_hosts (role_id, host_id, sudo) VALUES ('synthetic-role', 'synthetic-host', 0)")
  }
  db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool)
}
/** A call through `runTool` and the real adapter, with the native process replaced after the call's last check. */
async function call(tool: string, args: string[]) {
  vi.spyOn(runner, 'run').mockImplementation(async (...a: Parameters<Runner['run']>) => { a[9]?.(); return nativeResult })
  const files = args.includes('input.json') ? { files: [{ name: 'input.json', contentBase64: Buffer.from('{"parameters":{}}').toString('base64') }] } : {}
  try {
    const result = await runTool(db, audit, runner, issueTestAccessToken(db, user), { args, ...files }, adapters.get(tool)!, resolver,
      { requestId: `nothing-stored-${requests++}`, clientAddress: '192.0.2.1', proxmox: { execute: (_o: unknown, _p: unknown, invoke: () => Promise<RunnerResult>) => invoke() } as never })
    return result.exitCode === 0 ? 'allowed' : `not run: exit ${result.exitCode}`
  } catch (e) { return `denied:${(e as { code?: string }).code}` }
}

test('every tool is covered here', () => { expect(Object.keys(samples).sort()).toEqual([...toolSchema.options].sort()) })

test.each(Object.keys(samples))('%s runs with Restrict commands off and nothing stored', async tool => {
  expect(db.prepare('SELECT restrict_commands AS restrict, native_settings AS stored FROM tools WHERE name = ?').get(tool)).toEqual({ restrict: 0, stored: '{}' })
  install(tool)
  const { read, write } = samples[tool]!, expected = cannotRun[tool] ?? 'allowed'
  expect(await call(tool, read), 'read').toBe(expected)
  if (write) expect(await call(tool, write), 'write').toBe(expected)
})

describe('Azure', () => {
  const settings = (restrict: boolean, native: Record<string, unknown>) => db.prepare("UPDATE tools SET restrict_commands = ?, native_settings = ? WHERE name = 'az-axi'").run(Number(restrict), JSON.stringify(native))
  test.each([
    ['off with a stored list', false, { subscriptions: [id] }, 'allowed', 'allowed'],
    ['on with nothing stored', true, {}, 'allowed', 'denied:FLAG_BLOCKED'],
    ['on with writes and a stored list', true, { allowWrites: true, subscriptions: [id] }, 'allowed', 'allowed'],
    ['on with writes and no stored list', true, { allowWrites: true }, 'denied:CREDENTIAL_INVALID', 'denied:CREDENTIAL_INVALID'],
  ])('with Restrict commands %s', async (_name, restrict, native, read, write) => {
    install('az-axi'); settings(restrict, native)
    expect([await call('az-axi', samples['az-axi']!.read), await call('az-axi', azureWrite)]).toEqual([read, write])
  })

  test('the installed az-axi itself refuses a hosted profile that allows writes and names no scope', async () => {
    const { validateProfile } = await import(join(process.cwd(), 'tools/node_modules/@knowttl/az-axi/dist/lib/config.js')) as { validateProfile: (name: string, profile: Record<string, unknown>) => void }
    const profile = { auth: 'token', allowWrites: true }, check = () => validateProfile('artium', profile)
    vi.stubEnv('AZ_AXI_HOSTED', '1')
    expect(check).toThrow('has an invalid write configuration')
    vi.stubEnv('AZ_AXI_HOSTED', '')
    expect(check).not.toThrow()
  })
})
