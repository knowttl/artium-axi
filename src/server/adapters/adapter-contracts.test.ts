import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { toolPaths } from '../config.js'
import { credentialEditor, editorProfile } from '../admin/credential-form.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { toolFailure } from '../health/diagnostic.js'
import { transferSelectionSchema } from '../../shared/api.js'
import type { Adapter } from './types.js'
import type { ToolName } from '../store/credential-store.js'
import { createAdoAdapter } from './ado.js'
import { createAwxAdapter } from './awx.js'
import { createAzAdapter } from './az.js'
import { beyondtrustCredentialSchema, beyondtrustWritePolicy, createBeyondtrustAdapter } from './beyondtrust.js'
import { checkpointCredentialSchema, checkpointProfile, checkpointWritePolicy, createCheckpointAdapter } from './checkpoint.js'
import { createFalconAdapter } from './falcon.js'
import { createGhAdapter } from './gh.js'
import { createGiteaAdapter } from './gitea.js'
import { createHaAdapter, haWritePolicy } from './ha.js'
import { createHybridAdapter, hybridCredentialSchema, hybridProfile, hybridWritePolicy } from './hybrid.js'
import { createKubernetesAdapter } from './kubernetes.js'
import { createLdapAdapter, ldapCredentialSchema } from './ldap.js'
import { createMgAdapter } from './mg.js'
import { createProxmoxAdapter } from './proxmox.js'
import { createRestAdapter } from './rest.js'
import { createShodanAdapter } from './shodan.js'
import { createSshAdapter } from './ssh.js'
import { createTechnitiumAdapter } from './technitium.js'
import { createTenableAdapter, tenableCredentialSchema, tenableProfile, tenableWritePolicy } from './tenable.js'
import { createUnifiAdapter } from './unifi.js'
import { createVectraAdapter } from './vectra.js'

const tmp = mkdtempSync(join(tmpdir(), 'artium-contracts-'))
const writeLog = join(tmp, 'writes.log')
const prevShodan = toolPaths['shodan-axi']
beforeAll(() => { Object.assign(toolPaths, { 'shodan-axi': join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi/bin/shodan-axi.js') }) })
afterAll(() => { Object.assign(toolPaths, { 'shodan-axi': prevShodan }); rmSync(tmp, { recursive: true, force: true }) })

interface ContractRow {
  tool: ToolName
  make: (getCredential: () => Promise<unknown>) => Adapter<unknown> | Promise<Adapter<unknown>>
  credential: Record<string, unknown>
  secret?: string
  readArgs: string[]
  blockedArgs: string[]
  readOnlyEnv?: string
  refusesStdin?: boolean
  configInEnv?: string
}

const rows: ContractRow[] = [
  { tool: 'ado-axi', make: g => createAdoAdapter({ getCredential: g }),
    credential: { organizationUrl: 'https://dev.azure.com/example', auth: 'pat', token: 'CANARY-ado-pat' },
    readArgs: ['project', 'list'], blockedArgs: ['project', 'list', '--org', 'https://evil.example'], refusesStdin: true },
  { tool: 'awx-axi', make: g => createAwxAdapter({ getCredential: g }),
    credential: { origin: 'https://awx.example', token: 'CANARY-awx-tok' }, secret: 'CANARY-awx-tok',
    readArgs: ['job', 'list'], blockedArgs: ['job', 'list', '--origin', 'https://evil.example'], refusesStdin: true },
  { tool: 'az-axi', make: g => createAzAdapter({ getCredential: g }, writeLog),
    credential: { tenantId: '00000000-0000-0000-0000-000000000001', clientId: '00000000-0000-0000-0000-000000000002', clientSecret: 'CANARY-az-sec', subscriptionId: '00000000-0000-0000-0000-000000000003' },
    readArgs: ['resource', 'list'], blockedArgs: ['resource', 'list', '--config', '/tmp/c'] },
  { tool: 'beyondtrust-axi', make: g => createBeyondtrustAdapter({ getCredential: g }, writeLog),
    credential: { host: 'example.pm.beyondtrustcloud.com', clientId: 'c', clientSecret: 'CANARY-bt-sec' }, secret: 'CANARY-bt-sec',
    readArgs: ['computer', 'list'], blockedArgs: ['computer', 'list', '--config=/tmp/c'], readOnlyEnv: 'BEYONDTRUST_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'checkpoint-axi', make: g => createCheckpointAdapter({ getCredential: g }, writeLog),
    credential: { region: 'ca', clientId: 'c', clientSecret: 'CANARY-cp-sec' }, secret: 'CANARY-cp-sec',
    readArgs: ['email', 'search'], blockedArgs: ['email', 'search', '--origin', 'https://evil.example'], readOnlyEnv: 'CHECKPOINT_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'falcon-axi', make: g => createFalconAdapter({ getCredential: g }, writeLog),
    credential: { clientId: 'c', clientSecret: 'CANARY-falcon-sec', region: 'us-2' }, secret: 'CANARY-falcon-sec',
    readArgs: ['detection', 'list'], blockedArgs: ['detection', 'list', '--region=us-1'], readOnlyEnv: 'FALCON_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'gh-axi', make: g => createGhAdapter({ getCredential: g }),
    credential: { origin: 'https://github.com', auth: 'token', token: 'CANARY-gh-tok' }, secret: 'CANARY-gh-tok',
    readArgs: ['repo', 'list'], blockedArgs: ['repo', 'list', '--hostname', 'evil.example'], refusesStdin: true },
  { tool: 'gitea-axi', make: g => createGiteaAdapter({ getCredential: g }, writeLog),
    credential: { origin: 'https://forge.example', tokenOrigin: 'https://forge.example', token: 'CANARY-gitea-tok' }, secret: 'CANARY-gitea-tok',
    readArgs: ['repo', 'list'], blockedArgs: ['repo', 'list', '--config', '/tmp/c'], readOnlyEnv: 'GITEA_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'ha-axi', make: g => createHaAdapter({ getCredential: g }, writeLog),
    credential: { origin: 'https://ha.example', token: 'CANARY-ha-tok' }, secret: 'CANARY-ha-tok',
    readArgs: ['api', 'GET', '/api/states'], blockedArgs: ['api', 'GET', '/api/states', '--config=/tmp/c'], readOnlyEnv: 'HA_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'hybrid-axi', make: g => createHybridAdapter({ getCredential: g }, writeLog),
    credential: { apiKey: 'CANARY-hybrid-key' }, secret: 'CANARY-hybrid-key',
    readArgs: ['quota'], blockedArgs: ['quota', '--origin', 'https://evil.example'], readOnlyEnv: 'HYBRID_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'kubernetes-axi', make: g => createKubernetesAdapter({ getCredential: g }),
    credential: { kubeconfig: 'apiVersion: v1\nkind: Config\n' },
    readArgs: ['get', 'pods'], blockedArgs: ['get', 'pods', '--kubeconfig=/tmp/k'], refusesStdin: true },
  { tool: 'ldap-axi', make: g => createLdapAdapter({ getCredential: g }),
    credential: { url: 'ldaps://directory.test:636', auth: 'simple', bindDn: 'uid=reader', bindPassword: 'CANARY-ldap-pw' }, secret: 'CANARY-ldap-pw',
    readArgs: ['user', 'list', '--limit', '1'], blockedArgs: ['user', 'list', '--url=ldaps://evil.test'], refusesStdin: true },
  { tool: 'mg-axi', make: g => createMgAdapter({ getCredential: g }, writeLog),
    credential: { tenantId: '00000000-0000-0000-0000-000000000001', clientId: '00000000-0000-0000-0000-000000000002', auth: 'secret', clientSecret: 'CANARY-mg-sec' },
    readArgs: ['entra', 'user', 'list'], blockedArgs: ['entra', 'user', 'list', '--profile', 'other'], refusesStdin: true },
  { tool: 'proxmox-axi', make: g => createProxmoxAdapter({ getCredential: g }, writeLog),
    credential: { auth: 'api-token', origin: 'https://pve.example:8006', tokenId: 'root@pam!t', token: 'CANARY-pve-sec' }, secret: 'CANARY-pve-sec',
    readArgs: ['get', '/nodes'], blockedArgs: ['get', '/nodes', '--config=/tmp/c'], readOnlyEnv: 'PROXMOX_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'rest-axi', make: g => createRestAdapter({} as never, {} as never, process.env, { getCredential: g }),
    credential: { baseUrl: 'https://api.example', auth: { type: 'none' } },
    readArgs: ['list'], blockedArgs: ['call', 'x', 'GET', '/a', '--unknown-flag'] },
  { tool: 'shodan-axi', make: g => createShodanAdapter({ getCredential: g }),
    credential: { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, secret: 'CANARY-shodan-key',
    readArgs: ['account', 'profile'], blockedArgs: ['info', '--origin=https://evil.example'] },
  { tool: 'ssh-axi', make: () => createSshAdapter({} as never, writeLog),
    credential: {}, readArgs: ['host', 'list'], blockedArgs: ['exec', 'host', '--unknown-flag'] },
  { tool: 'technitium-axi', make: g => createTechnitiumAdapter({ getCredential: g }, writeLog),
    credential: { origin: 'https://dns.example:53443', auth: 'token', tokenKind: 'api', token: 'CANARY-tech-tok' }, secret: 'CANARY-tech-tok',
    readArgs: ['zone', 'list'], blockedArgs: ['zone', 'list', '--config=/tmp/c'], readOnlyEnv: 'TECHNITIUM_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'tenable-axi', make: g => createTenableAdapter({ getCredential: g }, writeLog),
    credential: { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, secret: 'CANARY-tenable-access',
    readArgs: ['card', 'list'], blockedArgs: ['card', 'list', '--config=/tmp/c'], readOnlyEnv: 'TENABLE_AXI_READ_ONLY', refusesStdin: true, configInEnv: 'TENABLE_AXI_CONFIG' },
  { tool: 'unifi-axi', make: g => createUnifiAdapter({ getCredential: g }, writeLog),
    credential: { origin: 'https://unifi.example', apiKey: 'CANARY-unifi-key' }, secret: 'CANARY-unifi-key',
    readArgs: ['info'], blockedArgs: ['info', '--config=/tmp/c'], readOnlyEnv: 'UNIFI_AXI_READ_ONLY', refusesStdin: true },
  { tool: 'vectra-axi', make: g => createVectraAdapter({ getCredential: g }, writeLog),
    credential: { kind: 'qux', apiVersion: '2.5', origin: 'https://vectra.example', auth: 'token', token: 'CANARY-vectra-sec' }, secret: 'CANARY-vectra-sec',
    readArgs: ['host', 'list'], blockedArgs: ['host', 'list', '--config=/tmp/c'], readOnlyEnv: 'VECTRA_AXI_READ_ONLY' },
]

test.each(rows)('$tool enforces uniform adapter contract (blocked flags, stdin, secret isolation)', async row => {
  const getCredential = vi.fn(async () => row.credential)
  const adapter = await row.make(getCredential)
  const reference = { id: `synthetic-${row.tool}`, tool: row.tool, revision: 1 }
  expect(adapter.name).toBe(row.tool)
  await expect(adapter.prepare(row.blockedArgs, reference)).rejects.toMatchObject({ code: expect.stringMatching(/FLAG_BLOCKED|INVALID_INPUT|TOOL_NOT_GRANTED/) })
  expect(getCredential).not.toHaveBeenCalled()
  if (row.refusesStdin) {
    await expect(adapter.prepare(row.readArgs, reference, { stdin: '{}' })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
    expect(getCredential).not.toHaveBeenCalled()
  }
  if (row.secret) {
    const call = await adapter.prepare(row.readArgs, reference)
    expect(call.secrets).toContain(row.secret)
    expect(call.args.join(' ')).not.toContain(row.secret)
    expect(JSON.stringify(call.files)).not.toContain(row.secret)
    expect(Object.values(call.environment)).toContain(row.secret)
    if (row.readOnlyEnv) expect(call.environment[row.readOnlyEnv]).toBe('true')
    if (row.configInEnv) expect(readFileSync(call.environment[row.configInEnv], 'utf8')).not.toContain(row.secret)
  }
})

test('beyondtrust-axi: host validation, timeouts, uploads, switches, write policy, and editor metadata', async () => {
  const cred = { host: 'example.pm.beyondtrustcloud.com', clientId: 'c', clientSecret: 'CANARY-bt' }
  const ref = { id: 'bt', tool: 'beyondtrust-axi' as const, revision: 1 }
  const adapter = createBeyondtrustAdapter({ getCredential: async () => cred }, writeLog)
  for (const host of ['https://example.pm.beyondtrustcloud.com', 'Example.pm.beyondtrustcloud.com', 'example.beyondtrustcloud.com.evil.test', '127.0.0.1']) {
    expect(beyondtrustCredentialSchema.safeParse({ ...cred, host }).success).toBe(false)
  }
  const authArgs = ['computer', 'authorise', '11111111-1111-4111-8111-111111111111']
  expect((await adapter.prepare([...authArgs, '--execute', '--confirm', 's'], ref)).limits.timeoutMs).toBe(75_000)
  expect((await adapter.prepare(authArgs, ref)).limits.timeoutMs).toBe(60_000)
  const upload = await adapter.prepare(['policy', 'app', 'add', '--file=apps.json'], ref, { files: [{ name: 'apps.json', contentBase64: Buffer.from('[]').toString('base64') }] })
  expect(upload.args).toEqual(['policy', 'app', 'add', '--file', '/proc/self/cwd/beyondtrust-axi/uploads/input'])
  expect((await adapter.prepare(['group', 'list', '--default=false'], ref)).args).toEqual(['group', 'list', '--default', 'false'])
  expect((await adapter.prepare(['group', 'create', '--name', 'e', '--default'], ref)).args).toEqual(['group', 'create', '--name', 'e', '--default'])
  await expect(adapter.prepare(['group', 'create', '--name', 'e', '--default=true'], ref)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect((await adapter.prepare(['home', '--offline'], ref)).args).toEqual(['home', '--offline'])
  expect(beyondtrustWritePolicy.update({}, { enabled: false, allowDeletes: true, operations: [], expectedRevision: 1 }))
    .toEqual({ writes: { allowWrites: false, allowDeletes: true, operations: [] } })
  expect(() => beyondtrustWritePolicy.update({}, { enabled: true, operations: ['computer.*'], expectedRevision: 1 })).toThrow()
  const controls = credentialEditor('beyondtrust-axi', editorProfile('beyondtrust-axi'), {}, false).controls
  expect(controls.find(c => c.name === 'clientSecret')?.secret).toBe(true)
})

test('checkpoint-axi: schema, endpoint, uploads, write policy, and editor metadata', async () => {
  const cred = { region: 'ca', clientId: 'c', clientSecret: 'CANARY-cp' }
  const ref = { id: 'cp', tool: 'checkpoint-axi' as const, revision: 1 }
  const adapter = createCheckpointAdapter({ getCredential: async () => cred }, writeLog)
  expect(checkpointCredentialSchema.safeParse({ ...cred, region: 'https://evil.example' }).success).toBe(false)
  expect(toolEndpoints('checkpoint-axi', cred).map(u => u.origin)).toEqual(['https://cloudinfra-gw.ca.portal.checkpoint.com'])
  expect(credentialEditor('checkpoint-axi', checkpointProfile, {}, false).controls.find(c => c.name === 'clientSecret')?.secret).toBe(true)
  const call = await adapter.prepare(['exception', 'create', 'spam-allow', '--input=rule.json'], ref,
    { files: [{ name: 'rule.json', contentBase64: Buffer.from('{}').toString('base64') }] })
  expect(call.args).toEqual(['exception', 'create', 'spam-allow', '--input', '/proc/self/cwd/checkpoint-axi/uploads/rule.json'])
  expect((await adapter.prepare(['email', 'quarantine', '--ids', 's'], ref)).effect).toBe('read')
  expect((await adapter.prepare(['email', 'quarantine', '--ids', 's', '--execute'], ref)).effect).toBe('write')
  expect(() => checkpointWritePolicy.update({}, { enabled: true, operations: ['event.action.*'], expectedRevision: 1 })).toThrow()
  expect(() => checkpointWritePolicy.update({}, { enabled: true, operations: ['exception.malware.remove'], expectedRevision: 1 })).toThrow()
})

test('hybrid-axi: schema, downloads, inline values, passthrough writes, and diagnostics', async () => {
  const cred = { apiKey: 'CANARY-hybrid' }
  const ref = { id: 'hy', tool: 'hybrid-axi' as const, revision: 1 }
  const adapter = createHybridAdapter({ getCredential: async () => cred }, writeLog)
  expect(hybridCredentialSchema.safeParse({ ...cred, origin: 'https://evil.example' }).success).toBe(false)
  expect(toolEndpoints('hybrid-axi', cred).map(u => u.origin)).toEqual(['https://hybrid-analysis.com'])
  await expect(adapter.prepare(['hash', 'file', 'a'.repeat(64)], ref)).rejects.toMatchObject({ code: 'FLAG_BLOCKED', message: 'Use artium-axi download for authenticated archive saving.' })
  const upload = await adapter.prepare(['submit', 'file', '--file=s.bin', '--environment-id', '160'], ref,
    { files: [{ name: 's.bin', contentBase64: Buffer.from('x').toString('base64') }] })
  expect(upload.args).toContain('/proc/self/cwd/hybrid-axi/uploads/s.bin')
  expect((await adapter.prepare(['hunting', 'yara', 'create', '--body-file', '-'], ref, { stdin: '{}' })).fileArguments).toEqual([])
  expect((await adapter.prepare(['submit', 'url', '--custom-cmd-line=--silent'], ref)).args).toContain('--custom-cmd-line=--silent')
  expect((await adapter.prepare(['api', 'post', 'search/terms', '--form', '{}'], ref)).environment.HYBRID_AXI_READ_ONLY).toBe('false')
  expect(hybridWritePolicy.read({}).supportedOperations!.filter(n => n.includes('-download-')).sort())
    .toEqual(transferSelectionSchema.options.map(s => s.shape.operation.value).filter(o => o.includes('-download-')).sort())
  expect(toolFailure('error:\n  code: PERMISSION_DENIED\n  status: 403\n  message: Restricted\nhelp[1]: Request vetted download access\n', '', 1, 'hybrid-axi'))
    .toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { toolCode: 'PERMISSION_DENIED', upstreamStatus: 403 } })
  expect(hybridProfile.metadata(cred)).toEqual({})
})

test('tenable-axi: dual secrets, config reuse, revision binding, raw write passthrough, and diagnostics', async () => {
  const cred = { accessKey: 'CANARY-ta', secretKey: 'CANARY-ts' }
  const ref = { id: 'ten', tool: 'tenable-axi' as const, revision: 7 }
  const adapter = createTenableAdapter({ getCredential: async () => cred }, writeLog)
  expect(tenableCredentialSchema.safeParse({ ...cred, origin: 'https://evil.example' }).success).toBe(false)
  expect(toolEndpoints('tenable-axi', cred).map(u => u.origin)).toEqual(['https://cloud.tenable.com'])
  expect(credentialEditor('tenable-axi', tenableProfile, cred, true).controls.filter(c => c.secret).map(c => c.name).sort()).toEqual(['accessKey', 'secretKey'])
  const first = await adapter.prepare(['card', 'list', '--query', '-x', '--full'], ref)
  const second = await adapter.prepare(['finding', 'summary'], ref)
  expect(first.secrets).toEqual([cred.accessKey, cred.secretKey])
  expect(first.environment.TENABLE_AXI_CONFIG).toBe(second.environment.TENABLE_AXI_CONFIG)
  expect(first.environment.TENABLE_AXI_CREDENTIAL_REVISION).toBe('ten:7')
  const rawWrite = await adapter.prepare(['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags', '--body-file', '-'], ref, { stdin: '{}' })
  expect(rawWrite).toMatchObject({ effect: 'write', environment: { TENABLE_AXI_READ_ONLY: 'false' } })
  expect(() => tenableWritePolicy.update({}, { enabled: true, operations: ['raw-write'], expectedRevision: 1 })).toThrow()
  await expect(adapter.prepare(['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags', '--execute'], ref)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  expect(toolFailure('error:\n  code: AUTH_REQUIRED\n  message: Denied\n', '', 1, 'tenable-axi'))
    .toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { stage: 'authentication', toolCode: 'AUTH_REQUIRED' } })
})

test('ldap-axi: verified TLS, CA materialization, rejected creds, empty inline base, and wrong tool ref', async () => {
  const cred = { url: 'ldaps://directory.test:636', auth: 'simple', bindDn: 'uid=reader', bindPassword: 'CANARY-ldap' }
  const ref = { id: 'ldap', tool: 'ldap-axi' as const, revision: 1 }
  for (const bad of [{ ...cred, auth: 'gssapi' }, { ...cred, url: 'ldap://directory.test:389' }, { ...cred, startTls: true }, { ...cred, flavor: 'ad' }]) {
    expect(ldapCredentialSchema.safeParse(bad).success).toBe(false)
  }
  expect(ldapCredentialSchema.safeParse({ ...cred, url: 'ldap://directory.test:389', startTls: true }).success).toBe(true)
  const adapter = createLdapAdapter({ getCredential: async () => ({ ...cred, caFile: 'CANARY-ca\n' }) })
  expect(adapter.credentialProfile!.fields().map(f => f.name)).not.toContain('flavor')
  const call = await adapter.prepare(['entry', 'search', '--base=', '--scope=base'], ref)
  expect(call.files[0]).toEqual({ name: 'ldap-axi/ldap-ca.pem', content: 'CANARY-ca\n', appendTrustedCa: true })
  expect(JSON.parse(String(call.files[1].content)).profiles.artium.caFile).toBe(`/proc/self/cwd/${call.files[0].name}`)
  expect(call.args).toEqual(['entry', 'search', '--base', '', '--scope', 'base'])
  await expect(adapter.prepare([], { ...ref, tool: 'mg-axi' })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
})

test('ha-axi: api GET/POST read classification and ws read/write classification', () => {
  const adapter = createHaAdapter({ getCredential: async () => ({ origin: 'https://ha.example', token: 'CANARY-ha' }) }, writeLog)
  expect(adapter.classify(['api', 'GET', '/api/states'])).toEqual({ command: 'api', effect: 'read' })
  expect(adapter.classify(['api', 'POST', '/api/services/light/turn_on'])).toEqual({ command: 'api', effect: 'write' })
  expect(adapter.classify(['ws', 'get_states'])).toEqual({ command: 'ws', effect: 'read' })
  expect(adapter.classify(['ws', 'call_service'])).toEqual({ command: 'ws', effect: 'write' })
  expect(haWritePolicy.read({}).enabled).toBe(false)
})

test('ha-axi: hosted integrations flows step refuses --secret-env and any --secret-file path outside the uploaded call files', async () => {
  const adapter = createHaAdapter({ getCredential: async () => ({ origin: 'https://ha.example', token: 'CANARY-ha' }) }, writeLog)
  const ref = { id: 'ha', tool: 'ha-axi' as const, revision: 1 }, step = ['integrations', 'flows', 'step', 'flow-1']
  const upload = { files: [{ name: 'api-key', contentBase64: Buffer.from('CANARY-flow').toString('base64') }] }
  const outside = join(tmp, 'outside-secret'), link = join(tmp, 'secret-link')
  writeFileSync(outside, 'CANARY-outside'); symlinkSync(outside, link)
  const refused = async (args: string[], message: RegExp, input?: typeof upload) => {
    await expect(adapter.prepare([...step, ...args], ref, input)).rejects.toMatchObject({ code: 'FLAG_BLOCKED', message: expect.stringMatching(message) })
    expect(adapter.classify([...step, ...args], input)).toEqual({ command: 'unknown', effect: 'write' })
  }
  for (const args of [['--secret-env', 'api_key=HA_AXI_TOKEN'], ['--secret-env=api_key=HA_AXI_TOKEN'], ['--payload-file', 'api-key', '--secret-env', 'x=PATH'], ['--', '--secret-env', 'x=PATH']]) await refused(args, /--secret-env/, upload)
  for (const value of [`api_key=${outside}`, `api_key=${link}`, 'api_key=ha-axi/config.json', 'api_key=../api-key', 'api_key=./api-key', 'api_key=api-key/..', 'api_key=not-uploaded', 'api-key', '=api-key', 'api_key=']) {
    await refused(['--secret-file', value], /--secret-file/, upload)
    await refused([`--secret-file=${value}`], /--secret-file/, upload)
  }
  await refused(['--secret-file'], /--secret-file/, upload)
  await refused(['--secret-file', 'api_key=api-key'], /--secret-file/)
  await refused(['--secret-file', 'api_key=api-key', '--secret-file', `token=${outside}`], /--secret-file/, upload)
  await expect(adapter.prepare([...step, '--secret-file', 'api_key=api-key'], ref, upload)).rejects.toMatchObject({ code: 'INVALID_INPUT', message: expect.stringMatching(/integrations/) })
})
