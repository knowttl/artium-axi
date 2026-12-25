import { decode, encode } from '@toon-format/toon'
import { expect, test } from 'vitest'
import { hostedStatus } from './hosted-status.js'
import { createProxmoxAdapter } from './proxmox.js'
import { createAzAdapter } from './az.js'
import { createAdoAdapter } from './ado.js'
import { createLdapAdapter } from './ldap.js'
import { AzureTokenCache } from './azure-token-cache.js'
import { FakeTokenTransport, azureTestTenant } from '../../../test/fixtures/azure-token-transport.js'

const result = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 100, stderr: 0 },
  timedOut: false, truncated: { stdout: false, stderr: false } }

test('sanitizes secret references, paths, and setup hints across tools while preserving resource data', () => {
  const cases: { tool: string, command: string, data: Record<string, unknown>, expected: Record<string, unknown>, exitCode?: number }[] = [
    { tool: 'shodan-axi', command: 'home', data: { bin: '/s/shodan-axi', account: { plan: 's' }, help: ['Run shodan-axi host 192.0.2.1'] },
      expected: { bin: 'artium-axi shodan-axi', account: { plan: 's' }, help: ['Run `artium-axi shodan-axi info` or `artium-axi shodan-axi account profile` to inspect account information.'] } },
    { tool: 'proxmox-axi', command: 'get /version', data: { version: { version: '9.2.0' }, credential: { profile: 'artium', tokenSource: 'env:ARTIUM_SECRET_0' } },
      expected: { version: { version: '9.2.0' } } },
    { tool: 'tenable-axi', command: 'auth status', data: { config: '/s/config.json', accessKey: { env: 'SYNTHETIC_ACCESS_KEY' }, secretKey: { file: '/s/key' }, readOnly: true },
      expected: { accessKey: 'env', secretKey: 'file', readOnly: true } },
    { tool: 'ldap-axi', command: 'auth status', data: { config: '/s/ldap.json', bind_password_source: 'env:SYNTHETIC_BIND_PASSWORD', configured: true },
      expected: { bind_password_source: 'env', configured: true } },
    { tool: 'vectra-axi', command: 'home', data: { state: 'configured', setup: { config: '/s/v.json', example: { token: { env: 'T' } } } },
      expected: { state: 'configured', setup: 'Managed by artium.' } },
    { tool: 'awx-axi', command: 'auth status', data: { auth: { source: 'SYNTHETIC_TOKEN', valid: true } }, expected: { auth: { source: 'env', valid: true } } },
    { tool: 'az-axi', command: 'auth status', data: { sources: [{ resource: 'arm', kind: 'env', location: 'SYNTHETIC_TOKEN', available: true }] },
      expected: { sources: [{ resource: 'arm', kind: 'env', available: true }] } },
    { tool: 'mg-axi', command: 'auth status', data: { sources: [{ field: 'clientSecret', source: 'env:S', available: true }, { field: 'token', source: 'stored:/s/c', available: true }] },
      expected: { sources: [{ field: 'clientSecret', source: 'env', available: true }, { field: 'token', source: 'file', available: true }] } },
    { tool: 'falcon-axi', command: 'auth status', data: { client_secret_source: 'env:S', credential_path: '/s/c', authenticated: true },
      expected: { client_secret_source: 'env', authenticated: true }, exitCode: 1 },
  ]
  for (const c of cases) {
    const out = hostedStatus(c.tool as never, { command: c.command, help: false }, { ...result, stdout: encode(c.data), exitCode: c.exitCode ?? 0 })
    expect(decode(out.stdout), c.tool).toEqual(c.expected)
    expect(out.exitCode).toBe(c.exitCode ?? 0)
  }
  const falcon = hostedStatus('falcon-axi', { command: 'scopes', help: false }, { ...result, stdout: encode({ scopes: [] }) })
  expect((decode(falcon.stdout) as { posture: string }).posture).toContain('Search start/stop, host usb, identity activity, identity rule create and delete, identity traffic-exclusion remove, malquery search and rtr run require exact administrator grants, and rtr run also requires native profile rtr.enabled and obeys command restrictions, while the tool\'s Restrict commands setting is on, and always for commands that handle credentials.')
  const original = { ...result, stdout: encode({ bin: '/synthetic/data', config: '/synthetic/data' }) }
  expect(hostedStatus('hybrid-axi', { command: 'hash show', help: false }, original)).toBe(original)
})

test('sanitizes prepared status calls, failed diagnostic references, and rejects truncated status output', async () => {
  const proxmox = await createProxmoxAdapter({ getCredential: async () => ({ origin: 'https://s.invalid', auth: 'api-token', tokenId: 'r@pve!a', token: 'CANARY' }) })
    .prepare(['home', '--format=json'], { id: 's', tool: 'proxmox-axi', revision: 1 })
  expect(JSON.parse(hostedStatus('proxmox-axi', proxmox.invocation, { ...result, stdout: JSON.stringify({ bin: '/s/proxmox-axi', config: '/s/c', configured: true }) }).stdout))
    .toEqual({ bin: 'artium-axi proxmox-axi', configured: true })

  const az = createAzAdapter({ getCredential: async () => ({ auth: 'secret', tenantId: azureTestTenant, clientId: '22222222-2222-4222-8222-222222222222', clientSecret: 'CANARY' }) }, '/s/w.log', new AzureTokenCache(new FakeTokenTransport()))
  const azHome = await az.prepare(['--full', 'home', '--help=false'], { id: 's', tool: 'az-axi', revision: 1 })
  expect(decode(hostedStatus('az-axi', azHome.invocation, { ...result, stdout: encode({ bin: '/s/az', sources: [{ resource: 'arm', kind: 'env', location: 'T', available: true }] }) }).stdout))
    .toEqual({ bin: 'artium-axi az-axi', sources: [{ resource: 'arm', kind: 'env', available: true }] })
  const azHelp = await az.prepare(['--full', 'home', '--help=true'], { id: 's', tool: 'az-axi', revision: 1 })
  const orig = { ...result, stdout: encode({ bin: '/s/data' }) }
  expect(hostedStatus('az-axi', azHelp.invocation, orig)).toBe(orig)

  const ado = await createAdoAdapter({ getCredential: async () => ({ org: 's', auth: 'pat', token: 'CANARY' }) }).prepare(['--full', 'home'], { id: 's', tool: 'ado-axi', revision: 1 })
  expect(decode(hostedStatus('ado-axi', ado.invocation, { ...result, stdout: encode({ bin: '/s/ado' }) }).stdout)).toEqual({ bin: 'artium-axi ado-axi' })
  const ldap = await createLdapAdapter({ getCredential: async () => ({ url: 'ldaps://d.test:636', auth: 'simple', bindDn: 'u', bindPassword: 'CANARY' }) }).prepare(['--base=s'], { id: 's', tool: 'ldap-axi', revision: 1 })
  expect(decode(hostedStatus('ldap-axi', ldap.invocation, { ...result, stdout: encode({ bin: '/s/ldap' }) }).stdout)).toEqual({ bin: 'artium-axi ldap-axi' })

  const failed = hostedStatus('vectra-axi', { command: 'auth status', help: false }, { ...result, exitCode: 1,
    stdout: encode({ secrets: { token: { file: '/s/tok' } }, error: 'Cannot read /s/tok' }), stderr: 'Cannot read /s/tok\n' })
  expect(decode(failed.stdout)).toEqual({ secrets: { token: 'file' }, error: 'Cannot read file' })
  expect(failed.stderr).toBe('Cannot read file\n')

  expect(() => hostedStatus('hybrid-axi', { command: 'home', help: false }, { ...result, stdout: 'bin: /s/', truncated: { stdout: true, stderr: false } }))
    .toThrow(expect.objectContaining({ code: 'INVALID_RESPONSE' }))
  expect(() => hostedStatus('vectra-axi', { command: 'auth status', help: false }, { ...result, stdout: encode({ status: 'x' }), stderr: '/s/', truncated: { stdout: false, stderr: true } }))
    .toThrow(expect.objectContaining({ code: 'INVALID_RESPONSE' }))
})
