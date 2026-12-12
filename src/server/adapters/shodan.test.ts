import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { encode } from '@toon-format/toon'
import { toolPaths } from '../config.js'
import { createShodanAdapter, shodanProfile } from './shodan.js'
import { inspectShodanStream } from './shodan-stream.js'
import { delegatedCommands, resolveDelegatedCommand } from '../auth/delegations.js'

const reference = { id: 'synthetic-credential', tool: 'shodan-axi' as const, revision: 1 }
const credential = { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }
const previousPath = toolPaths['shodan-axi']
beforeEach(() => { Object.assign(toolPaths, { 'shodan-axi': join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi/bin/shodan-axi.js') }) })
afterEach(() => { Object.assign(toolPaths, { 'shodan-axi': previousPath }) })

test('delegation discovers reviewed reads, supports exact commands, and rejects doctor', () => {
  const adapter = createShodanAdapter({ getCredential: async () => { throw new Error('credential accessed') } })
  expect(resolveDelegatedCommand('version', adapter)).toBe('version')
  expect(delegatedCommands(JSON.stringify({ tools: [{ tool: 'shodan-axi', commands: ['host', 'search'] }] }), true, adapter)).toEqual(['host', 'search'])
  expect(delegatedCommands(JSON.stringify({ tools: [{ tool: 'shodan-axi' }] }), true, adapter)).toContain('host')
  expect(() => resolveDelegatedCommand('doctor', adapter)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  expect(adapter.classify(['host', '192.0.2.1'])).toEqual({ command: 'host', effect: 'read' })
  expect(adapter.classify(['search', 'port:443', '--allow-operation', 'OP-003', '--query-credit-budget', '1'])).toEqual({ command: 'search', effect: 'read' })
})

test.each([
  ['host', 'search'], ['profile', 'set', 'other', '--env', 'KEY'], ['info', '--origin=https://example.invalid'],
  ['stream'], ['scan', 'submit', '192.0.2.1'], ['alert', 'create', 'synthetic', '192.0.2.1'],
  ['data', 'download', 'synthetic', 'file'], ['doctor'], ['doctor', '--help'],
])('disallowed arguments %j are refused before reading the credential', async (...args) => {
  const adapter = createShodanAdapter({ getCredential: async () => { throw new Error('credential accessed') } })
  await expect(adapter.prepare(args, reference)).rejects.toMatchObject({ code: expect.stringMatching(/^(INVALID_INPUT|FLAG_BLOCKED)$/) })
})

test('host success validation accepts >1 MiB JSON/TOON and rejects invalid output', async () => {
  const adapter = createShodanAdapter({ getCredential: async () => credential })
  const call = await adapter.prepare(['host', '192.0.2.1'], reference)
  const value = { host: { ip_str: '192.0.2.1', ports: [443], data: [] },
    banners: [{ ip_str: '192.0.2.1', port: 443, transport: 'tcp', timestamp: '2026-01-01T00:00:00', data: 'x'.repeat(2 * 1024 * 1024) }], historyRequested: true }
  expect(() => call.limits.validateOutput!(JSON.stringify(value))).not.toThrow()
  expect(() => call.limits.validateOutput!(encode(value))).not.toThrow()
  for (const bad of ['{', '{}', '{"error":{"code":"REQUEST_FAILED"}}']) expect(() => call.limits.validateOutput!(bad)).toThrow()
})

test.each([
  { auth: 'none', origin: 'https://api.shodan.io', apiKey: 'key' },
  { auth: 'api-key', origin: 'https://example.invalid', apiKey: 'key' },
  { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'key', streamOrigin: 'https://example.invalid' },
])('host credential policy rejects unapproved authentication and origins', bad => {
  expect(shodanProfile.credentialSchema.safeParse(bad).success).toBe(false)
})

test('stream planner accepts valid stream operation and rejects invalid operation/selector', async () => {
  const base = { operation: 'OP-047', selector: { flag: '--asn', value: 'AS64496' },
    bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 5000 }, limits: {}, acceptUnknownCost: true as const }
  await expect(inspectShodanStream(base)).resolves.toContain('--asn')
  for (const bad of [{ ...base, operation: 'OP-048' }, { ...base, selector: { flag: '--asn', value: 'invalid' } }, { ...base, selector: { flag: '--config', value: '/tmp/c' } }]) {
    await expect(inspectShodanStream(bad)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  }
})
