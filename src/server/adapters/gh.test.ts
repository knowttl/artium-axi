import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { decode, encode } from '@toon-format/toon'
import { expect, test, vi } from 'vitest'
import inventory from '../../../tools/inventories/gh-axi.json' with { type: 'json' }
import { createGhAdapter, ghCredentialSchema, ghProfile, ghWritePolicy } from './gh.js'
import { Runner } from '../runner/runner.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { prepareRunJournal } from './run-journal.js'
import { rewriteSuggestions } from '../../cli/rewrite.js'
import { hostedStatus } from './hosted-status.js'

const reference = { id: 'synthetic-github', tool: 'gh-axi' as const, revision: 1 }
const credential = { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }
const adapter = createGhAdapter({ getCredential: async () => credential })
const baseResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 },
  timedOut: false, truncated: { stdout: false, stderr: false } }

test('every upstream subcommand is either admitted or deliberately blocked', () => {
  const admitted = new Set(inventory.commands.map(r => r.command))
  const blocked = inventory.adapterBoundary.blockedCommands
  const isBlocked = (cmd: string) => blocked.some(p => cmd === p || cmd.startsWith(p + ' '))
  expect(inventory.upstreamCommands.filter(c => !admitted.has(c) && !isBlocked(c))).toEqual([])
  expect(inventory.upstreamCommands.filter(c => admitted.has(c) && isBlocked(c))).toEqual([])
})

test('refuses unsafe/blocked/dashboard/ineffective-repo args before credential retrieval', async () => {
  const getCredential = vi.fn()
  const isolated = createGhAdapter({ getCredential })
  for (const args of [
    ['issue', 'create'], ['issue', 'delete', '1'], ['secret', 'set', 'NAME'], ['setup'], ['pr', 'checkout', '1'],
    ['api', '/user', '--hostname', 'other.example'], ['api', '/user', '--header=Authorization:other'],
    ['api', 'POST', '/repos/canary/repo'], ['api', 'graphql'], ['api', '/%67raphql'], ['api', '/repos/../graphql'],
    ['issue', 'list', '-R', 'other.example/canary/repo'], ['issue', 'list', '-R', 'canary/repo', '--search=urgent'],
    ['repo', 'view'], ['repo', 'list', '-R', 'canary/repo'], ['api', '/user', '--repo=canary/repo'],
    [], ['home'], ['home', '--help'],
  ]) await expect(isolated.prepare(args, reference)).rejects.toThrow()
  await expect(isolated.prepare(['api', '/user'], reference, { stdin: '' })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()
  expect((await adapter.prepare(['repo', 'view', '-R', 'canary/repo'], reference)).args).toEqual(['repo', 'view', '--repo=canary/repo'])
})

test('injects private GH_TOKEN vs GH_ENTERPRISE_TOKEN, validates credentials, and exposes trust endpoints', async () => {
  for (const [origin, envName, host] of [
    ['https://github.com', 'GH_TOKEN', 'github.com'],
    ['https://github.example:8443', 'GH_ENTERPRISE_TOKEN', 'github.example:8443'],
  ] as const) {
    const call = await createGhAdapter({ getCredential: async () => ({ ...credential, origin }) }).prepare(['api', '/rate_limit'], reference)
    expect(call.environment[envName]).toBe(credential.token)
    expect(call.environment[envName === 'GH_TOKEN' ? 'GH_ENTERPRISE_TOKEN' : 'GH_TOKEN']).toBeUndefined()
    expect(call.environment).toMatchObject({ GH_HOST: host, GH_TELEMETRY: '0', GH_PROMPT_DISABLED: '1', GOMEMLIMIT: '256MiB' })
    expect(call.secrets).toEqual([credential.token])
    expect(await (await prepareRunJournal(call.environment, 'gh-axi', call.effect)).action(true)).toBe('read')
  }
  expect(ghCredentialSchema.safeParse({ ...credential, token: 'ghp_CANARY' }).success).toBe(true)
  expect(ghProfile.metadata(credential)).toEqual({ origin: credential.origin, auth: 'token' })
  for (const bad of [{ ...credential, token: 'gho_CANARY' }, { ...credential, origin: 'http://github.example' }, { ...credential, origin: 'https://github.example/api/v3' }, { ...credential, allowWrites: true }]) {
    expect(ghCredentialSchema.safeParse(bad).success).toBe(false)
  }
  expect(toolEndpoints('gh-axi', credential).map(u => u.href)).toEqual(['https://github.com/', 'https://api.github.com/'])
  expect(toolEndpoints('gh-axi', { origin: 'https://github.example:8443' }).map(u => u.href)).toEqual(['https://github.example:8443/', 'https://github.example:8443/api/v3'])
  expect(() => ghWritePolicy.update({}, { enabled: true, expectedRevision: 1 })).toThrow()
})

test('hostedStatus replaces upstream auth diagnostics, filters suggestion blocks, and preserves API resource data', async () => {
  const errDoc = encode({ error: 'gh: Bad credentials (HTTP 401)', code: 'AUTH_REQUIRED' }) + '\nhelp[1]:\n  Run gh auth login'
  const managed = hostedStatus('gh-axi', { command: 'api', help: false }, { ...baseResult, exitCode: 1, stdout: errDoc }).stdout
  expect(decode(managed)).toMatchObject({ code: 'AUTH_REQUIRED', help: [expect.stringContaining('administrator to reconnect')] })
  expect(managed).not.toContain('gh auth')
  const apiCall = await adapter.prepare(['api', '/repos/canary/repo/issues/1', '--jq', '.body'], reference)
  const rawBody = JSON.stringify({ code: 'FORBIDDEN', error: 'resource data', help: ['gh auth login'] })
  expect(rewriteSuggestions(hostedStatus('gh-axi', apiCall.invocation, { ...baseResult, stdout: rawBody }).stdout, 'gh-axi')).toBe(rawBody)
  const block = 'data: first\nhelp[2]:\n  Run `gh-axi pr view 1 -R canary/repo`\n  Run `gh-axi pr merge 1 -R canary/repo`\n'
  const filtered = hostedStatus('gh-axi', { command: 'pr view', help: false }, { ...baseResult, stdout: block }).stdout
  expect(filtered).toContain('artium-axi gh-axi pr view 1 -R canary/repo')
  expect(filtered).not.toContain('pr merge')
})

test('Go trust boundary refuses strict pins and pinned gh-axi runs through real runner with secret isolation', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'artium-gh-'))
  const fake = join(dir, 'gh.ts')
  writeFileSync(fake, readFileSync('test/fixtures/fake-gh.ts', 'utf8').replace('#!/usr/bin/env node', `#!${process.execPath}`))
  chmodSync(fake, 0o755)
  const runner = await Runner.create(join(dir, 'calls'))
  try {
    await expect(runner.run('gh-axi', 'synthetic-user', process.execPath, ['-e', 'process.exit(0)'], {}, [], {
      systemCaBundle: { endpoint: 'https://github.example/', transport: 'kubectl' },
      credentialTrust: [{ endpoint: 'https://github.example/', pem: 'p', fingerprint: 'f', leafFingerprint: 'l', mode: 'pin' }],
    })).rejects.toMatchObject({ code: 'INVALID_INPUT' })
    const call = await createGhAdapter({ getCredential: async () => ({ ...credential, origin: 'https://github.example' }) }).prepare(['api', '/rate_limit'], reference)
    const res = await runner.run('gh-axi', 'synthetic-user', process.execPath, [resolve('tools/node_modules/gh-axi/dist/bin/gh-axi.js'), ...call.args],
      { ...call.environment, GH_BIN: fake }, call.secrets, call.limits, {}, call.files)
    expect(res.exitCode, res.stdout + res.stderr).toBe(0)
    expect(decode(res.stdout)).toMatchObject({ remaining: 4999, host: 'github.example', tokenPresent: true, telemetry: '0', ambientAbsent: true })
    expect(res.stdout + res.stderr).not.toContain(credential.token)
    expect(readdirSync(join(dir, 'calls'))).toEqual([])
  } finally { await runner.shutdown(); rmSync(dir, { recursive: true, force: true }) }
})
