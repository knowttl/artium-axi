import { spawn } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { closeSharedFakeService, enableSharedFakeService, withFakeService } from './fake-service/fixture.js'

function runChild(command: string, args: string[], env: NodeJS.ProcessEnv, timeout = 20_000) {
  return new Promise<{ status: number | null, stdout: string, stderr: string, error?: Error }>(resolve => {
    const child = spawn(command, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      child.kill('SIGKILL')
      resolve({ status: null, stdout, stderr, error: new Error('Child process timed out') })
    }, timeout)
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('error', error => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ status: null, stdout, stderr, error })
    })
    child.on('close', status => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ status, stdout, stderr })
    })
  })
}

beforeAll(() => { enableSharedFakeService() })
afterAll(async () => { await closeSharedFakeService() })

test('fake HTTPS service trusts only its test CA and records ambiguous mutations', async () => {
  await withFakeService(async ({ port, send }) => {
    await expect(send('/', 'GET', false)).rejects.toThrow()
    expect(JSON.parse(await send('/'))).toEqual({ value: [] })
    expect(JSON.parse(await send('/synthetic', 'PATCH')).error.code).toBe('SyntheticAmbiguousWrite')
    expect(JSON.parse(await send('/__evidence'))).toEqual({ mutations: 1, requests: [
      { method: 'GET', host: `localhost:${port}`, path: '/', canaryReceived: true },
      { method: 'PATCH', host: `localhost:${port}`, path: '/synthetic', canaryReceived: true },
    ] })
  })
})

test.each([
  [false, '42', [], 1, 0, 'WRITES_DISABLED', false],
  [true, '42', [], 0, 0, 'current:', false],
  [true, '42', ['--execute', '--confirm', 'detection 42'], 0, 1, 'audit:', true],
  [true, '43', ['--execute', '--confirm', 'detection 43'], 1, 1, 'error:', true],
] as const)('Vectra native gates: writes %s, target %s, execution %j', async (enabled, id, execution, status, mutations, output, logged) => {
  await withFakeService(async ({ directory, port, send }) => {
    const root = fileURLToPath(new URL('../', import.meta.url))
    const config = join(directory, 'profile.json')
    const log = join(directory, 'writes.log')
    writeFileSync(config, JSON.stringify({ version: 1, defaultProfile: 'synthetic', profiles: { synthetic: {
      kind: 'qux', origin: `https://localhost:${port}`, apiVersion: '2.5', auth: 'token',
      token: { env: 'CANARY_TOKEN' }, caBundle: join(directory, 'ca.crt'),
      ...(enabled ? { writes: { allowWrites: true, operations: ['qux.detection.tag.set'] } } : {}),
    } } }), { mode: 0o600 })
    const result = await runChild(process.execPath, [join(root, 'tools/node_modules/@knowttl/vectra-axi/bin/vectra-axi.js'),
      'detection', 'tag', 'set', '--config', config, '--id', id, '--tags', 'synthetic', ...execution], {
      HOME: directory, PATH: process.env.PATH, CANARY_TOKEN: 'CANARY-synthetic', VECTRA_AXI_WRITE_LOG: log,
    })
    expect(result.error).toBeUndefined()
    expect(result.status, result.stdout + result.stderr).toBe(status)
    const evidence = JSON.parse(await send('/__evidence'))
    expect(evidence.mutations).toBe(mutations)
    expect(result.stdout).toContain(output)
    expect(existsSync(log)).toBe(logged)
  })
})
