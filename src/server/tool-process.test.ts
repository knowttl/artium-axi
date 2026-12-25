import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { toolSchema } from '../shared/cli-api.js'
import { createUnifiAdapter } from './adapters/standard.js'
import { Runner } from './runner/runner.js'
import { toolPaths } from './config.js'
import { execToolSync, forkTool, hostedMarker, importTool, spawnTool } from './tool-process.js'

const print = (name: string) => `process.stdout.write(String(process.env[${JSON.stringify(name)}]))`
let directory: string, runner: Runner
beforeAll(async () => { directory = mkdtempSync(join(tmpdir(), 'artium-tool-process-')); runner = await Runner.create(join(directory, 'calls')) })
afterAll(async () => { await runner.shutdown(); rmSync(directory, { recursive: true, force: true }) })

test('every tool has a hosted marker with the prefix of its other variables', () => {
  expect(Object.fromEntries(toolSchema.options.map(tool => [tool, hostedMarker(tool)]))).toEqual({
    'falcon-axi': 'FALCON_AXI_HOSTED', 'vectra-axi': 'VECTRA_AXI_HOSTED', 'az-axi': 'AZ_AXI_HOSTED', 'mg-axi': 'MG_AXI_HOSTED', 'ldap-axi': 'LDAP_AXI_HOSTED',
    'ado-axi': 'ADO_AXI_HOSTED', 'awx-axi': 'AWX_AXI_HOSTED', 'tenable-axi': 'TENABLE_AXI_HOSTED', 'hybrid-axi': 'HYBRID_AXI_HOSTED', 'checkpoint-axi': 'CHECKPOINT_AXI_HOSTED',
    'beyondtrust-axi': 'BEYONDTRUST_AXI_HOSTED', 'gh-axi': 'GH_AXI_HOSTED', 'unifi-axi': 'UNIFI_AXI_HOSTED', 'proxmox-axi': 'PROXMOX_AXI_HOSTED', 'technitium-axi': 'TECHNITIUM_AXI_HOSTED',
    'shodan-axi': 'SHODAN_AXI_HOSTED', 'gitea-axi': 'GITEA_AXI_HOSTED', 'kubernetes-axi': 'KUBERNETES_AXI_HOSTED', 'ssh-axi': 'SSH_AXI_HOSTED', 'ha-axi': 'HA_AXI_HOSTED', 'rest-axi': 'REST_AXI_HOSTED',
  })
})

test('a spawned, forked or synchronously run tool sees its marker as 1, even when the environment it is given sets it otherwise', async () => {
  const env = { PATH: process.env.PATH, TECHNITIUM_AXI_HOSTED: '0' }
  const child = spawnTool('technitium-axi', process.execPath, ['-e', print('TECHNITIUM_AXI_HOSTED')], { env }), out: Buffer[] = []
  child.stdout.on('data', (b: Buffer) => out.push(b)); await once(child, 'close')
  expect(Buffer.concat(out).toString()).toBe('1')
  const worker = join(directory, 'worker.cjs'); writeFileSync(worker, print('SSH_AXI_HOSTED'))
  const forked = forkTool('ssh-axi', worker, [], { env: { SSH_AXI_HOSTED: '' }, stdio: ['ignore', 'pipe', 'pipe', 'ipc'] }), forkOut: Buffer[] = []
  forked.stdout!.on('data', (b: Buffer) => forkOut.push(b))
  await once(forked, 'close')
  expect(Buffer.concat(forkOut).toString()).toBe('1')
  expect(execToolSync('shodan-axi', process.execPath, ['-e', print('SHODAN_AXI_HOSTED')], { env: {}, encoding: 'utf8' })).toBe('1')
})

test('a runner call gets the marker of the tool it runs, which its environment cannot remove or change', async () => {
  for (const value of ['0', 'false', '']) {
    const result = await runner.run('unifi-axi', 'synthetic-user', process.execPath, ['-e', print('UNIFI_AXI_HOSTED')], { UNIFI_AXI_HOSTED: value }, [])
    expect(result.stdout).toBe('1')
  }
  expect((await runner.run('hybrid-axi', 'synthetic-user', process.execPath, ['-e', print('UNIFI_AXI_HOSTED')], {}, [])).stdout).toBe('undefined')
})

// unifi-axi reads UNIFI_AXI_HOSTED to refuse setup and --secret-output, and Artium refuses both before the tool starts. From 0.2 the marker also keeps the 0.1 write default, and from 0.2.3 it keeps hidden what 0.1 hid, which test/pin-parity/unifi-axi.test.ts compares.
test('the unifi-axi setup and secret export branches that read the marker are refused before any process starts', async () => {
  const unifi = createUnifiAdapter({ getCredential: async () => { throw new Error('no credential is read') } }), ref = { id: 'synthetic', tool: 'unifi-axi' as const, revision: 1 }
  await expect(unifi.prepare(['setup'], ref)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  for (const args of [['config', 'show', '--secret-output', '/tmp/synthetic'], ['wifi', 'broadcast', 'create', '--secret-output=/tmp/synthetic']])
    await expect(unifi.prepare(args, ref)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
})

// shodan-axi decides about scans by its marker alone, so this pinned function shows whether code loaded into the server follows the hosted rules.
test('tool code loaded into the server follows the hosted rules, even when the server environment sets the marker otherwise', async () => {
  const previous = toolPaths['shodan-axi'], marker = process.env.SHODAN_AXI_HOSTED
  Object.assign(toolPaths, { 'shodan-axi': join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi/bin/shodan-axi.js') })
  type HostedWrites = { hostedWriteBudget: (words: string[], flags: Map<string, string | boolean>, credentials: () => Promise<never>) => Promise<unknown> }
  try {
    for (const value of [undefined, '0', 'false']) {
      if (value === undefined) delete process.env.SHODAN_AXI_HOSTED; else process.env.SHODAN_AXI_HOSTED = value
      const { hostedWriteBudget } = await importTool<HostedWrites>('shodan-axi', 'dist/hosted-writes.js')
      for (const [words, operation] of [[['scan', 'submit', '192.0.2.1'], 'OP-009'], [['scan', 'internet', '443', 'https'], 'OP-010']] as const)
        await expect(hostedWriteBudget([...words], new Map<string, string | boolean>([['--allow-operation', operation], ['--scan-credit-budget', '1'], ['--accept-unknown-cost', true]]), async () => { throw new Error('no credential is read') })).rejects.toMatchObject({ code: 'INVALID_INPUT', message: 'This write is not approved for hosted execution' })
    }
  } finally {
    Object.assign(toolPaths, { 'shodan-axi': previous })
    if (marker === undefined) delete process.env.SHODAN_AXI_HOSTED; else process.env.SHODAN_AXI_HOSTED = marker
  }
})
