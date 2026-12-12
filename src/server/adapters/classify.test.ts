import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, expect, test } from 'vitest'
import { createAdoAdapter } from './ado.js'
import { createAwxAdapter } from './awx.js'
import { createAzAdapter } from './az.js'
import { createBeyondtrustAdapter } from './beyondtrust.js'
import { createCheckpointAdapter } from './checkpoint.js'
import { createHybridAdapter } from './hybrid.js'
import { createFalconAdapter } from './falcon.js'
import { createGiteaAdapter } from './gitea.js'
import { createProxmoxAdapter } from './proxmox.js'
import { createTechnitiumAdapter } from './technitium.js'
import { createTenableAdapter } from './tenable.js'
import { createUnifiAdapter } from './unifi.js'
import { createGhAdapter } from './gh.js'
import { createKubernetesAdapter } from './kubernetes.js'
import { createLdapAdapter } from './ldap.js'
import { createMgAdapter } from './mg.js'
import { createSshAdapter } from './ssh.js'
import { createVectraAdapter } from './vectra.js'
import { openStore } from '../store/db.js'
import { EnvironmentKeyProvider } from '../store/key-provider.js'
import { SshHosts } from '../store/ssh-hosts.js'

const source = { getCredential: async () => ({}) }
const log = '/tmp/synthetic-classifier.log'
const directory = mkdtempSync(join(tmpdir(), 'artium-classifier-'))
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const db = openStore(join(directory, 'data.db'), provider)
const adapters = [createAwxAdapter(source), createAzAdapter(source, log), createBeyondtrustAdapter(source, log),
  createCheckpointAdapter(source, log), createHybridAdapter(source, log), createFalconAdapter(source, log),
  createGiteaAdapter(source, log), createProxmoxAdapter(source, log), createTechnitiumAdapter(source, log),
  createTenableAdapter(source, log), createUnifiAdapter(source, log), createAdoAdapter(source), createGhAdapter(source),
  await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js')),
  createLdapAdapter(source), createMgAdapter(source, log), createVectraAdapter(source, log),
  createSshAdapter(new SshHosts(db, provider), log, join(process.cwd(), 'tools/node_modules/@knowttl/ssh-axi/dist/hosted.js'))]
const byName = (name: string) => adapters.find(a => a.name === name)!
afterAll(() => { db.close(); rmSync(directory, { recursive: true, force: true }) })

type Route = { command: string, effect?: string, canonicalCommand?: string }

test('every adapter inventory command matches its reviewed classification', () => {
  for (const adapter of adapters) {
    const inv = JSON.parse(readFileSync(new URL(`../../../tools/inventories/${adapter.name}.json`, import.meta.url), 'utf8')) as {
      commands: Route[], writeCommands?: Route[], workflows?: Route[], managedCommands?: Route[], streamCommands?: Route[]
    }
    for (const route of [...inv.commands, ...(inv.writeCommands ?? []), ...(inv.workflows ?? []), ...(inv.managedCommands ?? []), ...(inv.streamCommands ?? [])]) {
      const reviewedRead = adapter.name === 'ldap-axi' || adapter.name === 'technitium-axi' && route.command === 'dns-client resolve'
      const effect = !inv.workflows?.includes(route) && (reviewedRead || route.effect === 'read' || route.effect === 'local') ? 'read' : 'write'
      const canonical = route.canonicalCommand ?? (route.command || 'home')
      const got = adapter.classify(route.command ? route.command.split(' ') : [])
      if (['mg-axi', 'vectra-axi'].includes(adapter.name)) expect(got.command, `${adapter.name} ${route.command}`).toBe(canonical)
      else expect(got, `${adapter.name} ${route.command}`).toEqual({ command: canonical, effect })
    }
  }
})

test('version flags, top-level/group help, and unknown commands fail closed as write', () => {
  for (const adapter of adapters) {
    expect(adapter.classify(['synthetic-unknown']).effect, adapter.name).toBe('write')
    expect(adapter.classify(['synthetic-unknown', '--help']).effect, adapter.name).toBe('write')
  }
  for (const tool of ['awx-axi', 'az-axi', 'falcon-axi', 'gh-axi', 'gitea-axi', 'proxmox-axi', 'ssh-axi', 'unifi-axi', 'vectra-axi']) {
    expect(byName(tool).classify(['--version'])).toEqual({ command: 'version', effect: 'read' })
  }
  expect(byName('ado-axi').classify(['-v'])).toEqual({ command: 'version', effect: 'read' })
  expect(byName('gh-axi').classify(['--help'])).toEqual({ command: 'help', effect: 'read' })
  for (const [tool, args, cmd] of [
    ['awx-axi', ['job', '--help'], 'job'], ['falcon-axi', ['detection', '--help'], 'detection'],
    ['gitea-axi', ['repo', '--help'], 'repo'], ['proxmox-axi', ['stream', '--json', '--help'], 'stream'],
    ['kubernetes-axi', ['--json', 'workspace', '--help'], 'workspace'],
  ] as const) expect(byName(tool).classify([...args])).toEqual({ command: cmd, effect: 'read' })
  for (const [tool, args] of [
    ['vectra-axi', ['detection', 'list', '--synthetic-unknown']], ['ssh-axi', ['connection', 'synthetic-unknown']],
    ['proxmox-axi', ['stream', '--', 'synthetic-unknown']], ['kubernetes-axi', ['session', 'synthetic-unknown']],
  ] as const) expect(byName(tool).classify([...args])).toEqual({ command: 'unknown', effect: 'write' })
})

test('raw API, SSH, Proxmox, Kubernetes, and Gitea method/flag classifications', () => {
  for (const [tool, args, command, effect] of [
    ['gh-axi', ['api', 'repos/s/s'], 'api', 'read'], ['ado-axi', ['api', 'POST', '_apis/projects', '--body', '{}'], 'api', 'write'],
    ['ado-axi', ['api', '_apis/projects', '--method', 'POST', '--body', '{}', '--help'], 'api', 'write'],
    ['mg-axi', ['api', 'get', '/users'], 'api get', 'read'], ['mg-axi', ['api', 'delete', '/users/s'], 'api delete', 'write'],
    ['vectra-axi', ['api', 'post', '/api/v2.5/detections/42/notes', '--body', '{}'], 'api post', 'write'],
    ['tenable-axi', ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags'], 'raw write', 'write'],
    ['falcon-axi', ['raw', 'get', '--path', '/s/v1'], 'raw get', 'read'], ['falcon-axi', ['raw', 'write', '--method', 'POST', '--path', '/s/v1'], 'raw write', 'write'],
    ['awx-axi', ['api', 'get', 'jobs/'], 'api get', 'read'], ['awx-axi', ['api', 'delete', 'jobs/1/cancel/'], 'api delete', 'write'],
    ['ssh-axi', ['connection', 'open', 's'], 'connection open', 'read'], ['ssh-axi', ['exec', 's', '--command', 'true', '--confirm'], 'exec', 'write'],
    ['proxmox-axi', ['stream', 'limits', '--json'], 'stream limits', 'read'],
    ['kubernetes-axi', ['workspace', 'create', '/s'], 'workspace create', 'write'], ['kubernetes-axi', ['session', 'list'], 'session list', 'read'],
  ] as const) expect(byName(tool).classify([...args])).toEqual({ command, effect })

  const az = byName('az-axi')
  expect(az.rawApi).toMatchObject({ commands: ['api'], writes: true })
  expect(az.rawApi!.effect!(['api', 'POST', '/v1.0/directoryObjects/getByIds', '--resource=graph'])).toBe('read')
  expect(az.rawApi!.effect!(['api', 'POST', '/v1.0/users', '--resource=graph'])).toBe('write')

  const gitea = byName('gitea-axi')
  expect(gitea.classify(['api', '--json', 'repos/example/project/actions/secrets/name', '-XPUT', '--input', '-'], { stdin: '{}' })).toEqual({ command: 'api', effect: 'write' })
  expect(gitea.classify(['api', '--json', 'repos/e/p/issues', '--method=GET'])).toEqual({ command: 'api', effect: 'read' })

  expect(byName('gh-axi').classify(['-R', 's/r', 'issue', 'list'])).toEqual({ command: 'issue list', effect: 'read' })
  expect(byName('ado-axi').classify(['wi', 'view', '42'])).toEqual({ command: 'work-item get', effect: 'read' })
  expect(byName('kubernetes-axi').classify(['native', '--', 'get', '-n', 's', 'pods'])).toEqual({ command: 'native -- get', effect: 'read' })
})
