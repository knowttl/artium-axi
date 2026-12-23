import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, expect, test } from 'vitest'
import { toolManifests } from '../../shared/tool-manifests.js'
import { createAdoAdapter } from '../adapters/ado.js'
import { createAwxAdapter } from '../adapters/awx.js'
import { createAzAdapter } from '../adapters/az.js'
import { createBeyondtrustAdapter } from '../adapters/beyondtrust.js'
import { createCheckpointAdapter } from '../adapters/checkpoint.js'
import { createFalconAdapter } from '../adapters/falcon.js'
import { createGhAdapter } from '../adapters/gh.js'
import { createGiteaAdapter } from '../adapters/gitea.js'
import { createHaAdapter } from '../adapters/ha.js'
import { createHybridAdapter } from '../adapters/hybrid.js'
import { createKubernetesAdapter } from '../adapters/kubernetes.js'
import { createLdapAdapter } from '../adapters/ldap.js'
import { createMgAdapter } from '../adapters/mg.js'
import { createProxmoxAdapter } from '../adapters/proxmox.js'
import { createRestAdapter } from '../adapters/rest.js'
import { createShodanAdapter } from '../adapters/shodan.js'
import { createSshAdapter } from '../adapters/ssh.js'
import { createTechnitiumAdapter } from '../adapters/technitium.js'
import { createTenableAdapter } from '../adapters/tenable.js'
import { createUnifiAdapter } from '../adapters/unifi.js'
import { createVectraAdapter } from '../adapters/vectra.js'
import type { Adapter } from '../adapters/types.js'
import type { RunnerInput } from '../runner/input.js'
import { requestsWrite } from '../runner/run.js'
import { allCommands, commandEffects, delegatedCommands } from './delegations.js'

const tmp = mkdtempSync(join(tmpdir(), 'artium-command-effects-')), log = join(tmp, 'writes.log')
afterAll(() => rmSync(tmp, { recursive: true, force: true }))
const source = { getCredential: async () => ({}) } as never
const adapters: Adapter<unknown>[] = [
  createAdoAdapter(source), createAwxAdapter(source), createAzAdapter(source, log), createBeyondtrustAdapter(source, log), createCheckpointAdapter(source, log),
  createFalconAdapter(source, log), createGhAdapter(source), createGiteaAdapter(source, log), createHaAdapter(source, log), createHybridAdapter(source, log),
  await createKubernetesAdapter(source), createLdapAdapter(source), createMgAdapter(source, log), createProxmoxAdapter(source, log),
  createRestAdapter({} as never, {} as never, {}, source), createShodanAdapter(source), createSshAdapter({} as never, log), createTechnitiumAdapter(source, log),
  createTenableAdapter(source, log), createUnifiAdapter(source, log), createVectraAdapter(source, log),
]

type Route = { command: string, flags?: Record<string, unknown> }
const routesOf = (tool: Adapter<unknown>['name']) => { const m = toolManifests[tool] as { commands: Route[], writeCommands?: Route[], workflows?: Route[], managedCommands?: Route[], streamCommands?: Route[] }; return [...m.commands, ...m.writeCommands ?? [], ...m.workflows ?? [], ...m.managedCommands ?? [], ...m.streamCommands ?? []] }
const upload = (content: string) => ({ files: [{ name: 'x', contentBase64: Buffer.from(content).toString('base64') }] })
const inputs: (RunnerInput | undefined)[] = [undefined, upload('x'), upload('{"parameters":{"import":true,"method":"POST"}}'), { stdin: '{}' }]
const effectFlags = ['--execute', '--confirm', '--yes', '--dry-run', '--force', '--write', '--apply']
const extra = [['POST'], ['DELETE'], ['PATCH'], ['mutation { x }'], ['-'], ['--method', 'POST'], ['--method=DELETE'], ['-X', 'DELETE'], ['--body', '{}'], ['--body-file', 'x'], ['--payload-file', 'x'], ['--input', 'x'], ['--query', 'mutation { x }']]

// A form the server classifies as unknown is not attributed to the command and is gated as a write, so it cannot be mislabelled as a read.
const serverWrite = requestsWrite
const accepted = (a: Adapter<unknown>, args: readonly string[], input?: RunnerInput) => { try { a.validateArgs(args, input); return true } catch { return false } }

function writeForms(a: Adapter<unknown>, command: string): string[] {
  const words = command.split(' '), flags = Object.entries(routesOf(a.name).find(r => r.command === command)?.flags ?? {})
  const forms: string[][] = [[], ['--help'], ...extra, ...effectFlags.map(f => [f]), ...flags.flatMap(([n, kind]) => kind === 'boolean' ? [[`--${n}`]] : [[`--${n}`, 'x'], [`--${n}=x`], [`--${n}`, 'POST'], [`--${n}`, 'mutation M { x }'], [`--${n}=mutation { x }`]])]
  for (const [n, kind] of flags) for (const e of effectFlags) forms.push(kind === 'boolean' ? [`--${n}`, e] : [`--${n}`, 'x', e])
  const found: string[] = []
  for (const tail of forms) for (const extraPos of [[], ['x'], ['x', 'y']]) for (const input of inputs) {
    const args = [...words, ...extraPos, ...tail]
    if (accepted(a, args, input) && a.classify(args, input).command !== 'unknown' && serverWrite(a, args, input)) found.push(`${args.join(' ')}${input ? ` ${JSON.stringify(Object.keys(input))}` : ''}`)
  }
  return found
}

test('every adapter declares argument-dependent commands and every tool has an adapter', () => {
  expect(adapters.map(a => a.name).sort()).toEqual(Object.keys(toolManifests).sort())
  for (const a of adapters) expect(a.argumentDependentCommands === 'all' || Array.isArray(a.argumentDependentCommands)).toBe(true)
})

test.each(adapters.map(a => [a.name, a] as const))('%s: no accepted form of a command reported read-only is a write', (_name, a) => {
  const effects = commandEffects(a, allCommands(a)), violations = effects.filter(e => e.readOnly).flatMap(e => writeForms(a, e.command))
  expect(violations).toEqual([])
  expect(effects.length).toBeGreaterThan(0)
}, 120_000)

test('known argument-dependent and passthrough commands are never reported read-only', () => {
  const known: [string, string][] = [['gitea-axi', 'api'], ['falcon-axi', 'identity graphql'], ['falcon-axi', 'raw get'], ['falcon-axi', 'raw write'], ['ha-axi', 'states set'], ['ha-axi', 'api'], ['ha-axi', 'ws'],
    ['ado-axi', 'api'], ['az-axi', 'api'], ['mg-axi', 'api post'], ['mg-axi', 'api get'], ['technitium-axi', 'dns-client resolve'], ['rest-axi', 'call'], ['tenable-axi', 'raw write'], ['tenable-axi', 'raw get'],
    ['gh-axi', 'api'], ['ssh-axi', 'exec'], ['vectra-axi', 'api get'], ['hybrid-axi', 'api get'], ['awx-axi', 'api get']]
  for (const [tool, command] of known) {
    const a = adapters.find(x => x.name === tool)!
    expect(commandEffects(a, [command])[0], `${tool} ${command}`).toMatchObject({ command, readOnly: false })
  }
})

test('static routes, explicit read sets and unknown commands', () => {
  const effect = (tool: string, command: string) => commandEffects(adapters.find(a => a.name === tool)!, [command])[0]
  expect(effect('gitea-axi', 'repo list')).toEqual({ command: 'repo list', readOnly: true })
  expect(effect('mg-axi', 'entra user list')).toEqual({ command: 'entra user list', readOnly: true })
  expect(effect('vectra-axi', 'host list')).toEqual({ command: 'host list', readOnly: true })
  expect(effect('ha-axi', 'states list')).toEqual({ command: 'states list', readOnly: true })
  expect(effect('gitea-axi', 'no such command')).toEqual({ command: 'no such command', readOnly: false })
  const az = adapters.find(a => a.name === 'az-axi')!, destructive = commandEffects(az, allCommands(az)).filter(e => e.destructive)
  expect(destructive.length).toBeGreaterThan(0)
  for (const e of destructive) expect(e.readOnly).toBe(false)
  expect(adapters.filter(a => a.name !== 'az-axi').flatMap(a => commandEffects(a, allCommands(a)).filter(e => e.destructive))).toEqual([])
})

// ado-axi api, gitea-axi api, falcon-axi identity graphql and rest-axi call flip nothing here because passthrough, raw-API or unknown-classification
// rules already report them false. Their declarations are kept because each wrapper does change the effect from arguments, so the report stays
// false if those other rules change.
test('dropping an adapter argument-dependent declarations is caught by the write-form probe', () => {
  const flipped: string[] = []
  for (const a of adapters) {
    if (a.argumentDependentCommands === 'all' || !a.argumentDependentCommands.length) continue
    const mislabelled = { ...a, argumentDependentCommands: [] }
    for (const e of commandEffects(mislabelled, allCommands(a)).filter(e => e.readOnly && !commandEffects(a, [e.command])[0]!.readOnly)) {
      flipped.push(`${a.name} ${e.command}`)
      expect(writeForms(mislabelled, e.command).length, `${a.name} ${e.command}`).toBeGreaterThan(0)
    }
  }
  expect(flipped).toContain('ha-axi states set')
  expect(flipped.length).toBeGreaterThan(1)
})

test('no command that accepts --execute or --confirm is reported read-only', () => {
  const offenders = adapters.flatMap(a => { const flags = new Map(routesOf(a.name).map(r => [r.command, Object.keys(r.flags ?? {})])); return commandEffects(a, allCommands(a)).filter(c => c.readOnly && flags.get(c.command)?.some(f => f === 'execute' || f === 'confirm')).map(c => `${a.name} ${c.command}`) })
  expect(offenders).toEqual([])
})

test('commands that send caller data out or change server state are never reported read-only', () => {
  const named = [['hybrid-axi', 'quick-scan file'], ['hybrid-axi', 'quick-scan url'], ['ssh-axi', 'connection open'], ['ssh-axi', 'connection set']] as const
  for (const [tool, command] of named) {
    const a = adapters.find(x => x.name === tool)!
    expect(allCommands(a), `${tool} ${command}`).toContain(command)
    expect(commandEffects(a, [command]), `${tool} ${command}`).toEqual([{ command, readOnly: false }])
  }
})

test('every command reported read-only survives the read-only delegation filter', () => {
  const offenders = adapters.flatMap(a => {
    const survivors = new Set(delegatedCommands(JSON.stringify({ tools: [{ tool: a.name }] }), true, a))
    return commandEffects(a, allCommands(a)).filter(c => c.readOnly && !survivors.has(c.command)).map(c => `${a.name} ${c.command}`)
  })
  expect(offenders).toEqual([])
})
