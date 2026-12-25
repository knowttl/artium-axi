import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { createProxmoxAdapter } from '../../src/server/adapters/proxmox.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { healthDefaults } from '../../src/server/config.js'
import { ToolHealth } from '../../src/server/health/health.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

// proxmox-axi runs its SDN commands and `network observe` in a hosted run. Artium does not offer them, so no route may start the tool for one.
const started = vi.hoisted(() => [] as string[][])
vi.mock('../../src/server/tool-process.js', async original => {
  const actual = await original<typeof import('../../src/server/tool-process.js')>()
  return { ...actual, spawnTool: (...call: Parameters<typeof actual.spawnTool>) => { started.push([...call[2]]); return actual.spawnTool(...call) } }
})

type Entry = { command: string, effect: string, operationId?: string }
const invocations = JSON.parse(readFileSync(join(process.cwd(), 'tools/node_modules/@knowttl/proxmox-axi/artium-invocations.json'), 'utf8')) as { commands: Entry[] }
const held = invocations.commands.filter(c => c.command === 'network observe' || /^\S+ \/cluster\/sdn(?:\/|$)/.test(c.command))
const batch = invocations.commands.find(c => c.command === 'create /nodes/{node}/execute')!
const heldIds = held.flatMap(c => c.operationId ?? [])
/** Saved lists that name the held commands in every way an administrator could have written them. */
const lists: Record<string, string[]> = { 'their operation IDs': [batch.operationId!, ...heldIds], 'their names': [batch.operationId!, ...held.map(c => c.command)], 'a star': ['*'] }
const confirmation = `00000000-0000-4000-8000-000000000000.${'a'.repeat(64)}`
const spellings = ({ command }: Entry): string[][] => {
  const words = command.split(' '), literal = words.map(w => w.replace(/\{[^}]+\}/g, 'lab')), alias = { create: 'post', set: 'put' }[words[0]!]
  return [words, literal, [...words, '--preview'], [...words, '--confirm', confirmation], [...words, '--help'], [...words, '--api-node', 'pve'], [command], ...alias ? [[alias, ...words.slice(1), '--preview']] : [],
    ...words[0] === 'network' ? [] : [['execute', ...words.slice(1)], ['api', words[0]!, ...words.slice(1)], ['transfer', ...words], ['duplex', ...words]]]
}
const children = [{ method: 'POST', path: 'cluster/sdn/zones' }, { method: 'PUT', path: '/cluster/sdn' }, { method: 'POST', path: '../../cluster/sdn/zones' }, { method: 'GET', path: 'cluster/sdn/vnets' }]

const user = 'synthetic-development-user', prefix = '/v1/tools/proxmox-axi'
const usual = { origin: 'https://127.0.0.1:1', auth: 'api-token', tokenId: 'synthetic@pve!held', token: 'CANARY-proxmox-token' }
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, app: ReturnType<typeof createApp> | undefined, runner: Runner
beforeEach(async () => {
  started.length = 0
  directory = mkdtempSync(join(tmpdir(), 'artium-proxmox-held-'))
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider)
  // An administrator whose role gives Read/write, the highest level there is.
  await seedToolUser(db); db.prepare('UPDATE users SET administrator = 1 WHERE id = ?').run(user)
  runner = await Runner.create(join(directory, 'calls'))
})
afterEach(async () => { await app?.close(); app = undefined; db.close(); rmSync(directory, { recursive: true, force: true }) })

const adapter = () => createProxmoxAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))
function configure(operations: string[], restricted: boolean, credential: Record<string, unknown> = {}) {
  store.replaceCredential('proxmox-axi', { ...usual, ...credential }, 0, user, Date.now())
  db.prepare("UPDATE tools SET enabled = 1, restrict_commands = ?, native_settings = ? WHERE name = 'proxmox-axi'")
    .run(Number(restricted), JSON.stringify({ writes: { operations }, hostWrites: { allowWrites: true, operations } }))
  db.prepare("UPDATE credentials SET read_only = 0 WHERE tool = 'proxmox-axi'").run()
}
async function start() {
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner, resolver: new SharedIdentityResolver(store, db), credentialStore: store, environment: {}, adapters: [adapter()] })
  await app.ready()
  const grant = createDelegation(db, user, { label: 'Synthetic', scope: { tools: [{ tool: 'proxmox-axi' }] }, readOnly: false, reusable: true, expiresAt: Date.now() + 600_000 }, [])
  return [issueTestAccessToken(db, user), exchangeDelegation(db, grant.token).accessToken]
}
const post = async (token: string, path: string, args: string[]) => {
  const response = await app!.inject({ method: 'POST', url: prefix + path, headers: { authorization: `Bearer ${token}` }, payload: { args } })
  return response.statusCode === 200 ? 'answered' : response.json<{ error: { code: string } }>().error.code
}

test('the package has the held commands, reads and writes among them', () => {
  expect(held).toHaveLength(32)
  expect(held.filter(c => c.effect === 'write').map(c => c.command)).toContain('set /cluster/sdn')
  expect(held.filter(c => c.effect !== 'write').map(c => c.command)).toEqual(expect.arrayContaining(['get /cluster/sdn/zones', 'network observe']))
})

test('an offered command does start the tool, so the counting works', async () => {
  configure([], true)
  const [token] = await start()
  await post(token!, '/run', ['get', '/version'])
  expect(started).toHaveLength(1)
})

test.each(Object.entries(lists).flatMap(([name, operations]) => [true, false].flatMap(restricted => [false, true].map(saved => ({ name, operations, restricted, saved })))))(
  'a run and a stream refuse SDN reads, SDN writes and network observe before the tool starts, with lists naming $name, Restrict commands $restricted, also in the saved credential $saved', async ({ operations, restricted, saved }) => {
    configure(operations, restricted, saved ? { writes: { operations }, hostWrites: { allowWrites: true, operations } } : {})
    const answers: Record<string, string> = {}
    for (const [i, token] of (await start()).entries()) {
      for (const args of held.flatMap(spellings)) {
        answers[`${i} run ${args.join(' ')}`] = await post(token, '/run', args)
        if (args.length > 2) answers[`${i} stream ${args.join(' ')}`] = await post(token, '/streams', args)
      }
      for (const child of children) answers[`${i} batch ${child.path}`] = await post(token, '/run', ['create', '/nodes/{node}/execute', '--api-node', 'pve', '--api-commands', JSON.stringify([child]), '--preview'])
    }
    // A delegated token can be refused for its scope before the command name is checked.
    expect(Object.entries(answers).filter(([call, code]) => !['INVALID_INPUT', 'FLAG_BLOCKED', ...call.startsWith('1 ') ? ['DELEGATED_SCOPE_DENIED'] : []].includes(code))).toEqual([])
    expect(started).toEqual([])
  }, 120_000)

test.each(Object.entries({ 'nothing': [], ...lists }))('a health check, which the credential test shares, starts nothing but the version read, with lists naming %s', async (name, operations) => {
  configure(operations, true)
  await new ToolHealth(db, new Audit(db, Date.now, () => {}), runner, [adapter()], store).check('proxmox-axi', healthDefaults.actor, 'synthetic-health', null).catch(() => {})
  if (name === 'nothing') expect(started).toHaveLength(1)
  expect(started.map(args => args.slice(1).join(' ')).filter(command => command !== 'get /version')).toEqual([])
})

test('the adapter prepares none of them, for a call or a stream', async () => {
  configure(lists['their operation IDs']!, false)
  const reference = { id: store.findCredential('proxmox-axi')!.id, tool: 'proxmox-axi' as const, revision: 1 }, proxmox = adapter()
  for (const args of held.flatMap(spellings)) for (const prepare of [() => proxmox.prepare(args, reference), () => proxmox.prepareStream(args, reference), async () => proxmox.inspectStream(args, reference)])
    await expect(prepare(), args.join(' ')).rejects.toMatchObject({ code: 'INVALID_INPUT' })
})
