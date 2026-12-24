import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { createTenableAdapter } from '../../src/server/adapters/tenable.js'
import type { Adapter } from '../../src/server/adapters/types.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { accountTokens } from '../../src/server/admin/delegated-tokens.js'
import type { BrowserSession } from '../../src/server/auth/sessions.js'
import { authorizeDelegatedOperation, delegatedDiscovery } from '../../src/server/auth/delegations.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { runTool } from '../../src/server/runner/run.js'
import { Runner, type RunnerResult } from '../../src/server/runner/runner.js'
import { readAccessMismatches } from '../../src/server/store/access-mismatches.js'
import * as toolSkills from '../../src/server/tool-skills.js'
import type { MutableCredentialStore } from '../../src/server/store/credential-store.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { replaceRoleAccess, setPersonRole, type AccessModel, type InstanceLevel, type RoleAccess } from '../../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { keepShadowRebuildCurrent } from '../fixtures/shadow-rebuild.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'
import { restrictEveryTool } from '../fixtures/tool-settings.js'

// Expected answers come from the proposal: section 7.3 decides who answers, 6.2 and 7.5 name the re-checks, 2.2 the messages.

const user = 'synthetic-development-user'
const nativeResult: RunnerResult = { stdout: '', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
const write = ['submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160', '--execute', '--confirm', 'synthetic']

let directory: string, db: ReturnType<typeof openStore>, store: MutableCredentialStore, audit: Audit, runner: Runner, token: string, resolver: SharedIdentityResolver, source: EmbeddedSecretSource
let ids: Record<'lab' | 'production', string>
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-access-model-'))
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  db = openStore(join(directory, 'artium.db'), provider); store = createCredentialStore(db, provider); restrictEveryTool(db)
  await seedToolUser(db)
  db.exec(`UPDATE tools SET enabled = 1 WHERE name IN ('hybrid-axi', 'tenable-axi'); INSERT INTO roles (id, name) VALUES ('new-role', 'New role')`)
  db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify({ writes: { allowWrites: true, operations: ['submitUrl'] } }), 'hybrid-axi')
  for (const name of ['lab', 'production'] as const) store.createInstance('hybrid-axi', { name, description: '' }, { apiKey: `CANARY-hybrid-${name}` }, user, 1000)
  db.exec("UPDATE credentials SET read_only = 0")
  ids = { lab: store.findInstance('hybrid-axi', 'lab')!.id, production: store.findInstance('hybrid-axi', 'production')!.id }
  setPersonRole(db, user, { roleId: 'new-role', ruleId: null })
  source = new EmbeddedSecretSource(store); resolver = new SharedIdentityResolver(store, db)
  audit = new Audit(db, Date.now, () => {}); runner = await Runner.create(join(directory, 'calls'))
  token = issueTestAccessToken(db, user); keepShadowRebuildCurrent(db)
})
afterEach(async () => { vi.restoreAllMocks(); await runner.shutdown(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const model = (m: AccessModel) => db.prepare('UPDATE access_settings SET access_model = ?').run(m)
const levels = (instances: Partial<Record<'lab' | 'production', InstanceLevel>>, extra: Partial<RoleAccess['tools']> = {}) => replaceRoleAccess(db, 'new-role', { tools: {
  'hybrid-axi': { laterLevel: 'none', rawApi: false, instances: Object.fromEntries(Object.entries(instances).map(([n, l]) => [ids[n as 'lab' | 'production'], l])) }, ...extra }, sshHosts: {} }, null, 1000)
let requests = 0
const run = (args: readonly string[], instance: string, adapter: Adapter<unknown> = createHybridAdapter(source, join(directory, 'writes.log')), stdin?: string) =>
  runTool(db, audit, runner, token, { args: [...args], instance, ...(stdin !== undefined ? { stdin } : {}) }, adapter, resolver, { requestId: `synthetic-${requests++}`, clientAddress: '192.0.2.1' })
const settings = (value: unknown) => db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify(value), 'hybrid-axi')
const denials = () => db.prepare("SELECT outcome FROM audit WHERE event = 'denial' ORDER BY id").all()

describe('in trial the role model decides each call', () => {
  beforeEach(() => { model('trial') })

  test('Read/write runs the change, Read only refuses it with READ_ONLY_ACCESS before any process starts', async () => {
    const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    levels({ lab: 'write', production: 'read' })
    expect(await run(write, 'lab')).toMatchObject({ exitCode: 0, instance: 'lab' })
    await expect(run(write, 'production')).rejects.toMatchObject({ code: 'READ_ONLY_ACCESS' })
    expect(native).toHaveBeenCalledOnce()
    expect(denials()).toEqual([{ outcome: 'READ_ONLY_ACCESS' }])
  })

  test('a Read only instance runs reads with the native read-only switch on', async () => {
    const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    levels({ lab: 'write', production: 'read' })
    await run(['quota'], 'lab'); await run(['quota'], 'production')
    expect(native.mock.calls.map(c => c[4].HYBRID_AXI_READ_ONLY === 'true')).toEqual([false, true])
  })

  test('an instance the role does not give is reported as not found', async () => {
    const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    levels({ lab: 'read' })
    await expect(run(['quota'], 'production')).rejects.toMatchObject({ code: 'INSTANCE_NOT_FOUND' })
    expect(native).not.toHaveBeenCalled()
  })

  test('a lock refuses a change on Read/write with the lock message', async () => {
    vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    levels({ lab: 'write' }); db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.lab)
    await expect(run(write, 'lab')).rejects.toMatchObject({ code: 'FLAG_BLOCKED', next: 'Ask an administrator. A role change will not help.' })
  })

  test('a change the Safety limits do not allow is refused with the tool-limit message, on Read/write', async () => {
    const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    levels({ lab: 'write' })
    db.prepare('UPDATE tools SET native_settings = ? WHERE name = ?').run(JSON.stringify({ writes: { allowWrites: true, operations: ['submitFile'] } }), 'hybrid-axi')
    await expect(run(write, 'lab')).rejects.toMatchObject({ code: 'FLAG_BLOCKED', message: "The tool's Safety limits do not allow this action.", next: 'Ask an administrator. The tool does not allow this action for anyone.' })
    model('shadow')
    await expect(run(write, 'lab')).rejects.toMatchObject({ code: 'FLAG_BLOCKED', message: 'This write operation is not enabled for the tool.' })
    expect(native).not.toHaveBeenCalled()
  })

  test('a downgrade between start and spawn is caught by the re-check before the process starts', async () => {
    levels({ lab: 'write' })
    let started = false
    vi.spyOn(runner, 'run').mockImplementation(async (...call) => { levels({ lab: 'read' }); (call[9] as () => void)(); started = true; return nativeResult })
    await expect(run(write, 'lab')).rejects.toMatchObject({ code: 'READ_ONLY_ACCESS' })
    expect(started).toBe(false)
  })

  test('removing the instance from the role between start and spawn is caught the same way', async () => {
    levels({ lab: 'read' })
    let started = false
    vi.spyOn(runner, 'run').mockImplementation(async (...call) => { levels({}); (call[9] as () => void)(); started = true; return nativeResult })
    await expect(run(['quota'], 'lab')).rejects.toMatchObject({ code: 'TOOL_NOT_GRANTED' })
    expect(started).toBe(false)
  })

  test('a raw API change on a Read only instance is refused with READ_ONLY_ACCESS', async () => {
    const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    store.createInstance('tenable-axi', { name: 'scanner', description: '' }, { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, user, 1000)
    const scanner = store.findInstance('tenable-axi', 'scanner')!.id
    db.prepare("UPDATE credentials SET read_only = 0 WHERE id = ?").run(scanner)
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes', raw_api_routes = ? WHERE name = 'tenable-axi'").run(JSON.stringify({ get: [], write: ['POST **'] }))
    const tenable = createTenableAdapter(source, join(directory, 'writes.log')), rawWrite = ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags', '--body-file', '-']
    const give = (level: InstanceLevel) => replaceRoleAccess(db, 'new-role', { tools: { 'tenable-axi': { laterLevel: 'none', rawApi: true, instances: { [scanner]: level } } }, sshHosts: {} }, null, 1000)
    give('read')
    await expect(run(rawWrite, 'scanner', tenable, '{}')).rejects.toMatchObject({ code: 'READ_ONLY_ACCESS' })
    expect(native).not.toHaveBeenCalled()
    give('write')
    expect(await run(rawWrite, 'scanner', tenable, '{}')).toMatchObject({ exitCode: 0 })
    expect(native).toHaveBeenCalledOnce()
  })
})

describe('in shadow the old model decides each call', () => {
  beforeEach(() => { model('shadow') })

  test('the old role runs the call although the role model gives nothing, and the mismatch is recorded without arguments', async () => {
    const native = vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    levels({})
    expect(await run(write, 'lab')).toMatchObject({ exitCode: 0 })
    expect(native).toHaveBeenCalledOnce()
    const recorded = readAccessMismatches(db)
    expect(recorded).toContainEqual(expect.objectContaining({ userId: user, tool: 'hybrid-axi', targetId: null, kind: 'tool', oldAnswer: 'allowed', newAnswer: 'denied:TOOL_NOT_GRANTED' }))
    expect(recorded).toContainEqual(expect.objectContaining({ userId: user, tool: 'hybrid-axi', targetId: ids.lab, kind: 'change', oldAnswer: 'allowed', newAnswer: 'denied:INSTANCE_NOT_FOUND' }))
    expect(JSON.stringify(recorded)).not.toContain('example.com')
  })

  test('the old lock flag refuses with the bare FLAG_BLOCKED of today although the role model gives Read/write', async () => {
    vi.spyOn(runner, 'run').mockResolvedValue(nativeResult)
    levels({ lab: 'write' }); db.prepare('UPDATE credentials SET read_only = 1 WHERE id = ?').run(ids.lab)
    await expect(run(write, 'lab')).rejects.toMatchObject({ code: 'FLAG_BLOCKED', message: 'The arguments override the managed tool boundary.' })
  })

  test('a downgrade in the role model between start and spawn changes nothing', async () => {
    levels({ lab: 'write' })
    vi.spyOn(runner, 'run').mockImplementation(async (...call) => { levels({}); (call[9] as () => void)(); return nativeResult })
    expect(await run(write, 'lab')).toMatchObject({ exitCode: 0 })
  })
})

describe('delegated tokens', () => {
  const hybrid = () => createHybridAdapter(source, join(directory, 'writes.log'))
  const delegation = { scopeJson: JSON.stringify({ tools: [{ tool: 'hybrid-axi' }] }), readOnly: false }
  const submit = () => authorizeDelegatedOperation(db, user, delegation, hybrid(), { command: 'submit url', effect: 'write' }, ids.lab)
  const toolLimit = { code: 'FLAG_BLOCKED', message: "The tool's Safety limits do not allow this action." }

  test('in trial a delegated change the Safety limits refuse gets the tool-limit message, in shadow today\'s message', () => {
    levels({ lab: 'write' }); model('trial')
    settings({ writes: { allowWrites: true, operations: ['submitFile'] } })
    expect(submit).toThrow(expect.objectContaining(toolLimit))
    settings({ writes: { allowWrites: false, operations: ['submitUrl'] } })
    expect(submit).toThrow(expect.objectContaining(toolLimit))
    model('shadow')
    expect(submit).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', message: 'The arguments override the managed tool boundary.' }))
    settings({ writes: { allowWrites: true, operations: ['submitFile'] } })
    expect(submit).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED', message: 'This write operation is not enabled for the tool.' }))
  })

  test('in trial the tool is read only for a token when the creator has Read only on every usable instance', () => {
    model('trial')
    levels({ lab: 'read', production: 'read' })
    expect(delegatedDiscovery(db, user, delegation, [hybrid()], resolver)[0]).toMatchObject({ readOnly: true })
    levels({ lab: 'write', production: 'read' })
    expect(delegatedDiscovery(db, user, delegation, [hybrid()], resolver)[0]).toMatchObject({ readOnly: false })
  })
})

describe('the token page', () => {
  const choice = () => accountTokens(db, { user_id: user } as BrowserSession, [createHybridAdapter(source, join(directory, 'writes.log'))]).choices[0]

  test('in trial change commands are offered only for instances with Read/write, and a tool limit offers none', () => {
    model('trial'); levels({ lab: 'write', production: 'read' })
    const mixed = choice()
    expect(mixed.commands).toContain('submit url')
    expect(mixed.instanceCommands.lab).toContain('submit url')
    expect(mixed.instanceCommands.production).not.toContain('submit url')
    expect(mixed.instanceCommands.production).toContain('quota')
    levels({ lab: 'read', production: 'read' })
    expect(choice().commands).not.toContain('submit url')
    levels({ lab: 'write', production: 'write' }); settings({ writes: { allowWrites: false, operations: ['submitUrl'] } })
    expect(choice().commands).not.toContain('submit url')
    expect(choice().instanceCommands.lab).not.toContain('submit url')
  })

  test('in trial Raw API changes do not bring back named change commands that Safety limits turn off', () => {
    model('trial'); settings({ writes: { allowWrites: false, operations: ['submitUrl'] } })
    db.prepare("UPDATE tools SET raw_api_mode = 'read-writes' WHERE name = 'hybrid-axi'").run()
    replaceRoleAccess(db, 'new-role', { tools: { 'hybrid-axi': { laterLevel: 'none', rawApi: true, instances: { [ids.lab]: 'write' } } }, sshHosts: {} }, null, 1000)
    expect(choice().commands).not.toContain('submit url')
    expect(choice().instanceCommands.lab).not.toContain('submit url')
  })

  test('in shadow every granted instance offers every command, as today', () => {
    model('shadow'); levels({ lab: 'read', production: 'read' })
    expect(choice().commands).toContain('submit url')
    expect(choice().instanceCommands.production).toContain('submit url')
  })
})

describe('listings', () => {
  const app = () => createApp({ db, audit, runner, credentialStore: store, resolver, environment: {}, adapters: [createHybridAdapter(source, join(directory, 'writes.log'))] })
  const get = async (url: string) => { const a = app(); try { return (await a.inject({ method: 'GET', url, headers: { authorization: `Bearer ${token}` } })).json() } finally { await a.close() } }

  test('in trial tools, skills and me answer from the role model per caller', async () => {
    model('trial'); levels({ lab: 'write', production: 'read' })
    const tools = await get('/v1/tools')
    expect(tools.tools.map((t: { name: string }) => t.name)).toEqual(['hybrid-axi'])
    expect(tools.tools[0].instances.map((i: { name: string; readOnly: boolean }) => [i.name, i.readOnly]).sort()).toEqual([['lab', false], ['production', true]])
    vi.spyOn(toolSkills, 'loadToolSkill').mockImplementation(tool => `---\nname: ${tool}\n---\n`)
    expect((await get('/v1/skills')).skills.map((s: { name: string }) => s.name)).toEqual(['hybrid-axi'])
    expect((await get('/v1/me')).roles).toEqual(['New role'])
    setPersonRole(db, user, null)
    expect((await get('/v1/me')).roles).toEqual([])
    expect((await get('/v1/tools')).tools).toEqual([])
  })

  test('in shadow they answer from the old tables', async () => {
    model('shadow'); levels({})
    expect((await get('/v1/me')).roles).toEqual(['Synthetic Role'])
    expect((await get('/v1/tools')).tools.map((t: { name: string }) => t.name)).toEqual(['hybrid-axi'])
  })

  test('in shadow the skills listing records each tool the role model would list differently', async () => {
    model('shadow'); levels({})
    vi.spyOn(toolSkills, 'loadToolSkill').mockImplementation(tool => `---\nname: ${tool}\n---\n`)
    // The old role gives every tool and the role model gives none, so each listed tool differs.
    const listed = (await get('/v1/skills')).skills.map((s: { name: string }) => s.name)
    expect(listed).toContain('hybrid-axi')
    expect(readAccessMismatches(db).filter(m => m.kind === 'skills').map(m => [m.tool, m.targetId, m.oldAnswer, m.newAnswer]).sort()).toEqual(listed.map((t: string) => [t, null, 'allowed', 'denied']).sort())
  })
})
