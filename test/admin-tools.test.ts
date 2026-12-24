import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { z } from 'zod'
import { adminCommand } from '../src/cli/admin/index.js'

vi.mock('../src/server/health/preflight.js', () => ({
  preflight: async () => {},
  inspectEndpoint: async () => ({ chain: [] }),
  preflightEndpoint: async () => {},
}))
import { writeReauthTicket } from '../src/cli/reauth.js'
import { SessionStore } from '../src/cli/session.js'
import { createAppShell } from '../src/server/app.js'
import { createFalconAdapter } from '../src/server/adapters/falcon.js'
import { Audit } from '../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import type { Adapter } from '../src/server/adapters/types.js'
import { ArtiumError, errors } from '../src/shared/errors.js'
import { fakeTool } from './fake-tool/tool.js'
import { seedToolUser } from './fixtures/tokens.js'
import { previewThenSave } from './fixtures/admin-cli.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let server: ReturnType<typeof createServer>
let url: string
let adminEnv: NodeJS.ProcessEnv
let requestCount: number

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 13).toString('base64') })
const canarySecret = 'CANARY-tools-cli-secret-value'

function fakeAdapter(name: Adapter<unknown>['name'], rawApiWrites = false): Adapter<unknown> {
  return {
    name,
    executable: process.execPath,
    credentialSchema: z.record(z.string(), z.unknown()),
    timeoutMs: 5_000,
    blockedFlags: [],
    allowedFlagValues: {},
    sensitiveArguments: () => ({ flags: [], positions: [] }),
    classify: () => ({ command: 'health', effect: 'read' }),
    validateArgs: () => {},
    rawApi: { commands: ['api'], writes: rawApiWrites, help: () => false },
    argumentDependentCommands: [],
    prepare: async () => ({
      executable: process.execPath,
      args: ['-e', 'process.stdout.write(JSON.stringify({ok:true}))'],
      environment: {},
      files: [],
      secrets: [],
      limits: { timeoutMs: 5_000 },
    }),
  } as unknown as Adapter<unknown>
}

async function runAdmin(args: string[], env = adminEnv): Promise<{ stdout: string, stderr: string }> {
  let stdout = ''
  let stderr = ''
  await adminCommand(args, (stream, text) => {
    if (stream === 'stdout') stdout += text
    else stderr += text
  }, undefined, env)
  return { stdout, stderr }
}

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-tools-cli-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'alice', 'Alice', 'x', 0, 0, 0, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-id', clientSecret: canarySecret, region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
  const falcon = createFalconAdapter(new EmbeddedSecretSource(store))
  const falconPrepare = falcon.prepare.bind(falcon)
  falcon.prepare = async (args, ref, input) => {
    const call = await falconPrepare(args, ref, input)
    return { ...call, executable: fakeTool.executable, args: [...fakeTool.args, 'print', 'healthy'], limits: { timeoutMs: 5_000 } }
  }
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [falcon, fakeAdapter('shodan-axi', false), fakeAdapter('kubernetes-axi', true)],
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  requestCount = 0
  server = createServer(async (req, res) => {
    requestCount++
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const response = await app.inject({
      method: req.method as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      url: req.url!,
      headers: req.headers,
      payload: chunks.length ? Buffer.concat(chunks) : undefined,
    })
    res.writeHead(response.statusCode, response.headers as Record<string, string | string[]>)
    res.end(response.rawPayload)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  const login = issueLoginTokens(db, 'synthetic-development-user')
  if (login.status !== 'authenticated') throw new Error('expected authenticated')
  const ticket = issueRecentAuthTicket(db, login.accessToken).ticket
  const cfg = join(directory, 'cfg-admin')
  adminEnv = { ...process.env, XDG_CONFIG_HOME: cfg, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }
  const session = new SessionStore(url, join(cfg, 'artium-axi', 'session.json')).write({
    status: 'authenticated',
    accessToken: login.accessToken,
    refreshToken: login.refreshToken,
    accessExpiresAt: Date.now() + 3_600_000,
    familyExpiresAt: Date.now() + 43_200_000,
  })
  writeReauthTicket({ ticket, expiresAt: Date.now() + 900_000, serverUrl: url, loginGeneration: session.loginGeneration }, adminEnv)
})

afterEach(async () => {
  if (server.listening) await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('admin tools list, show, schema, enable no-op, disable, settings, write-access, raw-api, raw-api-routes, and test work end to end', async () => {
  const captured: string[] = []
  const run = async (args: string[]) => {
    const res = await runAdmin(args)
    captured.push(res.stdout, res.stderr)
    return res
  }

  const list = await run(['tools', 'list'])
  expect(list.stdout).toContain('falcon-axi')
  expect(list.stdout).toContain('total')

  const show = await run(['tools', 'show', 'falcon-axi'])
  expect(show.stdout).toContain('name: falcon-axi')

  const schema = await run(['tools', 'schema', 'falcon-axi'])
  expect(schema.stdout).toContain('clientId')
  expect(schema.stdout).toContain('clientSecret')
  expect(schema.stdout).toContain('supportedOperations')

  const revBefore = (db.prepare("SELECT revision FROM tools WHERE name = 'falcon-axi'").get() as { revision: number }).revision
  const enableNoop = await previewThenSave(run, ['tools', 'enable', 'falcon-axi'])
  expect(enableNoop.stdout).toContain('status: no-op')
  const revAfterNoop = (db.prepare("SELECT revision FROM tools WHERE name = 'falcon-axi'").get() as { revision: number }).revision
  expect(revAfterNoop).toBe(revBefore)

  const disableDry = await run(['tools', 'disable', 'falcon-axi', '--dry-run'])
  expect(disableDry.stdout).toContain('status: dry-run')
  expect((db.prepare("SELECT enabled FROM tools WHERE name = 'falcon-axi'").get() as { enabled: number }).enabled).toBe(1)

  const disable = await previewThenSave(run, ['tools', 'disable', 'falcon-axi'])
  expect(disable.stdout).toContain('enabled: false')
  expect((db.prepare("SELECT enabled FROM tools WHERE name = 'falcon-axi'").get() as { enabled: number }).enabled).toBe(0)

  const enable = await previewThenSave(run, ['tools', 'enable', 'falcon-axi'])
  expect(enable.stdout).toContain('enabled: true')

  const settingsDry = await run(['tools', 'settings', 'falcon-axi', '--config-json', '{"allowWrites":false}', '--dry-run'])
  expect(settingsDry.stdout).toContain('status: dry-run')

  const settings = await previewThenSave(run, ['tools', 'settings', 'falcon-axi', '--config-json', '{"allowWrites":false}'])
  expect(settings.stdout).toContain('status: updated')
  const settingsNoop = await previewThenSave(run, ['tools', 'settings', 'falcon-axi', '--config-json', '{"allowWrites":false}'])
  expect(settingsNoop.stdout).toContain('status: no-op')

  const writeAccess = await previewThenSave(run, ['tools', 'write-access', 'falcon-axi', '--enable', '--add', 'rtr run'])
  expect(writeAccess.stdout).toContain('enabled: true')
  const writeNoop = await previewThenSave(run, ['tools', 'write-access', 'falcon-axi', '--enable', '--add', 'rtr run'])
  expect(writeNoop.stdout).toContain('status: no-op')

  await previewThenSave(run, ['tools', 'settings', 'kubernetes-axi', '--config-json', '{"sessions":{"lifetimeSeconds":60,"outputBytes":1024}}'])
  await expect(run(['tools', 'user-grants', 'kubernetes-axi', 'alice', '--policy', 'sessions', '--add', 'logs'])).rejects.toMatchObject({ code: 'INVALID_INPUT' })

  const rawApiDry = await run(['tools', 'raw-api', 'falcon-axi', '--mode', 'read', '--dry-run'])
  expect(rawApiDry.stdout).toContain('status: dry-run')
  const rawApi = await previewThenSave(run, ['tools', 'raw-api', 'falcon-axi', '--mode', 'read'])
  expect(rawApi.stdout).toContain('mode: read')
  const rawApiNoop = await previewThenSave(run, ['tools', 'raw-api', 'falcon-axi', '--mode', 'read'])
  expect(rawApiNoop.stdout).toContain('status: no-op')

  const routesDry = await run(['tools', 'raw-api-routes', 'falcon-axi', '--add-get', 'devices/queries/*', '--dry-run'])
  expect(routesDry.stdout).toContain('status: dry-run')
  const routes = await previewThenSave(run, ['tools', 'raw-api-routes', 'falcon-axi', '--add-get', 'devices/queries/*'])
  expect(routes.stdout).toContain('devices/queries/*')
  const routesNoop = await previewThenSave(run, ['tools', 'raw-api-routes', 'falcon-axi', '--add-get', 'devices/queries/*'])
  expect(routesNoop.stdout).toContain('status: no-op')

  const tested = await run(['tools', 'test', 'falcon-axi', '--retest'])
  expect(tested.stdout).toContain('falcon-axi')

  expect(captured.join('\n')).not.toContain(canarySecret)
})

test('admin tools subcommands reject unknown flags offline with exit code 2 and zero HTTP calls', async () => {
  const cases = [
    ['tools', 'list', '--bogus'],
    ['tools', 'show', 'falcon-axi', '--bogus'],
    ['tools', 'schema', 'falcon-axi', '--bogus'],
    ['tools', 'enable', 'falcon-axi', '--bogus'],
    ['tools', 'disable', 'falcon-axi', '--bogus'],
    ['tools', 'settings', 'falcon-axi', '--bogus'],
    ['tools', 'write-access', 'falcon-axi', '--bogus'],
    ['tools', 'user-grants', 'kubernetes-axi', 'alice', '--bogus'],
    ['tools', 'raw-api', 'falcon-axi', '--bogus'],
    ['tools', 'raw-api-routes', 'falcon-axi', '--bogus'],
    ['tools', 'test', 'falcon-axi', '--bogus'],
  ]
  for (const args of cases) {
    requestCount = 0
    let caught: unknown
    try { await runAdmin(args) } catch (err) { caught = err }
    expect(caught, args.join(' ')).toBeInstanceOf(ArtiumError)
    expect(errors[(caught as ArtiumError).code].exitCode, args.join(' ')).toBe(2)
    expect(requestCount, args.join(' ')).toBe(0)
  }
})

const falconEnabled = () => (db.prepare("SELECT enabled FROM tools WHERE name = 'falcon-axi'").get() as { enabled: number }).enabled

test('an access-changing command without --access-fingerprint is refused before any request, and its help and error name the dry run', async () => {
  requestCount = 0
  const refused = await runAdmin(['tools', 'disable', 'falcon-axi']).catch((error: unknown) => error)
  expect(refused).toMatchObject({ code: 'ACCESS_PREVIEW_REQUIRED', next: expect.stringContaining('artium-axi admin tools disable falcon-axi --dry-run') })
  expect(requestCount).toBe(0)
  expect(falconEnabled()).toBe(1)
  expect((await runAdmin(['tools', 'disable', '--help'])).stdout).toContain('then run it again with --access-fingerprint <fp>')
})

test('a dry run prints who the change affects and its fingerprint and saves nothing, and its next command saves', async () => {
  const dry = JSON.parse((await runAdmin(['tools', 'disable', 'falcon-axi', '--dry-run', '--json'])).stdout)
  expect(dry).toMatchObject({ status: 'dry-run', command: 'tools disable', peopleAffected: 1, groups: [{ people: [{ username: 'synthetic-user' }] }], accessFingerprint: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) })
  expect(dry.next).toBe(`artium-axi admin tools disable falcon-axi --json --access-fingerprint ${dry.accessFingerprint}`)
  expect(falconEnabled()).toBe(1)
  const saved = JSON.parse((await runAdmin(dry.next.split(' ').slice(2))).stdout)
  expect(saved).toMatchObject({ status: 'updated' })
  expect(falconEnabled()).toBe(0)
})

test('a save whose effect changed since its dry run is refused as stale and names a new dry run', async () => {
  const { accessFingerprint } = JSON.parse((await runAdmin(['tools', 'disable', 'falcon-axi', '--dry-run', '--json'])).stdout)
  db.prepare("UPDATE users SET role_id = 'synthetic-role' WHERE username = 'alice'").run()
  const refused = await runAdmin(['tools', 'disable', 'falcon-axi', '--access-fingerprint', accessFingerprint]).catch((error: unknown) => error)
  expect(refused).toMatchObject({ code: 'ACCESS_PREVIEW_STALE', next: expect.stringContaining('artium-axi admin tools disable falcon-axi --dry-run') })
  expect(falconEnabled()).toBe(1)
})

// Proposal section 6.3: the dry run returns the people affected. The people and the route are the ones this test sets up.
test('the dry run of a Raw API route edit prints the route it opens and who can call it, and its fingerprint goes stale once another reader joins', async () => {
  db.exec(`UPDATE tools SET raw_api_mode = 'read', raw_api_routes = '{"get":["devices/queries/*"],"write":[]}' WHERE name = 'falcon-axi'; UPDATE role_tool_access SET raw_api = 1 WHERE role_id = 'synthetic-role' AND tool = 'falcon-axi'`)
  const edit = ['tools', 'raw-api-routes', 'falcon-axi', '--add-get', 'alerts/queries/*', '--json']
  const dry = JSON.parse((await runAdmin([...edit, '--dry-run'])).stdout)
  expect(dry).toMatchObject({ status: 'dry-run', peopleAffected: 1, groups: [], operations: [{ tool: 'falcon-axi', rawApi: true, opened: ['GET alerts/queries/*'], closed: [], holders: [{ level: 'read', count: 1, people: [{ username: 'synthetic-user' }] }] }] })
  expect((await runAdmin(['tools', 'raw-api-routes', 'falcon-axi', '--add-get', 'alerts/queries/*', '--dry-run'])).stdout).toContain('GET alerts/queries/*')
  db.prepare("UPDATE users SET role_id = 'synthetic-role' WHERE username = 'alice'").run()
  await expect(runAdmin([...edit, '--access-fingerprint', dry.accessFingerprint])).rejects.toMatchObject({ code: 'ACCESS_PREVIEW_STALE' })
})

describe('settings the tool does not have', () => {
  const mistyped = 'CANARY-mistyped-client-secret', fingerprint = 'A'.repeat(43)
  const refusedText = async (args: string[]) => {
    const output: string[] = []
    const error = await adminCommand(args, (_, text) => { output.push(text) }, undefined, adminEnv).then(() => undefined, (e: unknown) => e)
    expect(error, args.join(' ')).toBeInstanceOf(ArtiumError)
    return { code: (error as ArtiumError).code, text: [(error as ArtiumError).message, (error as ArtiumError).next, ...output].join('\n') }
  }

  test.each([
    ['an unknown setting', { clientSecret: mistyped }],
    ['an unknown setting inside a known one', { writes: { allowWrites: true, operations: ['rtr run'], clientSecret: mistyped } }],
    ['a value the setting does not take', { allowWrites: mistyped }],
    ['the secret typed as the name', { [mistyped]: true }],
  ])('%s is refused before any request and never repeated', async (_name, config) => {
    const file = join(directory, 'settings.json'); writeFileSync(file, JSON.stringify(config))
    requestCount = 0
    for (const input of [['--config-json', JSON.stringify(config)], [`--config-json=${JSON.stringify(config)}`], ['--config-json-file', file]]) for (const mode of [['--dry-run'], [], ['--access-fingerprint', fingerprint], ['--dry-run', '--access-fingerprint', fingerprint]]) {
      const refused = await refusedText(['tools', 'settings', 'falcon-axi', ...input, ...mode])
      expect(refused.code).toBe('INVALID_INPUT'); expect(refused.text).not.toContain(mistyped)
    }
    expect(requestCount).toBe(0)
  })

  test.each([['--config-json', JSON.stringify({ clientId: mistyped })], ['--field', `clientId=${mistyped}`]])('a refused credential save does not repeat its inline %s', async (flag, value) => {
    for (const input of [[flag, value], [`${flag}=${value}`]]) {
      const refused = await refusedText(['instances', 'credential', 'falcon-axi', 'default', ...input])
      expect(refused.code).toBe('ACCESS_PREVIEW_REQUIRED'); expect(refused.text).toContain('artium-axi admin instances credential falcon-axi default'); expect(refused.text).not.toContain(mistyped)
    }
  })

  const commands = [['create', ['instances', 'create', 'falcon-axi', 'extra']], ['credential', ['instances', 'credential', 'falcon-axi', 'default']], ['credential --replace', ['instances', 'credential', 'falcon-axi', 'default', '--replace']]] as const
  const names = [['a mistyped secret field', 'clientSecrt', mistyped], ['a field of another tool', 'baseUrl', mistyped], ['the secret typed as the name', 'CANARY-mistyped-name', 'x'], ['a secret typed as the name that ends like a secret field', 'CANARY-mistyped-password', 'x']] as const
  test.each(commands.flatMap(([command, args]) => names.map(([kind, name, value]) => [command, kind, args, name, value] as const)))('instances %s refuses %s before any request and never repeats it', async (_command, _kind, args, name, value) => {
    const config = JSON.stringify({ region: 'us-1', [name]: value }), file = join(directory, 'credential.json'); writeFileSync(file, config)
    requestCount = 0
    for (const input of [['--field', `${name}=${value}`], [`--field=${name}=${value}`], ['--field', `${name}=${value}`, '--field', `${name}=${value}`], ['--config-json', config], [`--config-json=${config}`], ['--config-json-file', file]]) for (const mode of [['--dry-run'], [], ['--access-fingerprint', fingerprint]]) {
      const refused = await refusedText([...args, ...input, ...mode])
      expect(refused.code).toBe('INVALID_INPUT'); expect(refused.text).not.toMatch(/CANARY-mistyped|clientSecrt|baseUrl/)
      if (!name.endsWith('password')) expect(refused.text).toContain('Valid fields: clientId, region, memberCid.')
    }
    expect(requestCount).toBe(0)
  })
})
