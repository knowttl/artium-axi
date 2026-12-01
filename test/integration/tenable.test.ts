import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { Readable } from 'node:stream'
import { join } from 'node:path'
import { decode } from '@toon-format/toon'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { toolInput } from '../../src/cli/input.js'
import { createApp } from '../../src/server/app.js'
import { createTenableAdapter } from '../../src/server/adapters/tenable.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { loginResponseSchema } from '../../src/shared/api.js'
import { withFakeService } from '../fake-service/fixture.js'
import { seedToolUser } from '../fixtures/tokens.js'

beforeEach(() => { vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] }) })
afterEach(() => { vi.useRealTimers() })

test('managed Tenable saves secret keys, reads, tests health and gates business writes and exports through the published CLI', async () => {
  await withFakeService(async ({ directory, port, send }) => {
    const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
    const db = openStore(join(directory, 'artium.db'), provider)
    const store = createCredentialStore(db, provider)
    const log = join(directory, 'writes.log')
    const adapter = createTenableAdapter(new EmbeddedSecretSource(store), log)
    const prepare = adapter.prepare.bind(adapter)
    adapter.prepare = async (...input) => {
      const call = await prepare(...input)
      return { ...call, executable: process.execPath,
        args: ['--import', join(process.cwd(), 'test/fake-service/tenable-transport.mjs'),
          join(process.cwd(), 'tools/node_modules/@knowttl/tenable-axi/bin/tenable-axi.js'), ...call.args],
        fileArguments: call.fileArguments?.map(index => index + 3),
        environment: { ...call.environment, ARTIUM_TEST_TENABLE_ORIGIN: `https://localhost:${port}` } }
    }
    const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
    const app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner, adapters: [adapter],
      credentialStore: store, resolver: new SharedIdentityResolver(store, db), environment: {} })
    try {
      await seedToolUser(db)
      db.exec('UPDATE users SET administrator = 1')
      const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: {
        username: 'synthetic-user', password: 'CANARY-local-password' } })
      const session = loginResponseSchema.parse(login.json())
      if (session.status !== 'authenticated') throw new Error('Expected local login')
      const headers: Record<string, string> = { authorization: `Bearer ${session.accessToken}` }
      const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })
      headers['x-artium-reauth-ticket'] = reauth.json().ticket
      const saved = await app.inject({ method: 'PATCH', url: '/v1/admin/tools/tenable-axi/credential', headers,
        payload: { value: { accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-secret' }, expectedRevision: 0, expectedToolRevision: 1 } })
      expect(saved.statusCode, saved.body).toBe(200)
      expect(saved.body).not.toContain('CANARY-')
      const settings = () => app.inject({ method: 'GET', url: '/v1/admin/tools/tenable-axi', headers })
      const enabled = await app.inject({ method: 'PATCH', url: '/v1/admin/tools/tenable-axi', headers,
        payload: { enabled: true, expectedRevision: (await settings()).json().revision } })
      expect(enabled.statusCode, enabled.body).toBe(200)
      const run = async (args: string[], input = {}) => {
        const response = await app.inject({ method: 'POST', url: '/v1/tools/tenable-axi/run', headers, payload: { args, ...input } })
        expect(response.statusCode, response.body).toBe(200)
        expect(response.body).not.toMatch(/CANARY-tenable-(access|secret)/)
        return response.json() as { stdout: string, exitCode: number }
      }
      const read = await run(['card', 'list', '--limit', '1'])
      expect(read.exitCode, read.stdout).toBe(0)
      expect(read.stdout).toContain('Synthetic exposure')
      const page = decode(read.stdout) as { cursor: string, complete: boolean }
      expect(page.complete).toBe(false)
      expect(Buffer.byteLength(page.cursor)).toBeGreaterThan(4096)
      const continuation = await toolInput('tenable-axi', ['card', 'list', '--limit', '1', '--cursor', page.cursor])
      const resumed = await run(continuation.args)
      expect(resumed.exitCode, resumed.stdout).toBe(0)
      expect(resumed.stdout).toContain('Synthetic continuation')
      expect((decode(resumed.stdout) as { complete: boolean }).complete).toBe(false)
      const remaining = await run(['card', 'list', '--limit', '25', '--cursor', page.cursor])
      expect(remaining.exitCode, remaining.stdout).toBe(0)
      expect(decode(remaining.stdout)).toMatchObject({ count: 24, complete: true })
      const home = await run(['home'])
      expect(home.exitCode, home.stdout).toBe(0)
      expect(decode(home.stdout)).toMatchObject({ cards: expect.arrayContaining([expect.objectContaining({ name: expect.stringContaining('Synthetic exposure') })]), count: 5 })
      expect(home.stdout).not.toContain(directory)
      const status = await run(['auth', 'status'])
      expect(decode(status.stdout)).toMatchObject({ accessKey: 'env', secretKey: 'env' })
      expect(status.stdout).not.toMatch(/ARTIUM_SECRET_|config:|artium-call-/)
      expect(status.stdout).not.toContain(directory)
      const homePage = decode(home.stdout) as { cursor: string, complete: boolean }
      expect(homePage.complete).toBe(false)
      expect(Buffer.byteLength(homePage.cursor)).toBeGreaterThan(4096)
      const homeContinuation = await toolInput('tenable-axi', ['card', 'list', '--limit', '25', '--cursor', homePage.cursor])
      const resumedHome = await run(homeContinuation.args)
      expect(resumedHome.exitCode, resumedHome.stdout).toBe(0)
      expect(resumedHome.stdout).toContain('Synthetic continuation')
      expect(decode(resumedHome.stdout)).toMatchObject({ count: 20, complete: true })
      const checked = await app.inject({ method: 'POST', url: '/v1/admin/tools/tenable-axi/test', headers, payload: {} })
      expect(checked.json()).toMatchObject({ status: 'ok' })
      const rawWrite = ['raw', 'write', '--method', 'POST', '--path', '/tags/categories', '--body-file', '-']
      const rawBody = { stdin: '{"name":"Synthetic category"}' }
      const refusedRaw = await app.inject({ method: 'POST', url: '/v1/tools/tenable-axi/run', headers, payload: { args: rawWrite, ...rawBody } })
      expect(refusedRaw.json()).toMatchObject({ error: { code: 'RAW_API_DENIED' } })
      db.prepare("UPDATE tools SET raw_api_mode = 'read-writes' WHERE name = 'tenable-axi'").run()
      db.prepare("UPDATE role_tools SET raw_api = 1 WHERE tool = 'tenable-axi'").run()
      db.prepare("UPDATE credentials SET read_only = 1 WHERE tool = 'tenable-axi'").run()
      const readOnlyRaw = await app.inject({ method: 'POST', url: '/v1/tools/tenable-axi/run', headers, payload: { args: rawWrite, ...rawBody } })
      expect(readOnlyRaw.json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
      db.prepare("UPDATE credentials SET read_only = 0 WHERE tool = 'tenable-axi'").run()
      const securityRaw = await run(rawWrite, { stdin: '{"acl":[{"permissions":16}]}' })
      expect(securityRaw.exitCode).not.toBe(0)
      expect(securityRaw.stdout).toContain('Security administration payloads')
      expect(JSON.parse(await send('/__evidence')).mutations).toBe(0)
      db.prepare("UPDATE tools SET raw_api_mode = 'read' WHERE name = 'tenable-axi'").run()
      const rawReadGrant = await app.inject({ method: 'POST', url: '/v1/tools/tenable-axi/run', headers, payload: { args: rawWrite, ...rawBody } })
      expect(rawReadGrant.json()).toMatchObject({ error: { code: 'RAW_API_DENIED' } })
      expect(JSON.parse(await send('/__evidence')).mutations).toBe(0)
      db.prepare("UPDATE tools SET raw_api_mode = 'read-writes' WHERE name = 'tenable-axi'").run()
      const sentRaw = await run(rawWrite, rawBody)
      expect(sentRaw.exitCode, sentRaw.stdout).toBe(0)
      expect(sentRaw.stdout).toContain('Synthetic category')
      expect(JSON.parse(await send('/__evidence')).mutations).toBe(1)
      expect(db.prepare("SELECT action FROM audit WHERE tool = 'tenable-axi' AND event = 'run-terminal' ORDER BY rowid DESC LIMIT 1").get())
        .toMatchObject({ action: 'unknown' })
      db.prepare("UPDATE tools SET raw_api_mode = 'off' WHERE name = 'tenable-axi'").run()
      const create = ['tag', 'category', 'create', '--name', 'Synthetic category']
      expect((await run(create)).stdout).toContain('WRITES_DISABLED')
      expect((await run(['export', 'asset', 'start'])).stdout).toContain('WRITES_DISABLED')
      const operations = ['tags-create-tag-category', 'inventory-export-assets']
      const writes = await app.inject({ method: 'PATCH', url: '/v1/admin/tools/tenable-axi/write-access', headers,
        payload: { enabled: true, operations, expectedRevision: (await settings()).json().revision } })
      expect(writes.statusCode, writes.body).toBe(200)
      expect(writes.json()).toMatchObject({ writeAccess: { enabled: true, allowedOperations: operations } })
      const preview = await run([...create, '--full'])
      expect(preview.exitCode, preview.stdout).toBe(0)
      const plan = decode(preview.stdout) as { preview: { confirm: string } }
      expect((await run([...create, '--execute', '--confirm', 'incorrect'])).stdout).toContain('CONFIRM_MISMATCH')
      expect((await run(['tag', 'category', 'delete', '--id', '11111111-1111-4111-8111-111111111111'])).stdout).toContain('OPERATION_NOT_WRITABLE')
      expect(JSON.parse(await send('/__evidence')).mutations).toBe(1)
      const written = await run([...create, '--execute', '--confirm', plan.preview.confirm])
      expect(written.exitCode, written.stdout).toBe(0)
      const bodyPath = join(directory, 'body.json')
      writeFileSync(bodyPath, '{}')
      const uploaded = await toolInput('tenable-axi', ['export', 'asset', 'start', `--body-file=${bodyPath}`, '--full'])
      const exportPreview = await run(uploaded.args, uploaded)
      expect(exportPreview.exitCode, exportPreview.stdout).toBe(0)
      const exportPlan = decode(exportPreview.stdout) as { preview: { confirm: string } }
      const exportArgs = ['export', 'asset', 'start', '--body-file', '-', '--execute', '--confirm', exportPlan.preview.confirm,
        '--intent-id', 'synthetic-export']
      const stdin = vi.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from(['{}']) as typeof process.stdin)
      let piped
      try { piped = await toolInput('tenable-axi', exportArgs) } finally { stdin.mockRestore() }
      const exported = await run(piped.args, piped)
      expect(exported.exitCode, exported.stdout).toBe(0)
      expect((await run(exportArgs, { stdin: '{}' })).stdout).toContain('ALREADY_EXECUTED')
      expect(db.prepare("SELECT action FROM audit WHERE tool = 'tenable-axi' AND event = 'run-terminal' ORDER BY rowid DESC LIMIT 1").get())
        .toMatchObject({ action: 'unknown' })
      const concurrentArgs = [...exportArgs.slice(0, -1), 'synthetic-concurrent-export']
      const concurrent = await Promise.all([run(concurrentArgs, { stdin: '{}' }), run(concurrentArgs, { stdin: '{}' })])
      expect(concurrent.filter(result => result.exitCode === 0)).toHaveLength(1)
      expect(concurrent.find(result => result.exitCode !== 0)?.stdout).toMatch(/ALREADY_EXECUTED|INTENT_NOT_RECORDED/)
      expect((await run(['card', 'list', '--limit', '1'])).exitCode).toBe(0)
      expect(db.prepare("SELECT action FROM audit WHERE tool = 'tenable-axi' AND event = 'run-terminal' ORDER BY rowid DESC LIMIT 1").get())
        .toMatchObject({ action: 'read' })
      expect(db.prepare("SELECT count(*) AS count FROM audit WHERE tool = 'tenable-axi' AND event = 'run-terminal' AND action = 'write'").get())
        .toMatchObject({ count: 3 })
      const evidence = JSON.parse(await send('/__evidence'))
      expect(evidence.mutations).toBe(4)
      expect(evidence.requests.every((request: { canaryReceived: boolean }) => request.canaryReceived)).toBe(true)
      const journals = readFileSync(log, 'utf8').trim().split('\n').map(line => JSON.parse(line))
      expect(journals.map(record => record.kind).sort()).toEqual(['intent', 'intent', 'intent', 'outcome', 'outcome', 'outcome'])
      const profiles = readdirSync(join(directory, 'profiles')).map(file => readFileSync(join(directory, 'profiles', file), 'utf8'))
      expect(profiles.join('')).not.toContain('CANARY-')
      const off = await app.inject({ method: 'PATCH', url: '/v1/admin/tools/tenable-axi/write-access', headers,
        payload: { enabled: false, expectedRevision: (await settings()).json().revision } })
      expect(off.statusCode).toBe(200)
      const disabled = await app.inject({ method: 'POST', url: '/v1/tools/tenable-axi/run', headers,
        payload: { args: [...create, '--execute', '--confirm', plan.preview.confirm] } })
      expect(disabled.statusCode).toBe(400)
      expect(disabled.json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
      const audit = db.prepare("SELECT action, arguments FROM audit WHERE tool = 'tenable-axi'").all()
      expect(audit).toEqual(expect.arrayContaining([expect.objectContaining({ action: 'write' })]))
      expect(JSON.stringify(audit)).not.toContain('CANARY-tenable')
      const credentialRevision = store.findCredential('tenable-axi')!.revision
      const rotated = await app.inject({ method: 'PATCH', url: '/v1/admin/tools/tenable-axi/credential', headers,
        payload: { value: { secretKey: 'CANARY-tenable-invalid' }, expectedRevision: credentialRevision,
          expectedToolRevision: (await settings()).json().revision } })
      expect(rotated.statusCode, rotated.body).toBe(200)
      expect(store.readCredential(store.findCredential('tenable-axi')!)).toMatchObject({
        accessKey: 'CANARY-tenable-access', secretKey: 'CANARY-tenable-invalid',
      })
      const rejected = await app.inject({ method: 'POST', url: '/v1/admin/tools/tenable-axi/test', headers, payload: {} })
      expect(rejected.json()).toMatchObject({ error: { code: 'UPSTREAM_AUTH_FAILED' } })
      expect(readdirSync(join(directory, 'calls'))).toEqual([])
    } finally { await app.close(); db.close() }
  })
}, 120_000)
