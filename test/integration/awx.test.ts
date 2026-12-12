import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createAwxAdapter } from '../../src/server/adapters/awx.js'
import { Audit } from '../../src/server/audit/audit.js'
import { redactArguments } from '../../src/server/audit/redact.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { withFakeService } from '../fake-service/fixture.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

async function withAwxApp(check: (ctx: {
  app: ReturnType<typeof createApp>
  db: ReturnType<typeof openStore>
  headers: { authorization: string }
  run: (args: string[], body?: Record<string, unknown>) => Promise<Awaited<ReturnType<ReturnType<typeof createApp>['inject']>>>
  send: (path: string, method?: string) => Promise<string>
}) => Promise<void>) {
  await withFakeService(async ({ directory, port, send }) => {
    const db = openStore(join(directory, 'artium.db'), provider)
    await seedToolUser(db)
    db.exec("UPDATE tools SET enabled = 1 WHERE name = 'awx-axi'")
    const store = createCredentialStore(db, provider)
    store.replaceCredential('awx-axi', { origin: `https://localhost:${port}`, token: 'CANARY-awx-token' }, 0, 'synthetic-development-user', Date.now())
    const adapter = createAwxAdapter(new EmbeddedSecretSource(store))
    const prepare = adapter.prepare.bind(adapter)
    adapter.prepare = async (...input) => {
      const call = await prepare(...input)
      if (call.executable === process.execPath) call.args[3] = join(process.cwd(), 'tools/node_modules/.bin/awx-axi')
      else return { ...call, executable: process.execPath, args: [join(process.cwd(), 'tools/node_modules/@knowttl/awx-axi/dist/bin/awx-axi.js'), ...call.args] }
      return call
    }
    const runner = await Runner.create(join(directory, 'calls'), { pem: readFileSync(join(directory, 'ca.crt'), 'utf8'), certificates: [] })
    const app = createApp({ db, runner, audit: new Audit(db, Date.now, () => {}), adapters: [adapter],
      resolver: new SharedIdentityResolver(store, db), credentialStore: store, environment: {} })
    const headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }
    const run = (args: string[], extra: Record<string, unknown> = {}) =>
      app.inject({ method: 'POST', url: '/v1/tools/awx-axi/run', headers, payload: { args, ...extra } })
    try { await check({ app, db, headers, run, send }) } finally { await app.close(); db.close() }
  })
}

test('AWX reads, write-gate, delegated token scoping, and audit redaction', async () => {
  await withAwxApp(async ({ app, db, headers, run }) => {
    // Read command succeeds and never leaks the stored token
    const read = await run(['user', 'list'])
    expect(read.statusCode, read.body).toBe(200)
    expect(read.body).not.toContain('CANARY-awx-token')

    // Write command is blocked while tool writes are disabled
    const blocked = await run(['job-template', 'launch', '1', '--confirm'])
    expect([400, 403]).toContain(blocked.statusCode)

    // Security-administration token creation rejects wildcards in delegated tokens
    db.exec(`UPDATE tools SET native_settings = '{"allowWrites":true,"allowSecurityAdministration":true}' WHERE name = 'awx-axi'`)
    const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })
    const proof = { ...headers, 'x-artium-reauth-ticket': reauth.json().ticket }
    const wildcard = await app.inject({ method: 'POST', url: '/v1/account/tokens', headers: proof,
      payload: { label: 'Synthetic', scope: { tools: [{ tool: 'awx-axi', commands: ['user *'] }] }, readOnly: false, reusable: false, expiresAt: Date.now() + 600_000 } })
    expect(wildcard.statusCode).toBe(400)

    // Exact writable delegated token mints cleanly
    const exact = await app.inject({ method: 'POST', url: '/v1/account/tokens', headers: proof,
      payload: { label: 'Synthetic exact', scope: { tools: [{ tool: 'awx-axi', commands: ['user token-create'] }] }, readOnly: false, reusable: false, expiresAt: Date.now() + 600_000 } })
    expect(exact.statusCode).toBe(200)

    // Audit records exist and contain no secret
    const audits = db.prepare("SELECT event, tool, outcome FROM audit WHERE tool = 'awx-axi'").all()
    expect(audits.length).toBeGreaterThanOrEqual(2)
    expect(JSON.stringify(audits)).not.toContain('CANARY-awx-token')
  })
})

test('AWX adapter blocks forbidden flags and redacts sensitive arguments', async () => {
  const adapter = createAwxAdapter({ getCredential: async () => ({ origin: 'https://controller.example', token: 'CANARY-awx-token' }) })
  const ref = { id: 'synthetic', tool: 'awx-axi' as const, revision: 1 }
  await expect(adapter.prepare(['user', 'list', '--token', 'CANARY-supplied'], ref)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  const args = ['credential', 'create', '--inputs', '{"password":"CANARY-secret"}']
  expect(redactArguments(args, adapter.sensitiveArguments(args))).not.toContain('CANARY-secret')
})
