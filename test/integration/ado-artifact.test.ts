import { createHash } from 'node:crypto'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { decode } from '@toon-format/toon'
import { expect, test } from 'vitest'
import { toolRunPlugin } from '../../src/server/routes/tool-run.js'
import { createPluginApp } from '../fixtures/plugin-app.js'
import { createAdoAdapter } from '../../src/server/adapters/ado.js'
import { Audit } from '../../src/server/audit/audit.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { adoArtifactZip, adoLargeArtifactBytes } from '../fake-service/ado-artifact.mjs'
import { withFakeService } from '../fake-service/fixture.js'
import { grantToolAccess, issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

const transport = fileURLToPath(new URL('../fake-service/ado-transport.mjs', import.meta.url))
const installed = join(process.cwd(), 'tools/node_modules/.bin/ado-axi')
const pinned = join(process.cwd(), 'tools/node_modules/@knowttl/ado-axi/dist/bin/ado-axi.js')

async function withAdoService(check: (context: {
  app: ReturnType<typeof createPluginApp>, db: ReturnType<typeof openStore>, headers: { authorization: string },
  run: (args: string[]) => Promise<Awaited<ReturnType<ReturnType<typeof createPluginApp>['inject']>>>,
  requests: () => Promise<{ host: string, path: string, query: Record<string, string> }[]>, lines: string[], directory: string,
}) => Promise<void>, { occupyResultPath = false } = {}) {
  await withFakeService(async ({ directory, port, send }) => {
    const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
    const db = openStore(join(directory, 'artium.db'), provider)
    await seedToolUser(db)
    grantToolAccess(db, 'synthetic-other-user')
    db.exec("UPDATE tools SET enabled = 1 WHERE name = 'ado-axi'")
    const store = createCredentialStore(db, provider)
    store.replaceCredential('ado-axi', { org: 'synthetic-org', project: 'Synthetic Project', auth: 'pat', token: 'CANARY-ado-pat' },
      0, 'synthetic-development-user', Date.now())
    const adapter = createAdoAdapter(new EmbeddedSecretSource(store))
    const prepare = adapter.prepare.bind(adapter)
    adapter.prepare = async (...input) => {
      const call = await prepare(...input)
      const environment = { ...call.environment, ARTIUM_TEST_ADO_ORIGIN: `https://localhost:${port}` }
      if (call.executable !== process.execPath) return { ...call, environment, executable: process.execPath, args: ['--import', transport, pinned, ...call.args] }
      const args = ['--import', transport, ...call.args]
      args[args.indexOf('-e') + 2] = installed
      const files = occupyResultPath && call.protectedResult?.source === 'file'
        ? [...call.files, { name: call.protectedResult.name, content: 'synthetic occupied destination' }] : call.files
      return { ...call, environment, args, files }
    }
    const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
    const lines: string[] = []
    const app = createPluginApp({ db, audit: new Audit(db, Date.now, line => lines.push(line)), environment: {},
      mount: shell => shell.mount(toolRunPlugin, { runner, adapters: [adapter], resolver: new SharedIdentityResolver(store, db) }) })
    const headers = { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-development-user')}` }
    const run = (args: string[]) => app.inject({ method: 'POST', url: '/v1/tools/ado-axi/run', headers, payload: { args } })
    const requests = async () => (JSON.parse(await send('/__evidence')) as { requests: { host: string, path: string, query: Record<string, string> }[] })
      .requests.filter(request => request.host?.endsWith('dev.azure.com'))
    await send('/__ado/reset', 'POST')
    try { await check({ app, db, headers, run, requests, lines, directory }) }
    finally { await app.close(); db.close() }
  })
}

test('an ADO pipeline artifact downloads once as a protected result of the exact ZIP (#595)', async () => {
  await withAdoService(async ({ app, db, headers, run, requests, lines, directory }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'download', '8', '--name', 'drop', '--project', 'Selected Project'])
    expect(response.json(), response.body).toMatchObject({ exitCode: 0, stderr: '' })
    const sha256 = createHash('sha256').update(adoArtifactZip).digest('hex')
    const output = decode(response.json().stdout) as { result: { path: string } }
    expect(output).toMatchObject({ artifact: { run: 8, name: 'drop', bytes: adoArtifactZip.length },
      result: { operation: 'artifact-download', bytes: adoArtifactZip.length, sha256 } })
    expect(response.body).not.toMatch(/Synthetic artifact|CANARY-|calls|artium-result/)
    expect(await requests()).toEqual([expect.objectContaining({ host: 'dev.azure.com',
      path: '/synthetic-org/Selected%20Project/_apis/build/builds/8/artifacts', query: expect.objectContaining({ artifactName: 'drop', $format: 'zip' }) })])
    const other = await app.inject({ method: 'GET', url: output.result.path,
      headers: { authorization: `Bearer ${issueTestAccessToken(db, 'synthetic-other-user')}` } })
    expect(other.statusCode).toBe(404)
    const probe = await app.inject({ method: 'HEAD', url: output.result.path, headers })
    expect(probe.statusCode).toBe(404)
    const downloaded = await app.inject({ method: 'GET', url: output.result.path, headers })
    expect(downloaded.statusCode, downloaded.body).toBe(200)
    expect(downloaded.rawPayload.equals(adoArtifactZip)).toBe(true)
    expect(downloaded.headers['cache-control']).toBe('no-store')
    expect((await app.inject({ method: 'GET', url: output.result.path, headers })).statusCode).toBe(404)
    const audit = db.prepare("SELECT event, arguments FROM audit WHERE tool = 'ado-axi'").all() as { event: string, arguments: string | null }[]
    expect(JSON.parse(audit.find(row => row.event === 'protected-result')!.arguments!)).toMatchObject({ operation: 'artifact-download', bytes: adoArtifactZip.length, sha256 })
    expect(lines.join('\n') + JSON.stringify(audit)).not.toMatch(/Synthetic artifact|CANARY-|sig=/)
    expect(readdirSync(join(directory, 'calls'))).toEqual([])
  })
}, 60_000)

test('an ADO pipeline artifact over the protected result limit fails with SIZE_LIMIT and states the limit (#595)', async () => {
  await withAdoService(async ({ run, db }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'download', '8', '--name', 'large'])
    expect(response.json(), response.body).toMatchObject({ exitCode: 1 })
    expect(decode(response.json().stdout)).toMatchObject({ code: 'SIZE_LIMIT',
      error: 'artifact exceeds the managed download limit of 4194304 bytes' })
    expect(response.json().stdout).not.toContain('/v1/results/')
    expect(db.prepare("SELECT COUNT(*) AS count FROM audit WHERE event = 'protected-result'").get()).toEqual({ count: 0 })
  })
}, 60_000)

test('an ADO artifact write failure returns a fixed diagnostic without a private path', async () => {
  await withAdoService(async ({ run, directory }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'download', '8', '--name', 'drop'])
    expect(response.json(), response.body).toMatchObject({ exitCode: 1, stderr: '' })
    expect(decode(response.json().stdout)).toEqual({ code: 'TEMP_UNAVAILABLE', error: 'The protected artifact could not be saved.' })
    expect(readdirSync(join(directory, 'calls'))).toEqual([])
  }, { occupyResultPath: true })
}, 60_000)

test.each([
  ['--out', '/tmp/drop.zip'], ['--out=drop.zip'], ['--force'],
])('a caller-chosen ADO artifact destination stays refused: %s (#595)', async (...flag) => {
  await withAdoService(async ({ run, requests }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'download', '8', '--name', 'drop', ...flag])
    expect(response.json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
    expect(await requests()).toEqual([])
  })
}, 60_000)

test('ADO artifact download refuses a project dot segment before sending a request', async () => {
  await withAdoService(async ({ run, requests }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'download', '8', '--name', 'drop', '--project=..'])
    expect(response.json(), response.body).toMatchObject({ exitCode: 2, stderr: '' })
    expect(decode(response.json().stdout)).toEqual({ code: 'VALIDATION_ERROR',
      error: 'The artifact project must be a single Azure DevOps project name or ID.' })
    expect(await requests()).toEqual([])
  })
}, 60_000)

test.each([
  ['redirect', 'REDIRECT_REFUSED'], ['descriptor', 'RESPONSE_INVALID'],
])('ADO artifact download refuses a %s response without a protected result', async (name, code) => {
  await withAdoService(async ({ run, db, requests, lines }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'download', '8', '--name', name])
    expect(response.json(), response.body).toMatchObject({ exitCode: 1, stderr: '' })
    const output = decode(response.json().stdout)
    expect(output).toMatchObject({ code })
    if (code === 'REDIRECT_REFUSED') expect(output).toMatchObject({ help: [expect.stringContaining('Azure DevOps web interface')] })
    expect(output).not.toHaveProperty('result')
    expect(await requests()).toEqual([expect.objectContaining({ host: 'dev.azure.com',
      query: expect.objectContaining({ artifactName: name, $format: 'zip' }) })])
    const audit = db.prepare("SELECT event, arguments FROM audit WHERE tool = 'ado-axi'").all()
    expect(audit).not.toContainEqual(expect.objectContaining({ event: 'protected-result' }))
    expect(response.body + lines.join('\n') + JSON.stringify(audit)).not.toMatch(/CANARY-signed|sig=|artifacts\.dev\.azure\.com/)
  })
}, 60_000)

test.each([['--full'], ['--fields', 'name']])('ADO artifact download refuses projection flag %s', async (...flags) => {
  await withAdoService(async ({ run, requests }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'download', '8', '--name', 'drop', ...flags])
    expect(response.json()).toMatchObject({ error: { code: 'INVALID_INPUT', message: expect.stringContaining(`Unknown flag ${flags[0]}`) } })
    expect(await requests()).toEqual([])
  })
}, 60_000)

test.each([[], ['--full'], ['--fields', 'name,bytes']])('ADO artifact list %j never prints a signed URL (#595)', async (...flags) => {
  await withAdoService(async ({ run }) => {
    const response = await run(['pipeline', 'runs', 'artifact', 'list', '8', ...flags])
    expect(response.json(), response.body).toMatchObject({ exitCode: 0 })
    expect(decode(response.json().stdout)).toMatchObject({ artifacts: [{ name: 'drop', bytes: String(adoArtifactZip.length) },
      { name: 'large', bytes: String(adoLargeArtifactBytes) }] })
    expect(response.body).not.toMatch(/CANARY-signed|sig=|artifacts\.dev\.azure\.com/)
  })
}, 60_000)
