import { execFileSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { chmodSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { adminPassword, auditRows, Browser, createIntakeServer, type IntakeServer } from './fixtures/secret-intake.js'

let server: IntakeServer
let http: ReturnType<typeof createServer>
let env: NodeJS.ProcessEnv
let bundle: string
const requests: string[] = []
const captured: string[] = []

beforeAll(async () => {
  server = await createIntakeServer()
  bundle = join(server.directory, 'artium-axi.mjs')
  execFileSync(process.execPath, [resolve('scripts/build-cli.mjs'), bundle], { stdio: 'inherit' })
  http = createServer(async (req, res) => {
    requests.push(req.url!)
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const response = await server.app.inject({ method: req.method as 'GET', url: req.url!, headers: req.headers, payload: chunks.length ? Buffer.concat(chunks) : undefined })
    res.writeHead(response.statusCode, response.headers as Record<string, string | string[]>)
    res.end(response.rawPayload)
  })
  http.listen(0, '127.0.0.1')
  await once(http, 'listening')
  const home = join(server.directory, 'client')
  env = { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, 'config'), ARTIUM_AXI_URL: `http://127.0.0.1:${(http.address() as AddressInfo).port}`, ARTIUM_AXI_TEST_HTTP: '1' }
  const passwordFile = join(server.directory, 'admin-password')
  writeFileSync(passwordFile, adminPassword, { mode: 0o600 })
  chmodSync(passwordFile, 0o600)
  expect((await cli(['login', '--username', 'synthetic-user', '--password-file', passwordFile]).done).code).toBe(0)
  expect((await cli(['admin', 'reauth', '--password-file', passwordFile]).done).code).toBe(0)
})

afterAll(async () => {
  await new Promise(done => http.close(done))
  await server.close()
})

function cli(args: string[]) {
  const child = spawn(process.execPath, [bundle, ...args], { cwd: server.directory, env, timeout: 30_000 })
  let stdout = '', stderr = ''
  let announce: (code: string) => void
  const code = new Promise<string>(done => { announce = done })
  child.stdout.on('data', chunk => { stdout += chunk })
  child.stderr.on('data', chunk => {
    stderr += chunk
    const match = /^code: (\S+)$/m.exec(stderr)
    if (match) announce(match[1]!)
  })
  const done = once(child, 'close').then(([status]) => {
    captured.push(stdout, stderr)
    return { code: status as number, stdout, stderr }
  })
  return { code, done }
}

async function complete(args: string[], secrets: Record<string, string>) {
  const run = cli(args)
  const userCode = await Promise.race([run.code, run.done.then(result => { throw new Error(`CLI exited without a code: ${result.stdout}${result.stderr}`) })])
  const browser = await new Browser(server).signIn()
  const submitted = await browser.submit(userCode, secrets)
  expect(submitted.statusCode, submitted.body).toBe(200)
  const result = await run.done
  expect(result.code, result.stdout + result.stderr).toBe(0)
  expect(result.stderr).toContain(`open: ${env.ARTIUM_AXI_URL}/admin/secret-intake?code=${userCode}`)
  return result.stdout
}

function clientFiles(directory = join(server.directory, 'client')): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => entry.isDirectory() ? clientFiles(join(directory, entry.name)) : [join(directory, entry.name)])
}

const intakeCount = () => auditRows(server).filter(r => r.action === 'secret-intake-create').length
const create = ['admin', 'instances', 'create', 'falcon-axi', 'prod', '--field', 'clientId=synthetic-client', '--field', 'region=us-1']

test('dry run creates no intake and other secret sources are refused offline', async () => {
  server.store.createInstance('falcon-axi', { name: 'staging', description: '' }, { clientId: 'synthetic-client', clientSecret: 'CANARY-staging', region: 'us-1' }, 'synthetic-development-user', Date.now())
  const dryRuns = [create, ['admin', 'instances', 'credential', 'falcon-axi', 'staging'], ['admin', 'users', 'create', '--username', 'dry-user', '--display-name', 'Dry']]
  for (const command of dryRuns) {
    const startedAt = requests.length
    const dry = await cli([...command, '--browser-secret-intake', '--dry-run']).done
    expect(dry.code, dry.stdout + dry.stderr).toBe(0)
    expect(dry.stdout).toContain('status: dry-run')
    expect(dry.stdout).toMatch(/accessFingerprint: [A-Za-z0-9_-]{43}/)
    expect(dry.stdout).toContain(`next: artium-axi ${command.join(' ')} --browser-secret-intake\n`)
    expect(requests.slice(startedAt).filter(url => url.includes('secret-intake'))).toEqual([])
  }
  expect(intakeCount()).toBe(0)
  expect(server.store.listInstances('falcon-axi').map(i => i.name)).toEqual(['staging'])
  expect(server.db.prepare("SELECT username FROM users WHERE username = 'dry-user'").all()).toEqual([])
  const before = requests.length
  const combined = await cli([...create, '--browser-secret-intake', '--secret-file', 'clientSecret=/nonexistent']).done
  expect(combined.code).toBe(2)
  expect(combined.stdout + combined.stderr).toContain('cannot be combined')
  expect(requests.slice(before).filter(url => url.includes('secret-intake'))).toEqual([])
  expect(intakeCount()).toBe(0)
})

test('a non-TTY CLI run stores browser-submitted secrets and no secret byte reaches the client host', async () => {
  expect(await complete([...create, '--browser-secret-intake'], { clientSecret: 'CANARY-live-create' })).toContain('status: created')
  expect(await complete(['admin', 'instances', 'credential', 'falcon-axi', 'prod', '--browser-secret-intake'], { clientSecret: 'CANARY-live-save' })).toContain('status: saved')
  expect(server.store.readCredential(server.store.listInstances('falcon-axi')[0]!)).toMatchObject({ clientSecret: 'CANARY-live-save' })
  expect(await complete(['admin', 'users', 'create', '--username', 'live-user', '--display-name', 'Live', '--browser-secret-intake'], { temporaryPassword: 'CANARY-live-temporary' })).toContain('status: created')
  expect(await complete(['admin', 'users', 'reset-password', 'live-user', '--browser-secret-intake'], { temporaryPassword: 'CANARY-live-reset' })).toContain('status: reset')
  expect(await complete(['admin', 'ssh', 'credentials', 'save', 'live-key', '--browser-secret-intake'], { password: 'CANARY-live-ssh' })).toContain('status: created')
  const provider = await cli(['admin', 'sso', 'providers', 'create', '--name', 'Live OIDC', '--kind', 'oidc', '--issuer', 'https://identity.example']).done
  expect(provider.code, provider.stdout + provider.stderr).toBe(0)
  expect(await complete(['admin', 'sso', 'providers', 'credential', 'Live OIDC', '--field', 'clientId=synthetic-web-client', '--field', 'auth=secret', '--browser-secret-intake'], { clientSecret: 'CANARY-live-oidc' })).toContain('status: saved')

  expect(requests.filter(url => url.includes('secret-intake')).every(url => !url.includes('?'))).toBe(true)
  const clientDisk = clientFiles().map(file => readFileSync(file, 'latin1'))
  for (const text of [...captured, ...clientDisk, JSON.stringify(auditRows(server))]) expect(text).not.toMatch(/CANARY-live/)
}, 60_000)
