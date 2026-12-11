import { constants, createPrivateKey, verify, X509Certificate } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createTestCertificates } from '../../test/fake-service/certificates.js'
import { FakeTokenTransport, azureTestTenant as tenantId, azureTestToken } from '../../test/fixtures/azure-token-transport.js'
import { confirmBrowserRequests } from '../../test/fixtures/confirmation.js'
import { seedToolUser } from '../../test/fixtures/tokens.js'
import type { ArtiumError } from '../shared/errors.js'
import { parseSecretReference, referenceableSecretFields } from '../shared/key-vault.js'
import { createGhAdapter } from './adapters/gh.js'
import { hybridProfile } from './adapters/hybrid.js'
import { createRestAdapter } from './adapters/rest.js'
import { tenableProfile } from './adapters/tenable.js'
import { createApp } from './app.js'
import { browserCookie } from './auth/browser.js'
import { createBrowserSession } from './auth/sessions.js'
import { Audit } from './audit/audit.js'
import { keyVaultCommand } from './key-vault-command.js'
import { KeyVaultSecrets } from './key-vault.js'
import { SharedIdentityResolver } from './policy/identity-resolver.js'
import { Runner } from './runner/runner.js'
import { backupStore, restoreStore } from './store/backup.js'
import { createCredentialStore, openStore } from './store/db.js'
import { EnvironmentKeyProvider } from './store/key-provider.js'
import { KeyVaults } from './store/key-vaults.js'
import { rotateKey } from './store/rotate-key.js'
import { EmbeddedSecretSource } from './store/secret-source.js'

const clientId = '22222222-2222-4222-8222-222222222222'
const clientSecret = 'CANARY-vault-client-secret'
const fetched = 'CANARY-fetched-secret-value'
const url = 'https://synthetic-vault.vault.azure.net'
const tmpfs = 0x01021994
const settings = { url, tenantId, clientId, auth: 'secret', clientSecret }
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })

class FakeKeyVault {
  readonly requests: { url: string, authorization: string | null }[] = []
  readonly secrets = new Map<string, string>([['api-token', fetched]])
  status = 200
  inner: string | undefined
  unreachable = false
  fetch: typeof fetch = async (input, init) => {
    this.requests.push({ url: String(input), authorization: new Headers(init?.headers).get('authorization') })
    if (this.unreachable) throw new TypeError('fetch failed')
    if (this.status !== 200) return Response.json({ error: { message: `CANARY-upstream-detail ${fetched}`, innererror: { code: this.inner } } }, { status: this.status })
    const value = this.secrets.get(new URL(String(input)).pathname.split('/')[2]!)
    return value === undefined ? Response.json({ error: { code: 'SecretNotFound' } }, { status: 404 }) : Response.json({ value })
  }
}

let certificates: string
let directory: string
let file: string
let db: Database.Database
let vaults: KeyVaults
let network: FakeTokenTransport
let vault: FakeKeyVault
let keyVaults: KeyVaultSecrets

beforeAll(() => {
  certificates = mkdtempSync(join(tmpdir(), 'artium-key-vault-certificates-'))
  createTestCertificates(certificates, ['vault.synthetic.invalid'])
})
afterAll(() => rmSync(certificates, { recursive: true, force: true }))
beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-key-vault-'))
  file = join(directory, 'artium.db')
  db = openStore(file, key)
  vaults = new KeyVaults(db, key)
  network = new FakeTokenTransport()
  vault = new FakeKeyVault()
  keyVaults = new KeyVaultSecrets(vaults, { network, fetch: vault.fetch, filesystemType: () => tmpfs })
})
afterEach(() => {
  vi.useRealTimers()
  if (db.open) db.close()
  rmSync(directory, { recursive: true, force: true })
})

const resolveToken = async (reference: string, secrets = keyVaults) => (await secrets.resolve({ token: reference }) as { token: string }).token
const pem = (name: string) => readFileSync(join(certificates, name), 'utf8')
const storeBytes = () => readdirSync(directory).filter(name => name.startsWith('artium.db')).map(name => readFileSync(join(directory, name), 'latin1')).join('')
const messageOf = (promise: Promise<unknown>) => promise.then(() => { throw new Error('Expected a failure') }, (error: ArtiumError) => `${error.code}: ${error.message}`)

const browser = (db: Database.Database) => ({ host: 'localhost', origin: 'http://localhost',
  cookie: `${browserCookie}=${createBrowserSession(db, 'synthetic-development-user', 'CANARY-csrf').id}; _csrf=CANARY-csrf` })

describe('Key Vault authentication', () => {
  it('reads a secret with a client secret service principal', async () => {
    vaults.save('main', settings, null)
    expect(await resolveToken('keyvault:api-token')).toBe(fetched)
    const form = network.requests[0]!.form
    expect(form.get('grant_type')).toBe('client_credentials')
    expect(form.get('client_id')).toBe(clientId)
    expect(form.get('client_secret')).toBe(clientSecret)
    expect(form.get('scope')).toContain('https://vault.azure.net/')
    expect(vault.requests).toEqual([{ url: `${url}/secrets/api-token?api-version=7.4`, authorization: `Bearer ${azureTestToken}` }])
  })

  it.each([undefined, 'synthetic-pem-password'])('reads a secret with a certificate service principal (password %s)', async password => {
    const privateKey = password
      ? createPrivateKey(pem('server.key')).export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: password }).toString()
      : pem('server.key')
    vaults.save('main', { url, tenantId, clientId, auth: 'certificate', certificatePem: pem('server.crt') + privateKey, certificatePassword: password }, null)
    expect(await resolveToken('keyvault:main/api-token')).toBe(fetched)
    const form = network.requests[0]!.form
    expect(form.has('client_secret')).toBe(false)
    const [header, payload, signature] = form.get('client_assertion')!.split('.')
    expect(verify('sha256', Buffer.from(`${header}.${payload}`), { key: new X509Certificate(pem('server.crt')).publicKey,
      padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(signature!, 'base64url'))).toBe(true)
    expect(storeBytes()).not.toContain('PRIVATE KEY')
  })

  it('refuses a wrong certificate password without storing anything', () => {
    const encrypted = createPrivateKey(pem('server.key')).export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' }).toString()
    expect(() => vaults.save('main', { url, tenantId, clientId, auth: 'certificate', certificatePem: pem('server.crt') + encrypted, certificatePassword: 'wrong' }, null))
      .toThrow('correct password')
    expect(vaults.list()).toEqual([])
  })

  it.each(['http://synthetic-vault.vault.azure.net', 'https://example.test', 'https://synthetic-vault.vault.azure.net.example.test',
    'https://synthetic-vault.vault.azure.net/secrets'])('refuses the vault URL %s', bad => {
    expect(() => vaults.save('main', { ...settings, url: bad }, null)).toThrow('url must be')
  })
})

describe('stored vaults', () => {
  it('keeps one default, treats a rerun as unchanged and stores no plaintext secret', () => {
    expect(vaults.save('main', settings, null)).toBe('created')
    expect(vaults.save('main', settings, null)).toBe('unchanged')
    expect(vaults.save('main', { ...settings, clientSecret: undefined }, null)).toBe('unchanged')
    expect(vaults.save('other', { ...settings, url: 'https://second-vault.vault.azure.net' }, null)).toBe('created')
    expect(vaults.list().map(item => [item.name, item.default, item.revision])).toEqual([['main', true, 1], ['other', false, 1]])
    expect(vaults.setDefault('other', null)).toBe('updated')
    expect(vaults.setDefault('other', null)).toBe('unchanged')
    expect(vaults.list().map(item => [item.name, item.default])).toEqual([['main', false], ['other', true]])
    expect(JSON.stringify(vaults.list())).not.toContain(clientSecret)
    expect(storeBytes()).not.toContain(clientSecret)
  })

  it('requires a new secret when the app identity changes and rejects a stale revision', () => {
    vaults.save('main', settings, null)
    expect(() => vaults.save('main', { ...settings, clientId: tenantId, clientSecret: undefined }, null)).toThrow('needs a client secret')
    expect(() => vaults.save('main', settings, null, 0)).toThrow('changed')
    expect(vaults.find('main')!.revision).toBe(1)
  })

  it('survives master key rotation, backup and restore', async () => {
    vaults.save('main', settings, null)
    db.close()
    const next = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 2).toString('base64') })
    rotateKey(file, key, next)
    const backup = join(directory, 'backup.db')
    await backupStore(file, backup, next)
    const restored = join(mkdtempSync(join(tmpdir(), 'artium-key-vault-restore-')), 'artium.db')
    try {
      restoreStore(backup, restored, next)
      db = openStore(restored, next)
      expect(new KeyVaults(db, next).find(undefined)).toMatchObject({ name: 'main', clientSecret })
    } finally {
      db.close()
      rmSync(join(restored, '..'), { recursive: true, force: true })
    }
  })
})

describe('references and cache', () => {
  beforeEach(() => { vaults.save('main', settings, null) })

  it.each([
    ['keyvault:api-token', { vault: undefined, name: 'api-token' }],
    ['keyvault:main/api-token#0123456789abcdef0123456789abcdef', { vault: 'main', name: 'api-token', version: '0123456789abcdef0123456789abcdef' }],
  ])('parses %s', (reference, expected) => {
    expect(parseSecretReference(reference)).toMatchObject(expected)
  })

  it('leaves local values and non-secret fields untouched', async () => {
    const credential = { token: 'CANARY-local', username: 'keyvault:api-token', defaultHeaders: { token: 'keyvault:api-token' } }
    expect(await keyVaults.resolve(credential)).toEqual(credential)
    expect(vault.requests).toHaveLength(0)
  })

  it('shares one in-flight request and keeps a value for at most five minutes', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout'] })
    const values = await Promise.all(Array.from({ length: 5 }, () => resolveToken('keyvault:api-token')))
    expect(values).toEqual(Array(5).fill(fetched))
    expect(vault.requests).toHaveLength(1)
    vault.secrets.set('api-token', 'CANARY-rotated')
    vi.advanceTimersByTime(299_000)
    expect(await resolveToken('keyvault:api-token')).toBe(fetched)
    vi.advanceTimersByTime(1_000)
    expect(await resolveToken('keyvault:api-token')).toBe('CANARY-rotated')
    expect(vault.requests).toHaveLength(2)
  })

  it('keys the cache by secret and version and drops it on clear or a vault change', async () => {
    vault.secrets.set('second', 'CANARY-second')
    expect(await Promise.all([resolveToken('keyvault:api-token'), resolveToken('keyvault:second'),
      resolveToken('keyvault:api-token#0123456789abcdef0123456789abcdef')])).toEqual([fetched, 'CANARY-second', fetched])
    expect(vault.requests.map(request => new URL(request.url).pathname).sort())
      .toEqual(['/secrets/api-token', '/secrets/api-token/0123456789abcdef0123456789abcdef', '/secrets/second'])
    keyVaults.clear()
    await resolveToken('keyvault:api-token')
    vaults.save('main', { ...settings, cacheSeconds: 60 }, null)
    await resolveToken('keyvault:api-token')
    expect(vault.requests).toHaveLength(5)
  })

  it('fetches again every time when caching is disabled and never caches a failure', async () => {
    vaults.save('main', { ...settings, cacheSeconds: 0 }, null)
    await resolveToken('keyvault:api-token')
    await resolveToken('keyvault:api-token')
    expect(vault.requests).toHaveLength(2)
    vaults.save('main', settings, null)
    vault.unreachable = true
    await expect(resolveToken('keyvault:api-token')).rejects.toThrow('unreachable')
    vault.unreachable = false
    expect(await resolveToken('keyvault:api-token')).toBe(fetched)
  })
})

describe('failures', () => {
  beforeEach(() => { vaults.save('main', settings, null) })

  const cases: [string, () => void, string][] = [
    ['vault down', () => { vault.unreachable = true }, 'the vault is unreachable'],
    ['no role', () => { vault.status = 403 }, 'access is denied; the app identity needs the Key Vault Secrets User role on the vault'],
    ['firewall', () => { vault.status = 403; vault.inner = 'ForbiddenByFirewall' }, 'firewall'],
    ['wrong tenant', () => { network.status = 400; network.response = { error: 'invalid_request', error_description: 'AADSTS90002: CANARY-detail' } }, 'the tenant ID or client ID is wrong (AADSTS90002)'],
    ['bad secret', () => { network.status = 401; network.response = { error: 'invalid_client', error_description: 'AADSTS7000215: CANARY-detail' } }, 'the client secret or certificate was rejected (AADSTS7000215)'],
    ['identity down', () => { network.failure = 'fetch failed' }, 'the identity service is unreachable'],
  ]

  it.each(cases)('reports %s for a call and a check without leaking anything', async (_name, arrange, cause) => {
    arrange()
    const call = await messageOf(resolveToken('keyvault:api-token'))
    expect(call).toContain('KEY_VAULT_FAILED: Key Vault "main", secret "api-token": ')
    expect(call).toContain(cause)
    const check = await messageOf(keyVaults.check('main'))
    expect(check).toContain('KEY_VAULT_FAILED: Key Vault "main": ')
    expect(check).toContain(cause)
    expect(call + check).not.toContain('CANARY')
  })

  it('passes a check when the probe secret does not exist and names a missing secret', async () => {
    await expect(keyVaults.check('main')).resolves.toBeUndefined()
    expect(await messageOf(resolveToken('keyvault:absent'))).toBe('KEY_VAULT_FAILED: Key Vault "main", secret "absent": the secret or version was not found.')
    expect(await messageOf(resolveToken('keyvault:gone/absent'))).toBe('KEY_VAULT_FAILED: Key Vault "gone", secret "absent": the vault is not configured.')
  })
})

describe('shared credential mechanism', () => {
  let store: ReturnType<typeof createCredentialStore>
  beforeEach(() => {
    vaults.save('main', settings, null)
    store = createCredentialStore(db, key)
  })

  it('gives an adapter the vault value as a scanned secret and fails without a fallback', async () => {
    const reference = store.createInstance('gh-axi', { name: 'main', description: '' },
      { origin: 'https://github.synthetic.test', auth: 'token', token: 'keyvault:api-token' }, null as never, Date.now())
    const adapter = createGhAdapter(new EmbeddedSecretSource(store, keyVaults))
    const prepared = await adapter.prepare(['repo', 'view', '-R', 'synthetic/repository'], reference)
    expect(prepared.secrets).toEqual([fetched])
    expect(JSON.stringify([prepared.args, prepared.files])).not.toContain(fetched)
    keyVaults.clear()
    vault.status = 403
    expect(await messageOf(adapter.prepare(['repo', 'view', '-R', 'synthetic/repository'], reference))).toContain('Key Vault "main", secret "api-token": access is denied')
  })

  it.each([[tenableProfile, { accessKey: 'keyvault:main/access#0123456789abcdef0123456789abcdef', secretKey: 'keyvault:secret-key' }],
    [hybridProfile, { apiKey: 'keyvault:main/api-token' }]])('accepts references where a tool restricts secret characters', (profile, value) => {
    expect(profile.parseInput(value).value).toMatchObject(value)
  })

  it('treats every secret field in the published tool schemas as referenceable', () => {
    const inventories = new URL('../../tools/inventories/', import.meta.url)
    const names = new Set<string>()
    const visit = (node: unknown, name: string) => {
      if (!node || typeof node !== 'object') return
      if ((node as Record<string, unknown>)['x-secret'] === true) names.add(name)
      for (const [child, value] of Object.entries(node)) visit(value, child)
    }
    for (const file of readdirSync(inventories).filter(file => file.endsWith('.json'))) {
      visit(JSON.parse(readFileSync(new URL(file, inventories), 'utf8')), '')
    }
    expect([...names].filter(name => !referenceableSecretFields.has(name))).toEqual([])
  })
})

describe('memory-only custody', () => {
  it.each([['tmpfs', tmpfs], ['ramfs', 0x858458f6]])('hands out fetched values when scratch storage is %s', async (_name, type) => {
    vaults.save('main', settings, null)
    expect(await resolveToken('keyvault:api-token', new KeyVaultSecrets(vaults, { network, fetch: vault.fetch, filesystemType: () => type }))).toBe(fetched)
  })

  it.each([['a disk', () => 0xef53], ['unreadable', () => { throw new Error('ENOENT') }]])('contacts nothing when scratch storage is %s', async (_name, filesystemType) => {
    vaults.save('main', settings, null)
    const secrets = new KeyVaultSecrets(vaults, { network, fetch: vault.fetch, filesystemType })
    expect(await messageOf(resolveToken('keyvault:api-token', secrets)))
      .toBe('KEY_VAULT_FAILED: Key Vault "main", secret "api-token": temporary storage is not memory-backed.')
    expect([network.requests, vault.requests]).toEqual([[], []])
    expect(await secrets.resolve({ token: 'CANARY-local-token' })).toEqual({ token: 'CANARY-local-token' })
  })
})

describe('command line setup', () => {
  const run = (...args: string[]) => keyVaultCommand(args, file, key, { network, fetch: vault.fetch })

  it('adds, reruns, checks, lists and removes a vault without printing a secret', async () => {
    db.close()
    const secretFile = join(directory, 'client-secret')
    writeFileSync(secretFile, clientSecret + '\n')
    const set = ['set', 'main', '--url', url, '--tenant', tenantId, '--client', clientId, '--client-secret-file', secretFile]
    const output = [await run(...set), await run(...set), await run('set', 'main'), await run('check', 'main'), await run('list')]
    expect(output.slice(0, 3)).toEqual([expect.stringContaining('status: created'), expect.stringContaining('status: unchanged'), expect.stringContaining('status: unchanged')])
    expect(output[3]).toContain('status: ok')
    expect(output[4]).toContain('"name":"main"')
    expect(output.join('')).not.toContain('CANARY')
    expect(await run('remove', 'main')).toContain('status: removed')
    expect(await run('remove', 'main')).toContain('status: unchanged')
    db = openStore(file, key)
    expect(db.prepare("SELECT action, target_id FROM audit WHERE action LIKE 'key-vault-%' LIMIT 1").all()).toEqual([{ action: 'key-vault-set', target_id: 'main' }])
  })
})

describe('admin surface and tool calls', () => {
  it('configures a vault, saves a reference and sends the vault value upstream', async () => {
    const authorizations: (string | undefined)[] = []
    const upstream = createServer((request, response) => {
      authorizations.push(request.headers.authorization)
      response.setHeader('content-type', 'application/json').end('{"ok":true}')
    }).listen(0, '127.0.0.1')
    await new Promise(resolve => upstream.once('listening', resolve))
    await seedToolUser(db)
    db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'rest-axi'")
    const store = createCredentialStore(db, key)
    const environment = { ARTIUM_ALLOW_INSECURE_HTTP: '1' }
    vi.stubEnv('ARTIUM_ALLOW_INSECURE_HTTP', '1')
    const logged: string[] = []
    const app = createApp({ db, audit: new Audit(db, Date.now, line => { logged.push(line) }), runner: await Runner.create(join(directory, 'calls')),
      credentialStore: store, keyVaults, resolver: new SharedIdentityResolver(store, db), environment,
      adapters: [createRestAdapter(db, store, environment, new EmbeddedSecretSource(store, keyVaults))] })
    try {
      confirmBrowserRequests(app)
      const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
      const headers: Record<string, string> = { authorization: 'Bearer ' + login.json().accessToken }
      headers['x-artium-reauth-ticket'] = (await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })).json().ticket
      const bodies: string[] = []
      const send = async (method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, payload?: object, extraHeaders?: Record<string, string>) => {
        const response = await app.inject({ method, url: path, headers: { ...headers, ...extraHeaders }, payload })
        bodies.push(response.body)
        return response
      }
      const saved = await send('PUT', '/v1/admin/key-vaults', { ...settings, name: 'main', expectedRevision: 0 })
      expect(saved.json()).toMatchObject({ status: 'created', vault: { name: 'main', default: true, revision: 1 } })
      expect((await send('POST', '/v1/admin/key-vaults/main/check', {})).json()).toEqual({ status: 'ok' })
      const revision = (await send('GET', '/v1/admin/tools/rest-axi')).json().revision
      const config = (token: string) => ({ baseUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`, auth: { type: 'bearer', token } })
      const missing = await send('POST', '/v1/admin/tools/rest-axi/instances', { name: 'api', value: config('keyvault:absent-vault/api-token'), expectedToolRevision: revision })
      expect(missing.json().error.message).toBe('Key Vault "absent-vault" is not configured.')
      expect((await send('POST', '/v1/admin/tools/rest-axi/instances', { name: 'api', value: config('keyvault:api-token'), expectedToolRevision: revision })).statusCode).toBe(200)
      const call = () => send('POST', '/v1/tools/rest-axi/run', { args: ['call', 'api', 'GET', '/items'] })
      expect((await call()).statusCode).toBe(200)
      expect(authorizations.at(-1)).toBe(`Bearer ${fetched}`)
      const calls = authorizations.length
      vault.status = 403
      keyVaults.clear()
      const denied = await call()
      expect(denied.json().error).toMatchObject({ code: 'KEY_VAULT_FAILED', message: expect.stringContaining('Key Vault "main", secret "api-token": access is denied') })
      expect((await send('POST', '/v1/admin/key-vaults/main/check', {})).statusCode).toBe(502)
      expect(authorizations).toHaveLength(calls)
      const page = await app.inject({ url: '/admin/settings/key-vaults', headers: browser(db) })
      expect(page.statusCode).toBe(200)
      expect(page.body).toContain(url)
      bodies.push(page.body)
      expect((await send('DELETE', '/v1/admin/key-vaults/main', { expectedRevision: 1 }, { 'x-artium-confirm-name': 'main' })).json()).toEqual({ removed: true })
      const everything = bodies.join('') + logged.join('') + JSON.stringify(db.prepare('SELECT * FROM audit').all())
      expect(everything).not.toContain(clientSecret)
      expect(everything).not.toContain(fetched)
      expect(storeBytes()).not.toContain(fetched)
      expect(db.prepare("SELECT action, outcome FROM audit WHERE action LIKE '%key-vault' ORDER BY id").all()).toEqual([
        { action: 'save-key-vault', outcome: 'success' }, { action: 'check-key-vault', outcome: 'success' },
        { action: 'check-key-vault', outcome: 'KEY_VAULT_FAILED' }, { action: 'delete-key-vault', outcome: 'success' },
      ])
    } finally {
      vi.unstubAllEnvs()
      await app.close()
      upstream.close()
    }
  })
})
