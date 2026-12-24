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
import { restrictEveryTool } from '../../test/fixtures/tool-settings.js'
import type { ArtiumError } from '../shared/errors.js'
import { parseSecretReference, referenceableSecretFields } from '../shared/key-vault.js'
import { createGhAdapter } from './adapters/gh.js'
import { hybridProfile } from './adapters/hybrid.js'
import { createRestAdapter } from './adapters/rest.js'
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
  status = 200; inner: string | undefined; unreachable = false
  fetch: typeof fetch = async (input, init) => {
    this.requests.push({ url: String(input), authorization: new Headers(init?.headers).get('authorization') })
    if (this.unreachable) throw new TypeError('fetch failed')
    if (this.status !== 200) return Response.json({ error: { message: `CANARY-detail ${fetched}`, innererror: { code: this.inner } } }, { status: this.status })
    const value = this.secrets.get(new URL(String(input)).pathname.split('/')[2]!)
    return value === undefined ? Response.json({ error: { code: 'SecretNotFound' } }, { status: 404 }) : Response.json({ value })
  }
}

let certificates: string, directory: string, file: string, db: Database.Database, vaults: KeyVaults, network: FakeTokenTransport, vault: FakeKeyVault, keyVaults: KeyVaultSecrets

beforeAll(() => { certificates = mkdtempSync(join(tmpdir(), 'artium-kv-certs-')); createTestCertificates(certificates, ['vault.synthetic.invalid']) })
afterAll(() => rmSync(certificates, { recursive: true, force: true }))
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-key-vault-'))
  file = join(directory, 'artium.db')
  db = openStore(file, key)
  vaults = new KeyVaults(db, key)
  network = new FakeTokenTransport()
  vault = new FakeKeyVault()
  keyVaults = new KeyVaultSecrets(vaults, { network, fetch: vault.fetch, filesystemType: () => tmpfs })
})
afterEach(() => { vi.useRealTimers(); if (db.open) db.close(); rmSync(directory, { recursive: true, force: true }) })

const resolveToken = async (ref: string, secrets = keyVaults) => (await secrets.resolve({ token: ref }) as { token: string }).token
const pem = (name: string) => readFileSync(join(certificates, name), 'utf8')
const storeBytes = () => readdirSync(directory).filter(n => n.startsWith('artium.db')).map(n => readFileSync(join(directory, n), 'latin1')).join('')
const messageOf = (p: Promise<unknown>) => p.then(() => { throw new Error('Expected failure') }, (e: ArtiumError) => `${e.code}: ${e.message}`)

describe('Key Vault authentication, storage, rotation, and custody', () => {
  it('authenticates with secret or encrypted PS256 cert, rejects bad passwords/URLs, and encrypts at rest', async () => {
    vaults.save('main', settings, null)
    expect(await resolveToken('keyvault:api-token')).toBe(fetched)
    expect(vault.requests).toEqual([{ url: `${url}/secrets/api-token?api-version=7.4`, authorization: `Bearer ${azureTestToken}` }])

    const encKey = createPrivateKey(pem('server.key')).export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' }).toString()
    expect(() => vaults.save('cert', { url, tenantId, clientId, auth: 'certificate', certificatePem: pem('server.crt') + encKey, certificatePassword: 'wrong' }, null)).toThrow('correct password')
    vaults.save('cert', { url, tenantId, clientId, auth: 'certificate', certificatePem: pem('server.crt') + encKey, certificatePassword: 'right' }, null)
    expect(await resolveToken('keyvault:cert/api-token')).toBe(fetched)
    const [h, p, sig] = network.requests.at(-1)!.form.get('client_assertion')!.split('.')
    expect(verify('sha256', Buffer.from(`${h}.${p}`), { key: new X509Certificate(pem('server.crt')).publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(sig!, 'base64url'))).toBe(true)
    expect(storeBytes()).not.toMatch(/PRIVATE KEY|CANARY-vault-client-secret/)
    for (const bad of ['http://synthetic-vault.vault.azure.net', 'https://example.test', 'https://synthetic-vault.vault.azure.net/secrets']) {
      expect(() => vaults.save('bad', { ...settings, url: bad }, null)).toThrow('url must be')
    }
  })

  it('manages defaults/revisions and survives master key rotation, backup, and restore', async () => {
    expect(vaults.save('main', settings, null)).toBe('created')
    expect(vaults.save('main', { ...settings, clientSecret: undefined }, null)).toBe('unchanged')
    expect(() => vaults.save('main', { ...settings, clientId: tenantId, clientSecret: undefined }, null)).toThrow('needs a client secret')
    expect(() => vaults.save('main', settings, null, 0)).toThrow('changed')
    expect(vaults.save('other', { ...settings, url: 'https://second-vault.vault.azure.net' }, null)).toBe('created')
    expect(vaults.setDefault('other', null)).toBe('updated')
    db.close()
    const next = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 2).toString('base64') })
    rotateKey(file, key, next)
    const backup = join(directory, 'backup.db')
    await backupStore(file, backup, next)
    const restored = join(mkdtempSync(join(tmpdir(), 'artium-kv-restore-')), 'artium.db')
    try {
      restoreStore(backup, restored, next)
      db = openStore(restored, next)
      expect(new KeyVaults(db, next).find('main')).toMatchObject({ name: 'main', clientSecret })
    } finally { db.close(); rmSync(join(restored, '..'), { recursive: true, force: true }) }
  })

  it('caches with 5m TTL, coalesces in-flight calls, refuses non-memory scratch, and maps failures without leaks', async () => {
    vaults.save('main', settings, null)
    expect(parseSecretReference('keyvault:main/api-token#0123456789abcdef0123456789abcdef')).toMatchObject({ vault: 'main', name: 'api-token', version: '0123456789abcdef0123456789abcdef' })
    expect(await keyVaults.resolve({ token: 'CANARY-local', username: 'keyvault:api-token' })).toEqual({ token: 'CANARY-local', username: 'keyvault:api-token' })
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout'] })
    expect(await Promise.all([resolveToken('keyvault:api-token'), resolveToken('keyvault:api-token')])).toEqual([fetched, fetched])
    expect(vault.requests).toHaveLength(1)
    vault.secrets.set('api-token', 'CANARY-rotated')
    vi.advanceTimersByTime(300_000)
    expect(await resolveToken('keyvault:api-token')).toBe('CANARY-rotated')
    vi.useRealTimers()

    const disk = new KeyVaultSecrets(vaults, { network, fetch: vault.fetch, filesystemType: () => 0xef53 })
    expect(await messageOf(resolveToken('keyvault:api-token', disk))).toContain('temporary storage is not memory-backed')

    for (const [arrange, cause] of [
      [() => { vault.status = 403; vault.inner = 'ForbiddenByFirewall' }, 'firewall'],
      [() => { network.status = 401; network.response = { error: 'invalid_client', error_description: 'AADSTS7000215: CANARY-detail' } }, 'AADSTS7000215'],
    ] as const) {
      keyVaults.clear(); vault.status = 200; vault.inner = undefined; network.status = 200; arrange()
      const msg = await messageOf(resolveToken('keyvault:api-token')) + await messageOf(keyVaults.check('main'))
      expect(msg).toContain(cause)
      expect(msg).not.toContain('CANARY')
    }
  })

  it('integrates with adapters, covers all x-secret inventory fields, CLI setup, and admin REST calls', async () => {
    const inventories = new URL('../../tools/inventories/', import.meta.url)
    const names = new Set<string>()
    const visit = (node: unknown, name: string) => {
      if (!node || typeof node !== 'object') return
      if ((node as Record<string, unknown>)['x-secret'] === true) names.add(name)
      for (const [k, v] of Object.entries(node)) visit(v, k)
    }
    for (const f of readdirSync(inventories).filter(f => f.endsWith('.json'))) visit(JSON.parse(readFileSync(new URL(f, inventories), 'utf8')), '')
    expect([...names].filter(n => !referenceableSecretFields.has(n))).toEqual([])
    expect(hybridProfile.parseInput({ apiKey: 'keyvault:main/api-token' }).value).toMatchObject({ apiKey: 'keyvault:main/api-token' })

    db.close()
    const secretFile = join(directory, 'client-secret')
    writeFileSync(secretFile, clientSecret + '\n')
    const cli = (...args: string[]) => keyVaultCommand(args, file, key, { network, fetch: vault.fetch })
    expect(await cli('set', 'main', '--url', url, '--tenant', tenantId, '--client', clientId, '--client-secret-file', secretFile)).toContain('status: created')
    expect(await cli('check', 'main')).toContain('status: ok')
    expect(await cli('remove', 'main')).toContain('status: removed')

    db = openStore(file, key); restrictEveryTool(db)
    vaults = new KeyVaults(db, key)
    keyVaults = new KeyVaultSecrets(vaults, { network, fetch: vault.fetch, filesystemType: () => tmpfs })
    const authorizations: (string | undefined)[] = []
    const upstream = createServer((req, res) => { authorizations.push(req.headers.authorization); res.setHeader('content-type', 'application/json').end('{"ok":true}') }).listen(0, '127.0.0.1')
    await new Promise(r => upstream.once('listening', r))
    await seedToolUser(db)
    db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'rest-axi'")
    const store = createCredentialStore(db, key)
    vi.stubEnv('ARTIUM_ALLOW_INSECURE_HTTP', '1')
    const app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')),
      credentialStore: store, keyVaults, resolver: new SharedIdentityResolver(store, db), environment: { ARTIUM_ALLOW_INSECURE_HTTP: '1' },
      adapters: [createRestAdapter(db, store, { ARTIUM_ALLOW_INSECURE_HTTP: '1' }, new EmbeddedSecretSource(store, keyVaults))] })
    try {
      confirmBrowserRequests(app)
      const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
      const headers: Record<string, string> = { authorization: 'Bearer ' + login.json().accessToken }
      headers['x-artium-reauth-ticket'] = (await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })).json().ticket
      expect((await app.inject({ method: 'PUT', url: '/v1/admin/key-vaults', headers, payload: { ...settings, name: 'main', expectedRevision: 0 } })).json()).toMatchObject({ status: 'created' })
      const rev = (await app.inject({ method: 'GET', url: '/v1/admin/tools/rest-axi', headers })).json().revision
      const instance = { name: 'api', value: { baseUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`, auth: { type: 'bearer', token: 'keyvault:api-token' } }, expectedToolRevision: rev }
      const { fingerprint } = (await app.inject({ method: 'POST', url: '/v1/admin/tools/rest-axi/instances/preview/post', headers, payload: instance })).json()
      expect((await app.inject({ method: 'POST', url: '/v1/admin/tools/rest-axi/instances', headers, payload: { ...instance, accessFingerprint: fingerprint } })).statusCode).toBe(200)
      expect((await app.inject({ method: 'POST', url: '/v1/tools/rest-axi/run', headers, payload: { args: ['call', 'api', 'GET', '/items'] } })).statusCode).toBe(200)
      expect(authorizations.at(-1)).toBe(`Bearer ${fetched}`)
      const ghRef = store.createInstance('gh-axi', { name: 'm', description: '' }, { origin: 'https://github.synthetic.test', auth: 'token', token: 'keyvault:api-token' }, null as never, Date.now())
      expect((await createGhAdapter(new EmbeddedSecretSource(store, keyVaults)).prepare(['repo', 'view', '-R', 's/r'], ghRef)).secrets).toEqual([fetched])
      const page = await app.inject({ url: '/admin/settings/key-vaults', headers: { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, 'synthetic-development-user', 'csrf').id}; _csrf=csrf` } })
      expect(page.statusCode).toBe(200)
      expect(page.body).not.toContain(fetched)
      expect(storeBytes()).not.toContain(fetched)
    } finally { vi.unstubAllEnvs(); await app.close(); upstream.close() }
  })
})
