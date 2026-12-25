import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { closeSync, copyFileSync, fstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import * as cssTree from 'css-tree'
import postcss from 'postcss'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { createApp } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { browserCookie, createBrowserSession } from '../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { ProviderCredentials } from '../src/server/store/provider-credentials.js'
import { FakeCredentialStore } from './fixtures/credential-store.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-client-assets-'))
  const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  db = openStore(join(directory, 'artium.db'), key)
  app = createApp({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'calls')), environment: {},
    adapters: [], resolver: new SharedIdentityResolver(new FakeCredentialStore([]), db), providerCredentials: new ProviderCredentials(db, key), credentialStore: createCredentialStore(db, key) })
})

afterAll(async () => {
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

const assets = [
  ['/admin/assets/hydrate.js', 'application/javascript'],
  ['/admin/assets/astryx.css', 'text/css'],
  ['/admin/assets/reauth-complete.js', 'application/javascript'],
]

test.each(assets)('%s is served same-origin without a session under the script and style policy', async (url, type) => {
  const response = await app.inject({ url })
  expect(response.statusCode).toBe(200)
  expect(response.headers['content-type']).toMatch(new RegExp(`^${type}`))
  expect(response.headers['content-security-policy']).toMatch(/script-src 'self'; style-src 'self' 'nonce-[A-Za-z0-9+/]{22}=='; font-src 'self';/)
  expect(response.headers['content-security-policy']).not.toContain('unsafe-')
})

test('after an upgrade, login, admin and account bypass still-fresh unversioned JS and CSS', async () => {
  db.exec("INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('admin', 'admin', 'Admin', 'CANARY-hash', 1, 0)")
  const cookie = `${browserCookie}=${createBrowserSession(db, 'admin', 'CANARY-csrf').id}; _csrf=CANARY-csrf`
  for (const page of ['/login', '/admin/roles', '/account']) {
    const response = await app.inject({ url: page, headers: { host: 'localhost', cookie: page === '/login' ? '' : cookie } })
    expect(response.statusCode, page).toBe(200)
    expect(response.headers['cache-control']).toBe('no-store')
    const links = [
      ['astryx.css', /<link rel="stylesheet" href="([^"]+)"/.exec(response.body)?.[1]],
      ['hydrate.js', /<script defer src="([^"]+)"/.exec(response.body)?.[1]],
    ] as const
    for (const [name, url] of links) {
      if (!url) throw new Error(`Missing ${name} on ${page}`)
      const path = `/admin/assets/${name}`
      const unversioned = await app.inject({ url: path })
      const fingerprint = createHash('sha256').update(unversioned.rawPayload).digest('base64url').slice(0, 16)
      expect(url, page).toBe(`${path}?v=${fingerprint}`)
      const asset = await app.inject({ url })
      expect(asset.statusCode).toBe(200)
      expect(asset.rawPayload.equals(unversioned.rawPayload)).toBe(true)
      expect(asset.headers.etag).toBe(`"${fingerprint}"`)
      expect(asset.headers['cache-control']).toBe('public, max-age=3600')
      expect((await app.inject({ url, headers: { 'if-none-match': asset.headers.etag! } })).statusCode).toBe(304)
    }
  }
})

test.each(['hydrate.js', 'astryx.css'])('a rollback cannot reuse %s cached under a different fingerprint', async name => {
  const path = `/admin/assets/${name}`
  const current = await app.inject({ url: path })
  const headers = { 'if-none-match': current.headers.etag! }
  expect(current.headers['cache-control']).toBe('public, max-age=3600')
  expect((await app.inject({ url: path, headers })).statusCode).toBe(304)

  const url = `${path}?v=previous-build`
  const stale = await app.inject({ url })
  const conditional = await app.inject({ url, headers })
  for (const response of [stale, conditional]) {
    expect.soft(response.statusCode).toBe(200)
    expect.soft(response.headers['cache-control']).toBe('no-store')
    expect.soft(response.rawPayload.equals(current.rawPayload)).toBe(true)
  }
})

test('every response carries its own style nonce and no style attribute allowance', async () => {
  const policies = await Promise.all([1, 2, 3].map(async () => (await app.inject({ url: '/admin/assets/astryx.css' })).headers['content-security-policy'] as string))
  const nonces = policies.map(policy => /'nonce-([^']+)'/.exec(policy)![1])
  expect(new Set(nonces).size).toBe(3)
  for (const policy of policies) expect(policy).not.toContain('style-src-attr')
})

test('the Astryx stylesheet loads only the same-origin Figtree files under default-src none', async () => {
  const { body } = await app.inject({ url: '/admin/assets/astryx.css' })
  const resources: string[] = []
  const stylesheet = postcss.parse(body)
  stylesheet.walkAtRules('import', () => { resources.push('@import') })
  stylesheet.walkDecls(declaration => {
    cssTree.walk(cssTree.parse(declaration.value, { context: 'value', onParseError: error => { throw error } }), node => {
      if (node.type === 'Url') resources.push(node.value)
    })
  })
  expect(resources).toEqual([400, 500, 600, 700].map(weight => `fonts/figtree-${weight}.woff2`))
  for (const resource of resources) {
    const font = await app.inject({ url: `/admin/assets/${resource}` })
    expect(font.statusCode).toBe(200)
    expect(font.headers['content-type']).toBe('font/woff2')
    expect(font.rawPayload.subarray(0, 4).toString()).toBe('wOF2')
  }
})

test('the served Astryx stylesheet declares the documented theme tokens', async () => {
  const { body } = await app.inject({ url: '/admin/assets/astryx.css' })
  const properties = new Set<string>()
  postcss.parse(body).walkDecls(declaration => { properties.add(declaration.prop) })
  for (const token of ['--color-text-primary', '--color-background-surface', '--color-accent', '--radius-container']) {
    expect(properties.has(token), token).toBe(true)
  }
})

test('the build entry point supports paths with spaces and preserves the published font directory on rebuild', () => {
  const root = mkdtempSync(join(process.cwd(), '.tmp-admin client-'))
  try {
    mkdirSync(join(root, 'scripts'))
    mkdirSync(join(root, 'src'))
    copyFileSync('scripts/build-admin-client.mjs', join(root, 'scripts/build-admin-client.mjs'))
    symlinkSync(join(process.cwd(), 'node_modules'), join(root, 'node_modules'), 'dir')
    mkdirSync(join(root, 'src/server/admin'), { recursive: true })
    symlinkSync(join(process.cwd(), 'src/server/admin/design'), join(root, 'src/server/admin/design'), 'dir')
    symlinkSync(join(process.cwd(), 'src/client'), join(root, 'src/client'), 'dir')
    symlinkSync(join(process.cwd(), 'src/shared'), join(root, 'src/shared'), 'dir')
    symlinkSync(join(process.cwd(), 'src/views'), join(root, 'src/views'), 'dir')
    execFileSync(process.execPath, [join(root, 'scripts/build-admin-client.mjs')], { cwd: root })
    expect(readFileSync(join(root, 'src/server/admin/client/astryx.css'), 'utf8')).toBe(
      readFileSync('src/server/admin/client/astryx.css', 'utf8'))
    expect(readFileSync(join(root, 'src/server/admin/client/hydrate.js'), 'utf8')).toBe(
      readFileSync('src/server/admin/client/hydrate.js', 'utf8'))

    const fonts = join(root, 'src/server/admin/client/fonts')
    const published = openSync(fonts, 'r')
    try {
      execFileSync(process.execPath, [join(root, 'scripts/build-admin-client.mjs')], { cwd: root })
      expect(statSync(fonts).ino, 'rebuilding must not remove the published font directory').toBe(fstatSync(published).ino)
    } finally {
      closeSync(published)
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
