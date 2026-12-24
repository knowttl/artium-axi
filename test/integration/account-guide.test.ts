import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { seedToolUser } from '../fixtures/tokens.js'

type Element = DefaultTreeAdapterMap['element']

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
const owner = 'synthetic-development-user'
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const transfer = { transfer_id: 'f105c3b9-a58f-4d4c-bb60-8d17a70b5b86', session_family_id: 'family', transfer_operation: 'hash-download-bin' as const,
  artifact_type: 'bin' as const, artifact_selector: 'a'.repeat(64), requested_target_digest: 'b'.repeat(64), archive_bytes: null, archive_sha256: null,
  native_audit_id: null, native_journal_result: null, client_save_outcome: 'unconfirmed' as const }

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-account-guide-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("DELETE FROM role_tool_access WHERE role_id = 'synthetic-role'")
  const store = createCredentialStore(db, key)
  app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner: await Runner.create(join(directory, 'calls')), credentialStore: store,
    resolver: new SharedIdentityResolver(store, db), adapters: [createHybridAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))], environment: {} })
})
afterEach(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const giveLater = (...tools: string[]) => { for (const tool of tools) db.prepare("INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('synthetic-role', ?, 'write')").run(tool) }
const grant = (...tools: string[]) => {
  giveLater(...tools)
  for (const tool of tools) {
    db.prepare('UPDATE tools SET enabled = 1 WHERE name = ?').run(tool)
    db.prepare(`INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag) VALUES (?, ?, 'default', 1, 'k', zeroblob(12), x'00', zeroblob(16))`).run(`${tool}-default`, tool)
    db.prepare("INSERT INTO role_instance_levels (role_id, tool, credential_id, level) VALUES ('synthetic-role', ?, ?, 'write')").run(tool, `${tool}-default`)
  }
}
const nodes = (node: DefaultTreeAdapterMap['node']): Element[] => [...'tagName' in node ? [node] : [], ...'childNodes' in node ? node.childNodes.flatMap(nodes) : []]
const attribute = (element: Element, name: string) => element.attrs.find(item => item.name === name)?.value
const words = (element: Element): string => element.childNodes.map(child => 'value' in child ? child.value : 'tagName' in child ? words(child) : '').join(' ').replace(/\s+/g, ' ').trim()
async function account() {
  const response = await app.inject({ url: '/account', headers: { host: 'localhost', cookie: `${browserCookie}=${createBrowserSession(db, owner, 'CANARY-csrf').id}` } })
  const all = nodes(parse(response.body))
  const panel = (title: string) => all.find(element => element.tagName === 'h2' && words(element) === title)
  return { response, all, panel, blocks: all.filter(element => element.tagName === 'pre').map(words),
    section: (heading: string) => all.find(element => element.tagName === 'h3' && words(element) === heading) }
}

test.each([[0, '/account'], [1, '/admin']])('the Account brand links to the home for administrator=%i', async (administrator, home) => {
  db.prepare('UPDATE users SET administrator = ? WHERE id = ?').run(administrator, owner)
  const { all } = await account()
  const side = all.find(element => attribute(element, 'class')?.split(' ').includes('frame-side'))!
  const brand = nodes(side).find(element => element.tagName === 'a' && words(element).includes('Artium'))!
  expect(attribute(brand, 'href')).toBe(home)
})

test('the Account response has at most one style element, authorized by the CSP nonce, and no style attributes', async () => {
  grant('hybrid-axi')
  const { response, all } = await account()
  const styles = all.filter(element => element.tagName === 'style')
  expect(styles.length).toBeLessThanOrEqual(1)
  for (const style of styles) expect(response.headers['content-security-policy']).toContain(`'nonce-${attribute(style, 'nonce')}'`)
  expect(all.filter(element => attribute(element, 'style') !== undefined)).toEqual([])
})

test('Your access lists each instance the person can use with its CLI flag, and leaves out tools an administrator turned off', async () => {
  giveLater('hybrid-axi', 'falcon-axi')
  db.exec("UPDATE tools SET enabled = CASE name WHEN 'hybrid-axi' THEN 1 ELSE 0 END WHERE name IN ('hybrid-axi', 'falcon-axi')")
  const store = createCredentialStore(db, key)
  store.createInstance('hybrid-axi', { name: 'lab', description: '' }, { apiKey: 'CANARY-hybrid-lab' }, owner, 1000)
  store.createInstance('falcon-axi', { name: 'edr', description: '' }, { clientId: 'CANARY-falcon-id', clientSecret: 'CANARY-falcon-secret', baseUrl: 'https://falcon.example.test' }, owner, 1000)
  const { all } = await account()
  const section = all.find(element => element.tagName === 'section' && attribute(element, 'aria-labelledby') === 'your-access-title')!
  const rows = nodes(section).filter(element => element.tagName === 'tr' && nodes(element).some(cell => cell.tagName === 'td')).map(words)
  expect(rows).toHaveLength(1)
  expect(rows[0]).toMatch(/^HA Hybrid Analysis lab .* artium-axi --instance lab hybrid-axi$/)
  expect(words(section)).not.toContain('edr')
})

test('with no granted tool the page says so and offers no saving guidance', async () => {
  const { all, panel } = await account()
  expect(all.map(words)).toContain('You do not have access to any tool yet')
  expect(panel('Saving files from tools')).toBeUndefined()
  expect(all.filter(element => element.tagName === 'details' && attribute(element, 'class') === 'disclosure')).toEqual([])
})

test.each([
  ['local', "./artium-axi.mjs login --username 'synthetic-user'\n./artium-axi.mjs tools"],
  ['sso', './artium-axi.mjs login --sso\n./artium-axi.mjs tools'],
])('the CLI steps for a %s account offer the verified download, the sign-in command and a setup command per agent host', async (source, signIn) => {
  if (source === 'sso') db.prepare("UPDATE users SET source = 'sso', password_hash = NULL WHERE id = ?").run(owner)
  const { blocks, all } = await account()
  expect(blocks.slice(0, 2)).toEqual([[
    "export ARTIUM_AXI_URL='http://localhost'",
    'curl --fail --output artium-axi.mjs "$ARTIUM_AXI_URL/cli/artium-axi.mjs" &&',
    'curl --fail --output artium-axi.mjs.sha256 "$ARTIUM_AXI_URL/cli/artium-axi.mjs.sha256" &&',
    'sha256sum --check artium-axi.mjs.sha256 &&',
    'chmod 755 artium-axi.mjs'].join(' '), signIn.replace('\n', ' ')])
  const radios = all.filter(element => element.tagName === 'input' && attribute(element, 'name') === 'host')
  expect(radios.map(radio => [attribute(radio, 'value'), attribute(radio, 'checked') !== undefined])).toEqual([['claude', true], ['codex', false], ['opencode', false], ['pi', false]])
  expect(blocks.slice(2)).toEqual(['claude', 'codex', 'opencode', 'pi'].map(host => `./artium-axi.mjs setup --host ${host}`))
})

test('saving guidance appears for tools that save files, names only those tools, and lists the latest transfers', async () => {
  grant('hybrid-axi', 'checkpoint-axi', 'falcon-axi')
  new Audit(db, Date.now, () => {}).record({ event: 'transfer', userId: owner, tool: 'hybrid-axi', outcome: 'preview', credentialRevision: 1, transfer, requestId: 'transfer', clientAddress: null })
  const { all, section, blocks } = await account()
  const summary = all.find(element => element.tagName === 'summary' && words(element).startsWith('Saving files from tools'))!
  expect(words(summary).replace(' .', '.')).toBe('Saving files from tools Check Point Email, Hybrid Analysis. Saves happen only through the CLI on a controlled Linux host; the browser never handles the files.')
  expect(section('Hybrid Analysis archive saving')).toBeDefined()
  expect(section('Check Point email and attachment saving')).toBeDefined()
  expect(section('Microsoft Graph mail saving')).toBeUndefined()
  expect(section('BeyondTrust endpoint content saving')).toBeUndefined()
  expect(blocks).toContain('artium-axi download --operation report-download-bin --selector <report-id> --type bin --destination /controlled/artifacts/new-archive.bin')
  const table = all.find(element => element.tagName === 'table' && attribute(element, 'aria-label') === 'Your latest 20 archive transfers')!
  const row = nodes(table).filter(element => element.tagName === 'tr')[1]!
  expect(row.childNodes.filter((child): child is Element => 'tagName' in child).map(words)).toEqual(['hybrid-axi', 'bin', 'a'.repeat(64), 'Unknown', 'Unknown', 'Unknown', 'Unconfirmed', 'preview', 'unconfirmed'])
})

test('the saving examples of an SSO account carry the SSO flag', async () => {
  grant('hybrid-axi')
  db.prepare("UPDATE users SET source = 'sso', password_hash = NULL WHERE id = ?").run(owner)
  expect((await account()).blocks).toContain('artium-axi download --operation report-download-bin --selector <report-id> --type bin --destination /controlled/artifacts/new-archive.bin --sso')
})

test('with no transfers the saving guidance says none were recorded', async () => {
  grant('beyondtrust-axi')
  const { all, section } = await account()
  expect(section('BeyondTrust endpoint content saving')).toBeDefined()
  expect(all.map(words)).toContain('No archive transfers recorded.')
})
