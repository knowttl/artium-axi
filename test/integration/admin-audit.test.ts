import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { browserCookie } from '../../src/server/auth/browser.js'
import { createBrowserSession } from '../../src/server/auth/sessions.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
let headers: Record<string, string>
let at: number
const now = Date.UTC(2026, 0, 15, 12)
const minute = 60_000
const day = 24 * 60 * minute
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const owner = 'synthetic-development-user'
const second = 'synthetic-second'
const ids: Record<string, number> = {}

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-audit-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'")
  db.prepare("INSERT INTO users (id, username, display_name, password_hash) VALUES (?, 'second-user', 'Second User', 'CANARY-hash')").run(second)
  const store = createCredentialStore(db, key)
  app = createApp({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [], credentialStore: store,
    resolver: new SharedIdentityResolver(store, db), environment: {} })
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => {
  vi.spyOn(Date, 'now').mockReturnValue(now)
  resetStore()
  for (const k of Object.keys(ids)) delete ids[k]
  headers = { host: 'localhost', origin: 'http://localhost', cookie: `${browserCookie}=${createBrowserSession(db, owner, 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
})
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

function seed() {
  const audit = new Audit(db, () => at, () => {})
  const run = { tool: 'falcon-axi' as const, clientAddress: '192.0.2.7', durationMs: 5, outputBytes: { stdout: 0, stderr: 0 } }
  const record = (label: string, offset: number, event: Parameters<Audit['record']>[0]) => { at = now + offset; ids[label] = audit.record(event).id }
  record('old-sign-in', -30 * day, { event: 'sign-in', userId: owner, tool: null, outcome: 'success', authenticationMethod: 'local', requestId: 'old-sign-in', clientAddress: '192.0.2.1' })
  record('run-1-start', -176 * minute, { ...run, event: 'run-start', userId: owner, outcome: 'started', args: ['detection', 'list'], sensitive: { flags: [], positions: [] }, requestId: 'run-1', instance: 'lab' })
  record('run-1-done', -175 * minute, { ...run, event: 'run-terminal', userId: owner, outcome: 'completed', exitCode: 0, requestId: 'run-1', instance: 'lab' })
  record('run-2-failed', -173 * minute, { ...run, event: 'run-terminal', userId: second, outcome: 'completed', exitCode: 3, errorCode: 'PERMISSION_DENIED', requestId: 'run-2', instance: 'prod',
    failure: { diagnostic: { stage: 'tool run', message: 'Synthetic failure' }, secrets: [] } })
  record('denial', -171 * minute, { event: 'denial', userId: owner, tool: 'falcon-axi', outcome: 'PERMISSION_DENIED', requestId: 'denial', clientAddress: '192.0.2.4' })
  record('admin-change', -170 * minute, { event: 'admin-change', userId: owner, tool: 'falcon-axi', outcome: 'success', action: 'update-tool', targetId: 'falcon-axi',
    requestId: 'admin-change', clientAddress: null, settingsChanges: [{ path: ['managementGroup'], before: null, after: 'synthetic-group' }] })
  record('maintenance', -169 * minute, { event: 'maintenance', userId: null, tool: null, outcome: 'success', cutoff: now - 90 * day, deletedCount: 4, requestId: 'maintenance', clientAddress: null })
  record('raw-api', -168 * minute, { event: 'raw-api', userId: owner, tool: 'falcon-axi', outcome: 'allowed', route: 'GET **', method: 'GET', path: '/synthetic', query: [],
    bodySha256: 'c'.repeat(64), bodyBytes: 0, requestId: 'raw-api', clientAddress: null, instance: 'lab' })
}

const auditPage = (query = '') => app.inject({ url: '/admin/audit' + query, headers })
const decode = (s: string) => s.replaceAll('&amp;', '&')

test('audit page lists seeded events newest-first, paginates by cursor, and handles empty/filtered states', async () => {
  expect((await auditPage()).body).toContain('No audit records')
  seed()
  const body = (await auditPage()).body
  const events = ['raw-api', 'maintenance', 'admin-change', 'denial', 'run-terminal', 'run-start', 'sign-in']
  const tbody = body.slice(body.indexOf('<tbody>'))
  for (const ev of events) expect(tbody).toContain(ev)
  expect(tbody.indexOf('raw-api')).toBeLessThan(tbody.indexOf('sign-in'))

  const seen: string[] = []
  let query = '?tool=falcon-axi&limit=2'
  while (query) {
    const html = (await auditPage(query)).body
    const rows = html.slice(html.indexOf('<tbody>'), html.indexOf('</tbody>'))
    seen.push(...[...rows.matchAll(/href="\/admin\/audit\?[^"]*record=(\d+)/g)].map(m => m[1]!))
    const older = html.match(/<a[^>]*href="(\/admin\/audit\?[^"]*cursor=[^"]+)"[^>]*>(?:(?!<\/a>).)*Older/s)?.[1]
    query = older ? decode(older).slice('/admin/audit'.length) : ''
  }
  expect(seen).toEqual(['raw-api', 'admin-change', 'denial', 'run-2-failed', 'run-1-done', 'run-1-start'].map(l => String(ids[l])))

  const emptyFiltered = (await auditPage('?outcome=missing')).body
  expect(emptyFiltered).toContain('Clear filters')
})

test('export links download all filtered records in JSONL and CSV formats', async () => {
  seed()
  const html = (await auditPage('?tool=falcon-axi&range=24h&limit=2')).body
  const jsonlHref = decode(html.match(/href="(\/v1\/admin\/audit\/export\?[^"]*format=jsonl[^"]*)"/)![1]!)
  const csvHref = decode(html.match(/href="(\/v1\/admin\/audit\/export\?[^"]*format=csv[^"]*)"/)![1]!)
  const lines = await app.inject({ url: jsonlHref, headers })
  expect(lines.headers).toMatchObject({ 'content-type': 'application/x-ndjson; charset=utf-8', 'content-disposition': 'attachment; filename="artium-audit.jsonl"' })
  expect(lines.body.trim().split('\n').map(l => Number(JSON.parse(l).id))).toEqual(
    ['raw-api', 'admin-change', 'denial', 'run-2-failed', 'run-1-done', 'run-1-start'].map(l => ids[l]),
  )
  const csv = await app.inject({ url: csvHref, headers })
  expect(csv.headers).toMatchObject({ 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="artium-audit.csv"' })
  expect(csv.body.split('\r\n')).toHaveLength(6 + 2)
})

test('list excludes unshown detail fields, opens selected record, and escapes HTML in rows and details', async () => {
  seed()
  db.prepare("UPDATE audit SET subject = 'canary-subject' WHERE event = 'sign-in'").run()
  const listBody = (await auditPage()).body
  for (const hidden of ['run-1', 'canary-subject', '192.0.2.', 'c'.repeat(64), 'synthetic-group']) {
    expect(listBody).not.toContain(hidden)
  }

  db.prepare('UPDATE users SET username = ? WHERE id = ?').run('<b>actor</b>', owner)
  db.prepare("UPDATE audit SET client_address = '<b>addr</b>', arguments = ? WHERE id = ?").run('{"x":"<script>"}', ids['admin-change'])
  const opened = (await auditPage('?record=' + ids['admin-change'])).body
  expect(opened).toContain('id="record"')
  for (const tag of ['<b>actor</b>', '<b>addr</b>', '<script>']) expect(opened).not.toContain(tag)
  expect(opened).toContain('&lt;b&gt;actor&lt;/b&gt;')
})

test('audit page enforces authentication and administrator capability', async () => {
  seed()
  const anon = await app.inject({ url: '/admin/audit', headers: { host: 'localhost' } })
  expect([anon.statusCode, anon.headers.location]).toEqual([303, '/login'])
  db.prepare('UPDATE users SET administrator = 1 WHERE id = ?').run(second)
  db.prepare('UPDATE users SET administrator = 0 WHERE id = ?').run(owner)
  const ordinary = await auditPage()
  expect(ordinary.statusCode).toBe(403)
  expect(ordinary.body).not.toContain('second-user')
})
