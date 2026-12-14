import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { createCredentialStore, openStore } from './db.js'
import { EnvironmentKeyProvider } from './key-provider.js'
import type { MutableCredentialStore } from './credential-store.js'

const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') })
let directory: string
let db: Database.Database
let store: MutableCredentialStore

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-credential-instances-'))
  db = openStore(join(directory, 'artium.db'), provider)
  store = createCredentialStore(db, provider)
  db.exec("INSERT INTO users (id, username, display_name, password_hash) VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'unusable')")
})
afterEach(() => { db.close(); rmSync(directory, { recursive: true, force: true }) })

const create = (name: string, secret = `CANARY-${name}`) =>
  store.createInstance('falcon-axi', { name, description: `${name} description` }, { secret }, 'synthetic-user', 1000)

test('instances start enabled/read-only, list in name order, isolate per tool, and enforce unique names', () => {
  const production = create('production')
  const lab = create('lab')
  expect(store.listInstances('falcon-axi')).toEqual([
    { id: lab.id, tool: 'falcon-axi', name: 'lab', description: 'lab description', enabled: true, readOnly: true, revision: 1 },
    { id: production.id, tool: 'falcon-axi', name: 'production', description: 'production description', enabled: true, readOnly: true, revision: 1 },
  ])
  expect(store.findInstance('falcon-axi', 'lab')).toEqual(lab)
  expect(store.findInstance('vectra-axi', 'lab')).toBeUndefined()
  expect(store.readCredential(lab)).toEqual({ secret: 'CANARY-lab' })
  expect(() => create('lab')).toThrow(expect.objectContaining({ code: 'REVISION_CONFLICT' }))
  expect(store.createInstance('vectra-axi', { name: 'lab', description: '' }, {}, 'synthetic-user', 1000).tool).toBe('vectra-axi')
})

test.each([['', 'ok'], ['Lab', 'ok'], ['-lab', 'ok'], ['my lab', 'ok'], ['a'.repeat(33), 'ok'], ['lab', 'x'.repeat(501)]])(
  'create rejects invalid name/description %j', (name, description) => {
    expect(() => store.createInstance('falcon-axi', { name, description }, {}, 'synthetic-user', 1000)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
    expect(store.listInstances('falcon-axi')).toEqual([])
  })

test('replace and setInstanceFlags bump revision, invalidate old refs, and enforce optimistic locking', () => {
  const lab = create('lab')
  const production = create('production')
  const replaced = store.replaceInstance('falcon-axi', 'lab', { secret: 'CANARY-replaced' }, lab.id, 1, 'synthetic-user', 2000)
  expect(replaced).toEqual({ ...lab, revision: 2 })
  expect(store.readCredential(replaced)).toEqual({ secret: 'CANARY-replaced' })
  expect(store.readCredential(lab)).toBeUndefined()
  expect(store.readCredential(production)).toEqual({ secret: 'CANARY-production' })
  const flagged = store.setInstanceFlags('falcon-axi', 'lab', { enabled: false, readOnly: false, description: 'Prod' }, lab.id, 2, 'synthetic-user', 3000)
  expect(flagged).toMatchObject({ enabled: false, readOnly: false, description: 'Prod', revision: 3 })
  expect(() => store.replaceInstance('falcon-axi', 'lab', {}, lab.id, 1, 'synthetic-user', 4000)).toThrow(expect.objectContaining({ code: 'REVISION_CONFLICT' }))
  expect(() => store.setInstanceFlags('falcon-axi', 'missing', { enabled: false }, lab.id, 3, 'synthetic-user', 4000)).toThrow(expect.objectContaining({ code: 'REVISION_CONFLICT' }))
  expect(() => store.deleteInstance('falcon-axi', 'lab', lab.id, 1)).toThrow(expect.objectContaining({ code: 'REVISION_CONFLICT' }))
})

test('delete cascades health and certificate trust and blocks stale references to deleted-recreated instances', () => {
  const lab = create('lab')
  const production = create('production')
  db.exec(`INSERT INTO tool_health (credential_id, tool, credential_revision, checked_at, status) VALUES ('${lab.id}', 'falcon-axi', 1, 2000, 'ok');
    INSERT INTO trusted_certificates (id, credential_id, endpoint, fingerprint, leaf_fingerprint, pem, leaf_pem, mode, created_at, created_by)
      VALUES ('synthetic-trust', '${lab.id}', 'https://synthetic.invalid', 'ca', 'leaf', 'ca-pem', 'leaf-pem', 'ca', 1000, 'synthetic-user')`)
  store.deleteInstance('falcon-axi', 'lab', lab.id, 1)
  expect(store.listInstances('falcon-axi')).toEqual([production])
  expect(db.prepare('SELECT count(*) AS count FROM tool_health').get()).toEqual({ count: 0 })
  expect(db.prepare('SELECT count(*) AS count FROM trusted_certificates').get()).toEqual({ count: 0 })
  const recreated = create('lab', 'CANARY-new')
  expect(() => store.replaceInstance('falcon-axi', 'lab', {}, lab.id, 1, 'synthetic-user', 2000)).toThrow(expect.objectContaining({ code: 'REVISION_CONFLICT' }))
  store.deleteInstance('falcon-axi', 'production', production.id, 1)
  expect(() => store.replaceCredential('falcon-axi', {}, lab.revision, 'synthetic-user', 2000, lab.id)).toThrow(expect.objectContaining({ code: 'REVISION_CONFLICT' }))
  expect(store.readCredential(recreated)).toEqual({ secret: 'CANARY-new' })
})

test('findCredential and replaceCredential manage single instance and reject ambiguous multi-instance tools', () => {
  expect(store.findCredential('falcon-axi')).toBeUndefined()
  const created = store.replaceCredential('falcon-axi', { secret: 'CANARY-first' }, 0, 'synthetic-user', 1000)
  expect(store.findCredential('falcon-axi')).toEqual({ id: created.id, tool: 'falcon-axi', revision: 1 })
  expect(store.replaceCredential('falcon-axi', { secret: 'CANARY-second' }, 1, 'synthetic-user', 2000)).toEqual({ ...created, revision: 2 })
  create('lab')
  expect(store.findCredential('falcon-axi')).toBeUndefined()
  expect(() => store.replaceCredential('falcon-axi', {}, 2, 'synthetic-user', 3000)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
})
