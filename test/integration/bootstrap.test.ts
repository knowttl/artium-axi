import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { bootstrapAdministrator } from '../../src/server/auth/bootstrap.js'
import { LocalAuthProvider } from '../../src/server/auth/local.js'
import { recoverAdministrator } from '../../src/server/auth/recover-admin.js'
import { verifyAccessToken } from '../../src/server/auth/tokens.js'
import { openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { acquireMaintenanceLock } from '../../src/server/store/maintenance-lock.js'
import { issueTestAccessToken } from '../fixtures/tokens.js'

let directory: string
let file: string
let passwordFile: string
const password = 'CANARY-bootstrap-password'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const settings = () => ({ ARTIUM_AXI_ADMIN_USERNAME: ' Synthetic-Admin ', ARTIUM_AXI_ADMIN_PASSWORD_FILE: passwordFile })

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-bootstrap-'))
  file = join(directory, 'data', 'artium.db')
  passwordFile = join(directory, 'password')
  writeFileSync(passwordFile, password, { mode: 0o600 })
})
afterEach(() => rmSync(directory, { recursive: true, force: true }))

test('first start creates canonical administrator with must-change and durable marker; reopen ignores settings', async () => {
  const db = openStore(file, provider)
  await bootstrapAdministrator(db, settings())
  const user = db.prepare('SELECT * FROM users').get()
  expect(user).toMatchObject({ username: 'synthetic-admin', administrator: 1, must_change: 1 })
  expect(await new LocalAuthProvider(db).signIn('synthetic-admin', password)).toMatchObject({ mustChange: true })
  const marker = db.prepare('SELECT * FROM bootstrap_metadata').get()
  db.close()

  const reopened = openStore(file, provider)
  try {
    await bootstrapAdministrator(reopened, { ARTIUM_AXI_ADMIN_USERNAME: '', ARTIUM_AXI_ADMIN_PASSWORD_FILE: '/missing' })
    expect(reopened.prepare('SELECT * FROM users').all()).toEqual([user])
    expect(reopened.prepare('SELECT * FROM bootstrap_metadata').get()).toEqual(marker)
  } finally { reopened.close() }
})

test.each([
  "INSERT INTO users (id, username, display_name, password_hash) VALUES ('synthetic', 'synthetic', 'Synthetic', 'unusable')",
  "INSERT INTO roles (id, name) VALUES ('synthetic', 'Synthetic')",
  "UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'",
  "INSERT INTO audit (occurred_at, event, outcome) VALUES (1, 'maintenance', 'success')",
])('missing bootstrap marker with existing data refuses startup: %s', async sql => {
  const db = openStore(file, provider)
  try {
    db.exec(sql)
    await expect(bootstrapAdministrator(db, settings())).rejects.toThrow(/bootstrap/i)
  } finally { db.close() }
})

test('recoverAdministrator resets password, restores admin+break-glass, and revokes existing tokens', async () => {
  const db = openStore(file, provider)
  await bootstrapAdministrator(db, settings())
  const { id } = db.prepare("SELECT id FROM users WHERE username = 'synthetic-admin'").get() as { id: string }
  const token = issueTestAccessToken(db, id)
  db.prepare('UPDATE users SET break_glass = 0, must_change = 0 WHERE id = ?').run(id)
  db.close()

  const newPass = 'CANARY-recovered-password'
  writeFileSync(passwordFile, newPass, { mode: 0o600 })
  await recoverAdministrator(file, provider, 'synthetic-admin', passwordFile)

  const reopened = openStore(file, provider)
  try {
    expect(reopened.prepare('SELECT disabled, administrator, break_glass, must_change FROM users WHERE id = ?').get(id))
      .toEqual({ disabled: 0, administrator: 1, break_glass: 1, must_change: 1 })
    expect(() => verifyAccessToken(reopened, token)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }))
    expect(await new LocalAuthProvider(reopened).signIn('synthetic-admin', newPass)).toMatchObject({ mustChange: true })
  } finally { reopened.close() }
})

test('maintenance lock prevents concurrent exclusive maintenance operations', () => {
  const release = acquireMaintenanceLock(file)
  try {
    expect(() => acquireMaintenanceLock(file)).toThrow(/held by another server/i)
  } finally { release() }
  const second = acquireMaintenanceLock(file)
  second()
})
