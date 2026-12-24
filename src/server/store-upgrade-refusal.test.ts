import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Database from 'better-sqlite3'
import { buildSync } from 'esbuild'
import { afterAll, afterEach, beforeAll, beforeEach, expect, test } from 'vitest'
import { serverBundlePath } from '../../test/fixtures/server-bundle.js'
import { EnvironmentKeyProvider } from './store/key-provider.js'
import { ACCESS_MIGRATION_SQL, ACCESS_MISMATCHES_SQL, ACCESS_MODEL_SQL, ACCESS_RESTORE_REVIEW_SQL, BASELINE_SCHEMA, COMMAND_RESTRICTIONS_SQL } from './store/schema.js'

// An operator sees only the output of the server or the restore command, so both are run as processes on a store that cannot be upgraded yet.

const environment = { ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') }, keyId = new EnvironmentKeyProvider(environment).getKey().id
let tools: string, maintenance: string, directory: string, file: string
beforeAll(() => {
  tools = mkdtempSync(join(tmpdir(), 'artium-maintenance-bundle-')); maintenance = join(tools, 'maintenance.mjs')
  symlinkSync(join(process.cwd(), 'node_modules'), join(tools, 'node_modules'), 'dir')
  buildSync({ entryPoints: ['src/server/maintenance.ts'], outfile: maintenance, bundle: true, platform: 'node', format: 'esm', external: ['argon2', 'better-sqlite3'],
    banner: { js: 'import { createRequire as __createRequire } from "node:module"; const require = __createRequire(import.meta.url);' } })
})
afterAll(() => { rmSync(tools, { recursive: true, force: true }) })
beforeEach(() => { directory = mkdtempSync(join(tmpdir(), 'artium-CANARY-path-')); file = join(directory, 'old', 'artium.db'); mkdirSync(join(directory, 'old'), { mode: 0o700 }) })
afterEach(() => { rmSync(directory, { recursive: true, force: true }) })

/** A store of an earlier release: from before the role model, or with the role model in the access model given. */
function oldStore(model: 'shadow' | 'final' | null, records = '') {
  const db = new Database(file)
  try {
    db.exec('CREATE TABLE migrations (version INTEGER PRIMARY KEY)'); db.exec(BASELINE_SCHEMA)
    if (model) {
      for (const [i, sql] of [ACCESS_MODEL_SQL, ACCESS_MIGRATION_SQL, ACCESS_MISMATCHES_SQL, ACCESS_RESTORE_REVIEW_SQL, COMMAND_RESTRICTIONS_SQL].entries()) { db.exec(sql); db.prepare('INSERT INTO migrations (version) VALUES (?)').run(43 + i) }
      db.prepare('UPDATE access_settings SET access_model = ? WHERE id = 1').run(model)
    }
    db.exec(records); db.prepare('INSERT INTO store_metadata (id, master_key_id) VALUES (1, ?)').run(keyId)
  } finally { db.close() }
}
const run = (script: string, args: string[], database: string) => spawnSync(process.execPath, [script, ...args], {
  encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH, ...environment, ARTIUM_AXI_DATABASE_FILE: database, ARTIUM_TEST_SERVER_EPHEMERAL: '1', ARTIUM_TEST_SERVER_TEMP_DIR: join(directory, 'calls') },
})
function startupFailure() {
  const r = run(serverBundlePath(), [], file)
  expect(r.status, r.stderr).toBe(1)
  return { entry: r.stderr.trim().split('\n').map(l => JSON.parse(l) as Record<string, unknown>).find(l => l.level === 'error' && l.event === 'startup')!, output: r.stdout + r.stderr }
}

const repeatedRule = `INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp', 'Synthetic', 'oidc', 'https://idp.example.test'); INSERT INTO roles (id, name) VALUES ('reader', 'Reader'), ('writer', 'Writer');
  INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('first-rule', 'idp', 'groups', 'a', 'reader'), ('repeated-rule', 'idp', 'groups', 'a', 'writer');
  INSERT INTO users (id, username, display_name, source, must_change, role_id, role_rule_id) VALUES ('person', 'person', 'Person', 'sso', 0, 'writer', 'repeated-rule')`

test.each([
  ['that has not finished the move', 'shadow', '', 'This store has not finished the move to the role-based access model. Its access model is shadow.',
    'Start release 0.0.70 with this store, finish the move to the role-based access model on its Access migration page, then start this image again.'],
  ['from before the role model', null, '', 'This store is from a release before the role-based access model.',
    'Start release 0.0.66 with this store first, then start release 0.0.70 with it, finish the move to the role-based access model on its Access migration page, then start this image again.'],
  ['with a repeated SSO rule in use', 'final', repeatedRule, 'SSO rule repeated-rule repeats an earlier rule for the same claim value, and people still have the role it set.',
    'Start release 0.0.70 with this store, delete or change those rules in Sign-in settings, then start this image again.'],
] as const)('a store %s stops the server and a restore with the reason and the next step', (_name, model, records, message, next) => {
  oldStore(model, records); const before = readFileSync(file), unchanged = () => expect(readFileSync(file).equals(before)).toBe(true)
  expect(startupFailure().entry).toMatchObject({ code: 'STORE_SCHEMA_INVALID', message, next }); unchanged()

  const out = join(directory, 'access-export.json'), exported = run(maintenance, ['access-export', '--out', out], file)
  expect(exported.status).not.toBe(0)
  expect(exported.stdout).toContain(`  message: ${JSON.stringify(message)}\n`); expect(existsSync(out)).toBe(false); unchanged()

  const destination = join(directory, 'restored', 'artium.db'), restore = run(maintenance, ['restore', '--from', file], destination)
  expect(restore.status).not.toBe(0)
  expect(restore.stdout).toContain(`  message: ${JSON.stringify(message)}\n`); expect(restore.stdout).toContain(`  next: ${JSON.stringify(next)}\n`)
  expect(existsSync(destination)).toBe(false); unchanged()
})

test('a store of another master key is refused unchanged, and with its own key it opens in WAL mode', () => {
  oldStore('final'); const before = readFileSync(file)
  let db = new Database(file); db.prepare('UPDATE store_metadata SET master_key_id = ?').run('0'.repeat(64)); db.close()
  const foreign = readFileSync(file)
  expect(startupFailure().entry).toMatchObject({ code: 'MASTER_KEY_INVALID' }); expect(readFileSync(file).equals(foreign)).toBe(true)

  writeFileSync(file, before)
  const out = join(directory, 'access-export.json'), exported = run(maintenance, ['access-export', '--out', out], file)
  expect(exported.status, exported.stdout).toBe(0)
  db = new Database(file, { readonly: true })
  try { expect(db.pragma('journal_mode', { simple: true })).toBe('wal'); expect(db.prepare('SELECT max(version) AS v FROM migrations').get()).toEqual({ v: 48 }) } finally { db.close() }
})

test('any other startup failure still logs only its code and sanitized diagnostics', () => {
  writeFileSync(file, 'CANARY-not-a-database'.repeat(100))
  const { entry, output } = startupFailure()
  expect(entry).toMatchObject({ code: 'INTERNAL_ERROR' }); expect(entry).not.toHaveProperty('message'); expect(entry).not.toHaveProperty('next')
  expect(output).not.toContain('CANARY')
})
