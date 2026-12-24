import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { encode } from '@toon-format/toon'
import type Database from 'better-sqlite3'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest'
import { createApp } from '../../src/server/app.js'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { ArtifactStore, artifactDefaults } from '../../src/server/artifacts.js'
import { transferLimits, transferRoutesFor } from '../../src/shared/api.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createDelegation } from '../../src/server/auth/delegations.js'
import { exchangeDelegation } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { transferTargetDigest } from '../../src/server/transfer.js'
import { createStoreSnapshot } from '../fixtures/store-reset.js'
import { restrictEveryTool } from '../fixtures/tool-settings.js'
import { issueTestAccessToken, seedToolUser } from '../fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createApp>
let resetStore: () => void
let adapter: ReturnType<typeof createHybridAdapter>
let headers: { authorization: string }
const actor = 'synthetic-development-user'
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
const selection = { operation: 'hash-download-bin' as const, selector: 'a'.repeat(64), type: 'bin' as const }

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-transfers-'))
  db = openStore(join(directory, 'artium.db'), provider)
  await seedToolUser(db)
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'hybrid-axi'")
  const store = createCredentialStore(db, provider)
  store.replaceCredential('hybrid-axi', { apiKey: 'CANARY-hybrid-key' }, 0, actor, Date.now())
  adapter = createHybridAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))
  const audit = new Audit(db, Date.now, () => {})
  const artifactsDir = join(directory, 'artifacts')
  mkdirSync(artifactsDir, { mode: 0o700 })
  const artifacts = await ArtifactStore.create(audit, artifactsDir, {
    inspect: async root => ({
      mountinfo: `1 2 0:1 / ${root} rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=1048576k`,
      filesystemType: 0x01021994, capacityBytes: transferLimits.reservedBytes, freeBytes: transferLimits.reservedBytes,
      memoryMax: artifactDefaults.containerBytes, memoryCurrent: 0, swapMax: 0, swapCurrent: 0,
    }),
  })
  app = createApp({ db, audit, runner: await Runner.create(join(directory, 'calls')),
    adapters: [adapter], credentialStore: store, resolver: new SharedIdentityResolver(store, db), artifactStore: artifacts, environment: {} } as never)
  headers = { authorization: `Bearer ${issueTestAccessToken(db, actor)}` }
  resetStore = createStoreSnapshot(db)
})
beforeEach(() => { resetStore() })
afterEach(() => { vi.restoreAllMocks() })
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

test('transfer prepare requires authentication and valid selection, and refuses delegated tokens', async () => {
  const routes = transferRoutesFor('hybrid-axi')
  const payload = { selection, targetDigest: transferTargetDigest('/tmp/out.bin') }
  const unauth = await app.inject({ method: 'POST', url: routes.prepare.path, payload })
  expect(unauth.statusCode).toBe(401)

  const invalid = await app.inject({ method: 'POST', url: routes.prepare.path, headers,
    payload: { selection: { operation: 'hash-download-bin', selector: 'not-a-sha256', type: 'bin' }, targetDigest: payload.targetDigest } })
  expect(invalid.statusCode).toBe(400)

  const del = createDelegation(db, actor, { label: 'Delegated', scope: { tools: [{ tool: 'hybrid-axi' }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600_000 }, [])
  const delHeaders = { authorization: `Bearer ${exchangeDelegation(db, del.token).accessToken}` }
  const refused = await app.inject({ method: 'POST', url: routes.prepare.path, headers: delHeaders, payload })
  expect(refused.statusCode).toBe(403)
})

test('transfer prepare enforces write-gate and retrieve rejects unknown transfer id', async () => {
  restrictEveryTool(db)
  const routes = transferRoutesFor('hybrid-axi')
  const payload = { selection, targetDigest: transferTargetDigest('/tmp/out.bin') }
  const blocked = await app.inject({ method: 'POST', url: routes.prepare.path, headers, payload })
  expect([400, 403]).toContain(blocked.statusCode)
  expect(blocked.json().error.code).toBe('FLAG_BLOCKED')
  expect(blocked.body).not.toContain('CANARY-hybrid-key')

  const missing = await app.inject({ method: 'POST', url: routes.retrieve.path, headers,
    payload: { selection, transferId: '00000000-0000-4000-8000-000000000000', confirm: createHash('sha256').update('x').digest('hex') } })
  expect([400, 404]).toContain(missing.statusCode)
})

// With Restrict commands off, as on a fresh install, the vendor decides which writes run, so a transfer is decided by the role model alone.
// The expected codes are the refusals of proposal section 2.2 and of the policy checks before it, each beside the same transfer allowed.
describe('a transfer with Restrict commands off', () => {
  const routes = transferRoutesFor('hybrid-axi'), targetDigest = transferTargetDigest('/tmp/out.bin')
  let started: string[]
  beforeEach(() => {
    db.exec("UPDATE credentials SET read_only = 0 WHERE tool = 'hybrid-axi'")
    started = []
    vi.spyOn(Runner.prototype, 'run').mockImplementation(async (...[, , , args, , , , , , beforeSpawn]) => {
      beforeSpawn?.()
      const output = args[args.indexOf('--output') + 1]!, executing = args.includes('--execute')
      started.push(executing ? 'execute' : 'preview')
      const confirm = JSON.stringify(['synthetic-profile', selection.operation, { output, type: selection.type, sha256: selection.selector }, 'b'.repeat(64)])
      const stdout = encode(executing ? {} : { kind: 'dry-run', preview: { confirm, warnings: [] } }) + '\n'
      return { stdout, stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: stdout.length, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
    })
  })
  const answer = (r: Awaited<ReturnType<typeof app.inject>>) => r.statusCode < 300 ? 'allowed' : r.json().error.code as string
  async function transfer(as = headers) {
    const preview = await app.inject({ method: 'POST', url: routes.prepare.path, headers: as, payload: { selection, targetDigest } })
    if (preview.statusCode >= 300) return { prepared: answer(preview), started }
    await app.inject({ method: 'POST', url: routes.execute.path, headers: as, payload: { transferId: preview.json().transferId, selection, targetDigest, execute: true, confirm: preview.json().confirm } })
    return { prepared: 'allowed', started }
  }
  const delegated = (commands?: string[]) => {
    const del = createDelegation(db, actor, { label: 'Delegated', scope: { tools: [{ tool: 'hybrid-axi', ...commands && { commands } }] }, readOnly: false, reusable: true, expiresAt: Date.now() + 600_000 }, [adapter])
    return { authorization: `Bearer ${exchangeDelegation(db, del.token).accessToken}` }
  }

  test('an enabled tool on an unlocked instance with Read/write reaches the tool, and so does a delegated token with the exact command', async () => {
    expect(await transfer()).toEqual({ prepared: 'allowed', started: ['preview', 'execute'] })
    started.length = 0
    expect(await transfer(delegated([selection.operation]))).toEqual({ prepared: 'allowed', started: ['preview', 'execute'] })
  })

  test.each([
    { refusal: 'a disabled tool', change: "UPDATE tools SET enabled = 0 WHERE name = 'hybrid-axi'", expected: { prepared: 'TOOL_DISABLED', started: [] } },
    { refusal: 'a role that does not give the tool', change: "DELETE FROM role_instance_levels WHERE tool = 'hybrid-axi'", expected: { prepared: 'TOOL_NOT_GRANTED', started: [] } },
    { refusal: 'a locked instance', change: "UPDATE credentials SET read_only = 1 WHERE tool = 'hybrid-axi'", expected: { prepared: 'allowed', started: ['preview'] }, executed: 'FLAG_BLOCKED' },
    { refusal: 'a Read only role', change: "UPDATE role_instance_levels SET level = 'read' WHERE tool = 'hybrid-axi'", expected: { prepared: 'allowed', started: ['preview'] }, executed: 'READ_ONLY_ACCESS' },
  ])('$refusal is refused before the change runs', async ({ change, expected, executed }) => {
    db.exec(change)
    const preview = await app.inject({ method: 'POST', url: routes.prepare.path, headers, payload: { selection, targetDigest } })
    expect(answer(preview)).toBe(expected.prepared)
    if (executed) {
      const execute = await app.inject({ method: 'POST', url: routes.execute.path, headers, payload: { transferId: preview.json().transferId, selection, targetDigest, execute: true, confirm: preview.json().confirm } })
      expect(answer(execute)).toBe(executed)
    }
    expect(started).toEqual(expected.started)
  })

  test('a delegated token without the exact command is refused before the tool starts', async () => {
    expect(await transfer(delegated())).toEqual({ prepared: 'DELEGATED_SCOPE_DENIED', started: [] })
    expect(await transfer(delegated(['report-download-bin']))).toEqual({ prepared: 'DELEGATED_SCOPE_DENIED', started: [] })
  })
})
