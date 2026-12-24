import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { buildAccessExport, openRestoreReview } from '../src/server/access-migration/restore-review.js'
import { createAppShell } from '../src/server/app.js'
import { Audit, type AuditEvent } from '../src/server/audit/audit.js'
import { createDelegation } from '../src/server/auth/delegations.js'
import { exchangeDelegation, issueLoginTokens, issueRecentAuthTicket } from '../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { accessRecords } from './fixtures/access-records.js'
import { seedToolUser } from './fixtures/tokens.js'

let directory: string
let db: Database.Database
let app: ReturnType<typeof createAppShell>['app']
let adminToken: string
let adminTicket: string
let nonAdminToken: string
let delegatedToken: string

const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 5).toString('base64') })
const canarySecret = 'CANARY-overview-secret-never-shown'

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-overview-api-'))
  db = openStore(join(directory, 'artium.db'), key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1 WHERE id = 'synthetic-development-user';
    UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi';
    UPDATE delegation_settings SET minting_enabled = 1;
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      VALUES ('00000000-0000-4000-8000-000000000010', 'nonadmin', 'Non Admin', 'x', 0, 0, 0, 'synthetic-development-user');
  `)
  const store = createCredentialStore(db, key)
  store.replaceCredential('falcon-axi', { clientId: 'CANARY-client', clientSecret: canarySecret, region: 'us-1' }, 0, 'synthetic-development-user', Date.now())
  const shell = createAppShell({
    db,
    runner: await Runner.create(join(directory, 'calls')),
    audit: new Audit(db),
    adapters: [],
    credentialStore: store,
    resolver: new SharedIdentityResolver(store, db),
    environment: {},
  })
  app = shell.app
  await app.ready()

  const adminLogin = issueLoginTokens(db, 'synthetic-development-user')
  if (adminLogin.status !== 'authenticated') throw new Error('expected authenticated')
  adminToken = adminLogin.accessToken
  adminTicket = issueRecentAuthTicket(db, adminToken).ticket

  const userLogin = issueLoginTokens(db, '00000000-0000-4000-8000-000000000010')
  if (userLogin.status !== 'authenticated') throw new Error('expected authenticated')
  nonAdminToken = userLogin.accessToken

  const created = createDelegation(db, 'synthetic-development-user', {
    label: 'Delegated',
    scope: { tools: [{ tool: 'falcon-axi' }] },
    readOnly: true,
    reusable: true,
    expiresAt: Date.now() + 3_600_000,
  }, [])
  delegatedToken = exchangeDelegation(db, created.token).accessToken
})

afterEach(async () => {
  await app.close()
  db.close()
  rmSync(directory, { recursive: true, force: true })
})

test('GET /v1/admin/overview returns non-secret summary behind authorizeAdmin', async () => {
  const ok = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket },
  })
  expect(ok.statusCode).toBe(200)
  const body = ok.json()
  expect(body.summary).toContain('serving 1 enabled tool')
  expect(body.counts.toolsEnabled).toBe(1)
  expect(body.counts.usersTotal).toBe(2)
  expect(Array.isArray(body.stats)).toBe(true)
  expect(Array.isArray(body.attention)).toBe(true)
  expect(Array.isArray(body.steps)).toBe(true)
  expect(ok.body).not.toContain(canarySecret)

  const nonAdmin = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${nonAdminToken}` },
  })
  expect(nonAdmin.statusCode).toBe(403)
  expect(nonAdmin.json().error.code).toBe('ADMIN_REQUIRED')

  const delegated = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${delegatedToken}` },
  })
  expect(delegated.statusCode).toBe(403)
  expect(delegated.json().error.code).toBe('DELEGATED_SCOPE_DENIED')

  const noTicket = await app.inject({
    method: 'GET',
    url: '/v1/admin/overview',
    headers: { authorization: `Bearer ${adminToken}` },
  })
  expect(noTicket.statusCode).toBe(401)
  expect(noTicket.json().error.code).toBe('REAUTH_REQUIRED')
})

test('People with access counts only the people who can use something now', async () => {
  const records = accessRecords(db); db.exec("UPDATE tools SET enabled = 1 WHERE name = 'ssh-axi'; UPDATE tools SET enabled = 0 WHERE name = 'gitea-axi'")
  records.instance('on', 'falcon-axi'); records.instance('locked', 'falcon-axi', { locked: true }); records.instance('off', 'falcon-axi', { enabled: false }); records.instance('tool-off', 'gitea-axi')
  records.host('host-on'); records.host('host-locked', { locked: true }); records.host('host-off', { enabled: false }); records.host('host-bare'); records.host('host-sudo-only')
  db.exec("DELETE FROM ssh_bindings WHERE host_id = 'host-bare' OR (host_id = 'host-sudo-only' AND sudo = 0)")
  const roles: string[] = [], give = (role: string, reach: () => void) => { roles.push(role); records.role(role); reach() }
  give('uses-instance', () => records.give('uses-instance', 'falcon-axi', { on: 'read' })); give('uses-locked', () => records.give('uses-locked', 'falcon-axi', { locked: 'write' }))
  give('uses-one-of-two', () => records.give('uses-one-of-two', 'falcon-axi', { on: 'read', off: 'write' })); give('uses-host', () => records.sshHost('uses-host', 'host-on'))
  give('uses-locked-host', () => records.sshHost('uses-locked-host', 'host-locked')); give('uses-sudo-host', () => records.sshHost('uses-sudo-host', 'host-sudo-only', true))
  give('no-instance-on', () => records.give('no-instance-on', 'falcon-axi', { off: 'write' })); give('no-tool-on', () => records.give('no-tool-on', 'gitea-axi', { 'tool-off': 'write' }))
  give('no-host-on', () => records.sshHost('no-host-on', 'host-off', true)); give('no-account', () => records.sshHost('no-account', 'host-bare', true)); give('no-sudo-given', () => records.sshHost('no-sudo-given', 'host-sudo-only')); give('empty', () => {})
  const count = async () => {
    const reply = await app.inject({ method: 'GET', url: '/v1/admin/overview', headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket } }), body = reply.json()
    expect(body.stats).toContainEqual(expect.objectContaining({ label: 'People with access', value: String(body.counts.usersWithAccess) })); return body.counts.usersWithAccess as number
  }

  const counted: Record<string, number> = {}
  for (const role of roles) { const before = await count(); for (const n of [1, 2]) { records.person(`${role}-${n}`); records.hold(`${role}-${n}`, role) } counted[role] = await count() - before }
  expect(counted).toEqual(Object.fromEntries(roles.map(role => [role, role.startsWith('uses-') ? 2 : 0])))

  const before = await count()
  records.person('disabled', { disabled: true }); records.hold('disabled', 'uses-instance'); records.person('archived', { archived: true }); records.hold('archived', 'uses-instance')
  expect(await count()).toBe(before)
})

const overview = async () => (await app.inject({ method: 'GET', url: '/v1/admin/overview', headers: { authorization: `Bearer ${adminToken}`, 'x-artium-reauth-ticket': adminTicket } })).json()

test('Tools with writes on counts only the enabled tools, so it never exceeds Tools enabled', async () => {
  db.exec("UPDATE tools SET enabled = 0, restrict_commands = 1; UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'; UPDATE tools SET native_settings = '{\"writes\":{\"allowWrites\":true,\"operations\":[\"repo.create\"]}}' WHERE name = 'gitea-axi'")
  accessRecords(db).instance('repositories', 'gitea-axi')
  const writes = async () => { const body = await overview(); return [body.counts.toolsWritesOn, body.stats.find((s: { label: string }) => s.label === 'Tools with writes on')] }
  expect(await writes()).toEqual([0, expect.objectContaining({ value: '0', note: 'Every enabled tool is read-only' })])
  db.exec("UPDATE tools SET enabled = 1 WHERE name = 'gitea-axi'")
  expect(await writes()).toEqual([1, expect.objectContaining({ value: '1', note: 'Writes are audited per operation' })])
})

test('Recent changes names each change in words and leaves out reads and the use of a tool', async () => {
  const audit = new Audit(db), userId = 'synthetic-development-user', targetId = 'synthetic-target', base = { outcome: 'success', userId, targetId, tool: null, requestId: 'synthetic-request', clientAddress: '127.0.0.1' } as const
  const record = (action: Extract<AuditEvent, { event: 'admin-change' }>['action']) => audit.record({ ...base, event: 'admin-change', action })
  record('replace-role-access'); record('resolve-access-restore-line'); record('use-certificate-name')
  audit.record({ ...base, event: 'invite-create' })
  for (const action of ['ssh-audit-read', 'ssh-audit-export', 'ssh-execution-read', 'kubernetes-session-output', 'check-key-vault'] as const) record(action)
  expect((await overview()).changes.map((c: { title: string }) => c.title)).toEqual(['Created an invitation', 'Set the certificate name to verify', 'Resolved a restore review line', 'Changed what a role gives'])
})

test('Recent changes names what earlier releases recorded, for as long as the audit log keeps it', async () => {
  const labels = {
    'assign-user-roles': 'Changed a person’s roles', 'replace-role-tools': 'Changed a role’s tools', 'replace-role-tool-instances': 'Changed a role’s instance access',
    'grant-role-raw-api': 'Allowed Raw API for a role', 'revoke-role-raw-api': 'Removed Raw API from a role', 'grant-role-writes': 'Allowed writes for a role', 'revoke-role-writes': 'Removed writes from a role',
    'update-tool-user-grants': 'Changed a person’s tool grants', 'ssh-grant-save': 'Changed a person’s access to an SSH host',
    'access-trial-start': 'Started the access model trial', 'access-trial-pause': 'Paused the access model trial', 'access-trial-resume': 'Resumed the access model trial', 'access-trial-finish': 'Finished the move to the new access model',
    'set-access-backup-directory': 'Set the backup directory of the access model move', 'set-access-migration-decision': 'Decided an access change in the migration review',
    'repair-certificate-chain': 'Repaired a certificate chain', 'migrate-certificate-to-ca-trust': 'Moved a trusted certificate to CA trust',
    'keep-self-signed-certificate-pin': 'Kept trust in a self-signed certificate', 'keep-certificate-pin-no-issuing-ca-stored': 'Kept trust in a certificate without a stored CA',
  }
  const stored = db.prepare("INSERT INTO audit (occurred_at, event, action, outcome, request_id) VALUES (?, 'admin-change', ?, 'success', ?)"), shown: Record<string, string> = {}
  for (const action of Object.keys(labels)) { stored.run(Date.now(), action, `synthetic-${action}`); shown[action] = (await overview()).changes[0]?.title }
  expect(shown).toEqual(labels)
})

// @ts-expect-error An `admin-change` takes its action from adminChangeNames or recordedActivity, so an action without either does not compile.
void ({ event: 'admin-change', action: 'unnamed-change', outcome: 'success', userId: 'synthetic-development-user', targetId: 'synthetic-target', tool: null, requestId: 'synthetic-request', clientAddress: '127.0.0.1' } satisfies AuditEvent)

test('an open restore review comes before everything else that needs attention', async () => {
  db.exec(`INSERT INTO sso_providers (id, name, kind, issuer) VALUES ('idp-off', 'Synthetic Identity', 'oidc', 'https://identity.example.test');
    INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, created_at, created_by, expires_at) VALUES ('waiting', 'CANARY-hash', 'idp-off', 'waiting@example.test', 'Waiting Person', 1, 'synthetic-development-user', ${Date.now() + 3_600_000})`)
  const before = (await overview()).attention
  expect(before).toContainEqual(expect.objectContaining({ href: '/admin/invitations', action: 'Review' }))
  expect(before).not.toContainEqual(expect.objectContaining({ href: '/admin/access-restore' }))
  const exported = buildAccessExport(db, {})
  openRestoreReview(db, { ...exported, tools: exported.tools.map(t => ({ ...t, enabled: false })) })
  expect((await overview()).attention).toEqual([{ mark: 'RR', title: 'A restore review is open', text: 'Only administrators can sign in while the review is open.', href: '/admin/access-restore', action: 'Open restore review' }, ...before])
})
