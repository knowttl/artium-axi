import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { createCheckpointAdapter } from '../src/server/adapters/checkpoint.js'
import { createHybridAdapter } from '../src/server/adapters/hybrid.js'
import { createAppShell } from '../src/server/app.js'
import { Audit } from '../src/server/audit/audit.js'
import { browserCookie } from '../src/server/auth/browser.js'
import { createBrowserSession } from '../src/server/auth/sessions.js'
import { KeyVaultSecrets } from '../src/server/key-vault.js'
import { SharedIdentityResolver } from '../src/server/policy/identity-resolver.js'
import { Runner } from '../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { KeyVaults } from '../src/server/store/key-vaults.js'
import { ProviderCredentials } from '../src/server/store/provider-credentials.js'
import { setPersonRole } from '../src/server/store/role-access.js'
import { EmbeddedSecretSource } from '../src/server/store/secret-source.js'
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { renderRestoreReview } from '../src/views/pages-migration.js'
import { actionForm, type Confirmation } from '../src/views/ui.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'
import { seedToolUser } from './fixtures/tokens.js'

// The dialog shows the title as a question, and the text under it says only what will happen (proposal section 2.5).

type Element = DefaultTreeAdapterMap['element']
type Method = 'POST' | 'PUT' | 'PATCH' | 'DELETE'
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const admin = 'synthetic-development-user'
let directory: string, db: ReturnType<typeof openStore>, app: ReturnType<typeof createAppShell>['app'], headers: Record<string, string>

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'artium-confirmations-'))
  db = openStore(join(directory, 'artium.db'), key); await seedToolUser(db); restrictEveryTool(db)
  const user = db.prepare("INSERT INTO users (id, username, display_name, password_hash, must_change, administrator, break_glass, locked_until) VALUES (?, ?, ?, 'CANARY-hash', 0, ?, ?, ?)")
  user.run('maya', 'maya.okafor', 'Maya Okafor', 0, 0, Date.now() + 3_600_000); user.run('noor', 'noor.haddad', 'Noor Haddad', 1, 0, null); user.run('lee', 'lee.tanaka', 'Lee Tanaka', 1, 1, null)
  // Enabling a provider is offered only while a break-glass administrator with a real password can still sign in.
  db.prepare("UPDATE users SET password_hash = (SELECT password_hash FROM users WHERE id = ?) WHERE id = 'lee'").run(admin)
  db.exec(`UPDATE users SET administrator = 1 WHERE id = '${admin}';
    INSERT INTO roles (id, name) VALUES ('analyst', 'Analyst'), ('responder', 'Responder');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('build-host', '192.0.2.10', 22, '[]', '[]', 1, 0);
    INSERT INTO sso_providers (id, name, kind, issuer, enabled) VALUES ('on', 'Provider on', 'oidc', 'https://on.example.test', 1), ('off', 'Provider off', 'oidc', 'https://off.example.test', 0);
    INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, created_at, created_by, expires_at) VALUES ('inv-1', 'CANARY-hash', 'on', 'invited', 'Invited', 1, '${admin}', ${Date.now() + 3_600_000})`)
  setPersonRole(db, 'maya', { roleId: 'analyst', ruleId: null })
  const store = createCredentialStore(db, key), source = new EmbeddedSecretSource(store), log = join(directory, 'writes.log')
  const providerCredentials = new ProviderCredentials(db, key)
  providerCredentials.replace('off', { clientId: 'synthetic-web-client', auth: 'secret', clientSecret: 'CANARY-oidc-secret' }, 0, admin, 1000)
  store.createInstance('hybrid-axi', { name: 'lab', description: '' }, { apiKey: 'CANARY-hybrid-lab' }, admin, 1000)
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [createHybridAdapter(source, log), createCheckpointAdapter(source, log)],
    credentialStore: store, providerCredentials, keyVaults: new KeyVaultSecrets(new KeyVaults(db, key)), resolver: new SharedIdentityResolver(store, db), environment: {}, sshHosts: new SshHosts(db, key) }).app
  await app.ready()
  headers = { host: 'localhost', cookie: `${browserCookie}=${createBrowserSession(db, admin, 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
})
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const nodes = (node: DefaultTreeAdapterMap['node']): Element[] => [...'tagName' in node ? [node] : [], ...'childNodes' in node ? node.childNodes.flatMap(nodes) : []]
const attribute = (element: Element, name: string) => element.attrs.find(a => a.name === name)?.value
async function confirmations(path: string) {
  const r = await app.inject({ url: path, headers })
  expect(r.statusCode, `${path}: ${r.body}`).toBe(200)
  return nodes(parse(r.body)).filter(e => e.tagName === 'form' && attribute(e, 'data-confirm-title')).map(e => ({
    path: attribute(e, 'action')!, method: attribute(e, 'data-method') as Method,
    confirmation: { title: attribute(e, 'data-confirm-title') as Confirmation['title'], action: attribute(e, 'data-confirm-action')!, consequence: attribute(e, 'data-confirm')!, typedName: attribute(e, 'data-confirm-name') },
  }))
}

// Each row is a real page, the question its dialog asks, the text it showed before this rule, and the text that says only what happens.
const rewritten: [page: string, title: string, before: string, after: string][] = [
  ['/admin/users?sheet=add-user', 'Add this local user?', 'Create this local account? They can sign in with the temporary password and must replace it first. Tool access comes from the selected role.',
    'They can sign in with the temporary password and must replace it first. Tool access comes from the selected role.'],
  ['/admin/users/lee', 'Remove lee.tanaka’s break-glass designation?', 'Remove lee.tanaka’s break-glass designation and revoke all their sessions?',
    'All their sessions are revoked. While SSO is enabled, their local password no longer signs them in.'],
  ['/admin/users/noor', 'Designate noor.haddad as a break-glass admin?', 'Designate noor.haddad for emergency local password access when SSO is enabled? Reserve this for emergency access; every use is flagged in the audit log.',
    'Their local password also works while SSO is enabled. Reserve this for emergency access. Every use is flagged in the audit log.'],
  ['/admin/users/maya', 'Save maya.okafor’s profile?', 'Update maya.okafor’s profile and administrator capability? Administrator access changes immediately.',
    'A changed display name or administrator setting applies immediately.'],
  ['/admin/users/maya', 'Unlock maya.okafor?', 'Clear maya.okafor’s failed sign-in attempts and lockout? Their password and sessions stay unchanged.',
    'Their failed sign-in attempts and lockout are cleared. Their password and sessions stay unchanged.'],
  ['/admin/users/maya?sheet=change-role&role=responder', "Change Maya Okafor's role?", "Change Maya Okafor's role from Analyst to Responder? What they can use stays the same, and it applies on their next call.",
    'What they can use stays the same. Their role goes from Analyst to Responder.'],
  ['/admin/invitations', 'Resend this invitation?', 'Replace this invitation link? The old link immediately stops working. Send the new link securely yourself.',
    'The old link stops working immediately. The new link is shown once. Send it securely yourself.'],
  ['/admin/settings/sign-in/on', 'Disable sign-in with Provider on?', 'Disable this provider? Sign-in and confirmation for it stop. Existing Artium sessions remain active. Local passwords become available to ordinary local accounts only if every provider is disabled.',
    'Identity confirmation with it stops too. Existing Artium sessions remain active. Local passwords become available to ordinary local accounts only if every provider is disabled.'],
  ['/admin/settings/sign-in/off', 'Enable sign-in with Provider off?', 'Enable SSO sign-in and restrict all local password use to designated break-glass administrators? Test the invitation claim and sign-in using a separate browser, keeping break-glass access available.',
    'Local passwords then work only for designated break-glass administrators. Test the invitation claim and sign-in using a separate browser, keeping break-glass access available.'],
  ['/admin/tools/hybrid-axi', 'Save lab?', 'Save the description and lock of lab? Agents see the new description on their next listing.',
    'Agents see a changed description on their next listing. A changed lock applies to everyone on their next call.'],
  ['/admin/tools/hybrid-axi?tab=limits', 'Save write permissions for Hybrid Analysis?', 'Save write access and the selected operations for this tool? This setting controls the selected operations. Passthrough writes follow their own access rules. This change is audited.',
    'This setting controls the selected operations. Passthrough writes follow their own access rules. This change is audited.'],
  ['/admin/tools/checkpoint-axi?tab=limits', 'Save write permissions for Check Point Email?', 'Save write access and the selected operations for this tool? Other native settings stay unchanged. Turning writes on allows the actions described on this page; turning writes off blocks them. This change is audited.',
    'Turning writes on allows the actions described on this page. Turning writes off blocks them. Other native settings stay unchanged. This change is audited.'],
  ['/admin/tools/ssh-axi', 'Add this SSH host?', 'Add its accounts next, under More, Accounts.', 'It has no accounts yet. Add them next, under More, Accounts.'],
]

test.each(rewritten)('%s: "%s" says only what happens, and its old text is refused', async (page, title, before, after) => {
  const shown = (await confirmations(page)).find(f => f.confirmation.title === title)!
  expect(shown.confirmation.consequence).toBe(after)
  const render = (consequence: string) => actionForm({ action: shown.path, method: shown.method, csrf: 'CANARY-csrf', confirmation: { ...shown.confirmation, consequence }, children: '' })
  expect(() => render(before)).toThrow(`${shown.method} ${shown.path}: the confirmation's consequence`)
  expect(() => render(after)).not.toThrow()
})

test.each([
  ['Are you sure you want to turn this off for everyone.', 'opens with "Are you sure"'], ['You are about to block new calls.', 'opens with "You are about to"'], ['this will block new calls.', 'opens with "this will"'], ['Do you want to block new calls.', 'opens with "Do you want"'],
  ['Turn off Vectra? New calls are blocked.', 'repeats its title "Turn off Vectra?"'], ['Block new calls? People keep their roles.', 'asks a question'], ['New calls are blocked. Is that right?', 'asks a question'], ['Turn off every new call.', 'starts with "turn"'], ['Turn, then block new calls.', 'starts with "turn"'], ['“Turn off” blocks new calls.', 'starts with "turn"'],
])('a consequence that restates the question is refused: %s', (consequence, reason) => {
  const render = (text: string) => actionForm({ action: '/v1/admin/tools/vectra-axi/raw-api', method: 'PATCH', csrf: 'CANARY-csrf', confirmation: { title: 'Turn off Vectra?', action: 'Turn off', consequence: text }, children: '' })
  expect(() => render(consequence)).toThrow(reason)
  expect(() => render('New calls are blocked. People keep their roles.')).not.toThrow()
})

test('a consequence that starts with the verb of the button is refused when the title uses another verb', () => {
  const render = (consequence: string) => actionForm({ action: '/v1/admin/tools/gh-axi/device', method: 'POST', csrf: 'CANARY-csrf', confirmation: { title: 'Connect a GitHub account?', action: 'Reconnect', consequence }, children: '' })
  expect(() => render('Reconnect, then the old credential stops working.')).toThrow('starts with "reconnect"')
  expect(() => render('The old credential stops working.')).not.toThrow()
})

test('every admin page still renders its confirmations', async () => {
  const pages = ['/admin', '/admin/users', '/admin/users/maya', '/admin/roles', '/admin/roles/analyst', '/admin/tools', '/admin/tokens', '/admin/invitations?sheet=new-invitation', '/admin/settings/sign-in', '/admin/settings/sign-in?add=oidc', '/admin/settings/key-vaults', '/admin/ssh/credentials', '/account',
    '/admin/tools/hybrid-axi/instances/lab', ...['on', 'off'].flatMap(id => ['rules', 'credential'].map(tab => `/admin/settings/sign-in/${id}?tab=${tab}`)), ...['hybrid-axi', 'checkpoint-axi', 'ssh-axi'].flatMap(tool => ['instances', 'access', 'limits', 'advanced'].map(tab => `/admin/tools/${tool}?tab=${tab}`))]
  for (const page of pages) await confirmations(page)
})

test('a name that reads like a question or repeats the verb never stops the restore review from rendering', () => {
  const line = { key: 'person-enabled:x', title: 'disable? is enabled', detail: 'This person was disabled or archived in the replaced store.', reduction: 'Disable disable?', confirmName: 'disable?', accept: 'accept' as const, members: [] }
  const page = parse(renderRestoreReview({ csrf: 'CANARY-csrf', action: '/v1/admin/access-restore/review/resolve', closeAction: '/v1/admin/access-restore/review/close', open: true, mode: 'export', lines: [line] }).value)
  expect(nodes(page).filter(e => e.tagName === 'form').map(f => attribute(f, 'data-confirm'))).toEqual(['This only takes access away. disable? is enabled. This person was disabled or archived in the replaced store.', 'The restored access stays as it is.'])
})
