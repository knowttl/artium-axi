import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { afterAll, afterEach, beforeAll, expect, test } from 'vitest'
import { buildAccessExport, openRestoreReview } from '../src/server/access-migration/restore-review.js'
import { createSshAdapter } from '../src/server/adapters/ssh.js'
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
import { SshHosts } from '../src/server/store/ssh-hosts.js'
import { toolSchema } from '../src/shared/cli-api.js'
import { confirmationRoutes } from '../src/shared/confirmation-routes.js'
import { toolProducts } from '../src/shared/tool-products.js'
import { renderRestoreReview } from '../src/views/pages-migration.js'
import { actionForm, type Confirmation } from '../src/views/ui.js'
import { createTestCertificates } from './fake-service/certificates.js'
import { accessAdapters } from './fixtures/access-records.js'
import { createStoreSnapshot } from './fixtures/store-reset.js'
import { restrictEveryTool } from './fixtures/tool-settings.js'
import { seedToolUser } from './fixtures/tokens.js'

// The dialog shows the title as a question, and the text under it says only what will happen (proposal section 2.5).

type Element = DefaultTreeAdapterMap['element']
type Method = 'POST' | 'PUT' | 'PATCH' | 'DELETE'
const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 9).toString('base64') })
const admin = 'synthetic-development-user'
let directory: string, db: ReturnType<typeof openStore>, app: ReturnType<typeof createAppShell>['app'], headers: Record<string, string>, reset: () => void

/** The other state of everything a page shows one of two ways, and one of everything that only shows a confirmation once it exists. */
function seedOtherStates(store: ReturnType<typeof createCredentialStore>, sshHosts: SshHosts, vaults: KeyVaults) {
  const certificates = join(directory, 'certificates'); mkdirSync(certificates); createTestCertificates(certificates, ['localhost'])
  const pem = readFileSync(join(certificates, 'ca.crt'), 'utf8'), leaf = readFileSync(join(certificates, 'server.crt'), 'utf8')
  const parked = store.createInstance('hybrid-axi', { name: 'parked', description: '' }, { apiKey: 'CANARY-hybrid-parked' }, admin, 1000).id
  store.createInstance('gh-axi', { name: 'signed-token', description: '' }, { origin: 'https://github.com', auth: 'token', token: 'CANARY-github-token' }, admin, 1000)
  store.createInstance('gh-axi', { name: 'signed-device', description: '' }, { origin: 'https://github.com', auth: 'device', accessToken: 'CANARY-github-device', login: 'synthetic-machine' }, admin, 1000)
  const controller = store.createInstance('awx-axi', { name: 'controller', description: '' }, { origin: 'https://localhost', token: 'CANARY-awx' }, admin, 1000).id
  db.prepare("INSERT INTO trusted_certificates (id, credential_id, endpoint, fingerprint, leaf_fingerprint, pem, leaf_pem, mode, created_at, created_by) VALUES ('trust', ?, 'https://localhost', 'CA', 'LEAF', ?, ?, 'ca', 1, ?)").run(controller, pem, leaf, admin)
  sshHosts.replaceCredential('host-key', { password: 'CANARY-host-password' }, 0, admin)
  vaults.save('main', { url: 'https://synthetic-vault.vault.azure.net', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', auth: 'secret', clientSecret: 'CANARY-vault-secret' }, null)
  db.exec(`UPDATE credentials SET read_only = 0; UPDATE tools SET enabled = 1 WHERE name = 'hybrid-axi';
    INSERT INTO users (id, username, display_name, password_hash, must_change, disabled) VALUES ('omar', 'omar.farouk', 'Omar Farouk', 'CANARY-hash', 0, 1);
    INSERT INTO users (id, username, display_name, password_hash, must_change) VALUES ('ada', 'ada.lind', 'Ada Lind', 'CANARY-hash', 0), ('pia', 'pia.moreau', 'Pia Moreau', 'CANARY-hash', 0);
    INSERT INTO roles (id, name) VALUES ('reader', 'Reader'), ('built', 'Built for Pia');
    INSERT INTO access_migration_generated_roles (role_id) VALUES ('built'); INSERT INTO generated_role_sources (role_id, source_role_id) VALUES ('built', 'reader');
    INSERT INTO role_rules (id, provider_id, claim, value, role_id) VALUES ('rule-1', 'on', 'groups', 'synthetic-group', 'analyst');
    INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, read_only) VALUES ('old-host', '192.0.2.11', 22, '[]', '[]', 0, 1);
    INSERT INTO delegations (id, creator_id, token_hash, label, scope_json, read_only, single_use, created_at, expires_at) VALUES ('token-1', '${admin}', 'CANARY-token-hash', 'Synthetic', '{"tools":[{"tool":"hybrid-axi"}]}', 1, 0, 1, ${Date.now() + 3_600_000})`)
  db.prepare('UPDATE credentials SET enabled = 0, read_only = 1 WHERE id = ?').run(parked)
  for (const role of ['reader', 'built']) {
    db.prepare("INSERT INTO role_tool_access (role_id, tool) VALUES (?, 'hybrid-axi')").run(role)
    db.prepare("INSERT INTO role_instance_levels (role_id, tool, credential_id, level) SELECT ?, tool, id, 'read' FROM credentials WHERE tool = 'hybrid-axi' AND name = 'lab'").run(role)
  }
  setPersonRole(db, 'ada', { roleId: 'reader', ruleId: null }); setPersonRole(db, 'pia', { roleId: 'built', ruleId: null })
  createBrowserSession(db, 'maya', 'CANARY-other-csrf')
}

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
  const store = createCredentialStore(db, key), sshHosts = new SshHosts(db, key), vaults = new KeyVaults(db, key)
  const providerCredentials = new ProviderCredentials(db, key)
  providerCredentials.replace('off', { clientId: 'synthetic-web-client', auth: 'secret', clientSecret: 'CANARY-oidc-secret' }, 0, admin, 1000)
  store.createInstance('hybrid-axi', { name: 'lab', description: '' }, { apiKey: 'CANARY-hybrid-lab' }, admin, 1000)
  seedOtherStates(store, sshHosts, vaults)
  app = createAppShell({ db, runner: await Runner.create(join(directory, 'calls')), audit: new Audit(db), adapters: [...await accessAdapters(), createSshAdapter(sshHosts, join(directory, 'writes.log'))],
    credentialStore: store, providerCredentials, keyVaults: new KeyVaultSecrets(vaults), resolver: new SharedIdentityResolver(store, db), environment: {}, sshHosts }).app
  await app.ready()
  headers = { host: 'localhost', cookie: `${browserCookie}=${createBrowserSession(db, admin, 'CANARY-csrf').id}; _csrf=CANARY-csrf` }
  reset = createStoreSnapshot(db)
})
afterEach(() => reset())
afterAll(async () => { await app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) })

const nodes = (node: DefaultTreeAdapterMap['node']): Element[] => [...'tagName' in node ? [node] : [], ...'childNodes' in node ? node.childNodes.flatMap(nodes) : []]
const attribute = (element: Element, name: string) => element.attrs.find(a => a.name === name)?.value
async function confirmations(path: string) {
  const r = await app.inject({ url: path, headers })
  expect.soft(r.statusCode, `${path}: ${r.body}`).toBe(200)
  return nodes(parse(r.body)).filter(e => e.tagName === 'form' && attribute(e, 'data-confirm-title')).map(e => ({
    path: attribute(e, 'action')!, method: attribute(e, 'data-method') as Method,
    confirmation: { title: attribute(e, 'data-confirm-title') as Confirmation['title'], action: attribute(e, 'data-confirm-action')!, consequence: attribute(e, 'data-confirm')!, typedName: attribute(e, 'data-confirm-name') },
  }))
}

/** The sentences that tell the administrator to do something. A consequence only says what happens, so advice belongs in the page or the sheet. */
const advice = (consequence: string) => consequence.split(/(?<=\.)\s+/).filter(s => /^(?:then |next,? )?(?:add|ask|assign|check(?! Point)|choose|confirm|copy|create|designate|enable|ensure|give|grant|keep|make sure|open|remember|reserve|review|run|save|select|send|set|share|test|turn|update|use|verify)\b|\b(?:must|should)\b(?! change the temporary password)|\byourself\b/i.test(s))

// Each row is a real page, the question its dialog asks, the text it showed before this rule, and the text that says only what happens.
const rewritten: [page: string, title: string, before: string, after: string][] = [
  ['/admin/users?sheet=add-user', 'Add this local user?', 'Create this local account? They can sign in with the temporary password and must replace it first. Tool access comes from the selected role.',
    'While an SSO provider is enabled, this password signs them in only after they become a break-glass admin. Tool access comes from the selected role.'],
  ['/admin/users/lee', 'Remove lee.tanaka’s break-glass designation?', 'Remove lee.tanaka’s break-glass designation and revoke all their sessions?',
    'All their sessions are revoked. While SSO is enabled, their local password no longer signs them in.'],
  ['/admin/users/noor', 'Designate noor.haddad as a break-glass admin?', 'Designate noor.haddad for emergency local password access when SSO is enabled? Reserve this for emergency access; every use is flagged in the audit log.',
    'An enabled SSO provider no longer refuses their local password. Every use is flagged in the audit log.'],
  ['/admin/users/maya', 'Save maya.okafor’s profile?', 'Update maya.okafor’s profile and administrator capability? Administrator access changes immediately.',
    'A changed display name or administrator setting applies immediately.'],
  ['/admin/users/maya', 'Unlock maya.okafor?', 'Clear maya.okafor’s failed sign-in attempts and lockout? Their password and sessions stay unchanged.',
    'Their failed sign-in attempts and lockout are cleared. Their password and sessions stay unchanged.'],
  ['/admin/users/maya?sheet=change-role&role=responder', "Change Maya Okafor's role?", "Change Maya Okafor's role from Analyst to Responder? What they can use stays the same, and it applies on their next call.",
    'What they can use stays the same. Their role goes from Analyst to Responder.'],
  ['/admin/invitations', 'Resend this invitation?', 'Replace this invitation link? The old link immediately stops working. Send the new link securely yourself.',
    'The old link stops working immediately. The new link is shown once.'],
  ['/admin/settings/sign-in/on', 'Disable sign-in with Provider on?', 'Disable this provider? Sign-in and confirmation for it stop. Existing Artium sessions remain active. Local passwords become available to ordinary local accounts only if every provider is disabled.',
    'Identity confirmation with it stops too. Existing Artium sessions remain active. Local passwords become available to ordinary local accounts only if every provider is disabled.'],
  ['/admin/settings/sign-in/off', 'Enable sign-in with Provider off?', 'Enable SSO sign-in and restrict all local password use to designated break-glass administrators? Test the invitation claim and sign-in using a separate browser, keeping break-glass access available.',
    'Local passwords then work only for designated break-glass administrators.'],
  ['/admin/tools/hybrid-axi', 'Save lab?', 'Save the description and lock of lab? Agents see the new description on their next listing.',
    'Agents see a changed description on their next listing. A changed lock applies to everyone on their next call.'],
  ['/admin/tools/hybrid-axi?tab=limits', 'Save write permissions for Hybrid Analysis?', 'Save write access and the selected operations for this tool? This setting controls the selected operations. Passthrough writes follow their own access rules. This change is audited.',
    'This setting controls the selected operations. Passthrough writes follow their own access rules. This change is audited.'],
  ['/admin/tools/checkpoint-axi?tab=limits', 'Save write permissions for Check Point Email?', 'Save write access and the selected operations for this tool? Other native settings stay unchanged. Turning writes on allows the actions described on this page; turning writes off blocks them. This change is audited.',
    'Turning writes on allows the actions described on this page. Turning writes off blocks them. Other native settings stay unchanged. This change is audited.'],
  ['/admin/tools/ssh-axi', 'Add this SSH host?', 'Add its accounts next, under More, Accounts.', 'It has no accounts yet.'],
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

const toolTabs = ['instances', 'access', 'limits', 'advanced']
const switchTool = (restricted: boolean) => () => { db.prepare('UPDATE tools SET restrict_commands = ?').run(Number(restricted)) }
/** Everything the store holds is beyond an empty export, so every line with a reduction shows. */
const emptyExport = () => ({ ...buildAccessExport(db, {}), people: [], invitations: [], targets: [], tools: [], access: [] })

// Each row is a page in one state, with the questions its dialogs ask there. A page that throws answers 500 and fails, and so does a question that is no longer asked.
const states: [page: string, titles: string[], prepare?: () => void][] = [
  ['/account', ['Revoke this token?', 'Revoke this session?', 'Sign out everywhere?']],
  ['/admin/users?sheet=add-user', ['Add this local user?']],
  ['/admin/users/maya', ['Disable maya.okafor?', 'Archive maya.okafor?', 'Save maya.okafor’s profile?', 'Unlock maya.okafor?', 'Reset maya.okafor’s password?', 'Revoke this session?', 'Sign out everywhere?']],
  ['/admin/users/omar', ['Enable omar.farouk?', 'Archive omar.farouk?']],
  ['/admin/users/noor', ['Designate noor.haddad as a break-glass admin?']],
  ['/admin/users/lee', ['Remove lee.tanaka’s break-glass designation?']],
  ['/admin/users/maya?sheet=change-role&role=reader', ["Change Maya Okafor's role?"]],
  ['/admin/users/ada?sheet=change-role&role=none', ["Change Ada Lind's role?"]],
  ['/admin/invitations?sheet=new-invitation', ['Create a one-time invitation link?', 'Resend this invitation?', 'Revoke this invitation?']],
  ['/admin/roles/responder', ['Delete Responder?']],
  ['/admin/tokens', ['Revoke this token?', 'Save these token settings?', 'Revoke all tokens?']],
  ['/admin/settings/key-vaults', ['Save this Key Vault?', 'Remove main?']],
  ['/admin/settings/sign-in?add=oidc', ['Add this provider?']], ['/admin/settings/sign-in?add=entra', ['Add this provider?']],
  ['/admin/settings/sign-in/on', ['Disable sign-in with Provider on?']], ['/admin/settings/sign-in/off', ['Enable sign-in with Provider off?']],
  ['/admin/settings/sign-in/on?tab=settings', ['Save the settings for Provider on?']],
  ['/admin/settings/sign-in/off?tab=credential', ['Save the credential for Provider off?']],
  ['/admin/settings/sign-in/on?tab=rules&rule=new', ['Add this rule?', 'Remove this rule?']], ['/admin/settings/sign-in/on?tab=rules&rule=rule-1', ['Save this rule?']],
  ['/admin/ssh/credentials', ['Save a replacement SSH credential?', 'Delete host-key?']],
  ['/admin/tools/ssh-axi?sheet=add-host', ['Add this SSH host?', 'Lock build-host?', 'Turn off build-host?', 'Unlock old-host?', 'Turn on old-host?', 'Delete build-host?', 'Save build-host?', 'Save this account on build-host?']],
  ['/admin/tools/hybrid-axi?sheet=add-instance', ['Turn off Hybrid Analysis?', 'Add this Hybrid Analysis instance?', 'Save lab?', 'Lock lab read only?', 'Disable lab?', 'Unlock parked?', 'Enable parked?', 'Delete lab?']],
  ['/admin/tools/hybrid-axi/instances/lab', ['Turn off lab?', 'Save the connection for lab?', 'Delete lab?']],
  ['/admin/tools/hybrid-axi/instances/parked', ['Turn on parked?']],
  ['/admin/tools/gh-axi', ['Turn on GitHub?', 'Connect a GitHub account to a new instance?']],
  ['/admin/tools/gh-axi/instances/signed-token', ['Connect a GitHub account to this instance?']],
  ['/admin/tools/gh-axi/instances/signed-device', ['Connect a GitHub account to this instance?']],
  ['/admin/tools/awx-axi', ['Add this AWX instance?']],
  ['/admin/tools/awx-axi/instances/controller', ['Save this controller address?', 'Remove this endpoint trust?']],
  ...toolSchema.options.flatMap(tool => toolTabs.map((tab): typeof states[number] => [`/admin/tools/${tool}?tab=${tab}`, tab === 'advanced' ? [`Replace the native settings for ${toolProducts[tool].name}?`] : []])),
  ...toolSchema.options.map((tool): typeof states[number] => [`/admin/tools/${tool}?tab=limits`, [], switchTool(false)]),
  ['/admin/tools/checkpoint-axi?tab=limits', ['Turn off Restrict commands for Check Point Email?', 'Save write permissions for Check Point Email?']],
  ['/admin/tools/vectra-axi?tab=limits', ['Turn on Restrict commands for Vectra?', 'Save write permissions for Vectra?', 'Change the Raw API mode for Vectra?', 'Change the raw route patterns for Vectra?'], switchTool(false)],
  ['/admin/access-migration/needs-review?sheet=move&role=built&to=reader', ['Move 1 person to Reader?']],
  ['/admin/access-restore', ['Turn off the tool?', 'Accept Hybrid Analysis is on?', 'Turn off lab?', 'Lock lab read only?', 'Disable maya.okafor?', 'Remove administrator from lee.tanaka?', 'Revoke the invitation?', "Remove ada.lind's role?"], () => openRestoreReview(db, emptyExport())],
  ['/admin/access-restore', ['Confirm the people on Analyst?', 'Confirm the people on Reader?'], () => openRestoreReview(db, null)],
  ['/admin/access-restore', ['Close the restore review?'], () => openRestoreReview(db, buildAccessExport(db, {}))],
]

// The role editor confirms its saves in the browser, and the pages use the instance routes for a credential and its certificates.
const routesNoFormSends = ['PUT /v1/admin/roles/:id/access', 'PATCH /v1/admin/tools/:tool/credential', 'DELETE /v1/admin/tools/:tool/certificates']

test('every page and state that holds a confirmation renders it, and together they use every route that needs one', async () => {
  const used = new Set<string>()
  const routes = Object.keys(confirmationRoutes).map(route => { const [method, path] = route.split(' ') as [string, string]; return { route, method, path: new RegExp(`^${path.replace(/:\w+/g, '[^/]+')}$`) } })
  for (const [page, titles, prepare] of states) {
    prepare?.()
    const shown = await confirmations(page)
    for (const { confirmation: c } of shown) expect.soft(advice(c.consequence), `${page}: ${c.title}`).toEqual([])
    expect.soft(shown.map(f => f.confirmation.title), page).toEqual(expect.arrayContaining(titles))
    for (const f of shown) used.add(routes.find(r => r.method === f.method && r.path.test(f.path))!.route)
    if (prepare) reset()
  }
  expect(Object.keys(confirmationRoutes).filter(r => !used.has(r)).sort()).toEqual([...routesNoFormSends].sort())
}, 180_000)

// The advice each dialog used to give, and the page that gives it now.
test.each([
  ['/admin/tools/ssh-axi?sheet=add-host', 'Add its accounts next, under More, Accounts.'],
  ['/admin/tools/ssh-axi', 'Ordinary and sudo accounts must use different usernames and credentials.'],
  ['/admin/invitations', 'This link is shown once. Send it to the person over a channel you trust.'],
  ['/admin/users/noor', 'Reserve it for emergency access.'],
  ['/admin/settings/sign-in/off', 'Enable, then test in a separate browser'],
  ['/admin/settings/sign-in/off', 'Claim an invitation, sign in and approve a CLI sign-in while the break-glass session stays open.'],
  ['/admin/settings/sign-in/off?tab=credential', 'Review its configuration, then enable it again.'],
  ['/admin/settings/sign-in/on?tab=settings', 'Review its configuration, then enable it again.'],
])('%s still shows "%s" in the page', async (page, sentence) => {
  const text = (node: DefaultTreeAdapterMap['node']): string => 'value' in node && node.nodeName === '#text' ? node.value : 'childNodes' in node ? node.childNodes.map(text).join('') : ''
  expect(text(parse((await app.inject({ url: page, headers })).body)).replace(/\s+/g, ' ')).toContain(sentence)
})

test('a GitHub instance offers Connect, and Reconnect once a device sign-in made its credential', async () => {
  const button = async (instance: string) => (await confirmations(`/admin/tools/gh-axi/instances/${instance}`)).find(f => f.confirmation.title === 'Connect a GitHub account to this instance?')!.confirmation.action
  expect([await button('signed-token'), await button('signed-device')]).toEqual(['Connect', 'Reconnect'])
})

test('a name that reads like a question or repeats the verb never stops the restore review from rendering', () => {
  const line = { key: 'person-enabled:x', title: 'disable? is enabled', detail: 'This person was disabled or archived in the replaced store.', reduction: 'Disable disable?', reductionCloses: false, confirmName: 'disable?', accept: 'accept' as const, members: [] }
  const texts = (lines: (typeof line)[]) => nodes(parse(renderRestoreReview({ csrf: 'CANARY-csrf', action: '/v1/admin/access-restore/review/resolve', closeAction: '/v1/admin/access-restore/review/close', open: true, mode: 'export', lines }).value)).filter(e => e.tagName === 'form').map(f => attribute(f, 'data-confirm'))
  const resolved = 'disable? is enabled. This person was disabled or archived in the replaced store.', closes = 'No line is left after this, so the review closes and people who are not administrators are let in again.'
  expect(texts([line, line]).slice(0, 2)).toEqual([`This only takes access away. ${resolved}`, 'The restored access stays as it is.'])
  expect(texts([{ ...line, reductionCloses: true }])).toEqual([`This takes access away. ${resolved} ${closes}`, `The restored access stays as it is. ${closes}`])
})
