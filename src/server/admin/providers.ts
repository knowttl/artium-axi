import { randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { z } from 'zod'
import { adminProviderRoutes, adminProviderSchema, adminUserParamsSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { CredentialProfile } from '../adapters/credential-profile.js'
import type { Audit } from '../audit/audit.js'
import { entraCredential } from '../auth/entra-credential.js'
import { oidcCredential } from '../auth/oidc-credential.js'
import type { ProviderCredentials } from '../store/provider-credentials.js'
import { accessModel } from '../store/role-access.js'
import { certificateFields } from './certificate.js'
import { credentialEditor } from './credential-form.js'
import { matchesClaim } from '../auth/role-claims.js'
import { auditAdminChange, getAdminReaders, groupBy, lastChange, parseBody, parseParam, requireExpectedRevision, stmt } from './forms.js'
import { renderPage } from './render-page.js'
import { initials } from './chrome.js'
import { toolProducts } from './design/status.js'
import type { RoleRulesProps } from '../../views/role-rules.js'
import { addProviderOpenerId } from '../../views/sign-in.js'

const signInQuery = z.object({ add: z.enum(['choose', 'entra', 'oidc']).optional(), addFrom: z.literal('empty').optional(), tab: z.enum(['setup', 'credential', 'rules', 'settings']).optional(), rule: z.string().min(1).max(256).optional() })
const kindLabel = (k: string) => k === 'entra' ? 'Entra ID' : 'OpenID Connect', PROVIDER_COLS = 'id, name, kind, issuer, enabled, revision, updated_at AS updatedAt, updated_by AS updatedBy'
type RawProvider = Omit<z.infer<typeof adminProviderSchema>, 'tenantId' | 'enabled'> & { enabled: number }
const text = { type: 'string', minLength: 1 }, secret = { ...text, 'x-secret': true }
export const providerCredentialProfile = (kind: 'entra' | 'oidc') => new CredentialProfile({ type: 'object', additionalProperties: false, required: [...(kind === 'entra' ? ['tenantId'] : []), 'clientId', 'auth'], properties: { ...(kind === 'entra' ? { tenantId: { ...text, format: 'uuid' } } : {}), clientId: kind === 'entra' ? { ...text, format: 'uuid' } : text, auth: { enum: ['certificate', 'secret'], title: 'Authentication' }, privateKey: secret, thumbprintSha256: { ...text, pattern: '^[a-fA-F0-9]{64}$' }, clientSecret: secret }, oneOf: [{ properties: { auth: { const: 'certificate' } }, required: ['privateKey', 'thumbprintSha256'], not: { required: ['clientSecret'] } }, { properties: { auth: { const: 'secret' } }, required: ['clientSecret'], not: { anyOf: [{ required: ['privateKey'] }, { required: ['thumbprintSha256'] }] } }] })
const profile = providerCredentialProfile
const parseProvider = (row: RawProvider) => adminProviderSchema.parse({ ...row, enabled: Boolean(row.enabled), ...(row.kind === 'entra' ? { tenantId: row.issuer.split('/')[3] } : {}) })

export function registerProviderAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string, credentials?: ProviderCredentials): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell, idFor = (req: FastifyRequest) => parseParam(adminUserParamsSchema, req.params).id
  const read = (id: string) => { const row = stmt(db, `SELECT ${PROVIDER_COLS} FROM sso_providers WHERE id = ?`).get(id) as RawProvider | undefined; if (!row) throw new ArtiumError('NOT_FOUND'); return parseProvider(row) }
  const listProviders = () => (stmt(db, `SELECT ${PROVIDER_COLS} FROM sso_providers ORDER BY name, id`).all() as RawProvider[]).map(parseProvider)
  const store = (): ProviderCredentials => { if (!credentials) throw new ArtiumError('CREDENTIAL_INVALID'); return credentials }
  const readCredential = (id: string) => {
    const p = read(id), stored = store().read(id), value: Record<string, unknown> = stored?.value ?? { auth: 'certificate', ...(p.kind === 'entra' ? { tenantId: p.tenantId } : {}) }
    return adminProviderRoutes.credential.response.parse({ configured: Boolean(stored), revision: stored?.revision ?? 0, updatedAt: stored?.updatedAt ?? null, updatedBy: stored?.updatedBy ?? null, metadata: Object.fromEntries(['tenantId', 'clientId', 'auth', 'thumbprintSha256'].filter(k => value[k] !== undefined).map(k => [k, value[k]])) })
  }
  const checkCredential = (id: string) => { const p = read(id); if (p.kind === 'entra') entraCredential(p.issuer, store().read(id)?.value); else oidcCredential(store().read(id)?.value) }
  const breakGlassMissing = () => new ArtiumError('INVALID_INPUT', 'A usable break-glass local administrator is required.', 'Designate an enabled local administrator with a permanent password, unlock it if needed, and test its sign-in before enabling SSO.')
  const usableBreakGlass = () => (stmt(db, "SELECT count(*) AS count FROM users WHERE source = 'local' AND administrator = 1 AND break_glass = 1 AND disabled = 0 AND archived_at IS NULL AND must_change = 0 AND password_hash LIKE '$argon2%' AND (locked_until IS NULL OR locked_until <= ?)").get(Date.now()) as { count: number }).count

  app.patch(adminProviderRoutes.activation.path, async req => {
    authorize(req)
    const id = idFor(req), input = parseBody(adminProviderRoutes.activation.input, req.body)
    return auditAdminChange(audit, authorize, req, adminProviderRoutes.activation.auditEvent, id, (actor, now) => {
      requireExpectedRevision(read(id).revision, input.expectedRevision); if (input.enabled) { checkCredential(id); if (!usableBreakGlass()) throw breakGlassMissing() }
      stmt(db, 'UPDATE sso_providers SET enabled = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(Number(input.enabled), now, actor, id); return read(id)
    })
  })
  app.get(adminProviderRoutes.list.path, async req => { authorize(req); parseBody(adminProviderRoutes.list.input, req.query); return adminProviderRoutes.list.response.parse({ providers: listProviders() }) })
  for (const route of [adminProviderRoutes.create, adminProviderRoutes.patch]) app.route({ method: route.method, url: route.path, handler: async req => {
    authorize(req)
    const creating = route === adminProviderRoutes.create, input = parseBody(route.input, req.body), id = creating ? randomUUID() : idFor(req)
    return auditAdminChange(audit, authorize, req, route.auditEvent, id, (actor, now) => {
      const issuer = input.kind === 'entra' ? `https://login.microsoftonline.com/${input.tenantId}/v2.0` : input.issuer
      if (creating) stmt(db, 'INSERT INTO sso_providers (id, name, kind, issuer, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?)').run(id, input.name, input.kind, issuer, now, actor)
      else {
        const cur = read(id); if (cur.kind !== input.kind) throw new ArtiumError('INVALID_INPUT', 'Provider kind cannot be changed.', 'Create a separate provider for a different sign-in method.')
        requireExpectedRevision(cur.revision, parseBody(adminProviderRoutes.patch.input, req.body).expectedRevision)
        if (cur.issuer !== issuer) stmt(db, 'DELETE FROM provider_credentials WHERE id = ?').run(id)
        stmt(db, 'UPDATE sso_providers SET name = ?, issuer = ?, enabled = 0, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(input.name, issuer, now, actor, id)
      }
      return read(id)
    })
  } })
  app.get(adminProviderRoutes.credential.path, async req => { authorize(req); parseBody(adminProviderRoutes.credential.input, req.query); return readCredential(idFor(req)) })
  app.patch(adminProviderRoutes.save.path, async req => {
    authorize(req)
    const id = idFor(req), input = parseBody(adminProviderRoutes.save.input, req.body); let value = input.value
    if (Object.hasOwn(value, 'certificatePem')) { if (value.auth !== 'certificate') throw new ArtiumError('INVALID_INPUT'); const { certificatePem, ...fields } = value; value = { ...fields, ...certificateFields(certificatePem, true) } }
    return auditAdminChange(audit, authorize, req, adminProviderRoutes.save.auditEvent, id, (actor, now) => {
      const p = read(id); requireExpectedRevision(p.revision, input.expectedProviderRevision)
      if (p.kind === 'entra' && value.tenantId !== p.tenantId) throw new ArtiumError('INVALID_INPUT', 'The credential tenant must match the provider tenant.', 'Update provider settings first, then enter a new credential.')
      const stored = store().read(id); requireExpectedRevision(stored?.revision ?? 0, input.expectedRevision)
      const retained = ['tenantId', 'clientId', 'auth'].every(k => stored?.value[k] === value[k]) ? Object.fromEntries(['privateKey', 'clientSecret'].filter(k => stored?.value[k] !== undefined).map(k => [k, stored!.value[k]])) : {}
      const next = parseBody(profile(p.kind).credentialSchema, { ...retained, ...value }); if (p.kind === 'oidc') oidcCredential(next)
      store().replace(id, next, input.expectedRevision, actor, now); stmt(db, 'UPDATE sso_providers SET enabled = 0, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = ?').run(now, actor, id); return readCredential(id)
    })
  })

  for (const path of ['/admin/settings/sign-in', '/admin/settings/sign-in/:id', '/admin/settings/sign-in/:id/matches/:ruleId']) app.get(path, async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), providers = listProviders(), id = (req.params as { id?: string }).id, csrf = reply.generateCsrf(), query = parseBody(signInQuery, req.query), enabledCount = providers.filter(p => p.enabled).length
    if (!id) {
      const list = '/admin/settings/sign-in', designated = (stmt(db, "SELECT count(*) AS count FROM users WHERE source = 'local' AND administrator = 1 AND break_glass = 1 AND archived_at IS NULL").get() as { count: number }).count
      const usable = usableBreakGlass(), pending = (stmt(db, 'SELECT count(*) AS count FROM invitations WHERE claimed_at IS NULL AND revoked_at IS NULL AND expires_at > ?').get(Date.now()) as { count: number }).count, addHref = `${list}?add=choose`
      const summaries = [
        { label: 'Current mode', value: enabledCount ? 'SSO, passwords for break-glass admins only' : 'Passwords for everyone', detail: enabledCount ? `${enabledCount} provider${enabledCount === 1 ? ' is' : 's are'} enabled. Disabling every provider restores passwords for everyone.` : 'No provider is enabled. Enabling one limits passwords to designated break-glass administrators.', warning: false, action: null },
        usable ? { label: 'Break-glass admins', value: `${usable} ready`, detail: 'A local administrator with a permanent password can still sign in if SSO fails. Every use is flagged in the audit log.', warning: false, action: null } : { label: 'Break-glass admins', value: designated ? 'None ready' : 'None designated', detail: designated ? 'A designated administrator must be enabled, unlocked and have a permanent password before SSO can be enabled.' : 'Choose a local administrator with a permanent password before enabling SSO.', warning: true, action: { href: '/admin/users?source=local', label: 'Choose admin' } },
        { label: 'Invitations', value: `${pending} pending`, detail: enabledCount ? 'Waiting to be claimed with an enabled provider.' : 'Claimable once a provider is enabled.', warning: false, action: { href: '/admin/invitations', label: 'Open invitations' } },
      ]
      return renderPage(reply, 'Sign-in & SSO', 'signIn', { roleMappingDeferred: accessModel(db) !== 'shadow', summaries, addHref, add: { open: query.add ?? null, fromEmptyState: query.addFrom === 'empty' && !providers.length, closeHref: list, csrf }, providers: providers.map(p => ({ href: `${list}/${encodeURIComponent(p.id)}`, name: p.name, initials: initials(p.name), kind: kindLabel(p.kind), issuer: p.issuer, configured: Boolean(credentials?.read(p.id)), enabled: p.enabled })) }, current, 'How people sign in to Artium and the CLI.', [{ id: addProviderOpenerId, label: 'Add provider', href: addHref, variant: 'primary', icon: 'plus' }])
    }
    const provider = providers.find(p => p.id === id); if (!provider) throw new ArtiumError('NOT_FOUND')
    const loadIdentities = () => (stmt(db, 'SELECT users.id, users.username, identities.claim_values, identities.claims_at FROM identities JOIN users ON users.id = identities.user_id WHERE identities.provider_id = ? AND identities.issuer = ? AND identities.claims_at IS NOT NULL AND users.disabled = 0 AND users.archived_at IS NULL ORDER BY users.username, users.id').all(id, provider.issuer) as { id: string, username: string, claim_values: string, claims_at: number }[]).map(i => ({ ...i, claims: JSON.parse(i.claim_values) }))
    const rules = getAdminReaders(app).listRoleRules(id), ruleId = (req.params as { ruleId?: string }).ruleId
    if (ruleId) {
      const rule = rules.find(r => r.id === ruleId); if (!rule) throw new ArtiumError('NOT_FOUND')
      return renderPage(reply, 'Sign-in & SSO', 'signInMatches', { roleMappingDeferred: accessModel(db) !== 'shadow', people: loadIdentities().filter(i => matchesClaim(i.claims, rule)).map(u => ({ href: `/admin/users/${encodeURIComponent(u.id)}`, name: u.username, initials: initials(u.username), claimsAt: new Date(u.claims_at).toISOString() })), note: 'Matches come from the last successful sign-in of enabled, unarchived people. People who have never signed in with this provider can’t be counted yet. Grants synchronize on their next sign-in.' }, current, 'From each enabled person’s last successful sign-in. Not a live directory lookup.', undefined, `Who matches “${rule.claim} contains ${rule.value}”`, { href: `/admin/settings/sign-in/${encodeURIComponent(id)}?tab=rules`, label: provider.name })
    }
    const api = adminProviderRoutes.list.path + '/' + id, page = `/admin/settings/sign-in/${encodeURIComponent(id)}`, tab = query.tab ?? 'setup', credential = readCredential(id), roles = stmt(db, 'SELECT id, name FROM legacy_roles ORDER BY name, id').all() as { id: string, name: string }[], problems: string[] = []
    try { checkCredential(id) } catch (e) { problems.push(!credential.configured ? 'No credential saved.' : e instanceof ArtiumError ? e.message : 'Configuration is unavailable.') }
    const breakGlass = usableBreakGlass() > 0; if (!breakGlass) problems.push(breakGlassMissing().message)
    const sections = [{ id: 'setup', label: 'Setup' }, { id: 'credential', label: 'Credential', note: credential.configured ? undefined : 'Missing' }, { id: 'rules', label: 'Role rules', note: String(rules.length) }, { id: 'settings', label: 'Settings' }], origin = `${req.protocol}://${req.host}`
    let ruleProps: RoleRulesProps | null = null
    if (tab === 'rules') {
      const editing = query.rule, edited = editing && editing !== 'new' ? rules.find(r => r.id === editing) : undefined
      if (editing && editing !== 'new' && !edited && roles.length) throw new ArtiumError('NOT_FOUND')
      const roleNames = new Map(roles.map(r => [r.id, r.name])), toolsByRole = groupBy(stmt(db, 'SELECT role_id AS roleId, tool FROM role_tools ORDER BY tool').all() as { roleId: string, tool: keyof typeof toolProducts }[], r => r.roleId), identities = rules.length ? loadIdentities() : []
      ruleProps = { providerId: id, kind: provider.kind, roles, addOpen: editing === 'new' && roles.length > 0, edit: edited && roles.length ? { id: edited.id, claim: edited.claim, value: edited.value, roleId: edited.roleId, revision: edited.revision, changed: lastChange(db, edited) } : null, rules: rules.map(r => ({ id: r.id, claim: r.claim, value: r.value, roleId: r.roleId, roleName: roleNames.get(r.roleId)!, revision: r.revision, tools: (toolsByRole.get(r.roleId) ?? []).map(t => toolProducts[t.tool].name), matches: identities.filter(i => matchesClaim(i.claims, r)).length })) }
    }
    const credentialProps = tab === 'credential' ? { configured: credential.configured, revision: credential.revision, changed: credential.configured ? lastChange(db, credential) : null, editor: credentialEditor(undefined, profile(provider.kind), credential.metadata, credential.configured) } : null
    return renderPage(reply, 'Sign-in & SSO', 'provider', { roleMappingDeferred: accessModel(db) !== 'shadow', csrf, page, api, tab, rules: ruleProps, credential: credentialProps, initials: initials(provider.name), kind: provider.kind, kindLabel: kindLabel(provider.kind), tabs: sections.map(s => ({ label: s.label, href: `${page}?tab=${s.id}`, note: s.note ?? null, current: s.id === tab })), name: provider.name, issuer: provider.issuer, tenantId: provider.kind === 'entra' ? provider.tenantId : null, enabled: provider.enabled, revision: provider.revision, changed: lastChange(db, provider), credentialConfigured: credential.configured, breakGlass, problems, activationConsequence: provider.enabled ? 'Disable this provider? Sign-in and confirmation for it stop. Existing Artium sessions remain active. Local passwords become available to ordinary local accounts only if every provider is disabled.' : 'Enable SSO sign-in and restrict all local password use to designated break-glass administrators? Test the invitation claim and sign-in using a separate browser, keeping break-glass access available.', redirectUri: origin + '/auth/sso/' + encodeURIComponent(id) + '/callback', logoutUri: origin + '/login' }, current, undefined, undefined, provider.name)
  })
}
