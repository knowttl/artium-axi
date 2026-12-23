import { randomBytes, randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { z } from 'zod'
import { adminInvitationRoutes, adminInvitationSchema, adminUserParamsSchema, type toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { hashToken } from '../auth/tokens.js'
import { groupBy, parseBody, plural, requireExpectedRevision, stmt } from './forms.js'
import { accessModel } from '../store/role-access.js'
import { accessRouteContext, onAccessChange, type AccessSave } from './access-changes.js'
import { describe } from './design/status.js'
import { initials } from './chrome.js'
import { renderPage } from './render-page.js'
import { roleTools } from './users.js'

const INV_COLS = 'id, provider_id AS providerId, expected_username AS expectedUsername, display_name AS displayName, user_id AS userId, created_at AS createdAt, created_by AS createdBy, expires_at AS expiresAt, claimed_at AS claimedAt, revoked_at AS revokedAt, revision, role_id AS roleId'
type RawInvitation = Omit<z.infer<typeof adminInvitationSchema>, 'status' | 'roleIds'> & { roleId: string | null }

export function registerInvitationAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  const localUser = (id: string) => { const u = stmt(db, "SELECT username, display_name AS displayName FROM users WHERE id = ? AND source = 'local' AND disabled = 0 AND archived_at IS NULL").get(id) as { username: string, displayName: string } | undefined; if (!u) throw new ArtiumError('INVALID_INPUT', 'Choose an enabled local account to link.', 'Open an enabled local user and choose Link to SSO.'); return u }
  function hydrate(rows: RawInvitation[], now = Date.now()) {
    if (!rows.length) return []
    const byInv = groupBy(stmt(db, 'SELECT invitation_id AS invId, role_id AS roleId FROM invitation_roles WHERE invitation_id IN (SELECT value FROM json_each(?)) ORDER BY role_id').all(JSON.stringify(rows.map(r => r.id))) as { invId: string, roleId: string }[], r => r.invId)
    return rows.map(({ roleId, ...r }) => adminInvitationSchema.parse({ ...r, roleIds: [...new Set([...(byInv.get(r.id) ?? []).map(x => x.roleId), ...(roleId ? [roleId] : [])])], status: r.claimedAt !== null ? 'claimed' : r.revokedAt !== null ? 'revoked' : r.expiresAt <= now ? 'expired' : 'pending' }))
  }
  const read = (id: string, now = Date.now()) => { const r = stmt(db, `SELECT ${INV_COLS} FROM invitations WHERE id = ?`).get(id) as RawInvitation | undefined; if (!r) throw new ArtiumError('NOT_FOUND'); return hydrate([r], now)[0]! }
  const listInvitations = ({ cursor, limit }: z.infer<typeof adminInvitationRoutes.list.input>) => { const rows = stmt(db, `SELECT ${INV_COLS} FROM invitations WHERE id > ? ORDER BY id LIMIT ?`).all(cursor ?? '', limit + 1) as RawInvitation[], page = rows.slice(0, limit); return adminInvitationRoutes.list.response.parse({ invitations: hydrate(page), nextCursor: rows.length > limit ? page.at(-1)!.id : null }) }

  app.get(adminInvitationRoutes.list.path, async (req, reply) => { authorize(req); reply.header('Cache-Control', 'no-store'); return listInvitations(parseBody(adminInvitationRoutes.list.input, req.query)) })
  const access = accessRouteContext(shell, db, audit, authorize)
  // An invitation gives nothing until it is claimed, so its effect names nobody. It is in the contract because a claim can give its role.
  onAccessChange(access, adminInvitationRoutes.create, 'invitation-create', async (req, reply, save) => {
    const actor = authorize(req), input = parseBody(adminInvitationRoutes.create.input, req.body), id = randomUUID(), token = randomBytes(32).toString('base64url')
    const invitation = save.change({ people: 'nobody' }, { event: 'invite-create', targetId: id, userId: actor, tool: null, outcome: 'success', requestId: req.id, clientAddress: req.ip }, () => {
      authorize(req); if (!stmt(db, 'SELECT 1 FROM sso_providers WHERE id = ?').get(input.providerId)) throw new ArtiumError('NOT_FOUND')
      if (input.userId) localUser(input.userId); for (const rid of input.roleIds) if (!stmt(db, 'SELECT 1 FROM legacy_roles WHERE id = ?').get(rid)) throw new ArtiumError('NOT_FOUND')
      const now = Date.now(); stmt(db, 'INSERT INTO invitations (id, token_hash, provider_id, expected_username, display_name, user_id, created_at, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(id, hashToken(token), input.providerId, input.expectedUsername, input.displayName, input.userId ?? null, now, actor, now + input.expiresInDays * 86_400_000)
      if (accessModel(db) === 'shadow') { const assign = stmt(db, 'INSERT INTO invitation_roles (invitation_id, role_id) VALUES (?, ?)'); for (const rid of input.roleIds) assign.run(id, rid) }
      else if (input.roleIds.length > 1) throw new ArtiumError('INVALID_INPUT', 'An invitation gives one role.', 'Choose one role for this invitation.')
      else stmt(db, 'UPDATE invitations SET role_id = ? WHERE id = ?').run(input.roleIds[0] ?? null, id)
      return read(id, now)
    })
    return reply.header('Cache-Control', 'no-store').code(201).send({ invitation, claimPath: `/auth/sso/${encodeURIComponent(input.providerId)}/start?invitation=${token}` })
  })
  const sendOrRevoke = (route: typeof adminInvitationRoutes.resend | typeof adminInvitationRoutes.revoke) => async (req: FastifyRequest, reply: FastifyReply, save?: AccessSave) => {
    const actor = authorize(req), input = parseBody<typeof adminInvitationRoutes.resend.input | typeof adminInvitationRoutes.revoke.input>(route.input, req.body), { id } = parseBody(adminUserParamsSchema, req.params), token = randomBytes(32).toString('base64url')
    const event: AuditEvent = { event: route.auditEvent, targetId: id, userId: actor, tool: null, outcome: 'success', requestId: req.id, clientAddress: req.ip }
    const invitation = (save ? <T>(write: () => T) => save.change({ people: 'nobody' }, event, write) : <T>(write: () => T) => audit.change(event, write).value)(() => {
      authorize(req); const now = Date.now(), cur = read(id, now); requireExpectedRevision(cur.revision, input.expectedRevision)
      if (cur.claimedAt !== null || cur.revokedAt !== null) throw new ArtiumError('INVALID_INPUT', 'This invitation is already claimed or revoked.', 'Create a new invitation if access is needed.')
      if ('expiresInDays' in input) { if (cur.userId) localUser(cur.userId); stmt(db, 'UPDATE invitations SET token_hash = ?, expires_at = ?, revision = revision + 1 WHERE id = ?').run(hashToken(token), now + input.expiresInDays * 86_400_000, id) }
      else stmt(db, 'UPDATE invitations SET revoked_at = ?, revision = revision + 1 WHERE id = ?').run(now, id)
      return read(id, now)
    })
    reply.header('Cache-Control', 'no-store'); return route === adminInvitationRoutes.resend ? { invitation, claimPath: `/auth/sso/${encodeURIComponent(invitation.providerId)}/start?invitation=${token}` } : invitation
  }
  onAccessChange(access, adminInvitationRoutes.resend, 'invitation-resend', sendOrRevoke(adminInvitationRoutes.resend))
  app.post(adminInvitationRoutes.revoke.path, sendOrRevoke(adminInvitationRoutes.revoke))

  app.get('/admin/invitations', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const current = readBrowserSession(req), { userId, sheet: open, ...query } = parseBody(adminInvitationRoutes.list.input.extend({ userId: z.string().min(1).optional(), sheet: z.string().regex(/^(new-invitation|resend-.+)$/).optional() }), req.query)
    const user = userId ? localUser(userId) : null, params = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])), { invitations, nextCursor } = listInvitations(query)
    const providers = stmt(db, 'SELECT id, name, kind, enabled FROM sso_providers ORDER BY name, id').all() as { id: string, name: string, kind: string, enabled: number }[], providerNames = new Map(providers.map(p => [p.id, p.name]))
    const rawRoles = stmt(db, 'SELECT id, name FROM legacy_roles ORDER BY name, id').all() as { id: string, name: string }[], toolsByRole = groupBy(stmt(db, 'SELECT role_id AS roleId, tool FROM role_tools ORDER BY tool').all() as { roleId: string, tool: z.infer<typeof toolSchema> }[], r => r.roleId)
    const roles = rawRoles.map(r => ({ ...r, tools: (toolsByRole.get(r.id) ?? []).map(t => t.tool) })), roleNames = new Map(roles.map(r => [r.id, r.name]))
    const page = '/admin/invitations' + (params.size ? '?' + params : ''), withSheet = (n: string) => '/admin/invitations?' + new URLSearchParams([...params, ...(userId ? [['userId', userId]] : []), ['sheet', n]])
    const enabled = providers.filter(p => p.enabled), only = providers.length === 1 ? providers[0]! : null
    const banner = !providers.length ? { status: 'info' as const, title: 'Add an SSO provider first', text: 'Invitations need an Entra ID or OpenID Connect provider. Add one in Sign-in & SSO, then come back to invite people.', link: { href: '/admin/settings/sign-in', label: 'Open Sign-in & SSO' } }
      : !enabled.length ? { status: 'warning' as const, title: 'Links can’t be claimed yet', text: only ? `${only.name} is not enabled. Finish its setup and enable it in Sign-in & SSO; invitation links work once it is enabled.` : 'No provider is enabled. Finish setting up a provider and enable it in Sign-in & SSO; invitation links work once their provider is enabled.', link: only ? { href: `/admin/settings/sign-in/${encodeURIComponent(only.id)}`, label: 'Open provider' } : { href: '/admin/settings/sign-in', label: 'Open Sign-in & SSO' } } : null
    return renderPage(reply, 'Invitations', 'invitations', {
      csrf: reply.generateCsrf(), path: adminInvitationRoutes.list.path, banner,
      invitations: invitations.map(inv => ({ id: inv.id, name: inv.displayName, initials: initials(inv.displayName), detail: inv.claimedAt !== null ? 'Account claimed' : inv.userId ? 'Links a local account' : 'New account', username: inv.expectedUsername, provider: providerNames.get(inv.providerId)!, roles: inv.roleIds.map(id => roleNames.get(id)!), status: describe('invitation', inv.status), expiresAt: new Date(inv.expiresAt).toISOString(), actions: inv.status === 'pending' || inv.status === 'expired' ? { resend: { open: open === 'resend-' + inv.id, closeHref: page, href: withSheet('resend-' + inv.id) }, revision: inv.revision } : null })),
      pager: { summary: `Showing ${plural(invitations.length, 'invitation')}`, first: query.cursor ? '/admin/invitations' : null, next: nextCursor ? `/admin/invitations?cursor=${encodeURIComponent(nextCursor)}` : null },
      create: providers.length ? { roleMappingDeferred: accessModel(db) !== 'shadow', open: open === 'new-invitation', closeHref: page, providers: providers.map(({ id, name, enabled: e }) => ({ id, name, enabled: Boolean(e) })), title: user ? 'Link a local user to SSO' : 'New invitation', description: user ? `Linking ${user.username} keeps their account and history. Nothing changes until they claim the link.` : 'No account or tool access exists until the link is claimed.', roles: roles.map(r => ({ id: r.id, name: r.name, detail: roleTools(r) })), userId: userId ?? null, displayName: user?.displayName ?? '' } : null,
    }, current, 'One-time links that let a person sign in with SSO (Entra ID or OpenID Connect) for the first time. Nothing is emailed; you send each link yourself.',
    [{ label: 'New invitation', icon: 'plus', variant: 'primary', ...(providers.length ? { href: withSheet('new-invitation'), sheet: 'sheet-new-invitation' } : { href: '/admin/settings/sign-in', disabled: true }) }])
  })
}
