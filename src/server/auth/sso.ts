import { createPrivateKey, randomBytes, randomUUID, webcrypto } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import * as oidc from 'openid-client'
import { z } from 'zod'
import { deviceUserCodeSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { intakeReturnSchema } from '../../shared/secret-intake.js'
import { renderAuthPage } from '../admin/render-page.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { ssoDefaults } from '../config.js'
import { parseInput, stmt, type BrowserSessionProof, type BrowserShell } from '../shell.js'
import type { ProviderCredentials } from '../store/provider-credentials.js'
import { accessModel } from '../store/role-access.js'
import { heldStep } from '../access-migration/hold.js'
import { browserCookie, cookieOptions, type registerDevice } from './browser.js'
import { AuthRateLimits, browserIdentity, createBrowserSession, hashToken, revokeUserSessions, type BrowserSession } from './tokens.js'

export type SsoFetch = NonNullable<oidc.DiscoveryRequestOptions[typeof oidc.customFetch]>
export type RoleClaims = Record<string, string[]>
export const roleClaims = (claims: Record<string, unknown>): RoleClaims => Object.fromEntries(Object.entries(claims).flatMap(([k, v]) => { const vals = typeof v === 'string' ? [v] : Array.isArray(v) ? v.filter((i): i is string => typeof i === 'string') : []; return vals.length ? [[k, vals]] : [] }))
export const matchesClaim = (claims: RoleClaims, rule: { claim: string; value: string }): boolean => Object.hasOwn(claims, rule.claim) && claims[rule.claim].includes(rule.value)

const entraSchema = z.discriminatedUnion('auth', [z.object({ auth: z.literal('secret'), tenantId: z.uuid(), clientId: z.uuid(), clientSecret: z.string().refine(v => v.trim().length > 0) }), z.object({ auth: z.literal('certificate'), tenantId: z.uuid(), clientId: z.uuid(), privateKey: z.string().min(1), thumbprintSha256: z.string().regex(/^[a-fA-F0-9]{64}$/) })])
export function entraCredential(issuer: string, input: unknown) {
  try { const v = entraSchema.parse(input); if (issuer !== `https://login.microsoftonline.com/${v.tenantId}/v2.0` || (v.auth === 'certificate' && createPrivateKey(v.privateKey).asymmetricKeyType !== 'rsa')) throw new Error(); return v }
  catch { throw new ArtiumError('INVALID_INPUT', 'The provider requires a valid matching Entra credential.', 'Save the application client ID and a client secret or RSA certificate credential for this tenant, then try again.') }
}
const oidcClientId = z.string().trim().min(1).max(256)
const oidcSchema = z.discriminatedUnion('auth', [z.strictObject({ auth: z.literal('secret'), clientId: oidcClientId, clientSecret: z.string().refine(v => v.trim().length > 0) }), z.strictObject({ auth: z.literal('certificate'), clientId: oidcClientId, privateKey: z.string().min(1), thumbprintSha256: z.string().regex(/^[a-fA-F0-9]{64}$/) })])
export function oidcCredential(input: unknown) {
  try { const v = oidcSchema.parse(input); if (v.auth === 'certificate' && createPrivateKey(v.privateKey).asymmetricKeyType !== 'rsa') throw new Error(); return v }
  catch { throw new ArtiumError('INVALID_INPUT', 'The provider requires a valid OIDC credential.', 'Save the application client ID and a client secret or RSA certificate credential, then try again.') }
}

const preauthCookie = 'artium-sso', preauthOptions = { ...cookieOptions, path: '/auth/sso/', sameSite: 'lax' } as const
type Provider = { id: string; kind: 'entra' | 'oidc'; issuer: string; revision: number }
type Pending = { provider: Provider; credentialRevision: number; config: oidc.Configuration; state: string; nonce: string; verifier: string; redirectUri: string; expiresAt: number; invitationHash?: string; returnTo?: string; device?: { code: string; startedAt: number }; reauth?: { session: BrowserSessionProof; userId: string; identityId: string; subject: string; startedAt: number } }
type Invitation = { id: string; expected_username: string; display_name: string; user_id: string | null }
const startQuery = z.strictObject({ invitation: z.string().regex(/^[A-Za-z0-9_-]{43}$/).optional(), reauth: z.literal('1').optional(), device: deviceUserCodeSchema.optional(), returnTo: intakeReturnSchema.optional() })
const idClaimsSchema = z.object({ sub: z.string().min(1), iat: z.number().finite(), preferred_username: z.string().min(1).max(256).optional() }), entraClaimsSchema = z.object({ tid: z.uuid(), oid: z.uuid(), roles: z.array(z.string()).optional() })

export function registerSso(shell: BrowserShell, db: Database.Database, audit: Audit, credentials?: ProviderCredentials, transport?: SsoFetch, devices?: ReturnType<typeof registerDevice>) {
  const { app, services: { captureBrowserSession } } = shell, pending = new Map<string, Pending>(), limits = new AuthRateLimits()
  const ctx = (req: FastifyRequest, providerId: string) => ({ event: 'sign-in' as 'sign-in' | 'reauth', authenticationMethod: 'sso' as const, providerId, userId: null as string | null, tool: null, requestId: req.id, clientAddress: req.ip })
  const provider = (id: string): Provider => { const r = stmt(db, 'SELECT id, kind, issuer, revision FROM sso_providers WHERE id = ? AND enabled = 1').get(id) as Provider | undefined; if (!r) throw new ArtiumError('SSO_PROVIDER_ERROR'); return r }
  const unchanged = (tx: Pending) => { const cur = provider(tx.provider.id); if (cur.revision !== tx.provider.revision || cur.issuer !== tx.provider.issuer || credentials?.read(cur.id)?.revision !== tx.credentialRevision) throw new ArtiumError('SSO_PROVIDER_ERROR') }
  const invitation = (hash: string, providerId: string): Invitation => { const r = stmt(db, 'SELECT id, expected_username, display_name, user_id FROM invitations WHERE token_hash=? AND provider_id=? AND claimed_at IS NULL AND revoked_at IS NULL AND expires_at>?').get(hash, providerId, Date.now()) as Invitation | undefined; if (!r) throw new ArtiumError('SSO_INVITE_INVALID'); return r }

  async function configuration(cur: Provider) {
    const stored = credentials?.read(cur.id); if (!stored) throw new ArtiumError('SSO_PROVIDER_ERROR')
    let value: ReturnType<typeof entraCredential> | ReturnType<typeof oidcCredential>
    try { value = cur.kind === 'entra' ? entraCredential(cur.issuer, stored.value) : oidcCredential(stored.value) } catch { throw new ArtiumError('SSO_PROVIDER_ERROR') }
    let auth: oidc.ClientAuth, config: oidc.Configuration
    if (value.auth === 'secret') {
      const post = oidc.ClientSecretPost(value.clientSecret), basic = oidc.ClientSecretBasic(value.clientSecret)
      auth = cur.kind === 'entra' ? post : (meta, client, body, headers) => { const m = meta.token_endpoint_auth_methods_supported ?? ['client_secret_basic']; if (m.includes('client_secret_post')) return post(meta, client, body, headers); if (m.includes('client_secret_basic')) return basic(meta, client, body, headers); throw new ArtiumError('SSO_PROVIDER_ERROR') }
    } else {
      const key = await webcrypto.subtle.importKey('pkcs8', createPrivateKey(value.privateKey).export({ type: 'pkcs8', format: 'der' }), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'])
      auth = oidc.PrivateKeyJwt(key, { [oidc.modifyAssertion]: (h, p) => { h['x5t#S256'] = Buffer.from(value.thumbprintSha256, 'hex').toString('base64url'); p.aud = config.serverMetadata().token_endpoint! } })
    }
    const fetchProvider: SsoFetch = async (url, opts) => { const req = { ...opts, redirect: 'manual' as const }, res = await (transport ? transport(url, req) : fetch(url, req as RequestInit)); if (res.status >= 300 && res.status < 400) throw new ArtiumError('SSO_PROVIDER_ERROR'); return res }
    config = await oidc.discovery(new URL(cur.issuer), value.clientId, { id_token_signed_response_alg: 'RS256' }, auth, { [oidc.customFetch]: fetchProvider, execute: [oidc.enableNonRepudiationChecks], timeout: 10 })
    if (config.serverMetadata().issuer !== cur.issuer) throw new ArtiumError('SSO_PROVIDER_ERROR')
    return { config, credentialRevision: stored.revision }
  }

  app.get<{ Params: { provider: string } }>('/auth/sso/:provider/start', async (req, reply) => {
    const ev = ctx(req, req.params.provider)
    try {
      limits.admitAddress(req.ip); for (const [k, tx] of pending) if (tx.expiresAt <= Date.now()) pending.delete(k)
      if (pending.size >= ssoDefaults.pendingLimit) throw new ArtiumError('AUTH_RATE_LIMITED')
      const q = parseInput(startQuery, req.query)
      if ((q.reauth && q.invitation) || (q.device && (q.reauth || q.invitation || !devices))) throw new ArtiumError('INVALID_INPUT')
      if (q.device) devices!.validate(q.device)
      const cur = provider(req.params.provider); let reauth: Pending['reauth']
      if (q.reauth) {
        ev.event = 'reauth'; const proof = captureBrowserSession(req), s = proof.read(), id = browserIdentity(db, s)
        if (id.provider_id !== cur.id || id.issuer !== cur.issuer) throw new ArtiumError('SSO_STATE_INVALID')
        ev.userId = s.user_id; reauth = { session: proof, userId: s.user_id, identityId: id.id, subject: id.subject, startedAt: Math.floor(Date.now() / 1000) }
      }
      const invitationHash = q.invitation ? hashToken(q.invitation) : undefined; if (invitationHash) invitation(invitationHash, cur.id)
      if (req.protocol !== 'https') throw new ArtiumError('SSO_PROVIDER_ERROR')
      const { config, credentialRevision } = await configuration(cur), verifier = oidc.randomPKCECodeVerifier()
      const tx: Pending = { provider: cur, credentialRevision, config, state: oidc.randomState(), nonce: oidc.randomNonce(), verifier, redirectUri: `https://${req.host}/auth/sso/${encodeURIComponent(cur.id)}/callback`, expiresAt: Date.now() + ssoDefaults.transactionMs, invitationHash, reauth, returnTo: q.returnTo, ...(q.device ? { device: { code: q.device, startedAt: Math.floor(Date.now() / 1000) } } : {}) }
      unchanged(tx)
      const url = oidc.buildAuthorizationUrl(config, { response_type: 'code', response_mode: 'query', scope: 'openid profile', redirect_uri: tx.redirectUri, state: tx.state, nonce: tx.nonce, code_challenge_method: 'S256', code_challenge: await oidc.calculatePKCECodeChallenge(verifier), ...(reauth || tx.device ? { prompt: 'login', ...(cur.kind === 'oidc' ? { max_age: '0' } : {}) } : {}) })
      const handle = randomBytes(32).toString('base64url')
      if (pending.size >= ssoDefaults.pendingLimit) throw new ArtiumError('AUTH_RATE_LIMITED')
      if (req.cookies[preauthCookie]) pending.delete(hashToken(req.cookies[preauthCookie]!))
      pending.set(hashToken(handle), tx)
      return reply.setCookie(preauthCookie, handle, { ...preauthOptions, maxAge: ssoDefaults.transactionMs / 1000 }).redirect(url.href)
    } catch (e) { const f = e instanceof ArtiumError ? e : new ArtiumError('SSO_PROVIDER_ERROR'); audit.record({ ...ev, outcome: f.code }); throw f }
  })

  app.get<{ Params: { provider: string } }>('/auth/sso/:provider/callback', async (req, reply) => {
    const ev = ctx(req, req.params.provider); let userId: string | null = null, subject: string | undefined
    reply.clearCookie(preauthCookie, preauthOptions)
    const key = hashToken(req.cookies[preauthCookie] ?? ''), tx = pending.get(key); pending.delete(key)
    if (tx?.reauth) { ev.event = 'reauth'; userId = tx.reauth.userId }
    try {
      limits.admitAddress(req.ip); const url = new URL(req.url, `https://${req.host}`)
      if (!tx || tx.expiresAt <= Date.now() || tx.provider.id !== req.params.provider || url.origin + url.pathname !== tx.redirectUri || url.searchParams.getAll('state').length !== 1 || url.searchParams.get('state') !== tx.state) throw new ArtiumError('SSO_STATE_INVALID')
      unchanged(tx)
      let claims; try { claims = (await oidc.authorizationCodeGrant(tx.config, url, { pkceCodeVerifier: tx.verifier, expectedState: tx.state, expectedNonce: tx.nonce, idTokenExpected: true })).claims() }
      catch (e) { throw new ArtiumError(e instanceof oidc.AuthorizationResponseError || e instanceof oidc.ResponseBodyError ? 'SSO_PROVIDER_ERROR' : 'SSO_TOKEN_INVALID') }
      const identity = idClaimsSchema.safeParse(claims)
      if (!identity.success || identity.data.iat > Date.now() / 1000 + 30 || claims?.iss !== tx.provider.issuer || (claims?.azp !== undefined && claims.azp !== tx.config.clientMetadata().client_id)) throw new ArtiumError('SSO_TOKEN_INVALID')
      subject = identity.data.sub; let savedClaims = roleClaims(claims!)
      if (tx.provider.kind === 'entra') {
        const entra = entraClaimsSchema.safeParse(claims); if (!entra.success || tx.provider.issuer !== `https://login.microsoftonline.com/${entra.data.tid}/v2.0`) throw new ArtiumError('SSO_TOKEN_INVALID')
        subject = `${entra.data.tid}:${entra.data.oid}`; savedClaims = { roles: entra.data.roles ?? [] }
      }
      const checkAuthTime = (startedAt: number) => z.number().int().min(startedAt).max(Math.floor(Date.now() / 1000) + 30).safeParse(claims?.auth_time)
      if (tx.device) { if (!checkAuthTime(tx.device.startedAt).success) throw new ArtiumError('SSO_TOKEN_INVALID'); devices!.validate(tx.device.code) }
      if (tx.reauth) {
        const proof = tx.reauth, authTime = checkAuthTime(proof.startedAt); if (!authTime.success || subject !== proof.subject) throw new ArtiumError('SSO_TOKEN_INVALID')
        audit.change({ ...ev, event: 'reauth', userId, subject, outcome: 'success' }, () => {
          unchanged(tx); const s = proof.session.read(), bound = browserIdentity(db, s)
          if (bound.id !== proof.identityId || bound.subject !== subject || bound.issuer !== tx.provider.issuer || bound.provider_id !== tx.provider.id) throw new ArtiumError('SSO_STATE_INVALID')
          stmt(db, 'UPDATE sessions SET reauthenticated_at = ? WHERE id = ?').run(authTime.data * 1000, s.id)
          stmt(db, 'UPDATE users SET last_sso_sign_in_at = ? WHERE id = ?').run(Date.now(), s.user_id)
        })
        return renderAuthPage(reply, { title: 'Identity confirmed', description: 'You can close this window and return to your pending action.', mark: { icon: 'check', tone: 'ok' }, notifiesOpener: true, blocks: [{ kind: 'buttons', buttons: [{ label: 'Continue to Artium', tone: 'primary', href: tx.returnTo ?? '/reauth?complete=1' }] }] })
      }
      const csrfSecret = randomBytes(32).toString('base64url'), events: AuditEvent[] = []
      const session = audit.change(events, () => {
        unchanged(tx); const oldModel = accessModel(db) === 'shadow'
        const linked = stmt(db, 'SELECT users.id, users.disabled FROM identities JOIN users ON users.id = identities.user_id WHERE provider_id=? AND issuer=? AND subject=?').get(tx.provider.id, tx.provider.issuer, subject) as { id: string; disabled: number } | undefined
        if (tx.invitationHash) {
          if (oldModel && heldStep(db)) throw new ArtiumError('ACCESS_CHANGE_HELD')
          const invite = invitation(tx.invitationHash, tx.provider.id); if (linked || identity.data.preferred_username !== invite.expected_username) throw new ArtiumError('SSO_INVITE_INVALID')
          const now = Date.now()
          if (invite.user_id) {
            if (!stmt(db, "SELECT id FROM users WHERE id=? AND source='local' AND disabled=0 AND archived_at IS NULL").get(invite.user_id) || stmt(db, 'SELECT 1 FROM identities WHERE user_id=?').get(invite.user_id)) throw new ArtiumError('SSO_INVITE_INVALID')
            userId = invite.user_id
            stmt(db, "UPDATE users SET source='sso', password_hash=NULL, break_glass=0, must_change=0, failed_attempts=0, locked_until=NULL, revision=revision+1, updated_at=?, updated_by=NULL WHERE id=?").run(now, userId)
            revokeUserSessions(db, userId, now); events.push({ ...ev, event: 'identity-link', userId, subject: subject!, targetId: userId, outcome: 'success' })
          } else {
            if (stmt(db, 'SELECT 1 FROM users WHERE username = ?').get(invite.expected_username)) throw new ArtiumError('SSO_INVITE_INVALID')
            userId = randomUUID(); stmt(db, "INSERT INTO users (id, username, display_name, source, must_change) VALUES (?, ?, ?, 'sso', 0)").run(userId, invite.expected_username, invite.display_name)
          }
          stmt(db, 'INSERT INTO identities (id, user_id, provider_id, issuer, subject, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(randomUUID(), userId, tx.provider.id, tx.provider.issuer, subject, now)
          if (oldModel) stmt(db, 'INSERT OR IGNORE INTO user_roles (user_id, role_id) SELECT ?, role_id FROM invitation_roles WHERE invitation_id = ?').run(userId, invite.id)
          stmt(db, 'UPDATE invitations SET user_id = ?, claimed_at = ?, revision = revision + 1 WHERE id = ?').run(userId, now, invite.id)
          events.push({ ...ev, event: 'invite-claim', userId, subject: subject!, targetId: invite.id, outcome: 'success' })
        } else { if (!linked) throw new ArtiumError('SSO_NOT_INVITED'); userId = linked.id; if (linked.disabled) throw new ArtiumError('USER_DISABLED') }
        // After shadow a role is set only through the access contract, so sign-in and claim keep the role the person already has.
        if (oldModel) {
          const rules = stmt(db, 'SELECT id, role_id, claim, value FROM role_rules WHERE provider_id = ? ORDER BY id').all(tx.provider.id) as { id: string; role_id: string; claim: string; value: string }[]
          const prev = stmt(db, 'SELECT origin FROM user_roles JOIN role_rules ON role_rules.id = user_roles.origin WHERE user_id = ? AND provider_id = ?').all(userId, tx.provider.id) as { origin: string }[]
          // While a step of proposal section 7.3 holds changes, a sign-in removes roles but gives none. The role is applied at the next sign-in.
          const held = heldStep(db) !== undefined, matching = rules.filter(r => (tx.provider.kind !== 'entra' || r.claim === 'roles') && matchesClaim(savedClaims, r) && (!held || prev.some(p => p.origin === r.id)))
          const removed = prev.filter(r => !matching.some(m => m.id === r.origin)).map(r => r.origin), added = matching.filter(m => !prev.some(r => r.origin === m.id)).map(m => m.id)
          for (const o of removed) stmt(db, 'DELETE FROM user_roles WHERE user_id = ? AND origin = ?').run(userId, o)
          for (const r of matching) stmt(db, 'INSERT OR IGNORE INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)').run(userId, r.role_id, r.id)
          if (added.length || removed.length) events.push({ ...ev, event: 'role-sync', userId, subject: subject!, outcome: 'success', added, removed })
        }
        stmt(db, 'UPDATE users SET last_sso_sign_in_at = ? WHERE id = ?').run(Date.now(), userId)
        events.push({ ...ev, userId, subject, outcome: 'success' })
        const created = createBrowserSession(db, userId!, csrfSecret), bound = stmt(db, 'SELECT id FROM identities WHERE user_id=? AND provider_id=? AND issuer=? AND subject=?').get(userId, tx.provider.id, tx.provider.issuer, subject) as { id: string }
        stmt(db, 'UPDATE identities SET claim_values = ?, claims_at = ? WHERE id = ?').run(JSON.stringify(savedClaims), Date.now(), bound.id)
        stmt(db, 'UPDATE sessions SET reauthenticated_at = NULL, identity_id = ? WHERE id = ?').run(bound.id, hashToken(created.id))
        if (req.cookies[browserCookie]) stmt(db, 'UPDATE sessions SET revoked_at = ? WHERE id = ?').run(Date.now(), hashToken(req.cookies[browserCookie]!))
        return created
      }).value
      reply.setCookie(browserCookie, session.id, cookieOptions).setCookie('_csrf', csrfSecret, cookieOptions)
      if (tx.device) devices!.signedIn(tx.device.code, userId!, tx.provider.id, session.id)
      return renderAuthPage(reply, { title: 'Sign-in complete', description: 'Your identity has been verified.', mark: { icon: 'check', tone: 'ok' }, blocks: [{ kind: 'buttons', buttons: [{ label: 'Continue to Artium', tone: 'primary', href: tx.device ? '/device?code=' + encodeURIComponent(tx.device.code) : tx.returnTo ?? (session.administrator ? '/admin' : '/account') }] }] })
    } catch (e) { const f = e instanceof ArtiumError ? e : new ArtiumError('SSO_PROVIDER_ERROR'); audit.record({ ...ev, userId, subject, outcome: f.code }); throw f }
  })
  app.addHook('onClose', async () => { pending.clear() })
  return {
    async endSession(session: BrowserSession, origin: string): Promise<string | undefined> {
      const id = browserIdentity(db, session), cur = provider(id.provider_id); if (id.issuer !== cur.issuer) throw new ArtiumError('SSO_PROVIDER_ERROR')
      const { config } = await configuration(cur); if (!config.serverMetadata().end_session_endpoint) return undefined
      const url = oidc.buildEndSessionUrl(config, { client_id: config.clientMetadata().client_id, post_logout_redirect_uri: origin + '/login' })
      if (url.protocol !== 'https:') throw new ArtiumError('SSO_PROVIDER_ERROR')
      return url.href
    },
  }
}
