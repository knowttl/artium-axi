import { createPrivateKey, randomBytes, randomUUID, webcrypto } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserSessionProof, BrowserShell } from '../shell.js'
import * as oidc from 'openid-client'
import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { ssoDefaults } from '../config.js'
import type { ProviderCredentials } from '../store/provider-credentials.js'
import { renderAuthPage } from '../admin/render-page.js'
import { AuthRateLimits } from './attempts.js'
import { entraCredential } from './entra-credential.js'
import { oidcCredential } from './oidc-credential.js'
import { browserCookie, cookieOptions } from './browser.js'
import { browserIdentity, createBrowserSession, type BrowserSession } from './sessions.js'
import { hashToken, revokeUserSessions } from './tokens.js'
import { deviceUserCodeSchema } from '../../shared/api.js'
import type { registerDevice } from './device.js'
import { matchesClaim, roleClaims } from './role-claims.js'

export type SsoFetch = NonNullable<oidc.DiscoveryRequestOptions[typeof oidc.customFetch]>
const preauthCookie = 'artium-sso'
const preauthOptions = { ...cookieOptions, path: '/auth/sso/', sameSite: 'lax' } as const
type Provider = { id: string, kind: 'entra' | 'oidc', issuer: string, revision: number }
type Pending = { provider: Provider, credentialRevision: number, config: oidc.Configuration, state: string,
  nonce: string, verifier: string, redirectUri: string, expiresAt: number, invitationHash?: string,
  device?: { code: string, startedAt: number },
  reauth?: { session: BrowserSessionProof, userId: string, identityId: string, subject: string, startedAt: number } }
type Invitation = { id: string, expected_username: string, display_name: string, user_id: string | null }

// Transactions are process-local, bounded and consumed before any asynchronous exchange.
// Restarting the server invalidates outstanding sign-ins; tokens never enter the store.
export function registerSso(shell: BrowserShell, db: Database.Database, audit: Audit,
  credentials?: ProviderCredentials, transport?: SsoFetch, devices?: ReturnType<typeof registerDevice>) {
  const { app, services: { captureBrowserSession } } = shell
  const pending = new Map<string, Pending>()
  const limits = new AuthRateLimits()
  const context = (request: FastifyRequest, providerId: string) => ({ event: 'sign-in' as 'sign-in' | 'reauth',
    authenticationMethod: 'sso' as const, providerId, userId: null as string | null, tool: null,
    requestId: request.id, clientAddress: request.ip })
  function provider(id: string): Provider {
    const row = db.prepare('SELECT id, kind, issuer, revision FROM sso_providers WHERE id = ? AND enabled = 1').get(id) as Provider | undefined
    if (!row) throw new ArtiumError('SSO_PROVIDER_ERROR')
    return row
  }
  function unchanged(transaction: Pending): void {
    const current = provider(transaction.provider.id)
    if (current.revision !== transaction.provider.revision || current.issuer !== transaction.provider.issuer ||
      credentials?.read(current.id)?.revision !== transaction.credentialRevision) throw new ArtiumError('SSO_PROVIDER_ERROR')
  }
  function invitation(hash: string, providerId: string): Invitation {
    const row = db.prepare(`SELECT id, expected_username, display_name, user_id FROM invitations
      WHERE token_hash = ? AND provider_id = ? AND claimed_at IS NULL AND revoked_at IS NULL AND expires_at > ?`)
      .get(hash, providerId, Date.now()) as Invitation | undefined
    if (!row) throw new ArtiumError('SSO_INVITE_INVALID')
    return row
  }
  async function configuration(current: Provider) {
    const stored = credentials?.read(current.id)
    if (!stored) throw new ArtiumError('SSO_PROVIDER_ERROR')
    let value: ReturnType<typeof entraCredential> | ReturnType<typeof oidcCredential>
    try { value = current.kind === 'entra' ? entraCredential(current.issuer, stored.value) : oidcCredential(stored.value) }
    catch { throw new ArtiumError('SSO_PROVIDER_ERROR') }
    let authentication: oidc.ClientAuth
    let config: oidc.Configuration
    if (value.auth === 'secret') {
      const post = oidc.ClientSecretPost(value.clientSecret)
      const basic = oidc.ClientSecretBasic(value.clientSecret)
      authentication = current.kind === 'entra' ? post : (metadata, client, body, headers) => {
        const methods = metadata.token_endpoint_auth_methods_supported ?? ['client_secret_basic']
        if (methods.includes('client_secret_post')) return post(metadata, client, body, headers)
        if (methods.includes('client_secret_basic')) return basic(metadata, client, body, headers)
        throw new ArtiumError('SSO_PROVIDER_ERROR')
      }
    }
    else {
      const key = await webcrypto.subtle.importKey('pkcs8', createPrivateKey(value.privateKey).export({ type: 'pkcs8', format: 'der' }),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'])
      authentication = oidc.PrivateKeyJwt(key, { [oidc.modifyAssertion]: (header, payload) => {
        header['x5t#S256'] = Buffer.from(value.thumbprintSha256, 'hex').toString('base64url')
        payload.aud = config.serverMetadata().token_endpoint!
      } })
    }
    // Discovery must not follow redirects away from the administrator's configured URL.
    // Native fetch retains certificate verification; only tests inject a fake transport.
    const fetchProvider: SsoFetch = async (url, options) => {
      const request = { ...options, redirect: 'manual' as const }
      const response = await (transport ? transport(url, request) : fetch(url, request as RequestInit))
      if (response.status >= 300 && response.status < 400) throw new ArtiumError('SSO_PROVIDER_ERROR')
      return response
    }
    config = await oidc.discovery(new URL(current.issuer), value.clientId,
      { id_token_signed_response_alg: 'RS256' }, authentication,
      { [oidc.customFetch]: fetchProvider, execute: [oidc.enableNonRepudiationChecks], timeout: 10 })
    if (config.serverMetadata().issuer !== current.issuer) throw new ArtiumError('SSO_PROVIDER_ERROR')
    return { config, credentialRevision: stored.revision }
  }
  app.get<{ Params: { provider: string } }>('/auth/sso/:provider/start', async (request, reply) => {
    const event = context(request, request.params.provider)
    try {
      limits.admitAddress(request.ip)
      for (const [key, transaction] of pending) if (transaction.expiresAt <= Date.now()) pending.delete(key)
      if (pending.size >= ssoDefaults.pendingLimit) throw new ArtiumError('AUTH_RATE_LIMITED')
      const query = z.object({ invitation: z.string().regex(/^[A-Za-z0-9_-]{43}$/).optional(), reauth: z.literal('1').optional(),
        device: deviceUserCodeSchema.optional() }).strict().safeParse(request.query)
      if (!query.success) throw new ArtiumError('INVALID_INPUT')
      if (query.data.reauth && query.data.invitation) throw new ArtiumError('INVALID_INPUT')
      if (query.data.device && (query.data.reauth || query.data.invitation || !devices)) throw new ArtiumError('INVALID_INPUT')
      if (query.data.device) devices!.validate(query.data.device)
      const current = provider(request.params.provider)
      let reauth: Pending['reauth']
      if (query.data.reauth) {
        event.event = 'reauth'
        const proof = captureBrowserSession(request)
        const session = proof.read()
        const identity = browserIdentity(db, session)
        if (identity.provider_id !== current.id || identity.issuer !== current.issuer) throw new ArtiumError('SSO_STATE_INVALID')
        event.userId = session.user_id
        reauth = { session: proof, userId: session.user_id, identityId: identity.id, subject: identity.subject, startedAt: Math.floor(Date.now() / 1000) }
      }
      const invitationHash = query.data.invitation ? hashToken(query.data.invitation) : undefined
      if (invitationHash) invitation(invitationHash, current.id)
      if (request.protocol !== 'https') throw new ArtiumError('SSO_PROVIDER_ERROR')
      const { config, credentialRevision } = await configuration(current)
      const verifier = oidc.randomPKCECodeVerifier()
      const transaction: Pending = { provider: current, credentialRevision, config,
        state: oidc.randomState(), nonce: oidc.randomNonce(), verifier,
        redirectUri: `https://${request.host}/auth/sso/${encodeURIComponent(current.id)}/callback`,
        expiresAt: Date.now() + ssoDefaults.transactionMs, invitationHash, reauth,
        ...(query.data.device ? { device: { code: query.data.device, startedAt: Math.floor(Date.now() / 1000) } } : {}) }
      unchanged(transaction)
      const url = oidc.buildAuthorizationUrl(config, { response_type: 'code', response_mode: 'query', scope: 'openid profile',
        redirect_uri: transaction.redirectUri, state: transaction.state, nonce: transaction.nonce,
        code_challenge_method: 'S256', code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        ...(reauth || transaction.device ? { prompt: 'login', ...(current.kind === 'oidc' ? { max_age: '0' } : {}) } : {}) })
      const handle = randomBytes(32).toString('base64url')
      if (pending.size >= ssoDefaults.pendingLimit) throw new ArtiumError('AUTH_RATE_LIMITED')
      if (request.cookies[preauthCookie]) pending.delete(hashToken(request.cookies[preauthCookie]!))
      pending.set(hashToken(handle), transaction)
      return reply.setCookie(preauthCookie, handle, { ...preauthOptions, maxAge: ssoDefaults.transactionMs / 1000 }).redirect(url.href)
    } catch (error) {
      const failure = error instanceof ArtiumError ? error : new ArtiumError('SSO_PROVIDER_ERROR')
      audit.record({ ...event, outcome: failure.code })
      throw failure
    }
  })
  app.get<{ Params: { provider: string } }>('/auth/sso/:provider/callback', async (request, reply) => {
    const event = context(request, request.params.provider)
    let userId: string | null = null
    let subject: string | undefined
    reply.clearCookie(preauthCookie, preauthOptions)
    const key = hashToken(request.cookies[preauthCookie] ?? '')
    const transaction = pending.get(key)
    pending.delete(key)
    if (transaction?.reauth) {
      event.event = 'reauth'
      userId = transaction.reauth.userId
    }
    try {
      limits.admitAddress(request.ip)
      const url = new URL(request.url, `https://${request.host}`)
      if (!transaction || transaction.expiresAt <= Date.now() || transaction.provider.id !== request.params.provider ||
        url.origin + url.pathname !== transaction.redirectUri || url.searchParams.getAll('state').length !== 1 ||
        url.searchParams.get('state') !== transaction.state) throw new ArtiumError('SSO_STATE_INVALID')
      unchanged(transaction)
      let claims
      try {
        const tokens = await oidc.authorizationCodeGrant(transaction.config, url, { pkceCodeVerifier: transaction.verifier,
          expectedState: transaction.state, expectedNonce: transaction.nonce, idTokenExpected: true })
        claims = tokens.claims()
      } catch (error) {
        throw new ArtiumError(error instanceof oidc.AuthorizationResponseError || error instanceof oidc.ResponseBodyError
          ? 'SSO_PROVIDER_ERROR' : 'SSO_TOKEN_INVALID')
      }
      const identity = z.object({ sub: z.string().min(1), iat: z.number().finite().max(Date.now() / 1000 + 30),
        preferred_username: z.string().min(1).max(256).optional() }).safeParse(claims)
      if (!identity.success || claims?.iss !== transaction.provider.issuer ||
        (claims?.azp !== undefined && claims.azp !== transaction.config.clientMetadata().client_id)) {
        throw new ArtiumError('SSO_TOKEN_INVALID')
      }
      subject = identity.data.sub
      let savedClaims = roleClaims(claims!)
      if (transaction.provider.kind === 'entra') {
        const entra = z.object({ tid: z.uuid(), oid: z.uuid(), roles: z.array(z.string()).optional() }).safeParse(claims)
        if (!entra.success || transaction.provider.issuer !== `https://login.microsoftonline.com/${entra.data.tid}/v2.0`) {
          throw new ArtiumError('SSO_TOKEN_INVALID')
        }
        subject = `${entra.data.tid}:${entra.data.oid}`
        savedClaims = { roles: entra.data.roles ?? [] }
      }
      if (transaction.device) {
        const authTime = z.number().int().min(transaction.device.startedAt).max(Math.floor(Date.now() / 1000) + 30).safeParse(claims?.auth_time)
        if (!authTime.success) throw new ArtiumError('SSO_TOKEN_INVALID')
        devices!.validate(transaction.device.code)
      }
      if (transaction.reauth) {
        const proof = transaction.reauth
        const authTime = z.number().int().min(proof.startedAt).max(Math.floor(Date.now() / 1000) + 30).safeParse(claims?.auth_time)
        if (!authTime.success || subject !== proof.subject) throw new ArtiumError('SSO_TOKEN_INVALID')
        audit.change({ ...event, event: 'reauth', userId, subject, outcome: 'success' }, () => {
          unchanged(transaction)
          const session = proof.session.read()
          const bound = browserIdentity(db, session)
          if (bound.id !== proof.identityId || bound.subject !== subject || bound.issuer !== transaction.provider.issuer ||
            bound.provider_id !== transaction.provider.id) throw new ArtiumError('SSO_STATE_INVALID')
          db.prepare('UPDATE sessions SET reauthenticated_at = ? WHERE id = ?').run(authTime.data * 1000, session.id)
          db.prepare('UPDATE users SET last_sso_sign_in_at = ? WHERE id = ?').run(Date.now(), session.user_id)
        })
        return renderAuthPage(reply, { title: 'Identity confirmed', description: 'You can close this window and return to your pending action.',
          mark: { icon: 'check', tone: 'ok' }, notifiesOpener: true,
          blocks: [{ kind: 'buttons', buttons: [{ label: 'Continue to Artium', tone: 'primary', href: '/reauth?complete=1' }] }] })
      }
      const csrfSecret = randomBytes(32).toString('base64url')
      const events: AuditEvent[] = []
      const session = audit.change(events, () => {
        unchanged(transaction)
        const linked = db.prepare(`SELECT users.id, users.disabled FROM identities JOIN users ON users.id = identities.user_id
          WHERE provider_id = ? AND issuer = ? AND subject = ?`).get(transaction.provider.id, transaction.provider.issuer, subject) as
          { id: string, disabled: number } | undefined
        if (transaction.invitationHash) {
          const invite = invitation(transaction.invitationHash, transaction.provider.id)
          if (linked || identity.data.preferred_username !== invite.expected_username) throw new ArtiumError('SSO_INVITE_INVALID')
          const now = Date.now()
          if (invite.user_id) {
            const local = db.prepare("SELECT id FROM users WHERE id = ? AND source = 'local' AND disabled = 0 AND archived_at IS NULL")
              .get(invite.user_id)
            if (!local || db.prepare('SELECT 1 FROM identities WHERE user_id = ?').get(invite.user_id)) throw new ArtiumError('SSO_INVITE_INVALID')
            userId = invite.user_id
            db.prepare(`UPDATE users SET source = 'sso', password_hash = NULL, break_glass = 0, must_change = 0, failed_attempts = 0,
              locked_until = NULL, revision = revision + 1, updated_at = ?, updated_by = NULL WHERE id = ?`).run(now, userId)
            revokeUserSessions(db, userId, now)
            events.push({ ...event, event: 'identity-link', userId, subject: subject!, targetId: userId, outcome: 'success' })
          } else {
            if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(invite.expected_username)) throw new ArtiumError('SSO_INVITE_INVALID')
            userId = randomUUID()
            db.prepare(`INSERT INTO users (id, username, display_name, source, must_change)
              VALUES (?, ?, ?, 'sso', 0)`).run(userId, invite.expected_username, invite.display_name)
          }
          db.prepare('INSERT INTO identities (id, user_id, provider_id, issuer, subject, created_at) VALUES (?, ?, ?, ?, ?, ?)')
            .run(randomUUID(), userId, transaction.provider.id, transaction.provider.issuer, subject, now)
          db.prepare(`INSERT OR IGNORE INTO user_roles (user_id, role_id)
            SELECT ?, role_id FROM invitation_roles WHERE invitation_id = ?`).run(userId, invite.id)
          db.prepare('UPDATE invitations SET user_id = ?, claimed_at = ?, revision = revision + 1 WHERE id = ?').run(userId, now, invite.id)
          events.push({ ...event, event: 'invite-claim', userId, subject: subject!, targetId: invite.id, outcome: 'success' })
        } else {
          if (!linked) throw new ArtiumError('SSO_NOT_INVITED')
          userId = linked.id
          if (linked.disabled) throw new ArtiumError('USER_DISABLED')
        }
        const rules = db.prepare('SELECT id, role_id, claim, value FROM role_rules WHERE provider_id = ? ORDER BY id')
          .all(transaction.provider.id) as { id: string, role_id: string, claim: string, value: string }[]
        const previous = db.prepare(`SELECT origin FROM user_roles JOIN role_rules ON role_rules.id = user_roles.origin
          WHERE user_id = ? AND provider_id = ?`).all(userId, transaction.provider.id) as { origin: string }[]
        const matching = rules.filter(rule => (transaction.provider.kind !== 'entra' || rule.claim === 'roles') && matchesClaim(savedClaims, rule))
        const removed = previous.filter(row => !matching.some(rule => rule.id === row.origin)).map(row => row.origin)
        const added = matching.filter(rule => !previous.some(row => row.origin === rule.id)).map(rule => rule.id)
        for (const origin of removed) db.prepare('DELETE FROM user_roles WHERE user_id = ? AND origin = ?').run(userId, origin)
        for (const rule of matching) db.prepare('INSERT OR IGNORE INTO user_roles (user_id, role_id, origin) VALUES (?, ?, ?)')
          .run(userId, rule.role_id, rule.id)
        if (added.length || removed.length) events.push({ ...event, event: 'role-sync', userId, subject: subject!, outcome: 'success', added, removed })
        db.prepare('UPDATE users SET last_sso_sign_in_at = ? WHERE id = ?').run(Date.now(), userId)
        events.push({ ...event, userId, subject, outcome: 'success' })
        const created = createBrowserSession(db, userId!, csrfSecret)
        const bound = db.prepare('SELECT id FROM identities WHERE user_id = ? AND provider_id = ? AND issuer = ? AND subject = ?')
          .get(userId, transaction.provider.id, transaction.provider.issuer, subject) as { id: string }
        db.prepare('UPDATE identities SET claim_values = ?, claims_at = ? WHERE id = ?')
          .run(JSON.stringify(savedClaims), Date.now(), bound.id)
        db.prepare('UPDATE sessions SET reauthenticated_at = NULL, identity_id = ? WHERE id = ?').run(bound.id, hashToken(created.id))
        if (request.cookies[browserCookie]) db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ?')
          .run(Date.now(), hashToken(request.cookies[browserCookie]!))
        return created
      }).value
      reply.setCookie(browserCookie, session.id, cookieOptions).setCookie('_csrf', csrfSecret, cookieOptions)
      if (transaction.device) devices!.signedIn(transaction.device.code, userId!, transaction.provider.id, session.id)
      // A document and user navigation establish a same-site hop before Strict cookies are needed.
      const destination = transaction.device ? '/device?code=' + encodeURIComponent(transaction.device.code) : session.administrator ? '/admin' : '/account'
      return renderAuthPage(reply, { title: 'Sign-in complete', description: 'Your identity has been verified.', mark: { icon: 'check', tone: 'ok' },
        blocks: [{ kind: 'buttons', buttons: [{ label: 'Continue to Artium', tone: 'primary', href: destination }] }] })
    } catch (error) {
      const failure = error instanceof ArtiumError ? error : new ArtiumError('SSO_PROVIDER_ERROR')
      audit.record({ ...event, userId, subject, outcome: failure.code })
      throw failure
    }
  })
  app.addHook('onClose', async () => { pending.clear() })
  return {
    async endSession(session: BrowserSession, origin: string): Promise<string | undefined> {
      const identity = browserIdentity(db, session)
      const current = provider(identity.provider_id)
      if (identity.issuer !== current.issuer) throw new ArtiumError('SSO_PROVIDER_ERROR')
      const { config } = await configuration(current)
      if (!config.serverMetadata().end_session_endpoint) return undefined
      const url = oidc.buildEndSessionUrl(config, { client_id: config.clientMetadata().client_id, post_logout_redirect_uri: origin + '/login' })
      if (url.protocol !== 'https:') throw new ArtiumError('SSO_PROVIDER_ERROR')
      return url.href
    },
  }
}
