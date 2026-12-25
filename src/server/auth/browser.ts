import { randomBytes, randomInt } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { z } from 'zod'
import { accountSessionRoutes, devicePollSchema, deviceUserCodeSchema, loginSchema, passwordChangeSchema, reauthSchema, sessionParamsSchema, ssoReauthSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { intakeReturnSchema } from '../../shared/secret-intake.js'
import type { AuthBlock, AuthButton, AuthField } from '../../views/auth.js'
import { reauthCompleteMessage } from '../../views/reauth.js'
import type { AccessCheckContext } from '../admin/access-check.js'
import { accountProps, accountRoles } from '../admin/account.js'
import type { Viewer } from '../admin/chrome.js'
import { escape } from '../admin/escape.js'
import { renderAuthPage, renderPage } from '../admin/render-page.js'
import { readThemeMode, registerThemeRoute } from '../admin/theme-mode.js'
import type { Audit } from '../audit/audit.js'
import { authDefaults, deviceDefaults } from '../config.js'
import { bearerToken, parseInput, stmt, verifiedAccessToken, type BrowserSessionProof, type BrowserShell } from '../shell.js'
import { AuthRateLimits, LocalAuthProvider, browserCookie, browserIdentity, browserReauthRemainingMs, createBrowserSession, hashToken, issueLoginTokens, issueRecentAuthTicket, listUserSessions, localAuthenticationMethod, recentBrowserAuth, requireRecentAuth, revokeUserSession, revokeUserSessions, verifyAccessSession, type AuthAttempts, type BrowserSession } from './tokens.js'

export { browserCookie }
export type AuthorizeAdmin = (request: FastifyRequest) => string
export const cookieOptions = { path: '/', secure: true, httpOnly: true, sameSite: 'strict' } as const
const logoutBody = z.strictObject({ providerLogout: z.literal('true').optional() })
const reauthQuery = z.strictObject({ complete: z.literal('1').optional(), status: z.literal('1').optional(), returnTo: intakeReturnSchema.optional() })
const returnQuery = z.object({ returnTo: intakeReturnSchema.optional() }), loginBody = loginSchema.extend(returnQuery.shape), reauthBody = reauthSchema.extend(returnQuery.shape)
const sessionIdParams = sessionParamsSchema.omit({ id: true })
const emptyBody = z.strictObject({}), deviceQuery = z.strictObject({ code: deviceUserCodeSchema.optional() }), deviceDecision = z.strictObject({ code: deviceUserCodeSchema, decision: z.enum(['approve', 'deny']) })

export function createAuthorizeAdmin(shell: BrowserShell): AuthorizeAdmin {
  const { db, audit, readBrowserSession, requireBrowserAdmin } = shell.services
  return function authorizeAdmin(req: FastifyRequest): string {
    const token = bearerToken(req.headers.authorization); let userId: string | null = null
    try {
      if (!req.headers.authorization && req.cookies?.[browserCookie]) { userId = readBrowserSession(req).user_id; return requireBrowserAdmin(req, !['GET', 'HEAD'].includes(req.method)) }
      userId = verifiedAccessToken(db, req)
      if (!(stmt(db, 'SELECT administrator FROM users WHERE id = ?').get(userId) as { administrator: number }).administrator) throw new ArtiumError('ADMIN_REQUIRED')
      const ticket = req.headers['x-artium-reauth-ticket']
      return requireRecentAuth(db, token, typeof ticket === 'string' ? ticket : '')
    } catch (e) { if (!db.inTransaction && e instanceof ArtiumError) audit.record({ event: 'denial', userId, tool: null, outcome: e.code, requestId: req.id, clientAddress: req.ip }); throw e }
  }
}

export const browserViewer = (reply: FastifyReply, current: BrowserSession): Viewer => ({
  name: current.display_name, method: current.source === 'sso' ? 'SSO' : current.break_glass ? 'Break-glass' : 'Password',
  administrator: Boolean(current.administrator), mustChange: Boolean(current.must_change), sso: current.source === 'sso', local: current.source === 'local', csrf: reply.generateCsrf(), needsReview: current.needs_review_pending === 1, restoreReviewOpen: current.restore_review_open === 1,
})
export function browserDocument(reply: FastifyReply, title: string, body: string, current?: BrowserSession, head = '') {
  const mode = readThemeMode(reply.request)
  return reply.type('text/html; charset=utf-8').send(`<!doctype html><html lang="en"${mode === 'system' ? '' : ` data-theme="${mode}"`}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escape(title)} - artium-axi</title><link rel="stylesheet" href="${reply.server.adminAssets.stylesheet}">${head}</head><body${current ? ` class="signed-in" data-session-id="${escape(current.id)}"` : ''}>${body}</body></html>`)
}

export function registerBrowser(shell: BrowserShell, db: Database.Database, audit: Audit, attempts: AuthAttempts, providerSignOut: (session: BrowserSession, origin: string) => Promise<string | undefined>, accessCheck: AccessCheckContext) {
  const { app, services: { readBrowserSession } } = shell, provider = new LocalAuthProvider(db)
  const ctx = (req: FastifyRequest) => ({ requestId: req.id, clientAddress: req.ip }), session = (req: FastifyRequest) => readBrowserSession(req)
  const pwForm = (reply: FastifyReply, action: string, fields: AuthField[], buttons: AuthButton[], hidden?: Record<string, string>): AuthBlock => ({ kind: 'form', action, fields, post: { csrf: reply.generateCsrf(), hidden }, blocks: [{ kind: 'buttons', buttons, row: buttons.length > 1 || undefined }] })
  const pwField = (id: string, label: string, autoComplete: string, hint?: string): AuthField => ({ id, name: id, label, type: 'password', autoComplete, hint })
  const signedOut = { icon: 'check', tone: 'ok' } as const, signInAgain: AuthButton = { label: 'Sign in again', tone: 'primary', href: '/login' }
  const home = (c: BrowserSession) => c.must_change ? '/password' : c.administrator ? '/admin' : '/account', cancel = (c: BrowserSession): AuthButton => ({ label: 'Cancel', tone: 'ghost', href: home(c) })

  registerThemeRoute(shell)
  app.get('/admin/assets/reauth-complete.js', async (_req, reply) => reply.type('application/javascript').send(`window.opener?.postMessage('${reauthCompleteMessage}', location.origin);`))
  app.get('/', async (_req, reply) => reply.redirect('/admin'))
  app.get('/login', async (req, reply) => {
    const { returnTo } = parseInput(returnQuery, req.query), hidden = returnTo ? { returnTo } : undefined, ssoReturn = returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : ''
    if (req.cookies[browserCookie]) { try { const cur = session(req); return reply.redirect(cur.must_change ? home(cur) : returnTo ?? home(cur)) } catch (e) { if (!(e instanceof ArtiumError)) throw e; reply.clearCookie(browserCookie, cookieOptions) } }
    const providers = stmt(db, 'SELECT id, name, kind FROM sso_providers WHERE enabled = 1 ORDER BY name, id').all() as { id: string; name: string; kind: string }[]
    const password = pwForm(reply, '/login', [{ id: 'username', name: 'username', label: 'Username', type: 'text', autoComplete: 'username' }, pwField('password', 'Password', 'current-password')], [{ label: providers.length ? 'Sign in with password' : 'Sign in', tone: providers.length ? 'secondary' : 'primary' }], hidden)
    const blocks: AuthBlock[] = providers.length ? [
      { kind: 'buttons', buttons: providers.map((p, i) => ({ label: `Continue with ${p.kind === 'entra' ? `Microsoft (${p.name})` : p.name}`, tone: i ? 'secondary' : 'primary', href: `/auth/sso/${encodeURIComponent(p.id)}/start${ssoReturn}` })) },
      { kind: 'divider', label: 'Break-glass admins only' }, password,
      { kind: 'text', hint: true, parts: ['Local password sign-in is limited to designated break-glass administrators. Every break-glass sign-in and password confirmation is flagged in the audit log.'] },
    ] : [password]
    return renderAuthPage(reply, { title: 'Sign in', description: providers.length ? 'Use your organisation account.' : 'Use the username and password from your administrator.', blocks, footnote: 'Locked out? Wait 15 minutes or ask an administrator to unlock your account.' })
  })
  app.post('/login', async (req, reply) => {
    const { returnTo, ...input } = parseInput(loginBody, req.body); let identity
    try { identity = await attempts.signIn(input.username, input.password, ctx(req)) }
    catch (e) { if (e instanceof ArtiumError && e.code === 'SIGN_IN_FAILED') audit.record({ ...ctx(req), event: 'sign-in', userId: null, tool: null, outcome: 'SIGN_IN_FAILED' }); throw e }
    const res = audit.change({ ...ctx(req), event: 'sign-in', userId: identity.userId, tool: null, outcome: 'success', authenticationMethod: localAuthenticationMethod(db, identity.userId) }, () => {
      if (req.cookies[browserCookie]) stmt(db, 'UPDATE sessions SET revoked_at = ? WHERE id = ?').run(Date.now(), session(req).id)
      return createBrowserSession(db, identity.userId, req.cookies._csrf!)
    }).value
    return reply.setCookie(browserCookie, res.id, cookieOptions).redirect(res.mustChange ? '/password' : returnTo ?? (res.administrator ? '/admin' : '/account'), 303)
  })
  app.post('/logout', async (req, reply) => {
    const cur = session(req), input = parseInput(logoutBody, req.body ?? {})
    audit.change({ ...ctx(req), event: 'sign-out', userId: cur.user_id, tool: null, outcome: 'success' }, () => { stmt(db, 'UPDATE session_families SET revoked_at = ? WHERE id = ?').run(Date.now(), cur.family_id); stmt(db, 'UPDATE sessions SET revoked_at = ? WHERE id = ?').run(Date.now(), cur.id) })
    reply.clearCookie(browserCookie, cookieOptions).clearCookie('_csrf', cookieOptions)
    if (input.providerLogout && cur.source === 'sso') {
      try { const dest = await providerSignOut(cur, `${req.protocol}://${req.host}`); if (dest) return renderAuthPage(reply, { title: 'You’re signed out', mark: signedOut, description: 'Your Artium session has ended. Your identity provider session may still be active until you sign out there too.', blocks: [{ kind: 'buttons', buttons: [{ label: 'Continue to provider sign-out', tone: 'secondary', href: dest, marker: 'data-provider-signout' }, signInAgain] }] }) } catch {}
      return renderAuthPage(reply, { title: 'You’re signed out', mark: signedOut, description: 'Your Artium session has ended.', blocks: [{ kind: 'banner', status: 'warning', text: 'Provider sign-out could not be started; your provider session may still be active.' }, { kind: 'buttons', buttons: [signInAgain] }] })
    }
    return reply.redirect('/login', 303)
  })
  app.get('/account', async (req, reply) => {
    const cur = session(req); if (cur.must_change) return reply.redirect('/password')
    const roles = accountRoles(db, cur)
    return renderPage(reply, 'Your account', 'account', accountProps(db, cur, reply, `${req.protocol}://${req.host}`, accessCheck), cur,
      `${cur.display_name} (${cur.username}) · ${cur.source === 'sso' ? 'SSO sign-in' : 'Local password sign-in'} · ${roles.length === 1 ? 'Role' : 'Roles'}: ${roles.join(', ') || 'None'}`,
      cur.source === 'local' ? [{ label: 'Change password', href: '/password', variant: 'secondary', icon: 'key' }] : undefined, undefined, undefined, 'Account')
  })
  function accountSessionCaller(req: FastifyRequest): { user_id: string, family_id: string, must_change: number } {
    if (req.headers.authorization || !req.cookies[browserCookie]) {
      const token = shell.services.bearer(req.headers.authorization)
      try {
        const { userId, familyId } = verifyAccessSession(db, token)
        const user = stmt(db, 'SELECT must_change FROM users WHERE id = ?').get(userId) as { must_change: number } | undefined
        return { user_id: userId, family_id: familyId, must_change: user?.must_change ?? 0 }
      } catch (e) {
        if (!db.inTransaction && e instanceof ArtiumError) audit.record({ ...ctx(req), event: 'denial', userId: null, tool: null, outcome: e.code })
        throw e
      }
    }
    return session(req)
  }
  app.route({ method: accountSessionRoutes.list.method, url: accountSessionRoutes.list.path, handler: async req => { const cur = accountSessionCaller(req); if (cur.must_change) throw new ArtiumError('PASSWORD_CHANGE_REQUIRED'); parseInput(accountSessionRoutes.list.input, req.query); return listUserSessions(db, cur.user_id, cur.family_id) } })
  for (const route of [accountSessionRoutes.revoke, accountSessionRoutes.revokeAll]) {
    app.route({ method: route.method, url: route.path, handler: async req => {
      const cur = accountSessionCaller(req); if (cur.must_change) throw new ArtiumError('PASSWORD_CHANGE_REQUIRED'); parseInput(route.input, req.body ?? {})
      const params = sessionIdParams.safeParse(req.params); if (route === accountSessionRoutes.revoke && !params.success) throw new ArtiumError('INVALID_INPUT')
      const familyId = params.success ? params.data.sessionId : null
      audit.change({ ...ctx(req), event: 'sign-out', action: familyId ? 'revoke-session' : 'revoke-sessions', targetId: familyId ?? cur.user_id, userId: cur.user_id, tool: null, outcome: 'success' }, () => { if (familyId) revokeUserSession(db, cur.user_id, familyId, Date.now()); else revokeUserSessions(db, cur.user_id, Date.now()) })
      return { revoked: true }
    } })
  }
  app.get('/password', async (req, reply) => {
    const cur = session(req), fields = [...(cur.must_change ? [] : [pwField('currentPassword', 'Current password', 'current-password')]), pwField('newPassword', 'New password', 'new-password', 'Up to 512 bytes. Changing it signs out all your browser and CLI sessions; then sign in again with the new password.')]
    return renderAuthPage(reply, { title: cur.must_change ? 'Choose a new password' : 'Change password', helpTopic: 'Change password', description: cur.must_change ? 'Your temporary password must be replaced before you continue.' : 'Replace your local password.',
      blocks: [pwForm(reply, '/password', fields, [...(cur.must_change ? [] : [cancel(cur)]), { label: cur.must_change ? 'Set password and sign in again' : 'Change password', tone: 'primary' }])] }, cur)
  })
  app.post('/password', async (req, reply) => {
    const cur = session(req), input = parseInput(passwordChangeSchema, req.body)
    await provider.changePassword(cur.user_id, input.currentPassword, input.newPassword, audit, ctx(req), Date.now(), shell.services.captureBrowserSession(req))
    return reply.clearCookie(browserCookie, cookieOptions).clearCookie('_csrf', cookieOptions).redirect('/login', 303)
  })
  app.get('/reauth', async (req, reply) => {
    const cur = session(req); if (cur.must_change) return reply.redirect('/password')
    const q = parseInput(reauthQuery, req.query)
    if (q.status) { const now = Date.now(), rem = browserReauthRemainingMs(cur, now); return { sessionId: cur.id, until: rem > 0 ? now + rem : 0, remainingMs: rem } }
    if (cur.source === 'sso') {
      const id = browserIdentity(db, cur)
      if (q.complete) {
        if (!recentBrowserAuth(cur)) throw new ArtiumError('REAUTH_REQUIRED')
        return renderAuthPage(reply, { title: 'Identity confirmed', mark: signedOut, blocks: [{ kind: 'text', parts: ['Confirmation complete. You can close this window and return to your pending action.'] }, { kind: 'buttons', buttons: [{ label: 'Continue to Artium', tone: 'secondary', href: home(cur) }] }] }, cur)
      }
      return renderAuthPage(reply, { title: 'Confirm identity', mark: { icon: 'lock', tone: 'neutral' }, description: 'Admin changes need a confirmation every 15 minutes. Confirm your identity with your provider, then submit your change again.',
        blocks: [{ kind: 'buttons', row: true, buttons: [cancel(cur), { label: 'Confirm with your provider', tone: 'primary', marker: 'data-sso-reauth-start', href: `/auth/sso/${encodeURIComponent(id.provider_id)}/start?reauth=1${q.returnTo ? `&returnTo=${encodeURIComponent(q.returnTo)}` : ''}` }] }] }, cur)
    }
    return renderAuthPage(reply, { title: 'Confirm password', mark: { icon: 'lock', tone: 'neutral' }, description: 'Admin changes need a confirmation every 15 minutes. Confirm your password, then submit your change again.',
      blocks: [pwForm(reply, '/reauth', [pwField('password', 'Password', 'current-password')], [cancel(cur), { label: 'Confirm password', tone: 'primary' }], q.returnTo ? { returnTo: q.returnTo } : undefined)] }, cur)
  })
  async function reauthenticate(req: FastifyRequest) {
    const cur = session(req); if (cur.must_change) throw new ArtiumError('PASSWORD_CHANGE_REQUIRED'); if (cur.source === 'sso') throw new ArtiumError('REAUTH_REQUIRED')
    await attempts.signIn(cur.username, parseInput(reauthBody, req.body).password, ctx(req))
    const latest = session(req), now = Date.now()
    audit.change({ ...ctx(req), event: 'reauth', userId: latest.user_id, tool: null, outcome: 'success', authenticationMethod: localAuthenticationMethod(db, latest.user_id) }, () => { stmt(db, 'UPDATE sessions SET reauthenticated_at = ? WHERE id = ?').run(now, latest.id) })
    return now + authDefaults.recentAuthMs
  }
  app.post('/reauth', async (req, reply) => { await reauthenticate(req); return reply.redirect(parseInput(returnQuery, req.body).returnTo ?? (session(req).administrator ? '/admin' : '/account'), 303) })
  return { reauthenticate }
}

type DeviceReq = { userCode: string; address: string; createdAt: number; expiresAt: number; nextPollAt: number; proof?: string; approved?: BrowserSessionProof; denied?: boolean; reauth?: { tokenHash: string; userId: string } }
export function registerDevice(shell: BrowserShell, db: Database.Database, audit: Audit) {
  const { app, services: { readBrowserSession, captureBrowserSession } } = shell
  const requests = new Map<string, DeviceReq>(), creationLimits = new AuthRateLimits(), entryLimits = new AuthRateLimits()
  const active = (row?: DeviceReq): DeviceReq => { if (!row) throw new ArtiumError('DEVICE_CODE_INVALID'); if (row.expiresAt <= Date.now()) throw new ArtiumError('DEVICE_CODE_EXPIRED'); if (row.denied) throw new ArtiumError('DEVICE_DENIED'); return row }
  const byUserCode = (code: string) => active([...requests.values()].find(r => r.userCode === code))
  const providers = () => stmt(db, 'SELECT id, name FROM sso_providers WHERE enabled = 1 ORDER BY name, id').all() as { id: string; name: string }[]
  const approver = (proof: BrowserSessionProof) => { const cur = proof.read(), id = browserIdentity(db, cur); if (!providers().some(p => p.id === id.provider_id)) throw new ArtiumError('SSO_PROVIDER_ERROR'); return cur }
  const confirm = (row: DeviceReq, proof: BrowserSessionProof) => { const cur = approver(proof); if (row.reauth && row.reauth.userId !== cur.user_id) throw new ArtiumError('SSO_TOKEN_INVALID'); return cur }
  function create(req: FastifyRequest, reauth?: DeviceReq['reauth']) {
    creationLimits.admitAddress(req.ip); if (!providers().length) throw new ArtiumError('SSO_PROVIDER_ERROR'); const now = Date.now()
    for (const [k, r] of requests) if (r.expiresAt + deviceDefaults.lifetimeMs <= now) requests.delete(k)
    if (requests.size >= deviceDefaults.pendingLimit) throw new ArtiumError('AUTH_RATE_LIMITED')
    const alpha = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let userCode: string
    do { const s = Array.from({ length: 8 }, () => alpha[randomInt(alpha.length)]).join(''); userCode = s.slice(0, 4) + '-' + s.slice(4) } while ([...requests.values()].some(r => r.userCode === userCode))
    const deviceCode = randomBytes(32).toString('base64url'), expiresAt = now + deviceDefaults.lifetimeMs
    requests.set(hashToken(deviceCode), { userCode, address: req.ip, createdAt: now, expiresAt, nextPollAt: 0, reauth })
    return { deviceCode, userCode, verificationUri: `${req.protocol}://${req.host}/device`, expiresAt, intervalMs: deviceDefaults.intervalMs }
  }
  const poll = (deviceCode: string) => { const r = active(requests.get(hashToken(deviceCode))); if (r.nextPollAt > Date.now()) throw new ArtiumError('DEVICE_POLL_LIMITED'); r.nextPollAt = Date.now() + deviceDefaults.intervalMs; return r }

  app.post('/v1/auth/device', async (req, reply) => { reply.header('cache-control', 'no-store'); parseInput(emptyBody, req.body ?? {}); return create(req) })
  app.post('/v1/auth/device/poll', async (req, reply) => {
    reply.header('cache-control', 'no-store'); const { deviceCode } = parseInput(devicePollSchema, req.body), key = hashToken(deviceCode)
    if (requests.get(key)?.reauth) throw new ArtiumError('DEVICE_CODE_INVALID')
    const row = poll(deviceCode); if (!row.approved) return { status: 'pending' }
    const cur = approver(row.approved), tokens = audit.change({ event: 'sign-in', authenticationMethod: 'sso', userId: cur.user_id, tool: null, outcome: 'success', requestId: req.id, clientAddress: req.ip }, () => issueLoginTokens(db, cur.user_id)).value
    requests.delete(key); return tokens
  })
  app.get('/device', async (req, reply) => {
    const { code } = parseInput(deviceQuery, req.query)
    if (!code) return renderAuthPage(reply, { title: 'CLI approval', helpTopic: 'CLI approval', description: 'Enter the code shown by your CLI sign-in or identity confirmation request on your own terminal.', blocks: [{ kind: 'form', action: '/device', fields: [{ id: 'code', name: 'code', label: 'Device code', type: 'text', autoComplete: 'off', maxLength: 9, mono: true }], blocks: [{ kind: 'buttons', buttons: [{ label: 'Continue', tone: 'primary' }] }] }] })
    entryLimits.admitAddress(req.ip); const row = byUserCode(code); let cur
    try { cur = readBrowserSession(req) } catch (e) { if (!(e instanceof ArtiumError)) throw e }
    const details: AuthBlock[] = [
      { kind: 'text', parts: ['Approve only if you just ', ...(row.reauth ? ['requested identity confirmation'] : ['ran ', { code: 'artium-axi login --sso' }]), ' on a device you control and the code matches your terminal.'] },
      { kind: 'code', value: code },
      { kind: 'details', rows: [{ label: 'Requested from', value: row.address, mono: true }, { label: 'When', value: new Date(row.createdAt).toISOString(), time: true }, { label: 'Grants', value: row.reauth ? 'Identity confirmation for privileged CLI operations' : 'Your tools, for up to 8 hours' }] },
      { kind: 'text', hint: true, parts: ['Never approve a code someone sent you.'] },
    ]
    const actions: AuthBlock[] = row.approved ? [{ kind: 'banner', status: 'success', text: 'This request is already approved. Return to your terminal.' }]
      : cur && row.proof === cur.id ? [{ kind: 'form', action: '/device', fields: [], post: { csrf: reply.generateCsrf(), hidden: { code } }, blocks: [{ kind: 'text', hint: true, parts: [`Approving as ${cur.username}.`] }, { kind: 'buttons', row: true, buttons: [{ label: "This wasn't me", tone: 'destructive', name: 'decision', value: 'deny' }, { label: 'Approve', tone: 'primary', name: 'decision', value: 'approve' }] }] }]
      : [{ kind: 'text', parts: ['Confirm your identity with a fresh provider sign-in before approving.'] }, { kind: 'buttons', buttons: providers().map((p, i) => ({ label: `Sign in with ${p.name}`, tone: i ? 'secondary' : 'primary', marker: 'data-device-sso', href: `/auth/sso/${encodeURIComponent(p.id)}/start?device=${encodeURIComponent(code)}` })) }]
    return renderAuthPage(reply, { title: row.reauth ? 'Approve CLI identity confirmation?' : 'Approve CLI sign-in?', helpTopic: 'CLI approval', blocks: [...details, ...actions] }, cur)
  })
  app.post('/device', async (req, reply) => {
    entryLimits.admitAddress(req.ip); const { code, decision } = parseInput(deviceDecision, req.body), row = byUserCode(code), approved = captureBrowserSession(req), cur = confirm(row, approved)
    if (row.proof !== cur.id || row.approved) throw new ArtiumError('DEVICE_CODE_INVALID')
    const denied = decision === 'deny'
    audit.record({ event: denied ? 'device-deny' : 'device-approve', userId: cur.user_id, tool: null, outcome: 'success', requestId: req.id, clientAddress: req.ip, requestingAddress: row.address })
    if (denied) row.denied = true; else row.approved = approved
    return renderAuthPage(reply, { title: denied ? 'Request denied' : 'Request approved', helpTopic: 'CLI approval', description: denied ? 'No CLI access was granted.' : 'Return to your terminal.', mark: denied ? { icon: 'x', tone: 'neutral' } : { icon: 'check', tone: 'ok' }, blocks: [{ kind: 'buttons', buttons: [{ label: 'Your account', tone: 'secondary', href: '/account' }] }] }, cur)
  })
  app.addHook('onClose', async () => { requests.clear() })
  return {
    reauthenticate(req: FastifyRequest, token: string, userId: string) {
      const input = parseInput(ssoReauthSchema, req.body)
      if (!('deviceCode' in input)) return create(req, { tokenHash: hashToken(token), userId })
      const key = hashToken(input.deviceCode), pend = active(requests.get(key))
      if (pend.reauth?.tokenHash !== hashToken(token)) throw new ArtiumError('DEVICE_CODE_INVALID')
      const row = poll(input.deviceCode); if (!row.approved) return { status: 'pending' }
      const id = browserIdentity(db, confirm(row, row.approved))
      const ticket = audit.change({ event: 'reauth', authenticationMethod: 'sso', userId, tool: null, providerId: id.provider_id, subject: id.subject, outcome: 'success', requestId: req.id, clientAddress: req.ip }, () => issueRecentAuthTicket(db, token)).value
      requests.delete(key); return ticket
    },
    validate(code: string) { if (byUserCode(code).approved) throw new ArtiumError('DEVICE_CODE_INVALID') },
    signedIn(code: string, userId: string, providerId: string, sessionToken: string) {
      const r = byUserCode(code); if (r.approved) throw new ArtiumError('DEVICE_CODE_INVALID')
      if (!providers().some(p => p.id === providerId)) throw new ArtiumError('SSO_PROVIDER_ERROR')
      if (r.reauth && r.reauth.userId !== userId) throw new ArtiumError('SSO_TOKEN_INVALID')
      r.proof = hashToken(sessionToken)
    },
  }
}
