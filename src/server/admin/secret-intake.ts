import { randomBytes, randomInt } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { z } from 'zod'
import { isAccessChangeRoute, previewPath } from '../../shared/access-change-routes.js'
import { confirmationRouteFor } from '../../shared/confirmation-routes.js'
import { ArtiumError, errors, type ErrorCode } from '../../shared/errors.js'
import { intakeCodeSchema, intakeCreateSchema, intakeTokenSchema, type IntakeCreate } from '../../shared/secret-intake.js'
import type { AuthBlock, AuthField } from '../../views/auth.js'
import type { CredentialProfile } from '../adapters/credential-profile.js'
import type { AdminChangeAction } from '../audit/admin-actions.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { AuthRateLimits } from '../auth/attempts.js'
import { browserCookie, recentBrowserAuth, type BrowserSession } from '../auth/sessions.js'
import { hashToken, verifyAccessSession } from '../auth/tokens.js'
import { intakeDefaults } from '../config.js'
import { tlsCredentialRoots } from '../credential-tls-settings.js'
import { bearerToken, parseInput, stmt, type BrowserShell } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import type { ProviderCredentials } from '../store/provider-credentials.js'
import { mintConfirmation } from './confirmation-token.js'
import { editorProfile } from './credential-form.js'
import { getAdminReaders } from './forms.js'
import { buildSsoProviderKindSchema, buildToolSchema } from './parity-api.js'
import { renderAuthPage } from './render-page.js'
import type { AccessEffectShape } from '../../views/role-access-changes.js'

interface SecretField { name: string, label: string, required: boolean, object?: boolean, multiline?: boolean }
interface Plan {
  label: string
  target: string
  tool: ToolName | null
  instance: string | null
  secrets: SecretField[]
  method: 'POST' | 'PUT' | 'PATCH'
  url: string
  body: (secrets: Record<string, unknown>) => Record<string, unknown>
}
type State = 'pending' | 'reviewing' | 'submitting' | 'completed' | 'failed' | 'cancelled' | 'expired'
interface Review { values: Record<string, unknown>, effect: AccessEffectShape, stale: boolean }
interface Intake extends Plan {
  userCode: string
  actorUserId: string
  familyId: string
  requestIp: string
  createdAt: number
  expiresAt: number
  nextPollAt: number
  state: State
  attempts: number
  result?: Record<string, unknown>
  errorCode?: ErrorCode
  /** Only while `reviewing`: the values entered and the access preview the administrator is asked to confirm. Only `move` sets or clears it. */
  review?: Review
}

export interface SecretIntakeOptions {
  credentialProfiles: Partial<Record<ToolName, CredentialProfile>>
  providerCredentials?: ProviderCredentials
}

const authFailures: readonly ErrorCode[] = ['REAUTH_REQUIRED', 'TOKEN_INVALID', 'TOKEN_EXPIRED', 'USER_DISABLED', 'ADMIN_REQUIRED', 'PASSWORD_CHANGE_REQUIRED', 'CSRF_INVALID']
const codeQuery = z.strictObject({ code: intakeCodeSchema.optional() })
const submitBody = z.record(z.string(), z.string())
const reviewBody = z.union([z.strictObject({ _csrf: z.string().optional(), accessFingerprint: z.string() }), z.strictObject({ _csrf: z.string().optional(), cancel: z.literal('1') })])
const affects = (effect: AccessEffectShape) => effect.peopleAffected > 0 || effect.laterInstances.length > 0 || (effect.operations?.length ?? 0) > 0
const codeAlphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const expectRevision = (actual: number, expected: number) => { if (actual !== expected) throw new ArtiumError('REVISION_CONFLICT') }

export function registerSecretIntake(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string, options: SecretIntakeOptions): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  const intakes = new Map<string, Intake>(), creationLimits = new AuthRateLimits(), entryLimits = new AuthRateLimits()

  function plan(input: IntakeCreate): Plan {
    const readers = getAdminReaders(app), target = input.target
    const fixed = (names: string[]) => { if (Object.keys(input.nonSecretFields).some(k => !names.includes(k))) throw new ArtiumError('INVALID_INPUT') }
    if (target.kind === 'tool-instance-create' || target.kind === 'tool-instance-save' || target.kind === 'tool-instance-replace') {
      const { tool, name } = target
      if (tool === 'ssh-axi') throw new ArtiumError('INVALID_INPUT', 'SSH uses dedicated host bindings and credentials.')
      const schema = buildToolSchema(tool, editorProfile(tool, options.credentialProfiles[tool]), readers), url = `/v1/admin/tools/${tool}/instances`
      fixed([...schema.fields.map(f => f.name), ...tlsCredentialRoots(tool)])
      const { expectedToolRevision } = input as { expectedToolRevision: number }
      expectRevision(readers.readTool(tool).revision, expectedToolRevision)
      const keeps = target.kind === 'tool-instance-save'
      const secrets = schema.secretFields.map(f => ({ name: f.name, label: f.label, required: f.required && !keeps, object: f.type === 'object', multiline: f.pem || f.type === 'object' }))
      const base = { tool, instance: name, target: `${tool}/${name}`, secrets }
      if (target.kind === 'tool-instance-create') {
        if (readers.listInstances(tool).some(i => i.name === name)) throw new ArtiumError('REVISION_CONFLICT')
        const description = (input as { description?: string }).description ?? ''
        return { ...base, label: 'Create tool instance', method: 'POST', url, body: values => ({ name, description, value: { ...input.nonSecretFields, ...values }, expectedToolRevision }) }
      }
      const { expectedId, expectedRevision } = input as { expectedId: string, expectedRevision: number }, current = readers.readInstance(tool, name)
      if (current.id !== expectedId) throw new ArtiumError('REVISION_CONFLICT')
      expectRevision(current.revision, expectedRevision)
      return { ...base, label: keeps ? 'Save tool credential' : 'Replace tool credential', method: keeps ? 'PATCH' : 'PUT', url: `${url}/${name}/credential`, body: values => ({ value: { ...input.nonSecretFields, ...values }, expectedId, expectedRevision, expectedToolRevision }) }
    }
    if (target.kind === 'sso-provider-credential') {
      const { expectedRevision, expectedProviderRevision } = input as { expectedRevision: number, expectedProviderRevision: number }
      const provider = stmt(db, 'SELECT id, name, kind, revision FROM sso_providers WHERE id = ?').get(target.provider) as { id: string, name: string, kind: 'entra' | 'oidc', revision: number } | undefined
      if (!provider) throw new ArtiumError('NOT_FOUND')
      expectRevision(provider.revision, expectedProviderRevision); expectRevision(options.providerCredentials?.read(provider.id)?.revision ?? 0, expectedRevision)
      const schema = buildSsoProviderKindSchema(provider.kind); fixed(schema.fields.map(f => f.name))
      return { label: 'Save SSO provider credential', target: provider.name, tool: null, instance: null, secrets: schema.secretFields.map(f => ({ name: f.name, label: f.label, required: false, multiline: f.pem })), method: 'PATCH', url: `/v1/admin/sso/providers/${encodeURIComponent(provider.id)}/credential`, body: values => ({ value: { ...input.nonSecretFields, ...values }, expectedRevision, expectedProviderRevision }) }
    }
    if (target.kind === 'ssh-credential') {
      fixed([])
      const { expectedRevision } = input as { expectedRevision: number }
      expectRevision((stmt(db, 'SELECT revision FROM ssh_credentials WHERE id = ?').get(target.id) as { revision: number } | undefined)?.revision ?? 0, expectedRevision)
      return { label: 'Save SSH credential', target: target.id, tool: 'ssh-axi', instance: null, secrets: [{ name: 'privateKey', label: 'SSH private key (PEM)', required: false, multiline: true }, { name: 'passphrase', label: 'SSH key passphrase', required: false }, { name: 'password', label: 'SSH password', required: false }], method: 'POST', url: '/v1/admin/ssh/credential', body: values => ({ id: target.id, expectedRevision, confirm: true, ...values }) }
    }
    const password = [{ name: 'temporaryPassword', label: 'Temporary password', required: true }]
    if (target.kind === 'user-create') {
      const user = input.nonSecretFields as { username: string }
      if (stmt(db, 'SELECT 1 FROM users WHERE username = ?').get(user.username)) throw new ArtiumError('INVALID_INPUT', 'That username is already in use.')
      return { label: 'Create user', target: user.username, tool: null, instance: null, secrets: password, method: 'POST', url: '/v1/admin/users', body: values => ({ ...input.nonSecretFields, ...values }) }
    }
    const user = readers.readUserDetail((target as { userId: string }).userId)
    if (user.source !== 'local') throw new ArtiumError('INVALID_INPUT', 'SSO users do not have a local password.', 'Manage this account at its identity provider.')
    return { label: 'Reset user password', target: user.username, tool: null, instance: null, secrets: password, method: 'POST', url: `/v1/admin/users/${encodeURIComponent(user.id)}/password-reset`, body: values => values }
  }

  // Every state change goes through here, so the entered values live exactly as long as the row is `reviewing`.
  function move(row: Intake, ...next: [state: Exclude<State, 'reviewing'>] | [state: 'reviewing', review: Review]): void {
    row.state = next[0]; row.review = next[0] === 'reviewing' ? next[1] : undefined
  }
  const expired = (row: Intake) => row.expiresAt <= Date.now()
  /** Moves a request still waiting on the administrator to `expired` once its lifetime passes. Every path that reads a row settles it first. */
  const settle = (row: Intake) => { if ((row.state === 'pending' || row.state === 'reviewing') && expired(row)) move(row, 'expired'); return row }
  const status = (row: Intake) => row.state === 'submitting' || row.state === 'reviewing' ? 'pending' : row.state
  const sweep = (now: number) => {
    for (const [key, row] of intakes) { settle(row); if (row.expiresAt + intakeDefaults.lifetimeMs <= now) intakes.delete(key) }
  }
  const sweeper = setInterval(() => sweep(Date.now()), intakeDefaults.sweepMs); sweeper.unref()
  const auditIntake = (req: FastifyRequest, row: Intake, action: AdminChangeAction): AuditEvent => ({ event: 'admin-change', action, targetId: row.target, userId: row.actorUserId, tool: row.tool, instance: row.instance, outcome: 'success', requestId: req.id, clientAddress: req.ip, requestingAddress: row.requestIp })
  const deny = (req: FastifyRequest, userId: string): never => {
    audit.record({ event: 'denial', userId, tool: null, outcome: 'ADMIN_REQUIRED', requestId: req.id, clientAddress: req.ip })
    throw new ArtiumError('ADMIN_REQUIRED')
  }

  function cli(req: FastifyRequest): { userId: string, familyId: string } {
    const userId = authorize(req)
    if (!bearerToken(req.headers.authorization)) throw new ArtiumError('TOKEN_INVALID')
    return { userId, familyId: verifyAccessSession(db, bearerToken(req.headers.authorization)).familyId }
  }
  function owned(req: FastifyRequest): Intake | undefined {
    const caller = cli(req), row = intakes.get(hashToken(parseInput(intakeTokenSchema, req.body).intakeToken))
    if (row && (row.actorUserId !== caller.userId || row.familyId !== caller.familyId)) deny(req, caller.userId)
    return row && settle(row)
  }
  const view = (row: Intake) => ({ status: status(row), ...(row.result ? { result: row.result } : {}), ...(row.errorCode ? { errorCode: row.errorCode } : {}) })

  app.post('/v1/admin/secret-intake', async (req, reply) => {
    reply.header('cache-control', 'no-store')
    const caller = cli(req)
    creationLimits.admitAddress(req.ip)
    const input = parseInput(intakeCreateSchema, req.body), planned = plan(input), now = Date.now()
    sweep(now)
    if ([...intakes.values()].filter(r => r.state === 'pending' || r.state === 'reviewing' || r.state === 'submitting').length >= intakeDefaults.pendingLimit) throw new ArtiumError('AUTH_RATE_LIMITED')
    let userCode: string
    do { const s = Array.from({ length: 8 }, () => codeAlphabet[randomInt(codeAlphabet.length)]).join(''); userCode = s.slice(0, 4) + '-' + s.slice(4) } while ([...intakes.values()].some(r => r.userCode === userCode))
    const intakeToken = randomBytes(32).toString('base64url'), expiresAt = now + intakeDefaults.lifetimeMs
    const row: Intake = { ...planned, userCode, actorUserId: caller.userId, familyId: caller.familyId, requestIp: req.ip, createdAt: now, expiresAt, nextPollAt: 0, state: 'pending', attempts: 0 }
    audit.record(auditIntake(req, row, 'secret-intake-create'))
    intakes.set(hashToken(intakeToken), row)
    return { intakeToken, userCode, verificationUri: `${req.protocol}://${req.host}/admin/secret-intake`, expiresAt, intervalMs: intakeDefaults.intervalMs }
  })

  app.post('/v1/admin/secret-intake/poll', async (req, reply) => {
    reply.header('cache-control', 'no-store')
    const row = owned(req)
    if (!row) return { status: 'expired' }
    if (row.nextPollAt > Date.now()) throw new ArtiumError('INTAKE_POLL_LIMITED')
    row.nextPollAt = Date.now() + intakeDefaults.intervalMs
    return view(row)
  })

  app.post('/v1/admin/secret-intake/cancel', async (req, reply) => {
    reply.header('cache-control', 'no-store')
    const row = owned(req)
    if (!row) return { status: 'expired' }
    if (row.state === 'pending' || row.state === 'reviewing') move(row, 'cancelled')
    return view(row)
  })

  const returnTo = (code: string) => encodeURIComponent(`/admin/secret-intake?code=${code}`)
  function lookup(req: FastifyRequest, code: string, current: BrowserSession): Intake {
    const row = [...intakes.values()].find(r => r.userCode === code)
    if (!row) throw new ArtiumError('INTAKE_CODE_INVALID')
    if (row.actorUserId !== current.user_id) deny(req, current.user_id)
    return settle(row)
  }
  function signedIn(req: FastifyRequest): BrowserSession | undefined {
    try { return readBrowserSession(req) }
    catch (e) { if (e instanceof ArtiumError && ['TOKEN_INVALID', 'TOKEN_EXPIRED', 'CSRF_INVALID'].includes(e.code)) return undefined; throw e }
  }
  const details = (row: Intake): AuthBlock => ({ kind: 'details', rows: [
    { label: 'Operation', value: row.label },
    { label: 'Target', value: row.target, mono: true },
    { label: 'Requested from', value: row.requestIp, mono: true },
    { label: 'When', value: new Date(row.createdAt).toISOString(), time: true },
  ] })

  function formPage(reply: FastifyReply, row: Intake, current: BrowserSession, problem?: string) {
    const fields: AuthField[] = row.secrets.map(f => ({ id: `secret-${f.name}`, name: `secret.${f.name}`, label: f.required ? f.label : `${f.label} (optional)`, type: f.multiline ? 'textarea' : 'password', autoComplete: 'off', optional: f.required ? undefined : true }))
    return renderAuthPage(reply, { title: 'Enter secrets for the CLI', description: 'Continue only if you just asked your agent or CLI for this change and the code matches. Values go straight to this server.', blocks: [
      { kind: 'code', value: row.userCode },
      details(row),
      ...(problem ? [{ kind: 'banner', status: 'warning', text: problem } satisfies AuthBlock] : []),
      { kind: 'form', action: '/admin/secret-intake', fields, post: { csrf: reply.generateCsrf(), hidden: { code: row.userCode } }, blocks: [
        { kind: 'text', hint: true, parts: [`Submitting as ${current.username}. Never enter a secret for a code someone sent you.`] },
        { kind: 'buttons', buttons: [{ label: 'Submit', tone: 'primary' }] },
      ] },
    ] }, current)
  }
  // The change's access preview, worded as the shared confirmation words it (proposal section 6.3). The values stay on the server, so the page carries only the fingerprint.
  function reviewPage(reply: FastifyReply, row: Intake, current: BrowserSession) {
    const { effect, stale } = row.review!, csrf = reply.generateCsrf()
    return renderAuthPage(reply, { title: 'Check what this change does to access', description: 'Nothing is saved until you confirm. It applies on each person’s next call.', blocks: [
      details(row),
      ...(stale ? [{ kind: 'banner', status: 'warning', text: 'What this change does changed since you looked. Nothing was saved. Check the new effect, then confirm again.' } satisfies AuthBlock] : []),
      { kind: 'access-effect', effect },
      { kind: 'form', action: '/admin/secret-intake', fields: [], post: { csrf, hidden: { code: row.userCode, accessFingerprint: effect.fingerprint } }, blocks: [{ kind: 'buttons', buttons: [{ label: 'Confirm and save', tone: 'primary' }] }] },
      { kind: 'form', action: '/admin/secret-intake', fields: [], post: { csrf, hidden: { code: row.userCode, cancel: '1' } }, blocks: [{ kind: 'buttons', buttons: [{ label: 'Cancel', tone: 'secondary' }] }] },
    ] }, current)
  }
  function statusPage(reply: FastifyReply, row: Intake, current: BrowserSession) {
    const done = row.state === 'completed'
    return renderAuthPage(reply, { title: done ? 'Secrets saved' : 'This request is closed', mark: done ? { icon: 'check', tone: 'ok' } : { icon: 'x', tone: 'neutral' }, description: done ? 'Return to your terminal.' : row.state === 'submitting' ? 'This request is already being submitted.' : 'Nothing was saved. Return to your terminal and start a new request.', blocks: [details(row), { kind: 'buttons', buttons: [{ label: 'Overview', tone: 'secondary', href: '/admin' }] }] }, current)
  }

  app.get('/admin/secret-intake', async (req, reply) => {
    const { code } = parseInput(codeQuery, req.query)
    if (!code) return renderAuthPage(reply, { title: 'Secret intake', description: 'Enter the code shown by your CLI.', blocks: [{ kind: 'form', action: '/admin/secret-intake', fields: [{ id: 'code', name: 'code', label: 'Intake code', type: 'text', autoComplete: 'off', maxLength: 9, mono: true }], blocks: [{ kind: 'buttons', buttons: [{ label: 'Continue', tone: 'primary' }] }] }] })
    entryLimits.admitAddress(req.ip)
    const current = signedIn(req)
    if (!current) return reply.redirect(`/login?returnTo=${returnTo(code)}`, 303)
    const row = lookup(req, code, current)
    requireBrowserAdmin(req, false)
    if (row.state === 'expired') throw new ArtiumError('INTAKE_CODE_EXPIRED')
    if (row.state !== 'pending' && row.state !== 'reviewing') return statusPage(reply, row, current)
    if (!recentBrowserAuth(current)) return reply.redirect(`/reauth?returnTo=${returnTo(code)}`, 303)
    return row.state === 'reviewing' ? reviewPage(reply, row, current) : formPage(reply, row, current)
  })

  app.post('/admin/secret-intake', async (req, reply) => {
    entryLimits.admitAddress(req.ip)
    const { code: rawCode, ...input } = parseInput(submitBody, req.body), code = parseInput(intakeCodeSchema, rawCode)
    req.body = undefined
    const current = signedIn(req)
    if (!current) return reply.redirect(`/login?returnTo=${returnTo(code)}`, 303)
    const row = lookup(req, code, current)
    requireBrowserAdmin(req, false)
    if (row.state === 'completed' || row.state === 'submitting') return statusPage(reply.code(row.state === 'completed' ? 200 : 409), row, current)
    if (row.state === 'expired') throw new ArtiumError('INTAKE_CODE_EXPIRED')
    const reviewed = row.review
    if (row.state !== 'pending' && !reviewed) throw new ArtiumError('INTAKE_CODE_INVALID')
    if (!recentBrowserAuth(current)) return reply.redirect(`/reauth?returnTo=${returnTo(code)}`, 303)
    const decision = reviewed ? parseInput(reviewBody, input) : undefined
    if (decision && 'cancel' in decision) { move(row, 'cancelled'); return statusPage(reply, row, current) }
    move(row, 'submitting')
    let response: { statusCode: number, json: () => unknown }
    const send = (url: string, payload: Record<string, unknown>) => app.inject({
      method: url === row.url ? row.method : 'POST', url, remoteAddress: req.ip,
      headers: { host: req.host, origin: `http://${req.host}`, cookie: req.headers.cookie ?? '', 'x-csrf-token': reply.generateCsrf(), accept: 'application/json' }, payload,
    })
    let values: Record<string, unknown>
    try {
      if (reviewed) values = reviewed.values
      else {
        values = {}
        let malformed = false
        for (const field of row.secrets) {
          const text = input[`secret.${field.name}`]?.replaceAll('\r\n', '\n')
          if (!text) continue
          if (!field.object) { values[field.name] = text; continue }
          try { values[field.name] = JSON.parse(text) as unknown } catch { malformed = true }
        }
        if (malformed || !Object.keys(values).length) return reject(reply, row, current, 'INVALID_INPUT')
      }
      // An access change is previewed first. A change that affects nobody saves at once with the preview's fingerprint, and any other waits for the administrator to confirm its effect.
      let fingerprint = decision?.accessFingerprint
      if (!decision && isAccessChangeRoute(row.method, row.url)) {
        const preview = await send(previewPath({ method: row.method, path: row.url }), row.body(values))
        const effect = preview.statusCode === 200 ? preview.json() as AccessEffectShape : undefined
        if (effect && affects(effect)) { move(row, 'reviewing', { values, effect, stale: false }); return reviewPage(reply, row, current) }
        fingerprint = effect?.fingerprint
        if (!effect) response = preview
      }
      const confirmation = confirmationRouteFor(row.method, row.url) ? { _confirm: mintConfirmation(current.id, row.method, row.url, '') } : {}
      response ??= await send(row.url, { ...row.body(values), ...confirmation, ...(fingerprint ? { accessFingerprint: fingerprint } : {}) })
    } catch (e) {
      move(row, 'failed'); row.errorCode = e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR'
      throw e
    }
    if (response.statusCode >= 200 && response.statusCode < 300) {
      move(row, 'completed'); row.result = response.json() as Record<string, unknown>
      audit.record(auditIntake(req, row, 'secret-intake-complete'))
      return statusPage(reply, row, current)
    }
    const failed = z.object({ error: z.object({ code: z.string(), accessEffect: z.unknown().optional() }) }).safeParse(response.json()).data?.error, failure = failed?.code
    const errorCode = failure && Object.hasOwn(errors, failure) ? failure as ErrorCode : 'INTERNAL_ERROR'
    if (errorCode === 'ACCESS_PREVIEW_STALE' && failed?.accessEffect) {
      move(row, 'reviewing', { values, effect: failed.accessEffect as AccessEffectShape, stale: true })
      return reviewPage(reply.code(409), row, current)
    }
    if (errorCode === 'REVISION_CONFLICT') {
      move(row, 'failed'); row.errorCode = errorCode
      return statusPage(reply.code(409), row, current)
    }
    if (authFailures.includes(errorCode)) {
      if (reviewed) move(row, 'reviewing', reviewed); else move(row, 'pending')
      throw new ArtiumError(errorCode)
    }
    return reject(reply, row, current, errorCode)
  })

  function reject(reply: FastifyReply, row: Intake, current: BrowserSession, code: ErrorCode) {
    row.attempts++
    reply.code(errors[code].status)
    if (row.attempts >= intakeDefaults.submitAttempts) {
      move(row, 'failed'); row.errorCode = code
      return statusPage(reply, row, current)
    }
    move(row, 'pending')
    return formPage(reply, row, current, `Nothing was saved. ${errors[code].message} Enter the values again.`)
  }

  app.addHook('onClose', async () => { clearInterval(sweeper); intakes.clear() })
}
