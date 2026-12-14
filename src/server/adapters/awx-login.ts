import { ArtiumError, type Diagnostic, type ErrorCode } from '../../shared/errors.js'
import { runnerLimits } from '../config.js'
import { certificatePinMismatchMessage, credentialFetch } from '../credential-tls.js'
import { certificateErrorCodePattern, safeDiagnostic } from '../health/diagnostic.js'
import { SecretScanner } from '../runner/scan.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { isCanonicalHttpsOrigin } from './credential-input.js'

const entered = (v: unknown) => typeof v === 'string' ? v.length > 0 : v !== undefined && v !== null
export const awxPasswordRequested = (v: Record<string, unknown>) => v.signIn === 'password' || entered(v.username) || entered(v.password)
const withoutSignIn = ({ signIn: _, username: __, password: ___, ...rest }: Record<string, unknown>) => rest

function failure(code: ErrorCode, msg: string, next: string, secrets: readonly string[], diag?: Diagnostic): ArtiumError {
  const known = secrets.filter(s => s.length > 0), detail = diag ? safeDiagnostic(diag, known) : undefined
  if (known.length && new SecretScanner(known).scan('stderr', Buffer.from(`${msg}\n${next}\n${detail ? JSON.stringify(detail) : ''}`))) return new ArtiumError(code)
  const err = new ArtiumError(code, msg, next); if (detail) err.diagnostic = detail; return err
}

const statusMap: Record<number, [ErrorCode, string, string, string]> = {
  401: ['UPSTREAM_AUTH_FAILED', 'Controller authentication failed. The credentials may be incorrect or the authentication configuration may not support password sign-in.', 'Check the credentials and controller authentication configuration, or paste an existing personal access token.', 'The controller rejected authentication.'],
  403: ['UPSTREAM_AUTH_FAILED', 'The controller refused to mint a personal access token.', 'Check that this account may create tokens, or paste an existing personal access token.', 'The controller refused to mint a personal access token.'],
  400: ['INVALID_INPUT', 'The controller rejected the token request.', 'Check the controller token settings, or paste an existing personal access token.', 'The controller rejected the token request.'],
}

function transportFailure(error: unknown, secrets: readonly string[], host: string): ArtiumError {
  const f = error as { code?: unknown, cause?: { code?: unknown }, name?: unknown }, code = typeof f.code === 'string' ? f.code : typeof f.cause?.code === 'string' ? f.cause.code : '', name = typeof f.name === 'string' ? f.name : '', where = host ? { host } : {}
  if (code === 'CERTIFICATE_PIN_MISMATCH') return failure('UPSTREAM_TLS_FAILED', certificatePinMismatchMessage, 'Re-inspect the certificate on the tool page.', secrets, { stage: 'TLS', ...where, message: certificatePinMismatchMessage, toolCode: code })
  if (certificateErrorCodePattern.test(code) || code.startsWith('ERR_TLS_')) return failure('UPSTREAM_TLS_FAILED', 'The controller certificate could not be verified.', 'Inspect and trust the controller certificate, or paste an existing personal access token.', secrets, { stage: 'TLS', ...where, message: 'TLS certificate verification failed contacting the controller.', ...(code ? { toolCode: code.slice(0, 80) } : {}) })
  if (name === 'AbortError' || name === 'TimeoutError' || code === 'ABORT_ERR' || /^(?:ECONN|ENOTFOUND|EAI_|ETIMEDOUT|EHOST|ENETUNREACH|EPIPE)/.test(code)) return failure('UPSTREAM_NETWORK_FAILED', 'The controller could not be reached.', 'Check DNS, routing and firewall rules, then try again.', secrets, { stage: 'TCP', ...where, message: 'Token acquisition could not reach the controller.' })
  return failure('TOOL_FAILED', 'The controller failed to mint a token.', 'Try again later.', secrets, { stage: 'token acquisition', ...where, message: 'The controller failed to mint a token.' })
}

export async function exchangeAwxPassword(value: Record<string, unknown>, trust: readonly CredentialTrust[], validateInput: () => void): Promise<Record<string, unknown>> {
  const { username, password } = value, secrets: string[] = []
  if (typeof password === 'string' && password.length) { secrets.push(password); if (typeof username === 'string') secrets.push(Buffer.from(`${username}:${password}`).toString('base64')) }
  const requested = awxPasswordRequested(value)
  if ((value.signIn === 'token' && (entered(username) || entered(password))) || (requested && entered(value.token))) throw failure('INVALID_INPUT', 'Choose either a personal access token or a username and password.', 'Clear one sign-in method and save again.', secrets)
  if (!requested) return withoutSignIn(value)
  if (typeof username !== 'string' || !username || typeof password !== 'string' || !/\S/.test(password)) throw failure('INVALID_INPUT', 'Username and password are both required to mint a token.', 'Enter both, or clear them and paste a token.', secrets)
  if (typeof value.origin !== 'string' || !isCanonicalHttpsOrigin(value.origin)) throw failure('INVALID_INPUT', 'origin must be an HTTPS origin without a path, query, fragment or embedded credentials.', 'Enter the controller HTTPS origin, for example https://controller.example.', secrets)
  validateInput()
  const host = new URL(value.origin).hostname, ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), runnerLimits.timeoutMs)
  try {
    const res = await credentialFetch(new URL('/api/v2/tokens/', value.origin).href, { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json', Authorization: `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}` }, body: JSON.stringify({ description: 'awx-axi', scope: 'write' }), signal: ctrl.signal }, trust)
    const text = await res.text()
    if (res.status !== 201) {
      const diag = { stage: 'token acquisition' as const, ...(host ? { host } : {}) }, hit = statusMap[res.status]
      if (hit) throw failure(hit[0], hit[1], hit[2], secrets, { ...diag, message: hit[3] })
      if ([502, 503, 504].includes(res.status)) throw failure('UPSTREAM_NETWORK_FAILED', 'The controller is not accepting token requests right now.', 'Try again later.', secrets, { ...diag, message: 'The controller is not accepting token requests right now.' })
      throw failure('TOOL_FAILED', 'The controller failed to mint a token.', 'Try again later.', secrets, { ...diag, message: 'The controller failed to mint a token.' })
    }
    let parsed: unknown; try { parsed = JSON.parse(text) } catch {}
    const rec = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : {}
    if (typeof rec.token !== 'string' || !rec.token) throw failure('UPSTREAM_AUTH_FAILED', 'The controller returned no token.', 'Paste an existing personal access token instead.', secrets, { stage: 'token acquisition', host, message: 'The controller returned no token.' })
    secrets.push(rec.token)
    if (typeof rec.id !== 'number' || !Number.isSafeInteger(rec.id) || rec.id <= 0) throw failure('UPSTREAM_AUTH_FAILED', 'The controller returned no personal access token id, so the token was not stored.', 'Paste an existing personal access token instead.', secrets, { stage: 'token acquisition', host, message: 'The controller returned no personal access token id.' })
    return { ...withoutSignIn(value), token: rec.token }
  } catch (e) { if (e instanceof ArtiumError) throw e; throw transportFailure(e, secrets, host) }
  finally { clearTimeout(timer) }
}
