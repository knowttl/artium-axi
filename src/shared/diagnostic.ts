import { errors, runtimeTlsDiagnostic, type Diagnostic } from './errors.js'
import { transportCodes } from './transport-codes.js'

export const diagnosticStages = ['configuration', 'token acquisition', 'DNS', 'TCP', 'TLS', 'authentication', 'response', 'tool run'] as const
export const retestCodes = ['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'EAI_AGAIN', 'ETIMEDOUT', 'ECONNABORTED', 'ENETUNREACH', 'EHOSTUNREACH', 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'SERVICE_UNAVAILABLE', 'CONNECTION_FAILED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_NOT_YET_VALID', 'CERT_HAS_EXPIRED', 'CERT_REVOKED', 'CERT_CHAIN_TOO_LONG', 'CERT_UNTRUSTED', 'CERT_REJECTED', 'CERT_SIGNATURE_FAILURE', 'CERTIFICATE_VERIFY_FAILED', 'CERTIFICATE_PIN_MISMATCH', 'CRL_NOT_YET_VALID', 'CRL_HAS_EXPIRED', 'CRL_SIGNATURE_FAILURE', 'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_GET_CRL', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_DECRYPT_CERT_SIGNATURE', 'UNABLE_TO_DECRYPT_CRL_SIGNATURE', 'UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'INVALID_CA', 'PATH_LENGTH_EXCEEDED', 'HOSTNAME_MISMATCH', 'INVALID_PURPOSE', 'ERROR_IN_CERT_NOT_BEFORE_FIELD', 'ERROR_IN_CERT_NOT_AFTER_FIELD', 'ERROR_IN_CRL_LAST_UPDATE_FIELD', 'ERROR_IN_CRL_NEXT_UPDATE_FIELD'] as const
export const responseInvalidToolCodes = ['API_RESPONSE_INVALID', 'AUTH_RESPONSE_INVALID', 'RESPONSE_INVALID', 'MALFORMED_RESPONSE', 'INVALID_RESPONSE', 'PROTOCOL_ERROR'] as const
export const configurationToolCodes = ['AUTH_ENDPOINT_NOT_FOUND', 'UNVERIFIED_API_VERSION', 'INVALID_CONFIG'] as const
export const networkToolCodes = ['SERVER_UNREACHABLE', 'CONTROLLER_UNREACHABLE', 'OPERATION_TIMEOUT', 'TRANSPORT_FAILED'] as const
export const authToolCodes = ['AUTH_FAILED', 'AUTH_REQUIRED', 'AUTH_EXPIRED', 'ACCESS_DENIED', 'PERMISSION_DENIED', 'PASSWORD_EXPIRED', 'ACCOUNT_DISABLED', 'ACCOUNT_EXPIRED', 'ACCOUNT_LOCKED', 'INSUFFICIENT_ACCESS', 'STRONGER_AUTH_REQUIRED', 'GSSAPI_CREDENTIAL_UNAVAILABLE', 'GSSAPI_NEGOTIATION_FAILED'] as const
export const diagnosticCodes = [...retestCodes, ...responseInvalidToolCodes, ...configurationToolCodes, ...networkToolCodes, ...authToolCodes, 'AUTH_EXCHANGE_FAILED', 'TLS_UNTRUSTED', 'TLS_FAILED', 'TLS_TRUST_ERROR', 'SERVER_BUSY', 'API_ERROR', 'UPSTREAM_ERROR', 'UPSTREAM_UNREACHABLE', 'UPSTREAM_TIMEOUT', 'RATE_LIMITED', 'FORBIDDEN', 'VALIDATION_ERROR', 'DELETE_CONFIRM_REQUIRED', 'ENOENT', 'EACCES', 'EPERM', 'EIO', 'ENOSPC', 'EMFILE', 'ENFILE', 'EPIPE', 'EADDRINUSE', 'EADDRNOTAVAIL', 'EISDIR', 'ENOTDIR', 'ENOTEMPTY', 'EROFS', 'ENOSYS', 'EINVAL', 'ENOMEM', 'ENOBUFS', 'OUTCOME_UNKNOWN', 'WRITE_OUTCOME_UNKNOWN', 'WRITE_INCOMPLETE', 'NETWORK_ERROR', 'PARTIAL_OUTCOME', 'WRITE_UNCERTAIN', 'DELIVERY_UNCERTAIN', 'AADSTS7000215', 'AADSTS7000222', 'AADSTS700016', 'AADSTS90002', 'AADSTS700027'] as const

export type ValidatedDiagnosticCode = typeof diagnosticCodes[number] | `E${string}`
export const validDiagnosticCode = (v: unknown): v is ValidatedDiagnosticCode => typeof v === 'string' && ((diagnosticCodes as readonly string[]).includes(v) || transportCodes.includes(v))
export const isRuntimeTlsCode = (v: unknown): v is `ERR_${'SSL' | 'TLS'}_${string}` => typeof v === 'string' && /^ERR_(?:SSL|TLS)_[A-Z0-9_]{1,72}$/.test(v)
export const validStructuredDiagnosticCode = (v: unknown): v is ValidatedDiagnosticCode => validDiagnosticCode(v) || isRuntimeTlsCode(v)
export interface StructuredDiagnostic { stage: Diagnostic['stage']; message: 'Details unavailable.'; toolCode?: ValidatedDiagnosticCode; providerCode?: `AADSTS${number}`; transportCode?: ValidatedDiagnosticCode; upstreamStatus?: number; trust?: 'self-signed' | 'untrusted'; checkedAt?: number; credentialRevision?: number | null }
export const diagnosticCode = (v: unknown): string | null => validDiagnosticCode(v) || typeof v === 'string' && Object.hasOwn(errors, v) ? v : null

function isDateTimestamp(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && Math.abs(value) <= 8_640_000_000_000_000
}

export function structuredDiagnostic(input: unknown, source?: 'structured'): StructuredDiagnostic | undefined {
  if (!input || typeof input !== 'object') return
  const d = input as Record<PropertyKey, unknown>
  if (!diagnosticStages.includes(d.stage as Diagnostic['stage'])) return
  const ok = source === 'structured' || d[runtimeTlsDiagnostic] === true ? validStructuredDiagnosticCode : validDiagnosticCode
  return {
    stage: d.stage as Diagnostic['stage'], message: 'Details unavailable.', ...(ok(d.toolCode) ? { toolCode: d.toolCode } : {}),
    ...(typeof d.providerCode === 'string' && /^AADSTS\d{4,8}$/.test(d.providerCode) ? { providerCode: d.providerCode as `AADSTS${number}` } : {}),
    ...(ok(d.transportCode) ? { transportCode: d.transportCode } : {}),
    ...(typeof d.upstreamStatus === 'number' && Number.isInteger(d.upstreamStatus) && d.upstreamStatus >= 100 && d.upstreamStatus <= 599 ? { upstreamStatus: d.upstreamStatus } : {}),
    ...(d.trust === 'self-signed' || d.trust === 'untrusted' ? { trust: d.trust } : {}),
    ...(isDateTimestamp(d.checkedAt) ? { checkedAt: d.checkedAt } : {}),
    ...(d.credentialRevision === null || Number.isSafeInteger(d.credentialRevision) ? { credentialRevision: d.credentialRevision as number | null } : {}),
  }
}
export const diagnosticText = (detail: unknown): string => { const s = structuredDiagnostic(detail, 'structured'); return s ? [s.stage, s.toolCode, s.transportCode, s.providerCode, s.upstreamStatus, s.trust].filter(v => v !== undefined).join('\n') : 'Details unavailable.' }
export const leavesCachedHealth = (code: string | null | undefined): boolean => ['TOO_MANY_CALLS', 'RUNNER_CLOSED', 'TOKEN_INVALID', 'TOKEN_EXPIRED', 'USER_DISABLED', 'ADMIN_REQUIRED', 'REAUTH_REQUIRED'].includes(code ?? '')
export const readSuccessfulTestHealth = (r: { status?: unknown, checkedAt?: unknown, credentialRevision?: unknown, errorCode?: unknown } | null) =>
  r?.status === 'ok' && isDateTimestamp(r.checkedAt) && Number.isSafeInteger(r.credentialRevision) && r.errorCode === null ? { status: 'ok', checkedAt: r.checkedAt, credentialRevision: r.credentialRevision as number, errorCode: null } : undefined
export async function readTestResponse(response: Response) {
  const result = await response.json()
  if (!response.ok) {
    const raw = result?.error?.code, code = typeof raw === 'string' && Object.hasOwn(errors, raw) ? raw as keyof typeof errors : 'INTERNAL_ERROR'
    const error = { code, message: errors[code].message, next: errors[code].next }
    if (code === 'CSRF_INVALID') return { error }
    const diagnostic = structuredDiagnostic(result?.error?.diagnostic, 'structured')
    return { error, health: { status: 'error', checkedAt: diagnostic?.checkedAt ?? null, errorCode: code, diagnostic } }
  }
  const health = readSuccessfulTestHealth(result); if (!health) throw new Error(); return { health }
}
