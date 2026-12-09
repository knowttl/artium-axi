import { ArtiumError, runtimeTlsDiagnostic, type Diagnostic, type ErrorCode } from '../../shared/errors.js'
import { SecretScanner } from '../runner/scan.js'
import type { ToolName } from '../store/credential-store.js'
import { constants } from 'node:os'
import { authToolCodes, configurationToolCodes, networkToolCodes, responseInvalidToolCodes, structuredDiagnostic, validDiagnosticCode, validStructuredDiagnosticCode, type StructuredDiagnostic } from '../../shared/diagnostic.js'
export { retestCodes } from '../../shared/diagnostic.js'

export function retestFields(detail: { toolCode?: unknown, transportCode?: unknown, providerCode?: unknown, upstreamStatus?: unknown } | undefined,
  source?: 'runtime') {
  const status = detail?.upstreamStatus
  const validCode = source === 'runtime' ? validStructuredDiagnosticCode : validDiagnosticCode
  return {
    ...(validCode(detail?.toolCode) ? { toolCode: detail.toolCode } : {}),
    ...(validCode(detail?.transportCode) ? { transportCode: detail.transportCode } : {}),
    ...(source === 'runtime' ? { [runtimeTlsDiagnostic]: true as const } : {}),
    ...(typeof detail?.providerCode === 'string' && /^AADSTS\d{4,8}$/.test(detail.providerCode) ? { providerCode: detail.providerCode } : {}),
    ...(typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 599 ? { upstreamStatus: status } : {}),
  }
}
export const certificateErrorCodePattern = new RegExp(`\\b(?:${[
  'CERT_NOT_YET_VALID', 'CERT_HAS_EXPIRED', 'CERT_REVOKED', 'CERT_CHAIN_TOO_LONG',
  'CERT_UNTRUSTED', 'CERT_REJECTED', 'CERT_SIGNATURE_FAILURE', 'CERTIFICATE_VERIFY_FAILED',
  'CERTIFICATE_PIN_MISMATCH',
  'CRL_NOT_YET_VALID', 'CRL_HAS_EXPIRED', 'CRL_SIGNATURE_FAILURE',
  'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_GET_CRL',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_DECRYPT_CERT_SIGNATURE',
  'UNABLE_TO_DECRYPT_CRL_SIGNATURE', 'UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY',
  'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'ERR_TLS_CERT_ALTNAME_INVALID',
  'INVALID_CA', 'PATH_LENGTH_EXCEEDED', 'HOSTNAME_MISMATCH', 'INVALID_PURPOSE',
  'ERROR_IN_CERT_NOT_BEFORE_FIELD', 'ERROR_IN_CERT_NOT_AFTER_FIELD',
  'ERROR_IN_CRL_LAST_UPDATE_FIELD', 'ERROR_IN_CRL_NEXT_UPDATE_FIELD',
].join('|')})\\b`)
export const azureAdvice: Record<string, string> = {
  AADSTS7000215: 'The client secret is invalid. Save the secret value, then test again.',
  AADSTS7000222: 'The client secret expired. Create and save a replacement secret.',
  AADSTS700016: 'The application was not found in the tenant. Check tenantId and clientId.',
  AADSTS90002: 'The tenant was not found. Check tenantId.',
  AADSTS700027: 'The client certificate signature was rejected. Check the registered certificate and matching private key.',
}

export function safeDiagnostic(detail: Diagnostic | undefined, secrets: readonly string[]):
  (StructuredDiagnostic & Pick<Diagnostic, typeof runtimeTlsDiagnostic>) | undefined {
  if (!detail || new SecretScanner(secrets.filter(Boolean)).scan('stderr', Buffer.from(JSON.stringify(detail)))) return
  const safe = structuredDiagnostic(detail)
  return safe && detail[runtimeTlsDiagnostic] && [safe.toolCode, safe.transportCode].some(code => code && !validDiagnosticCode(code))
    ? { ...safe, [runtimeTlsDiagnostic]: true } : safe
}

export function diagnosticError(code: ErrorCode, detail: Diagnostic): ArtiumError {
  const error = new ArtiumError(code)
  error.diagnostic = detail
  return error
}

// Persist only a bounded code token, never surrounding message or help text.
// Keep parsing shared so normal managed runs and health diagnostics recognize the same code.
export function toolFailureCode(stdout: string, stderr: string): string | undefined {
  for (const stream of [stderr, stdout]) {
    try {
      const error: unknown = JSON.parse(stream)?.error
      const code: unknown = typeof error === 'string' ? error : (error as { code?: unknown } | null)?.code
      const validated = typeof code === 'string' && /^[A-Za-z][A-Za-z0-9_]{0,79}$/.test(code) ? code : undefined
      if (validated) return validated
    } catch {}
  }
  const text = [stderr, stdout].filter(Boolean).join('\n')
  return /^\s*(?:code|error_code|error):\s*["']?([A-Za-z][A-Za-z0-9_]{0,79})["']?\s*$/mi.exec(text)?.[1]
    ?? /\bAADSTS\d{4,8}\b/.exec(text)?.[0]
}

const tlsSignaturePattern = /\bERR_(?:TLS|SSL)_|\bTLS handshake|\bSSL routines|certificate verification/i
const dnsSignaturePattern = /\b(?:ENOTFOUND|EAI_AGAIN)\b|\bgetaddrinfo\b/
const networkSignaturePattern = /\b(?:ECONNREFUSED|ECONNRESET|ECONNABORTED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH)\b|connection reset|socket hang up|fetch failed/i
const authSignaturePattern = /\bAADSTS\d{4,8}\b|\b(?:invalid_client|AuthenticationError|InvalidAuthenticationToken|UNAUTHORIZED|FORBIDDEN)\b|invalid.credentials|invalid password|invalidCredentials|(?:\bHTTP\s*|\bstatus[:=]?\s*|\()(?:401|403)\b/
const configSignaturePattern = /\bINVALID_(?:INPUT|CONFIG|ARGUMENT)\b|cannot be combined|unknown (?:flag|option)|required field/i

function includesCode(codes: readonly string[], value: string | undefined): boolean {
  return value !== undefined && codes.includes(value)
}

function classifyToolCode(toolCode: string | undefined, tool: ToolName | undefined, text: string): { code: ErrorCode, stage: Diagnostic['stage'] } | undefined {
  if (includesCode(responseInvalidToolCodes, toolCode)) return { code: 'UPSTREAM_RESPONSE_INVALID', stage: 'response' }
  if (includesCode(configurationToolCodes, toolCode)) return { code: 'TOOL_REJECTED_INPUT', stage: 'configuration' }
  if (includesCode(authToolCodes, toolCode)) {
    return { code: 'UPSTREAM_AUTH_FAILED',
      stage: tool === 'mg-axi' && toolCode === 'AUTH_REQUIRED' && !/\b401\b/.test(text) ? 'token acquisition' : 'authentication' }
  }
}

export function toolFailure(stdout: string, stderr: string, exitCode: number, tool?: ToolName, retest = false): ArtiumError {
  const text = [stderr, stdout].filter(Boolean).join('\n')
  let upstreamStatus: number | undefined
  let providerCode: string | undefined
  for (const stream of [stderr, stdout]) {
    try {
      const error = JSON.parse(stream)?.error
      const fields = retestFields({ providerCode: ['az-axi', 'mg-axi', 'ado-axi'].includes(tool ?? '') ? error?.providerCode : undefined,
        upstreamStatus: error?.httpStatus ?? error?.details?.httpStatus ?? error?.upstreamStatus ?? (tool === 'hybrid-axi' ? error?.status ?? error?.details?.status : undefined) })
      upstreamStatus ??= fields.upstreamStatus
      providerCode ??= fields.providerCode
    } catch {}
  }
  if (tool === 'hybrid-axi' && upstreamStatus === undefined) {
    const status = /^\s*status:\s*(\d{3})\s*$/mi.exec(text)?.[1]
    upstreamStatus = retestFields({ upstreamStatus: status === undefined ? undefined : Number(status) }).upstreamStatus
  }
  const toolCode = toolFailureCode(stdout, stderr)
  if (!tool || ['az-axi', 'mg-axi', 'ado-axi'].includes(tool)) providerCode ??= /\bAADSTS\d{4,8}\b/.exec(text)?.[0]
  const hint = /^\s*(?:hint|next):\s*(.+)$/mi.exec(text)?.[1] ?? (providerCode ? azureAdvice[providerCode] : undefined)
  const message = text.trim() || `Tool exited with status ${exitCode}.`
  let code: ErrorCode = 'TOOL_FAILED'
  let stage: Diagnostic['stage'] = 'tool run'
  const structured = classifyToolCode(toolCode, tool, text)
  if (structured) {
    code = structured.code; stage = structured.stage
  } else if (toolCode === 'AUTH_EXCHANGE_FAILED') {
    stage = 'token acquisition'
    if (/OAuth credential exchange could not complete/.test(text)) code = 'UPSTREAM_NETWORK_FAILED'
  } else if (toolCode === 'TLS_UNTRUSTED' || certificateErrorCodePattern.test(text) || tlsSignaturePattern.test(text)) {
    code = 'UPSTREAM_TLS_FAILED'; stage = 'TLS'
  } else if (dnsSignaturePattern.test(text)) {
    code = 'UPSTREAM_NETWORK_FAILED'; stage = 'DNS'
  } else if (includesCode(networkToolCodes, toolCode) || networkSignaturePattern.test(text)) {
    code = 'UPSTREAM_NETWORK_FAILED'; stage = 'TCP'
  } else if (authSignaturePattern.test(text) || upstreamStatus === 401 || upstreamStatus === 403) {
    code = 'UPSTREAM_AUTH_FAILED'; stage = 'authentication'
  } else if (exitCode === 2 || configSignaturePattern.test(text)) {
    code = 'TOOL_REJECTED_INPUT'; stage = 'configuration'
  }
  const transportCode = tool === 'vectra-axi' && toolCode === 'TRANSPORT_FAILED' && hint && Object.hasOwn(constants.errno, hint) ? hint : undefined
  const retestToolCodes: Partial<Record<ToolName, readonly string[]>> = {
    'vectra-axi': ['TRANSPORT_FAILED'], 'falcon-axi': ['AUTH_REQUIRED', 'SERVICE_UNAVAILABLE'],
    'mg-axi': ['AUTH_REQUIRED', 'AUTH_FAILED'], 'az-axi': ['AUTH_REQUIRED', 'AUTH_FAILED'], 'ado-axi': ['AUTH_REQUIRED', 'AUTH_FAILED'],
  }
  const retainedCode = retest && !retestToolCodes[tool!]?.includes(toolCode ?? '') && !includesCode(configurationToolCodes, toolCode) ? undefined : toolCode
  return diagnosticError(code, { stage, message, ...(retainedCode ? { toolCode: retainedCode } : {}), ...retestFields({ providerCode, upstreamStatus, transportCode }), ...(hint ? { hint } : {}) })
}
