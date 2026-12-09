import { expect, test } from 'vitest'
import { diagnosticSchema } from '../../shared/api.js'
import { diagnosticCode } from '../../shared/diagnostic.js'
import { retestFields, safeDiagnostic, toolFailure, toolFailureCode } from './diagnostic.js'

const secret = 'CANARY-diagnostic-secret'

test.each(['ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'SERVICE_UNAVAILABLE'])(
  'preserves reviewed diagnostic code %s across projections', code => {
    const detail = safeDiagnostic({ stage: 'TLS', message: 'CANARY-untrusted', toolCode: code }, [])
    expect(detail).toEqual({ stage: 'TLS', message: 'Details unavailable.', toolCode: code })
    expect(diagnosticSchema.parse(detail)).toEqual(detail)
    expect(retestFields({ toolCode: code }).toolCode).toBe(code)
    expect(diagnosticCode(code)).toBe(code)
  })

test.each([
  ['az-axi', 'code: AUTH_FAILED\nmessage: AADSTS7000222: CANARY-response', { providerCode: 'AADSTS7000222' }],
  ['vectra-axi', 'code: TRANSPORT_FAILED\nmessage: CANARY-response\nhint: EHOSTUNREACH', { transportCode: 'EHOSTUNREACH' }],
  ['hybrid-axi', '{"error":{"code":"PERMISSION_DENIED","status":503,"message":"CANARY-response"}}', { upstreamStatus: 503 }],
] as const)('preserves validated %s failure details without response text', (tool, output, fields) => {
  const detail = safeDiagnostic(toolFailure('', output, 1, tool, true).diagnostic, [])
  expect(detail).toMatchObject(fields)
  expect(diagnosticSchema.parse(detail)).toEqual(detail)
  expect(JSON.stringify(detail)).not.toContain('CANARY-response')
})

test.each(['ENETUNREACH', 'EHOSTUNREACH', 'ECONNABORTED', 'EHOSTDOWN', 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION'])(
  'preserves runtime network code %s at the retest boundary', code => {
    expect(retestFields({ toolCode: code, transportCode: code })).toEqual({ toolCode: code, transportCode: code })
    const detail = safeDiagnostic({ stage: 'TCP', message: 'CANARY-response', toolCode: code, transportCode: code }, [])
    expect(detail).toEqual({ stage: 'TCP', message: 'Details unavailable.', toolCode: code, transportCode: code })
    expect(diagnosticSchema.parse(detail)).toEqual(detail)
  })

test('security #423: projects runtime TLS codes in either diagnostic code field', () => {
  const code = 'ERR_SSL_WRONG_VERSION_NUMBER'
  const fields = { toolCode: code, transportCode: code }
  const detail = { stage: 'TLS', message: 'Details unavailable.' } as const
  expect(diagnosticSchema.parse(safeDiagnostic({ ...detail, ...retestFields(fields, 'runtime') }, [])))
    .toEqual({ ...detail, ...fields })
  expect(safeDiagnostic({ ...detail, ...fields }, [])).toEqual(detail)
})

test('drops invalid structured fields', () => {
  expect(safeDiagnostic({ stage: 'response', message: 'CANARY-response', providerCode: 'AADSTS12345CANARY',
    transportCode: 'CANARY', upstreamStatus: 600 }, [])).toEqual({ stage: 'response', message: 'Details unavailable.' })
})

test.each([
  { value: 100, expected: 100 },
  { value: 503, expected: 503 },
  { value: 599, expected: 599 },
  { value: 99, expected: undefined },
  { value: 600, expected: undefined },
  { value: 503.5, expected: undefined },
  { value: '503', expected: undefined },
])('captures only valid structured upstream HTTP status $value', ({ value, expected }) => {
  expect(toolFailure('', JSON.stringify({ error: { code: 'SERVICE_UNAVAILABLE', httpStatus: value } }), 1).diagnostic?.upstreamStatus)
    .toBe(expected)
})

test.each(['long free text '.repeat(100), 'eyJhbGciOiJIUzI1NiJ9.payload.signature', 'CANARY-token-with-hyphens'])(
  'drops unsafe structured provider code %s', providerCode => {
    const failure = toolFailure('', JSON.stringify({ error: { code: 'AUTH_REQUIRED', providerCode } }), 1, 'mg-axi', true)
    expect(failure.diagnostic?.providerCode).toBeUndefined()
  })
test('filters untrusted provider codes and retains Azure codes', () => {
  for (const [providerCode, expected] of [['PrivateCustomerData', undefined], ['AADSTS700016', 'AADSTS700016']]) {
    const failure = toolFailure('', JSON.stringify({ error: { code: 'AUTH_REQUIRED', providerCode } }), 1, 'mg-axi', true)
    expect(failure.diagnostic?.providerCode).toBe(expected)
  }
})

test('retains the Vectra transport cause for retests', () => {
  const failure = toolFailure('', 'code: TRANSPORT_FAILED\nmessage: Request failed\nhint: EHOSTUNREACH', 1, 'vectra-axi', true)
  expect(failure.diagnostic).toMatchObject({ toolCode: 'TRANSPORT_FAILED', transportCode: 'EHOSTUNREACH' })
})
test.each([
  ['error:\n  code: PERMISSION_DENIED\n  status: 403\n  message: Restricted key', 403],
  ['{"error":{"code":"PERMISSION_DENIED","status":429}}', 429],
  ['{"error":{"code":"PERMISSION_DENIED","details":{"status":503}}}', 503],
  ['error:\n  code: PERMISSION_DENIED\n  status: 999\n', undefined],
])('retains a valid Hybrid upstream status', (output, upstreamStatus) => {
  expect(toolFailure('', output, 1, 'hybrid-axi', true).diagnostic?.upstreamStatus).toBe(upstreamStatus)
})
test.each(['message', 'hint', 'host', 'issuer', 'toolCode', 'providerCode'])(
  'drops the whole diagnostic when %s contains a known secret', field => {
    expect(safeDiagnostic({ stage: 'TLS', message: 'Synthetic failure', [field]: secret }, [secret])).toBeUndefined()
  })

test.each(['message', 'hint', 'issuer'])('scans %s beyond the retained diagnostic length', field => {
  expect(safeDiagnostic({ stage: 'tool run', message: 'Synthetic failure', [field]: 'x'.repeat(5000) + secret }, [secret])).toBeUndefined()
  const safe = safeDiagnostic({ stage: 'tool run', message: 'x'.repeat(5000) }, [secret])!
  expect(safe.stage).toBe('tool run')
  expect(safe.message.length).toBeLessThanOrEqual(4096)
})

test('discards untrusted text while preserving structured trust', () => {
  const bounded = safeDiagnostic({ stage: 'TLS', message: 'm'.repeat(5000), hint: 'h'.repeat(5000),
    issuer: 'i'.repeat(5000), host: 'appliance.test', trust: 'self-signed' }, [])!
  expect(bounded).toEqual({ stage: 'TLS', trust: 'self-signed', message: 'Details unavailable.' })
  expect(diagnosticSchema.safeParse(bounded).success).toBe(true)
  expect(Object.values(bounded).join('').length).toBeLessThanOrEqual(4096)
})

test.each([
  ['error:\n  code: PERMISSION_DENIED\n  message: CANARY-message\nhelp[1]: CANARY-help', 'PERMISSION_DENIED'],
  ['code: AUTH_FAILED\nmessage: CANARY-message', 'AUTH_FAILED'],
  ['error_code: "RATE_LIMITED"', 'RATE_LIMITED'],
  ["code: 'ACCESS_DENIED'", 'ACCESS_DENIED'],
  ['message: AADSTS7000215: CANARY-message', 'AADSTS7000215'],
  ['{"error":{"code":"AUTH_REQUIRED","message":"CANARY-message"}}', 'AUTH_REQUIRED'],
  ['{"error":"INVALID_RESPONSE","message":"Invalid account response"}', 'INVALID_RESPONSE'],
  ['error: INVALID_RESPONSE\nmessage: Invalid account response', 'INVALID_RESPONSE'],
])('extracts only the bounded failure code from %s', (text, code) => {
  expect(toolFailureCode(text, '')).toBe(code)
  expect(toolFailureCode('', text)).toBe(code)
})

test.each([
  'CANARY-message with PERMISSION_DENIED inside',
  'message: PERMISSION_DENIED',
  'help[1]: PERMISSION_DENIED',
  'code: PERMISSION DENIED',
  'code: PERMISSION-DENIED',
  `code: ${'A'.repeat(81)}`,
  'code:',
  '{"error":{"code":"PERMISSION DENIED"}}',
  `{"error":{"code":"${'A'.repeat(81)}"}}`,
  '{"error":{"code":42}}',
  '{"error":"PERMISSION DENIED"}',
  `{"error":"${'A'.repeat(81)}"}`,
  '',
])('stores nothing for output without a recognizable code: %s', text => {
  expect(toolFailureCode(text, '')).toBeUndefined()
})

test('preserves emitted provider and tool codes with mapped advice', () => {
  expect(toolFailure('code: AUTH_FAILED\nmessage: AADSTS7000222: Rejected', '', 1)).toMatchObject({
    code: 'UPSTREAM_AUTH_FAILED', diagnostic: { toolCode: 'AUTH_FAILED', providerCode: 'AADSTS7000222',
      hint: expect.stringContaining('secret expired') },
  })
})

test.each(['stdout', 'stderr'].flatMap(stream => [
  '{"error":"INVALID_RESPONSE","message":"Invalid account response"}',
  'error: INVALID_RESPONSE\nmessage: Invalid account response',
].map(text => ({ stream, text }))))('classifies Shodan scalar errors on $stream (r3)', ({ stream, text }) => {
  expect(toolFailure(stream === 'stdout' ? text : '', stream === 'stderr' ? text : '', 1, 'shodan-axi'))
    .toMatchObject({ code: 'UPSTREAM_RESPONSE_INVALID', diagnostic: { stage: 'response', toolCode: 'INVALID_RESPONSE' } })
})

test.each(['message', 'issuer'] as const)('retains structured context when %s exceeds the diagnostic budget', field => {
  const detail = { stage: 'TLS' as const, message: 'Certificate verification failed', hint: 'Check the trusted CA',
    issuer: 'CN=synthetic issuer', [field]: 'x'.repeat(5000), host: 'appliance.test',
    toolCode: 'TLS_UNTRUSTED', providerCode: 'AADSTS700027', trust: 'untrusted' as const,
    checkedAt: 123, credentialRevision: 2 }
  const bounded = safeDiagnostic(detail, [])!
  expect(bounded).toEqual({ stage: 'TLS', toolCode: 'TLS_UNTRUSTED', message: 'Details unavailable.',
    providerCode: 'AADSTS700027', trust: 'untrusted', checkedAt: 123, credentialRevision: 2 })
  expect(diagnosticSchema.safeParse(bounded).success).toBe(true)
  expect(Object.values(bounded).filter(value => typeof value === 'string').join('').length).toBeLessThanOrEqual(4096)
  expect(safeDiagnostic(Object.fromEntries(Object.entries(detail).reverse()) as typeof detail, [])).toEqual(bounded)
})

test.each([
  ['API_RESPONSE_INVALID', 'Unexpected response', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['AUTH_RESPONSE_INVALID', 'Token response does not match the documented schema', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['AUTH_RESPONSE_INVALID', 'Unexpected response with dnsHostName sessionTimeout unauthorizedCount', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['RESPONSE_INVALID', 'Invalid email detail response ($.responseData[0].entityPayload.subject: object)', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['MALFORMED_RESPONSE', 'Unexpected response', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['INVALID_RESPONSE', 'Unexpected response', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['UPSTREAM_ERROR', 'the Falcon token response carried no access token', 'TOOL_FAILED', 'tool run'],
  ['UPSTREAM_ERROR', 'HTTP 500', 'TOOL_FAILED', 'tool run'],
  ['UPSTREAM_ERROR', 'Request rejected (400)', 'TOOL_FAILED', 'tool run'],
  ['UPSTREAM_ERROR', 'RTR execution interrupted', 'TOOL_FAILED', 'tool run'],
  ['UPSTREAM_ERROR', 'HTTP 401', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['UPSTREAM_ERROR', 'HTTP 403', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['UPSTREAM_ERROR', 'socket hang up', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
  ['PROTOCOL_ERROR', 'the directory returned a malformed userAccountControl attribute', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['AUTH_ENDPOINT_NOT_FOUND', 'Token endpoint returned 404', 'TOOL_REJECTED_INPUT', 'configuration'],
  ['SERVER_UNREACHABLE', 'could not connect to the directory', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
  ['OPERATION_TIMEOUT', 'the operation deadline elapsed', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
  ['TRANSPORT_FAILED', 'ENETUNREACH', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
  ['TRANSPORT_FAILED', 'EHOSTUNREACH', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
  ['TRANSPORT_FAILED', 'response terminated before completion', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
  ['TRANSPORT_FAILED', 'getaddrinfo ENOTFOUND appliance.test', 'UPSTREAM_NETWORK_FAILED', 'DNS'],
  ['TRANSPORT_FAILED', 'certificate verification failed', 'UPSTREAM_TLS_FAILED', 'TLS'],
  ['AUTH_EXCHANGE_FAILED', 'OAuth credential exchange could not complete', 'UPSTREAM_NETWORK_FAILED', 'token acquisition'],
  ['AUTH_EXCHANGE_FAILED', 'OAuth credential exchange failed', 'TOOL_FAILED', 'token acquisition'],
  ['AUTH_FAILED', 'OAuth client credentials were rejected', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['ACCESS_DENIED', 'API access was denied', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['AUTH_EXPIRED', 'API credential has expired', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['AUTH_REQUIRED', 'The profile secret reference is unset or empty', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['PASSWORD_EXPIRED', 'password expired', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['ACCOUNT_DISABLED', 'account disabled', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['ACCOUNT_EXPIRED', 'account expired', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['ACCOUNT_LOCKED', 'account locked out', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['INSUFFICIENT_ACCESS', 'the bound identity is not permitted to read this', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['STRONGER_AUTH_REQUIRED', 'the server requires a stronger or encrypted bind', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['GSSAPI_CREDENTIAL_UNAVAILABLE', 'no usable ambient credential', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['GSSAPI_NEGOTIATION_FAILED', 'GSSAPI protected LDAP transport failed', 'UPSTREAM_AUTH_FAILED', 'authentication'],
])('classifies native %s output on either stream', (toolCode, message, code, stage) => {
  const text = `code: ${toolCode}\nmessage: ${message}`
  expect(toolFailure(text, '', 1)).toMatchObject({ code, diagnostic: { stage, toolCode, message: text } })
  expect(toolFailure('', text, 1)).toMatchObject({ code, diagnostic: { stage, toolCode, message: text } })
  const json = JSON.stringify({ error: { code: toolCode, message } })
  expect(toolFailure(json, '', 1)).toMatchObject({ code, diagnostic: { stage, toolCode, message: json } })
  expect(toolFailure('', json, 1)).toMatchObject({ code, diagnostic: { stage, toolCode, message: json } })
})

test('preserves redacted response diagnostics without changing secret suppression', () => {
  const text = 'code: API_RESPONSE_INVALID\nmessage: Unexpected response: [REDACTED]\nhint: Check the service endpoint.'
  const failure = toolFailure(text, '', 1)
  expect(safeDiagnostic(failure.diagnostic, [secret])).toEqual({ stage: 'response',
    toolCode: 'API_RESPONSE_INVALID', message: 'Details unavailable.' })
  expect(safeDiagnostic(toolFailure(`${text}\n${secret}`, '', 1).diagnostic, [secret])).toBeUndefined()
})

test.each([
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_GET_ISSUER_CERT', 'CERT_NOT_YET_VALID',
  'CERT_HAS_EXPIRED', 'CERTIFICATE_VERIFY_FAILED', 'ERR_TLS_CERT_ALTNAME_INVALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'INVALID_CA', 'PATH_LENGTH_EXCEEDED', 'HOSTNAME_MISMATCH', 'INVALID_PURPOSE',
  'CRL_NOT_YET_VALID', 'CRL_HAS_EXPIRED', 'CRL_SIGNATURE_FAILURE', 'UNABLE_TO_GET_CRL',
  'ERROR_IN_CRL_LAST_UPDATE_FIELD', 'ERROR_IN_CRL_NEXT_UPDATE_FIELD',
  'UNABLE_TO_DECRYPT_CRL_SIGNATURE', 'UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY',
])('classifies tool certificate failure %s as TLS', code => {
  expect(toolFailure('', `code: ${code}`, 1)).toMatchObject({
    code: 'UPSTREAM_TLS_FAILED', diagnostic: { stage: 'TLS', toolCode: code },
  })
})

test.each([
  ['Application authentication failed for the configured identity; no user or device-code fallback was attempted', 'token acquisition'],
  ['Graph rejected the credential for users.list (401)', 'authentication'],
])('keeps the Graph failure stage for %s', (message, stage) => {
  const text = `code: AUTH_REQUIRED\nmessage: ${message}`
  expect(toolFailure(text, '', 1, 'mg-axi')).toMatchObject({
    code: 'UPSTREAM_AUTH_FAILED', diagnostic: { stage, toolCode: 'AUTH_REQUIRED', message: text },
  })
})

const unverifiedMessage = 'Unknown Network application version. Select a shipped apiContract in the profile for read-only investigation.'

test('classifies UNVERIFIED_API_VERSION as a contract diagnostic and keeps toolCode through the saved diagnostic', () => {
  const failure = toolFailure('', `code: UNVERIFIED_API_VERSION\nmessage: ${unverifiedMessage}`, 1, 'unifi-axi')
  expect(failure).toMatchObject({ code: 'TOOL_REJECTED_INPUT', diagnostic: { stage: 'configuration', toolCode: 'UNVERIFIED_API_VERSION' } })
  const saved = safeDiagnostic(failure.diagnostic, [])
  expect(saved).toEqual({ stage: 'configuration', message: 'Details unavailable.', toolCode: 'UNVERIFIED_API_VERSION' })
  expect(diagnosticSchema.parse(saved)).toEqual(saved)
  expect(retestFields({ toolCode: 'UNVERIFIED_API_VERSION' }).toolCode).toBe('UNVERIFIED_API_VERSION')
})

test.each([
  'The UniFi Network application rejected the request',
  'Network application version is not supported',
])('does not classify a message that only mentions a product name as a network failure: %s', message => {
  expect(toolFailure('', message, 1).code).toBe('TOOL_FAILED')
})

test.each([
  ['connect ECONNREFUSED 192.0.2.1:443', 'TCP'],
  ['connect ETIMEDOUT 192.0.2.1:443', 'TCP'],
  ['read ECONNRESET', 'TCP'],
  ['connection reset by peer', 'TCP'],
  ['connect EHOSTUNREACH 192.0.2.1:443', 'TCP'],
  ['getaddrinfo ENOTFOUND appliance.test', 'DNS'],
])('still classifies the genuine network error %s as a network failure', (message, stage) => {
  expect(toolFailure('', message, 1)).toMatchObject({ code: 'UPSTREAM_NETWORK_FAILED', diagnostic: { stage } })
})

test.each([
  ['DNS record sync failed', 'The Technitium DNS server rejected the zone import'],
  ['TLS setting mention', 'TLS profile has an error in its description field'],
  ['bare timeout word', 'The request timed out waiting for the operator to confirm'],
  ['bare status number', 'Imported 401 devices and 403 clients'],
  ['bare forbidden word', 'A forbidden character was found in the name'],
])('does not classify bare words as a network, TLS or auth failure: %s', (_name, message) => {
  expect(toolFailure('', message, 1).code).toBe('TOOL_FAILED')
})

test.each([
  ['AUTH_FAILED', 'DNS and TLS error text with timed out and ECONNRESET', 'UPSTREAM_AUTH_FAILED', 'authentication'],
  ['API_RESPONSE_INVALID', 'ECONNREFUSED mentioned in the payload', 'UPSTREAM_RESPONSE_INVALID', 'response'],
  ['UNVERIFIED_API_VERSION', 'ECONNRESET and certificate verification mentioned', 'TOOL_REJECTED_INPUT', 'configuration'],
])('structured tool code %s takes precedence over message text', (toolCode, message, code, stage) => {
  expect(toolFailure('', `code: ${toolCode}\nmessage: ${message}`, 1)).toMatchObject({ code, diagnostic: { stage, toolCode } })
})

test('keeps UNVERIFIED_API_VERSION as toolCode on the credential retest path', () => {
  const failure = toolFailure('', `code: UNVERIFIED_API_VERSION\nmessage: ${unverifiedMessage}`, 1, 'unifi-axi', true)
  expect(failure).toMatchObject({ code: 'TOOL_REJECTED_INPUT', diagnostic: { stage: 'configuration', toolCode: 'UNVERIFIED_API_VERSION' } })
})

test('structured INVALID_CONFIG takes precedence over transport text', () => {
  expect(toolFailure('', 'code: INVALID_CONFIG\nmessage: profile points at a host that gave ECONNREFUSED', 1))
    .toMatchObject({ code: 'TOOL_REJECTED_INPUT', diagnostic: { stage: 'configuration', toolCode: 'INVALID_CONFIG' } })
})

test.each([401, 403])('classifies a structured upstream HTTP status %i as authentication', status => {
  expect(toolFailure('', JSON.stringify({ error: { code: 'UPSTREAM_ERROR', message: 'Request rejected', httpStatus: status } }), 1))
    .toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { stage: 'authentication', upstreamStatus: status } })
})

test('text naming config and invalid without a configuration code is not classified as configuration', () => {
  expect(toolFailure('', 'message: config loaded but the upstream sent an invalid payload', 1))
    .toMatchObject({ code: 'TOOL_FAILED', diagnostic: { stage: 'tool run' } })
})
