import { expect, test } from 'vitest'
import { diagnosticSchema } from '../../shared/api.js'
import { diagnosticCode } from '../../shared/diagnostic.js'
import { retestFields, safeDiagnostic, toolFailure, toolFailureCode } from './diagnostic.js'

const secret = 'CANARY-diagnostic-secret'

test('safeDiagnostic preserves reviewed codes, projects runtime TLS codes, drops invalid fields, and suppresses secrets', () => {
  for (const code of ['ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'SERVICE_UNAVAILABLE', 'EHOSTUNREACH']) {
    const detail = safeDiagnostic({ stage: 'TLS', message: 'CANARY-untrusted', toolCode: code }, [])
    expect(detail).toEqual({ stage: 'TLS', message: 'Details unavailable.', toolCode: code })
    expect(diagnosticSchema.parse(detail)).toEqual(detail)
    expect(diagnosticCode(code)).toBe(code)
  }
  const tlsFields = { toolCode: 'ERR_SSL_WRONG_VERSION_NUMBER', transportCode: 'ERR_SSL_WRONG_VERSION_NUMBER' }
  expect(diagnosticSchema.parse(safeDiagnostic({ stage: 'TLS', message: 'Details unavailable.', ...retestFields(tlsFields, 'runtime') }, [])))
    .toEqual({ stage: 'TLS', message: 'Details unavailable.', ...tlsFields })
  expect(safeDiagnostic({ stage: 'TLS', message: 'Details unavailable.', ...tlsFields }, []))
    .toEqual({ stage: 'TLS', message: 'Details unavailable.' })
  expect(safeDiagnostic({ stage: 'response', message: 'CANARY', providerCode: 'AADSTS12345CANARY', transportCode: 'CANARY', upstreamStatus: 600 }, []))
    .toEqual({ stage: 'response', message: 'Details unavailable.' })
  for (const field of ['message', 'hint', 'host', 'issuer', 'toolCode', 'providerCode']) {
    expect(safeDiagnostic({ stage: 'TLS', message: 'Fail', [field]: secret }, [secret])).toBeUndefined()
  }
  expect(safeDiagnostic({ stage: 'tool run', message: 'x'.repeat(5000) + secret }, [secret])).toBeUndefined()
  const bounded = safeDiagnostic({ stage: 'TLS', message: 'm'.repeat(5000), issuer: 'i'.repeat(5000), toolCode: 'TLS_UNTRUSTED',
    providerCode: 'AADSTS700027', trust: 'untrusted', checkedAt: 123, credentialRevision: 2 }, [])!
  expect(bounded).toEqual({ stage: 'TLS', toolCode: 'TLS_UNTRUSTED', message: 'Details unavailable.', providerCode: 'AADSTS700027', trust: 'untrusted', checkedAt: 123, credentialRevision: 2 })
  expect(Object.values(bounded).filter(v => typeof v === 'string').join('').length).toBeLessThanOrEqual(4096)
})

test('toolFailureCode extracts bounded codes and ignores malformed or prose-embedded codes', () => {
  for (const [text, code] of [
    ['error:\n  code: PERMISSION_DENIED\n  message: CANARY', 'PERMISSION_DENIED'],
    ['error_code: "RATE_LIMITED"', 'RATE_LIMITED'],
    ['message: AADSTS7000215: CANARY', 'AADSTS7000215'],
    ['{"error":{"code":"AUTH_REQUIRED","message":"CANARY"}}', 'AUTH_REQUIRED'],
    ['{"error":"INVALID_RESPONSE","message":"Invalid"}', 'INVALID_RESPONSE'],
  ]) {
    expect(toolFailureCode(text, '')).toBe(code)
    expect(toolFailureCode('', text)).toBe(code)
  }
  for (const bad of ['CANARY with PERMISSION_DENIED inside', 'code: PERMISSION DENIED', `code: ${'A'.repeat(81)}`, '{"error":{"code":42}}', '']) {
    expect(toolFailureCode(bad, '')).toBeUndefined()
  }
})

test('toolFailure validates structured status/provider/transport fields without leaking response text', () => {
  expect(toolFailure('', JSON.stringify({ error: { code: 'SERVICE_UNAVAILABLE', httpStatus: 503 } }), 1).diagnostic?.upstreamStatus).toBe(503)
  expect(toolFailure('', JSON.stringify({ error: { code: 'SERVICE_UNAVAILABLE', httpStatus: 600 } }), 1).diagnostic?.upstreamStatus).toBeUndefined()
  expect(toolFailure('', JSON.stringify({ error: { code: 'AUTH_REQUIRED', providerCode: 'AADSTS700016' } }), 1, 'mg-axi', true).diagnostic?.providerCode).toBe('AADSTS700016')
  expect(toolFailure('', JSON.stringify({ error: { code: 'AUTH_REQUIRED', providerCode: 'PrivateCustomerData' } }), 1, 'mg-axi', true).diagnostic?.providerCode).toBeUndefined()
  expect(toolFailure('', 'code: TRANSPORT_FAILED\nmessage: Failed\nhint: EHOSTUNREACH', 1, 'vectra-axi', true).diagnostic).toMatchObject({ toolCode: 'TRANSPORT_FAILED', transportCode: 'EHOSTUNREACH' })
  expect(toolFailure('', '{"error":{"code":"PERMISSION_DENIED","details":{"status":503}}}', 1, 'hybrid-axi', true).diagnostic?.upstreamStatus).toBe(503)
  expect(toolFailure('code: AUTH_FAILED\nmessage: AADSTS7000222: Rejected', '', 1)).toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { providerCode: 'AADSTS7000222', hint: expect.stringContaining('secret expired') } })
})

test('toolFailure classifies native, TLS, network, auth, contract, and precedence rules without false positives', () => {
  for (const [toolCode, message, code, stage] of [
    ['API_RESPONSE_INVALID', 'Unexpected response', 'UPSTREAM_RESPONSE_INVALID', 'response'],
    ['INVALID_RESPONSE', 'Invalid', 'UPSTREAM_RESPONSE_INVALID', 'response'],
    ['UPSTREAM_ERROR', 'HTTP 500', 'TOOL_FAILED', 'tool run'],
    ['UPSTREAM_ERROR', 'HTTP 401', 'UPSTREAM_AUTH_FAILED', 'authentication'],
    ['UPSTREAM_ERROR', 'socket hang up', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
    ['AUTH_ENDPOINT_NOT_FOUND', '404', 'TOOL_REJECTED_INPUT', 'configuration'],
    ['TRANSPORT_FAILED', 'getaddrinfo ENOTFOUND appliance.test', 'UPSTREAM_NETWORK_FAILED', 'DNS'],
    ['TRANSPORT_FAILED', 'certificate verification failed', 'UPSTREAM_TLS_FAILED', 'TLS'],
    ['AUTH_EXCHANGE_FAILED', 'OAuth credential exchange could not complete', 'UPSTREAM_NETWORK_FAILED', 'token acquisition'],
    ['AUTH_FAILED', 'DNS and TLS error text with ECONNRESET', 'UPSTREAM_AUTH_FAILED', 'authentication'],
    ['UNVERIFIED_API_VERSION', 'ECONNRESET mentioned', 'TOOL_REJECTED_INPUT', 'configuration'],
    ['INVALID_CONFIG', 'profile gave ECONNREFUSED', 'TOOL_REJECTED_INPUT', 'configuration'],
  ]) {
    expect(toolFailure(`code: ${toolCode}\nmessage: ${message}`, '', 1)).toMatchObject({ code, diagnostic: { stage, toolCode } })
  }
  for (const tlsCode of ['CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'SELF_SIGNED_CERT_IN_CHAIN', 'CRL_HAS_EXPIRED']) {
    expect(toolFailure('', `code: ${tlsCode}`, 1)).toMatchObject({ code: 'UPSTREAM_TLS_FAILED', diagnostic: { stage: 'TLS', toolCode: tlsCode } })
  }
  expect(toolFailure('', 'connect ECONNREFUSED 192.0.2.1:443', 1)).toMatchObject({ code: 'UPSTREAM_NETWORK_FAILED', diagnostic: { stage: 'TCP' } })
  expect(toolFailure('', 'getaddrinfo ENOTFOUND appliance.test', 1)).toMatchObject({ code: 'UPSTREAM_NETWORK_FAILED', diagnostic: { stage: 'DNS' } })
  expect(toolFailure('', JSON.stringify({ error: { code: 'UPSTREAM_ERROR', message: 'Rejected', httpStatus: 403 } }), 1)).toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { stage: 'authentication', upstreamStatus: 403 } })
  for (const prose of ['The UniFi Network application rejected the request', 'The Technitium DNS server rejected the zone import', 'Imported 401 devices and 403 clients', 'config loaded but invalid payload']) {
    expect(toolFailure('', prose, 1).code).toBe('TOOL_FAILED')
  }
})
