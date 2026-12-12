import { constants, verify, X509Certificate } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { createTestCertificates } from '../../../test/fake-service/certificates.js'
import { FakeTokenTransport, azureTestEndpoint as endpoint, azureTestTenant as tenantId,
  azureTestToken as accessToken } from '../../../test/fixtures/azure-token-transport.js'
import { ArtiumError, errorResponse } from '../../shared/errors.js'
import { SecretScanner } from '../runner/scan.js'
import { azureAudiences, azureCredentialSchema, mintAzureToken } from './azure-tokens.js'
import type { AzureCredential, AzureResource } from './azure-tokens.js'

const clientId = '22222222-2222-4222-8222-222222222222'
const secretCredential = { tenantId, clientId, auth: 'secret', clientSecret: 'CANARY-AZURE-CLIENT-SECRET' } as const

describe('Azure token authentication', () => {
  let directory: string
  let certificate: X509Certificate
  let certificateCredential: AzureCredential

  beforeAll(() => {
    directory = mkdtempSync(join(tmpdir(), 'artium-azure-auth-'))
    createTestCertificates(directory, ['azure.synthetic.invalid'])
    certificate = new X509Certificate(readFileSync(join(directory, 'server.crt')))
    certificateCredential = { tenantId, clientId, auth: 'certificate',
      privateKey: readFileSync(join(directory, 'server.key'), 'utf8'),
      thumbprintSha256: certificate.fingerprint256.replaceAll(':', '') }
  })
  afterAll(() => { rmSync(directory, { recursive: true, force: true }) })

  it('mints secret and PS256 certificate tokens, signs assertions, and scans secrets', async () => {
    const net1 = new FakeTokenTransport()
    const r1 = await mintAzureToken(secretCredential, 'arm', net1)
    expect(r1).toMatchObject({ accessToken, secrets: [secretCredential.clientSecret, accessToken] })
    expect(r1.expiresAt).toBeGreaterThan(Date.now() + 3500_000)
    expect(Object.fromEntries(net1.requests[0].form)).toMatchObject({ client_id: clientId, client_secret: secretCredential.clientSecret })

    const net2 = new FakeTokenTransport()
    const r2 = await mintAzureToken(certificateCredential, 'graph', net2)
    const assertion = net2.requests[0].form.get('client_assertion')!
    const [header, payload, signature] = assertion.split('.')
    expect(JSON.parse(Buffer.from(header, 'base64url').toString())).toMatchObject({ alg: 'PS256',
      'x5t#S256': Buffer.from(certificate.fingerprint256.replaceAll(':', ''), 'hex').toString('base64url') })
    expect(JSON.parse(Buffer.from(payload, 'base64url').toString())).toMatchObject({ iss: clientId, sub: clientId, aud: endpoint })
    expect(verify('sha256', Buffer.from(`${header}.${payload}`), { key: certificate.publicKey,
      padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(signature, 'base64url'))).toBe(true)
    expect(new SecretScanner(r2.secrets).scan('stdout', Buffer.from(assertion))).toBe(true)
  })

  it('rejects unusable keys, malformed credentials, and unknown resources before any network call', async () => {
    const net = new FakeTokenTransport()
    await expect(mintAzureToken({ ...certificateCredential, privateKey: 'CANARY-INVALID' }, 'arm', net)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
    for (const bad of [
      { ...secretCredential, clientSecret: '' }, { ...secretCredential, tenantId: '../common' },
      { ...secretCredential, privateKey: 'CANARY-MIXED' },
      { tenantId, clientId, auth: 'certificate', privateKey: 'CANARY-KEY', thumbprintSha256: 'invalid' },
    ]) {
      expect(azureCredentialSchema.safeParse(bad).success).toBe(false)
      await expect(mintAzureToken(bad, 'arm', net)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
    }
    await expect(mintAzureToken(secretCredential, 'custom' as AzureResource, net)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
    expect(net.requests).toHaveLength(0)
    for (const [resource, scope] of [
      ['arm', 'https://management.azure.com//.default'], ['logs', 'https://api.loganalytics.io/.default'],
      ['graph', 'https://graph.microsoft.com/.default'], ['devops', '499b84ac-1321-427f-aa17-267ca6975798/.default'],
    ] as const) {
      const n = new FakeTokenTransport()
      await mintAzureToken(secretCredential, resource, n)
      expect(n.requests.map(r => r.form.get('scope'))).toEqual([scope])
    }
    expect(Object.keys(azureAudiences)).toEqual(['arm', 'logs', 'graph', 'storage', 'vault', 'registry', 'devops'])
  })

  it('hides provider bodies/assertions, drops secret-matching toolCodes, and classifies HTTP/transport/TLS failures', async () => {
    const net = new FakeTokenTransport()
    net.status = 400
    net.response = { error: 'invalid_client', error_description: `AADSTS7000215: ${secretCredential.clientSecret} CANARY-RAW` }
    const authErr = await mintAzureToken(secretCredential, 'arm', net).catch(e => e) as ArtiumError
    expect(authErr).toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { toolCode: 'AADSTS7000215', message: 'Details unavailable.' } })
    expect(JSON.stringify(authErr)).not.toMatch(/CANARY-RAW|CANARY-AZURE/)
    expect(errorResponse(authErr, 'r')).not.toHaveProperty('error.diagnostic')

    net.status = 503
    net.response = { error: 'temporarily_unavailable' }
    const dropped = await mintAzureToken({ ...secretCredential, clientSecret: 'temporarily_unavailable' }, 'arm', net).catch(e => e) as ArtiumError
    expect(dropped).toMatchObject({ code: 'TOOL_FAILED', diagnostic: undefined })

    for (const [causeCode, expectedCode] of [
      ['EHOSTUNREACH', 'UPSTREAM_NETWORK_FAILED'], ['ERR_TLS_HANDSHAKE_TIMEOUT', 'UPSTREAM_TLS_FAILED'],
      ['CERTIFICATE_PIN_MISMATCH', 'UPSTREAM_TLS_FAILED'], ['CERT_HAS_EXPIRED', 'UPSTREAM_TLS_FAILED'],
    ] as const) {
      const n = new FakeTokenTransport()
      n.sendPostRequestAsync = async () => { throw new Error(`-----BEGIN CERTIFICATE----- ${secretCredential.clientSecret}`, { cause: { code: causeCode } }) }
      const err = await mintAzureToken(secretCredential, 'arm', n).catch(e => e as ArtiumError)
      expect(err).toMatchObject({ code: expectedCode, diagnostic: { toolCode: causeCode, message: 'Details unavailable.' } })
      expect(JSON.stringify(err)).not.toMatch(/CANARY|BEGIN CERTIFICATE/)
    }

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, opts) => {
      if (opts?.method === 'POST') return new Response(`<html>${secretCredential.clientSecret}</html>`, { status: 503 })
      const r = await net.sendGetRequestAsync(String(input))
      return Response.json(r.body, { status: r.status })
    })
    try {
      const e = await mintAzureToken(secretCredential, 'arm', undefined, new AbortController().signal).catch(err => err as ArtiumError)
      expect(e).toMatchObject({ code: 'TOOL_FAILED' })
      expect(JSON.stringify(e)).not.toContain(secretCredential.clientSecret)
    } finally { fetchSpy.mockRestore() }
  })
})
