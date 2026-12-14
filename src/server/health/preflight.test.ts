import { execFileSync } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer, createSecureContext, getCACertificates, setDefaultCACertificates, TLSSocket } from 'node:tls'
import { createServer as createTcpServer, type Socket } from 'node:net'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { createTestCertificates } from '../../../test/fake-service/certificates.js'
import { preflight, preflightEndpoint } from './preflight.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { installTrustedCa, loadTrustedCa } from '../trusted-ca.js'

const dns = vi.hoisted(() => ({ lookup: vi.fn() }))
vi.mock('node:dns/promises', async importOriginal => {
  const original = await importOriginal<typeof import('node:dns/promises')>()
  return { ...original, lookup: dns.lookup.mockImplementation(original.lookup) }
})

let directory: string
beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-preflight-'))
  createTestCertificates(directory, ['localhost'])
  mkdirSync(join(directory, 'extra'))
  createTestCertificates(join(directory, 'extra'), ['extra.synthetic.invalid'])
  writeFileSync(join(directory, 'self-signed.cnf'), '[server]\nsubjectAltName=DNS:localhost,DNS:extra.synthetic.invalid,IP:127.0.0.2,IP:::2\nbasicConstraints=CA:FALSE\n')
  execFileSync('openssl', ['ca', '-batch', '-notext', '-rand_serial', '-selfsign', '-config', 'authority.cnf',
    '-keyfile', 'server.key', '-subj', '/CN=synthetic-self-signed', '-extfile', 'self-signed.cnf', '-extensions', 'server',
    '-in', 'server.csr', '-out', 'self-signed.crt', '-startdate', '20200101000000Z', '-enddate', '20991231235959Z'], { cwd: directory, stdio: 'pipe' })
  execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=synthetic-leaf', '-keyout', 'invalid-ca.key', '-out', 'invalid-ca.csr'], { cwd: directory, stdio: 'pipe' })
  execFileSync('openssl', ['ca', '-batch', '-notext', '-rand_serial', '-config', 'authority.cnf',
    '-cert', 'server.crt', '-keyfile', 'server.key', '-extensions', 'server',
    '-in', 'invalid-ca.csr', '-out', 'invalid-ca.crt', '-startdate', '20200101000000Z', '-enddate', '20991231235959Z'], { cwd: directory, stdio: 'pipe' })
})
afterAll(() => rmSync(directory, { recursive: true, force: true }))

test('toolEndpoints maps regions/origins and preflight verifies UniFi connectAddress & Proxmox pins', async () => {
  expect(toolEndpoints('falcon-axi', { region: 'us-2' }).map(u => u.href)).toEqual(['https://api.us-2.crowdstrike.com/'])
  expect(toolEndpoints('falcon-axi', { region: 'us-gov-2' }).map(u => u.href)).toEqual(['https://api.us-gov-2.crowdstrike.mil/'])
  expect(toolEndpoints('az-axi', {}).map(u => u.href)).toEqual(['https://login.microsoftonline.com/', 'https://management.azure.com/', 'https://graph.microsoft.com/', 'https://api.loganalytics.io/'])

  const pem = readFileSync(join(directory, 'self-signed.crt'), 'utf8')
  const fp = new X509Certificate(pem).fingerprint256.replaceAll(':', '')
  const server = createServer({ key: readFileSync(join(directory, 'server.key')), cert: pem })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const port = (server.address() as { port: number }).port
  try {
    await expect(preflight('unifi-axi', { origin: `https://127.0.0.2:${port}`, tls: { connectAddress: '127.0.0.1', trustedCertificatePem: pem, peerFingerprintSha256: fp } })).resolves.toBeUndefined()
    await expect(preflight('unifi-axi', { origin: `https://extra.synthetic.invalid:${port}`, tls: { connectAddress: '127.0.0.1', trustedCertificatePem: pem, peerFingerprintSha256: '0'.repeat(64) } }))
      .rejects.toMatchObject({ code: 'UPSTREAM_TLS_FAILED', diagnostic: { toolCode: 'CERTIFICATE_PIN_MISMATCH' } })
    await expect(preflight('proxmox-axi', { origin: `https://127.0.0.1:${port}`, certificatePin: { origin: `https://127.0.0.1:${port}`, replaceHostname: true, sha256: fp } })).resolves.toBeUndefined()
    await expect(preflight('proxmox-axi', { origin: `https://127.0.0.1:${port}`, certificatePin: { origin: `https://127.0.0.1:${port}`, replaceHostname: false, sha256: fp } }))
      .rejects.toMatchObject({ code: 'UPSTREAM_TLS_FAILED', diagnostic: { toolCode: 'ERR_TLS_CERT_ALTNAME_INVALID' } })
  } finally { await new Promise<void>(r => server.close(() => r())) }
})

test('preflight reports DNS, TCP, DNS fallback, untrusted chain, non-CA issuer, and stalled TLS stages', async () => {
  await expect(preflightEndpoint(new URL('https://does-not-exist.invalid'))).rejects.toMatchObject({ code: 'UPSTREAM_NETWORK_FAILED', diagnostic: { stage: 'DNS' } })
  const closedTcp = createTcpServer()
  await new Promise<void>(r => closedTcp.listen(0, r))
  const deadPort = (closedTcp.address() as { port: number }).port
  await new Promise<void>(r => closedTcp.close(() => r()))
  await expect(preflightEndpoint(new URL(`https://127.0.0.1:${deadPort}`))).rejects.toMatchObject({ code: 'UPSTREAM_NETWORK_FAILED', diagnostic: { stage: 'TCP' } })

  let received = ''
  const tls = createServer({ key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) }, s => { s.on('data', c => { received += c.toString() }) })
  tls.on('tlsClientError', () => {})
  await new Promise<void>(r => tls.listen(0, '127.0.0.1', r))
  const endpoint = new URL(`https://localhost:${(tls.address() as { port: number }).port}`)
  const defaults = getCACertificates('default')
  try {
    await expect(preflightEndpoint(endpoint)).rejects.toMatchObject({ code: 'UPSTREAM_TLS_FAILED', diagnostic: { stage: 'TLS', trust: 'untrusted', toolCode: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' } })
    dns.lookup.mockResolvedValueOnce([{ address: '127.0.0.2', family: 4 }, { address: '127.0.0.1', family: 4 }])
    await expect(preflightEndpoint(endpoint, readFileSync(join(directory, 'ca.crt'), 'utf8'))).resolves.toBeUndefined()
    expect(received).toBe('')
    installTrustedCa(loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
    await expect(preflight('vectra-axi', { origin: endpoint.href, caBundle: readFileSync(join(directory, 'extra', 'ca.crt'), 'utf8') })).resolves.toBeUndefined()
  } finally { setDefaultCACertificates(defaults); await new Promise<void>(r => tls.close(() => r())) }

  const badCa = createServer({ key: readFileSync(join(directory, 'invalid-ca.key')), cert: readFileSync(join(directory, 'invalid-ca.crt'), 'utf8') + readFileSync(join(directory, 'server.crt'), 'utf8') })
  badCa.on('tlsClientError', () => {})
  await new Promise<void>(r => badCa.listen(0, r))
  try {
    await expect(preflightEndpoint(new URL(`https://localhost:${(badCa.address() as { port: number }).port}`), readFileSync(join(directory, 'ca.crt'), 'utf8')))
      .rejects.toMatchObject({ code: 'UPSTREAM_TLS_FAILED', diagnostic: { toolCode: 'INVALID_PURPOSE', trust: 'untrusted' } })
  } finally { await new Promise<void>(r => badCa.close(() => r())) }

  const stall = createTcpServer(s => s.resume())
  await new Promise<void>(r => stall.listen(0, r))
  try {
    await expect(preflightEndpoint(new URL(`https://localhost:${(stall.address() as { port: number }).port}`), undefined, 50))
      .rejects.toMatchObject({ code: 'UPSTREAM_NETWORK_FAILED', diagnostic: { stage: 'TLS' } })
  } finally { await new Promise<void>(r => stall.close(() => r())) }
})

test('LDAP StartTLS and LDAPS preflight negotiate TLSv1.2, preserve server CA, and classify failures', async () => {
  let version: string | null = null
  const secureContext = createSecureContext({ key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) })
  const server = createTcpServer(socket => {
    socket.once('data', () => {
      socket.write(Buffer.from('300c02010178070a010004000400', 'hex'))
      const secure = new TLSSocket(socket, { isServer: true, secureContext })
      secure.on('secure', () => { version = secure.getProtocol() })
      secure.on('error', () => {}); secure.on('end', () => secure.end())
    })
  })
  await new Promise<void>(r => server.listen(0, r))
  const defaults = getCACertificates('default')
  try {
    installTrustedCa(loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
    await expect(preflight('ldap-axi', { url: `ldap://localhost:${(server.address() as { port: number }).port}`, startTls: true, tlsMaxVersion: '1.2',
      caBundle: readFileSync(join(directory, 'extra', 'ca.crt'), 'utf8') })).resolves.toBeUndefined()
    expect(version).toBe('TLSv1.2')
  } finally { setDefaultCACertificates(defaults); await new Promise<void>(r => server.close(() => r())) }

  for (const [respond, code] of [
    [(s: Socket) => s.resetAndDestroy(), 'UPSTREAM_NETWORK_FAILED'],
    [(s: Socket) => s.end(Buffer.from('300c02010178070a013504000400', 'hex')), 'UPSTREAM_TLS_FAILED'],
  ] as const) {
    const failSrv = createTcpServer(s => s.once('data', () => respond(s)))
    await new Promise<void>(r => failSrv.listen(0, r))
    try {
      await expect(preflightEndpoint(new URL(`ldap://localhost:${(failSrv.address() as { port: number }).port}`), undefined, 50)).rejects.toMatchObject({ code, diagnostic: { stage: 'TLS' } })
    } finally { await new Promise<void>(r => failSrv.close(() => r())) }
  }
})
