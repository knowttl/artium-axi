import { execFileSync } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { createUnifiAdapter } from './unifi.js'
import { createProxmoxAdapter } from './proxmox.js'
import { toolPaths } from '../config.js'
import { Runner } from '../runner/runner.js'
import { preflight } from '../health/preflight.js'
import { inspectCertificate } from '../certificate-inspection.js'
import { createInspectionCertificates } from '../../../test/fake-service/certificates.js'

const source = { getCredential: async () => ({ origin: 'https://synthetic.invalid', apiKey: 'CANARY-unifi-key' }) }

let directory: string
beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-native-unifi-'))
  createInspectionCertificates(directory, 'http://issuer.synthetic.invalid/issuer')
  writeFileSync(join(directory, 'ip.cnf'), '[ip]\nsubjectAltName=IP:127.0.0.2,IP:::2\nbasicConstraints=CA:FALSE\n')
  execFileSync('openssl', ['ca', '-batch', '-notext', '-rand_serial', '-selfsign', '-config', 'authority.cnf',
    '-keyfile', 'server.key', '-subj', '/CN=synthetic-IP', '-in', 'server.csr', '-out', 'ip.crt',
    '-extfile', 'ip.cnf', '-extensions', 'ip', '-startdate', '20200101000000Z', '-enddate', '20991231235959Z'],
  { cwd: directory, stdio: 'pipe' })
})
afterAll(() => rmSync(directory, { recursive: true, force: true }))

test.each([
  { host: '127.0.0.2', certificate: 'ip', trust: 'ip', success: true },
  { host: 'localhost', certificate: 'self-signed', trust: 'self-signed', success: true },
  { host: '127.0.0.2', certificate: 'self-signed', trust: 'self-signed', success: false },
  { host: 'localhost', certificate: 'expired', trust: 'expired', success: false },
])('native UniFi alternate routing verifies $host with $certificate', async ({ host, certificate, trust, success }) => {
  const pem = readFileSync(join(directory, `${trust}.crt`), 'utf8')
  const requests: unknown[] = []
  const server = createServer({ key: readFileSync(join(directory, 'server.key')),
    cert: readFileSync(join(directory, `${certificate}.crt`)) }, (req, res) => {
    requests.push({ path: req.url, key: req.headers['x-api-key'] })
    res.end(JSON.stringify({ applicationVersion: '10.6.109' }))
  })
  server.on('tlsClientError', () => {})
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const previous = toolPaths['unifi-axi']
  Object.assign(toolPaths, { 'unifi-axi': join(process.cwd(), 'tools/node_modules/@knowttl/unifi-axi/dist/bin.js') })
  const runner = await Runner.create(join(directory, 'calls'))
  try {
    const credential = { origin: `https://${host}:${(server.address() as { port: number }).port}`, apiKey: 'CANARY-unifi-key', tls: {
      connectAddress: '127.0.0.1', trustedCertificatePem: pem, peerFingerprintSha256: new X509Certificate(pem).fingerprint256.replaceAll(':', ''),
    } }
    const call = await createUnifiAdapter({ getCredential: async () => credential }).prepare(['info'], { id: 'synthetic', tool: 'unifi-axi', revision: 1 })
    const result = await runner.run('synthetic', call.executable, call.args, call.environment, call.secrets, call.limits, {}, call.files)
    if (success) {
      expect(result.exitCode, result.stdout + result.stderr).toBe(0)
      expect(requests).toEqual([{ path: '/proxy/network/integration/v1/info', key: 'CANARY-unifi-key' }])
      await expect(preflight('unifi-axi', credential)).resolves.toBeUndefined()
      expect((await inspectCertificate(new URL(credential.origin), pem, undefined, '127.0.0.1')).chain[0].matchesHostname).toBe(true)
    } else {
      expect(result.exitCode).toBe(1)
      expect(result.stdout).toContain('TLS_REJECTED')
      expect(requests).toEqual([])
    }
  } finally {
    await runner.shutdown()
    Object.assign(toolPaths, { 'unifi-axi': previous })
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
})

test('UniFi dashboard empty-command and Proxmox read/flag/config boundaries', async () => {
  const unifi = createUnifiAdapter(source)
  expect((await unifi.prepare([], { id: 's', tool: 'unifi-axi', revision: 1 })).invocation?.command).toBe('home')
  expect(() => unifi.validateArgs(['home'])).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  const pve = createProxmoxAdapter(source)
  for (const args of [
    ['get', '/cluster/firewall/options'], ['get', '/nodes/{node}/aplinfo'],
    ['ls', '/nodes/{node}/qemu/{vmid}/snapshot'], ['get', '/nodes/{node}/storage/{storage}/content'],
  ]) expect(() => pve.validateArgs(args)).not.toThrow()
  for (const args of [
    ['task', 'status', '--journal', 'synthetic-intent'], ['auth', 'status'], ['config', 'path'],
    ['get', '/nodes/{node}/network'], ['get', '/cluster/firewall/rules'], ['set', '/cluster/firewall/options'],
    ['set', '/nodes/{node}/lxc/{vmid}/config', '--preview', '--api-net0', '1'],
    ['set', '/nodes/{node}/qemu/{vmid}/config', '--preview', '--api-sshkeys', '1'],
  ]) expect(() => pve.validateArgs(args)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
  for (const guest of ['lxc', 'qemu']) {
    expect(() => pve.validateArgs(['put', `/nodes/{node}/${guest}/{vmid}/config`, '--preview',
      '--api-node', 's', '--api-vmid', '101', '--api-memory', '512', '--protected-input'],
    { stdin: JSON.stringify({ api: { net0: 'synthetic' }, secrets: {} }) })).not.toThrow()
  }
})
