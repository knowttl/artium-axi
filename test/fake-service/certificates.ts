import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

function certCacheRoot() {
  const root = join(tmpdir(), `artium-cert-cache-${process.getuid?.() ?? 0}`)
  mkdirSync(root, { recursive: true })
  return root
}

function populateCached(key: string, build: (staging: string) => void): string {
  const root = certCacheRoot()
  const target = join(root, key)
  if (existsSync(join(target, '.ready'))) return target
  const staging = mkdtempSync(join(root, `.staging-${key}-`))
  try {
    build(staging)
    writeFileSync(join(staging, '.ready'), '1')
    try {
      renameSync(staging, target)
    } catch {
      if (!existsSync(join(target, '.ready'))) {
        cpSync(staging, target, { recursive: true, force: true })
      }
    }
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
  return target
}

function generateTestCertificates(directory: string, hosts: string[], validityDays?: number) {
  const openssl = (args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: 'pipe', timeout: 10_000 })
  writeFileSync(join(directory, 'index'), '')
  writeFileSync(join(directory, 'authority.cnf'), `[ca]
default_ca = synthetic
[synthetic]
database = index
serial = serial
unique_subject = no
new_certs_dir = .
private_key = ca.key
certificate = ca.crt
default_md = sha256
policy = subject
[subject]
commonName = supplied
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[server]
subjectAltName = ${hosts.map(host => `DNS:${host}`).join(',')}
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
`)
  // Fixed dates keep synthetic TLS independent of clock skew between processes.
  const validity = validityDays === undefined
    ? ['-startdate', '20200101000000Z', '-enddate', '20991231235959Z'] : ['-days', String(validityDays)]
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Artium synthetic test CA',
    '-keyout', 'ca.key', '-out', 'ca.csr'])
  openssl(['ca', '-batch', '-notext', '-rand_serial', '-selfsign', '-config', 'authority.cnf',
    '-extensions', 'root', '-in', 'ca.csr', '-out', 'ca.crt', ...validity])
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=${hosts[0]}`,
    '-keyout', join(directory, 'server.key'), '-out', join(directory, 'server.csr')])
  openssl(['ca', '-batch', '-notext', '-rand_serial', '-config', 'authority.cnf',
    '-extensions', 'server', '-in', 'server.csr', '-out', 'server.crt', ...validity])
}

export function ensurePrebuiltTestCertificates(hosts: string[] = ['localhost']): string {
  const key = 'test-' + createHash('sha256').update(JSON.stringify({ v: 1, hosts })).digest('hex').slice(0, 16)
  return populateCached(key, staging => generateTestCertificates(staging, hosts))
}

export function createTestCertificates(directory: string, hosts: string[], validityDays?: number) {
  if (validityDays === undefined) {
    const cached = ensurePrebuiltTestCertificates(hosts)
    cpSync(cached, directory, { recursive: true, filter: p => !p.endsWith('.ready') })
    return
  }
  generateTestCertificates(directory, hosts, validityDays)
}

function generateInspectionBase(directory: string) {
  generateTestCertificates(directory, ['localhost', 'login.synthetic.test', 'graph.synthetic.test', 'graph.microsoft.com', 'login.microsoftonline.com'])
  const openssl = (args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: 'pipe', timeout: 10_000 })
  openssl(['ca', '-batch', '-notext', '-rand_serial', '-selfsign', '-config', 'authority.cnf', '-extensions', 'root',
    '-in', 'ca.csr', '-out', 'expired-ca.crt', '-startdate', '20200101000000Z', '-enddate', '20210101000000Z'])
  const baseCnf = readFileSync(join(directory, 'authority.cnf'), 'utf8') + `
[mismatch-server]
subjectAltName = DNS:other.synthetic.test
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
[client-only]
subjectAltName = DNS:localhost
basicConstraints = CA:FALSE
extendedKeyUsage = clientAuth
[non-http-server]
subjectAltName = DNS:localhost
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
authorityInfoAccess = caIssuers;URI:ftp://issuer.synthetic.test/intermediate
[empty-subject]
commonName = optional
[self-signed]
subjectAltName = DNS:localhost
basicConstraints = CA:FALSE
`
  writeFileSync(join(directory, 'inspection-base.cnf'), baseCnf)
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Artium synthetic intermediate',
    '-keyout', 'intermediate.key', '-out', 'intermediate.csr'])
  const ca = ['ca', '-batch', '-notext', '-rand_serial', '-config', 'inspection-base.cnf']
  const validity = ['-startdate', '20200101000000Z', '-enddate', '20991231235959Z']
  openssl([...ca, '-extensions', 'root', '-in', 'intermediate.csr', '-out', 'intermediate.crt', ...validity])
  openssl([...ca, '-extensions', 'root', '-subj', '/CN=Short synthetic intermediate',
    '-in', 'intermediate.csr', '-out', 'short-intermediate.crt', '-days', '6'])
  openssl([...ca, '-extensions', 'server', '-cert', 'intermediate.crt', '-keyfile', 'intermediate.key',
    '-subj', '/CN=rotated.synthetic.test', '-in', 'server.csr', '-out', 'rotated.crt', ...validity])
  openssl([...ca, '-extensions', 'client-only', '-cert', 'intermediate.crt', '-keyfile', 'intermediate.key',
    '-subj', '/CN=client-only.synthetic.test', '-in', 'server.csr', '-out', 'client-only.crt', ...validity])
  openssl([...ca, '-policy', 'empty-subject', '-extensions', 'server', '-cert', 'intermediate.crt', '-keyfile', 'intermediate.key',
    '-subj', '/', '-in', 'server.csr', '-out', 'empty-subject.crt', ...validity])
  openssl([...ca, '-extensions', 'server', '-subj', '/CN=expired.synthetic.test', '-in', 'server.csr',
    '-out', 'expired.crt', '-startdate', '20200101000000Z', '-enddate', '20210101000000Z'])
  openssl([...ca, '-extensions', 'mismatch-server', '-subj', '/CN=other.synthetic.test', '-in', 'server.csr',
    '-out', 'mismatch.crt', ...validity])
  openssl([...ca, '-extensions', 'non-http-server', '-cert', 'intermediate.crt', '-keyfile', 'intermediate.key',
    '-subj', '/CN=non-http.synthetic.test', '-in', 'server.csr', '-out', 'non-http.crt', ...validity])
  // Re-sign the backdated certificate so self-signed fixtures tolerate clock skew too.
  openssl(['x509', '-in', 'server.crt', '-signkey', 'server.key', '-preserve_dates', '-clrext',
    '-subj', '/CN=localhost', '-extfile', 'inspection-base.cnf', '-extensions', 'self-signed', '-out', 'self-signed.crt'])
  openssl(['x509', '-in', 'server.crt', '-signkey', 'server.key', '-preserve_dates', '-clrext',
    '-subj', '/CN=rotated.localhost', '-extfile', 'inspection-base.cnf', '-extensions', 'self-signed', '-out', 'self-signed-rotated.crt'])
  openssl(['req', '-x509', '-key', 'server.key', '-subj', '/', '-days', '3650',
    '-addext', 'basicConstraints=CA:FALSE', '-out', 'nameless.crt'])
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Other synthetic CA', '-days', '3650',
    '-keyout', 'other-ca.key', '-out', 'other-ca.crt', '-addext', 'basicConstraints=critical,CA:TRUE'])
  openssl(['x509', '-req', '-in', 'server.csr', '-CA', 'other-ca.crt', '-CAkey', 'other-ca.key', '-CAcreateserial',
    '-days', '3650', '-extfile', 'inspection-base.cnf', '-extensions', 'server', '-out', 'other-ca-leaf.crt'])
}

function generateInspectionLeaves(directory: string, issuerUrl: string) {
  const baseCnf = readFileSync(join(directory, 'inspection-base.cnf'), 'utf8')
  writeFileSync(join(directory, 'inspection.cnf'), baseCnf + `
[inspection-server]
subjectAltName = DNS:localhost
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
authorityInfoAccess = caIssuers;URI:${issuerUrl}
`)
  const openssl = (args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: 'pipe', timeout: 10_000 })
  const ca = ['ca', '-batch', '-notext', '-rand_serial', '-config', 'inspection.cnf']
  const validity = ['-startdate', '20200101000000Z', '-enddate', '20991231235959Z']
  openssl([...ca, '-extensions', 'inspection-server', '-cert', 'short-intermediate.crt', '-keyfile', 'intermediate.key',
    '-subj', '/CN=short.synthetic.test', '-in', 'server.csr', '-out', 'short-leaf.crt', '-days', '1'])
  openssl([...ca, '-extensions', 'inspection-server', '-cert', 'intermediate.crt', '-keyfile', 'intermediate.key',
    '-subj', '/CN=synthetic-leaf', '-in', 'server.csr', '-out', 'leaf.crt', ...validity])
  openssl([...ca, '-extensions', 'inspection-server', '-subj', '/CN=root-issued.synthetic.test',
    '-in', 'server.csr', '-out', 'root-issued.crt', ...validity])
}

export function createInspectionCertificates(directory: string, issuerUrl: string) {
  const baseKey = 'inspection-base-v2-' + new Date().toISOString().slice(0, 10)
  const baseDir = populateCached(baseKey, generateInspectionBase)
  // Cache static issuerUrls completely; dynamic localhost ports reuse the base and only sign 3 leaves.
  const isDynamicPort = /^http:\/\/127\.0\.0\.1:\d{4,5}\//.test(issuerUrl)
  if (!isDynamicPort) {
    const fullKey = 'inspection-' + createHash('sha256').update(JSON.stringify({ baseKey, issuerUrl })).digest('hex').slice(0, 16)
    const fullDir = populateCached(fullKey, staging => {
      cpSync(baseDir, staging, { recursive: true, filter: p => !p.endsWith('.ready') })
      generateInspectionLeaves(staging, issuerUrl)
    })
    cpSync(fullDir, directory, { recursive: true, filter: p => !p.endsWith('.ready') })
    return
  }
  cpSync(baseDir, directory, { recursive: true, filter: p => !p.endsWith('.ready') })
  generateInspectionLeaves(directory, issuerUrl)
}

export function createTestClientCertificate(directory: string) {
  const openssl = (args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: 'pipe', timeout: 10_000 })
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=synthetic-kubernetes-client', '-keyout', 'client.key', '-out', 'client.csr'])
  openssl(['x509', '-req', '-in', 'client.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-set_serial', '99', '-days', '3650', '-out', 'client.crt'])
}
