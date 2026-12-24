import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createLdapAdapter, ldapCredentialSchema } from '../../src/server/adapters/ldap.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { createLdapDirectory } from '../fake-service/ldap-directory.mjs'
import { earlierRecording, parityHarness, record, type Observation, type ParityCase } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldKeys, hiddenFieldRuns, newlyShown, recordHiddenFields } from './hidden-fields.js'

// The directory's own secret attribute names, in the spellings a directory returns.
const secretAttributes = ['userPassword', 'unicodePwd', 'ms-Mcs-AdmPwd', 'msLAPS-Password', 'msLAPS-EncryptedPassword', 'msLAPS-EncryptedPasswordHistory', 'msLAPS-EncryptedDSRMPassword',
  'msLAPS-EncryptedDSRMPasswordHistory', 'msDS-ManagedPassword', 'msFVE-RecoveryPassword', 'msFVE-KeyPackage', 'msTPM-OwnerInformation', 'unixUserPassword', 'supplementalCredentials',
  'trustAuthIncoming', 'trustAuthOutgoing', 'lmPwdHistory', 'ntPwdHistory', 'dBCSPwd', 'currentValue', 'priorValue', 'userPKCS12', 'userPKCS12;binary', 'krbPrincipalKey', 'sambaNTPassword',
  'sambaLMPassword', 'initialAuthIncoming', 'initialAuthOutgoing', 'msPKI-CredentialRoamingTokens', 'msPKIDPAPIMasterKeys', 'msPKIAccountCredentials', 'msSFU30Password', 'userpassword;binary']
const hiddenChunks = hiddenFieldChunks('P', 600, {}, [...new Set([...hiddenFieldKeys, ...secretAttributes])])
const base = 'dc=example,dc=test', userDn = `uid=alice,ou=people,${base}`, groupDn = `cn=staff,ou=groups,${base}`, computerDn = `cn=ws1,ou=computers,${base}`
type Entry = { dn: string, attributes: Record<string, string[]> }
const entries: Entry[] = [
  { dn: userDn, attributes: { objectClass: ['top', 'person', 'inetOrgPerson'], cn: ['Alice'], uid: ['alice'], displayName: ['Alice Synthetic'], mail: ['alice@example.test'],
    description: ['Synthetic user'], userPassword: ['CANARY-vendor-userpassword'], 'msLAPS-Password': ['CANARY-vendor-laps'], memberOf: [groupDn] } },
  { dn: groupDn, attributes: { objectClass: ['top', 'groupOfNames'], cn: ['staff'], description: ['Synthetic group'], member: [userDn] } },
  { dn: computerDn, attributes: { objectClass: ['top', 'device'], cn: ['ws1'], description: ['Synthetic computer'], 'ms-Mcs-AdmPwd': ['CANARY-vendor-admpwd'] } },
]
const rootDse: Entry = { dn: '', attributes: { objectClass: ['top'], namingContexts: [base], supportedLDAPVersion: ['3'], vendorName: ['Synthetic'],
  supportedControl: ['1.2.840.113556.1.4.319'], supportedExtension: ['1.3.6.1.4.1.1466.20037'] } }
// Each generated chunk becomes one entry, with list values split across two attribute values.
const chunkEntry = (i: number): Entry => ({ dn: `cn=hidden-${i},${base}`, attributes: { objectClass: ['top', 'person'], cn: [`hidden-${i}`],
  ...Object.fromEntries(hiddenChunks[i]!.canaries.map(c => [c.key, c.type === 'list' ? [c.value, 'synthetic'] : [c.value]])), description: [String(hiddenChunks[i]!.body.summary)] } })
// While set, each search below the root answers the next generated chunk.
const hidden = { next: -1 }
const below = (dn: string, under: string, scope: number) => { const d = dn.toLowerCase(), u = under.toLowerCase(); return scope === 0 ? d === u : d.endsWith(`,${u}`) && (scope === 2 || !d.slice(0, -u.length - 1).includes(',')) || scope === 2 && d === u }
const answer = (search: { base: string, scope: number, matches: (entry: Entry) => boolean }): Entry[] => {
  if (search.base === '' && search.scope === 0) return [rootDse]
  if (hidden.next >= 0) return [chunkEntry(hidden.next++)]
  return entries.filter(e => below(e.dn, search.base, search.scope) && search.matches(e))
}

// A synthetic CA unrelated to the fake directory. Artium appends its trusted CAs to the saved PEM, so the connection still verifies.
const savedCa = `-----BEGIN CERTIFICATE-----
MIIBmDCCAT+gAwIBAgIUdQi9IaNGY5CPqT2Au51vY8c25CAwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWU3ludGhldGljIHVucmVsYXRlZCBDQTAgFw0yNjEyMjQwNTA3
MDNaGA8yMTI2MTEzMDA1MDcwM1owITEfMB0GA1UEAwwWU3ludGhldGljIHVucmVs
YXRlZCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBCRV6PgDb1VfcKniDEn
+42fbWExW4ONjzeI0vcK7wU/jRuYpZHP2E0Oa9ERpBtHfzGdjoMJMKgBc66yrwaC
2e2jUzBRMB0GA1UdDgQWBBRNADPj9y4A9ajGf+L1gp7MoYZRNDAfBgNVHSMEGDAW
gBRNADPj9y4A9ajGf+L1gp7MoYZRNDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0cAMEQCIAxnIjlWuuWCUZ3OaGJ/NmhEKnYEwvGpmPFuF6trG+pgAiAR/EQ6
YCcCOgYHe3D13NpFf/o6hbG7zlIncM5z485oRA==
-----END CERTIFICATE-----
`
const cases: ParityCase[] = [
  { name: 'reads', access: { settings: {} }, steps: [{ args: [] }, { args: ['auth', 'status'] }, { args: ['server'] }, { args: ['entry', 'search', '--filter', '(objectClass=*)'] },
    { args: ['entry', 'show', userDn] }, { args: ['entry', 'show', userDn, '--attributes', 'cn,mail,msLAPS-Password'] }, { args: ['user', 'list'] }, { args: ['user', 'show', 'alice'] },
    { args: ['user', 'groups', 'alice'] }, { args: ['group', 'list'] }, { args: ['group', 'show', 'staff'] }, { args: ['group', 'members', 'staff'] }, { args: ['computer', 'list'] },
    { args: ['computer', 'show', 'ws1'] }] },
  { name: 'secret attributes and filters', access: { settings: {} }, steps: [{ args: ['entry', 'show', userDn, '--attributes', 'userPassword'] },
    { args: ['entry', 'search', '--filter', '(msLAPS-Password=x)'] }, { args: ['entry', 'search', '--filter', '(msLAPS-Password=*)', '--attributes', 'cn,msLAPS-Password'] },
    { args: ['entry', 'search', '--filter', '(:dn:2.5.13.5:=x)'] }, { args: ['entry', 'show', computerDn, '--attributes', 'cn,ms-Mcs-AdmPwd'] }] },
  { name: 'bounded reads', access: { settings: {} }, steps: [{ args: ['entry', 'search', '--filter', '(objectClass=*)', '--page-size', '1', '--max-rows', '1'] },
    { args: ['entry', 'search', '--filter', '(objectClass=*)', '--all', '--max-rows', '5', '--scope', 'one', '--base', `ou=people,${base}`] }, { args: ['user', 'list', '--fields', 'name,mail'] }] },
  { name: 'saved CA PEM', access: { settings: {}, credential: { caFile: savedCa } }, steps: [{ args: ['server'] }, { args: ['user', 'show', 'alice'] }] },
  { name: 'read-only credential', access: { settings: {}, readOnlyCredential: true }, steps: [{ args: ['user', 'show', 'alice'] }] },
  { name: 'blocked flags and commands', access: { settings: {} }, steps: [{ args: ['user', 'list', '--url', 'ldaps://other.example.test'] }, { args: ['user', 'list', '--tls-no-verify'] },
    { args: ['profile', 'list'] }, { args: ['config', 'path'] }, { args: ['entry', 'search', '--attributes', '*'] }] },
  { name: 'agent-visible help', access: { settings: {} }, steps: [{ args: ['--help'] }, { args: ['entry', 'search', '--help'] }, { args: ['entry', 'show', '--help'] }, { args: ['user', 'show', '--help'] }] },
]

/** Each place where the re-pinned output may differ from the recorded output. None changes an allow or refuse of a request to the directory or prints a value 0.3 hid. */
const text = (from: string, to: string, value: string) => { expect(value).toContain(from); return value.replace(from, to) }
const replaced = (steps: Record<number, [string, string][]>) => (recorded: Observation[]) => recorded.map((o, i) => !steps[i] || o.outcome !== 'ran' ? o
  : { ...o, stdout: steps[i]!.reduce((t, [from, to]) => text(from, to, t), o.stdout) })
const secretsHelp = 'password attributes need showSecrets: true in the profile (LDAP_AXI_SHOW_SECRETS=true for the environment profile), and other secret attributes print as [REDACTED] without it'
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // Help names the showSecrets setting. A hosted run without it prints what 0.3 printed, which the hidden-field test compares.
  'agent-visible help': replaced({ 1: [['wildcards are forbidden\n', `wildcards are forbidden; ${secretsHelp}\n`]],
    2: [['attribute wildcards are forbidden.\n', `attribute wildcards are forbidden.\n${secretsHelp[0]!.toUpperCase()}${secretsHelp.slice(1)}.\n`]] }),
}

const credential = { url: 'ldaps://localhost:46360', auth: 'simple', bindDn: `cn=reader,${base}`, bindPassword: 'CANARY-ldap-bind', base }
let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  harness = await parityHarness({ tool: 'ldap-axi', adapter: source => createLdapAdapter(source), bin: 'dist/src/cli.js', credential, port: 46360, listen: (certificate, recorded) => createLdapDirectory(certificate, answer, recorded) })
}, 30_000)
afterAll(() => harness?.close())

test('re-pinned ldap-axi gives every case the access, requests and visible fields of the recorded earlier version', async () => {
  const observed = await harness.observe(cases), earlier = earlierRecording('ldap-axi')
  if (record('ldap-axi', observed) || !earlier) return
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!)])))
}, 300_000)

test('re-pinned ldap-axi prints no returned value the earlier version hid', async () => {
  const surfaces: Record<string, ParityCase> = {
    'entry search': { name: 'hidden entry search', access: { settings: {} }, steps: hiddenChunks.map(() => ({ args: ['entry', 'search', '--filter', '(objectClass=*)'] })) },
    'entry show': { name: 'hidden entry show', access: { settings: {} }, steps: hiddenChunks.map((_, i) => ({ args: ['entry', 'show', `cn=hidden-${i},${base}`] })) },
    'user show': { name: 'hidden user show', access: { settings: {} }, steps: hiddenChunks.map(() => ({ args: ['user', 'show', 'alice'] })) },
  }
  hidden.next = 0
  const observed: Record<string, Observation[]> = {}
  for (const [surface, c] of Object.entries(surfaces)) { hidden.next = 0; observed[surface] = (await harness.observe([c]))[c.name]! }
  hidden.next = -1
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('ldap-axi')
  if (!earlier) { recordHiddenFields('ldap-axi', { version: JSON.parse(readFileSync(join(process.env.ARTIUM_PARITY_RECORD_PACKAGE!, 'package.json'), 'utf8')).version as string, runs, counts }); return }
  const before = earlierHiddenFields('ldap-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 300_000)

test('re-pinned ldap-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('ldap-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'ldap-axi'), now = createLdapAdapter({ getCredential: async () => credential }).credentialProfile!
  expect(now.fields()).toEqual(before.fields())
  for (const v of [credential, { ...credential, showSecrets: true }, { ...credential, showSecrets: false }, { ...credential, caFile: 'relative.pem' }, { ...credential, caFile: '/absolute.pem' },
    { ...credential, url: 'ldap://localhost:389' }, { ...credential, url: 'ldap://localhost:389', startTls: true }, { ...credential, flavor: 'ad' }, { ...credential, tlsMaxVersion: '1.2' }])
    expect(ldapCredentialSchema.safeParse(v).success, JSON.stringify(v)).toBe(before.credentialSchema.safeParse(v).success)
})

test('re-pinned ldap-axi serves agents the skill text of the recorded earlier version', () => {
  const pkg = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/ldap-axi'), version = JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version as string
  const served = loadToolSkill('ldap-axi', join(pkg, 'skills/ldap-axi/SKILL.md')).replaceAll(`/blob/v${version}/`, '/blob/v<version>/'), recorded = join(process.cwd(), 'test/pin-parity/ldap-axi.skill.md')
  if (process.env.ARTIUM_PARITY_RECORD_PACKAGE) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
