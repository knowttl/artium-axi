import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test, vi } from 'vitest'
import { withFakeService } from '../../../test/fake-service/fixture.js'
import { Runner } from '../runner/runner.js'
import { createVectraAdapter, vectraCredentialSchema, vectraManifest, vectraWritePolicy } from './vectra.js'

const reference = { id: 'synthetic', tool: 'vectra-axi' as const }
const base = { kind: 'qux', apiVersion: '2.5', origin: 'https://appliance.test', auth: 'token', token: 'CANARY-vectra-token' } as const
const oauth = { kind: 'rux', apiVersion: '3.4', origin: base.origin, auth: 'oauth', clientId: 'synthetic-id', clientSecret: 'CANARY-vectra-secret' } as const
const binary = join(process.cwd(), 'tools/node_modules/@knowttl/vectra-axi/bin/vectra-axi.js')

test('write picker, profile separation, credential validation, and upload flags', async () => {
  const { inventory, catalogue } = await import('../../../tools/node_modules/@knowttl/vectra-axi/dist/src/catalogue.js')
  const operations = inventory.operations.filter(o => ['write', 'disruptive'].includes(o.effect) && o.disposition === 'named' && o.command && catalogue[o.command]).map(o => o.id).sort()
  expect(vectraWritePolicy.read({})).toMatchObject({ enabled: false, allowedOperations: [], supportedOperations: operations })
  expect(vectraWritePolicy.read(vectraWritePolicy.update({}, { enabled: true, operations, expectedRevision: 1 }))).toMatchObject({ enabled: true, allowedOperations: operations })

  const writes = { allowWrites: true, operations: ['qux.detection.tag.set'] }
  for (const cred of [base, oauth]) {
    const call = await createVectraAdapter({ getCredential: async () => ({ ...cred, writes, caBundle: 'CANARY-CA' }) }, '/data/writes.log').prepare(['detection', 'list'], reference)
    const profile = JSON.parse(call.files[0].content as string).profiles.artium
    expect(profile).toMatchObject({ kind: cred.kind, auth: cred.auth, writes, caBundle: 'vectra-ca.pem' })
    expect(call.files[1]).toEqual({ name: 'vectra-ca.pem', content: 'CANARY-CA', appendTrustedCa: true })
    expect(call.files[0].content).not.toMatch(/CANARY-vectra/)
  }
  const upload = await createVectraAdapter({ getCredential: async () => base }, '/data/writes.log')
    .prepare(['triage', 'rule', 'create', '--rule-file=payload.json'], reference, { files: [{ name: 'payload.json', contentBase64: 'e30=' }] })
  expect(upload.args).toEqual(['triage', 'rule', 'create', '--rule-file', 'payload.json'])
  expect(upload.fileArguments).toEqual([4])
  for (const bad of [{ ...base, token: '' }, { ...base, kind: 'rux' }, { ...base, origin: 'http://appliance.test' }, { ...base, rejectUnauthorized: false }]) {
    expect(vectraCredentialSchema.safeParse(bad).success).toBe(false)
  }
})

test('unsafe overrides fail before credential load, API writes are open passthroughs, and named writes stay gated', async () => {
  const getCredential = vi.fn()
  const isolated = createVectraAdapter({ getCredential }, '/data/writes.log')
  for (const flag of vectraManifest.unsafeOverrides) {
    await expect(isolated.prepare(['detection', 'list', `--${flag}=synthetic`], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }
  await expect(isolated.prepare(['setup', 'hooks'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  await expect(isolated.prepare(['detection', 'tag', 'set', '--file=/data/artium.db'], reference)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  expect(getCredential).not.toHaveBeenCalled()

  const adapter = createVectraAdapter({ getCredential: async () => base }, '/data/writes.log')
  for (const args of [['api', 'post', '/api/v2.5/detections/42/notes', '--body', '{}'], ['api', 'delete', '/api/v2.5/detections/42/notes/7']]) {
    expect(adapter.classify(args)).toEqual({ command: args.slice(0, 2).join(' '), effect: 'write' })
    expect((await adapter.prepare(args, reference)).environment.VECTRA_AXI_READ_ONLY).toBe('false')
  }
  expect(adapter.classify(['api', 'post', '--body', '{}', 'synthetic/route'])).toEqual({ command: 'api post', effect: 'write' })
  expect(adapter.classify(['api', 'post', '/api/v2.5/detections/42/notes', 'extra'])).toEqual({ command: 'unknown', effect: 'write' })
  await expect(adapter.prepare(['detection', 'tag', 'set', '--id', '42', '--tags', 's', '--execute', '--confirm', 'detection 42'], reference))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
})

test('pinned read uses generated profile, private CA, redacts tokens, and rejects untrusted TLS', async () => {
  await withFakeService(async ({ directory, port, send }) => {
    const adapter = createVectraAdapter({ getCredential: async () => ({ ...oauth, origin: `https://localhost:${port}`,
      caBundle: readFileSync(join(directory, 'ca.crt'), 'utf8') }) }, join(directory, 'writes.log'))
    const runner = await Runner.create(join(directory, 'calls'))
    try {
      const call = await adapter.prepare(['detection', 'list'], reference)
      const res = await runner.run('vectra-axi', 'synthetic-user', process.execPath, [binary, ...call.args], call.environment, call.secrets, call.limits, {}, call.files)
      expect(res).toMatchObject({ exitCode: 0, stderr: '' })
      expect(JSON.parse(await send('/__evidence')).mutations).toBe(0)
      const show = await adapter.prepare(['detection', 'show', '42'], reference)
      const redacted = await runner.run('vectra-axi', 'synthetic-user', process.execPath, [binary, ...show.args], show.environment, show.secrets, show.limits, {}, show.files)
      expect(redacted.stdout).toContain('***redacted***')
      expect(redacted.stdout).not.toMatch(/CANARY-vectra-secret|CANARY-vectra-minted|CANARY-vectra-refresh/)
      const withoutCA = await adapter.prepare(['detection', 'list'], reference)
      const prof = JSON.parse(withoutCA.files[0].content as string)
      delete prof.profiles.artium.caBundle
      withoutCA.files = [{ name: withoutCA.files[0].name, content: JSON.stringify(prof) }]
      const untrusted = await runner.run('vectra-axi', 'synthetic-user', process.execPath, [binary, ...withoutCA.args], withoutCA.environment, withoutCA.secrets, withoutCA.limits, {}, withoutCA.files)
      expect(untrusted.exitCode).not.toBe(0)
      expect(untrusted.stdout).toContain('TLS_TRUST_ERROR')
    } finally { await runner.shutdown() }
  })
}, 15_000)
