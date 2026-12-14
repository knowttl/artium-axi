import { expect, test } from 'vitest'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { decode, encode } from '@toon-format/toon'
import { homeDiagnostic } from '../../../tools/node_modules/@knowttl/awx-axi/dist/commands/home.js'
import { rawRegion } from '../../../tools/node_modules/@knowttl/awx-axi/dist/core/output.js'
import { redactResult } from '../../../tools/node_modules/@knowttl/awx-axi/dist/core/redact.js'
import { main } from '../../../tools/node_modules/@knowttl/awx-axi/dist/cli.js'
import { RecordedTransport } from '../../../tools/node_modules/@knowttl/awx-axi/dist/core/transport.js'
import { toolAllowsWrites } from '../../shared/api.js'
import { rewriteSuggestions } from '../../cli/rewrite.js'
import { toolFailure } from '../health/diagnostic.js'
import { toolEndpoints } from '../tool-endpoints.js'
import { createAwxAdapter, awxCredentialSchema, awxProfile } from './awx.js'

const { AwxAxiError } = await import('../../../tools/node_modules/@knowttl/awx-axi/dist/core/errors.js')

const credential = { origin: 'https://controller.example', token: 'CANARY-awx-token' }
const reference = { id: 'synthetic-awx', tool: 'awx-axi' as const, revision: 1 }
const adapter = (allowWrites = false, allowConfigurationWrites = false, allowDeletes = false, allowSecurityAdministration = allowWrites) =>
  createAwxAdapter({ getCredential: async () => ({ ...credential, allowWrites, allowConfigurationWrites, allowDeletes, allowSecurityAdministration }) })

test('api writes are open passthroughs without tenant switch, refuse retired flags, and keep bodies private', async () => {
  for (const method of ['post', 'put', 'patch', 'delete']) {
    const body = { name: 'body.json', contentBase64: Buffer.from('{"name":"CANARY-api-body"}').toString('base64') }
    const call = await adapter().prepare(['api', method, 'labels/7/', ...(method === 'delete' ? [] : ['--body-file', 'body.json'])], reference,
      method === 'delete' ? {} : { files: [body] })
    expect(call).toMatchObject({ effect: 'write', requiresPreview: false, environment: { AWX_AXI_READ_ONLY: 'false' } })
    for (const gate of ['AWX_AXI_ALLOW_CONFIG_WRITES', 'AWX_AXI_ALLOW_DELETES', 'AWX_AXI_ALLOW_SECURITY_WRITES', 'AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS']) {
      expect(call.environment).not.toHaveProperty(gate)
    }
    expect(call.args.join(' ')).not.toContain('CANARY-')
    await expect(adapter(true, false, true).prepare(['api', method, 'jobs/42/cancel/', '--confirm'], reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  }
})

test('write gates enforce allowWrites, allowDeletes, and allowSecurityAdministration before credential load', async () => {
  let read = false
  const noWrite = createAwxAdapter({ getSettings: () => ({}), getCredential: async () => { read = true; return credential } })
  await expect(noWrite.prepare(['job', 'cancel', '42', '--confirm'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  expect(read).toBe(false)
  const ordinary = await adapter(true).prepare(['inventory', 'create', 'Synthetic', '--confirm'], reference)
  expect(ordinary.environment).toMatchObject({ AWX_AXI_READ_ONLY: 'false', AWX_AXI_ALLOW_CONFIG_WRITES: '1' })
  expect(ordinary.environment).not.toHaveProperty('AWX_AXI_ALLOW_DELETES')
  const dryRun = await adapter(true, false, true).prepare(['job', 'cancel', '42', '--confirm', '--dry-run'], reference)
  expect(dryRun.effect).toBe('read')
  expect(dryRun.write).toBeUndefined()
  await expect(adapter(false, true).prepare(['inventory', 'create', 'S', '--dry-run'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  for (const [settings, grants] of [
    [{ allowWrites: true }, { allowWrites: true, allowSecurityAdministration: true }],
    [{ allowWrites: true, allowSecurityAdministration: true }, { allowWrites: true }],
  ]) {
    const managed = createAwxAdapter({ getSettings: () => settings, getCredential: async () => ({ ...credential, ...grants }) })
    await expect(managed.prepare(['user', 'edit', '42', '--is-superuser', '--confirm'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }
  for (const [settings, grants] of [
    [{ allowWrites: true, allowSecurityAdministration: true }, { allowWrites: true, allowDeletes: true, allowSecurityAdministration: true }],
    [{ allowWrites: true, allowDeletes: true, allowSecurityAdministration: true }, { allowWrites: true, allowSecurityAdministration: true }],
  ]) {
    const managed = createAwxAdapter({ getSettings: () => settings, getCredential: async () => ({ ...credential, ...grants }) })
    await expect(managed.prepare(['organization', 'delete', '42', '--confirm'], reference)).rejects.toMatchObject({ code: 'FLAG_BLOCKED' })
  }
})

test('rejects secret-bearing SCM URLs, server file paths, undeclared stdin, and blocked commands', async () => {
  for (const url of ['https://git:CANARY-pw@scm.example/repo', 'https://scm.example/repo?token=CANARY', 'https://scm.example/repo?%74oken=CANARY', 'https://scm.example/repo#CANARY']) {
    await expect(adapter(true, false, true).prepare(['project', 'create', '42', `--scm-url=${url}`, '--confirm'], reference))
      .rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  }
  const rawScm = { name: 'body.json', contentBase64: Buffer.from(JSON.stringify({ nested: [{ scm_url: 'https://user@scm.example/repo' }] })).toString('base64') }
  await expect(adapter().prepare(['api', 'post', 'projects/42/', '--body-file=body.json'], reference, { files: [rawScm] })).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  for (const [args, input] of [
    [['schedule', 'edit', '42', '--extra-vars', '@/etc/hosts', '--dry-run'], {}],
    [['credential', 'edit', '42', '--inputs-file', '/etc/hosts', '--dry-run'], {}],
    [['team', 'credential-create', '42', '--inputs-file', '-', '--dry-run'], { stdin: '{}' }],
    [['job', 'list'], { stdin: 'CANARY' }],
  ] as const) await expect(adapter(true, false, true).prepare([...args], reference, input)).rejects.toMatchObject({ code: 'UNSUPPORTED_INPUT' })
  await expect(adapter(true, false, true).prepare(['auth', 'logout'], reference)).rejects.toMatchObject({ code: 'INVALID_INPUT', next: expect.stringContaining('user token-revoke') })
  const notifFile = { name: 'n.json', contentBase64: Buffer.from('{"token":"CANARY-n"}').toString('base64') }
  const notif = await adapter(true, false, true).prepare(['notification-template', 'create', '42', '--configuration-file', 'n.json', '--confirm'], reference, { files: [notifFile] })
  expect(notif.args.join(' ')).not.toContain('CANARY-')
  expect(notif.limits?.privateOutput?.fields).toMatchObject({ notification_configuration: expect.stringContaining('redacted') })
})

test('native runtime enforces read-only override, bulk launch refusal, and launch credential password gate', async () => {
  const roCall = await adapter().prepare(['api', 'post', 'labels/'], reference)
  const roEnv = { ...roCall.environment, AWX_AXI_READ_ONLY: 'true' }
  const roTransport = new RecordedTransport([], { env: roEnv })
  let roOut = ''
  await main({ argv: roCall.args.slice(4), env: roEnv, createTransport: () => roTransport, stdout: { write: c => { roOut += c } } })
  expect(roOut).toContain('READ_ONLY_VIOLATION')
  expect(roTransport.requests).toEqual([])
  const bulkCall = await adapter(true, false, true).prepare(['api', 'post', 'bulk/job_launch/'], reference)
  let bulkOut = ''
  await main({ argv: bulkCall.args.slice(4), env: bulkCall.environment, createTransport: () => new RecordedTransport([], { env: bulkCall.environment }), stdout: { write: c => { bulkOut += c } } })
  expect(bulkOut).toContain('refuses bulk/job_launch/')
  const dir = mkdtempSync(join(tmpdir(), 'awx-body-'))
  try {
    const filePath = join(dir, 'body.json')
    writeFileSync(filePath, JSON.stringify({ credential_passwords: { ssh_password: 'CANARY-pw' } }), { mode: 0o600 })
    const body = { name: 'body.json', contentBase64: readFileSync(filePath).toString('base64') }
    for (const [allowWrites, expected, count] of [[false, 'LAUNCH_INPUT_REQUIRED', 0], [true, 'status: 201', 1]] as const) {
      const call = await adapter(allowWrites).prepare(['api', 'post', 'job_templates/7/launch/', '--body-file', 'body.json'], reference, { files: [body] })
      const transport = new RecordedTransport([{ status: 201, body: { id: 9 } }], { env: call.environment })
      let out = ''
      await main({ argv: call.args.slice(4).map(a => a === 'body.json' ? filePath : a), env: call.environment, createTransport: () => transport, stdout: { write: c => { out += c } } })
      expect(out).toContain(expected)
      expect(transport.requests).toHaveLength(count)
    }
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('credentials, recovery checkArgs, wait timeouts, and stdout downloads enforce host boundaries', async () => {
  const readCall = await adapter().prepare(['job', 'list', '--limit=1'], reference)
  expect(JSON.parse(readCall.files[0].content as string).profiles.artium).toEqual({ origin: credential.origin, token: { env: 'ARTIUM_SECRET_0' } })
  expect(awxProfile.metadata(credential)).toEqual({ origin: credential.origin })
  expect(toolEndpoints('awx-axi', credential).map(u => u.origin)).toEqual([credential.origin])
  expect(toolAllowsWrites('awx-axi', {})).toBe(false)
  const pwInput = { origin: 'https://controller.example', signIn: 'password', username: 'u', password: 'CANARY-pw' }
  expect(awxCredentialSchema.safeParse(pwInput).success).toBe(true)
  expect(awxProfile.metadata(pwInput)).not.toHaveProperty('password')
  await expect(createAwxAdapter({ getCredential: async () => pwInput }).prepare(['job', 'list'], reference)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
  for (const bad of [{ origin: 'http://c.example', token: 't' }, { origin: 'https://c.example', verifySsl: false, token: 't' }, { origin: 'https://c.example' }]) {
    expect(awxCredentialSchema.safeParse(bad).success).toBe(false)
  }
  expect((await adapter(true, false, true).prepare(['template', 'edit', 'Old', '--name', 'New', '--confirm'], reference)).write?.checkArgs).toEqual(['template', 'list', '--limit', '100'])
  expect((await adapter(true, false, true).prepare(['job', 'launch', '42', '--confirm'], reference)).write?.checkArgs).toEqual(['job', 'list', '--type', 'all', '--limit', '100'])
  expect((await adapter(true, false, true).prepare(['job', 'watch', '42'], reference)).args).toContain('--timeout=50')
  expect((await adapter(true, false, true).prepare(['workflow', 'node-add-approval', '42', '--name', 'S', '--timeout', '3600', '--confirm'], reference)).args).toContain('--timeout=3600')
  for (const badTimeout of ['0', '51', '-1', 'soon']) {
    await expect(adapter(true, false, true).prepare(['job', 'watch', '42', '--timeout', badTimeout], reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  }
  expect(await adapter().prepare(['job', 'stdout', '42', '--download', '42.log'], reference))
    .toMatchObject({ protectedResult: { source: 'file', operation: 'stdout-download', flag: '--artium-result' } })
  for (const bad of [['--download', '../42.log'], ['--download', '42.log', '--tail', '5']]) {
    await expect(adapter().prepare(['job', 'stdout', '42', ...bad], reference)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  }
})

test('diagnostics and suggestion rewriting preserve managed guidance without altering raw stdout bodies', () => {
  expect(toolFailure('code: TLS_UNTRUSTED\nerror: cert', '', 1, 'awx-axi')).toMatchObject({ code: 'UPSTREAM_TLS_FAILED', diagnostic: { stage: 'TLS' } })
  expect(toolFailure('code: AUTH_REQUIRED\nerror: denied', '', 1, 'awx-axi')).toMatchObject({ code: 'UPSTREAM_AUTH_FAILED', diagnostic: { stage: 'authentication' } })
  expect(rewriteSuggestions(homeDiagnostic(new AwxAxiError('fail', 'AUTH_REQUIRED')), 'awx-axi'))
    .toBe('awx: authentication required; Ask an administrator to update the managed credential\n')
  const raw = redactResult(rawRegion({ header: { job_stdout: { id: 42, lines: '1-1 of 1' } }, label: 'stdout', body: 'Run `awx-axi job list`\n',
    help: ['Run `awx-axi job events 42`', 'Run `awx-axi job stdout 42 --lines 1-200`'] })) as string
  const rewritten = rewriteSuggestions(raw, 'awx-axi')
  expect(rewritten).toContain('Run `awx-axi job list`\n')
  expect(rewritten).toContain('Run `artium-axi awx-axi job events 42`')
  expect(decode(rewriteSuggestions(encode({ job: '42 already finished (no-op)', help: ['Run `awx-axi job list`'] }) + '\n', 'awx-axi'))).toMatchObject({ job: '42 already finished (no-op)' })
})
