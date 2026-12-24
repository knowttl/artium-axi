import { join } from 'node:path'
import { expect, test, vi } from 'vitest'
import { createMgAdapter } from '../../src/server/adapters/mg.js'
import { loadCredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { redactArguments } from '../../src/server/audit/redact.js'
import { Runner } from '../../src/server/runner/runner.js'
import { withFakeService } from '../fake-service/fixture.js'

const credential = { mode: 'application', auth: 'client-secret', clientSecret: 'CANARY-graph-secret',
  tenantId: '00000000-0000-0000-0000-000000000001', clientId: '00000000-0000-0000-0000-000000000002' }
const reference = { id: 'synthetic-mail', tool: 'mg-axi' as const, revision: 1 }
const profile = () => loadCredentialProfile('mg-axi', join(process.cwd(), 'tools/node_modules/@knowttl/mg-axi/axi-credential.schema.json'))!

test('MG hosted mail reads execute through published profile and fake Graph without leaking secrets', async () => {
  await withFakeService(async ({ directory }) => {
    const adapter = createMgAdapter({ getCredential: async () => ({ ...credential, enabledPacks: ['entra', 'mail'] }) },
      join(directory, 'writes.log'), profile())
    const runner = await Runner.create(join(directory, 'calls'))
    try {
      for (const [args, expected] of [
        [['mail', 'folder', 'list'], 'Synthetic Inbox'],
        [['mail', 'message', 'list'], 'Synthetic Mail'],
        [['mail', 'attachment', 'list', '--id', 'synthetic-message'], 'metadata.txt'],
      ] as const) {
        const call = await adapter.prepare([...args, '--mailbox', 'mailbox@contoso.example'], reference)
        const result = await runner.run('hybrid-axi', 'synthetic-user', process.execPath,
          [join(process.cwd(), 'test/fake-tool/mg-adapter-child.mjs'), ...call.args],
          call.environment, call.secrets, call.limits, {}, call.files)
        expect(result.exitCode, result.stdout + result.stderr).toBe(0)
        expect(result.stdout).toContain(expected)
        expect(result.stdout).not.toContain('DO-NOT-PRINT')
        expect(result.stdout + result.stderr).not.toContain('CANARY-graph-secret')
      }
    } finally {
      await runner.shutdown()
    }
  })
})

test('MG mail requires admin opt-in and application credentials, while Entra accepts delegated credentials', async () => {
  const noOptIn = createMgAdapter({ getCredential: async () => credential }, '/tmp/synthetic-writes.log', profile())
  await expect(noOptIn.prepare(['mail', 'message', 'list', '--mailbox', 'mailbox@contoso.example'], reference))
    .rejects.toMatchObject({ code: 'FLAG_BLOCKED' })

  const delegated = { mode: 'delegated', tenantId: credential.tenantId, clientId: credential.clientId, token: 'CANARY-serialized-msal-cache' }
  const mailDelegated = createMgAdapter({ getCredential: async () => delegated, getSettings: () => ({ enabledPacks: ['entra', 'mail'] }) },
    '/tmp/synthetic-writes.log', profile())
  await expect(mailDelegated.prepare(['mail', 'message', 'list', '--mailbox', 'me'], reference))
    .rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })

  const entraDelegated = createMgAdapter({ getCredential: async () => ({ ...delegated, enabledPacks: ['entra'] }) },
    '/tmp/synthetic-writes.log', profile())
  const call = await entraDelegated.prepare(['entra', 'user', 'list'], reference)
  expect(call.args).toEqual(['entra', 'user', 'list'])
  expect(call.secrets).toContain(delegated.token)
})

test('MG refuses unavailable mail writes before credentials and redacts sensitive flags', async () => {
  const getCredential = vi.fn()
  const adapter = createMgAdapter({ getCredential }, '/tmp/synthetic-writes.log', profile())
  for (const args of [['mail', 'message', 'send'], ['mail', 'message', 'permanentDelete'], ['mail', 'attachment', 'save']]) {
    await expect(adapter.prepare(args, reference)).rejects.toBeDefined()
  }
  expect(getCredential).not.toHaveBeenCalled()

  for (const flag of ['search', 'filter', 'mailbox', 'id', 'folder', 'confirm']) {
    const args = ['mail', 'message', 'list', `--${flag}`, 'CANARY-private-value']
    expect(redactArguments(args, adapter.sensitiveArguments(args))).toEqual(['mail', 'message', 'list', `--${flag}`, '[redacted]'])
  }
})
