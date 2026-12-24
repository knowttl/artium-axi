import { expect, test } from 'vitest'
import { commandHelp } from '../src/cli/help.js'
import { awxWritePolicy, createAwxAdapter } from '../src/server/adapters/awx.js'
import { createFalconAdapter } from '../src/server/adapters/falcon.js'
import { hostedStatus } from '../src/server/adapters/hosted-status.js'
import { namedWriteAllowed } from '../src/server/policy/policy.js'
import { commandSettings } from '../src/server/policy/tool-settings.js'

// Each text about a stored write setting is checked next to the run it describes, with Restrict commands on and off.

const reference = { id: 'synthetic-awx', tool: 'awx-axi' as const, revision: 1 }
const outcome = (command: string, args: string[], stored: Record<string, unknown>, restricted: boolean) => {
  const settings = commandSettings('awx-axi', stored, !restricted, [command])
  return createAwxAdapter({ getSettings: () => settings, getCredential: async () => ({ origin: 'https://controller.example', token: 'CANARY-awx-token', ...settings }) }).prepare(args, reference)
    .then(call => call.environment, (e: { code: string }) => e.code)
}

test('the AWX texts say when Allow writes decides, and that a restricted launch with credential passwords needs it', async () => {
  const create = (restricted: boolean) => outcome('inventory create', ['inventory', 'create', 'Synthetic', '--confirm'], {}, restricted)
  const token = (restricted: boolean, stored = {}) => outcome('user token-create', ['user', 'token-create', '7', '--dry-run'], stored, restricted)
  const launch = (restricted: boolean, stored = {}) => outcome('api post', ['api', 'post', 'job_templates/7/launch/'], stored, restricted)
  expect(await create(true)).toBe('FLAG_BLOCKED')
  expect(await create(false)).toMatchObject({ AWX_AXI_ALLOW_CONFIG_WRITES: '1' })
  expect([await token(true), await token(false)]).toEqual(['FLAG_BLOCKED', 'FLAG_BLOCKED'])
  expect(await token(false, { allowWrites: true, allowSecurityAdministration: true })).toMatchObject({ AWX_AXI_ALLOW_SECURITY_WRITES: '1' })
  expect(await launch(true)).not.toHaveProperty('AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS')
  expect(await launch(true, { allowWrites: true })).toHaveProperty('AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS')
  expect(await launch(false)).toHaveProperty('AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS')
  for (const text of [commandHelp('awx-axi'), awxWritePolicy.read({}).unlocks]) {
    expect(text).toContain("These settings decide while the tool's Restrict commands setting is on, and always for commands that handle credentials.")
    expect(text).toContain('Raw api writes need none of them, but while Restrict commands is on, a launch that sends credential passwords needs Allow writes.')
  }
})

test('the download help asks for administrator enablement only while Restrict commands is on', () => {
  const allowed = (restricted: boolean, operations: string[]) => namedWriteAllowed('hybrid-axi', 'report-download-bin', commandSettings('hybrid-axi', { writes: { allowWrites: true, operations } }, !restricted, ['report-download-bin']))
  expect([allowed(true, ['submitUrl']), allowed(true, ['report-download-bin']), allowed(false, ['submitUrl'])]).toEqual([false, true, true])
  expect(commandHelp('download')).toContain("Each operation requires administrator enablement while the tool's Restrict commands setting is on, and always for commands that handle credentials.")
})

test('the Falcon status names a grant only for the commands a grant controls', async () => {
  const device = 'a'.repeat(32)
  const falcon = (command: string, args: string[], restricted: boolean, stdin?: string) => {
    const settings = commandSettings('falcon-axi', { writes: { allowWrites: false, operations: [] } }, !restricted, [command])
    return createFalconAdapter({ getSettings: () => settings, getCredential: async () => ({ clientId: 'CANARY-client', clientSecret: 'CANARY-secret', region: 'us-2' }) })
      .prepare(args, { id: 'synthetic-falcon', tool: 'falcon-axi', revision: 1 }, stdin === undefined ? undefined : { stdin }).then(() => 'runs', (e: { code: string }) => e.code)
  }
  const granted: [string, string[]][] = [['search start', ['search', 'start', '--query', 'synthetic']], ['malquery search', ['malquery', 'search', '--string', 'synthetic']], ['rtr run', ['rtr', 'run', device, '--command', 'ps', '--execute', '--confirm', `${device}:ps`]]]
  const free: [string, string[], string?][] = [['raw write', ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1', '--body-file', '-'], '{}'], ['identity graphql', ['identity', 'graphql', '--query', 'mutation { synthetic }']]]
  for (const [command, args] of granted) expect.soft(await falcon(command, args, true), command).toBe('FLAG_BLOCKED')
  for (const [command, args, stdin] of free) expect.soft(await falcon(command, args, true, stdin), command).toBe('runs')

  const result = { stdout: 'scopes: native\n', stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
  const sentences = hostedStatus('falcon-axi', { command: 'auth status', help: false }, result).stdout.split(/(?<=\.)\s+/)
  const needsGrant = sentences.filter(s => s.includes('require exact administrator grants')).join(' ')
  for (const name of ['Search start/stop', 'malquery search', 'rtr run']) expect.soft(needsGrant).toContain(name)
  expect(needsGrant).not.toMatch(/raw|graphql|all writes|^writes/i)
  expect(sentences).toContain('Raw write and identity graphql mutations need no administrator grant.')
})
