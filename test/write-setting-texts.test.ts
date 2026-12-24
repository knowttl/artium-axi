import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from 'vitest'
import { commandHelp } from '../src/cli/help.js'
import { createAdoAdapter } from '../src/server/adapters/ado.js'
import { awxWritePolicy, createAwxAdapter } from '../src/server/adapters/awx.js'
import { createFalconAdapter } from '../src/server/adapters/falcon.js'
import { hostedStatus } from '../src/server/adapters/hosted-status.js'
import { shodanCredentialGrants } from '../src/server/policy/credential-commands.js'
import { checkRawApiPolicy, namedWriteAllowed, shodanOperationsAllowed } from '../src/server/policy/policy.js'
import { commandSettings } from '../src/server/policy/tool-settings.js'
import { openStore } from '../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../src/server/store/key-provider.js'
import { discoveryHelp } from '../src/shared/discovery-help.js'
import { allowRawApi, seedToolUser } from './fixtures/tokens.js'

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
  expect(await launch(true)).toMatchObject({ AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS: '0' })
  expect(await launch(true, { allowWrites: true })).toMatchObject({ AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS: '1' })
  expect(await launch(false)).toMatchObject({ AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS: '1' })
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

test('the Azure DevOps help asks for a matching route only where the tool has Raw API routes', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-ado-help-'))
  const db = openStore(join(directory, 'artium.db'), new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') }))
  try {
    db.exec("INSERT INTO credentials (id, tool, name, schema_version, key_id, nonce, ciphertext, authentication_tag, read_only) VALUES ('lab', 'ado-axi', 'lab', 1, 'k', zeroblob(12), x'00', zeroblob(16), 0)")
    await seedToolUser(db)
    const patch = (routes: string[]) => {
      allowRawApi(db, 'ado-axi', 'read-writes', routes)
      try { checkRawApiPolicy(db, 'synthetic-development-user', createAdoAdapter({ getCredential: async () => ({}) }), ['api', 'PATCH', '_apis/wit/workitems/1', '--body', '{}']); return 'allowed' } catch (e) { return (e as { code: string }).code }
    }
    expect([patch([]), patch(['PATCH _apis/wit/workitems/*']), patch(['POST _apis/**'])]).toEqual(['allowed', 'allowed', 'RAW_API_DENIED'])
  } finally { db.close(); rmSync(directory, { recursive: true, force: true }) }
  expect(discoveryHelp('ado-axi')).toContain('requires Raw API read-writes access, not allowWrites, a relative path matching any configured write route and bounded JSON --body.')
  expect(discoveryHelp('ado-axi')).not.toContain('server-listed')
})

test('the Shodan help asks for a saved write policy always, and for a grant only where the stored list decides', () => {
  const ordinary = 'OP-013', credential = Object.keys(shodanCredentialGrants)[0]!, writes = { maxQueryCredits: 1, maxRequests: 10 }
  const allowed = (operation: string, stored: Record<string, unknown>) => [true, false].map(restricted => shodanOperationsAllowed(commandSettings('shodan-axi', stored, !restricted, []), 'writes', [operation]))
  expect(allowed(ordinary, { allowedOperations: { writes: [ordinary] } })).toEqual([false, false])
  expect(allowed(ordinary, { writes })).toEqual([false, true])
  expect(allowed(credential, { writes })).toEqual([false, false])
  expect(allowed(credential, { writes, allowedOperations: { writes: [credential] } })).toEqual([true, true])
  expect(discoveryHelp('shodan-axi')).toContain("a saved write policy, and an administrator grant for each operation while the tool's Restrict commands setting is on, and always for commands that handle credentials.")
})
