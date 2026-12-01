import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { decode } from '@toon-format/toon'
import { withFakeService } from './fixture.js'
import { falconTestHosts } from './falcon-loopback-guard.js'
import { createFalconAdapter } from '../../src/server/adapters/falcon.js'
import { Runner } from '../../src/server/runner/runner.js'
import { loadTrustedCa } from '../../src/server/trusted-ca.js'
import { createApp } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { EmbeddedSecretSource } from '../../src/server/store/secret-source.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { allowRawApi, seedToolUser } from '../fixtures/tokens.js'

let held = () => {}
assert.ok(!readFileSync('/proc/net/route', 'utf8').split('\n').slice(1).some(line => line.split(/\s+/)[1] === '00000000'))
await withFakeService(async ({ directory, send }) => {
  const runner = await Runner.create(join(directory, 'calls'), loadTrustedCa({ ARTIUM_AXI_EXTRA_CA_FILE: join(directory, 'ca.crt') }))
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(directory, 'falcon.db'), provider)
  const initial = createCredentialStore(db, provider)
  await seedToolUser(db)
  db.exec("UPDATE users SET administrator = 1; UPDATE tools SET enabled = 1 WHERE name = 'falcon-axi'")
  initial.replaceCredential('falcon-axi', { clientId: 'CANARY-falcon-id', clientSecret: 'CANARY-falcon-secret', region: `https://${falconTestHosts[0]}`,
    rtr: { enabled: false, commands: ['ps'] } }, 0, 'synthetic-development-user', Date.now())
  const store = createCredentialStore(db, provider)
  const adapter = createFalconAdapter(new EmbeddedSecretSource(store), join(directory, 'writes.log'))
  const app = createApp({ db, audit: new Audit(db, Date.now, () => {}), runner, adapters: [adapter], credentialStore: store,
    resolver: new SharedIdentityResolver(store, db), environment: {} })
  try {
    const login = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { username: 'synthetic-user', password: 'CANARY-local-password' } })
    assert.equal(login.statusCode, 200, login.body)
    const headers = { authorization: `Bearer ${login.json().accessToken}` }
    const invoke = (args: string[], stdin?: string) => app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers, payload: { args, ...stdin === undefined ? {} : { stdin } } })
    const success = async (args: string[], stdin?: string) => {
      const response = await invoke(args, stdin)
      assert.equal(response.statusCode, 200, response.body)
      assert.equal(response.json().exitCode, 0, response.body)
      assert.doesNotMatch(response.body, /CANARY-|ARTIUM_SECRET_/)
      return response.json().stdout as string
    }
    const reauth = await app.inject({ method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })
    assert.equal(reauth.statusCode, 200, reauth.body)
    const proof = { ...headers, 'x-artium-reauth-ticket': reauth.json().ticket }
    const detail = () => app.inject({ url: '/v1/admin/tools/falcon-axi', headers: proof })
    const policy = async (operations: string[], enabled = true) => {
      const current = await detail()
      const response = await app.inject({ method: 'PATCH', url: '/v1/admin/tools/falcon-axi/write-access', headers: proof,
        payload: { enabled, operations, expectedRevision: current.json().revision } })
      assert.equal(response.statusCode, 200, response.body)
    }
    const evidence = async () => JSON.parse(await send('/__evidence')) as { mutations: number, requests: Array<{
      method: string, path: string, canaryReceived: boolean, operation?: string, exclusionIps?: string[]
    }> }
    const device = 'a'.repeat(32)
    const rtr = ['rtr', 'run', device, '--command', 'ps']
    assert.match(await success(rtr), /preview:/)
    assert.equal((await evidence()).mutations, 0)
    await success(['identity', 'graphql', '--query', 'query IdentityList { entities { nodes { entityId } } }'])
    assert.equal((await evidence()).mutations, 0)
    assert.equal((await invoke(['search', 'start', '--query', 'synthetic'])).statusCode, 400)
    await policy(['malquery search'])
    assert.match(await success(['malquery', 'search', '--string', 'synthetic']), /11111111-1111-4111-8111-111111111111/)
    assert.match(await success(['malquery', 'search', '--string', 'synthetic', '--fuzzy']), /synthetic-family/)
    const beforeDenied = (await evidence()).mutations
    assert.equal((await invoke(['search', 'start', '--query', 'synthetic'])).statusCode, 400)
    assert.equal((await evidence()).mutations, beforeDenied)
    await policy(['search start'])
    assert.match(await success(['search', 'start', '--query', 'synthetic']), /synthetic-search/)
    assert.match(await success(['search', 'status', 'synthetic-search']), /done/)
    assert.equal((await invoke(['search', 'stop', 'synthetic-search'])).statusCode, 400)
    await policy(['search stop'])
    assert.match(await success(['search', 'stop', 'synthetic-search']), /synthetic-search/)
    for (const command of [['host', 'usb'], ['identity', 'activity']]) {
      await policy([command.join(' ')])
      const before = (await evidence()).mutations
      await success([...command, device])
      assert.equal((await evidence()).mutations, before + 1)
    }
    const confirmation = (stdout: string) => /confirm: (.+)/.exec(stdout)![1].replace(/^"|"$/g, '')
    const ruleBody = JSON.stringify({ name: 'synthetic-rule', action: 'ALLOW', trigger: 'access', enabled: false, simulationMode: true })
    const mutation = JSON.stringify({ query: 'mutation SyntheticMutation { syntheticField }' })
    const graphqlWrite = ['raw', 'write', '--method', 'POST', '--path', '/identity-protection/combined/graphql/v1', '--body-file', '-']
    const exclusionIp = '192.0.2.10'
    const guarded = [
      { operation: 'identity rule create', command: ['identity', 'rule', 'create', '--body-file', '-'], stdin: ruleBody, path: '/identity-protection/entities/policy-rules/v1' },
      { operation: 'identity rule delete', command: ['identity', 'rule', 'delete', 'synthetic-rule-id'], stdin: undefined, path: '/identity-protection/entities/policy-rules/v1' },
      { operation: 'identity traffic-exclusion remove', command: ['identity', 'traffic-exclusion', 'remove', exclusionIp], stdin: undefined,
        path: '/identity-protection/combined/graphql/v1' },
    ]
    for (const { operation, command, stdin, path } of guarded) {
      await policy(['malquery search'])
      assert.equal((await invoke(command, stdin)).statusCode, 400)
      assert.equal((await invoke([...command, '--execute', '--confirm', 'synthetic'], stdin)).statusCode, 400)
      await policy([operation])
      const before = await evidence()
      const preview = await success(command, stdin)
      assert.match(preview, /preview:/)
      assert.deepEqual(await evidence(), before)
      const wrong = await invoke([...command, '--execute', '--confirm', 'wrong'], stdin)
      assert.notEqual(wrong.json().exitCode, 0, wrong.body)
      assert.deepEqual(await evidence(), before)
      const output = await success([...command, '--execute', '--confirm', confirmation(preview)], stdin)
      const after = await evidence()
      const sent = after.requests.slice(before.requests.length)
      assert.equal(after.mutations, before.mutations + 1)
      if (operation === 'identity traffic-exclusion remove') {
        assert.deepEqual(sent.filter(row => row.path !== '/oauth2/token').map(row => [row.method, row.path, row.operation, row.exclusionIps]), [
          ['POST', path, 'TrafficInspectionExclusions', undefined],
          ['POST', path, 'RemoveTrafficInspectionExclusions', [exclusionIp]],
          ['POST', path, 'TrafficInspectionExclusions', undefined],
        ])
        const result = decode(output) as { before: unknown, after: unknown }
        assert.deepEqual(result.before, [{ ip: exclusionIp, status: 'ACTIVE', protocol: null, port: null }])
        assert.deepEqual(result.after, [])
      } else assert.equal(sent.filter(row => row.path === path).length, 1)
    }
    await policy(['malquery search'], false)
    const removal = 'mutation RemoveTrafficInspectionExclusions($input: IpList!) {\n  removeFromTrafficInspectionExclusionList(input: $input) {\n    __typename\n  }\n}'
    const remove = (ip: string) => ['identity', 'graphql', '--query', removal, '--variables', JSON.stringify({ input: { ipList: [ip] } })]
    const excluded = async () => {
      const listed = await success(['identity', 'graphql', '--query', 'query TrafficInspectionExclusions { trafficInspectionExclusionListStatus { ip status protocol port } }'])
      return JSON.stringify(decode(listed))
    }
    const refused = async (args: string[], stdin: string | undefined, headers: Record<string, string>, status: number) => {
      const before = await evidence()
      const response = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers, payload: { args, ...stdin === undefined ? {} : { stdin } } })
      assert.equal(response.statusCode, status, response.body)
      assert.equal((await evidence()).mutations, before.mutations)
    }
    const passthrough = async (args: string[], stdin: string | undefined, run: (args: string[], stdin?: string) => Promise<unknown>, ip?: string) => {
      const before = await evidence()
      await run(args, stdin)
      const after = await evidence()
      const sent = after.requests.slice(before.requests.length).filter(row => row.path === '/identity-protection/combined/graphql/v1')
      assert.equal(after.mutations, before.mutations + 1)
      assert.equal(sent.length, 1)
      if (ip) assert.deepEqual([sent[0].operation, sent[0].exclusionIps], ['RemoveTrafficInspectionExclusions', [ip]])
    }
    assert.match(await excluded(), /192\.0\.2\.20/)
    await passthrough(remove('192.0.2.20'), undefined, success, '192.0.2.20')
    assert.doesNotMatch(await excluded(), /192\.0\.2\.20/)
    await refused([...graphqlWrite], mutation, headers, 403)
    allowRawApi(db, 'falcon-axi', 'read')
    await refused([...graphqlWrite], mutation, headers, 403)
    allowRawApi(db, 'falcon-axi', 'read-writes', [])
    await passthrough([...graphqlWrite], mutation, success)
    db.prepare("UPDATE credentials SET read_only = 1 WHERE tool = 'falcon-axi'").run()
    await refused(remove('192.0.2.30'), undefined, headers, 400)
    await refused([...graphqlWrite], mutation, headers, 400)
    assert.match(await excluded(), /192\.0\.2\.30/)
    db.prepare("UPDATE credentials SET read_only = 0 WHERE tool = 'falcon-axi'").run()
    const delegated = async (tools: object[], readOnly = false) => {
      const minted = await app.inject({ method: 'POST', url: '/v1/account/tokens', headers: { ...headers, 'x-artium-reauth-ticket': (await app.inject({
        method: 'POST', url: '/v1/auth/reauth', headers, payload: { password: 'CANARY-local-password' } })).json().ticket },
      payload: { label: 'Synthetic', scope: { tools }, readOnly, reusable: false, expiresAt: Date.now() + 600_000 } })
      assert.equal(minted.statusCode, 200, minted.body)
      const exchanged = await app.inject({ method: 'POST', url: '/v1/auth/delegated', payload: { token: minted.json().token } })
      assert.equal(exchanged.statusCode, 200, exchanged.body)
      return { authorization: `Bearer ${exchanged.json().accessToken}` }
    }
    const readGrants = await delegated([{ tool: 'falcon-axi' }, { tool: 'falcon-axi', commands: ['raw write', 'identity graphql'] }])
    await refused(remove('192.0.2.30'), undefined, readGrants, 403)
    await refused([...graphqlWrite], mutation, readGrants, 403)
    const readOnlyToken = await delegated([{ tool: 'falcon-axi' }], true)
    await refused(remove('192.0.2.30'), undefined, readOnlyToken, 403)
    assert.match(await excluded(), /192\.0\.2\.30/)
    const writeGrants = await delegated([{ tool: 'falcon-axi', commands: ['raw write', 'identity graphql'], apiWrites: true }])
    const asDelegate = async (args: string[], stdin?: string) => {
      const response = await app.inject({ method: 'POST', url: '/v1/tools/falcon-axi/run', headers: writeGrants, payload: { args, ...stdin === undefined ? {} : { stdin } } })
      assert.equal(response.statusCode, 200, response.body)
      assert.equal(response.json().exitCode, 0, response.body)
    }
    await passthrough(remove('192.0.2.30'), undefined, asDelegate, '192.0.2.30')
    await passthrough([...graphqlWrite], mutation, asDelegate)
    assert.doesNotMatch(await excluded(), /192\.0\.2\.30/)
    await policy(['search start'])
    const beforeLost = (await evidence()).mutations
    await send('/__falcon/drop-search')
    const lost = await invoke(['search', 'start', '--query', 'synthetic'])
    assert.notEqual(lost.json().exitCode, 0, lost.body)
    assert.equal((await evidence()).mutations, beforeLost + 1, 'Lost search response must not replay creation')
    await policy(['rtr run'])
    const execute = [...rtr, '--execute', '--confirm', `${device}:ps`]
    const beforeRtr = (await evidence()).mutations
    const optIn = await invoke(execute)
    assert.notEqual(optIn.json().exitCode, 0, optIn.body)
    assert.match(optIn.json().stdout, /READ_ONLY_VIOLATION/)
    assert.equal((await evidence()).mutations, beforeRtr)
    const current = await detail()
    const opted = await app.inject({ method: 'PATCH', url: '/v1/admin/tools/falcon-axi', headers: proof,
      payload: { expectedRevision: current.json().revision, nativeSettings: { ...current.json().nativeSettings, rtr: { enabled: true, commands: ['ps'] } } } })
    assert.equal(opted.statusCode, 200, opted.body)
    assert.match(await success(execute), /synthetic process list/)
    assert.equal((await evidence()).mutations, beforeRtr + 3)
    const narrowed = await invoke(['rtr', 'run', device, '--command', 'users', '--execute', '--confirm', `${device}:users`])
    assert.notEqual(narrowed.json().exitCode, 0, narrowed.body)
    assert.equal((await evidence()).mutations, beforeRtr + 3)
    await send('/__falcon/hold-rtr?enabled=true')
    const controller = new AbortController()
    held = () => controller.abort()
    const prepared = await adapter.prepare(execute, store.findCredential('falcon-axi')!)
    await assert.rejects(runner.run('synthetic-development-user', prepared.executable, prepared.args, prepared.environment,
      prepared.secrets, { ...prepared.limits, signal: controller.signal }, {}, prepared.files), { code: 'CANCELLED' })
    assert.equal((await evidence()).requests.filter(row => row.method === 'DELETE' && row.path === '/real-time-response/entities/sessions/v1').length, 2)
    db.prepare("DELETE FROM role_tools WHERE tool = 'falcon-axi'").run()
    assert.equal((await invoke(['detection', 'list'])).statusCode, 403)
    assert.ok((await evidence()).requests.every(row => row.canaryReceived), 'Every native request must use the managed canary identity')
    assert.doesNotMatch(JSON.stringify(db.prepare('SELECT * FROM audit').all()), /CANARY-|ARTIUM_SECRET_/)
    console.log(JSON.stringify({ falcon: '1.4.0', writes: 'exact grants, default off, for identity policy rules and traffic exclusion removal',
      passthrough: 'identity graphql mutations and raw writes sent without a write grant; refused by read-only instances, read-only tokens and read grants', rtr: 'profile opt-in, command restriction, native confirm and cancellation cleanup',
      search: 'no automatic replay after lost response', network: 'guarded loopback only', credentials: 'profile SecretRefs and redacted audit' }))
  } finally { await app.close(); db.close(); await runner.shutdown() }
}, () => held(), { port: 443, hosts: ['localhost', ...falconTestHosts] })
