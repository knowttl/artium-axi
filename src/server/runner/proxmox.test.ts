import { watch } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { PreparedCall } from '../adapters/types.js'
import { acquireProxmox, ProxmoxAccess, proxmoxTrust } from './proxmox.js'
import { Runner, type RunnerResult } from './runner.js'
import { runnerLimits } from '../config.js'
import { createCredentialStore, openStore } from '../store/db.js'
import { EnvironmentKeyProvider } from '../store/key-provider.js'
import { ProtectedResults } from '../protected-results.js'
import { proxmoxProfile } from '../adapters/proxmox.js'
import { createDelegation } from '../auth/delegations.js'
import { exchangeDelegation, verifyPrincipal } from '../auth/tokens.js'
import { issueTestAccessToken, seedToolUser } from '../../../test/fixtures/tokens.js'
import { SharedIdentityResolver } from '../policy/identity-resolver.js'

let root: string, runner: Runner, dbSeq = 0
beforeEach(async () => { root = await mkdtemp(join(tmpdir(), 'artium-proxmox-test-')); runner = await Runner.create(join(root, 'calls')) })
afterEach(async () => { await runner.shutdown(); vi.useRealTimers(); await rm(root, { recursive: true, force: true }) })

function prepared(script: string): PreparedCall {
  return { executable: process.execPath, args: ['auth.mjs'], environment: {
    PROXMOX_AXI_REQUEST_ID: 'synthetic-request', PROXMOX_AXI_ACTOR: 'synthetic-actor', PROXMOX_AXI_CREDENTIAL_REVISION: 'synthetic:1',
  }, files: [{ name: 'auth.mjs', content: script }], secrets: [], limits: { timeoutMs: 5000 },
  proxmox: { origin: 'https://synthetic.invalid', identity: 'automation@pve', password: true, authenticate: true } }
}
const ticketScript = (expiresExpr: string) => `import {writeSync} from 'node:fs';
  const binding={origin:'https://synthetic.invalid',identity:'automation@pve',operation:'auth acquire',
    request:process.env.PROXMOX_AXI_REQUEST_ID,actor:process.env.PROXMOX_AXI_ACTOR,credentialRevision:process.env.PROXMOX_AXI_CREDENTIAL_REVISION};
  const payload={session:'00000000-0000-4000-8000-000000000001',state:'ready',expires:${expiresExpr},ticket:'CANARY-ticket',csrfPreventionToken:'CANARY-csrf'};
  const bytes=Buffer.from(JSON.stringify({version:1,binding,payload})),h=Buffer.alloc(4);
  h.writeUInt32BE(bytes.length);writeSync(Number(process.env.PROXMOX_AXI_RESULT_FD),Buffer.concat([h,bytes]));`

async function withAccess(check: (execute: (delegated: boolean) => Promise<RunnerResult>, revoke: () => void) => Promise<void>) {
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(root, `store-${++dbSeq}.db`), provider), userId = 'synthetic-development-user'
  await seedToolUser(db); db.exec("UPDATE tools SET enabled = 1 WHERE name = 'proxmox-axi'")
  const store = createCredentialStore(db, provider), results = new ProtectedResults()
  const password = { origin: 'https://synthetic.invalid', auth: 'password', userId: 'automation@pve', password: 'CANARY-password' }
  const credential = store.replaceCredential('proxmox-axi', password, 0, userId, Date.now())
  const access = new ProxmoxAccess(db, new SharedIdentityResolver(store, db), runner, results)
  const delegation = createDelegation(db, userId, { label: 'S', scope: { tools: [{ tool: 'proxmox-axi' }] }, readOnly: true, reusable: true, expiresAt: Date.now() + 600_000 }, [])
  const execute = (delegated: boolean) => {
    const token = delegated ? exchangeDelegation(db, delegation.token).accessToken : issueTestAccessToken(db, userId)
    const call = prepared(ticketScript('Date.now()+240000'))
    const profile = proxmoxProfile.prepare('proxmox-axi', password, undefined, true)
    call.files.push(...profile.files); Object.assign(call.environment, profile.environment); call.secrets.push(...profile.secrets)
    return access.execute({ userId, familyId: verifyPrincipal(db, token).familyId, credential, delegated, requestId: 'synthetic-request' }, call,
      limits => runner.run('proxmox-axi', userId, process.execPath, ['-e', 'console.log("synthetic result")'], {}, [], { ...limits, delegated }), () => {})
  }
  try { await check(execute, () => { db.exec("UPDATE role_tools SET all_instances=0 WHERE role_id='synthetic-role' AND tool='proxmox-axi'") }) }
  finally { await access.close(); results.clear(); db.close() }
}

test('ProxmoxAccess rejects revoked instance grants and preserves creator admission slots under delegation (R9)', async () => {
  await withAccess(async (execute, revoke) => {
    await expect(execute(true)).resolves.toMatchObject({ stdout: 'synthetic result\n' })
    await expect(execute(true)).resolves.toMatchObject({ stdout: 'synthetic result\n' })
    await expect(execute(true)).rejects.toMatchObject({ code: 'TOO_MANY_CALLS' })
    await expect(execute(false)).resolves.toMatchObject({ stdout: 'synthetic result\n' })
    await expect(execute(false)).resolves.toMatchObject({ stdout: 'synthetic result\n' })
    await expect(execute(false)).rejects.toMatchObject({ code: 'TOO_MANY_CALLS' })
    revoke()
    await expect(execute(false)).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
  })
  await withAccess(async execute => {
    let release!: () => void; const gate = new Promise<void>(r => { release = r })
    const held = [runner.runManaged('synthetic-development-user', undefined, () => gate, true), runner.runManaged('synthetic-development-user', undefined, () => gate, true)]
    const pending = [execute(true), execute(true)], refused = execute(true).catch(e => e), creator = execute(false)
    try {
      await expect(Promise.race([refused, creator])).resolves.toMatchObject({ code: 'TOO_MANY_CALLS' })
      await expect(creator).resolves.toMatchObject({ stdout: 'synthetic result\n' })
    } finally { release(); await Promise.all([...held, ...pending, refused, creator]) }
  })
})

test('acquireProxmox enforces delegated admission, maps native errors, handles cancel, and tolerates wall-clock rollback', async () => {
  for (const [toolCode, code, stage] of [['AUTH_REQUIRED', 'UPSTREAM_AUTH_FAILED', 'authentication'], ['SERVER_UNREACHABLE', 'UPSTREAM_NETWORK_FAILED', 'TCP'],
    ['TLS_UNTRUSTED', 'UPSTREAM_TLS_FAILED', 'TLS'], ['AUTH_RESPONSE_INVALID', 'UPSTREAM_RESPONSE_INVALID', 'response']]) {
    const call = prepared(`console.log(JSON.stringify({error:{code:${JSON.stringify(toolCode)},message:'Fail'}})); process.exitCode=1`)
    await expect(acquireProxmox(runner, 'synthetic-user', call, [], undefined, () => {})).rejects.toMatchObject({ code, diagnostic: { stage, toolCode } })
  }
  const ac = new AbortController(), watcher = watch(root, (_, n) => { if (n === 'ready') ac.abort() })
  const cancelCall = prepared("import {writeFileSync} from 'node:fs'; writeFileSync(process.env.READY_FILE,'r'); setInterval(()=>{},1000)")
  cancelCall.environment.READY_FILE = join(root, 'ready')
  try { await expect(acquireProxmox(runner, 'synthetic-user', cancelCall, [], ac.signal, () => {})).rejects.toMatchObject({ code: 'CANCELLED', processStarted: false }) }
  finally { watcher.close() }

  const issuedAt = Date.now(), expires = issuedAt + 300000
  vi.useFakeTimers({ toFake: ['Date'] }); vi.setSystemTime(issuedAt - 500)
  await expect(acquireProxmox(runner, 'synthetic-user', prepared(ticketScript(String(expires))), [], undefined, () => {}))
    .resolves.toEqual({ ticket: 'CANARY-ticket', csrfPreventionToken: 'CANARY-csrf', expires })
  vi.useRealTimers()

  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const a1 = new AbortController(), a2 = new AbortController()
  const hold = (s: AbortSignal) => new Promise<void>(r => s.addEventListener('abort', () => r(), { once: true }))
  const active = [runner.runManaged('synthetic-user', a1.signal, hold, true), runner.runManaged('synthetic-user', a2.signal, hold, true)]
  const pending = acquireProxmox(runner, 'synthetic-user', prepared('process.exit(1)'), [], undefined, () => {}, true).catch(e => e)
  await vi.advanceTimersByTimeAsync(runnerLimits.admissionWaitMs)
  expect(await pending).toMatchObject({ code: 'TOO_MANY_CALLS', processStarted: false })
  a1.abort(); a2.abort(); await Promise.all(active)
})

test('rotating one Proxmox instance invalidates only its protected results', async () => {
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') })
  const db = openStore(join(root, `store-${++dbSeq}.db`), provider), userId = 'synthetic-development-user'
  await seedToolUser(db); db.exec("UPDATE tools SET enabled = 1 WHERE name = 'proxmox-axi'")
  const store = createCredentialStore(db, provider), results = new ProtectedResults(), access = new ProxmoxAccess(db, new SharedIdentityResolver(store, db), runner, results)
  const value = { origin: 'https://synthetic.invalid', auth: 'api-token', tokenId: 'reader@pve!test', token: 'CANARY-token' }
  const lab = store.createInstance('proxmox-axi', { name: 'lab', description: '' }, value, userId, Date.now())
  const prod = store.createInstance('proxmox-axi', { name: 'production', description: '' }, value, userId, Date.now())
  const familyId = verifyPrincipal(db, issueTestAccessToken(db, userId)).familyId
  const scope = (i: typeof lab) => { const c = { id: i.id, tool: 'proxmox-axi' as const, revision: i.revision }; return { userId, familyId, operation: 's', credential: c, trustRevision: proxmoxTrust(db, c) } }
  const [labRes, prodRes] = [lab, prod].map(i => results.reserve(scope(i)).commit(Buffer.from('CANARY-result')).id)
  try {
    store.replaceInstance('proxmox-axi', 'lab', { ...value, token: 'CANARY-rotated' }, lab.id, lab.revision, userId, Date.now())
    await access.reconcile()
    expect(() => results.take(labRes!, scope(lab))).toThrow(expect.objectContaining({ code: 'NOT_FOUND' }))
    expect(results.take(prodRes!, scope(prod)).toString()).toBe('CANARY-result')
  } finally { await access.close(); results.clear(); db.close() }
})
