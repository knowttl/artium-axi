import { expect, test } from 'vitest'
import { join } from 'node:path'
import Database from 'better-sqlite3'
import { migrate } from '../store/db.js'
import { authorizeDelegatedCall, authorizeDelegatedOperation, checkDelegation, classifyDelegatedCommand, createDelegation, delegatedCommands, delegatedDiscovery, delegatedInstanceIds, passthroughReadOnly, resolveDelegatedCommand } from './delegations.js'
import { delegationScopeSchema } from '../../shared/api.js'
import { createAzAdapter } from '../adapters/az.js'
import { createAdoAdapter } from '../adapters/ado.js'
import { createAwxAdapter } from '../adapters/awx.js'
import { createMgAdapter } from '../adapters/mg.js'
import { createVectraAdapter } from '../adapters/vectra.js'
import { createLdapAdapter } from '../adapters/ldap.js'
import { createTechnitiumAdapter } from '../adapters/technitium.js'
import { createHybridAdapter } from '../adapters/hybrid.js'
import { createTenableAdapter } from '../adapters/tenable.js'
import { createFalconAdapter } from '../adapters/falcon.js'
import { createProxmoxAdapter } from '../adapters/proxmox.js'
import { createKubernetesAdapter } from '../adapters/kubernetes.js'
import { createGhAdapter } from '../adapters/gh.js'
import { createGiteaAdapter } from '../adapters/gitea.js'
import { createUnifiAdapter } from '../adapters/unifi.js'
import type { ToolName } from '../store/credential-store.js'
import { FakeCredentialStore } from '../../../test/fixtures/credential-store.js'

const source = { getCredential: async () => { throw new Error('Unexpected credential access') } }
const writeLog = join(process.cwd(), 'synthetic-writes.log')
const kubeBin = join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js')

function seedDb(tool: string, settings: Record<string, unknown>, enabled = true, granted = true) {
  const db = new Database(':memory:')
  migrate(db)
  db.exec(`INSERT INTO users (id, username, display_name, password_hash) VALUES ('synthetic-user', 'synthetic-user', 'S', 'h');
    INSERT INTO roles (id, name) VALUES ('synthetic-role', 'R');
    UPDATE users SET role_id = 'synthetic-role'`)
  db.prepare('INSERT INTO tools (name, enabled, pinned_version, native_settings) VALUES (?, ?, ?, ?)')
    .run(tool, Number(enabled), 'v', JSON.stringify(settings))
  if (granted) db.prepare("INSERT INTO role_tool_access (role_id, tool, later_level) VALUES ('synthetic-role', ?, 'write')").run(tool)
  new FakeCredentialStore([{ reference: { tool: tool as ToolName, id: 'synthetic-instance' }, value: {} }]).seed(db)
  return db
}

test.each([
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: false, candidates: ['issue list', 'issue create', 'issue edit'], allowed: ['issue list', 'issue create'], enabled: true, granted: true },
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: true, candidates: ['issue list', 'issue create'], allowed: ['issue list'], enabled: true, granted: true },
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: false, candidates: ['issue list'], allowed: [], enabled: false, granted: true },
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: false, candidates: ['issue list'], allowed: [], enabled: true, granted: false },
  { adapter: createAwxAdapter(source), settings: { allowWrites: true }, readOnly: false, candidates: ['job list', 'job cancel', 'user token-create'], allowed: ['job list', 'job cancel'], enabled: true, granted: true },
  { adapter: createFalconAdapter(source), settings: { writes: { allowWrites: true, operations: ['search start'] } }, readOnly: false, candidates: ['host list', 'search start', 'search stop'], allowed: ['host list', 'search start'], enabled: true, granted: true },
  { adapter: createUnifiAdapter(source, writeLog), settings: { writes: { allowWrites: true, operations: ['createAclRule'] } }, readOnly: false, candidates: ['doctor', 'acl-rule create', 'acl-rule delete'], allowed: ['doctor', 'acl-rule create'], enabled: true, granted: true },
  { adapter: createGiteaAdapter(source, writeLog), settings: { writes: { allowWrites: true, operations: ['issueCreateIssue'] } }, readOnly: false, candidates: ['repo view', 'issue create', 'issue edit'], allowed: ['repo view'], enabled: true, granted: true },
  { adapter: createTechnitiumAdapter(source), settings: { hostWrites: { allowWrites: true, operations: ['OP-119'] }, writes: { allowWrites: true, operations: ['OP-119', 'OP-120'] } }, readOnly: false, candidates: ['status', 'admin cluster init', 'admin cluster primary delete'], allowed: ['status', 'admin cluster init'], enabled: true, granted: true },
  { adapter: createProxmoxAdapter(source), settings: { hostWrites: { allowWrites: true, operations: ['OP-POST-c4fdd6f30b', 'OP-DELETE-db1a319dfa'] } }, readOnly: false, candidates: ['create /nodes/{node}/execute'], allowed: ['create /nodes/{node}/execute'], enabled: true, granted: true },
  { adapter: createProxmoxAdapter(source), settings: { hostWrites: { allowWrites: true, operations: ['OP-POST-c4fdd6f30b'] } }, readOnly: false, candidates: ['create /nodes/{node}/execute'], allowed: [], enabled: true, granted: true },
])('$adapter.name discovery matches execution authorization (readOnly=$readOnly, enabled=$enabled, granted=$granted)', ({ adapter, settings, readOnly, candidates, allowed, enabled, granted }) => {
  const db = seedDb(adapter.name, settings, enabled, granted)
  try {
    const delegation = { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name }] }), readOnly }
    const discovered = delegatedDiscovery(db, 'synthetic-user', delegation, [adapter]).flatMap(i => i.commands)
    const executable = candidates.filter(cmd => {
      try { authorizeDelegatedOperation(db, 'synthetic-user', delegation, adapter, classifyDelegatedCommand(adapter, [...cmd.split(' '), '--help'])); return true }
      catch { return false }
    })
    expect(executable).toEqual(allowed)
    expect(discovered.filter(c => candidates.includes(c))).toEqual([...allowed].sort())
  } finally { db.close() }
})

test('delegated help needs no write op and Technitium dns-client resolve checks import grants', () => {
  const gitea = createGiteaAdapter(source, writeLog)
  const db1 = seedDb(gitea.name, { writes: { allowWrites: true, operations: [] } })
  try {
    const del = { scopeJson: JSON.stringify({ tools: [{ tool: gitea.name }] }), readOnly: false }
    expect(() => authorizeDelegatedCall(db1, 'synthetic-user', del, gitea, ['issue', 'create', '--help'])).not.toThrow()
    expect(delegatedDiscovery(db1, 'synthetic-user', del, [gitea])[0].commands).not.toContain('issue create')
  } finally { db1.close() }

  const tech = createTechnitiumAdapter(source, writeLog)
  const args = ['dns-client', 'resolve', '--input-file', 'input.json']
  const mkInput = (imp: boolean) => ({ files: [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({ parameters: { domain: 's.test', ...(imp ? { import: true } : {}) } })).toString('base64') }] })
  for (const [host, native, ok] of [[['OP-077.import'], [], false], [['OP-077.import'], ['OP-077.import'], true]] as const) {
    const db = seedDb(tech.name, { hostWrites: { allowWrites: true, operations: [...host] }, writes: { allowWrites: true, operations: [...native] } })
    try {
      const del = { scopeJson: JSON.stringify({ tools: [{ tool: tech.name }] }), readOnly: false }
      expect(() => authorizeDelegatedCall(db, 'synthetic-user', del, tech, args, mkInput(false))).not.toThrow()
      if (ok) expect(() => authorizeDelegatedCall(db, 'synthetic-user', del, tech, args, mkInput(true))).not.toThrow()
      else expect(() => authorizeDelegatedCall(db, 'synthetic-user', del, tech, args, mkInput(true))).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
    } finally { db.close() }
  }
})

test('exact command resolution, aliases, wildcards refusal, sibling isolation, and escape-hatch exclusions', async () => {
  for (const [adapter, cmd] of [
    [createAzAdapter(source, writeLog), 'group list'], [createAdoAdapter(source), 'pr create'],
    [createMgAdapter(source, writeLog), 'entra user list'], [createVectraAdapter(source, writeLog), 'detection list'],
    [createLdapAdapter(source), 'entry search'], [createProxmoxAdapter(source), 'get /version'],
  ] as const) {
    const resolved = resolveDelegatedCommand(cmd, adapter)
    const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: [resolved] }] })
    const cls = adapter.classify(cmd.split(' '))
    expect(() => checkDelegation(scope, false, adapter, cls.command, cls.effect)).not.toThrow()
  }
  expect(resolveDelegatedCommand('wi links list', createAdoAdapter(source))).toBe('work-item link list')
  expect(resolveDelegatedCommand('post /nodes/{node}/execute', createProxmoxAdapter(source))).toBe('create /nodes/{node}/execute')
  expect(resolveDelegatedCommand('monitor activity-log list', createAzAdapter(source, writeLog))).toBe('activity list')
  expect(() => resolveDelegatedCommand('job *', createAdoAdapter(source))).toThrow('Wildcards are not supported yet.')
  expect(delegationScopeSchema.safeParse({ tools: [{ tool: 'az-axi', commands: [{ pattern: 'defender alerts *', operations: ['security alert update'] }] }] }).success).toBe(false)

  const awx = createAwxAdapter(source)
  expect(() => checkDelegation(JSON.stringify({ tools: [{ tool: 'awx-axi', commands: ['job list'] }] }), false, awx, 'job-template list', 'read'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
  expect(delegatedCommands(JSON.stringify({ tools: [{ tool: 'awx-axi' }] }), false, awx)).not.toContain('auth login')

  const pve = createProxmoxAdapter(source)
  expect(() => checkDelegation(JSON.stringify({ tools: [{ tool: 'proxmox-axi' }] }), false, pve, 'create /access/users/{userid}/token/{tokenid}', 'write'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))

  const tech = createTechnitiumAdapter(source)
  expect(() => checkDelegation(JSON.stringify({ tools: [{ tool: 'technitium-axi' }] }), false, tech, 'user create-token', 'write'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
  expect(() => checkDelegation(JSON.stringify({ tools: [{ tool: 'technitium-axi', commands: ['user create-token'] }] }), true, tech, 'user create-token', 'write'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
  expect(() => checkDelegation(JSON.stringify({ tools: [{ tool: 'technitium-axi', commands: ['user create-token'] }] }), false, tech, 'user create-token', 'write')).not.toThrow()

  const gh = createGhAdapter(source)
  const kube = await createKubernetesAdapter(source, kubeBin)
  expect(() => checkDelegation(JSON.stringify({ tools: [{ tool: 'gh-axi' }] }), false, gh, 'api', 'read')).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
  expect(() => checkDelegation(JSON.stringify({ tools: [{ tool: 'kubernetes-axi' }] }), false, kube, 'native -- get', 'read')).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test('Kubernetes workflow resolution, create token opt-in, and full prepare/preview/confirm authorization', async () => {
  const kube = await createKubernetesAdapter(source, kubeBin)
  expect(resolveDelegatedCommand('prepare -- create deployment', kube)).toBe('create deployment')
  const applyScope = JSON.stringify({ tools: [{ tool: 'kubernetes-axi', commands: ['apply'] }] })
  expect(delegatedCommands(applyScope, false, kube)).toEqual(expect.arrayContaining(['prepare -- apply', 'server-dry-run -- apply', 'preview', 'confirm']))
  expect(delegatedCommands(applyScope, true, kube)).not.toContain('prepare -- apply')

  for (const [acquireCredential, expected] of [[false, false], [true, true]] as const) {
    const db = seedDb('kubernetes-axi', { allowWrites: true, acquireCredential })
    try {
      const del = { scopeJson: JSON.stringify({ tools: [{ tool: 'kubernetes-axi', commands: ['create token'] }] }), readOnly: false }
      expect((delegatedDiscovery(db, 'synthetic-user', del, [kube])[0]?.commands ?? []).includes('prepare -- create token')).toBe(expected)
    } finally { db.close() }
  }
  const db = seedDb('kubernetes-axi', { allowWrites: true })
  try {
    const del = { scopeJson: JSON.stringify({ tools: [{ tool: 'kubernetes-axi', commands: ['set env'] }] }), readOnly: false }
    const key = '00000000-0000-4000-8000-000000000001'
    expect(authorizeDelegatedCall(db, 'synthetic-user', del, kube, ['prepare', '--', 'set', 'env', '--help'])).toEqual([{ command: 'set env', effect: 'write' }])
    expect(authorizeDelegatedCall(db, 'synthetic-user', del, kube, ['preview', key], undefined, 'set env')).toEqual([{ command: 'set env', effect: 'write' }])
    expect(authorizeDelegatedCall(db, 'synthetic-user', del, kube, ['confirm', key, '--digest', 'a'.repeat(64)], undefined, 'set env')).toEqual([{ command: 'set env', effect: 'write' }])
  } finally { db.close() }
})

test('raw API and open passthrough grants enforce apiWrites, passthroughReadOnly, instance scoping, and minting validation', async () => {
  const falcon = createFalconAdapter(source)
  const wide = { scopeJson: JSON.stringify({ tools: [{ tool: 'falcon-axi', instances: ['wide'] }] }), readOnly: false }
  const exact = { scopeJson: JSON.stringify({ tools: [{ tool: 'falcon-axi', commands: ['raw get'], instances: ['exact'] }] }), readOnly: false }
  expect(delegatedInstanceIds(wide, 'falcon-axi', 'raw get')).toEqual(new Set())
  expect(delegatedInstanceIds(exact, 'falcon-axi', 'raw get')).toEqual(new Set(['exact']))
  expect(passthroughReadOnly(JSON.stringify({ tools: [{ tool: 'falcon-axi', commands: ['identity graphql'], apiWrites: true, instances: ['lab'] }] }), falcon, 'identity graphql', 'prod')).toBe(true)
  expect(passthroughReadOnly(JSON.stringify({ tools: [{ tool: 'falcon-axi', commands: ['identity graphql'], apiWrites: true, instances: ['lab'] }] }), falcon, 'identity graphql', 'lab')).toBe(false)

  for (const [adapter, command, args] of [
    [createAdoAdapter(source), 'api', ['api', 'PATCH', '_apis/wit/workitems/42', '--body', '[]']],
    [createAzAdapter(source, writeLog), 'api', ['api', 'PUT', '/subscriptions/s/resourceGroups/s', '--body', '{}']],
    [falcon, 'identity graphql', ['identity', 'graphql', '--query', 'mutation { s }']],
    [createTenableAdapter(source, writeLog), 'raw write', ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags']],
    [createHybridAdapter(source, writeLog), 'api post', ['api', 'post', 'search/terms', '--form', '{}']],
  ] as const) {
    const db = seedDb(adapter.name, {})
    try {
      const auth = (apiWrites?: true) => authorizeDelegatedCall(db, 'synthetic-user',
        { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name, commands: [command], apiWrites }] }), readOnly: false }, adapter, [...args])
      expect(() => auth()).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
      expect(auth(true)).toEqual([{ command, effect: 'write' }])
    } finally { db.close() }
  }

  const db = seedDb('falcon-axi', {})
  try {
    const mint = (tools: object[], readOnly: boolean) => createDelegation(db, 'synthetic-user',
      { label: 'S', scope: { tools } as never, readOnly, reusable: false, expiresAt: Date.now() + 60_000 }, [falcon])
    expect(() => mint([{ tool: 'falcon-axi', commands: ['identity graphql'], apiWrites: true }], true)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
    expect(() => mint([{ tool: 'falcon-axi', commands: ['host list'], apiWrites: true }], false)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
    const ok = mint([{ tool: 'falcon-axi', commands: ['identity graphql', 'raw write'], apiWrites: true }], false)
    expect(JSON.parse((db.prepare('SELECT scope_json FROM delegations WHERE id = ?').get(ok.id) as { scope_json: string }).scope_json))
      .toEqual({ tools: [{ tool: 'falcon-axi', commands: ['identity graphql', 'raw write'], apiWrites: true }] })
  } finally { db.close() }
})
