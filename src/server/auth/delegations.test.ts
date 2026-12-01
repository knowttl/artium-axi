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
import { createCheckpointAdapter } from '../adapters/checkpoint.js'
import { createBeyondtrustAdapter } from '../adapters/beyondtrust.js'
import { createProxmoxAdapter } from '../adapters/proxmox.js'
import { createKubernetesAdapter } from '../adapters/kubernetes.js'
import { createGhAdapter } from '../adapters/gh.js'
import { createGiteaAdapter } from '../adapters/gitea.js'
import { createUnifiAdapter } from '../adapters/unifi.js'
import giteaInventory from '../../../tools/inventories/gitea-axi.json' with { type: 'json' }

const source = { getCredential: async () => { throw new Error('Unexpected credential access') } }
const writeLog = join(process.cwd(), 'synthetic-writes.log')

test.each([
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: false,
    candidates: ['issue list', 'issue create', 'issue edit'], allowed: ['issue list', 'issue create'], enabled: true, granted: true },
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: true,
    candidates: ['issue list', 'issue create', 'issue edit'], allowed: ['issue list'], enabled: true, granted: true },
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: false, operations: ['issue create'] } }, readOnly: false,
    candidates: ['issue list', 'issue create', 'issue edit'], allowed: ['issue list'], enabled: true, granted: true },
  { adapter: createAwxAdapter(source), settings: { allowWrites: true }, readOnly: false,
    candidates: ['job list', 'job cancel', 'user token-create'], allowed: ['job list', 'job cancel'], enabled: true, granted: true },
  { adapter: createAwxAdapter(source), settings: { allowWrites: false }, readOnly: false,
    candidates: ['job list', 'job cancel', 'user token-create'], allowed: ['job list'], enabled: true, granted: true },
  { adapter: createAdoAdapter(source), settings: { allowWrites: true }, readOnly: false,
    candidates: ['pr list', 'pr create'], allowed: ['pr list', 'pr create'], enabled: true, granted: true },
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: false,
    candidates: ['issue list', 'issue create', 'issue edit'], allowed: [], enabled: false, granted: true },
  { adapter: createGhAdapter(source), settings: { writes: { allowWrites: true, operations: ['issue create'] } }, readOnly: false,
    candidates: ['issue list', 'issue create', 'issue edit'], allowed: [], enabled: true, granted: false },
  { adapter: createUnifiAdapter(source, writeLog), settings: { writes: { allowWrites: true, operations: ['createAclRule'] } }, readOnly: false,
    candidates: ['doctor', 'acl-rule create', 'acl-rule delete'], allowed: ['doctor', 'acl-rule create'], enabled: true, granted: true },
  { adapter: createUnifiAdapter(source, writeLog), settings: { writes: { allowWrites: true, operations: [] } }, readOnly: false,
    candidates: ['doctor', 'acl-rule create', 'acl-rule delete'], allowed: ['doctor'], enabled: true, granted: true },
  { adapter: createFalconAdapter(source), settings: { writes: { allowWrites: true, operations: ['search start'] } }, readOnly: false,
    candidates: ['host list', 'search start', 'search stop'], allowed: ['host list', 'search start'], enabled: true, granted: true },
  { adapter: createFalconAdapter(source), settings: { writes: { allowWrites: false, operations: ['search start'] } }, readOnly: false,
    candidates: ['host list', 'search start', 'search stop'], allowed: ['host list'], enabled: true, granted: true },
  { adapter: createGiteaAdapter(source, writeLog), settings: { writes: { allowWrites: true, operations: ['issueCreateIssue'] } }, readOnly: false,
    candidates: ['repo view', ...giteaInventory.commands.filter(route => route.effect === 'write').map(route => route.command)],
    allowed: ['repo view'], enabled: true, granted: true },
  { adapter: createGiteaAdapter(source, writeLog), settings: { writes: { allowWrites: true, operations: ['issueEditIssue'] } }, readOnly: false,
    candidates: ['repo view', 'issue create', 'issue edit', 'issue close'], allowed: ['repo view'], enabled: true, granted: true },
  { adapter: createGiteaAdapter(source, writeLog), settings: { writes: { allowWrites: true, operations: [] } }, readOnly: false,
    candidates: ['repo view', 'issue create', 'issue edit'], allowed: ['repo view'], enabled: true, granted: true },
  { adapter: createTechnitiumAdapter(source), readOnly: false, enabled: true, granted: true,
    settings: { hostWrites: { allowWrites: true, operations: ['OP-119'] }, writes: { allowWrites: true, operations: ['OP-119', 'OP-120'] } },
    candidates: ['status', 'admin cluster init', 'admin cluster primary delete'], allowed: ['status', 'admin cluster init'] },
  { adapter: createTechnitiumAdapter(source), readOnly: false, enabled: true, granted: true,
    settings: { hostWrites: { allowWrites: true, operations: ['OP-119', 'OP-120'] }, writes: { allowWrites: true, operations: ['OP-120'] } },
    candidates: ['status', 'admin cluster init', 'admin cluster primary delete'], allowed: ['status', 'admin cluster primary delete'] },
  { adapter: createTechnitiumAdapter(source), readOnly: false, enabled: true, granted: true,
    settings: { hostWrites: { allowWrites: true, operations: ['OP-119'] } },
    candidates: ['status', 'admin cluster init'], allowed: ['status'] },
  { adapter: createTechnitiumAdapter(source), readOnly: false, enabled: true, granted: true,
    settings: { hostWrites: { allowWrites: true, operations: ['OP-119'] }, writes: { allowWrites: true, operations: ['OP-119'] } },
    candidates: ['status', 'dns-client resolve'], allowed: ['status', 'dns-client resolve'] },
  { adapter: createTechnitiumAdapter(source), readOnly: false, enabled: true, granted: true,
    settings: { hostWrites: { allowWrites: true, operations: ['OP-077.import'] }, writes: { allowWrites: true, operations: ['OP-077.import'] } },
    candidates: ['status', 'dns-client resolve'], allowed: ['status', 'dns-client resolve'] },
  { adapter: createProxmoxAdapter(source), settings: { hostWrites: { allowWrites: true, operations: ['OP-DELETE-d6b1eb65f2'] } }, readOnly: false,
    candidates: ['task status', 'task cancel', 'delete /nodes/{node}/lxc/{vmid}'], allowed: ['task status', 'task cancel'], enabled: true, granted: true },
  { adapter: createProxmoxAdapter(source), settings: { hostWrites: { allowWrites: false, operations: ['OP-DELETE-d6b1eb65f2'] } }, readOnly: false,
    candidates: ['task status', 'task cancel'], allowed: ['task status'], enabled: true, granted: true },
  { adapter: createProxmoxAdapter(source), settings: { hostWrites: { allowWrites: true, operations: ['OP-POST-c4fdd6f30b'] } }, readOnly: false,
    candidates: ['create /nodes/{node}/execute'], allowed: [], enabled: true, granted: true },
  { adapter: createProxmoxAdapter(source), settings: { hostWrites: { allowWrites: true, operations: ['OP-POST-c4fdd6f30b', 'OP-DELETE-db1a319dfa'] } }, readOnly: false,
    candidates: ['create /nodes/{node}/execute'], allowed: ['create /nodes/{node}/execute'], enabled: true, granted: true },
  { adapter: createProxmoxAdapter(source), settings: { hostWrites: { allowWrites: true, operations: ['OP-DELETE-db1a319dfa'] } }, readOnly: false,
    candidates: ['create /nodes/{node}/execute'], allowed: [], enabled: true, granted: true },
])('$adapter.name discovery matches execution authorization under $settings, readOnly=$readOnly, enabled=$enabled, granted=$granted (R17)',
  ({ adapter, settings, readOnly, candidates, allowed, enabled, granted }) => {
    const db = new Database(':memory:')
    try {
      migrate(db)
      db.exec(`INSERT INTO users (id, username, display_name, password_hash)
        VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
        INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
        INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role')`)
      db.prepare('INSERT INTO tools (name, enabled, pinned_version, native_settings) VALUES (?, ?, ?, ?)')
        .run(adapter.name, Number(enabled), 'synthetic-version', JSON.stringify(settings))
      if (granted) db.prepare('INSERT INTO role_tools (role_id, tool) VALUES (?, ?)').run('synthetic-role', adapter.name)
      const delegation = { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name }] }), readOnly }
      const discovered = delegatedDiscovery(db, 'synthetic-user', delegation, [adapter]).flatMap(item => item.commands)
      const executable = candidates.filter(command => {
        try {
          authorizeDelegatedOperation(db, 'synthetic-user', delegation, adapter,
            classifyDelegatedCommand(adapter, [...command.split(' '), '--help']))
          return true
        } catch { return false }
      })
      expect(executable).toEqual(allowed)
      expect(discovered.filter(command => candidates.includes(command))).toEqual([...allowed].sort())
    } finally { db.close() }
  })

test.each([
  { adapter: createGiteaAdapter(source, writeLog), command: 'issue create' },
  { adapter: createGiteaAdapter(source, writeLog), command: 'issue edit' },
  { adapter: createUnifiAdapter(source, writeLog), command: 'acl-rule create', options: ['--site', 'synthetic'] },
  { adapter: createFalconAdapter(source, writeLog), command: 'search start' },
  { adapter: createProxmoxAdapter(source), command: 'task cancel', settings: { hostWrites: { allowWrites: true, operations: [] } } },
])('$adapter.name delegated $command help does not require a write operation', ({ adapter, command, options = [], settings = { writes: { allowWrites: true, operations: [] } } }) => {
  const db = new Database(':memory:')
  try {
    migrate(db)
    db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
      INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role')`)
    db.prepare('INSERT INTO tools (name, enabled, pinned_version, native_settings) VALUES (?, 1, ?, ?)')
      .run(adapter.name, 'synthetic', JSON.stringify(settings))
    db.prepare("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', ?)").run(adapter.name)
    const delegation = { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name }] }), readOnly: false }
    expect(() => authorizeDelegatedCall(db, 'synthetic-user', delegation, adapter, [...command.split(' '), '--help', ...options])).not.toThrow()
    expect(delegatedDiscovery(db, 'synthetic-user', delegation, [adapter])[0].commands).not.toContain(command)
  } finally { db.close() }
})

test.each([
  { host: [], native: [], importAllowed: false },
  { host: ['OP-077.import'], native: [], importAllowed: false },
  { host: [], native: ['OP-077.import'], importAllowed: false },
  { host: ['OP-077.import'], native: ['OP-077.import'], importAllowed: true },
])('Technitium delegated DNS resolution checks import grants: $host $native', ({ host, native, importAllowed }) => {
  const adapter = createTechnitiumAdapter(source, writeLog)
  const db = new Database(':memory:')
  try {
    migrate(db)
    db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
      INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role')`)
    db.prepare('INSERT INTO tools (name, enabled, pinned_version, native_settings) VALUES (?, 1, ?, ?)')
      .run(adapter.name, 'synthetic', JSON.stringify({ hostWrites: { allowWrites: true, operations: host }, writes: { allowWrites: true, operations: native } }))
    db.prepare("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'technitium-axi')").run()
    const delegation = { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name }] }), readOnly: false }
    const args = ['dns-client', 'resolve', '--input-file', 'input.json']
    const input = (value: boolean) => ({ files: [{ name: 'input.json', contentBase64: Buffer.from(JSON.stringify({ parameters: { domain: 'synthetic.test', ...(value ? { import: true } : {}) } })).toString('base64') }] })
    expect(delegatedDiscovery(db, 'synthetic-user', delegation, [adapter])[0].commands).toContain('dns-client resolve')
    expect(() => authorizeDelegatedCall(db, 'synthetic-user', delegation, adapter, args, input(false))).not.toThrow()
    const authorizeImport = () => authorizeDelegatedCall(db, 'synthetic-user', delegation, adapter, args, input(true))
    if (importAllowed) expect(authorizeImport).not.toThrow()
    else expect(authorizeImport).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
  } finally { db.close() }
})

test.each([
  { adapter: createAzAdapter(source, writeLog), command: 'group list' },
  { adapter: createAdoAdapter(source), command: 'pr create' },
  { adapter: createMgAdapter(source, writeLog), command: 'entra user list' },
  { adapter: createVectraAdapter(source, writeLog), command: 'detection list' },
  { adapter: createLdapAdapter(source), command: 'entry search' },
  { adapter: createTechnitiumAdapter(source), command: 'user session get' },
  { adapter: createHybridAdapter(source, writeLog), command: 'feed latest' },
  { adapter: createTenableAdapter(source, writeLog), command: 'asset list' },
  { adapter: createCheckpointAdapter(source, writeLog), command: 'email search' },
  { adapter: createBeyondtrustAdapter(source, writeLog), command: 'admin-request list' },
])('$adapter.name resolves exact $command (R2)', ({ adapter, command }) => {
  const resolved = resolveDelegatedCommand(command, adapter)
  expect(resolved).toBe(command)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: [resolved] }] })
  const classification = adapter.classify(command.split(' '))
  expect(() => checkDelegation(scope, false, adapter, classification.command, classification.effect)).not.toThrow()
})

test.each([
  { adapter: createAwxAdapter(source), allowed: 'job list', blocked: ['auth login', 'setup', 'update'] },
  { adapter: createAdoAdapter(source), allowed: 'pr list', blocked: ['work-item attachment get', 'config show'] },
  { adapter: createMgAdapter(source, writeLog), allowed: 'entra user list', blocked: ['mail message export', 'profile list'] },
])('$adapter.name discovery excludes routes unavailable through the adapter (R4)', ({ adapter, allowed, blocked }) => {
  const scope = JSON.stringify({ tools: [{ tool: adapter.name }] })
  const commands = delegatedCommands(scope, false, adapter)
  expect(commands).toContain(allowed)
  for (const command of blocked) expect(commands).not.toContain(command)
})

test.each([
  { command: 'wi list', expected: 'work-item list' },
  { command: 'prs list', expected: 'pr list' },
  { command: 'work-item links list', expected: 'work-item link list' },
  { command: 'wi links list', expected: 'work-item link list' },
])('$command resolves its supported alias (R7)', ({ command, expected }) => {
  expect(resolveDelegatedCommand(command, createAdoAdapter(source))).toBe(expected)
})

test.each(['get /version', 'create /access/users/{userid}/token/{tokenid}'])('Proxmox exact route %s is accepted (R1)', pattern => {
  const adapter = createProxmoxAdapter(source)
  expect(resolveDelegatedCommand(pattern, adapter)).toBe(pattern)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: [pattern] }] })
  const classification = adapter.classify(pattern.split(' '))
  expect(() => checkDelegation(scope, false, adapter, classification.command, classification.effect)).not.toThrow()
})

test('Proxmox tool-wide access still excludes credential issuance (R1)', () => {
  const adapter = createProxmoxAdapter(source)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name }] })
  expect(() => checkDelegation(scope, false, adapter, 'create /access/users/{userid}/token/{tokenid}', 'write'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test('Proxmox resolves the exact post alias (R7)', () => {
  expect(resolveDelegatedCommand('post /nodes/{node}/execute', createProxmoxAdapter(source))).toBe('create /nodes/{node}/execute')
})

test.each(['*', 'job *', 'security alert list *', 'defender alerts *', 'prepare -- create *'])('wildcard %s is unsupported (R25)', command => {
  expect(() => resolveDelegatedCommand(command, createAdoAdapter(source)))
    .toThrow(expect.objectContaining({ code: 'INVALID_INPUT', message: 'Wildcards are not supported yet.' }))
})

test('stored scopes reject compiled wildcard selections (R25)', () => {
  expect(delegationScopeSchema.safeParse({ tools: [{ tool: 'az-axi',
    commands: [{ pattern: 'defender alerts *', operations: ['security alert update'] }] }] }).success).toBe(false)
})

test.each([
  { invocation: 'monitor activity-log list', canonical: 'activity list' },
  { invocation: 'security alert list', canonical: 'defender alerts' },
  { invocation: 'security secure-scores list', canonical: 'defender score' },
  { invocation: 'defender alerts update', canonical: 'security alert update' },
  { invocation: 'defender alerts get', canonical: 'defender alerts get' },
])('Azure exact alias $invocation retains its canonical operation (R19)', ({ invocation, canonical }) => {
  const adapter = createAzAdapter(source, writeLog)
  const resolved = resolveDelegatedCommand(invocation, adapter)
  expect(resolved).toBe(canonical)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: [resolved] }] })
  const classification = classifyDelegatedCommand(adapter, [...invocation.split(' '), '--help'])
  expect(classification.command).toBe(canonical)
  expect(() => checkDelegation(scope, false, adapter, classification.command, classification.effect)).not.toThrow()
  expect(delegatedCommands(scope, false, adapter)).toContain(canonical)
  expect(() => checkDelegation(scope, false, adapter, 'sub list', 'read'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test.each([
  { workflow: 'prepare', descendant: 'create deployment' },
  { workflow: 'server-dry-run', descendant: 'create deployment' },
  { workflow: 'prepare', descendant: 'apply set-last-applied' },
  { workflow: 'server-dry-run', descendant: 'apply set-last-applied' },
  { workflow: 'prepare', descendant: 'set env' },
  { workflow: 'server-dry-run', descendant: 'set env' },
])('Kubernetes $workflow -- $descendant grants its canonical operation (R16)', async ({ workflow, descendant }) => {
  const adapter = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
  const resolved = resolveDelegatedCommand(`${workflow} -- ${descendant}`, adapter)
  expect(resolved).toBe(descendant)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: [resolved] }] })
  const classification = classifyDelegatedCommand(adapter, [workflow, '--', ...descendant.split(' '), '--help'])
  expect(classification.command).toBe(descendant)
  expect(() => checkDelegation(scope, false, adapter, classification.command, classification.effect)).not.toThrow()
  expect(delegatedCommands(scope, false, adapter)).toContain(`${workflow} -- ${descendant}`)
  expect(() => checkDelegation(scope, false, adapter, 'create token', 'write'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test.each(['apply', 'create token'])('Kubernetes %s discovery advertises admitted mutation workflows (R6)', async command => {
  const adapter = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: [command] }] })
  expect(delegatedCommands(scope, false, adapter)).toEqual(expect.arrayContaining([
    `prepare -- ${command}`, `server-dry-run -- ${command}`, 'preview', 'confirm',
  ]))
  expect(delegatedCommands(scope, false, adapter)).not.toContain(command)
  expect(delegatedCommands(scope, true, adapter)).not.toContain(`prepare -- ${command}`)
  expect(delegatedCommands(scope, true, adapter)).not.toContain(`server-dry-run -- ${command}`)
  expect(delegatedCommands(scope, true, adapter)).not.toContain('preview')
  expect(delegatedCommands(scope, true, adapter)).not.toContain('confirm')
})

test.each([
  { settings: { allowWrites: true }, issued: false },
  { settings: { allowWrites: true, acquireCredential: false }, issued: false },
  { settings: { allowWrites: true, acquireCredential: true }, issued: true },
])('Kubernetes create token discovery follows execution under $settings', async ({ settings, issued }) => {
  const adapter = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
  const db = new Database(':memory:')
  try {
    migrate(db)
    db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
      INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role')`)
    db.prepare("INSERT INTO tools (name, enabled, pinned_version, native_settings) VALUES ('kubernetes-axi', 1, 'synthetic', ?)").run(JSON.stringify(settings))
    db.prepare("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'kubernetes-axi')").run()
    const delegation = { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name, commands: ['create token'] }] }), readOnly: false }
    const discovered = delegatedDiscovery(db, 'synthetic-user', delegation, [adapter])[0]?.commands ?? []
    expect(discovered.includes('prepare -- create token')).toBe(issued)
    for (const workflow of ['prepare', 'server-dry-run']) {
      expect(() => authorizeDelegatedCall(db, 'synthetic-user', delegation, adapter, [workflow, '--', 'create', 'token', '--help'])).not.toThrow()
    }
  } finally { db.close() }
})

test.each([
  { grant: 'apply', operation: 'apply' },
  { grant: 'create configmap', operation: 'create configmap' },
  { grant: 'set env', operation: 'set env' },
])('$grant authorizes its full $operation workflow (R23)', async ({ grant, operation }) => {
  const adapter = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
  const db = new Database(':memory:')
  try {
    migrate(db)
    db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
      INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role');
      INSERT INTO tools (name, enabled, pinned_version, native_settings) VALUES ('kubernetes-axi', 1, 'synthetic', '{"allowWrites":true}');
      INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'kubernetes-axi')`)
    const delegation = { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name, commands: [resolveDelegatedCommand(grant, adapter)] }] }), readOnly: false }
    const key = '00000000-0000-4000-8000-000000000001'
    expect(authorizeDelegatedCall(db, 'synthetic-user', delegation, adapter, ['prepare', '--', ...operation.split(' '), '--help']))
      .toEqual([{ command: operation, effect: 'write' }])
    expect(authorizeDelegatedCall(db, 'synthetic-user', delegation, adapter, ['preview', key], undefined, operation))
      .toEqual([{ command: operation, effect: 'write' }])
    expect(authorizeDelegatedCall(db, 'synthetic-user', delegation, adapter, ['confirm', key, '--digest', 'a'.repeat(64)], undefined, operation))
      .toEqual([{ command: operation, effect: 'write' }])
    expect(delegatedDiscovery(db, 'synthetic-user', delegation, [adapter])[0].commands).toEqual(expect.arrayContaining(['preview', 'confirm']))
    expect(delegatedCommands(JSON.stringify({ tools: [{ tool: adapter.name, commands: ['preview', 'confirm'] }] }), false, adapter)).toEqual([])
  } finally { db.close() }
})

test.each([
  { descendant: 'create deployment' },
  { descendant: 'apply set-last-applied' },
  { descendant: 'certificate approve' },
  { descendant: 'create secret generic' },
  { descendant: 'create service clusterip' },
  { descendant: 'set env' },
])('Kubernetes exact $descendant resolves through mutation workflows (R9)', async ({ descendant }) => {
  const adapter = await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
  const resolved = resolveDelegatedCommand(descendant, adapter)
  expect(resolved).toBe(descendant)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: [resolved] }] })
  expect(delegatedCommands(scope, false, adapter)).toContain(`prepare -- ${descendant}`)
  expect(delegatedCommands(scope, false, adapter)).toContain(`server-dry-run -- ${descendant}`)
  expect(delegatedCommands(scope, false, adapter)).not.toContain('prepare -- create token')
})

test.each([
  { commands: undefined, readOnly: true, writes: [] },
  { commands: ['job list', 'job cancel'], readOnly: true, writes: [] },
  { commands: undefined, readOnly: false, writes: ['job cancel'] },
  { commands: ['job list', 'job cancel'], readOnly: false, writes: ['job cancel'] },
])('AWX discovery filters broad grants with readOnly=$readOnly (R10)', ({ commands, readOnly, writes }) => {
  const adapter = createAwxAdapter(source)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: commands?.map(command => resolveDelegatedCommand(command, adapter)) }] })
  const permitted = delegatedCommands(scope, readOnly, adapter)
  expect(permitted).toContain('job list')
  expect(permitted.filter(command => command === 'job cancel')).toEqual(writes)
  expect(permitted).not.toContain('user token-create')
  expect(permitted).not.toContain('auth login')
})

const credentialOutputs = [
  { command: 'user create-token', effect: 'write' },
  { command: 'user create-single-use-token', effect: 'write' },
  { command: 'admin session create-token', effect: 'write' },
  { command: 'settings backup', effect: 'read' },
  { command: 'settings set', effect: 'write' },
  { command: 'settings restore', effect: 'write' },
  { command: 'admin cluster primary transfer-config', effect: 'read' },
] as const

test.each(credentialOutputs.flatMap(operation => [
  { ...operation, grant: 'tool-wide', commands: undefined, readOnly: false },
  { ...operation, grant: 'different exact', commands: ['status'], readOnly: false },
  { ...operation, grant: 'read-only exact', commands: [operation.command], readOnly: true },
]))('Technitium $command rejects a $grant delegation (R8)', ({ command, effect, commands, readOnly }) => {
  const adapter = createTechnitiumAdapter(source)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: commands?.map(command => resolveDelegatedCommand(command, adapter)) }] })
  expect(() => checkDelegation(scope, readOnly, adapter, command, effect))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test.each(credentialOutputs)('Technitium $command accepts an exact writable delegation (R8)', ({ command, effect }) => {
  const scope = JSON.stringify({ tools: [{ tool: 'technitium-axi', commands: [command] }] })
  expect(() => checkDelegation(scope, false, createTechnitiumAdapter(source), command, effect)).not.toThrow()
})

test.each([
  { tool: 'gh-axi', command: 'api' },
  { tool: 'kubernetes-axi', command: 'native -- get' },
] as const)('tool-wide access excludes the $command escape hatch', async ({ tool, command }) => {
  const adapter = tool === 'gh-axi' ? createGhAdapter(source)
    : await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
  const scope = JSON.stringify({ tools: [{ tool }] })
  expect(() => checkDelegation(scope, false, adapter, command, 'read'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test.each([
  createFalconAdapter(source),
  createTenableAdapter(source, writeLog),
])('$name raw get requires an exact read grant', adapter => {
  const command = 'raw get'
  const scope = (item: object) => ({ scopeJson: JSON.stringify({ tools: [{ tool: adapter.name, ...item }] }), readOnly: false })
  const wide = scope({ instances: ['wide'] })
  const read = scope({ commands: [command], instances: ['exact'] })
  expect(() => checkDelegation(wide.scopeJson, false, adapter, command, 'read'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
  expect(() => checkDelegation(read.scopeJson, false, adapter, command, 'read')).not.toThrow()
  expect(delegatedCommands(wide.scopeJson, false, adapter)).not.toContain(command)
  expect(delegatedCommands(read.scopeJson, false, adapter)).toContain(command)
  expect(delegatedInstanceIds(wide, adapter.name, command)).toEqual(new Set())
  expect(delegatedInstanceIds(read, adapter.name, command)).toEqual(new Set(['exact']))
})

test('a Falcon raw write is discoverable only under a write grant', () => {
  const adapter = createFalconAdapter(source)
  const scope = (item: object) => JSON.stringify({ tools: [{ tool: adapter.name, commands: ['raw write'], ...item }] })
  expect(delegatedCommands(scope({}), false, adapter)).not.toContain('raw write')
  expect(delegatedCommands(scope({ apiWrites: true }), false, adapter)).toContain('raw write')
})

test.each([
  { name: 'Azure DevOps api', adapter: createAdoAdapter(source), args: ['api', 'PATCH', '_apis/wit/workitems/1', '--body', '{}'], command: 'api' },
  { name: 'Azure api', adapter: createAzAdapter(source, writeLog), args: ['api', 'PUT', '/subscriptions/synthetic/resourceGroups/synthetic', '--body', '{}'], command: 'api' },
  { name: 'Azure DevOps api', adapter: createAdoAdapter(source), args: ['api', 'PATCH', '_apis/wit/workitems/42', '--body', '[]'], command: 'api' },
  { name: 'Falcon identity graphql', adapter: createFalconAdapter(source), args: ['identity', 'graphql', '--query', 'mutation { synthetic }'], command: 'identity graphql' },
  { name: 'Tenable raw write', adapter: createTenableAdapter(source, writeLog), args: ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags'], command: 'raw write' },
  { name: 'Vectra api patch', adapter: createVectraAdapter(source, writeLog), args: ['api', 'patch', 'tagging/detection/42', '--body', '{}'], command: 'api patch' },
  { name: 'Hybrid api post', adapter: createHybridAdapter(source, writeLog), args: ['api', 'post', 'search/terms', '--form', '{}'], command: 'api post' },
])('a read $name grant never sends a write, and a write grant does', ({ adapter, args, command }) => {
  const classification = classifyDelegatedCommand(adapter, args)
  expect(classification).toEqual({ command, effect: 'write' })
  const scope = (item: object) => JSON.stringify({ tools: [{ tool: adapter.name, commands: [command], ...item }] })
  expect(() => checkDelegation(scope({}), false, adapter, command, 'write')).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
  expect(() => checkDelegation(scope({}), false, adapter, command, 'read')).not.toThrow()
  expect(() => checkDelegation(scope({ apiWrites: true }), false, adapter, command, 'write')).not.toThrow()
  expect(() => checkDelegation(scope({ apiWrites: true }), true, adapter, command, 'write')).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test('a tool-wide Falcon grant runs identity graphql queries but never its mutations', () => {
  const adapter = createFalconAdapter(source)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name }] })
  expect(() => checkDelegation(scope, false, adapter, 'identity graphql', 'read')).not.toThrow()
  expect(() => checkDelegation(scope, false, adapter, 'identity graphql', 'write')).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
  expect(passthroughReadOnly(scope, adapter, 'identity graphql')).toBe(true)
})

test.each([
  { grant: 'tool-wide', item: {}, instanceId: undefined, expected: true },
  { grant: 'exact read', item: { commands: ['identity graphql'] }, instanceId: undefined, expected: true },
  { grant: 'exact write', item: { commands: ['identity graphql'], apiWrites: true }, instanceId: undefined, expected: false },
  { grant: 'exact write on another instance', item: { commands: ['identity graphql'], apiWrites: true, instances: ['lab'] }, instanceId: 'production', expected: true },
  { grant: 'exact write on the instance', item: { commands: ['identity graphql'], apiWrites: true, instances: ['lab'] }, instanceId: 'lab', expected: false },
])('a $grant Falcon grant sets the passthrough read-only switch: $expected', ({ item, instanceId, expected }) => {
  const scope = JSON.stringify({ tools: [{ tool: 'falcon-axi', ...item }] })
  expect(passthroughReadOnly(scope, createFalconAdapter(source), 'identity graphql', instanceId)).toBe(expected)
})

test.each([
  { adapter: createTenableAdapter(source, writeLog), command: 'raw write' },
  { adapter: createVectraAdapter(source, writeLog), command: 'api put' },
  { adapter: createHybridAdapter(source, writeLog), command: 'api patch' },
])('a $command read grant sets the $adapter.name passthrough read-only switch and a write grant clears it', ({ adapter, command }) => {
  const scope = (item: object) => JSON.stringify({ tools: [{ tool: adapter.name, commands: [command], ...item }] })
  expect(passthroughReadOnly(scope({}), adapter, command)).toBe(true)
  expect(passthroughReadOnly(scope({ apiWrites: true }), adapter, command)).toBe(false)
})

test('only open passthroughs set the passthrough read-only switch', () => {
  const scope = JSON.stringify({ tools: [{ tool: 'falcon-axi' }, { tool: 'gh-axi', commands: ['api'] }, { tool: 'ado-axi', commands: ['api'] }] })
  expect(passthroughReadOnly(scope, createFalconAdapter(source), 'host list')).toBe(false)
  expect(passthroughReadOnly(scope, createGhAdapter(source), 'api')).toBe(false)
  expect(passthroughReadOnly(scope, createAdoAdapter(source), 'api')).toBe(true)
})

test.each([
  { name: 'Falcon raw write', adapter: createFalconAdapter(source), command: 'raw write', args: ['raw', 'write', '--method', 'POST', '--path', '/synthetic/v1'] },
  { name: 'Falcon identity graphql mutation', adapter: createFalconAdapter(source), command: 'identity graphql', args: ['identity', 'graphql', '--query', 'mutation { synthetic }'] },
  { name: 'Tenable raw write', adapter: createTenableAdapter(source, writeLog), command: 'raw write', args: ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags'] },
  { name: 'Kubernetes native write', adapter: await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js')),
    command: 'native -- delete', args: ['native', '--', 'delete', 'pod', 'synthetic'] },
  { name: 'Vectra api post', adapter: createVectraAdapter(source, writeLog), command: 'api post', args: ['api', 'post', 'detections/42/notes', '--body', '{}'] },
  { name: 'Azure api', adapter: createAzAdapter(source, writeLog), command: 'api', args: ['api', 'PUT', '/subscriptions/synthetic/resourceGroups/synthetic', '--body', '{}'] },
  { name: 'Azure DevOps api', adapter: createAdoAdapter(source), command: 'api', args: ['api', 'PATCH', '_apis/wit/workitems/42', '--body', '[]'] },
  { name: 'Hybrid api delete', adapter: createHybridAdapter(source, writeLog), command: 'api delete', args: ['api', 'delete', 'hunting/yara-rules/7', '--labs'] },
])('delegated $name requires a write grant and respects Allow writes', ({ adapter, args, command }) => {
  const db = new Database(':memory:')
  try {
    migrate(db)
    db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
      INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role')`)
    db.prepare("INSERT INTO tools (name, enabled, pinned_version, native_settings) VALUES (?, 1, 'synthetic', '{}')").run(adapter.name)
    db.prepare("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', ?)").run(adapter.name)
    const authorize = (apiWrites?: true) => authorizeDelegatedCall(db, 'synthetic-user',
      { scopeJson: JSON.stringify({ tools: [{ tool: adapter.name, commands: [command], apiWrites }] }), readOnly: false }, adapter, args)
    expect(() => authorize()).toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
    expect(authorize(true)).toEqual([{ command, effect: 'write' }])
  } finally { db.close() }
})

test('Azure DevOps API write minting refuses invocation arguments and stores the exact command', () => {
  const db = new Database(':memory:')
  try {
    migrate(db)
    db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
      INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role');
      INSERT INTO tools (name, enabled, pinned_version) VALUES ('ado-axi', 1, 'synthetic');
      INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'ado-axi')`)
    const mint = (command: string) => createDelegation(db, 'synthetic-user',
      { label: 'Synthetic', scope: { tools: [{ tool: 'ado-axi', commands: [command], apiWrites: true }] },
        readOnly: false, reusable: false, expiresAt: Date.now() + 60_000 }, [createAdoAdapter(source)])
    expect(() => mint('api PATCH _apis/x')).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
    expect(() => mint(' api ')).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
    const minted = mint('api')
    const row = db.prepare('SELECT scope_json FROM delegations WHERE id = ?').get(minted.id) as { scope_json: string }
    expect(JSON.parse(row.scope_json)).toEqual({ tools: [{ tool: 'ado-axi', commands: ['api'], apiWrites: true }] })
  } finally { db.close() }
})

test.each([
  { name: 'a read-only token', readOnly: true, item: { tool: 'falcon-axi', commands: ['identity graphql'], apiWrites: true } },
  { name: 'a tool-wide selection', readOnly: false, item: { tool: 'falcon-axi', apiWrites: true } },
  { name: 'a named command', readOnly: false, item: { tool: 'falcon-axi', commands: ['host list'], apiWrites: true } },
  { name: 'a named write', readOnly: false, item: { tool: 'falcon-axi', commands: ['search start'], apiWrites: true } },
] as const)('minting refuses an API write selection on $name', ({ readOnly, item }) => {
  const db = new Database(':memory:')
  try {
    migrate(db)
    db.exec(`INSERT INTO users (id, username, display_name, password_hash)
      VALUES ('synthetic-user', 'synthetic-user', 'Synthetic User', 'CANARY-hash');
      INSERT INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
      INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-user', 'synthetic-role');
      INSERT INTO tools (name, enabled, pinned_version) VALUES ('falcon-axi', 1, 'synthetic');
      INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'falcon-axi')`)
    const mint = (tools: object[], readOnly: boolean) => createDelegation(db, 'synthetic-user',
      { label: 'Synthetic', scope: { tools } as never, readOnly, reusable: false, expiresAt: Date.now() + 60_000 }, [createFalconAdapter(source)])
    expect(() => mint([item], readOnly)).toThrow(expect.objectContaining({ code: 'INVALID_INPUT' }))
    const minted = mint([{ tool: 'falcon-axi', commands: ['identity graphql', 'raw write'], apiWrites: true }], false)
    const row = db.prepare('SELECT scope_json FROM delegations WHERE id = ?').get(minted.id) as { scope_json: string }
    expect(JSON.parse(row.scope_json)).toEqual({ tools: [{ tool: 'falcon-axi', commands: ['identity graphql', 'raw write'], apiWrites: true }] })
  } finally { db.close() }
})

test('exact picks do not grant sibling commands', () => {
  const adapter = createAwxAdapter(source)
  const scope = JSON.stringify({ tools: [{ tool: adapter.name, commands: ['job list'] }] })
  expect(() => checkDelegation(scope, false, adapter, 'job list', 'read')).not.toThrow()
  expect(() => checkDelegation(scope, false, adapter, 'job-template list', 'read'))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})

test.each([
  { tool: 'kubernetes-axi', args: ['prepare', '--', 'create', 'token', '--help'] },
  { tool: 'kubernetes-axi', args: ['server-dry-run', '--', 'create', 'token', '--help'] },
  { tool: 'kubernetes-axi', args: ['native', '--', 'get', '--help'] },
  { tool: 'gh-axi', args: ['api', '--help'] },
] as const)('canonical $tool $args requires an exact pick in tool-wide grants (R15)', async ({ tool, args }) => {
  const adapter = tool === 'gh-axi' ? createGhAdapter(source)
    : await createKubernetesAdapter(source, join(process.cwd(), 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'))
  const scope = JSON.stringify({ tools: [{ tool }] })
  const classification = classifyDelegatedCommand(adapter, args)
  expect(classification.command).not.toBe('unknown')
  expect(() => checkDelegation(scope, false, adapter, classification.command, classification.effect))
    .toThrow(expect.objectContaining({ code: 'DELEGATED_SCOPE_DENIED' }))
})
