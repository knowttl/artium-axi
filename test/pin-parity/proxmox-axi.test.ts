import { AsyncLocalStorage } from 'node:async_hooks'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { toolManifests } from '../../src/shared/tool-manifests.js'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { hostedStatus } from '../../src/server/adapters/hosted-status.js'
import { createProxmoxAdapter, proxmoxProfile } from '../../src/server/adapters/proxmox.js'
import type { AuditEvent } from '../../src/server/audit/audit.js'
import { toolPaths } from '../../src/server/config.js'
import type { ProxmoxAccess } from '../../src/server/runner/proxmox.js'
import type { Runner } from '../../src/server/runner/runner.js'
import type { CredentialReference } from '../../src/server/store/credential-store.js'
import { earlierRecording, parityHarness, previewField, record, type Access, type Observation, type ParityCase, type Step } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const proxmox = toolManifests['proxmox-axi']
const installed = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/proxmox-axi')
const audited = vi.hoisted(() => ({ store: undefined as AsyncLocalStorage<string[][]> | undefined }))
audited.store = new AsyncLocalStorage<string[][]>()

// The shared harness calls runTool without the Proxmox session keeper that app.ts passes, records no audit events and has no private stdin.
// This adds them in front of the real runTool. A step's file named stdin becomes the call's stdin.
vi.mock('../../src/server/runner/run.js', async original => {
  const actual = await original<typeof import('../../src/server/runner/run.js')>()
  const { ProxmoxAccess: Access } = await import('../../src/server/runner/proxmox.js')
  const keepers = new WeakMap<Database.Database, ProxmoxAccess>()
  const runTool: typeof actual.runTool = async (db, audit, runner, token, request, adapter, resolver, context) => {
    // The harness starts the tool through preloads, so an automatic sign-in needs them and the tool's script in front of its own arguments too.
    const signIn = { run: (...call: Parameters<Runner['run']>) => { call[3] = ['--import', join(process.cwd(), 'test/pin-parity/handover.mjs'), join(installed, 'bin/proxmox-axi.mjs'), ...call[3].slice(1)]; return runner.run(...call) } } as unknown as Runner
    if (!keepers.has(db)) keepers.set(db, new Access(db, resolver, signIn, context.protectedResults!))
    const events: string[] = [], recorder = Object.create(audit, { record: { value: (event: AuditEvent) => {
      const { event: name, outcome, action, errorCode, exitCode } = event as AuditEvent & { action?: string, errorCode?: string | null, exitCode?: number | null }
      events.push([name, outcome, action ?? '', errorCode ?? '', exitCode ?? ''].join(' ').trimEnd()); audit.record(event)
    } } }) as typeof audit
    const { files, ...rest } = request as { args: string[], files?: { name: string, contentBase64: string }[] }, stdin = files?.find(f => f.name === 'stdin')
    try { return await actual.runTool(db, recorder, runner, token, stdin ? { ...rest, stdin: Buffer.from(stdin.contentBase64, 'base64').toString() } : request, adapter, resolver,
      { ...context, requestId: context.requestId.replace(/\d+$/, n => n.padStart(4, '0')), proxmox: keepers.get(db)! }) }
    finally { audited.store!.getStore()?.push(events) }
  }
  return { ...actual, runTool }
})

const op = (command: string) => { const entry = [...proxmox.commands, ...proxmox.streamCommands].find(c => c.command === command) as { operationId?: string } | undefined; if (!entry?.operationId) throw new Error(`No operation for ${command}`); return entry.operationId }
const id = (method: string, path: string) => `OP-${method}-${createHash('sha256').update(`${method} ${path}`).digest('hex').slice(0, 10)}`
const createPool = op('create /pools'), batch = op('create /nodes/{node}/execute'), start = op('create /nodes/{node}/qemu/{vmid}/status/start')
const every = [...proxmox.writeOperations]
const granted = (operations: string[] = every, host: string[] = operations): Access => ({ settings: { writes: { operations }, hostWrites: { allowWrites: true, operations: host } } })
const off: Access = { settings: {} }

// This token has different base64 and base64url forms.
const token = 'CANARY-key~~~???>>>42', shifted = (n: number, encoding: BufferEncoding) => Buffer.concat([Buffer.alloc(n, 'x'), Buffer.from(token), Buffer.from('yz')]).toString(encoding)
const percent = encodeURIComponent(token).replaceAll('~', '%7E')
/** The ways Proxmox might repeat the caller's own token. */
const echoes: Record<string, string> = { plain: token, percent, 'percent in lower case': percent.replace(/%../g, e => e.toLowerCase()), json: JSON.stringify({ text: token }), base64: Buffer.from(token).toString('base64'), base64url: Buffer.from(token).toString('base64url'),
  'base64 one byte in': shifted(1, 'base64'), 'base64url one byte in': shifted(1, 'base64url'), 'base64 two bytes in': shifted(2, 'base64'), 'base64url two bytes in': shifted(2, 'base64url'), 'authorization header': `PVEAPIToken=reader@pve!automation=${token}` }
const echoNames = Object.keys(echoes)
const fields = (text: string) => ({ data: null, message: `parameter verification failed ${text}`, errors: { poolid: `invalid format - ${text}`, [text]: 'property is not defined in schema' } })
/** What a refused call can answer. */
const shapes: Record<string, string> = { json: JSON.stringify(fields(`CANARY-vendor-text ${token}`)), permission: JSON.stringify({ data: null, message: 'Permission check failed (/pool/CANARY-vendor-pool, Pool.Allocate)\n' }), string: JSON.stringify('CANARY-vendor-string'),
  list: JSON.stringify(['CANARY-vendor-list', { password: 'CANARY-vendor-password' }]), text: 'CANARY-vendor-text', html: `<html><body>CANARY-vendor-html ${token}</body></html>`, cut: JSON.stringify(fields('CANARY-vendor-cut')).slice(0, 60), empty: '' }

const chunks = hiddenFieldChunks('P', 600), control = (i: number) => `shown-control-${i}`
const upid = 'UPID:pve:00000001:00000002:00000003:qmstart:100:reader@pve:'
const rows = [{ id: 'qemu/100', type: 'qemu', node: 'pve', vmid: 100, name: 'web', status: 'running', cpu: 0.02, mem: 1024 }, { id: 'node/pve', type: 'node', node: 'pve', status: 'online', maxcpu: 8 }]
/** One fake Proxmox. A read of the node `release-<version>` switches the release it reports. */
const vendor = () => { let release = '9.2.1'; return (request: { method: string, path: string, body: string }, response: ServerResponse): void => {
  release = /release-([\d.]+)/.exec(request.path)?.[1] ?? release
  const url = new URL(request.path, 'https://pve.example.test'), path = decodeURIComponent(url.pathname.replace('/api2/json', '')), form = new URLSearchParams(request.body)
  const send = (status: number, body: unknown) => { response.statusCode = status; response.end(typeof body === 'string' ? body : JSON.stringify(body)) }, data = (value: unknown) => send(200, { data: value })
  if (path === '/access/ticket') return form.get('password') === 'CANARY-password' ? data({ username: form.get('username'), ticket: 'PVE:reader@pve:CANARY-issued-ticket', CSRFPreventionToken: 'CANARY-issued-csrf' }) : send(401, { data: null })
  if (path.endsWith('/version')) return data({ version: release, release: release.slice(0, 3), repoid: 'aaaaaaaa' })
  if (path === '/access/permissions') return data({ '/': { 'Sys.Audit': 1 } })
  if (path.endsWith('/execute')) return data((JSON.parse(form.get('commands')!) as { path: string }[]).map(c => c.path.includes('/403/') ? { status: 403, message: `Permission check failed (/vms/403, VM.PowerMgmt)\nCANARY-vendor-text ${token}` } : { status: 200, data: upid }))
  const large = /large-(\d+)/.exec(`${path} ${request.body}`)
  if (large) return data(path.startsWith('/access/users/') ? { 'full-tokenid': 'reader@pve!issued', info: { privsep: true, comment: 'x'.repeat(Number(large[1])) }, value: 'CANARY-issued-token' } : path.endsWith('/log') ? [{ n: 1, t: 'x'.repeat(Number(large[1])) }] : 'x'.repeat(Number(large[1])))
  const failed = /f(\d+)-(\w+)/.exec(`${path} ${request.body}`)
  if (failed) return send(Number(failed[1]), shapes[failed[2]!]!)
  const hidden = /hide-(\d+)/.exec(`${path} ${request.body}`)
  if (hidden) {
    const i = Number(hidden[1]), chunk = chunks[i]!
    if (path.startsWith('/access/users/')) return data({ 'full-tokenid': `reader@pve!${control(i)}`, info: { privsep: true, ...chunk.body }, value: 'CANARY-issued-token' })
    if (path.endsWith('/log')) return data([control(i), ...chunk.canaries.map(c => `${c.key}=${c.value}`)].map((t, n) => ({ n: n + 1, t })))
    if (path.endsWith('/status/current')) return data({ vmid: 100, status: 'running', ha: {}, name: control(i), ...chunk.body })
    return send(403, { data: null, message: `Permission check failed (/vms/${control(i)}, VM.Audit)`, errors: chunk.body })
  }
  const echoed = /echo-(\d+)/.exec(`${path} ${request.body}`), text = echoed ? `shown ${echoes[echoNames[Number(echoed[1])]!]} end` : 'web'
  if (path.endsWith('/status/current')) return data({ vmid: 100, status: 'running', ha: {}, name: text })
  if (path.endsWith('/log')) return data([{ n: 1, t: text }, { n: 2, t: 'TASK OK' }])
  if (path.includes('/tasks/') && path.endsWith('/status')) return data({ upid, node: 'pve', pid: 1, pstart: 2, starttime: 3, type: 'qmstart', id: '100', user: 'reader@pve', status: 'stopped', exitstatus: echoed ? text : 'OK' })
  if (path.includes('/access/users/')) return data({ 'full-tokenid': 'reader@pve!issued', info: { privsep: true, comment: text }, value: 'CANARY-issued-token' })
  if (path.endsWith('/vncproxy')) return data({ cert: 'synthetic', port: 5901, ticket: 'CANARY-vnc-ticket', user: 'reader@pve', upid })
  if (path.includes('/scan/')) return data([{ share: 'backup', description: text }])
  if (path === '/cluster/resources') return data([...rows, ...Array.from({ length: 150 }, (_, i) => ({ id: `qemu/${200 + i}`, type: 'qemu', node: 'pve', vmid: 200 + i, status: 'stopped' }))])
  if (path === '/nodes') return data([{ node: 'pve', status: 'online', type: 'node', id: 'node/pve' }])
  if (path.includes('/status/') || request.method === 'DELETE' && path.includes('/qemu/')) return data(upid)
  if (path.endsWith('/qemu')) return data([{ vmid: 100, status: 'running', name: 'web' }])
  if (/\/(lxc|storage|tasks)$/.test(path)) return data([])
  data(null)
} }

const on = (...pairs: string[]) => Array.from({ length: pairs.length / 2 }, (_, i) => [`--api-${pairs[2 * i]}`, pairs[2 * i + 1]!]).flat()
const guest = on('node', 'pve', 'vmid', '100'), task = on('node', 'pve', 'upid', upid)
const confirmation = (previous: string[]) => previewField(previous, 'confirmation'), journal = (previous: string[]) => previous.map(out => /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?=\.[0-9a-f]{64})/.exec(out)?.[0]).find(Boolean) ?? 'no-journal'
/** Preview, run, run again with the used confirmation, and read the journal. */
const change = (args: string[], stdin?: { api?: Record<string, unknown>, secrets?: Record<string, string> }): Step[] => {
  const files = stdin && { stdin: JSON.stringify({ api: {}, secrets: {}, ...stdin }) }, call = [...args, ...stdin ? ['--protected-input'] : []]
  let confirmed = ''
  return [{ args: [...call, '--preview'], files }, { args: previous => [...call, '--confirm', confirmed = confirmation(previous)], files }, { args: () => [...call, '--confirm', confirmed], files },
    { args: previous => ['journal', 'show', journal(previous)] }, { args: previous => ['journal', 'reconcile', journal(previous)] }]
}
const pool = (name = 'lab') => ['create', '/pools', ...on('poolid', name)], short = (steps: Step[]) => [steps[0]!, steps[1]!, steps[3]!]
/** A preview and a run with a well-formed confirmation nobody issued, for a write that must not go out. */
const refusedChange = (args: string[]) => reads([...args, '--preview'], [...args, '--confirm', `00000000-0000-4000-8000-000000000000.${'a'.repeat(64)}`])
const reads = (...args: string[][]): Step[] => args.map(a => ({ args: a }))
type Child = { method: string, path: string, args?: Record<string, unknown> }
const startOf = (vmid: number | string): Child => ({ method: 'POST', path: `qemu/${vmid}/status/start` }), guests = (n: number) => Array.from({ length: n }, (_, i) => startOf(100 + i))
const nested = (levels: number, children: Child[]): Child[] => levels ? [{ method: 'POST', path: 'execute', args: { commands: JSON.stringify(nested(levels - 1, children)) } }] : children
const execute = (children: unknown) => ['create', '/nodes/{node}/execute', ...on('node', 'pve', 'commands', JSON.stringify(children))]
const statuses = [400, 401, 403, 404, 409, 500, 501, 503, 595, 596, 597, 598, 599]
const failures = statuses.flatMap(status => Object.keys(shapes).filter(shape => ['json', 'permission'].includes(shape) || [401, 403, 500, 596].includes(status)).map(shape => `f${status}-${shape}`))

const sdn = { get: ['zones', 'vnets', 'vnets/{vnet}/subnets', 'controllers', 'fabrics/all', 'fabrics/fabric', 'fabrics/node', 'prefix-lists', 'route-maps/entries', 'dry-run'], create: ['lock', 'zones', 'vnets', 'vnets/{vnet}/subnets', 'rollback'],
  set: ['', 'zones/{zone}', 'vnets/{vnet}', 'vnets/{vnet}/subnets/{subnet}'], delete: ['lock', 'zones/{zone}', 'vnets/{vnet}', 'vnets/{vnet}/subnets/{subnet}'] }
const sdnPaths = Object.entries(sdn).flatMap(([verb, paths]) => paths.map(p => [verb, `/cluster/sdn${p && `/${p}`}`] as const))
const sdnSteps = reads(...sdnPaths.flatMap(([verb, path]) => [[verb, path], [verb, path, '--preview'], [verb, path.replace(/\{\w+\}/g, 'lab')], ...verb === 'get' ? [['ls', path]] : []]), ['network', 'observe', '--api-node', 'pve'], ['network', 'observe', '--help'], ['get', '/cluster/sdn/zones', '--help'])

// A synthetic CA unrelated to the fake server. Artium appends its trusted CAs to the saved PEM, so the connection still verifies.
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
const password = { auth: 'password', tokenId: undefined, token: undefined, userId: 'reader@pve', password: 'CANARY-password' }
/** Saved values other than the usual ones. What the recorded version ran must still run, and what it refused must stay refused. */
const saved: Record<string, Record<string, unknown>> = {
  password, 'wrong password': { ...password, password: 'CANARY-wrong' }, 'saved CA': { caBundle: savedCa }, 'empty CA': { caBundle: '' }, 'long token ID': { tokenId: `reader@pve!${'x'.repeat(200)}` }, 'odd token ID': { tokenId: 'reader pve' },
  'token with a space': { token: 'CANARY key' }, 'token with a line break': { token: 'CANARY-key\n' }, 'token with a letter outside ASCII': { token: 'CANARY-k\u00e9y' }, 'numeric token': { token: 42 },
  'both sign-ins': { ...password, tokenId: 'reader@pve!automation' }, 'one-time code': { ...password, otp: '123456' }, 'ticket sign-in': { auth: 'ticket', tokenId: undefined, token: undefined, userId: 'reader@pve', ticket: 'PVE:reader@pve:x', csrfPreventionToken: 'x' }, 'no sign-in': { auth: undefined },
  'pin of another host': { certificatePin: { origin: 'https://other.example.test', sha256: 'a'.repeat(64) } }, 'pin with a wrong fingerprint': { certificatePin: { origin: 'https://localhost', sha256: 'zz' } },
  'show secrets on': { showSecrets: true }, 'show secrets off': { showSecrets: false }, 'show secrets as a number': { showSecrets: 0 }, 'unknown field': { label: 'x' }, 'read-only field': { readOnly: true },
  'saved writes without a list': { writes: {} }, 'saved writes as null': { writes: null }, 'saved writes as a list': { writes: [createPool] }, 'saved writes with an extra field': { writes: { operations: [], allowWrites: true } }, 'saved writes with an unknown operation': { writes: { operations: [id('PUT', '/cluster/sdn')] } },
}

const cases: ParityCase[] = [
  { name: 'reads', access: off, steps: reads([], ['doctor'], ['help'], ['--version'], ['get', '/version'], ['get', '/version', '--format', 'json'], ['get', '/nodes'], ['ls', '/nodes'], ['get', '/cluster/resources'], ['get', '/cluster/resources', '--full'], ['get', '/cluster/resources', '--limit', '2', '--fields', 'id,status'],
    ['get', '/nodes/{node}/qemu/{vmid}/status/current', ...guest], ['get', '/nodes/{node}/version', ...on('node', 'pve'), '--catalogue', 'published-current'], ['task', 'status', ...task], ['task', 'log', ...task], ['task', 'wait', ...task, '--wait-ms', '1000']) },
  { name: 'discovery', access: off, steps: reads(['inventory'], ['inventory', '--catalogue', 'published-current', '--full'], ['inventory', '--catalogue', 'published-current', '--limit', '5'], ['schema', 'get', '/version'], ['schema', 'create', '/pools'], ['schema', 'create', '/nodes/{node}/execute', '--catalogue', 'published-current'], ['schema', 'get', '/no/such/route']) },
  { name: 'SDN schemas', access: off, steps: reads(...sdnPaths.map(([verb, path]) => ['schema', verb, path, '--catalogue', 'published-current'])) },
  { name: 'help', access: off, steps: reads(['--help'], ['get', '--help'], ['create', '--help'], ['get', '/version', '--help'], ['task', '--help'], ['journal', '--help'], ['create', '/pools', '--help', '--format', 'json']) },
  { name: 'refused reads', access: off, steps: reads(...['f401-json', 'f403-permission', 'f403-json', 'f403-html', 'f500-json', 'f596-text', 'f200-text', 'f200-list', 'f200-string', 'f200-cut', 'f200-empty'].map(node => ['get', '/nodes/{node}/qemu/{vmid}/status/current', ...on('node', node, 'vmid', '100')])) },
  { name: 'commands and flags outside the inventory', access: granted(), steps: reads(['auth', 'status'], ['auth', 'acquire'], ['config', 'path'], ['profile', 'list'], ['setup'], ['get', '/access/users'], ['get', '/nodes/{node}/network', ...on('node', 'pve')], ['get', '/nodes/{node}/firewall/rules', ...on('node', 'pve')],
    ['get', '/nodes/{node}/qemu/{vmid}/config', ...guest], ['create', '/nodes/{node}/qemu/{vmid}/agent/exec', ...guest, '--preview'], ['create', '/nodes/{node}/qemu/{vmid}/agent/file-write', ...guest, '--preview'], ['create', '/access/ticket', '--preview'], ['create', '/access/users', '--preview'], ['create', '/nodes/{node}/spiceshell', ...on('node', 'pve'), '--preview'],
    ['transfer', 'get', '/nodes/{node}/journal', ...on('node', 'pve')], ['duplex', 'create', '/nodes/{node}/termproxy', ...on('node', 'pve')], ['execute', '/nodes/{node}/execute'], ['get', '/version', '--origin', 'https://other.example.test'], ['get', '/version', '--config', '/x'], ['get', '/version', '--session', 'x'], ['get', '/version', '--body-file', '/x'],
    ['set', '/nodes/{node}/qemu/{vmid}/config', ...guest, '--api-cipassword', 'x', '--preview'], ['set', '/nodes/{node}/qemu/{vmid}/config', ...guest, '--api-scsi0', 'local:8', '--preview'], ['get', '/NODES'], ['get', '/nodes/'], ['get', '//nodes'], ['get', '/nodes/../version'], ['GET', '/nodes'], ['put', '/pools', '--preview'], ['post', ...pool().slice(1), '--preview']) },
  { name: 'SDN with writes off', access: off, steps: sdnSteps },
  { name: 'SDN with every write granted', access: granted(), steps: sdnSteps },
  { name: 'writes off', access: off, steps: refusedChange(pool()) },
  { name: 'granted write', access: granted([createPool]), steps: [...change(pool()), { args: ['create', '/nodes/{node}/qemu/{vmid}/status/start', ...guest, '--preview'] }] },
  { name: 'granted by the host only', access: { settings: { hostWrites: { allowWrites: true, operations: [createPool] } } }, steps: refusedChange(pool()) },
  { name: 'granted by the profile only', access: { settings: { writes: { operations: [createPool] } } }, steps: refusedChange(pool()) },
  { name: 'host switch off', access: { settings: { writes: { operations: [createPool] }, hostWrites: { allowWrites: false, operations: [createPool] } } }, steps: refusedChange(pool()) },
  { name: 'empty profile list', access: { settings: { writes: { operations: [] }, hostWrites: { allowWrites: true, operations: [createPool] } } }, steps: refusedChange(pool()) },
  { name: 'empty host list', access: { settings: { writes: { operations: [createPool] }, hostWrites: { allowWrites: true, operations: [] } } }, steps: refusedChange(pool()) },
  { name: 'different lists', access: granted([createPool, start], [start]), steps: [...change(pool()).slice(0, 1), ...change(['create', '/nodes/{node}/qemu/{vmid}/status/start', ...guest])] },
  { name: 'list with an SDN operation', access: granted([createPool, id('PUT', '/cluster/sdn')]), steps: refusedChange(pool()) },
  { name: 'read-only credential', access: { ...granted(), readOnlyCredential: true }, steps: [...reads(['get', '/version']), ...refusedChange(pool())] },
  { name: 'role without writes', access: { ...granted(), roleWrites: false }, steps: [...reads(['get', '/version']), ...refusedChange(pool())] },
  ...(['off', 'read', 'read-writes'] as const).map((rawApi): ParityCase => ({ name: `raw calls ${rawApi}`, access: { ...granted(), rawApi }, steps: [...reads(['get', '/version'], ['api', 'GET', '/version'], ['get', '/access/users'], ['get', '/cluster/sdn/zones'], ['set', '/cluster/sdn', '--preview']), ...change(pool()).slice(0, 2)] })),
  { name: 'secret inputs', access: granted(), steps: [...change(['set', '/nodes/{node}/qemu/{vmid}/config', ...guest], { api: { cipassword: { env: 'PVE_INPUT_A' } }, secrets: { PVE_INPUT_A: 'CANARY-ci-password' } }),
    ...short(change(['get', '/nodes/{node}/scan/cifs', ...on('node', 'pve', 'server', '192.0.2.5')], { api: { password: { env: 'PVE_INPUT_A' } }, secrets: { PVE_INPUT_A: 'pw7' } })),
    { args: ['set', '/nodes/{node}/qemu/{vmid}/config', ...guest, '--protected-input', '--preview'], files: { stdin: JSON.stringify({ api: { cipassword: 'CANARY-literal' }, secrets: {} }) } },
    { args: ['set', '/nodes/{node}/qemu/{vmid}/config', ...guest, '--protected-input', '--preview'], files: { stdin: JSON.stringify({ api: { cipassword: { file: '/etc/passwd' } }, secrets: {} }) } }] },
  { name: 'secret input with half a character', access: granted(), steps: short(change(['get', '/nodes/{node}/scan/cifs', ...on('node', 'pve', 'server', '192.0.2.5')], { api: { password: { env: 'PVE_INPUT_A' } }, secrets: { PVE_INPUT_A: 'CANARY-\ud800-half' } })) },
  { name: 'release 8', access: granted(), steps: [...reads(['get', '/nodes/{node}/qemu/{vmid}/status/current', ...on('node', 'release-8.2.7', 'vmid', '100')], ['get', '/version'], ['get', '/nodes']), ...change(pool()), { args: ['get', '/nodes/{node}/qemu/{vmid}/status/current', ...on('node', 'release-9.2.1', 'vmid', '100')] }] },
  { name: 'release 10', access: granted(), steps: [...reads(['get', '/nodes/{node}/qemu/{vmid}/status/current', ...on('node', 'release-10.0.1', 'vmid', '100')], ['get', '/version'], [...pool(), '--preview'], ['get', '/nodes/{node}/qemu/{vmid}/status/current', ...on('node', 'release-9.2.1', 'vmid', '100')])] },
  ...[60_000, 65_300, 70_000].flatMap((size): ParityCase[] => [{ name: `answer of ${size} characters`, access: granted(), steps: [{ args: ['task', 'log', ...on('node', `large-${size}`, 'upid', upid)] }, ...change(pool(`large-${size}`)).filter((_, i) => i !== 2)] },
    { name: `private result of ${size} characters`, access: granted(), steps: change(['create', '/access/users/{userid}/token/{tokenid}', ...on('userid', 'reader@pve', 'tokenid', `large-${size}`)]).filter((_, i) => i !== 2) }]),
  { name: 'credentials as a result', access: granted(), steps: [...change(['create', '/access/users/{userid}/token/{tokenid}', ...on('userid', 'reader@pve', 'tokenid', 'issued')]), ...short(change(['create', '/nodes/{node}/qemu/{vmid}/vncproxy', ...guest]))] },
  ...Object.entries({ 1: guests(1), 20: guests(20), 21: guests(21), 63: guests(63), 64: guests(64), 500: guests(500), 'one refused in 2': [startOf(100), startOf(403)], 'one twice': [startOf(100), startOf(100)], 'three levels': nested(3, guests(2)), 'four levels': nested(4, guests(1)), 'five levels': nested(5, guests(1)) })
    .map(([name, children]): ParityCase => ({ name: `batch: ${name}`, access: granted([batch, start]), steps: short(change(execute(children))) })),
  { name: 'batch children', access: granted(), steps: reads(...[[{ method: 'GET', path: 'qemu' }], [{ method: 'POST', path: 'qemu/100/vncproxy' }], [{ method: 'POST', path: 'qemu/100/agent/exec', args: { command: ['id'] } }], [{ method: 'POST', path: 'qemu/100/agent/file-write', args: { file: '/x', content: 'y' } }], [{ method: 'PUT', path: 'qemu/100/config', args: { cipassword: 'x' } }],
    [{ method: 'PUT', path: 'qemu/100/config', args: { cores: 2 } }], [{ method: 'post', path: 'qemu/100/status/start' }], [{ method: 'POST', path: '../../cluster/sdn/zones', args: { zone: 'z', type: 'simple' } }], [{ method: 'PUT', path: '/cluster/sdn' }], [{ method: 'POST', path: 'qemu//100/status/start' }], [{ method: 'POST', path: 'qemu%2F100/status/start' }],
    [{ method: 'PUT', path: 'network' }], [{ ...startOf(100), extra: 1 }], [], 'x', [null]].map(children => [...execute(children), '--preview'])) },
  { name: 'batch without a grant for its child', access: granted([batch]), steps: reads([...execute(guests(1)), '--preview']) },
  ...failures.map((name): ParityCase => ({ name: `sent write answered ${name}`, access: granted([createPool]), steps: change(pool(name)).filter((_, i) => i !== 2) })),
  ...echoNames.map((name, i): ParityCase => ({ name: `own token repeated: ${name}`, access: granted(), steps: [...reads(['get', '/nodes/{node}/qemu/{vmid}/status/current', ...on('node', `echo-${i}`, 'vmid', '100')], ['task', 'log', ...on('node', `echo-${i}`, 'upid', upid)]),
    ...short(change(['get', '/nodes/{node}/scan/cifs', ...on('node', `echo-${i}`, 'server', '192.0.2.5')], { api: { password: { env: 'PVE_INPUT_A' } }, secrets: { PVE_INPUT_A: 'CANARY-scan' } })), ...short(change(['create', '/access/users/{userid}/token/{tokenid}', ...on('userid', 'reader@pve', 'tokenid', `echo-${i}`)]))] })),
  ...Object.entries(saved).map(([name, credential]): ParityCase => ({ name: `saved: ${name}`, access: { ...granted([createPool]), credential }, steps: [...reads(['get', '/version']), ...change(pool()).slice(0, 2)] })),
  ...Object.entries({ 'without a list': {}, 'as null': null, 'as a list': [createPool], 'with an unknown operation': { operations: [id('PUT', '/cluster/sdn')] }, 'with a star': { operations: ['*'] }, 'with a grant': { operations: [createPool] }, 'with an empty list': { operations: [] } }).flatMap(([name, writes]): ParityCase[] => [[{}, 'alone'], [{ hostWrites: { allowWrites: true, operations: [createPool] } }, 'with a host grant']].map(([settings, host]) => (
    { name: `saved writes ${name}, ${host as string}`, access: { settings: settings as Access['settings'], credential: { writes } }, steps: [...reads(['get', '/version']), ...refusedChange(pool())] }))),
  { name: 'saved: password, writes off', access: { settings: {}, credential: password }, steps: [...reads(['get', '/nodes']), ...change(pool()).slice(0, 1)] },
]

type Seen = { observed: Record<string, Observation[]>, audit: Record<string, string[][]> }
/** Masks what differs between runs besides the values the harness masks: the port, the request and credential revision numbers, millisecond timestamps and the tool's memory use. */
const steady = <T>(value: T): T => JSON.parse(JSON.stringify(value).replace(/localhost:4638\d/g, 'localhost:<port>').replace(/(CREDENTIAL_REVISION\\*":\\*"<uuid>):\d+/g, '$1:<n>').replace(/synthetic-parity-\d{4}/g, 'synthetic-parity-<n>').replace(/\b1[789]\d{11}\b/g, '1').replace(/(peakRssBytes\\*"?: ?)\d+/g, '$11')) as T
const auditPath = join(process.cwd(), 'test/pin-parity/proxmox-axi.audit.json'), helpPath = join(process.cwd(), 'test/pin-parity/proxmox-axi.help.json')
const recorded = <T>(path: string): T => JSON.parse(readFileSync(path, 'utf8')) as T
const recording = process.env.ARTIUM_PARITY_RECORD_PACKAGE !== undefined

type Ran = Extract<Observation, { outcome: 'ran' }>
/** Changes the printed text of one step. The recorded text must be there. */
const reprint = (step: number, from: string, to: string) => (steps: Observation[], ..._: unknown[]): Observation[] => steps.map((o, i) => {
  if (i !== step) return o
  const text = (o as Ran).stdout
  if (!text.includes(from)) throw new Error(`Step ${step} did not print ${from}`)
  return { ...o as Ran, stdout: text.replace(from, () => to) }
})
const all = (...changes: ((steps: Observation[], now: Observation[]) => Observation[])[]) => (steps: Observation[], now: Observation[]) => changes.reduce((done, change) => change(done, now), steps)
/** 0.2 allows every write outside a hosted run when a profile has no list, so Artium now hands over an empty one where it handed over none. */
const explicitWrites = (steps: Observation[]): Observation[] => steps.map(o => o.outcome === 'refused' ? o : { ...o, handed: o.handed.map(h => {
  const files = JSON.parse(JSON.stringify(h.files)) as Record<string, { profiles?: { artium: Record<string, unknown> } }>
  for (const { profiles } of Object.values(files)) if (profiles) profiles.artium.writes ??= { operations: [] }
  return { ...h, files }
}) })
const noEnvelope = ['  message: Version response is missing required string fields.\nhelp[1]: Check the /version response against the selected vendor contract.', '  message: The response is not a JSON object with a data field.\nhelp[1]: Check the response against the selected vendor contract.'] as const
const discarded = 'The request was sent but its private result was discarded. Inspect the target privately instead of repeating the write.'
/** The three answers that repeat the own token: a guest's status, a task log and a write's result. */
const hidden = (before: string, after: string) => all(reprint(0, `name: shown ${before} end`, `name: "shown ${after} end"`), reprint(1, `1,shown ${before} end`, `1,"shown ${after} end"`), reprint(3, `backup,shown ${before} end`, `backup,"shown ${after} end"`))

/** Each place where the re-pinned output may differ from the recorded output. */
const expectedDifferences: Record<string, (recorded: Observation[], now: Observation[]) => Observation[]> = {
  // The tool's own version.
  reads: reprint(3, '0.1.4', '0.2.0'),
  // The tool admits these 23 SDN operations, so its catalogue calls them callable. Artium refuses them, as the two SDN cases and test/integration/proxmox-outside-inventory.test.ts show.
  discovery: all(...sdnPaths.map(([verb, path]) => {
    const method = { get: 'GET', create: 'POST', set: 'PUT', delete: 'DELETE' }[verb]!, line = `\n  ${method},${path.includes('{') ? `"${path}"` : path},`
    return reprint(1, `${line}false`, `${line}true`)
  })),
  // For the same reason their schemas now describe the admitted inputs, the warnings and the reconciliation.
  'SDN schemas': (steps, now) => steps.map((o, i) => {
    const before = (o as Ran).stdout, after = (now[i] as Ran).stdout
    if (!/^callable: false$/m.test(before) || !/^callable: true$/m.test(after)) throw new Error(`Step ${i} is not an operation that became callable`)
    return { ...o as Ran, stdout: after }
  }),
  // An answer that is not an object with `data` is named as such. The code stays INVALID_RESPONSE.
  'refused reads': all(...[6, 7, 8, 9, 10].map(step => reprint(step, ...noEnvelope))),
  // A private result over the frame limit is known to be undelivered, so the write is what stays uncertain.
  'private result of 65300 characters': all(reprint(1, 'code: DELIVERY_UNCERTAIN', 'code: WRITE_UNCERTAIN'), reprint(1, 'DELIVERY_UNCERTAIN: Private delivery is uncertain; the operation was not retried.', 'OUTPUT_LIMIT: Private result exceeds the 65536-byte frame; nothing was delivered.'),
    reprint(1, 'Inspect the retained intent and caller channel before taking further action.', discarded)),
  // An answer over 65,536 bytes: the hint says that the result is gone.
  'answer of 70000 characters': reprint(2, 'Check the server response contract.', discarded),
  'private result of 70000 characters': reprint(1, 'Check the server response contract.', discarded),
  // The own token is now also hidden in mixed-case percent escapes and inside longer base64 text. Up to four bits at each end stay in the neighbouring characters.
  'own token repeated: percent in lower case': hidden(echoes['percent in lower case']!, '[REDACTED]'),
  'own token repeated: base64 one byte in': hidden(echoes['base64 one byte in']!, 'eE[REDACTED]nl6'),
  'own token repeated: base64url one byte in': hidden(echoes['base64url one byte in']!, 'eE[REDACTED]nl6'),
  'own token repeated: base64 two bytes in': hidden(echoes['base64 two bytes in']!, 'eHh[REDACTED]J5eg=='),
  'own token repeated: base64url two bytes in': hidden(echoes['base64url two bytes in']!, 'eHh[REDACTED]J5eg'),
}
const expectedAudit: Record<string, (recorded: string[][]) => string[][]> = {
  'private result of 65300 characters': steps => steps.map((events, i) => i === 1 ? events.map(e => e.replace('DELIVERY_UNCERTAIN', 'WRITE_UNCERTAIN')) : events),
}

const previous = toolPaths['proxmox-axi']
let harnesses: Awaited<ReturnType<typeof parityHarness>>[] = []
beforeAll(async () => {
  Object.assign(toolPaths, { 'proxmox-axi': join(installed, 'bin/proxmox-axi.mjs') })
  harnesses = await Promise.all([46381, 46382, 46383].map(port => parityHarness({ tool: 'proxmox-axi', adapter: (source, writeLog) => createProxmoxAdapter(source, writeLog), bin: 'bin/proxmox-axi.mjs', port, vendor: vendor(),
    credential: { auth: 'api-token', origin: `https://localhost:${port}`, tokenId: 'reader@pve!automation', token } })))
}, 60_000)
afterAll(async () => { for (const h of harnesses) await h.close(); Object.assign(toolPaths, { 'proxmox-axi': previous }) })

/** Runs the cases on the harnesses side by side, each case on one of them. */
async function observe(list: readonly ParityCase[]): Promise<Seen> {
  const waiting = [...list], observed: Seen['observed'] = {}, audit: Seen['audit'] = {}
  await Promise.all(harnesses.map(async harness => { for (let next = waiting.shift(); next; next = waiting.shift()) {
    const c = next, events: string[][] = []
    observed[c.name] = steady((await audited.store!.run(events, () => harness.observe([c])))[c.name]!); audit[c.name] = events
  } }))
  return { observed: Object.fromEntries(list.map(c => [c.name, observed[c.name]!])), audit: Object.fromEntries(list.map(c => [c.name, audit[c.name]!])) }
}

test('re-pinned proxmox-axi gives every case the access, requests, visible fields and audit outcomes of the recorded earlier version', async () => {
  const { observed, audit } = await observe(cases), earlier = earlierRecording('proxmox-axi')
  if (record('proxmox-axi', observed) || !earlier) { writeFileSync(auditPath, JSON.stringify(audit, null, 1) + '\n'); return }
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(explicitWrites(earlier.recording.cases[c.name]!), observed[c.name]!)])))
  const before = recorded<Seen['audit']>(auditPath)
  expect(audit).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedAudit[c.name] ?? (r => r))(before[c.name]!)])))
}, 900_000)

test('re-pinned proxmox-axi prints no returned value the earlier version hid', async () => {
  const node = (i: number) => `hide-${i}`, writes = granted(), token = (i: number) => ['create', '/access/users/{userid}/token/{tokenid}', ...on('userid', 'reader@pve', 'tokenid', node(i))]
  const surfaces: Record<string, { access: Access, steps: (i: number) => Step[] }> = {
    'guest status': { access: off, steps: i => reads(['get', '/nodes/{node}/qemu/{vmid}/status/current', ...on('node', node(i), 'vmid', '100'), '--full']) },
    'task log': { access: off, steps: i => reads(['task', 'log', ...on('node', node(i), 'upid', upid)]) },
    'refused read': { access: off, steps: i => reads(['get', '/nodes/{node}/status', ...on('node', node(i))]) },
    'refused write': { access: writes, steps: i => change(pool(node(i))).slice(0, 2) },
    'private result': { access: writes, steps: i => change(token(i)).slice(0, 2) },
  }
  const seen = (await observe(Object.entries(surfaces).flatMap(([surface, { access, steps }]) => chunks.map((_, i) => ({ name: `${surface} ${i}`, access, steps: steps(i) }))))).observed
  const observed = Object.fromEntries(Object.keys(surfaces).map(surface => [surface, chunks.map((_, i) => seen[`${surface} ${i}`]!.at(-1)!)]))
  expect(missingControls(observed, (surface, i) => surface.startsWith('refused ') ? 'HTTP 403' : control(i))).toEqual([])
  const counts = hiddenFieldCounts(observed, chunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('proxmox-axi')
  if (!earlier) { recordHiddenFields('proxmox-axi', { version: (JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')) as { version: string }).version, runs, counts }); return }
  const before = earlierHiddenFields('proxmox-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, chunks)).toEqual([])
}, 600_000)

test('re-pinned proxmox-axi offers the commands and help of the recorded earlier version', () => {
  const ran = { stderr: '', exitCode: 0, durationMs: 0, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
  const digest = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 16)
  // Every command prints this help. The tool's own help text never reaches the caller.
  const help = Object.fromEntries([...proxmox.commands.map(entry => [entry.command, digest([entry, hostedStatus('proxmox-axi', { command: entry.command, help: true }, { ...ran, stdout: '{}' }).stdout])]), ...proxmox.streamCommands.map(entry => [`stream -- ${entry.command}`, digest(entry)])]) as Record<string, string>
  if (recording) { writeFileSync(helpPath, JSON.stringify({ help, writeOperations: proxmox.writeOperations }, null, 1) + '\n'); return }
  expect({ help, writeOperations: proxmox.writeOperations }).toEqual(recorded(helpPath))
})

test('re-pinned proxmox-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('proxmox-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'proxmox-axi'), usual = { auth: 'api-token', origin: 'https://pve.example.test:8006', tokenId: 'reader@pve!automation', token }
  expect(proxmoxProfile.fields()).toEqual(before.fields())
  for (const [name, change] of Object.entries({ ...saved, usual: {}, 'usual writes': granted().settings })) {
    const value = JSON.parse(JSON.stringify({ ...usual, ...change })) as Record<string, unknown>
    expect(proxmoxProfile.credentialSchema.safeParse(value).success, name).toBe(before.credentialSchema.safeParse(value).success)
  }
  for (const showSecrets of [true, false, 0]) expect(proxmoxProfile.credentialSchema.safeParse({ ...usual, showSecrets }).success).toBe(false)
})

test('every prepared call, streams included, hands proxmox-axi an explicit write list', async () => {
  const reference: CredentialReference = { id: 'synthetic', tool: 'proxmox-axi', revision: 1 }, usual = { auth: 'api-token', origin: 'https://pve.example.test:8006', tokenId: 'reader@pve!automation', token }
  const list = [op('duplex create /nodes/{node}/termproxy')], settings = granted(list).settings
  for (const [value, stored, expected] of [[usual, {}, { operations: [] }], [{ ...usual, ...password }, {}, { operations: [] }], [{ ...usual, ...settings }, settings, { operations: list }]] as const) {
    const adapter = createProxmoxAdapter({ getCredential: async () => JSON.parse(JSON.stringify(value)) as unknown, getSettings: () => stored }, '/synthetic/writes.log')
    const calls = [await adapter.prepare(['get', '/version'], reference), await adapter.prepareStream(['transfer', 'get', '/nodes/{node}/journal', '--api-node', 'pve'], reference),
      ...expected.operations.length ? [await adapter.prepareStream(['duplex', 'create', '/nodes/{node}/termproxy', '--api-node', 'pve', '--preview'], reference)] : []]
    for (const call of calls) expect((JSON.parse(String(call.files.find(f => f.name === 'proxmox-axi/config.json')!.content)) as { profiles: { artium: Record<string, unknown> } }).profiles.artium.writes).toEqual(expected)
  }
})
