import { isAbsolute } from 'node:path'
import { decode } from '@toon-format/toon'
import inventory from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import { classifyCommand } from './classify.js'
import { ArtiumError } from '../../shared/errors.js'
import { proxmoxHostedRoutes, resolveProxmoxResult, resolveProxmoxStream } from '../../shared/proxmox-commands.js'
import { runnerLimits, toolPaths } from '../config.js'
import type { SecretSource } from '../store/secret-source.js'
import type { RunnerInput } from '../runner/input.js'
import type { Adapter, PreparedCall } from './types.js'
import type { CredentialReference } from '../store/credential-store.js'
import { CredentialProfile } from './credential-profile.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { createInventoryAdapter, hostWritePolicy, indexInventory } from './factory.js'

interface Command { command: string, effect: string, operationId?: string, method?: string, path?: string, sensitiveInputs: string[], privateResult?: boolean, flags: Record<string, string | undefined> }
const commands: Command[] = inventory.commands, streamCommands: Command[] = inventory.streamCommands, index = indexInventory(commands, inventory.adapterBoundary.unsafeOverrides)
const streamByCommand = new Map(streamCommands.map(c => [c.command, c])), allByName = new Map([...commands, ...streamCommands].map(c => [c.command, c]))
const classifyRoutes = [...inventory.commands, ...inventory.streamCommands, ...proxmoxHostedRoutes], uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
const compiledExecTargets = commands.flatMap(command => {
  if (!command.method || !command.path) return []
  const verb = command.method === 'POST' ? 'create' : command.method === 'PUT' ? 'set' : command.method.toLowerCase()
  if (command.command !== `${verb} ${command.path}`) return []
  const names: string[] = [], pattern = command.path.split('/').map(p => p.startsWith('{') ? (names.push(p.slice(1, -1)), '([^/]+)') : p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('/')
  return [{ command, method: command.method, names, regex: new RegExp(`^${pattern}$`) }]
})
export const proxmoxWritePolicy = hostWritePolicy(inventory.writeOperations, 'JSON and managed byte writes with independent native profile and host grants, exact single-use confirmation, private results and durable recovery.', 'Caller credentials, separate PVE sign-in, server file selection and session overrides remain unavailable. Byte routes require stream --.')
export const proxmoxProfile = new CredentialProfile(inventory.credentialSchema, 'proxmox-axi')
// 0.2 allows every write when the profile has no writes list outside a hosted run, so Artium always passes one.
const proxmoxWritesOff = { operations: [] }

function protectedInput(text: string): { api: Record<string, unknown>, secrets: Record<string, string> } {
  if (Buffer.byteLength(text) > 65536) throw new ArtiumError('INVALID_INPUT')
  let v: unknown; try { v = JSON.parse(text) } catch { throw new ArtiumError('INVALID_INPUT') }
  const b = v as { api: Record<string, unknown>, secrets: Record<string, string> }
  if (!b || typeof b !== 'object' || Array.isArray(b) || Object.keys(b).some(k => k !== 'api' && k !== 'secrets') || !b.api || typeof b.api !== 'object' || Array.isArray(b.api) || !b.secrets || typeof b.secrets !== 'object' || Array.isArray(b.secrets) || Object.entries(b.secrets).some(([k, s]) => !/^PVE_INPUT_[A-Z0-9_]+$/.test(k) || typeof s !== 'string' || !s)) throw new ArtiumError('INVALID_INPUT')
  return b
}
function authorizeOperation(cmd: string, s: Record<string, unknown>) {
  const r = allByName.get(cmd); if (r?.effect !== 'write') return
  proxmoxWritePolicy.authorize(s, a => a === r.operationId)
  if (r.path === '/nodes/{node}/execute') proxmoxWritePolicy.authorize(s, a => compiledExecTargets.some(t => t.command.operationId === a && t.command.operationId !== r.operationId && t.command.path?.startsWith('/nodes/{node}/')))
}
function requireOperations(route: Command, values: Record<string, unknown>, allowed: readonly string[], secrets: Record<string, string>, visit?: (r: Command) => void, budget = { count: 0 }, depth = 0): boolean {
  if (!route.operationId || !allowed.includes(route.operationId) || ++budget.count > 64 || depth > 4) throw new ArtiumError('FLAG_BLOCKED')
  visit?.(route)
  for (const n of route.sensitiveInputs) if (Object.hasOwn(values, n)) { const ref = values[n] as { env?: unknown }; if (!ref || typeof ref !== 'object' || Array.isArray(ref) || Object.keys(ref).join(',') !== 'env' || typeof ref.env !== 'string' || !/^PVE_INPUT_[A-Z0-9_]+$/.test(ref.env) || !Object.hasOwn(secrets, ref.env)) throw new ArtiumError('FLAG_BLOCKED') }
  let priv = route.privateResult === true; if (route.path !== '/nodes/{node}/execute') return priv
  if (typeof values.commands !== 'string' || Buffer.byteLength(values.commands) > 32768) throw new ArtiumError('INVALID_INPUT')
  let children: unknown; try { children = JSON.parse(values.commands) } catch { throw new ArtiumError('INVALID_INPUT') }
  if (!Array.isArray(children) || !children.length || typeof values.node !== 'string') throw new ArtiumError('INVALID_INPUT')
  for (const ch of children) {
    if (!ch || typeof ch !== 'object' || Object.keys(ch).some(k => !['method', 'path', 'args'].includes(k)) || !['GET', 'POST', 'PUT', 'DELETE'].includes(ch.method) || typeof ch.path !== 'string' || !/^[A-Za-z0-9._~/-]+$/.test(ch.path) || ch.path.startsWith('/') || ch.path.split('/').some((p: string) => !p || p === '.' || p === '..') || ch.args !== undefined && (!ch.args || typeof ch.args !== 'object' || Array.isArray(ch.args))) throw new ArtiumError('INVALID_INPUT')
    const lit = `/nodes/${values.node}/${ch.path}`; let pv: Record<string, string> = {}
    const hit = compiledExecTargets.find(t => { if (t.method !== ch.method) return false; const m = t.regex.exec(lit); if (!m) return false; pv = Object.fromEntries(t.names.map((n, i) => [n, m[i + 1]])); return true })
    if (!hit) throw new ArtiumError('FLAG_BLOCKED'); if (Object.keys(ch.args ?? {}).some(n => Object.hasOwn(pv, n))) throw new ArtiumError('INVALID_INPUT')
    priv = requireOperations(hit.command, { ...pv, ...ch.args }, allowed, secrets, visit, budget, depth + 1) || priv
  }
  return priv
}
function argumentsForCall(args: readonly string[], input: RunnerInput = {}, streaming = false, visit?: (r: Command) => void) {
  if (input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (args.some(a => a.startsWith('--') && index.unsafeSet.has(a.slice(2).split('=')[0]))) throw new ArtiumError('FLAG_BLOCKED')
  const ver = args.length === 1 && ['--version', '-v', '-V'].includes(args[0]), fi = args.findIndex(a => a.startsWith('-')), words = [...(fi < 0 ? args : args.slice(0, fi))], jId = words[0] === 'journal' && words.length === 3 ? words.pop() : undefined
  if (jId && !uuid.test(jId)) throw new ArtiumError('INVALID_INPUT')
  if (words[0] === 'post') words[0] = 'create'; else if (words[0] === 'put') words[0] = 'set'
  if (words[0] === 'schema' && words[1] === 'create') words[1] = 'post'; else if (words[0] === 'schema' && words[1] === 'set') words[1] = 'put'
  const cmd = words.join(' ') || 'home', route = ver ? { command: 'version', effect: 'read', sensitiveInputs: [], flags: {} } as Command
    : (streaming ? streamByCommand : index.byCommand).get(cmd) ?? (!streaming && args.includes('--help') && commands.some(r => r.command.startsWith(cmd + ' ')) ? { command: cmd, effect: 'read', sensitiveInputs: [], flags: { help: 'boolean', format: 'value' } } : undefined)
  if (!route) throw invalidCommand('proxmox-axi', args, inventory.discovery.commands)
  const norm = ver ? [...args] : [...words, ...(jId ? [jId] : [])], seen = new Map<string, string>()
  for (let i = ver || fi < 0 ? args.length : fi; i < args.length; i++) {
    const m = /^--([a-z][a-zA-Z0-9-]*)(?:=(.*))?$/s.exec(args[i]); if (!m || !Object.hasOwn(route.flags, m[1])) throw unknownFlag('proxmox-axi', cmd, args[i], Object.keys(route.flags))
    const [, name, inline] = m; if (seen.has(name)) throw new ArtiumError('INVALID_INPUT')
    if (route.flags[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT'); seen.set(name, 'true'); if (name !== 'protected-input') norm.push('--' + name) }
    else { const v = inline ?? args[++i]; if (!v || v.startsWith('--')) throw new ArtiumError('INVALID_INPUT'); seen.set(name, v); norm.push('--' + name, v) }
  }
  const help = seen.has('help'), write = route.effect === 'write' && !help, executing = write && !seen.has('preview'), conf = seen.get('confirm')
  if (seen.has('preview') && seen.has('confirm') && !help || executing && !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[0-9a-f]{64}$/.test(conf ?? '') || seen.has('journal') && !uuid.test(seen.get('journal')!) || !help && cmd.startsWith('journal ') && !jId) throw new ArtiumError('INVALID_INPUT')
  if ((input.stdin !== undefined) !== (seen.has('protected-input') && !help)) throw new ArtiumError('UNSUPPORTED_INPUT')
  const body = input.stdin === undefined ? undefined : protectedInput(input.stdin), values: Record<string, unknown> = { ...body?.api }
  for (const [n, v] of seen) if (n.startsWith('api-')) { if (Object.hasOwn(values, n.slice(4))) throw new ArtiumError('INVALID_INPUT'); values[n.slice(4)] = v }
  return { args: norm, body, route, values, write, executing, privateResult: write && requireOperations(route, values, inventory.writeOperations, body?.secrets ?? {}, visit), id: conf?.split('.')[0], effect: executing ? 'write' as const : 'read' as const, invocation: { command: route.command, help } }
}
const genFields = new Set(['id', 'status', 'operation', 'confirmation', 'expiresInSeconds', 'reconciliation', 'children', 'help', 'usage', 'flags', 'examples', 'purpose', 'parameters', 'policy', 'session', 'error', 'journal', 'credential', 'compatibility', 'bin', 'description', 'node', 'wait', 'transfer', 'transport'])
function providerContent(stdout: string, stderr: string): string[] {
  if (!stdout.trim() || stdout.trim() === inventory.version) return [stderr]
  const out = (stdout.trimStart().startsWith('{') ? JSON.parse(stdout) : decode(stdout)) as Record<string, unknown>
  if (!out || typeof out !== 'object' || Array.isArray(out)) throw new ArtiumError('INVALID_RESPONSE')
  const content = [stderr], collect = (v: unknown): void => { if (typeof v === 'string') content.push(v.replaceAll('[REDACTED]', '')); else if (Array.isArray(v)) v.forEach(collect); else if (v && typeof v === 'object') Object.values(v).forEach(collect) }
  const tasks = (v: unknown): void => { if (Array.isArray(v)) v.forEach(tasks); else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) if (k === 'upid') collect(x); else tasks(x) }
  for (const [k, v] of Object.entries(out)) { if (!genFields.has(k)) collect(v); else if (k === 'children' || k === 'journal') tasks(v) }
  return content
}
export interface ProxmoxAdapter extends Adapter<unknown> { prepareStream(args: readonly string[], ref: CredentialReference, input?: RunnerInput): Promise<PreparedCall>; inspectStream(args: readonly string[], ref: CredentialReference, input?: RunnerInput): ProxmoxStreamSelection }
export type ProxmoxStreamSelection = NonNullable<NonNullable<PreparedCall['proxmox']>['stream']> & { write: boolean }
const streamSel = (c: ReturnType<typeof argumentsForCall>): ProxmoxStreamSelection => ({ duplex: c.route.command.startsWith('duplex '), spice: /\/(spiceproxy|spiceshell)$/.test(c.route.path ?? ''), upload: c.route.path?.endsWith('/upload') === true, preview: c.write && !c.executing, operation: c.route.operationId!, write: c.write })

// A write and every operation nested in its body are authorized, previewed or executed.
function pmLimits(call: ReturnType<typeof argumentsForCall>, s: Record<string, unknown>) {
  if (call.write) { authorizeOperation(call.route.command, s); requireOperations(call.route, call.values, proxmoxWritePolicy.read(s).allowedOperations, call.body?.secrets ?? {}) }
}
export function createProxmoxAdapter(source: SecretSource, writeLog?: string): ProxmoxAdapter {
  const check = (args: readonly string[], ref: CredentialReference, input?: RunnerInput, streaming = false) => {
    const call = argumentsForCall(args, input, streaming); if (streaming && call.invocation.help) throw new ArtiumError('INVALID_INPUT'); if (ref.tool !== 'proxmox-axi') throw new ArtiumError('CREDENTIAL_INVALID')
    const settings = source.getSettings?.(ref) ?? {}, state = proxmoxWritePolicy.read(settings)
    pmLimits(call, settings)
    if ((call.write || !call.invocation.help && (call.invocation.command.startsWith('journal ') || call.args.includes('--journal'))) && (!writeLog || !isAbsolute(writeLog))) throw new ArtiumError('TEMP_UNAVAILABLE')
    return { call, state }
  }
  const prepare = async (args: readonly string[], ref: CredentialReference, input?: RunnerInput, streaming = false): Promise<PreparedCall> => {
    const { call, state } = check(args, ref, input, streaming), value = await source.getCredential(ref), prep = proxmoxProfile.prepare('proxmox-axi', value, writeLog, !state.enabled, {}, { writes: proxmoxWritesOff }), nextArgs = [...call.args]
    if (call.body) { prep.files.push({ name: 'proxmox-input.json', content: JSON.stringify(call.body.api) }); nextArgs.push('--body-file', '/proc/self/cwd/proxmox-input.json'); Object.assign(prep.environment, call.body.secrets); prep.secrets.push(...Object.values(call.body.secrets)) }
    const childArgs = call.invocation.help ? ['--help', ...(nextArgs.includes('json') ? ['--format', 'json'] : [])] : nextArgs, stream = streaming ? streamSel(call) : undefined, val = value as Record<string, unknown>
    return { ...prep, args: [toolPaths['proxmox-axi'], ...childArgs], executable: process.execPath, effect: call.effect, invocation: call.invocation, publicContent: providerContent,
      proxmox: { origin: String(val.origin), identity: String(val.tokenId ?? val.userId), password: val.auth === 'password', authenticate: !call.invocation.help && !['version', 'inventory'].includes(call.route.command) && !call.route.command.startsWith('schema '), ...(stream ? { stream } : {}) },
      ...(call.executing && call.privateResult && !stream?.spice ? { protectedResult: { source: 'proxmox' as const, operation: call.route.operationId! } } : {}),
      ...(call.executing ? { write: { operation: call.route.operationId!, target: call.route.path!, checkArgs: ['journal', 'reconcile', call.id!] } } : {}),
      environment: { ...prep.environment, PROXMOX_AXI_CONFIG: '/proc/self/cwd/proxmox-axi/config.json', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify(state.allowedOperations) },
      limits: { timeoutMs: runnerLimits.timeoutMs, ...((val.certificatePin as { replaceHostname?: boolean } | undefined)?.replaceHostname ? { proxmoxReplaceHostname: String(val.origin) } : {}) } }
  }
  const base = createInventoryAdapter({
    name: 'proxmox-axi', sendsCallerData: [], argumentDependentCommands: [], index, credentialProfile: proxmoxProfile, sensitiveArguments: 'dynamic-flags-and-positions', sensitiveInput: () => true, authorizeOperation, prepareLimits: pmLimits, parse: (a, i) => argumentsForCall(a, i),
    nestedOperations(a, i) { const ops: { command: string, effect: 'read' | 'write' }[] = []; argumentsForCall(a, i, ['transfer', 'duplex'].includes(a[0]), r => ops.push({ command: r.command, effect: r.effect === 'read' ? 'read' : 'write' })); return ops.slice(1) },
    classify: (args, input) => classifyCommand(classifyRoutes, (a, i) => {
      if (a[0] === 'result') { resolveProxmoxResult(a); return { command: 'result take' } }
      if (a[0] === 'stream') { const { separator, options, args: sa, route } = resolveProxmoxStream(a); if (separator < 0 && options.length === 1 && options[0] === 'limits') return { command: 'stream limits' }; if (separator < 0 && options.length === 1 && options[0] === '--help') return { command: 'stream', help: true }; if (separator < 0 || options.length || !route) throw new ArtiumError('INVALID_INPUT'); return route.effect === 'read' ? argumentsForCall(sa, i, true).invocation : { command: route.command } }
      return argumentsForCall(a, i, ['transfer', 'duplex'].includes(a[0])).invocation
    }, args, input),
    prepare: (_c, a, r, i) => prepare(a, r, i),
  })
  return { ...base, inspectStream: (a, r, i) => streamSel(check(a, r, i, true).call), prepareStream: (a, r, i) => prepare(a, r, i, true) }
}
