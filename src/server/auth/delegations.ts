import { randomBytes, randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { z } from 'zod'
import kubernetes from '../../../tools/inventories/kubernetes-axi.json' with { type: 'json' }
import proxmox from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import ssh from '../../../tools/inventories/ssh-axi.json' with { type: 'json' }
import { createDelegationSchema, delegationScopeSchema, toolAllowsWrites, transferSelectionSchema, transferTool } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { kubernetesHostedRoutes } from '../../shared/kubernetes.js'
import { proxmoxHostedRoutes } from '../../shared/proxmox-commands.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import type { Adapter } from '../adapters/types.js'
import { authorizeKubernetesOwner, checkToolPolicy, parseRawApiRoutes, rawApiCommand, rawApiModeAllows, roleInstanceGrants, roleModelDecides, type IdentityResolver } from '../policy/policy.js'
import { credentialCommand } from '../policy/credential-commands.js'
import { kubernetesRawDelete } from '../policy/raw-api.js'
import { checkOperationLimit, checkToolWriteSwitch } from '../policy/tool-limits.js'
import type { RunnerInput } from '../runner/input.js'
import { stmt } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import { checkTransferPolicy } from '../transfer.js'
import { hashToken, revokeFamily } from './tokens.js'
import { toolSettings, type ToolSettings } from '../policy/tool-settings.js'

const escapeHatches: Partial<Record<ToolName, readonly string[]>> = {
  'ado-axi': ['api'], 'az-axi': ['api'], 'gitea-axi': ['api'], 'gh-axi': ['api'], 'hybrid-axi': ['api get'], 'mg-axi': ['api get'], 'vectra-axi': ['api get'],
  'falcon-axi': ['raw get', 'raw write'], 'tenable-axi': ['raw get', 'raw write'], 'ha-axi': ['ws'], 'kubernetes-axi': kubernetes.commands.map(c => c.command).filter(c => c.startsWith('native -- ')),
}
const exactCommand = /^[^\s*]+(?: [^\s*]+)*$/, sshExecPrereqs = [{ command: 'execution show', effect: 'read' }, { command: 'execution cancel', effect: 'write' }] as const
const commandOperation = (tool: ToolName, cmd: string) => tool === 'kubernetes-axi' ? cmd.replace(/^(?:prepare|server-dry-run) -- /, '') : cmd
const apiCommand = (a: Adapter<unknown>, cmd: string) => Boolean(escapeHatches[a.name]?.includes(cmd) || /^(?:api|native)(?: |$)/.test(cmd) || a.openPassthroughs?.includes(cmd))
const apiWriteErr = () => new ArtiumError('INVALID_INPUT', 'API write selections need a writable token and exact API, raw, native or passthrough commands.', 'Add --write and select only those commands with --api-write <tool:command>.')
const requiresExact = (tool: ToolName, cmd: string) => Boolean(credentialCommand(tool, cmd) || escapeHatches[tool]?.includes(cmd) || /^(?:api|native)(?: |$)/.test(cmd)
  || (tool === 'kubernetes-axi' && ['workspace download', 'session artifact'].includes(cmd)) || (tool === 'proxmox-axi' && ['transfer get /nodes/{node}/qemu/{vmid}/agent/file-read', 'transfer get /nodes/{node}/storage/{storage}/file-restore/download'].includes(cmd))
  || transferSelectionSchema.options.some(o => o.shape.operation.value === cmd && transferTool(o.shape.operation.value) === tool))

export const classifyDelegatedCommand = (adapter: Adapter<unknown>, args: readonly string[], input?: RunnerInput) => { const c = adapter.classify(args, input); return { ...c, command: commandOperation(adapter.name, c.command) } }
type ParsedScope = z.infer<typeof delegationScopeSchema>
const scopeCache = new Map<string, ParsedScope>()
export function parseDelegationScope(scopeJson: string): ParsedScope {
  let p = scopeCache.get(scopeJson)
  if (!p) { p = delegationScopeSchema.parse(JSON.parse(scopeJson)); if (scopeCache.size >= 256) scopeCache.delete(scopeCache.keys().next().value!); scopeCache.set(scopeJson, p) }
  return p
}
const matchingGrants = (scopeJson: string, tool: ToolName, instanceId?: string) => parseDelegationScope(scopeJson).tools.filter(i => i.tool === tool && (instanceId === undefined || !i.instances || i.instances.includes(instanceId)))
/** Whether the token picked the command exactly, which a command that returns a secret needs before "Show secrets" opens it to the token. */
export const exactPick = (scopeJson: string, tool: ToolName, instanceId?: string) => (command: string) => matchingGrants(scopeJson, tool, instanceId).some(i => i.commands?.includes(command))
export const passthroughReadOnly = (scopeJson: string, adapter: Adapter<unknown>, cmd: string, instanceId?: string) => !!adapter.openPassthroughs?.includes(cmd) && !matchingGrants(scopeJson, adapter.name, instanceId).some(i => i.apiWrites && i.commands?.includes(cmd))
const commandInvocations = (tool: ToolName, cmd: string) => tool === 'kubernetes-axi' && kubernetes.writeCommands.some(r => r.command === cmd) ? [`prepare -- ${cmd}`, `server-dry-run -- ${cmd}`] : [cmd]
type CommandRoute = { command: string; effect?: string; canonicalCommand?: string }
const commandRoutes = (tool: ToolName): CommandRoute[] => {
  const m = toolManifests[tool] as { commands: CommandRoute[]; writeCommands?: CommandRoute[]; workflows?: CommandRoute[]; managedCommands?: CommandRoute[] }
  return [...m.commands, ...m.writeCommands ?? [], ...m.workflows ?? [], ...m.managedCommands ?? [], ...(tool === 'kubernetes-axi' ? kubernetesHostedRoutes : []), ...(tool === 'proxmox-axi' ? [...proxmox.streamCommands, ...proxmoxHostedRoutes] : [])]
}

export function createDelegation(db: Database.Database, creatorId: string, input: z.infer<typeof createDelegationSchema>, adapters: readonly Adapter<unknown>[], id = randomUUID(), now = Date.now()) {
  const settings = stmt(db, 'SELECT minting_enabled, max_lifetime_ms FROM delegation_settings WHERE id = 1').get() as { minting_enabled: number; max_lifetime_ms: number }
  if (!settings.minting_enabled) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
  if (input.expiresAt <= now || input.expiresAt - now > settings.max_lifetime_ms) throw new ArtiumError('INVALID_INPUT')
  const scope = { tools: input.scope.tools.map(({ instances: names, ...item }) => {
    checkToolPolicy(db, creatorId, item.tool)
    const instances = names && [...new Set(names.map(name => { const r = stmt(db, 'SELECT id FROM credentials WHERE tool = ? AND name = ?').get(item.tool, name) as { id: string } | undefined; if (!r) throw new ArtiumError('INSTANCE_NOT_FOUND'); checkToolPolicy(db, creatorId, item.tool, r.id); return r.id }))].sort()
    const scoped: typeof item & { instances?: string[] } = instances ? { ...item, instances } : item
    if (item.apiWrites && (input.readOnly || !item.commands)) throw apiWriteErr()
    if (!item.commands) return scoped
    const adapter = adapters.find(a => a.name === item.tool); if (!adapter) throw new ArtiumError('INVALID_INPUT')
    return { ...scoped, commands: item.commands.map(cmd => {
      if (!item.apiWrites) return resolveDelegatedCommand(cmd, adapter)
      if (!commandRoutes(adapter.name).some(r => r.command === cmd)) throw apiWriteErr()
      const canon = resolveDelegatedCommand(cmd, adapter); if (!apiCommand(adapter, canon)) throw apiWriteErr(); return canon
    }) }
  }) }
  const sshGrants = scope.tools.filter(i => i.tool === 'ssh-axi')
  if (sshGrants.some(i => i.commands?.includes('exec'))) {
    const ew = sshGrants.some(i => i.apiWrites && i.commands?.includes('exec'))
    const missing = sshExecPrereqs.filter(req => !sshGrants.some(i => ew && req.effect === 'write' ? i.apiWrites && i.commands?.includes(req.command) : !i.commands || i.commands.includes(req.command)))
    if (missing.length) throw new ArtiumError('INVALID_INPUT', `SSH exec requires missing picks: ${missing.map(i => `${ew && i.effect === 'write' ? '--api-write ' : ''}ssh-axi:${i.command}`).join(', ')}.`)
  }
  if ((stmt(db, 'SELECT count(*) AS count FROM delegations WHERE creator_id = ? AND revoked_at IS NULL AND expires_at > ?').get(creatorId, now) as { count: number }).count >= 20) throw new ArtiumError('TOO_MANY_CALLS')
  const token = `artd_${randomBytes(32).toString('base64url')}`
  stmt(db, 'INSERT INTO delegations (id, creator_id, token_hash, label, scope_json, read_only, single_use, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(id, creatorId, hashToken(token), input.label, JSON.stringify(scope), Number(input.readOnly), Number(!input.reusable), now, input.expiresAt)
  return { id, token, expiresAt: input.expiresAt }
}

export function checkDelegation(scopeJson: string, readOnly: boolean, adapter: Adapter<unknown>, command: string, effect: 'read' | 'write', help = false, instanceId?: string) {
  const tool = adapter.name, grants = matchingGrants(scopeJson, tool, instanceId), exact = grants.some(i => i.commands?.includes(command)), wide = grants.some(i => i.commands === undefined)
  const credCmd = credentialCommand(tool, command), pveStream = tool === 'proxmox-axi' && proxmox.streamCommands.some(r => r.command === command)
  const download = (tool === 'kubernetes-axi' && ['workspace download', 'session artifact'].includes(command)) || (tool === 'proxmox-axi' && ['transfer get /nodes/{node}/qemu/{vmid}/agent/file-read', 'transfer get /nodes/{node}/storage/{storage}/file-restore/download'].includes(command))
  const apiReadGrant = effect === 'write' && !help && apiCommand(adapter, command) && !grants.some(i => i.apiWrites && i.commands?.includes(command))
  if ((!wide && !exact) || (requiresExact(tool, command) && !exact) || (readOnly && (effect !== 'read' || credCmd || download || pveStream)) || apiReadGrant) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
  if (tool === 'ssh-axi' && command === 'exec' && !help) for (const req of sshExecPrereqs) checkDelegation(scopeJson, readOnly, adapter, req.command, req.effect, false, instanceId)
}

export function resolveDelegatedCommand(command: string, adapter: Adapter<unknown>): string {
  if (command.includes('*')) throw new ArtiumError('INVALID_INPUT', 'Wildcards are not supported yet.', 'Select exact commands or use --tool for tool-wide access.')
  if (!exactCommand.test(command)) throw new ArtiumError('INVALID_INPUT')
  if (transferSelectionSchema.options.some(o => o.shape.operation.value === command && transferTool(o.shape.operation.value) === adapter.name)
    || (adapter.name === 'ssh-axi' && ssh.managedCommands.some(r => r.command === command)) || (adapter.name === 'proxmox-axi' && proxmoxHostedRoutes.some(r => r.command === command))) return command
  const resolved = classifyDelegatedCommand(adapter, [...commandInvocations(adapter.name, command)[0].split(' '), '--help']).command
  if (resolved === 'unknown' || resolved === 'home' || (adapter.name === 'kubernetes-axi' && resolved === 'session start')) throw new ArtiumError('INVALID_INPUT')
  return resolved
}

function checkDelegatedNativeSettings(db: Database.Database, adapter: Adapter<unknown>, settings: ToolSettings, cls: { command: string; effect: 'read' | 'write'; help?: boolean }, args?: readonly string[], input?: RunnerInput) {
  if ((cls.effect === 'write' || credentialIssuingCommand(adapter.name, cls.command)) && !adapter.openPassthroughs?.includes(cls.command)) {
    checkToolWriteSwitch(db, adapter.name, settings)
    if (args?.some(a => ['--help', '--help=true', '-h'].includes(a)) && adapter.validateArgs(args, input)?.help) return
    checkOperationLimit(db, adapter, cls.command, settings, args, input)
  }
}

export function authorizeDelegatedOperation(db: Database.Database, userId: string, delegation: { scopeJson: string; readOnly: boolean }, adapter: Adapter<unknown>, cls: { command: string; effect: 'read' | 'write'; help?: boolean }, instanceId?: string, args?: readonly string[], input?: RunnerInput, callCommands: readonly string[] = [cls.command]) {
  checkToolPolicy(db, userId, adapter.name); checkDelegation(delegation.scopeJson, delegation.readOnly, adapter, cls.command, cls.effect, cls.help, instanceId)
  checkDelegatedNativeSettings(db, adapter, toolSettings(db, adapter.name, callCommands, exactPick(delegation.scopeJson, adapter.name, instanceId)).native, cls, args, input)
}

export function authorizeDelegatedCall(db: Database.Database, userId: string, delegation: { scopeJson: string; readOnly: boolean }, adapter: Adapter<unknown>, args: readonly string[], input?: RunnerInput, continuationCommand?: string, instanceId?: string, resolver?: IdentityResolver) {
  const cls = continuationCommand === undefined ? classifyDelegatedCommand(adapter, args, input) : { command: continuationCommand, effect: 'write' as const }
  if (adapter.kubernetesContinuation?.(args, input)?.help) { if (!delegatedDiscovery(db, userId, delegation, [adapter], resolver)[0]?.commands.includes(cls.command)) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); return [] }
  const nested = adapter.nestedOperations?.(args, input) ?? [], ops = [cls, ...nested.map(o => ({ ...o, command: commandOperation(adapter.name, o.command) }))]
  // The settings are those of the whole call, so a nested protected command keeps the stored settings for every operation of it, as the call itself does.
  const callCommands = [cls.command, ...nested.map(o => o.command)]
  const help = adapter.name === 'ssh-axi' && args.includes('--help') && ssh.managedCommands.some(r => r.command === cls.command)
  for (const [i, op] of ops.entries()) authorizeDelegatedOperation(db, userId, delegation, adapter, { ...op, help }, instanceId, i === 0 && continuationCommand === undefined ? args : undefined, i === 0 && continuationCommand === undefined ? input : undefined, callCommands)
  return ops
}

export function delegatedDiscoveryRequest(adapter: Adapter<unknown>, args: readonly string[], input?: RunnerInput): boolean {
  if (!args.length) return true
  const { command } = classifyDelegatedCommand(adapter, args, input)
  return ['home', 'help', 'commands', 'inventory'].includes(command) || (args.some(a => ['--help', '-h'].includes(a)) && !commandRoutes(adapter.name).some(r => commandOperation(adapter.name, r.canonicalCommand ?? r.command) === command))
}

export const sshReadOnlyRefused: readonly string[] = ['connection open', 'connection set']

export function delegatedCommands(scopeJson: string, readOnly: boolean, adapter: Adapter<unknown>, authorize: (cls: ReturnType<typeof classifyDelegatedCommand>, invocation: string, route: CommandRoute) => void = c => checkDelegation(scopeJson, readOnly, adapter, c.command, c.effect)): string[] {
  const tool = adapter.name
  const commands = commandRoutes(tool).flatMap(route => {
    if (!route.command || route.command === 'home' || route.effect === 'blocked' || (tool === 'kubernetes-axi' && ['preview', 'confirm'].includes(route.command))) return []
    const managed = tool === 'ssh-axi' && ssh.managedCommands.some(i => i.command === route.command), args = route.command.split(' ')
    if (['api', 'ws'].includes(route.command) && adapter.openPassthroughs?.includes(route.command)) args.push('--help')
    const cls = managed ? { command: route.command, effect: route.effect === 'write' ? 'write' as const : 'read' as const } : classifyDelegatedCommand(adapter, args)
    return commandInvocations(tool, route.command).flatMap(cmd => {
      try {
        if (!managed && !(tool === 'kubernetes-axi' && kubernetesHostedRoutes.some(r => r.command === cmd)) && !(tool === 'proxmox-axi' && (proxmoxHostedRoutes.some(r => r.command === cmd) || proxmox.streamCommands.some(r => r.command === cmd)))) adapter.validateArgs([...cmd.split(' '), '--help'])
        if (managed && readOnly && sshReadOnlyRefused.includes(cmd)) return []
        authorize(cls, cmd, route); return [cmd]
      } catch { return [] }
    })
  })
  if (tool === 'kubernetes-axi' && commands.some(c => c.startsWith('prepare -- '))) commands.push('preview', 'confirm')
  return [...new Set(commands)].sort()
}

const readOnlyDelegatedCache = new WeakMap<Adapter<unknown>, ReadonlySet<string>>()
const readOnlyDelegated = (adapter: Adapter<unknown>) => { let c = readOnlyDelegatedCache.get(adapter); if (!c) readOnlyDelegatedCache.set(adapter, c = new Set(delegatedCommands(JSON.stringify({ tools: [{ tool: adapter.name }] }), true, adapter))); return c }
const neverWrites = (adapter: Adapter<unknown>, command: string, route: CommandRoute | undefined) => {
  const dependent = adapter.argumentDependentCommands
  if (!route || !readOnlyDelegated(adapter).has(command) || adapter.sendsCallerData.includes(command) || dependent === 'all' || dependent.includes(command) || adapter.openPassthroughs?.includes(command) || adapter.rawApi?.commands.some(c => command === c || command.startsWith(c + ' '))
    || credentialIssuingCommand(adapter.name, command) || requiresExact(adapter.name, command)) return false
  try { const args = command.split(' '), c = adapter.classify(args); return c.effect === 'read' && c.command === (route.canonicalCommand ?? command) && !(adapter.nestedOperations?.(args) ?? []).some(o => o.effect === 'write') } catch { return false }
}
export function commandEffects(adapter: Adapter<unknown>, commands: readonly string[]): { command: string; readOnly: boolean; destructive?: true }[] {
  const routes = new Map(commandRoutes(adapter.name).map(r => [r.command, r]))
  return commands.map(command => { const route = routes.get(command); return { command, readOnly: neverWrites(adapter, command, route), ...(route?.effect === 'destructive' ? { destructive: true as const } : {}) } })
}
const allCommandsCache = new WeakMap<Adapter<unknown>, string[]>()
export const allCommands = (adapter: Adapter<unknown>) => { let c = allCommandsCache.get(adapter); if (!c) allCommandsCache.set(adapter, c = delegatedCommands('', false, adapter, () => {})); return c }

interface UserToolGrantCache { allInstances: boolean; instances: Set<string>; rawApiAny: boolean; rawApiAll: boolean; rawApiInstances: Set<string>; writesAny: boolean; writesAll: boolean; writesInstances: Set<string> }
function loadUserToolGrants(db: Database.Database, userId: string): Map<string, UserToolGrantCache> {
  if (roleModelDecides(db)) return new Map([...roleInstanceGrants(db, userId)].map(([tool, g]) => [tool, { allInstances: tool === 'ssh-axi', instances: g.instances, rawApiAny: g.rawApi.size > 0, rawApiAll: false, rawApiInstances: g.rawApi, writesAny: g.writes.size > 0, writesAll: false, writesInstances: g.writes }]))
  const map = new Map<string, UserToolGrantCache>(), roleMap = new Map<string, { rawApi: boolean; writes: boolean }>()
  for (const r of stmt(db, 'SELECT rt.role_id, rt.tool, rt.all_instances, rt.raw_api, rt.writes FROM user_roles ur JOIN role_tools rt ON rt.role_id = ur.role_id WHERE ur.user_id = ?').all(userId) as { role_id: string; tool: string; all_instances: number; raw_api: number; writes: number }[]) {
    let e = map.get(r.tool); if (!e) map.set(r.tool, e = { allInstances: false, instances: new Set(), rawApiAny: false, rawApiAll: false, rawApiInstances: new Set(), writesAny: false, writesAll: false, writesInstances: new Set() })
    if (r.all_instances) e.allInstances = true; if (r.raw_api) { e.rawApiAny = true; if (r.all_instances) e.rawApiAll = true }; if (r.writes) { e.writesAny = true; if (r.all_instances) e.writesAll = true }
    const k = `${r.role_id}\0${r.tool}`, p = roleMap.get(k); roleMap.set(k, { rawApi: (p?.rawApi ?? false) || !!r.raw_api, writes: (p?.writes ?? false) || !!r.writes })
  }
  for (const r of stmt(db, 'SELECT rti.role_id, rti.tool, rti.credential_id FROM user_roles ur JOIN role_tool_instances rti ON rti.role_id = ur.role_id WHERE ur.user_id = ?').all(userId) as { role_id: string; tool: string; credential_id: string }[]) {
    const e = map.get(r.tool), f = roleMap.get(`${r.role_id}\0${r.tool}`); if (!e || !f) continue
    e.instances.add(r.credential_id); if (f.rawApi) e.rawApiInstances.add(r.credential_id); if (f.writes) e.writesInstances.add(r.credential_id)
  }
  return map
}

export function delegatedDiscovery(db: Database.Database, userId: string, delegation: { scopeJson: string; readOnly: boolean }, adapters: readonly Adapter<unknown>[], resolver?: IdentityResolver, instanceId?: string) {
  const scope = parseDelegationScope(delegation.scopeJson), scopedTools = new Set(scope.tools.map(i => i.tool))
  const userRow = stmt(db, 'SELECT disabled FROM users WHERE id = ?').get(userId) as { disabled: number } | undefined; if (!userRow || userRow.disabled) return []
  const toolRows = new Map((stmt(db, 'SELECT name, enabled FROM tools').all() as { name: ToolName; enabled: number }[]).map(r => [r.name, r]))
  const grantsByTool = loadUserToolGrants(db, userId), roleModel = roleModelDecides(db)
  return adapters.flatMap(adapter => {
    const row = scopedTools.has(adapter.name) ? toolRows.get(adapter.name) : undefined, grants = grantsByTool.get(adapter.name); if (!row?.enabled || !grants) return []
    const applied = toolSettings(db, adapter.name), parsedRoutes = parseRawApiRoutes(applied.rawApiRoutes), nativeWriteRoutes = adapter.name === 'kubernetes-axi' ? parsedRoutes.write : []
    // A protected command keeps today's settings, so with the vendor deciding each command gets its own.
    const settingsFor = (command: string, id?: string) => applied.vendorDecides ? toolSettings(db, adapter.name, [command], exactPick(delegation.scopeJson, adapter.name, id)).native : applied.native, namedWrites = !delegation.readOnly && toolAllowsWrites(adapter.name, applied.native)
    const apiInstances = new Map<string, { writes: ReadonlySet<string | undefined>; visible?: ReadonlySet<string | undefined> }>(), visibleInstances = new Set<string | undefined>()
    const passthroughWriteInstances = new Set<string | undefined>(), managedWriteInstances = new Set<string | undefined>()
    const hasInst = (id: string) => grants.allInstances || grants.instances.has(id), hasRawApi = (id?: string) => id === undefined ? grants.rawApiAny : grants.rawApiAll || grants.rawApiInstances.has(id)
    const hasRoleWrite = (id?: string) => id === undefined ? grants.writesAny : grants.writesAll || grants.writesInstances.has(id)
    const baseUsable = adapter.name === 'ssh-axi' || !resolver ? undefined : resolver.usableInstances(userId, adapter.name, delegation).filter(i => hasInst(i.id))
    const candidates = (cmd: string) => { if (!baseUsable) return [undefined]; const ids = delegatedInstanceIds(delegation, adapter.name, cmd); return ids ? baseUsable.filter(i => ids.has(i.id)) : baseUsable }
    const checkOp = (cls: { command: string; effect: 'read' | 'write'; help?: boolean }, id?: string) => { checkDelegation(delegation.scopeJson, delegation.readOnly, adapter, cls.command, cls.effect, cls.help, id); checkDelegatedNativeSettings(db, adapter, settingsFor(cls.command, id), cls) }
    const commands = delegatedCommands(delegation.scopeJson, delegation.readOnly, adapter, (cls, invocation, route) => {
      const { command, effect } = cls, open = adapter.openPassthroughs?.includes(command), raw = rawApiCommand(adapter, command), ws = adapter.name === 'ha-axi' && command === 'ws'
      const rawOk = (eff: 'read' | 'write') => rawApiModeAllows(adapter, applied.rawApiMode, eff) && (!ws || !(eff === 'write' ? parsedRoutes.write : parsedRoutes.get).length)
      // In the role model a named change is listed only for instances where the creator has Read/write.
      const scoped = raw || adapter.name === 'ha-axi', usable = candidates(command).filter(i => (!scoped || instanceId === undefined || i?.id === instanceId) && (!raw || hasRawApi(i?.id)) && !(roleModel && effect === 'write' && !open && !raw && i?.readOnly))
      if (!usable.length) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
      const writeOnly = effect === 'write' && apiCommand(adapter, command), readable = !writeOnly && (!raw || rawOk('read'))
      if (readable) { if (adapter.name === 'kubernetes-axi' && kubernetesHostedRoutes.some(r => r.command === command)) authorizeKubernetesOwner(db, { user: userId, delegation }, adapter, command); else checkOp(cls) }
      const canWriteRoute = !nativeWriteRoutes.length || (command === kubernetesRawDelete && nativeWriteRoutes.some(r => r.startsWith('DELETE ')))
      const eligible = (writeOnly || open) && (!raw || (canWriteRoute && rawOk('write'))) ? usable.filter(i => { if ((instanceId !== undefined && i?.id !== instanceId) || (open && i?.readOnly)) return false; try { checkOp({ ...cls, effect: 'write' }, i?.id); if (open) passthroughWriteInstances.add(i?.id); return true } catch { return false } }) : []
      if (!readable && !eligible.length) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
      if (adapter.requiresRoleWriteGrant && (effect === 'write' || route.effect === 'write') && !open && !raw && namedWrites) {
        let enabled = true; if (adapter.authorizeOperation) try { checkOperationLimit(db, adapter, command, settingsFor(command)) } catch { enabled = false }
        if (enabled) for (const i of usable) if ((instanceId === undefined || i?.id === instanceId) && !i?.readOnly && hasRoleWrite(i?.id)) try { checkOp({ ...cls, effect: 'write' }, i?.id); managedWriteInstances.add(i?.id) } catch {}
      }
      const visible = new Set((readable ? usable : eligible).map(i => i?.id)); for (const id of visible) visibleInstances.add(id)
      if (resolver && (raw || writeOnly || open)) apiInstances.set(invocation, { writes: new Set(eligible.map(i => i?.id)), visible: raw || writeOnly ? visible : undefined })
    })
    if (!delegation.readOnly) {
      for (const opt of transferSelectionSchema.options) {
        const op = opt.shape.operation.value; if (transferTool(op) !== adapter.name || !scope.tools.some(i => i.tool === adapter.name && i.commands?.includes(op))) continue
        const usable = candidates(op); if (!usable.length) continue; try { checkTransferPolicy(db, userId, op) } catch { continue }
        commands.push(op); for (const i of usable) visibleInstances.add(i?.id)
      }
      commands.sort()
    }
    const writeInstances = new Set([...passthroughWriteInstances, ...managedWriteInstances])
    const everyUsableReadOnly = roleModel && !!baseUsable?.length && baseUsable.every(i => i.readOnly)
    return commands.length ? [{ adapter, readOnly: (adapter.requiresRoleWriteGrant ? !writeInstances.size : !namedWrites && !passthroughWriteInstances.size) || everyUsableReadOnly,
      instanceReadOnly: (id: string) => (adapter.requiresRoleWriteGrant ? !writeInstances.has(id) : !namedWrites && !passthroughWriteInstances.has(id)) || (roleModel && !!baseUsable?.find(i => i.id === id)?.readOnly), visibleInstances, commands, apiInstances }] : []
  })
}

export const delegationIncludesTool = (scopeJson: string, tool: ToolName) => parseDelegationScope(scopeJson).tools.some(i => i.tool === tool)
export function delegatedInstanceIds(delegation: { scopeJson: string } | null | undefined, tool: ToolName, command?: string): ReadonlySet<string> | undefined {
  if (!delegation) return undefined
  const sels = parseDelegationScope(delegation.scopeJson).tools.filter(i => i.tool === tool && (command === undefined || i.commands?.includes(command) || (!i.commands && !requiresExact(tool, command))))
  return sels.some(i => !i.instances) ? undefined : new Set(sels.flatMap(i => i.instances ?? []))
}
export const delegationScopeWithInstanceNames = (db: Database.Database, scopeJson: string) => ({ tools: parseDelegationScope(scopeJson).tools.map(i => i.instances ? { ...i, instances: i.instances.map(id => (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(id) as { name: string } | undefined)?.name ?? `deleted:${id}`) } : i) })
export const credentialIssuingCommand = credentialCommand
export function revokeDelegation(db: Database.Database, id: string, actorId: string, administrator: boolean, now = Date.now()) {
  const r = stmt(db, 'SELECT creator_id FROM delegations WHERE id = ?').get(id) as { creator_id: string } | undefined
  if (!r || (!administrator && r.creator_id !== actorId)) throw new ArtiumError('NOT_FOUND')
  stmt(db, 'UPDATE delegations SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL').run(now, actorId, id)
  for (const f of stmt(db, 'SELECT id FROM session_families WHERE delegation_id = ? AND revoked_at IS NULL').all(id) as { id: string }[]) revokeFamily(db, f.id, now)
}
