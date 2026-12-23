import { createHash } from 'node:crypto'
import btInv from '../../../tools/inventories/beyondtrust-axi.json' with { type: 'json' }
import cpInv from '../../../tools/inventories/checkpoint-axi.json' with { type: 'json' }
import hyInv from '../../../tools/inventories/hybrid-axi.json' with { type: 'json' }
import mgInv from '../../../tools/inventories/mg-axi.json' with { type: 'json' }
import tnInv from '../../../tools/inventories/tenable-axi.json' with { type: 'json' }
import vcInv from '../../../tools/inventories/vectra-axi.json' with { type: 'json' }
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { z } from 'zod'
import { checkpointEventActionOperation, falconOpenOperations, falconWriteOperations, ghWriteOperations, haWriteOperations, nativeSettingsSchemas, proxmoxWriteOperations, rawApiRoutesSchema, technitiumWriteOperations, toolAllowsWrites, toolWriteAllowList, unifiWriteOperations, type rawApiModeSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { giteaWriteOperations } from '../../shared/gitea-writes.js'
import { kubernetesHostedRoutes, kubernetesSessionKind } from '../../shared/kubernetes.js'
import type { Adapter } from '../adapters/types.js'
import type { Audit } from '../audit/audit.js'
import { checkDelegation, delegatedInstanceIds } from '../auth/delegations.js'
import { delegationPaused, verifyFamilyPrincipal } from '../auth/tokens.js'
import type { RunnerInput } from '../runner/input.js'
import { stmt, verifiedPrincipal, type PluginApp } from '../shell.js'
import { isAwxOriginOnly, type CredentialInstance, type CredentialReference, type CredentialStore, type ToolName } from '../store/credential-store.js'
import type { AccessLevel, InstanceLevel, InstanceTool } from '../store/role-access.js'
import type { SshHosts } from '../store/ssh-hosts.js'
import { readCredentialTrust } from '../store/trusted-certificates.js'
import { matchRawApiRoute, readRawApiCall, type RawApiCall } from './raw-api.js'

const instanceClause = 'AND (role_tools.all_instances = 1 OR EXISTS (SELECT 1 FROM role_tool_instances WHERE role_tool_instances.role_id = role_tools.role_id AND role_tool_instances.tool = role_tools.tool AND role_tool_instances.credential_id = ?))'
function roleToolGranted(db: Database.Database, userId: string, tool: ToolName, flag: '' | 'raw_api' | 'writes', credentialId?: string): boolean {
  const sql = `SELECT 1 FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id WHERE user_roles.user_id = ? AND role_tools.tool = ? ${flag ? `AND role_tools.${flag} = 1` : ''} ${credentialId !== undefined ? instanceClause : ''} LIMIT 1`
  return !!(credentialId !== undefined ? stmt(db, sql).get(userId, tool, credentialId) : stmt(db, sql).get(userId, tool))
}
export const toolReadOnly = (adapter: Adapter<unknown> | undefined, writesEnabled: boolean): boolean => !writesEnabled && !adapter?.openPassthroughs?.length
export const instanceGranted = (db: Database.Database, userId: string, tool: ToolName, credentialId: string, rawApiOnly = false): boolean => roleToolGranted(db, userId, tool, rawApiOnly ? 'raw_api' : '', credentialId)
export const rawApiModes = (adapter: Adapter<unknown> | undefined): z.infer<typeof rawApiModeSchema>[] => adapter?.rawApi ? ['off', 'read', 'read-writes'] : []
export const parseRawApiRoutes = (stored: string | null) => rawApiRoutesSchema.parse(stored === null ? { get: [], write: [] } : JSON.parse(stored))
export const rawApiRouteList = (stored: string | null, effect: 'read' | 'write'): readonly string[] => parseRawApiRoutes(stored)[effect === 'write' ? 'write' : 'get']
export const rawApiGranted = (db: Database.Database, userId: string, tool: ToolName, credentialId?: string): boolean => roleToolGranted(db, userId, tool, 'raw_api', credentialId)
export const roleWriteGranted = (db: Database.Database, userId: string, tool: ToolName, credentialId?: string): boolean => roleToolGranted(db, userId, tool, 'writes', credentialId)
export const rawApiCommand = (adapter: Adapter<unknown>, command: string): boolean => adapter.rawApi?.commands.some(p => command === p || command.startsWith(`${p} `)) ?? false
export const rawApiModeAllows = (adapter: Adapter<unknown>, mode: string, effect: 'read' | 'write'): boolean => effect === 'read' ? mode === 'read' || mode === 'read-writes' : mode === 'read-writes' && !!adapter.rawApi?.writes

const checkPolicySql = `SELECT (SELECT disabled FROM users WHERE id = ?) AS userDisabled, (SELECT enabled FROM tools WHERE name = ?) AS toolEnabled,
  EXISTS (SELECT 1 FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id WHERE user_roles.user_id = ? AND role_tools.tool = ?) AS hasGrant,
  (? IS NULL OR EXISTS (SELECT 1 FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id WHERE user_roles.user_id = ? AND role_tools.tool = ? ${instanceClause})) AS hasInstance`
export function checkToolPolicy(db: Database.Database, userId: string, tool: ToolName, credentialId?: string): void {
  const c = credentialId ?? null, r = stmt(db, checkPolicySql).get(userId, tool, userId, tool, c, userId, tool, c) as { userDisabled: number | null; toolEnabled: number | null; hasGrant: number; hasInstance: number }
  if (r.userDisabled === null || r.userDisabled) throw new ArtiumError('USER_DISABLED')
  if (!r.toolEnabled) throw new ArtiumError('TOOL_DISABLED'); if (!r.hasGrant) throw new ArtiumError('TOOL_NOT_GRANTED'); if (!r.hasInstance) throw new ArtiumError('INSTANCE_NOT_FOUND')
}
export function checkRawApiPolicy(db: Database.Database, userId: string, adapter: Adapter<unknown>, args: readonly string[], input?: RunnerInput, credentialId?: string, request?: RawApiCall | 'defer-route'): { readWrites: boolean; route: string | null } {
  const call = adapter.classify(args, input), raw = rawApiCommand(adapter, call.command) || rawApiCommand(adapter, args.join(' '))
  if (!adapter.rawApi || !raw || (call.command !== 'unknown' && adapter.rawApi.help(args, input))) return { readWrites: false, route: null }
  const effect = adapter.rawApi.effect?.(args, input) ?? call.effect, { raw_api_mode: mode, raw_api_routes: stored } = stmt(db, 'SELECT raw_api_mode, raw_api_routes FROM tools WHERE name = ?').get(adapter.name) as { raw_api_mode: string; raw_api_routes: string | null }
  if (!rawApiModeAllows(adapter, mode, effect) || !rawApiGranted(db, userId, adapter.name, credentialId)) throw new ArtiumError('RAW_API_DENIED')
  const write = effect === 'write', list = rawApiRouteList(stored, effect)
  if (write && !list.length && !adapter.openPassthroughs?.includes(call.command)) throw new ArtiumError('RAW_API_DENIED')
  if (request === 'defer-route') return { readWrites: mode === 'read-writes', route: null }
  const req = request ?? readRawApiCall(adapter, args, input), route = list.length ? req && matchRawApiRoute(list, write, req) : undefined
  if (list.length && !route) throw new ArtiumError('RAW_API_DENIED')
  return { readWrites: mode === 'read-writes', route: route ?? null }
}

type Delegation = { scopeJson: string } | null
export interface IdentityResolver {
  hasInstances(tool: ToolName): boolean
  usableInstances(userId: string, tool: ToolName, delegation?: Delegation, command?: string): CredentialInstance[]
  resolve(userId: string, tool: ToolName, instance?: string, delegation?: Delegation, command?: string): Promise<CredentialReference>
  resolveForRun(userId: string, tool: ToolName, instance?: string, delegation?: Delegation, command?: string, eligible?: (candidate: CredentialInstance) => boolean): Promise<{ reference: CredentialReference; readOnly: boolean }>
}
export class SharedIdentityResolver implements IdentityResolver {
  constructor(private readonly store: Pick<CredentialStore, 'listInstances' | 'readCredential'>, private readonly grants: Database.Database) {}
  hasInstances = (tool: ToolName) => this.store.listInstances(tool).length > 0
  resolve = async (userId: string, tool: ToolName, instance?: string, delegation?: Delegation, command?: string) => (await this.resolveForRun(userId, tool, instance, delegation, command)).reference
  private reachable(userId: string, tool: ToolName, delegation?: Delegation, command?: string) { const scoped = delegatedInstanceIds(delegation, tool, command); return this.store.listInstances(tool).filter(c => (!scoped || scoped.has(c.id)) && instanceGranted(this.grants, userId, tool, c.id)) }
  private isUsable = (tool: ToolName, c: CredentialInstance) => c.enabled && !(tool === 'awx-axi' && isAwxOriginOnly(tool, this.store.readCredential(c)))
  usableInstances = (userId: string, tool: ToolName, delegation?: Delegation, command?: string) => this.reachable(userId, tool, delegation, command).filter(c => this.isUsable(tool, c))
  async resolveForRun(userId: string, tool: ToolName, instance?: string, delegation?: Delegation, command?: string, eligible?: (candidate: CredentialInstance) => boolean) {
    const instances = this.reachable(userId, tool, delegation, command), selected = instance === undefined ? undefined : instances.find(c => c.name === instance)
    if (instance !== undefined && !selected) throw new ArtiumError('INSTANCE_NOT_FOUND')
    if (!instances.length) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    let usable = selected ? [selected] : instances.filter(c => this.isUsable(tool, c))
    if (eligible && usable.length > 1) { usable = usable.filter(eligible); if (!usable.length) throw new ArtiumError('RAW_API_DENIED') }
    if (usable.length > 1) throw new ArtiumError('INSTANCE_REQUIRED', undefined, `Ask the user which instance to use, then run artium-axi --instance <${usable.map(c => c.name).sort().join('|')}> ${tool} ...`)
    if (!usable.length && instances.some(c => c.enabled)) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    if (!usable[0]?.enabled) throw new ArtiumError('INSTANCE_DISABLED')
    if (tool === 'awx-axi' && isAwxOriginOnly(tool, this.store.readCredential(usable[0]))) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    return { reference: { id: usable[0].id, tool, revision: usable[0].revision }, readOnly: usable[0].readOnly }
  }
}

export interface SshOwner { user: string; family: string }
export function sshBinding(db: Database.Database, hosts: SshHosts, owner: SshOwner, host: string, sudo = false) {
  checkToolPolicy(db, owner.user, 'ssh-axi'); if (verifyFamilyPrincipal(db, owner.family).userId !== owner.user) throw new ArtiumError('TOKEN_INVALID')
  const tool = stmt(db, "SELECT revision, native_settings FROM tools WHERE name='ssh-axi'").get() as { revision: number; native_settings: string }, selected = hosts.executionBinding(owner.user, host, sudo)
  return { selected, tool, hash: createHash('sha256').update(JSON.stringify({ selected, tool })).digest('hex') }
}

export interface KubernetesOwner { user: string; family: string; delegation?: { id: string; scopeJson: string; readOnly: boolean; expiresAt: number } }
export function kubernetesOwner(db: Database.Database, request: Pick<FastifyRequest, 'headers'>): KubernetesOwner {
  const { userId: user, familyId: family, delegation } = verifiedPrincipal(db, request); checkToolPolicy(db, user, 'kubernetes-axi'); return { user, family, ...(delegation ? { delegation } : {}) }
}
const authK8sKind = (settings: z.infer<typeof nativeSettingsSchemas['kubernetes-axi']>, user: string, op: z.infer<typeof kubernetesSessionKind>) => {
  if (!settings.sessions?.grants[user]?.includes(op)) throw new ArtiumError('TOOL_NOT_GRANTED')
  if (!['watch', 'logs'].includes(op) && settings.allowWrites !== true) throw new ArtiumError('FLAG_BLOCKED')
}
export function authorizeKubernetesOwner(db: Database.Database, owner: { user: string; delegation?: { scopeJson: string; readOnly: boolean } }, adapter: Adapter<unknown>, command: string, instanceId?: string) {
  checkToolPolicy(db, owner.user, 'kubernetes-axi')
  const route = kubernetesHostedRoutes.find(r => r.command === command); if (!route) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
  if (owner.delegation) checkDelegation(owner.delegation.scopeJson, owner.delegation.readOnly, adapter, command, route.effect === 'read' ? 'read' : 'write', false, instanceId)
  if (command.startsWith('session start ')) authK8sKind(nativeSettingsSchemas['kubernetes-axi'].parse(JSON.parse((stmt(db, "SELECT native_settings FROM tools WHERE name='kubernetes-axi'").get() as { native_settings: string }).native_settings)), owner.user, kubernetesSessionKind.parse(command.slice('session start '.length)))
}
export function kubernetesBinding(db: Database.Database, owner: KubernetesOwner, credentialId: string, operation?: z.infer<typeof kubernetesSessionKind>) {
  checkToolPolicy(db, owner.user, 'kubernetes-axi', credentialId); const now = Date.now()
  if (!stmt(db, 'SELECT 1 FROM session_families WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?').get(owner.family, owner.user, now)) throw new ArtiumError('TOKEN_INVALID')
  if (owner.delegation && (owner.delegation.expiresAt <= now || delegationPaused(db, owner.user, now) || !stmt(db, 'SELECT 1 FROM delegations WHERE id=? AND creator_id=? AND revoked_at IS NULL AND expires_at>?').get(owner.delegation.id, owner.user, now))) throw new ArtiumError('TOKEN_INVALID')
  const settings = nativeSettingsSchemas['kubernetes-axi'].parse(JSON.parse((stmt(db, "SELECT native_settings FROM tools WHERE name='kubernetes-axi'").get() as { native_settings: string }).native_settings))
  if (operation) authK8sKind(settings, owner.user, operation)
  const cred = stmt(db, "SELECT id,revision,read_only FROM credentials WHERE tool='kubernetes-axi' AND id=?").get(credentialId) as { id: string; revision: number; read_only: number } | undefined
  if (!cred) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
  const writing = operation !== undefined && !['watch', 'logs'].includes(operation); if (writing && cred.read_only) throw new ArtiumError('FLAG_BLOCKED')
  const reference = { id: cred.id, revision: cred.revision, tool: 'kubernetes-axi' as const }
  return { settings, credential: reference, hash: createHash('sha256').update(JSON.stringify({ credential: cred, trust: readCredentialTrust(db, reference), policy: operation ? { granted: settings.sessions?.grants[owner.user]?.includes(operation), allowWrites: writing ? settings.allowWrites : undefined, collectionDelete: writing ? settings.collectionDelete : undefined, lifetimeSeconds: settings.sessions?.lifetimeSeconds, outputBytes: settings.sessions?.outputBytes } : undefined })).digest('hex') }
}

export interface ShodanOwner { user: string; family: string }
export function shodanOwner(db: Database.Database, request: Pick<FastifyRequest, 'headers'>): ShodanOwner {
  const p = verifiedPrincipal(db, request); if (p.delegation) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); checkToolPolicy(db, p.userId, 'shodan-axi'); return { user: p.userId, family: p.familyId }
}
export function auditShodanDenials(app: PluginApp, db: Database.Database, audit: Audit) {
  const prefixes = ['/v1/tools/shodan-axi/sessions', '/v1/tools/shodan-axi/scan-collections', '/v1/tools/shodan-axi/exports']
  type Identity = { credentialId: string; instance: string }
  const identities = new WeakMap<FastifyRequest, Identity>(), lookups: Array<(req: FastifyRequest, owner: ShodanOwner) => Identity | undefined> = []
  app.addHook('onError', async (req, _reply, error) => {
    const path = req.url.split('?')[0]; if (!prefixes.some(p => path === p || path.startsWith(p + '/'))) return
    let userId: string | null = null, delegationId: string | null = null, owner: ShodanOwner | undefined
    try { const p = verifiedPrincipal(db, req); userId = p.userId; delegationId = p.delegation?.id ?? null; if (!p.delegation) owner = { user: p.userId, family: p.familyId } } catch {}
    const body = req.body as { instance?: unknown } | null | undefined, requested = typeof body?.instance === 'string' ? body.instance : undefined
    const identity = identities.get(req) ?? (owner && lookups.map(fn => fn(req, owner)).find(Boolean))
    const cands = userId && prefixes.some(p => path === p + '/preview') && !identity ? (requested !== undefined ? stmt(db, "SELECT id, name FROM credentials WHERE tool = 'shodan-axi' AND name = ?").all(requested) : stmt(db, "SELECT id, name FROM credentials WHERE tool = 'shodan-axi' AND enabled = 1 LIMIT 2").all()) as { id: string; name: string }[] : []
    audit.record({ ...(identity ?? (cands.length === 1 ? { credentialId: cands[0]!.id, instance: cands[0]!.name } : {})), event: 'denial', userId, delegationId, tool: 'shodan-axi', requestId: req.id, clientAddress: req.ip, outcome: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR' })
  })
  return {
    register(lookup: (req: FastifyRequest, owner: ShodanOwner) => Identity | undefined) { lookups.push(lookup) },
    registerPrefix(prefix: string, plans: ReadonlyMap<string, { owner: ShodanOwner; credential: CredentialReference; instance: string }>, active: ReadonlyMap<string, { owner: ShodanOwner; credential: CredentialReference; instance: string }>) {
      lookups.push((req, owner) => {
        const path = req.url.split('?')[0], body = req.body as { confirm?: unknown } | null
        const id = path === prefix + '/start' && typeof body?.confirm === 'string' ? body.confirm : path.startsWith(prefix + '/') ? path.slice(prefix.length + 1).split('/')[0] : undefined
        const res = id && (path === prefix + '/start' ? plans.get(id) : active.get(id))
        if (res && res.owner.user === owner.user && res.owner.family === owner.family) return { credentialId: res.credential.id, instance: res.instance }
      })
    },
    mark(req: FastifyRequest, res: { credential: CredentialReference; instance: string }) { identities.set(req, { credentialId: res.credential.id, instance: res.instance }) },
    markCredential(req: FastifyRequest, cred: CredentialReference) { const r = stmt(db, "SELECT name FROM credentials WHERE tool = 'shodan-axi' AND id = ?").get(cred.id) as { name: string } | undefined; if (r) identities.set(req, { credentialId: cred.id, instance: r.name }) },
  }
}
function shodanBaseBinding(db: Database.Database, owner: ShodanOwner, credential: CredentialReference) {
  checkToolPolicy(db, owner.user, 'shodan-axi', credential.id)
  if (!stmt(db, 'SELECT 1 FROM session_families WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?').get(owner.family, owner.user, Date.now())) throw new ArtiumError('TOKEN_INVALID')
  const tool = stmt(db, "SELECT enabled,pinned_version,native_settings FROM tools WHERE name='shodan-axi'").get() as { enabled: number; pinned_version: string; native_settings: string }
  const settings = nativeSettingsSchemas['shodan-axi'].parse(JSON.parse(tool.native_settings))
  const cur = stmt(db, "SELECT id,revision,name,read_only FROM credentials WHERE tool='shodan-axi' AND id=?").get(credential.id) as { id: string; revision: number; name: string; read_only: number } | undefined
  if (credential.tool !== 'shodan-axi' || !cur || cur.revision !== credential.revision) throw new ArtiumError('REVISION_CONFLICT')
  return { settings, instance: cur.name, readOnly: cur.read_only === 1, hash: createHash('sha256').update(JSON.stringify({ credential: { id: cur.id, revision: cur.revision }, enabled: tool.enabled, pinnedVersion: tool.pinned_version, trust: readCredentialTrust(db, credential), settings })).digest('hex') }
}
export function shodanBinding(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, operation: string) { const r = shodanBaseBinding(db, owner, credential), s = r.settings.sessions; if (!s?.grants[owner.user]?.includes(operation)) throw new ArtiumError('TOOL_NOT_GRANTED'); return { settings: s, instance: r.instance, hash: r.hash } }
function shodanWritable<K extends 'scans' | 'writes' | 'exports'>(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, key: K, ops: readonly string[], checkRoFirst = true) {
  const r = shodanBaseBinding(db, owner, credential), s = r.settings[key] as NonNullable<typeof r.settings[K]> | undefined
  if (checkRoFirst && r.readOnly) throw new ArtiumError('FLAG_BLOCKED'); if (!s || ops.some(o => !s.grants[owner.user]?.includes(o))) throw new ArtiumError('TOOL_NOT_GRANTED'); if (!checkRoFirst && r.readOnly) throw new ArtiumError('FLAG_BLOCKED')
  return { settings: s, sessions: r.settings.sessions, instance: r.instance, hash: r.hash }
}
export function shodanScanBinding(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, ops: readonly string[], streamOp?: string) { const { settings, sessions, instance, hash } = shodanWritable(db, owner, credential, 'scans', ops); if (streamOp && !sessions?.grants[owner.user]?.includes(streamOp)) throw new ArtiumError('TOOL_NOT_GRANTED'); return { settings, instance, hash } }
export const shodanWriteBinding = (db: Database.Database, owner: ShodanOwner, credential: CredentialReference, ops: readonly string[]) => { const { settings, instance, hash } = shodanWritable(db, owner, credential, 'writes', ops, false); return { settings, instance, hash } }
export const shodanExportBinding = (db: Database.Database, owner: ShodanOwner, credential: CredentialReference, op: string) => { const { settings, instance, hash } = shodanWritable(db, owner, credential, 'exports', [op]); return { settings, instance, hash } }
export function checkShodanQueryCredits(db: Database.Database, args: readonly string[]) {
  const idx = args.findIndex(a => a === '--query-credit-budget' || a.startsWith('--query-credit-budget=')); if (idx < 0) return
  const ceiling = nativeSettingsSchemas['shodan-axi'].parse(JSON.parse((stmt(db, "SELECT native_settings FROM tools WHERE name='shodan-axi'").get() as { native_settings: string }).native_settings)).queries?.maxQueryCredits; if (ceiling === undefined) return
  const val = args[idx]!.startsWith('--query-credit-budget=') ? args[idx]!.slice('--query-credit-budget='.length) : args[idx + 1]
  if (!/^[1-9]\d*$/.test(val ?? '') || Number(val) > ceiling) throw new ArtiumError('INVALID_INPUT')
}

export type AccessDecider = 'role' | 'instance-lock' | 'tool-limit' | 'instance-off' | 'tool-off' | 'no-role' | 'person-disabled' | 'no-sudo-account' | 'no-ordinary-account' | 'trial-paused'
export interface AccessAnswer { level: AccessLevel; decidedBy: AccessDecider }
export interface ShodanOperations { streams: readonly string[]; scans: readonly string[]; writes: readonly string[]; exports: readonly string[] }
export interface InstanceAccess extends AccessAnswer {
  target: 'instance'; tool: InstanceTool; credentialId: string; roleLevel: AccessLevel; rawApi: AccessAnswer
  kubernetesSessions?: readonly z.infer<typeof kubernetesSessionKind>[]; shodanOperations?: ShodanOperations
}
export interface SshAnswer { allowed: boolean; decidedBy: AccessDecider }
export interface SshActions { list: SshAnswer; connect: SshAnswer; command: SshAnswer }
export interface SshHostAccess { target: 'ssh-host'; hostId: string; roleLevel: 'none' | 'write'; roleSudo: boolean; ordinary: SshActions; sudo: SshActions }

/** Raw API capability of each tool's adapter, mirrored here so the access function needs no adapter instance. A test keeps it equal to the adapters. */
export const rawApiCapabilities: Partial<Record<InstanceTool, { writes: boolean; openWrites: boolean }>> = Object.fromEntries([
  ...(['ado-axi', 'awx-axi', 'az-axi', 'falcon-axi', 'gitea-axi', 'ha-axi', 'hybrid-axi', 'kubernetes-axi', 'mg-axi', 'tenable-axi', 'vectra-axi'] as const).map(t => [t, { writes: true, openWrites: true }]),
  ['gh-axi', { writes: false, openWrites: false }],
])
/** Each allow-list tool's grantable write operations, mirrored from its adapter write policy. A test keeps them equal to the adapters. */
export const toolWriteCatalogues: Partial<Record<InstanceTool, readonly string[]>> = {
  'gitea-axi': giteaWriteOperations, 'unifi-axi': unifiWriteOperations, 'ha-axi': haWriteOperations, 'gh-axi': ghWriteOperations, 'proxmox-axi': proxmoxWriteOperations, 'technitium-axi': technitiumWriteOperations,
  'falcon-axi': falconWriteOperations.filter(o => !falconOpenOperations.includes(o)), 'beyondtrust-axi': btInv.nativeWriteSettings.supportedOperations, 'checkpoint-axi': cpInv.nativeWriteSettings.supportedOperations,
  'hybrid-axi': hyInv.nativeWriteSettings.supportedOperations, 'tenable-axi': tnInv.nativeWriteSettings.supportedOperations, 'mg-axi': mgInv.nativeWriteSettings.supportedOperations, 'vectra-axi': vcInv.nativeWriteSettings.supportedOperations,
}
const grantableWrite = (tool: InstanceTool, op: string) => toolWriteCatalogues[tool]?.includes(op) === true || (tool === 'checkpoint-axi' && checkpointEventActionOperation.test(op))
const rank = { none: 0, read: 1, write: 2 } as const, kubernetesReadKinds: readonly string[] = ['watch', 'logs']
type Cap = readonly [AccessDecider, AccessLevel | false]
function decide(roleLevel: AccessLevel, roleDecider: 'role' | 'no-role', caps: readonly Cap[]): AccessAnswer {
  const active = caps.filter((c): c is readonly [AccessDecider, AccessLevel] => c[1] !== false), level = active.reduce<AccessLevel>((l, [, c]) => rank[c] < rank[l] ? c : l, roleLevel)
  return { level, decidedBy: level === roleLevel ? roleDecider : active.find(([, c]) => c === level)![0] }
}
const sshAnswer = (a: AccessAnswer): SshAnswer => ({ allowed: a.level !== 'none', decidedBy: a.decidedBy })
const parseSettings = (stored: string): Record<string, unknown> => { const v: unknown = JSON.parse(stored); return v && typeof v === 'object' ? v as Record<string, unknown> : {} }
const listOrEmpty = <T>(schema: z.ZodType<T>, value: unknown): T | undefined => { const r = schema.safeParse(value); return r.success ? r.data : undefined }
/** Whether the tool's write switch and Safety limits let any named change run today. */
export function namedWritesAllowed(tool: InstanceTool, settings: Record<string, unknown>): boolean {
  if (tool === 'shodan-axi') { const ops = listOrEmpty(nativeSettingsSchemas['shodan-axi'].shape.allowedOperations, settings.allowedOperations); return !!(ops?.scans?.length || ops?.writes?.length || ops?.exports?.length) }
  const list = toolWriteAllowList(tool, settings); return toolAllowsWrites(tool, settings) && (list === null || list.some(op => grantableWrite(tool, op)))
}
function rawApiLimit(tool: InstanceTool, mode: string, storedRoutes: string | null): AccessLevel {
  const capability = rawApiCapabilities[tool]; if (!capability || mode === 'off') return 'none'
  if (mode !== 'read-writes' || !capability.writes) return 'read'
  return capability.openWrites || parseRawApiRoutes(storedRoutes).write.length > 0 ? 'write' : 'read'
}
const sshReadOnlyProcess = (environment: NodeJS.ProcessEnv) => !!environment.SSH_AXI_READ_ONLY && !['false', '0'].includes(environment.SSH_AXI_READ_ONLY)

/**
 * The one answer to "what may this person do on this target" in the role model (proposal sections 2.1 and 6.2).
 *
 * - Reads only the role model (`users.role_id`, `role_tool_access.raw_api`, `role_instance_levels`, `role_ssh_hosts`) and the limits:
 *   person disabled or archived, tool and instance or host on or off, instance or host lock, the tool's write switch and allow-list,
 *   Raw API mode and routes, the Kubernetes and Shodan tool-wide lists, `SSH_AXI_READ_ONLY` and the host's sudo account.
 *   `later_level` is never read, because it applies only when an instance or host is created.
 * - The usable level is the lowest of the role's own level and every limit.
 *   `decidedBy` is `role` (or `no-role`) when the role alone gives that level.
 *   Otherwise it is the first limit that brings the level there, in the order person-disabled, tool-off, instance-off, no-ordinary-account, no-sudo-account, instance-lock, tool-limit.
 *   A tool with no Raw API, or with its Raw API mode off, reports `rawApi` as decided by `tool-limit`, because the role checkbox cannot change it.
 * - For an instance, Read only allows reads and Read/write also allows the tool's listed change actions.
 *   `rawApi` follows the role's Raw API checkbox, capped by the instance level, the lock and the tool's Raw API mode and routes, independently of the named-write switch.
 *   `kubernetesSessions` and `shodanOperations` are what the tool-wide lists allow at the usable level.
 * - For an SSH host the role gives No access or Read/write. `list`, `connect` and `command` are answered with the ordinary account and with sudo.
 *   A host lock and `SSH_AXI_READ_ONLY` block commands, never listing or connections. The SSH tool's write switch does not, as today (commands are open passthroughs).
 *   A host is listed only when it has an ordinary account, as `SshHosts.list` does today, so a sudo-only host offers sudo connections and commands but is not listed.
 * - Returns undefined when the person or the target does not exist, or the target belongs to another tool. Callers report that as not found.
 * - Never returns `trial-paused`. Callers in a paused trial answer from the old model and use that decider themselves.
 */
export function effectiveAccess(db: Database.Database, userId: string, tool: 'ssh-axi', targetId: string, environment?: NodeJS.ProcessEnv): SshHostAccess | undefined
export function effectiveAccess(db: Database.Database, userId: string, tool: InstanceTool, targetId: string, environment?: NodeJS.ProcessEnv): InstanceAccess | undefined
export function effectiveAccess(db: Database.Database, userId: string, tool: ToolName, targetId: string, environment?: NodeJS.ProcessEnv): InstanceAccess | SshHostAccess | undefined
export function effectiveAccess(db: Database.Database, userId: string, tool: ToolName, targetId: string, environment: NodeJS.ProcessEnv = process.env): InstanceAccess | SshHostAccess | undefined {
  return tool === 'ssh-axi' ? sshHostAccess(db, userId, targetId, environment) : instanceAccess(db, userId, tool, targetId)
}

function instanceAccess(db: Database.Database, userId: string, tool: InstanceTool, credentialId: string): InstanceAccess | undefined {
  const r = stmt(db, `SELECT u.disabled, u.archived_at, u.role_id, t.enabled AS tool_enabled, t.native_settings, t.raw_api_mode, t.raw_api_routes, c.enabled, c.read_only, l.level, a.raw_api
    FROM users u JOIN credentials c ON c.id = ? AND c.tool = ? JOIN tools t ON t.name = c.tool
    LEFT JOIN role_instance_levels l ON l.role_id = u.role_id AND l.credential_id = c.id AND l.tool = c.tool LEFT JOIN role_tool_access a ON a.role_id = u.role_id AND a.tool = c.tool WHERE u.id = ?`).get(credentialId, tool, userId) as
    { disabled: number; archived_at: number | null; role_id: string | null; tool_enabled: number; native_settings: string; raw_api_mode: string; raw_api_routes: string | null; enabled: number; read_only: number; level: InstanceLevel | null; raw_api: number | null } | undefined
  if (!r) return undefined
  const settings = parseSettings(r.native_settings), roleLevel: AccessLevel = r.level ?? 'none', roleDecider = r.role_id === null ? 'no-role' : 'role'
  const off: Cap[] = [['person-disabled', (r.disabled === 1 || r.archived_at !== null) && 'none'], ['tool-off', r.tool_enabled !== 1 && 'none'], ['instance-off', r.enabled !== 1 && 'none'], ['instance-lock', r.read_only === 1 && 'read']]
  const named = decide(roleLevel, roleDecider, [...off, ['tool-limit', !namedWritesAllowed(tool, settings) && 'read']])
  const rawLimit = rawApiLimit(tool, r.raw_api_mode, r.raw_api_routes), rawDecision = decide(r.raw_api === 1 ? roleLevel : 'none', roleDecider, [...off, ['tool-limit', rawLimit !== 'write' && rawLimit]])
  const rawApi: AccessAnswer = rawLimit === 'none' && rawDecision.decidedBy === roleDecider ? { level: 'none', decidedBy: 'tool-limit' } : rawDecision
  const access: InstanceAccess = { target: 'instance', tool, credentialId, ...named, roleLevel, rawApi }
  if (tool === 'kubernetes-axi') access.kubernetesSessions = (listOrEmpty(nativeSettingsSchemas['kubernetes-axi'].shape.allowedSessionKinds, settings.allowedSessionKinds) ?? [])
    .filter(k => named.level === 'write' || (named.level === 'read' && kubernetesReadKinds.includes(k)))
  if (tool === 'shodan-axi') {
    const ops = listOrEmpty(nativeSettingsSchemas['shodan-axi'].shape.allowedOperations, settings.allowedOperations), writable = named.level === 'write'
    access.shodanOperations = { streams: named.level === 'none' ? [] : ops?.streams ?? [], scans: writable ? ops?.scans ?? [] : [], writes: writable ? ops?.writes ?? [] : [], exports: writable ? ops?.exports ?? [] : [] }
  }
  return access
}

function sshHostAccess(db: Database.Database, userId: string, hostId: string, environment: NodeJS.ProcessEnv): SshHostAccess | undefined {
  const r = stmt(db, `SELECT u.disabled, u.archived_at, u.role_id, t.enabled AS tool_enabled, h.enabled, h.read_only, g.sudo AS role_sudo,
    EXISTS (SELECT 1 FROM ssh_bindings b WHERE b.host_id = h.id AND b.sudo = 0) AS ordinary_account, EXISTS (SELECT 1 FROM ssh_bindings b WHERE b.host_id = h.id AND b.sudo = 1) AS sudo_account
    FROM users u JOIN ssh_hosts h ON h.id = ? JOIN tools t ON t.name = 'ssh-axi' LEFT JOIN role_ssh_hosts g ON g.role_id = u.role_id AND g.host_id = h.id WHERE u.id = ?`).get(hostId, userId) as
    { disabled: number; archived_at: number | null; role_id: string | null; tool_enabled: number; enabled: number; read_only: number; role_sudo: number | null; ordinary_account: number; sudo_account: number } | undefined
  if (!r) return undefined
  const roleDecider = r.role_id === null ? 'no-role' : 'role', roleLevel = r.role_sudo === null ? 'none' : 'write', roleSudo = r.role_sudo === 1
  const commandLimits: Cap[] = [['instance-lock', r.read_only === 1 && 'none'], ['tool-limit', sshReadOnlyProcess(environment) && 'none']]
  const noOrdinary: Cap = ['no-ordinary-account', r.ordinary_account !== 1 && 'none']
  const actions = (level: AccessLevel, reach: Cap[], listing: Cap[]): SshActions => ({ list: sshAnswer(decide(level, roleDecider, [...reach, ...listing])), connect: sshAnswer(decide(level, roleDecider, reach)), command: sshAnswer(decide(level, roleDecider, [...reach, ...commandLimits])) })
  const base: Cap[] = [['person-disabled', (r.disabled === 1 || r.archived_at !== null) && 'none'], ['tool-off', r.tool_enabled !== 1 && 'none'], ['instance-off', r.enabled !== 1 && 'none']]
  return {
    target: 'ssh-host', hostId, roleLevel, roleSudo,
    ordinary: actions(roleLevel, [...base, noOrdinary], []),
    sudo: actions(roleSudo ? 'write' : 'none', [...base, ['no-sudo-account', r.sudo_account !== 1 && 'none']], [noOrdinary]),
  }
}

/** Whether the person's role gives a level above No access on at least one existing instance or host of the tool, whether or not it is turned on. `later_level` never counts. */
export function hasTool(db: Database.Database, userId: string, tool: ToolName): boolean {
  return !!(tool === 'ssh-axi'
    ? stmt(db, 'SELECT 1 FROM users u JOIN role_ssh_hosts g ON g.role_id = u.role_id JOIN ssh_hosts h ON h.id = g.host_id WHERE u.id = ? LIMIT 1').get(userId)
    : stmt(db, 'SELECT 1 FROM users u JOIN role_instance_levels l ON l.role_id = u.role_id AND l.tool = ? JOIN credentials c ON c.id = l.credential_id AND c.tool = l.tool WHERE u.id = ? LIMIT 1').get(tool, userId))
}
