import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { z } from 'zod'
import { nativeSettingsSchemas, rawApiRoutesSchema, type rawApiModeSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { kubernetesHostedRoutes, kubernetesSessionKind } from '../../shared/kubernetes.js'
import type { Adapter } from '../adapters/types.js'
import type { Audit } from '../audit/audit.js'
import { checkDelegation, delegatedInstanceIds } from '../auth/delegations.js'
import { delegationPaused, verifyFamilyPrincipal } from '../auth/tokens.js'
import type { RunnerInput } from '../runner/input.js'
import { stmt, verifiedPrincipal, type PluginApp } from '../shell.js'
import { isAwxOriginOnly, type CredentialInstance, type CredentialReference, type CredentialStore, type ToolName } from '../store/credential-store.js'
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
