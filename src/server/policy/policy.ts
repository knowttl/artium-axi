import { AsyncLocalStorage } from 'node:async_hooks'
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
import { recordAccessMismatch } from '../store/access-mismatches.js'
import { accessModel, type AccessLevel, type AccessModel, type InstanceLevel, type InstanceTool } from '../store/role-access.js'
import type { SshHosts } from '../store/ssh-hosts.js'
import { readCredentialTrust } from '../store/trusted-certificates.js'
import { matchRawApiRoute, readRawApiCall, type RawApiCall } from './raw-api.js'

/** A question one entry point answers, as recorded in a shadow-mode mismatch. Never the call's arguments. */
export interface AccessQuestion { userId: string; tool: ToolName; target?: string; kind: string }
type Outcome<T> = { ok: true; value: T } | { ok: false; error: unknown }
const settle = <T>(fn: () => T): Outcome<T> => { try { return { ok: true, value: fn() } } catch (error) { return { ok: false, error } } }
const answerOf = (o: Outcome<unknown>) => !o.ok ? `denied:${o.error instanceof ArtiumError ? o.error.code : 'INTERNAL_ERROR'}` : o.value === false ? 'denied' : 'allowed'
let comparing = false
/** Which model answers inside `answeringFrom`. */
export type AnsweringModel = 'old-model' | 'role-model'
const answering = new AsyncLocalStorage<AnsweringModel>()
/**
 * Runs `fn`, including its awaits, with every entry point answering from `model` and nothing compared or recorded.
 * "Check a call" uses it so a check never writes a mismatch, and so a paused trial can show what the role gives beside what is enforced.
 */
export const answeringFrom = <T>(model: AnsweringModel, fn: () => T): T => answering.run(model, fn)
// A store from before the access model migration has only the old model, which then decides alone.
const modelOf = (db: Database.Database): AccessModel | 'old-only' => { try { return accessModel(db) } catch (e) { if (e instanceof Error && /no such table: access_settings/.test(e.message)) return 'old-only'; throw e } }
/** True when the role model decides calls (`trial` and `final`). In `shadow` and `trial-paused` the old code decides on the old tables. */
export const roleModelDecides = (db: Database.Database): boolean => { const forced = answering.getStore(); if (forced) return forced === 'role-model'; if (comparing) return true; const model = modelOf(db); return model === 'trial' || model === 'final' }
// Until the shadow rebuild has caught up with the old records, the role model is stale and any difference would be noise in the comparison log.
const staleRebuild = new WeakMap<Database.Database, (db: Database.Database) => void>()
/** Set at server start: what a shadow comparison on this store asks for when it finds the rebuild stale, so the calls after it are compared again. */
export const onStaleShadowRebuild = (db: Database.Database, schedule: (db: Database.Database) => void): void => { staleRebuild.set(db, schedule) }
const rebuildCurrent = (db: Database.Database) => { const r = stmt(db, 'SELECT source_revision = rebuilt_revision AS current FROM access_migration_state WHERE id = 1').get() as { current: number } | undefined; return r?.current === 1 }
function compareInShadow(db: Database.Database, q: AccessQuestion, legacy: Outcome<unknown>, role: () => unknown) {
  try {
    if (!rebuildCurrent(db)) { staleRebuild.get(db)?.(db); return }
    comparing = true; const next = settle(role); comparing = false
    const before = answerOf(legacy), after = answerOf(next)
    if (before.split(':')[0] !== after.split(':')[0]) recordAccessMismatch(db, { userId: q.userId, tool: q.tool, targetId: q.target ?? null, kind: q.kind, oldAnswer: before, newAnswer: after })
  } catch {} finally { comparing = false }
}
/**
 * The one switch on `access_model` behind every enforcement entry point.
 * `legacy` is today's code on the old tables and decides in `shadow` and `trial-paused`. `role` reads `effectiveAccess` and decides in `trial` and `final`.
 * In `shadow` both run and a differing allowed-or-denied answer is recorded. The comparison never changes the outcome and never fails the call.
 * Entry points nested in `role` answer from the role model too, and are not compared on their own.
 */
export function decideAccess<T>(db: Database.Database, q: AccessQuestion, legacy: () => T, role: () => T): T {
  const forced = answering.getStore(); if (forced) return forced === 'role-model' ? role() : legacy()
  if (comparing) return role()
  const model = modelOf(db)
  if (model === 'trial' || model === 'final') return role()
  if (model !== 'shadow') return legacy()
  const outcome = settle(legacy); compareInShadow(db, q, outcome, role)
  if (!outcome.ok) throw outcome.error
  return outcome.value
}
/** Like `decideAccess` for a listing, compared item by item. A listing of tools leaves out `tool`, and each listed tool is then the item. */
export function decideAccessList<T>(db: Database.Database, q: Omit<AccessQuestion, 'target' | 'tool'> & { tool?: ToolName }, legacy: () => T[], role: () => T[], key: (item: T) => string): T[] {
  const forced = answering.getStore(); if (forced) return forced === 'role-model' ? role() : legacy()
  if (comparing) return role()
  const model = modelOf(db)
  if (model === 'trial' || model === 'final') return role()
  const listed = legacy(); if (model !== 'shadow') return listed
  try {
    if (!rebuildCurrent(db)) { staleRebuild.get(db)?.(db); return listed }
    comparing = true; const next = new Set(role().map(key)); comparing = false
    const before = new Set(listed.map(key))
    for (const target of new Set([...before, ...next])) if (before.has(target) !== next.has(target)) recordAccessMismatch(db, { ...q, tool: q.tool ?? target as ToolName, targetId: q.tool ? target : null, oldAnswer: before.has(target) ? 'allowed' : 'denied', newAnswer: next.has(target) ? 'allowed' : 'denied' })
  } catch {} finally { comparing = false }
  return listed
}

export const instanceLockedError = (target: 'instance' | 'host' = 'instance') => new ArtiumError('FLAG_BLOCKED', target === 'host' ? 'This host is locked read only, so commands cannot run on it.' : 'This instance is locked read only, so no change can be made on it.', 'Ask an administrator. A role change will not help.')
export const toolLimitError = () => new ArtiumError('FLAG_BLOCKED', "The tool's Safety limits do not allow this action.", 'Ask an administrator. The tool does not allow this action for anyone.')
/** The refusal for a change the role model does not allow, telling the person what decided (proposal section 2.2). */
export function accessRefusal(decidedBy: AccessDecider, target: 'instance' | 'host' = 'instance'): ArtiumError {
  switch (decidedBy) {
    case 'role': return new ArtiumError('READ_ONLY_ACCESS')
    case 'instance-lock': return instanceLockedError(target)
    case 'tool-limit': return toolLimitError()
    case 'person-disabled': return new ArtiumError('USER_DISABLED')
    case 'tool-off': return new ArtiumError('TOOL_DISABLED')
    case 'instance-off': return target === 'host' ? new ArtiumError('INSTANCE_DISABLED', 'This host is turned off.', 'Use another host, or ask an administrator to turn it on.') : new ArtiumError('INSTANCE_DISABLED')
    case 'no-sudo-account': return new ArtiumError('NOT_FOUND', 'This host has no sudo account, so no command can run on it with sudo.', 'Run the command without sudo, or ask an administrator to add a sudo account to this host.')
    default: return new ArtiumError('INSTANCE_NOT_FOUND')
  }
}
const instanceAccessOf = (db: Database.Database, userId: string, tool: ToolName, credentialId: string): InstanceAccess | undefined => { if (tool === 'ssh-axi') return undefined; return effectiveAccess(db, userId, tool, credentialId) }
const reaches = (a: InstanceAccess | undefined): a is InstanceAccess => !!a && a.roleLevel !== 'none'
// The role gives Raw API unless its own answer is none. A limit that brings it to none still leaves it given.
const rawApiGiven = (a: InstanceAccess | undefined) => reaches(a) && !(a.rawApi.level === 'none' && (a.rawApi.decidedBy === 'role' || a.rawApi.decidedBy === 'no-role'))
// Tool limits stay with the adapters and the tool-limit wrapper, so a change refused only by them is not refused here.
const roleAllowsChange = (a: InstanceAccess) => a.level === 'write' || a.decidedBy === 'tool-limit'
const toolInstanceIds = (db: Database.Database, tool: ToolName) => (stmt(db, 'SELECT id FROM credentials WHERE tool = ? ORDER BY id').all(tool) as { id: string }[]).map(r => r.id)

const instanceClause = 'AND (role_tools.all_instances = 1 OR EXISTS (SELECT 1 FROM role_tool_instances WHERE role_tool_instances.role_id = role_tools.role_id AND role_tool_instances.tool = role_tools.tool AND role_tool_instances.credential_id = ?))'
function roleToolGranted(db: Database.Database, userId: string, tool: ToolName, flag: '' | 'raw_api' | 'writes', credentialId?: string): boolean {
  const sql = `SELECT 1 FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id WHERE user_roles.user_id = ? AND role_tools.tool = ? ${flag ? `AND role_tools.${flag} = 1` : ''} ${credentialId !== undefined ? instanceClause : ''} LIMIT 1`
  return !!(credentialId !== undefined ? stmt(db, sql).get(userId, tool, credentialId) : stmt(db, sql).get(userId, tool))
}
export const toolReadOnly = (adapter: Adapter<unknown> | undefined, writesEnabled: boolean): boolean => !writesEnabled && !adapter?.openPassthroughs?.length
export const instanceGranted = (db: Database.Database, userId: string, tool: ToolName, credentialId: string, rawApiOnly = false): boolean => decideAccess(db, { userId, tool, target: credentialId, kind: rawApiOnly ? 'raw-api' : 'instance' },
  () => roleToolGranted(db, userId, tool, rawApiOnly ? 'raw_api' : '', credentialId), () => { const a = instanceAccessOf(db, userId, tool, credentialId); return rawApiOnly ? rawApiGiven(a) : reaches(a) })
export const rawApiModes = (adapter: Adapter<unknown> | undefined): z.infer<typeof rawApiModeSchema>[] => adapter?.rawApi ? ['off', 'read', 'read-writes'] : []
export const parseRawApiRoutes = (stored: string | null) => rawApiRoutesSchema.parse(stored === null ? { get: [], write: [] } : JSON.parse(stored))
export const rawApiRouteList = (stored: string | null, effect: 'read' | 'write'): readonly string[] => parseRawApiRoutes(stored)[effect === 'write' ? 'write' : 'get']
export const rawApiGranted = (db: Database.Database, userId: string, tool: ToolName, credentialId?: string): boolean => decideAccess(db, { userId, tool, target: credentialId, kind: 'raw-api' },
  () => roleToolGranted(db, userId, tool, 'raw_api', credentialId), () => (credentialId !== undefined ? [credentialId] : toolInstanceIds(db, tool)).some(id => rawApiGiven(instanceAccessOf(db, userId, tool, id))))
export const roleWriteGranted = (db: Database.Database, userId: string, tool: ToolName, credentialId?: string): boolean => decideAccess(db, { userId, tool, target: credentialId, kind: 'role-write' },
  () => roleToolGranted(db, userId, tool, 'writes', credentialId), () => (credentialId !== undefined ? [credentialId] : toolInstanceIds(db, tool)).some(id => instanceAccessOf(db, userId, tool, id)?.roleLevel === 'write'))
export const rawApiCommand = (adapter: Adapter<unknown>, command: string): boolean => adapter.rawApi?.commands.some(p => command === p || command.startsWith(`${p} `)) ?? false
export const rawApiModeAllows = (adapter: Adapter<unknown>, mode: string, effect: 'read' | 'write'): boolean => effect === 'read' ? mode === 'read' || mode === 'read-writes' : mode === 'read-writes' && !!adapter.rawApi?.writes

const checkPolicySql = `SELECT (SELECT disabled FROM users WHERE id = ?) AS userDisabled, (SELECT enabled FROM tools WHERE name = ?) AS toolEnabled,
  EXISTS (SELECT 1 FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id WHERE user_roles.user_id = ? AND role_tools.tool = ?) AS hasGrant,
  (? IS NULL OR EXISTS (SELECT 1 FROM user_roles JOIN role_tools ON role_tools.role_id = user_roles.role_id WHERE user_roles.user_id = ? AND role_tools.tool = ? ${instanceClause})) AS hasInstance`
/** May the person use the tool and, with an instance, reach that instance. A hidden instance is reported as not found. */
export function checkToolPolicy(db: Database.Database, userId: string, tool: ToolName, credentialId?: string): void {
  decideAccess(db, { userId, tool, target: credentialId, kind: credentialId === undefined ? 'tool' : 'instance' }, () => {
    const c = credentialId ?? null, r = stmt(db, checkPolicySql).get(userId, tool, userId, tool, c, userId, tool, c) as { userDisabled: number | null; toolEnabled: number | null; hasGrant: number; hasInstance: number }
    if (r.userDisabled === null || r.userDisabled) throw new ArtiumError('USER_DISABLED')
    if (!r.toolEnabled) throw new ArtiumError('TOOL_DISABLED'); if (!r.hasGrant) throw new ArtiumError('TOOL_NOT_GRANTED'); if (!r.hasInstance) throw new ArtiumError('INSTANCE_NOT_FOUND')
  }, () => {
    const r = stmt(db, 'SELECT (SELECT disabled FROM users WHERE id = ?) AS userDisabled, (SELECT enabled FROM tools WHERE name = ?) AS toolEnabled').get(userId, tool) as { userDisabled: number | null; toolEnabled: number | null }
    if (r.userDisabled === null || r.userDisabled) throw new ArtiumError('USER_DISABLED')
    if (!r.toolEnabled) throw new ArtiumError('TOOL_DISABLED'); if (!hasTool(db, userId, tool)) throw new ArtiumError('TOOL_NOT_GRANTED')
    if (credentialId !== undefined && (tool === 'ssh-axi' ? effectiveAccess(db, userId, tool, credentialId)?.roleLevel !== 'write' : !reaches(effectiveAccess(db, userId, tool, credentialId)))) throw new ArtiumError('INSTANCE_NOT_FOUND')
  })
}
/**
 * May the person make a change on this instance, as far as the role and the instance lock decide. Tool limits are the tool-limit wrapper's.
 * `legacyLocked` is the lock flag the old code read at this point, and `changes` says whether the call is a change. Both are evaluated as the old code did.
 */
export function checkInstanceChange(db: Database.Database, userId: string, tool: ToolName, credentialId: string, legacyLocked: boolean, changes: () => boolean, legacyRefusal = () => new ArtiumError('FLAG_BLOCKED')): void {
  decideAccess(db, { userId, tool, target: credentialId, kind: 'change' }, () => { if (legacyLocked && changes()) throw legacyRefusal() }, () => {
    if (!changes()) return
    const a = instanceAccessOf(db, userId, tool, credentialId); if (!reaches(a)) throw new ArtiumError('INSTANCE_NOT_FOUND')
    if (!roleAllowsChange(a)) throw accessRefusal(a.decidedBy)
  })
}
/** Whether the person can make any change on the instance right now, named or through Raw API, after every limit. For listings. */
export const instanceChangeable = (db: Database.Database, userId: string, tool: ToolName, credentialId: string): boolean => { const a = instanceAccessOf(db, userId, tool, credentialId); return !!a && (a.level === 'write' || a.rawApi.level === 'write') }
/** Whether the person can make a named change on the instance right now, after every limit. Raw API writes do not count. */
export const instanceNamedChangeable = (db: Database.Database, userId: string, tool: ToolName, credentialId: string): boolean => instanceAccessOf(db, userId, tool, credentialId)?.level === 'write'
/** The tools the person has in the role model, in name order. */
export const roleModelTools = (db: Database.Database, userId: string): ToolName[] => (stmt(db, 'SELECT name FROM tools ORDER BY name').all() as { name: ToolName }[]).map(r => r.name).filter(t => hasTool(db, userId, t))
/** Per tool, the instances the role reaches, gives Raw API on and gives Read/write on. The SSH tool has an entry with no instances when the role gives any host. */
export function roleInstanceGrants(db: Database.Database, userId: string): Map<ToolName, { instances: Set<string>; rawApi: Set<string>; writes: Set<string> }> {
  const grants = new Map<ToolName, { instances: Set<string>; rawApi: Set<string>; writes: Set<string> }>()
  for (const { id, tool } of stmt(db, "SELECT id, tool FROM credentials WHERE tool != 'ssh-axi' ORDER BY tool, id").all() as { id: string; tool: InstanceTool }[]) {
    const a = effectiveAccess(db, userId, tool, id); if (!reaches(a)) continue
    let g = grants.get(tool); if (!g) grants.set(tool, g = { instances: new Set(), rawApi: new Set(), writes: new Set() })
    g.instances.add(id); if (rawApiGiven(a)) g.rawApi.add(id); if (a.roleLevel === 'write') g.writes.add(id)
  }
  if (hasTool(db, userId, 'ssh-axi')) grants.set('ssh-axi', { instances: new Set(), rawApi: new Set(), writes: new Set() })
  return grants
}
/** The resolver's read-only answer for an instance: the lock flag in the old model, "the role or the lock gives less than Read/write" in the role model. */
export const instanceReadOnly = (db: Database.Database, userId: string, tool: ToolName, instance: Pick<CredentialInstance, 'id' | 'readOnly'>): boolean => !decideAccess(db, { userId, tool, target: instance.id, kind: 'change' },
  () => !instance.readOnly, () => { const a = instanceAccessOf(db, userId, tool, instance.id); return !!a && roleAllowsChange(a) })

export function checkRawApiPolicy(db: Database.Database, userId: string, adapter: Adapter<unknown>, args: readonly string[], input?: RunnerInput, credentialId?: string, request?: RawApiCall | 'defer-route'): { readWrites: boolean; route: string | null } {
  const call = adapter.classify(args, input), raw = rawApiCommand(adapter, call.command) || rawApiCommand(adapter, args.join(' '))
  if (!adapter.rawApi || !raw || (call.command !== 'unknown' && adapter.rawApi.help(args, input))) return { readWrites: false, route: null }
  return checkRawApiCall(db, userId, adapter, adapter.rawApi.effect?.(args, input) ?? call.effect, !!adapter.openPassthroughs?.includes(call.command), credentialId, request ?? (() => readRawApiCall(adapter, args, input)))
}
/** The Raw API steps for one classified raw call: the tool's mode, the role's checkbox and level, and the routes. `open` is whether the call's command is an open passthrough. */
export function checkRawApiCall(db: Database.Database, userId: string, adapter: Adapter<unknown>, effect: 'read' | 'write', open: boolean, credentialId: string | undefined, request: RawApiCall | 'defer-route' | (() => RawApiCall | undefined)): { readWrites: boolean; route: string | null } {
  const { raw_api_mode: mode, raw_api_routes: stored } = stmt(db, 'SELECT raw_api_mode, raw_api_routes FROM tools WHERE name = ?').get(adapter.name) as { raw_api_mode: string; raw_api_routes: string | null }
  if (!rawApiModeAllows(adapter, mode, effect) || !rawApiGranted(db, userId, adapter.name, credentialId)) throw new ArtiumError('RAW_API_DENIED')
  const write = effect === 'write', list = rawApiRouteList(stored, effect)
  if (write && credentialId !== undefined) decideAccess(db, { userId, tool: adapter.name, target: credentialId, kind: 'raw-write' }, () => {},
    () => {
      // Raw API not given is answered by rawApiGranted above. In shadow the old lock refusal comes later from checkInstanceChange, so a lock here is no disagreement.
      const a = instanceAccessOf(db, userId, adapter.name, credentialId); if (!a || !rawApiGiven(a) || a.rawApi.level === 'write') return
      if (a.rawApi.decidedBy === 'role' || a.rawApi.decidedBy === 'instance-lock' && accessModel(db) !== 'shadow') throw accessRefusal(a.rawApi.decidedBy)
    })
  if (write && !list.length && !open) throw new ArtiumError('RAW_API_DENIED')
  if (request === 'defer-route') return { readWrites: mode === 'read-writes', route: null }
  const req = typeof request === 'function' ? request() : request, route = list.length ? req && matchRawApiRoute(list, write, req) : undefined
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
  private reachable(userId: string, tool: ToolName, delegation?: Delegation, command?: string) {
    const scoped = delegatedInstanceIds(delegation, tool, command), reached = this.store.listInstances(tool).filter(c => (!scoped || scoped.has(c.id)) && instanceGranted(this.grants, userId, tool, c.id))
    return roleModelDecides(this.grants) ? reached.map(c => ({ ...c, readOnly: instanceReadOnly(this.grants, userId, tool, c) })) : reached
  }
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
    return { reference: { id: usable[0].id, tool, revision: usable[0].revision }, readOnly: roleModelDecides(this.grants) ? usable[0].readOnly : instanceReadOnly(this.grants, userId, tool, usable[0]) }
  }
}

/** Whether the person's role lets them open a connection to the SSH host, with the ordinary account or with sudo. A sudo-only host is reached with sudo though it is never listed. */
export const sshHostReached = (db: Database.Database, userId: string, hostId: string, sudo: boolean): boolean => !!effectiveAccess(db, userId, 'ssh-axi', hostId)?.[sudo ? 'sudo' : 'ordinary'].connect.allowed
/** Whether the role model lets the person run commands on the host, with its ordinary or its sudo account. */
export const sshHostChangeable = (db: Database.Database, userId: string, hostId: string): boolean => { const a = effectiveAccess(db, userId, 'ssh-axi', hostId); return !!a && (a.ordinary.command.allowed || a.sudo.command.allowed) }
/** Running a command in the role model: the host listed, and no host lock or `SSH_AXI_READ_ONLY` in the way. A host the person cannot see is not found. */
export function checkSshCommand(db: Database.Database, userId: string, hostId: string, sudo: boolean, environment: NodeJS.ProcessEnv): void {
  const command = effectiveAccess(db, userId, 'ssh-axi', hostId, environment)?.[sudo ? 'sudo' : 'ordinary'].command
  if (!command?.allowed) throw command?.decidedBy === 'instance-lock' || command?.decidedBy === 'tool-limit' ? accessRefusal(command.decidedBy, 'host') : new ArtiumError('NOT_FOUND')
}

/**
 * Running a command on the host, in either model. `bind` reads the host's account binding for the person, and its answer is returned.
 * The old model refuses while `SSH_AXI_READ_ONLY` is set and on a locked host. The role model answers with `checkSshCommand`.
 */
export function decideSshCommand<T extends { selected: { read_only: number } }>(db: Database.Database, userId: string, hostId: string, sudo: boolean, environment: NodeJS.ProcessEnv, bind: () => T): T {
  return decideAccess(db, { userId, tool: 'ssh-axi', target: hostId, kind: sudo ? 'ssh-command:sudo' : 'ssh-command' }, () => {
    if (environment.SSH_AXI_READ_ONLY && !['false', '0'].includes(environment.SSH_AXI_READ_ONLY)) throw toolLimitError()
    const current = bind()
    if (current.selected.read_only) throw instanceLockedError('host')
    return current
  }, () => { const current = bind(); checkSshCommand(db, userId, hostId, sudo, environment); return current })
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
  if (command.startsWith('session start ')) decideAccess(db, { userId: owner.user, tool: 'kubernetes-axi', ...(instanceId === undefined ? {} : { target: instanceId }), kind: `kubernetes-session:${command.slice('session start '.length)}` },
    () => authK8sKind(nativeSettingsSchemas['kubernetes-axi'].parse(JSON.parse((stmt(db, "SELECT native_settings FROM tools WHERE name='kubernetes-axi'").get() as { native_settings: string }).native_settings)), owner.user, kubernetesSessionKind.parse(command.slice('session start '.length))),
    () => roleKubernetesKind(db, owner.user, kubernetesSessionKind.parse(command.slice('session start '.length)), instanceId))
}
// The tool-wide list and write switch limit the session kind for everyone. With an instance, the role's level there must allow the kind too.
function roleKubernetesKind(db: Database.Database, userId: string, kind: z.infer<typeof kubernetesSessionKind>, credentialId?: string) {
  const settings = parseSettings((stmt(db, "SELECT native_settings FROM tools WHERE name='kubernetes-axi'").get() as { native_settings: string }).native_settings)
  if (!(listOrEmpty(nativeSettingsSchemas['kubernetes-axi'].shape.allowedSessionKinds, settings.allowedSessionKinds) ?? []).includes(kind) || (!kubernetesReadKinds.includes(kind) && !toolAllowsWrites('kubernetes-axi', settings))) throw toolLimitError()
  if (credentialId === undefined) return
  const a = effectiveAccess(db, userId, 'kubernetes-axi', credentialId); if (!a) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
  if (!a.kubernetesSessions?.includes(kind)) throw accessRefusal(a.decidedBy)
}
export function kubernetesBinding(db: Database.Database, owner: KubernetesOwner, credentialId: string, operation?: z.infer<typeof kubernetesSessionKind>) {
  checkToolPolicy(db, owner.user, 'kubernetes-axi', credentialId); const now = Date.now()
  if (!stmt(db, 'SELECT 1 FROM session_families WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?').get(owner.family, owner.user, now)) throw new ArtiumError('TOKEN_INVALID')
  if (owner.delegation && (owner.delegation.expiresAt <= now || delegationPaused(db, owner.user, now) || !stmt(db, 'SELECT 1 FROM delegations WHERE id=? AND creator_id=? AND revoked_at IS NULL AND expires_at>?').get(owner.delegation.id, owner.user, now))) throw new ArtiumError('TOKEN_INVALID')
  const settings = nativeSettingsSchemas['kubernetes-axi'].parse(JSON.parse((stmt(db, "SELECT native_settings FROM tools WHERE name='kubernetes-axi'").get() as { native_settings: string }).native_settings))
  const writing = operation !== undefined && !['watch', 'logs'].includes(operation)
  const credential = () => { const c = stmt(db, "SELECT id,revision,read_only FROM credentials WHERE tool='kubernetes-axi' AND id=?").get(credentialId) as { id: string; revision: number; read_only: number } | undefined; if (!c) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED'); return c }
  const cred = !operation ? credential() : decideAccess(db, { userId: owner.user, tool: 'kubernetes-axi', target: credentialId, kind: `kubernetes-session:${operation}` },
    () => { authK8sKind(settings, owner.user, operation); const c = credential(); if (writing && c.read_only) throw new ArtiumError('FLAG_BLOCKED'); return c },
    () => { const c = credential(); roleKubernetesKind(db, owner.user, operation, credentialId); return c })
  const reference = { id: cred.id, revision: cred.revision, tool: 'kubernetes-axi' as const }
  return { settings, credential: reference, hash: createHash('sha256').update(JSON.stringify({ credential: cred, trust: readCredentialTrust(db, reference), policy: operation ? { granted: roleModelDecides(db) ? !!settings.allowedSessionKinds?.includes(operation) : settings.sessions?.grants[owner.user]?.includes(operation), allowWrites: writing ? settings.allowWrites : undefined, collectionDelete: writing ? settings.collectionDelete : undefined, lifetimeSeconds: settings.sessions?.lifetimeSeconds, outputBytes: settings.sessions?.outputBytes } : undefined })).digest('hex') }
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
const shodanAccess = (db: Database.Database, owner: ShodanOwner, credential: CredentialReference) => { const a = effectiveAccess(db, owner.user, 'shodan-axi', credential.id); if (!a?.shodanOperations) throw new ArtiumError('INSTANCE_NOT_FOUND'); return a as InstanceAccess & { shodanOperations: ShodanOperations } }
// A stream needs the operation on the tool-wide list. Scans, changes and exports also need Read/write.
function roleShodanStream(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, configured: boolean, operation: string) {
  const a = shodanAccess(db, owner, credential); if (a.level === 'none') throw accessRefusal(a.decidedBy)
  if (!configured || !a.shodanOperations.streams.includes(operation)) throw toolLimitError()
}
function roleShodanChange(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, configured: boolean, key: 'scans' | 'writes' | 'exports', ops: readonly string[]) {
  const a = shodanAccess(db, owner, credential); if (a.level !== 'write') throw accessRefusal(a.decidedBy)
  if (!configured || ops.some(o => !a.shodanOperations[key].includes(o))) throw toolLimitError()
}
export function shodanBinding(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, operation: string) {
  const r = shodanBaseBinding(db, owner, credential), s = r.settings.sessions
  decideAccess(db, { userId: owner.user, tool: 'shodan-axi', target: credential.id, kind: `shodan-stream:${operation}` }, () => { if (!s?.grants[owner.user]?.includes(operation)) throw new ArtiumError('TOOL_NOT_GRANTED') }, () => roleShodanStream(db, owner, credential, !!s, operation))
  return { settings: s!, instance: r.instance, hash: r.hash }
}
function shodanWritable<K extends 'scans' | 'writes' | 'exports'>(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, key: K, ops: readonly string[], checkRoFirst = true) {
  const r = shodanBaseBinding(db, owner, credential), s = r.settings[key] as NonNullable<typeof r.settings[K]> | undefined
  decideAccess(db, { userId: owner.user, tool: 'shodan-axi', target: credential.id, kind: `shodan-${key}:${ops.join(',')}` }, () => {
    if (checkRoFirst && r.readOnly) throw new ArtiumError('FLAG_BLOCKED'); if (!s || ops.some(o => !s.grants[owner.user]?.includes(o))) throw new ArtiumError('TOOL_NOT_GRANTED'); if (!checkRoFirst && r.readOnly) throw new ArtiumError('FLAG_BLOCKED')
  }, () => roleShodanChange(db, owner, credential, !!s, key, ops))
  return { settings: s!, sessions: r.settings.sessions, instance: r.instance, hash: r.hash }
}
export function shodanScanBinding(db: Database.Database, owner: ShodanOwner, credential: CredentialReference, ops: readonly string[], streamOp?: string) {
  const { settings, sessions, instance, hash } = shodanWritable(db, owner, credential, 'scans', ops)
  if (streamOp) decideAccess(db, { userId: owner.user, tool: 'shodan-axi', target: credential.id, kind: `shodan-stream:${streamOp}` }, () => { if (!sessions?.grants[owner.user]?.includes(streamOp)) throw new ArtiumError('TOOL_NOT_GRANTED') }, () => roleShodanStream(db, owner, credential, !!sessions, streamOp))
  return { settings, instance, hash }
}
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
  /** Whether the named changes the Safety limits list are usable. Read/write can come from open writes alone, so this tells the two apart. */
  namedChanges: boolean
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
/**
 * Each tool's open passthrough writes that are not Raw API, mirrored from its adapter so the access function needs no adapter instance. A test keeps it equal to the adapters.
 * They need no tool write switch or allow-list today: the instance lock and the person's reach gate them, so they make a role's Read/write usable on their own.
 */
export const openWriteCommands: Partial<Record<InstanceTool, readonly string[]>> = { 'falcon-axi': ['identity graphql'], 'rest-axi': ['call'] }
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
/**
 * Whether the tool's write switch and Safety limits let one named change run today: a catalogue code, or `*` for a tool with no operations list.
 * It is the per-operation answer every adapter's write policy gives, which the adapters key by command and some only with the request's arguments.
 */
export function namedWriteAllowed(tool: Exclude<InstanceTool, 'shodan-axi'>, operation: string, settings: Record<string, unknown>): boolean {
  const list = toolWriteAllowList(tool, settings); return toolAllowsWrites(tool, settings) && (list === null ? operation === '*' : list.includes(operation) && grantableWrite(tool, operation))
}
/** Whether any change other than Raw API runs today on an unlocked instance: a named change the limits allow, or an open write that needs no switch. */
export const changesAllowed = (tool: InstanceTool, settings: Record<string, unknown>): boolean => !!openWriteCommands[tool] || namedWritesAllowed(tool, settings)
/** Whether the tool's write switch and Safety limits let any named change run today. */
export function namedWritesAllowed(tool: InstanceTool, settings: Record<string, unknown>): boolean {
  if (tool === 'shodan-axi') { const ops = listOrEmpty(nativeSettingsSchemas['shodan-axi'].shape.allowedOperations, settings.allowedOperations); return !!(ops?.scans?.length || ops?.writes?.length || ops?.exports?.length) }
  return (toolWriteAllowList(tool, settings) ?? ['*']).some(op => namedWriteAllowed(tool, op, settings))
}
/** What Read/write can change on an unlocked instance of the tool today: named changes, open writes and Raw API changes. `instanceAccess` caps each role level with it. */
export interface WriteReach { named: boolean; open: readonly string[]; rawWrites: boolean }
export const writeReach = (tool: InstanceTool, settings: Record<string, unknown>, rawMode: string, rawRoutes: string | null): WriteReach =>
  ({ named: namedWritesAllowed(tool, settings), open: openWriteCommands[tool] ?? [], rawWrites: rawApiLimit(tool, rawMode, rawRoutes) === 'write' })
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
  return tool === 'ssh-axi' ? sshHostAccess(db, { user: userId }, targetId, environment) : instanceAccess(db, { user: userId }, tool, targetId)
}

/**
 * `effectiveAccess` for an enabled person who holds the role, so a screen can show what the role really gives after locks and limits (proposal section 2.2, the tool's Access tab).
 * Returns undefined when the role or the target does not exist, or the target belongs to another tool.
 */
export function roleEffectiveAccess(db: Database.Database, roleId: string, tool: 'ssh-axi', targetId: string, environment?: NodeJS.ProcessEnv): SshHostAccess | undefined
export function roleEffectiveAccess(db: Database.Database, roleId: string, tool: InstanceTool, targetId: string, environment?: NodeJS.ProcessEnv): InstanceAccess | undefined
export function roleEffectiveAccess(db: Database.Database, roleId: string, tool: ToolName, targetId: string, environment?: NodeJS.ProcessEnv): InstanceAccess | SshHostAccess | undefined
export function roleEffectiveAccess(db: Database.Database, roleId: string, tool: ToolName, targetId: string, environment: NodeJS.ProcessEnv = process.env): InstanceAccess | SshHostAccess | undefined {
  if (!stmt(db, 'SELECT 1 FROM roles WHERE id = ?').get(roleId)) return undefined
  return tool === 'ssh-axi' ? sshHostAccess(db, { role: roleId }, targetId, environment) : instanceAccess(db, { role: roleId }, tool, targetId)
}

type AccessSubject = { user: string } | { role: string }
/** The person columns `effectiveAccess` reads, for a real person or for an enabled holder of a role. The subject's parameter comes first. */
const subjectSql = (s: AccessSubject) => 'user' in s
  ? { from: 'users u', where: 'WHERE u.id = ?', id: s.user }
  : { from: '(SELECT 0 AS disabled, NULL AS archived_at, ? AS role_id) u', where: '', id: s.role }

function instanceAccess(db: Database.Database, subject: AccessSubject, tool: InstanceTool, credentialId: string): InstanceAccess | undefined {
  const u = subjectSql(subject), args = 'user' in subject ? [credentialId, tool, u.id] : [u.id, credentialId, tool]
  const r = stmt(db, `SELECT u.disabled, u.archived_at, u.role_id, t.enabled AS tool_enabled, t.native_settings, t.raw_api_mode, t.raw_api_routes, c.enabled, c.read_only, l.level, a.raw_api
    FROM ${u.from} JOIN credentials c ON c.id = ? AND c.tool = ? JOIN tools t ON t.name = c.tool
    LEFT JOIN role_instance_levels l ON l.role_id = u.role_id AND l.credential_id = c.id AND l.tool = c.tool LEFT JOIN role_tool_access a ON a.role_id = u.role_id AND a.tool = c.tool ${u.where}`).get(...args) as
    { disabled: number; archived_at: number | null; role_id: string | null; tool_enabled: number; native_settings: string; raw_api_mode: string; raw_api_routes: string | null; enabled: number; read_only: number; level: InstanceLevel | null; raw_api: number | null } | undefined
  if (!r) return undefined
  const settings = parseSettings(r.native_settings), roleLevel: AccessLevel = r.level ?? 'none', roleDecider = r.role_id === null ? 'no-role' : 'role'
  const off: Cap[] = [['person-disabled', (r.disabled === 1 || r.archived_at !== null) && 'none'], ['tool-off', r.tool_enabled !== 1 && 'none'], ['instance-off', r.enabled !== 1 && 'none'], ['instance-lock', r.read_only === 1 && 'read']]
  const reach = writeReach(tool, settings, r.raw_api_mode, r.raw_api_routes), named = decide(roleLevel, roleDecider, [...off, ['tool-limit', !(reach.named || reach.open.length) && 'read']])
  const rawLimit = rawApiLimit(tool, r.raw_api_mode, r.raw_api_routes), rawDecision = decide(r.raw_api === 1 ? roleLevel : 'none', roleDecider, [...off, ['tool-limit', rawLimit !== 'write' && rawLimit]])
  const rawApi: AccessAnswer = rawLimit === 'none' && rawDecision.decidedBy === roleDecider ? { level: 'none', decidedBy: 'tool-limit' } : rawDecision
  const access: InstanceAccess = { target: 'instance', tool, credentialId, ...named, namedChanges: named.level === 'write' && reach.named, roleLevel, rawApi }
  if (tool === 'kubernetes-axi') access.kubernetesSessions = (listOrEmpty(nativeSettingsSchemas['kubernetes-axi'].shape.allowedSessionKinds, settings.allowedSessionKinds) ?? [])
    .filter(k => named.level === 'write' || (named.level === 'read' && kubernetesReadKinds.includes(k)))
  if (tool === 'shodan-axi') {
    const ops = listOrEmpty(nativeSettingsSchemas['shodan-axi'].shape.allowedOperations, settings.allowedOperations), writable = named.level === 'write'
    access.shodanOperations = { streams: named.level === 'none' ? [] : ops?.streams ?? [], scans: writable ? ops?.scans ?? [] : [], writes: writable ? ops?.writes ?? [] : [], exports: writable ? ops?.exports ?? [] : [] }
  }
  return access
}

function sshHostAccess(db: Database.Database, subject: AccessSubject, hostId: string, environment: NodeJS.ProcessEnv): SshHostAccess | undefined {
  const u = subjectSql(subject), args = 'user' in subject ? [hostId, u.id] : [u.id, hostId]
  const r = stmt(db, `SELECT u.disabled, u.archived_at, u.role_id, t.enabled AS tool_enabled, h.enabled, h.read_only, g.sudo AS role_sudo,
    EXISTS (SELECT 1 FROM ssh_bindings b WHERE b.host_id = h.id AND b.sudo = 0) AS ordinary_account, EXISTS (SELECT 1 FROM ssh_bindings b WHERE b.host_id = h.id AND b.sudo = 1) AS sudo_account
    FROM ${u.from} JOIN ssh_hosts h ON h.id = ? JOIN tools t ON t.name = 'ssh-axi' LEFT JOIN role_ssh_hosts g ON g.role_id = u.role_id AND g.host_id = h.id ${u.where}`).get(...args) as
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
