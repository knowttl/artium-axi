import type Database from 'better-sqlite3'
import type { z } from 'zod'
import { accessCheckKinds, sshAccessCheckKinds, type accessCheckAnswerSchema } from '../../shared/api.js'
import { answeringFrom, effectiveAccess, rawApiCapabilities, writeReach, type AccessDecider, type InstanceAccess, type SshHostAccess, type WriteReach } from '../policy/policy.js'
import type { ToolName } from '../store/credential-store.js'
import type { AccessLevel, AccessModel, InstanceTool } from '../store/role-access.js'
import type { AccessRow } from '../../views/access.js'
import { checkAccess, type AccessCheckContext } from './access-check.js'
import { describe, toolProducts } from './design/status.js'
import { stmt } from './forms.js'
import { readEffectiveAccess } from './role-access-routes.js'

// What a person can use, row by row, for the person page and the Account page (proposal sections 2.2 and 7.3).
// The role model's answer always comes from effectiveAccess. Where the old model enforces (shadow and a paused trial) the enforced answer comes from the Check a call gates.

type Answer = z.infer<typeof accessCheckAnswerSchema>
interface Target { tool: ToolName; targetId: string; targetName: string }
/**
 * What can be used on one target now. `rawApi` is null for a tool with no Raw API. For an SSH host `sudo` says whether commands can run with sudo.
 * `sudoOnly` is a host whose commands run only with sudo, and `noSudoAccount` one whose commands run but sudo has no account.
 * `openWritesOnly` is Read/write where the Safety limits turn the named changes off, which only the role model answers.
 */
export interface UsableAccess { level: AccessLevel; decidedBy: AccessDecider | null; reason: string | null; rawApi: AccessLevel | null; sudo: boolean | null; sudoOnly: boolean; noSudoAccount: boolean; connect: boolean; openWritesOnly: boolean }

const rank = { none: 0, read: 1, write: 2 } as const
const levelWord = { none: 'No access', read: 'Read only', write: 'Read/write' } as const
const rawWord = { none: 'No', read: 'Reads only', write: 'Reads and listed writes' } as const

/** Every instance of every tool and every SSH host, so an admin can see denied ones too. */
const allTargets = (db: Database.Database): Target[] => [
  ...(stmt(db, 'SELECT tool, id AS targetId, name AS targetName FROM credentials ORDER BY tool, name').all() as Target[]),
  ...(stmt(db, "SELECT 'ssh-axi' AS tool, id AS targetId, id AS targetName FROM ssh_hosts ORDER BY id").all() as Target[]),
]

/** The role model's answer for one target, from effectiveAccess. */
export function roleModelUsable(access: Omit<InstanceAccess, 'target' | 'tool' | 'credentialId'> | Omit<SshHostAccess, 'target' | 'hostId'>, tool: ToolName): UsableAccess {
  if ('ordinary' in access) {
    const { ordinary, sudo } = access, command = ordinary.command.allowed || sudo.command.allowed, connect = ordinary.connect.allowed || sudo.connect.allowed
    // A host with no ordinary account is used only with sudo, so where the role gives sudo, sudo's answer says what blocks it.
    const via = ordinary.connect.decidedBy === 'no-ordinary-account' && access.roleSudo ? sudo : ordinary
    const blocked = !command ? (via.connect.allowed ? via.command.decidedBy : via.connect.decidedBy) : null
    return { level: command || connect ? 'write' : 'none', decidedBy: blocked ?? 'role', reason: null, rawApi: null, sudo: sudo.command.allowed, connect, openWritesOnly: false,
      sudoOnly: !ordinary.connect.allowed && sudo.connect.allowed, noSudoAccount: ordinary.command.allowed && !sudo.command.allowed && sudo.command.decidedBy === 'no-sudo-account' }
  }
  return { level: access.level, decidedBy: access.decidedBy, reason: null, rawApi: rawApiCapabilities[tool as InstanceTool] ? access.rawApi.level : null, sudo: null, sudoOnly: false, noSudoAccount: false, connect: access.level !== 'none', openWritesOnly: access.level === 'write' && !access.namedChanges }
}

// Asked from the old model as Check a call is, so reading a page records no shadow comparison.
function reaches(sshHosts: NonNullable<AccessCheckContext['sshHosts']>, userId: string, hostId: string): boolean {
  return answeringFrom('old-model', () => { try { sshHosts.executionBinding(userId, hostId, true); return true } catch { return false } })
}

// The old model's answer for one target, from the same gates Check a call runs. Undefined when the tool is not installed.
async function enforcedUsable(ctx: AccessCheckContext, userId: string, { tool, targetId }: Target): Promise<{ usable: UsableAccess } | undefined> {
  const ask = async (kind: typeof accessCheckKinds[number] | typeof sshAccessCheckKinds[number]) => (await checkAccess(ctx, { userId, tool, target: targetId, call: { kind } })).result
  const deniedBy = (a: Answer) => a.answer === 'denied' ? { decidedBy: a.decidedBy ?? null, reason: a.reason.message } : undefined
  if (tool === 'ssh-axi') {
    if (!ctx.sshHosts) return undefined
    const [list, connect, command, sudo] = await Promise.all((['list', 'connect', 'command', 'sudo-command'] as const).map(ask))
    if (!stmt(ctx.db, 'SELECT 1 FROM ssh_bindings WHERE host_id = ? AND sudo = 0').get(targetId)) {
      // A host with no ordinary account is used only with sudo. A lock or SSH_AXI_READ_ONLY blocks its commands while sudo connections still open.
      // The old model refuses SSH_AXI_READ_ONLY before it looks for the person's account, so a limit counts only on a host the person reaches.
      const withSudo = sudo!.answer !== 'denied', limited = !withSudo && (sudo!.decidedBy === 'instance-lock' || sudo!.decidedBy === 'tool-limit') && reaches(ctx.sshHosts, userId, targetId)
      return { usable: { level: withSudo || limited ? 'write' : 'none', ...(withSudo ? { decidedBy: 'role', reason: null } : deniedBy(sudo!)!), rawApi: null, sudo: withSudo, connect: withSudo || limited, openWritesOnly: false, sudoOnly: withSudo || limited, noSudoAccount: false } }
    }
    const usable = connect!.answer !== 'denied' || list!.answer !== 'denied', ordinary = command!.answer !== 'denied', withSudo = sudo!.answer !== 'denied'
    const blocked = !ordinary && !withSudo ? deniedBy(command!)! : null
    return { usable: { level: usable ? 'write' : 'none', ...(usable ? blocked ?? { decidedBy: 'role', reason: null } : deniedBy(connect!)!), rawApi: null, sudo: withSudo, connect: connect!.answer !== 'denied', openWritesOnly: false,
      sudoOnly: !ordinary && withSudo, noSudoAccount: ordinary && sudo!.answer === 'denied' && sudo!.decidedBy === 'no-sudo-account' } }
  }
  const adapter = ctx.adapters.find(a => a.name === tool); if (!adapter) return undefined
  const read = await ask('read'), readDenied = deniedBy(read)
  const usable: UsableAccess = { level: 'none', decidedBy: null, reason: null, rawApi: adapter.rawApi ? 'none' : null, sudo: null, sudoOnly: false, noSudoAccount: false, connect: false, openWritesOnly: false }
  if (readDenied) return { usable: { ...usable, ...readDenied } }
  const change = await ask('change'), changeDenied = deniedBy(change)
  Object.assign(usable, changeDenied ? { level: 'read', ...changeDenied } : { level: 'write', decidedBy: 'role' }, { connect: true })
  if (adapter.rawApi && (await ask('raw-read')).answer !== 'denied') usable.rawApi = (await ask('raw-change')).answer === 'denied' ? 'read' : 'write'
  return { usable }
}

/**
 * What every screen says where the tool's Safety limits turn named changes off and Raw API changes are all Read/write still changes (proposal section 6.4).
 * Null in any other state.
 */
export const rawChangesOnlyWords = (reach: WriteReach): string | null => !reach.named && !reach.open.length && reach.rawWrites
  ? "Named changes are off in the tool's Safety limits for everyone. Raw API changes still follow the role's Raw API checkbox and the listed routes." : null
export function toolRawChangesOnly(db: Database.Database, tool: ToolName): string | null {
  if (tool === 'ssh-axi') return null
  const r = stmt(db, 'SELECT native_settings, raw_api_mode, raw_api_routes FROM tools WHERE name = ?').get(tool) as { native_settings: string; raw_api_mode: string; raw_api_routes: string | null }
  return rawChangesOnlyWords(writeReach(tool, JSON.parse(r.native_settings), r.raw_api_mode, r.raw_api_routes))
}

/** Plain words for what decided, as the person page's "Why" column says it. `rawOnly` is the tool's words where only Raw API changes remain. */
export function decidedInWords(usable: UsableAccess, roleName: string | null, roleLevel: AccessLevel, ssh: boolean, rawOnly: string | null = null): string {
  const role = roleName ?? 'No role', gives = `${role} gives ${levelWord[roleLevel].toLowerCase()}`, noun = ssh ? 'host' : 'instance'
  switch (usable.decidedBy) {
    case 'role': return roleLevel === 'none' ? `${role} gives no access here.` : `From role ${role}.`
    case 'no-role': return 'No role, so no access.'
    case 'person-disabled': return 'This person is disabled, so nothing can be used.'
    case 'tool-off': return `${gives}, but the tool is turned off for everyone.`
    case 'instance-off': return `${gives}, but this ${noun} is turned off for everyone.`
    case 'instance-lock': return ssh ? `${gives}, but this host is locked for everyone. Connections can still open and no command runs.` : `${gives}, but this instance is locked read only for everyone.`
    case 'tool-limit': return ssh ? `${gives}, but SSH runs read only on this server, so no command runs for anyone.` : rawOnly ? `${gives}. ${rawOnly}` : `${gives}, but the tool's Safety limits allow no change for anyone.`
    case 'no-sudo-account': return `${gives}, but this host has no sudo account.`
    case 'no-ordinary-account': return `${gives}, but this host has no ordinary account.`
    case 'trial-paused': return `${gives}, but the trial is paused and the old access model, which decides now, gives less.`
    default: return usable.reason ?? `${role} gives no access here.`
  }
}

/** The short reason the Account page gives where a limit, not the role, decided. Empty where nothing limits the row. */
function limitInWords(usable: UsableAccess, ssh: boolean, rawOnly: string | null): string {
  switch (usable.decidedBy) {
    case 'instance-lock': return ssh ? 'Host locked for everyone. Commands are blocked.' : 'Locked read only for everyone'
    case 'tool-limit': return ssh ? 'SSH runs read only for everyone' : rawOnly ?? 'The tool allows no change for anyone'
    case 'trial-paused': return 'Trial paused'
    case 'no-sudo-account': return 'No sudo account on this host'
    default: return ''
  }
}

function sshLevel(usable: UsableAccess): { status: AccessRow['level']; sudo: string | null } {
  if (usable.level === 'none') return { status: describe('level', 'none'), sudo: null }
  if (usable.decidedBy !== 'role') return { status: { word: usable.connect ? 'Commands blocked' : 'No access', tone: 'warn' }, sudo: null }
  return { status: describe('level', 'write'), sudo: usable.sudoOnly ? 'Only with sudo' : usable.sudo ? 'With sudo' : 'Without sudo' }
}

/**
 * One cell of a tool's Access grid: what a role really gives on one target after locks and limits, worded as the person page words it.
 * `limit` says what the role gives and what lowered it, and is null where the role alone decided.
 */
export function roleCell(access: InstanceAccess | SshHostAccess, rawOnly: string | null): { level: AccessRow['level']; sudo: string | null; limit: string | null } {
  const ssh = access.target === 'ssh-host', usable = roleModelUsable(access, ssh ? 'ssh-axi' : access.tool), { status, sudo } = ssh ? sshLevel(usable) : { status: describe('level', usable.level), sudo: null }
  const noun = ssh ? 'Host' : 'Instance', decider = usable.decidedBy
  const offWords = decider === 'tool-off' ? 'Tool turned off for everyone' : decider === 'instance-off' ? `${noun} turned off for everyone` : decider === 'no-ordinary-account' ? 'No ordinary account on this host' : ''
  const why = limitInWords(usable, ssh, rawOnly) || offWords || (usable.openWritesOnly ? 'Only open writes work' : usable.noSudoAccount ? 'No sudo account on this host' : '')
  const limited = (decider !== 'role' && decider !== 'no-role' && decider !== null) || usable.openWritesOnly || usable.noSudoAccount
  return { level: status, sudo, limit: limited ? `Role gives ${levelWord[access.roleLevel].toLowerCase()}. ${why}.`.replace(/\.\.$/, '.') : null }
}

const openWritesWords = 'Only open writes work. The Safety limits turn named changes off for everyone.'
const noSudoWords = 'Commands run without sudo, because this host has no sudo account.'

function row(target: Target, usable: UsableAccess, why: string, limited: boolean, roleGives: string | null): AccessRow {
  const ssh = target.tool === 'ssh-axi', { status, sudo } = ssh ? sshLevel(usable) : { status: describe('level', usable.level), sudo: null }
  return {
    toolId: target.tool, tool: toolProducts[target.tool].name, mark: toolProducts[target.tool].mark, target: target.targetName, ssh, level: status, sudo,
    rawApi: usable.rawApi === null ? null : rawWord[usable.level === 'none' ? 'none' : usable.rawApi],
    why: [why, usable.openWritesOnly ? openWritesWords : '', usable.noSudoAccount ? noSudoWords : ''].filter(Boolean).join(' '), limited: limited || usable.openWritesOnly || usable.noSudoAccount, roleGives,
    cli: ssh ? `artium-axi ssh-axi exec ${target.targetName}${usable.sudoOnly ? ' --sudo' : usable.sudo ? ' [--sudo]' : ''} --command <text> --confirm` : `artium-axi --instance ${target.targetName} ${target.tool}`,
  }
}

/** Whether the old model enforces less than the role gives: a lower level, or at the same level fewer Raw API calls or no sudo where the role gives sudo. */
function enforcesLess(enforced: UsableAccess, role: UsableAccess): boolean {
  if (enforced.level !== role.level) return rank[enforced.level] < rank[role.level]
  return enforced.level !== 'none' && (rank[enforced.rawApi ?? 'none'] < rank[role.rawApi ?? 'none'] || (!!role.sudo && !enforced.sudo))
}
const givesWords = (u: UsableAccess, ssh: boolean): string => [levelWord[u.level],
  ...u.level === 'none' ? [] : ssh ? u.sudo ? ['with sudo'] : [] : u.rawApi && u.rawApi !== 'none' ? [`Raw API ${rawWord[u.rawApi].toLowerCase()}`] : []].join(', ')

const rawOnlyOf = (db: Database.Database) => { const seen = new Map<ToolName, string | null>(); return (tool: ToolName) => { if (!seen.has(tool)) seen.set(tool, toolRawChangesOnly(db, tool)); return seen.get(tool)! } }

export interface PersonAccess { model: AccessModel; role: { id: string; name: string; roleRuleId: string | null } | null; rows: AccessRow[] }

/**
 * The person page table. In trial and final it is effectiveAccess. In a paused trial each row is what the old model enforces, with what the role gives beside it.
 * In shadow it is effectiveAccess as a preview of the new model. `withDenied` adds every target the role gives nothing on.
 */
export async function personAccess(ctx: AccessCheckContext, userId: string, withDenied: boolean): Promise<PersonAccess> {
  const { db, environment } = ctx, access = readEffectiveAccess(db, userId, environment), roleName = access.role?.name ?? null
  const given = new Map(access.targets.map(t => [`${t.tool}\0${t.targetId}`, t]))
  const targets = withDenied ? allTargets(db) : access.targets, rawOnly = rawOnlyOf(db)
  const rows: AccessRow[] = []
  for (const target of targets) {
    const answer = given.get(`${target.tool}\0${target.targetId}`)?.answer ?? effectiveAccess(db, userId, target.tool, target.targetId, environment)
    if (!answer) continue
    const role = roleModelUsable(answer, target.tool), roleLevel = answer.roleLevel, ssh = target.tool === 'ssh-axi'
    if (access.accessModel !== 'trial-paused') { rows.push(row(target, role, decidedInWords(role, roleName, roleLevel, ssh, rawOnly(target.tool)), role.decidedBy !== 'role' && role.decidedBy !== 'no-role', null)); continue }
    const enforced = (await enforcedUsable(ctx, userId, target))?.usable ?? { ...role, level: 'none', decidedBy: 'trial-paused' }
    const less = enforcesLess(enforced, role), paused = less ? { ...enforced, decidedBy: 'trial-paused' as const } : enforced
    rows.push(row(target, paused, decidedInWords(paused, roleName, roleLevel, ssh, rawOnly(target.tool)), paused.decidedBy !== 'role' && paused.decidedBy !== 'no-role', less || paused.level !== role.level ? `Role gives ${givesWords(role, ssh)}` : null))
  }
  return { model: access.accessModel, role: access.role, rows }
}

/**
 * The Account page table: every target the person can use now, from the model that enforces. A target with no access is left out and never named.
 * In a paused trial a row also says what the role gives when that is more.
 */
export async function accountAccess(ctx: AccessCheckContext, userId: string): Promise<AccessRow[]> {
  const { db, environment } = ctx, access = readEffectiveAccess(db, userId, environment), rawOnly = rawOnlyOf(db)
  if (access.accessModel === 'trial' || access.accessModel === 'final') return access.targets.flatMap(target => {
    const usable = roleModelUsable(target.answer, target.tool)
    return usable.level === 'none' ? [] : [row(target, usable, limitInWords(usable, target.tool === 'ssh-axi', rawOnly(target.tool)), usable.decidedBy !== 'role', null)]
  })
  const given = new Map(access.targets.map(t => [`${t.tool}\0${t.targetId}`, roleModelUsable(t.answer, t.tool)]))
  const rows: AccessRow[] = []
  for (const target of allTargets(db)) {
    const enforced = (await enforcedUsable(ctx, userId, target))?.usable; if (!enforced || enforced.level === 'none') continue
    const role = access.accessModel === 'trial-paused' ? given.get(`${target.tool}\0${target.targetId}`) : undefined, less = !!role && enforcesLess(enforced, role)
    const usable = less ? { ...enforced, decidedBy: 'trial-paused' as const } : enforced
    rows.push(row(target, usable, limitInWords(usable, target.tool === 'ssh-axi', rawOnly(target.tool)), usable.decidedBy !== 'role' && usable.decidedBy !== null, less ? `Your role gives ${givesWords(role, target.tool === 'ssh-axi')}` : null))
  }
  return rows
}
