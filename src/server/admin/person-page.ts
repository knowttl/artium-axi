import type Database from 'better-sqlite3'
import type { FastifyReply } from 'fastify'
import type { z } from 'zod'
import { accessCheckKinds, adminAccessCheckRoute, adminRoleAccessRoutes, sshAccessCheckKinds, type accessCheckAnswerSchema } from '../../shared/api.js'
import { ArtiumError, errors } from '../../shared/errors.js'
import type { AccessDecider } from '../policy/policy.js'
import type { ToolName } from '../store/credential-store.js'
import { readRoleAccess, type AccessModel } from '../store/role-access.js'
import type { AccessTableProps, ChangeRoleProps, CheckAnswerProps, CheckCallProps, PersonAccessProps } from '../../views/access.js'
import { previewAccessChange, type TargetAnswer, type TargetEffect } from './access-changes.js'
import { checkAccess, type AccessCheckContext } from './access-check.js'
import { toolProducts } from './design/status.js'
import { stmt } from './forms.js'
import { personAccess, roleModelUsable } from './person-access.js'
import { personRoleReach, writePersonRole } from './role-access-routes.js'

// The access parts of the person page (proposal section 2.2): the Role card and its change sheet, the effective access table and Check a call.

type Answer = z.infer<typeof accessCheckAnswerSchema>
/** `check` preselects a `tool:target` in Check a call, as the tool's Access tab links to it. */
export interface PersonAccessQuery { sheet?: string; role?: string; stale?: string; denied?: string; check?: string }
export interface CheckValues { target: string; call: string; command: string; method: string; path: string }

const levelWord = { none: 'No access', read: 'Read only', write: 'Read/write' } as const
const kindLabels: Record<string, string> = {
  read: 'A read', change: 'A change', 'raw-read': 'A raw API read', 'raw-change': 'A raw API change',
  list: 'Listing the host', connect: 'Opening a connection', command: 'A command', 'sudo-command': 'A command with sudo',
}
const deciderWords: Record<AccessDecider, string> = {
  role: 'The role', 'instance-lock': 'The instance lock, which applies to everyone', 'tool-limit': "The tool's Safety limits, which apply to everyone", 'instance-off': 'The instance is turned off',
  'tool-off': 'The tool is turned off', 'no-role': 'The person has no role', 'person-disabled': 'The person is disabled', 'no-sudo-account': 'The host has no sudo account',
  'no-ordinary-account': 'The host has no ordinary account', 'trial-paused': 'The paused trial: the old access model decides now and gives less than the role',
}
// Gates that report no decider still say what refused the call.
const deniedCodeWords: Partial<Record<string, string>> = { TOOL_NOT_GRANTED: 'The role gives no access here', INSTANCE_NOT_FOUND: 'The role gives no access here', NOT_FOUND: 'The role gives no access here', RAW_API_DENIED: "The Raw API setting on the role or the tool's Safety limits" }
const answeredBy: Record<AccessModel, string> = {
  shadow: 'Answered by the current access model, which decides until the trial starts.', trial: 'Answered by the role model, which decides.', final: 'Answered by the role model, which decides.',
  'trial-paused': 'Answered by the old access model, which decides while the trial is paused, with what the role gives beside it.',
}

const limitWords: Partial<Record<AccessDecider, string>> = { 'instance-lock': 'locked read only', 'tool-limit': 'limited by Safety limits', 'tool-off': 'tool turned off', 'instance-off': 'instance turned off', 'person-disabled': 'person disabled' }
const rawWords = { none: 'No', read: 'Reads only', write: 'Reads and listed writes' } as const
function answerWords(answer: TargetAnswer | null, tool: ToolName): { level: string; raw: string | null } {
  if (!answer) return { level: 'No access', raw: null }
  const usable = roleModelUsable(answer, tool)
  if ('ordinary' in answer) return { level: usable.level === 'none' ? 'No access' : usable.decidedBy !== 'role' ? 'Commands blocked' : usable.sudo ? 'Read/write with sudo' : 'Read/write without sudo', raw: null }
  const limit = usable.decidedBy && usable.decidedBy !== 'role' && usable.decidedBy !== 'no-role' ? limitWords[usable.decidedBy] : undefined
  return { level: `${levelWord[usable.level]}${limit ? ` (${limit})` : ''}`, raw: usable.rawApi === null ? null : rawWords[usable.level === 'none' ? 'none' : usable.rawApi] }
}
/** One line of the change-role preview. Raw API is named only where it changes. */
function effectLine(t: TargetEffect): string {
  const before = answerWords(t.before, t.tool), after = answerWords(t.after, t.tool), raw = (before.raw ?? 'No') !== (after.raw ?? 'No')
  return `${toolProducts[t.tool].name} ${t.targetName}: ${before.level} → ${after.level}${raw ? `. Raw API: ${before.raw ?? 'No'} → ${after.raw ?? 'No'}` : ''}`
}

function roleSummary(db: Database.Database, roleId: string): string {
  const access = readRoleAccess(db, roleId)
  const parts = Object.entries(access.tools).flatMap(([tool, t]) => {
    const levels = Object.values(t.instances), write = levels.filter(l => l === 'write').length, read = levels.length - write
    return levels.length ? [`${toolProducts[tool as ToolName].name}: ${[write ? `Read/write on ${write}` : '', read ? `Read only on ${read}` : ''].filter(Boolean).join(', ')}`] : []
  })
  const hosts = Object.keys(access.sshHosts).length
  return [...parts, ...hosts ? [`SSH: ${hosts} ${hosts === 1 ? 'host' : 'hosts'}`] : []].join('. ') || 'No tool access yet'
}

function changeRoleProps(db: Database.Database, ctx: AccessCheckContext, user: { id: string; displayName: string; revision: number }, page: string, csrf: string, actor: string, query: PersonAccessQuery, current: string | null): ChangeRoleProps {
  const roles = stmt(db, 'SELECT id, name, description FROM roles ORDER BY name, id').all() as { id: string; name: string; description: string }[]
  const chosen = query.role === undefined ? null : query.role === 'none' ? null : query.role, picked = query.role !== undefined
  const props: ChangeRoleProps = {
    open: query.sheet === 'change-role', closeHref: page, pageHref: page, personName: user.displayName, current,
    roles: roles.map(r => ({ id: r.id, name: r.name, detail: r.description ? `${r.description} ${roleSummary(db, r.id)}.` : `${roleSummary(db, r.id)}.`, current: r.id === current })),
    chosen: picked ? query.role! : current ?? 'none', preview: null, stale: query.stale === '1', error: null,
    save: { action: adminRoleAccessRoutes.personRole.path.replace(':id', encodeURIComponent(user.id)), csrf, revision: user.revision }, ready: null,
  }
  if (!props.open || !picked || chosen === current) return props
  try {
    const effect = previewAccessChange(db, { kind: 'person-role', ...personRoleReach(user.id) }, ctx.environment, () => writePersonRole(db, user.id, { roleId: chosen, expectedRevision: user.revision }, [], actor, Date.now()))
    const lines = effect.groups.flatMap(g => g.targets.map(effectLine))
    const name = (id: string | null) => id === null ? 'no role' : roles.find(r => r.id === id)?.name ?? id
    props.preview = { lines, peopleAffected: effect.peopleAffected }
    props.ready = {
      roleId: chosen, roleName: chosen === null ? 'No role' : name(chosen), fingerprint: effect.fingerprint, title: `Change ${user.displayName}'s role?`,
      consequence: `Change ${user.displayName}'s role from ${name(current)} to ${name(chosen)}? ${lines.length ? `${lines.length} access ${lines.length === 1 ? 'change applies' : 'changes apply'}` : 'What they can use stays the same, and it applies'} on their next call.`,
    }
  } catch (e) { if (!(e instanceof ArtiumError)) throw e; props.error = `${e.message} ${e.next}` }
  return props
}

function checkTargets(db: Database.Database): CheckCallProps['targets'] {
  const instances = stmt(db, 'SELECT tool, id, name FROM credentials ORDER BY tool, name').all() as { tool: ToolName; id: string; name: string }[]
  const hosts = stmt(db, 'SELECT id FROM ssh_hosts ORDER BY id').all() as { id: string }[]
  const byTool = new Map<ToolName, { value: string; label: string }[]>()
  for (const i of instances) { const list = byTool.get(i.tool) ?? []; list.push({ value: `${i.tool}:${i.id}`, label: `${toolProducts[i.tool].name}: ${i.name}` }); byTool.set(i.tool, list) }
  if (hosts.length) byTool.set('ssh-axi', hosts.map(h => ({ value: `ssh-axi:${h.id}`, label: `SSH: ${h.id}` })))
  return [...byTool.entries()].sort(([a], [b]) => toolProducts[a].name.localeCompare(toolProducts[b].name)).map(([tool, options]) => ({ label: toolProducts[tool].name, options }))
}
const checkKinds = (ssh: boolean): CheckCallProps['kinds'] => [
  { label: 'Kind of call', options: accessCheckKinds.map(k => ({ value: k, label: kindLabels[k]! })) },
  ...ssh ? [{ label: 'SSH host', options: sshAccessCheckKinds.map(k => ({ value: k, label: kindLabels[k]! })) }] : [],
  { label: 'Exact request', options: [{ value: 'exact-command', label: 'The exact command below' }, { value: 'raw-request', label: 'The raw request below' }] },
]

/** Splits an exact command into arguments, keeping single and double quoted words whole. */
export function commandArgs(command: string): string[] {
  return [...command.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map(m => m[1] ?? m[2] ?? m[3]!)
}

export interface CheckOutcome { values: CheckValues; answer: CheckAnswerProps | null; error: string | null }
/** Runs Check a call for a form post. The sentence it gives names the call but never its arguments, input or path. */
export async function checkFromForm(ctx: AccessCheckContext, user: { id: string; displayName: string }, body: Record<string, unknown>): Promise<CheckOutcome> {
  const text = (k: string) => typeof body[k] === 'string' ? body[k] as string : ''
  const values: CheckValues = { target: text('target'), call: text('call'), command: text('command'), method: text('method') || 'GET', path: text('path') }
  const split = values.target.indexOf(':'), tool = values.target.slice(0, split), target = values.target.slice(split + 1)
  const call = values.call === 'exact-command' ? { args: commandArgs(values.command) } : values.call === 'raw-request' ? { method: values.method, path: values.path } : { kind: values.call }
  const input = adminAccessCheckRoute.input.safeParse({ userId: user.id, tool, target, call })
  if (split < 1 || !input.success) return { values, answer: null, error: values.call === 'exact-command' ? 'Enter the exact command to check.' : values.call === 'raw-request' ? 'Enter the raw method and path to check.' : 'Choose a tool, an instance or host, and a call.' }
  let response
  try { response = await checkAccess(ctx, input.data) } catch (e) { if (!(e instanceof ArtiumError)) throw e; return { values, answer: null, error: `${e.message} ${e.next}` } }
  const targetName = (tool === 'ssh-axi' ? target : (stmt(ctx.db, 'SELECT name FROM credentials WHERE id = ?').get(target) as { name: string }).name)
  const named = callNamed(ctx, tool, input.data.call, values.call)
  return { values, error: null, answer: answerProps(response.result, response.roleGives, `${user.displayName}, ${toolProducts[tool as ToolName].name} ${targetName}`, named) }
}

/** How the answer names the call, and the caller's own words it must never repeat: the arguments past the classified command name, and a raw path. */
interface CallNamed { kind: 'command' | 'raw' | 'kind'; name: string; method: string; withheld: string[] }
function callNamed(ctx: AccessCheckContext, tool: string, call: z.infer<typeof adminAccessCheckRoute.input>['call'], kind: string): CallNamed {
  if ('args' in call) {
    let name = ''
    try { const c = ctx.adapters.find(a => a.name === tool)?.classify(call.args).command; if (c && c !== 'unknown') name = c } catch {}
    const words = new Set(name.split(' '))
    return { kind: 'command', name, method: '', withheld: call.args.filter(a => !words.has(a)).flatMap(a => [a, ...a.includes('=') ? a.split('=').filter(w => w.length > 1) : []]) }
  }
  if ('method' in call) return { kind: 'raw', name: '', method: call.method, withheld: [call.path, ...call.path.split(/[/?&=#]/)].filter(w => w.length > 1) }
  return { kind: 'kind', name: kindLabels[kind]!.toLowerCase(), method: '', withheld: [] }
}

function answerProps(result: Answer, roleGives: Answer | undefined, subject: string, call: CallNamed): CheckAnswerProps {
  const base = { routes: [] as string[], safetyLimits: null as string | null, next: null as string | null, decided: null as string | null }
  const route = result.answer === 'allowed' && call.kind === 'raw' && result.route ? ` on the listed route ${result.route}` : ''
  const callWords = call.kind === 'command' ? (call.name ? `the command ${call.name}` : 'the command') : call.kind === 'raw' ? `a raw ${call.method} request${route}` : call.name
  const echoes = (text: string) => call.withheld.some(w => text.includes(w))
  const reason = result.answer === 'denied' ? (echoes(result.reason.message) || echoes(result.reason.next) ? { message: errors[result.reason.code].message, next: errors[result.reason.code].next } : result.reason) : null
  const allowedWhat = call.kind === 'raw' ? `This raw ${call.method} request${route}` : result.answer === 'allowed' && result.note ? (call.name ? `The request ${call.name}` : 'This request')
    : call.kind === 'command' && result.answer === 'allowed' ? `${result.effect === 'write' ? 'The change' : 'The read'}${call.name ? ` ${call.name}` : ''}` : 'This call'
  const props: CheckAnswerProps = result.answer === 'denied' ? { ...base, title: 'Denied', tone: 'error', detail: reason!.message, next: reason!.next, decided: result.decidedBy ? deciderWords[result.decidedBy] : deniedCodeWords[result.reason.code] ?? null, sentence: '', roleGives: null }
    : result.answer === 'allowed' ? { ...base, title: 'Allowed', tone: 'success', decided: deciderWords.role, sentence: '', roleGives: null,
      detail: `${allowedWhat} would be authorized now, without running it. ${result.note ?? 'This does not promise that the remote system accepts it.'}` }
    : result.answer === 'allowed-for-listed-actions' ? { ...base, title: result.title, tone: 'info', decided: deciderWords['tool-limit'], safetyLimits: result.safetyLimits, sentence: '', roleGives: null,
      detail: "Read/write here. Which changes are allowed is set by the tool's Safety limits list. Give the exact command for a yes or no." }
    : result.answer === 'allowed-for-listed-routes' ? { ...base, title: result.title, tone: 'info', decided: deciderWords['tool-limit'], safetyLimits: result.safetyLimits, routes: result.routes, sentence: '', roleGives: null,
      detail: "Raw calls are allowed only on the routes the tool's Safety limits list. Give the method and path for a yes or no." }
    : { ...base, title: result.title, tone: 'warning', detail: `It depends on: ${result.dependsOn}`, sentence: '', roleGives: null }
  if (roleGives && roleGives.answer !== result.answer) props.roleGives = `The role alone would give: ${roleGives.title}.`
  props.sentence = `${subject}, ${callWords}: ${props.title}. ${props.detail}${props.next ? ` ${props.next}` : ''}`
  return props
}

/** Everything the person page needs about access, for an active person. */
export async function personAccessProps(ctx: AccessCheckContext, user: { id: string; displayName: string; revision: number; archived: boolean }, reply: FastifyReply, actor: string, query: PersonAccessQuery, check: CheckOutcome | null): Promise<PersonAccessProps> {
  const { db } = ctx, page = '/admin/users/' + encodeURIComponent(user.id), csrf = reply.generateCsrf(), withDenied = query.denied === '1'
  const access = await personAccess(ctx, user.id, withDenied), { model, role } = access, first = user.displayName.split(' ')[0]
  const description = role ? (stmt(db, 'SELECT description FROM roles WHERE id = ?').get(role.id) as { description: string }).description : ''
  const unavailable = role?.roleRuleId ? 'An SSO rule sets this role at each sign-in. Change it through the rule in Sign-in & SSO.' : user.archived ? 'Archived people cannot gain a role.' : null
  const targets = checkTargets(db), ssh = targets.some(g => g.options.some(o => o.value.startsWith('ssh-axi:')))
  const chosen = targets.some(g => g.options.some(o => o.value === query.check)) ? query.check! : targets[0]?.options[0]?.value ?? ''
  const deniedHref = `${page}${withDenied ? '' : '?denied=1'}`
  const table: AccessTableProps = model === 'shadow'
    ? { title: 'After the move: what they will use, and why', description: 'A preview of the new access model. The current access model still decides, so nothing here is enforced yet.', rows: access.rows, withDenied, deniedHref, emptyText: role ? 'Their role in the new model gives no access yet.' : 'In the new model they would have no role.', note: null }
    : { title: 'What they can use, and why', description: `This is the same answer the server gives when ${first} runs a tool.`, rows: access.rows, withDenied, deniedHref, emptyText: role ? 'This role gives no access yet.' : 'Assign a role to give access.',
      note: model === 'trial-paused' ? 'The trial is paused. Each row shows what the old access model enforces now, with what the role gives beside it.' : null }
  return {
    model, table,
    roleCard: model === 'shadow' ? null : { role: role ? { name: role.name, description, href: '/admin/roles/' + encodeURIComponent(role.id) } : null, ssoRule: role?.roleRuleId ?? null, unavailable,
      change: unavailable ? null : { href: `${page}?sheet=change-role`, label: role ? 'Change role' : 'Assign a role' } },
    changeRole: model === 'shadow' || unavailable ? null : changeRoleProps(db, ctx, user, page, csrf, actor, query, role?.id ?? null),
    check: { action: `${page}/check`, csrf, answeredBy: answeredBy[model], targets, kinds: checkKinds(ssh), answer: check?.answer ?? null, error: check?.error ?? null,
      values: check?.values ?? { target: chosen, call: chosen.startsWith('ssh-axi:') ? 'command' : 'change', command: '', method: 'GET', path: '' } },
  }
}
