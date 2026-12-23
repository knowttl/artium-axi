import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { z } from 'zod'
import { accessCheckKinds, adminAccessCheckRoute, sshAccessCheckKinds, type accessCheckAnswerSchema } from '../../shared/api.js'
import { ArtiumError, type ErrorCode } from '../../shared/errors.js'
import { isRestAdapter } from '../adapters/rest.js'
import type { Adapter } from '../adapters/types.js'
import type { IdentityResolver } from '../policy/identity-resolver.js'
import { accessRefusal, answeringFrom, changesAllowed, effectiveAccess, checkInstanceChange, checkRawApiCall, checkToolPolicy, decideSshCommand, instanceLockedError, namedWritesAllowed, openWriteCommands, rawApiCapabilities, rawApiRouteList, roleWriteGranted, toolLimitError, type AccessDecider, type AnsweringModel } from '../policy/policy.js'
import { rawApiTargetCall } from '../policy/raw-api.js'
import { prepareLimitRefusal, toolLimitRefusal, toolLimits, toolLimitsDecidedLive } from '../policy/tool-limits.js'
import { authorizeRun, requestsWrite, roleWriteRefusal, runAuthorization } from '../runner/run.js'
import type { BrowserShell } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import { accessModel, type InstanceTool } from '../store/role-access.js'
import type { SshHosts } from '../store/ssh-hosts.js'
import { parseBody, stmt } from './forms.js'

// "Check a call" (proposal sections 2.2, 6.3 and 7.3). It runs the side-effect-free steps a real call takes and nothing else: no tool, no process, no audit record, no mismatch record.

type Answer = z.infer<typeof accessCheckAnswerSchema>
type Input = z.infer<typeof adminAccessCheckRoute.input>
type Call = Input['call']
export interface AccessCheckContext { db: Database.Database; adapters: readonly Adapter<unknown>[]; resolver: IdentityResolver; sshHosts?: SshHosts; environment: NodeJS.ProcessEnv }

/** Gates the runner reaches only while the call is prepared, beyond the Safety limits the tool-limit wrapper reports as decided live. */
const decidedWhenPrepared: Partial<Record<ToolName, string>> = {
  'gh-axi': 'A change runs only with the confirmation value its preview returns, which is checked when the call is prepared.',
  'vectra-axi': "Only allow-list entries for the instance's own kind, qux or rux, count. The kind is in the instance's credential, which is read when the call is prepared.",
}
// The role would allow what the old model refuses, so the pause is what decides.
const pausedDenial = (denial: Extract<Answer, { answer: 'denied' }>): Answer => ({ ...denial, decidedBy: 'trial-paused', reason: { ...denial.reason,
  message: `The trial of the role model is paused, so today's access decides, and it refuses this call. ${denial.reason.message}`, next: "Resume the trial to let the person's role decide, or grant this through today's access." } })
const previewNote = 'This request previews the change and makes none. Check the request with its confirmation to see whether the change is allowed.'
const readDepends = 'The exact command. This level allows read commands, and the check validates and classifies a command only when it is given.'
const routesDepend = "The exact raw request. The tool's Safety limits list no routes for this kind of raw call, so give the method and path."
const deciders: Partial<Record<ErrorCode, AccessDecider>> = { READ_ONLY_ACCESS: 'role', USER_DISABLED: 'person-disabled', TOOL_DISABLED: 'tool-off', INSTANCE_DISABLED: 'instance-off' }

function denied(error: unknown): Answer {
  if (!(error instanceof ArtiumError)) throw error
  const decidedBy = deciders[error.code] ?? (error.code !== 'FLAG_BLOCKED' ? undefined : error.message === toolLimitError().message ? 'tool-limit'
    : error.message === instanceLockedError().message || error.message === instanceLockedError('host').message ? 'instance-lock' : undefined)
  return { answer: 'denied', title: 'Denied', ...(decidedBy ? { decidedBy } : {}), reason: { code: error.code, message: error.message, next: error.next } }
}
const depends = (dependsOn: string): Answer => ({ answer: 'depends-on-the-request', title: 'Depends on the request', dependsOn })
const allowed = (fields: { command?: string; effect?: 'read' | 'write'; route?: string | null; note?: string } = {}): Answer => ({ answer: 'allowed', title: 'Allowed', decidedBy: 'role', ...fields })
const toolSettings = (db: Database.Database, tool: ToolName): Record<string, unknown> => JSON.parse((stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings)
const rawEffect = (kind: string): 'read' | 'write' => kind === 'raw-change' ? 'write' : 'read'

// The exact command with its input: the runner's own authorization steps, then the steps it reaches only while preparing are reported as what the answer depends on.
async function commandAnswer({ db, resolver }: AccessCheckContext, adapter: Adapter<unknown>, userId: string, instance: string, call: Extract<Call, { args: string[] }>): Promise<Answer> {
  const request = { ...call, instance }, step = await authorizeRun(db, adapter, resolver, '', request, runAuthorization(adapter, request), () => userId)
  if ('discovery' in step) throw new ArtiumError('INTERNAL_ERROR')
  const { run } = step
  if (run.resolutionFailure) throw run.resolutionFailure.error
  if (isRestAdapter(adapter) || adapter.prepareForCaller) return depends(toolLimitsDecidedLive[adapter.name] ?? 'The call is prepared for the person when it runs.')
  const prepared = prepareLimitRefusal(adapter, run.args, run.input, toolSettings(db, adapter.name)); if (prepared !== undefined) throw toolLimitRefusal(db, prepared)
  if (run.continuation && !run.continuation.help) return depends(toolLimitsDecidedLive[adapter.name] ?? 'The request recorded when it was prepared.')
  const change = requestsWrite(adapter, run.args, run.input), command = adapter.classify(run.args, run.input).command
  // The runner gates a change only when the request executes it. Without its confirmation the request previews the change and makes none.
  if (change && !run.executing && !run.apiCall) { const live = toolLimitsDecidedLive[adapter.name]; return live ? depends(live) : allowed({ command, effect: 'read', route: run.apiRoute, note: previewNote }) }
  if (change) {
    const limits = toolLimits(adapter, run.args, run.input, toolSettings(db, adapter.name))
    // The runner leaves the write switch of an adapter with no authorize step to the adapter's prepare step, which the wrapper answers.
    if (!adapter.authorizeOperation && limits.refusal !== undefined) throw toolLimitRefusal(db, limits.refusal)
    const live = limits.dependsOn ?? decidedWhenPrepared[adapter.name]; if (live) return depends(live)
  }
  return allowed({ command, effect: change ? 'write' : 'read', route: run.apiRoute })
}

// A raw method and path: the runner's Raw API steps for one classified call, in the order a raw command takes them.
async function rawAnswer({ db, resolver }: AccessCheckContext, adapter: Adapter<unknown>, userId: string, instance: string, call: Extract<Call, { method: string }>): Promise<Answer> {
  checkToolPolicy(db, userId, adapter.name)
  if (!adapter.rawApi) throw new ArtiumError('RAW_API_DENIED')
  const effect = call.method === 'GET' || call.method === 'HEAD' ? 'read' : 'write', open = !!rawApiCapabilities[adapter.name as InstanceTool]?.openWrites, request = rawApiTargetCall(call.method, call.path, '')
  checkRawApiCall(db, userId, adapter, effect, open, undefined, request)
  const { reference, readOnly } = await resolver.resolveForRun(userId, adapter.name, instance)
  const { route } = checkRawApiCall(db, userId, adapter, effect, open, reference.id, request)
  checkInstanceChange(db, userId, adapter.name, reference.id, readOnly, () => effect === 'write')
  return allowed({ command: `${call.method} ${call.path}`, effect, route })
}

// A kind of call: the same gates without a request. Which change or route is allowed is then the tool's Safety limits list.
async function kindAnswer({ db, resolver }: AccessCheckContext, adapter: Adapter<unknown>, userId: string, instance: string, kind: typeof accessCheckKinds[number]): Promise<Answer> {
  const tool = adapter.name, raw = kind === 'raw-read' || kind === 'raw-change', effect = rawEffect(kind), open = !!rawApiCapabilities[tool as InstanceTool]?.openWrites
  checkToolPolicy(db, userId, tool)
  if (raw) { if (!adapter.rawApi) throw new ArtiumError('RAW_API_DENIED'); checkRawApiCall(db, userId, adapter, effect, open, undefined, 'defer-route') }
  const { reference, readOnly } = await resolver.resolveForRun(userId, tool, instance)
  if (kind === 'read') return depends(readDepends)
  if (raw) {
    checkRawApiCall(db, userId, adapter, effect, open, reference.id, 'defer-route')
    if (effect === 'write') checkInstanceChange(db, userId, tool, reference.id, readOnly, () => true)
    const routes = rawApiRouteList((stmt(db, 'SELECT raw_api_routes FROM tools WHERE name = ?').get(tool) as { raw_api_routes: string | null }).raw_api_routes, effect)
    return routes.length ? { answer: 'allowed-for-listed-routes', title: 'Allowed for listed routes', decidedBy: 'tool-limit', safetyLimits: `/admin/tools/${tool}?tab=raw-api`, routes: [...routes] } : depends(routesDepend)
  }
  checkInstanceChange(db, userId, tool, reference.id, readOnly, () => true)
  if (adapter.requiresRoleWriteGrant && !roleWriteGranted(db, userId, tool, reference.id)) throw roleWriteRefusal()
  const settings = toolSettings(db, tool), openWrites = openWriteCommands[tool as InstanceTool]
  if (!changesAllowed(tool as InstanceTool, settings)) throw toolLimitRefusal(db, new ArtiumError('FLAG_BLOCKED'))
  const live = toolLimitsDecidedLive[tool]; if (live) return depends(live)
  if (openWrites && !namedWritesAllowed(tool as InstanceTool, settings)) return depends(`Only ${openWrites.join(' and ')} runs, because the tool's other changes are off in its Safety limits.`)
  return { answer: 'allowed-for-listed-actions', title: 'Allowed for listed actions', decidedBy: 'tool-limit', safetyLimits: `/admin/tools/${tool}?tab=writes` }
}

// SSH kinds are complete: a host command's access never depends on the command, only on the host, the account and the limits.
function sshAnswer({ db, sshHosts, environment }: AccessCheckContext, model: AnsweringModel, userId: string, hostId: string, kind: typeof sshAccessCheckKinds[number]): Answer {
  checkToolPolicy(db, userId, 'ssh-axi')
  if (!sshHosts) throw new ArtiumError('NOT_FOUND')
  if (kind === 'list' || kind === 'connect') { sshHosts.executionBinding(userId, hostId); return allowed() }
  const sudo = kind === 'sudo-command'
  // A real call in the old model refuses SSH_AXI_READ_ONLY before it looks up the person's account on the host. The check looks it up first, so a host the person cannot reach is not found whatever limit applies.
  try { sshHosts.executionBinding(userId, hostId, sudo); decideSshCommand(db, userId, hostId, sudo, environment, () => ({ selected: sshHosts.executionBinding(userId, hostId, sudo) })) }
  catch (error) { const refused = sudo && model === 'role-model' ? roleSudoDenial(db, userId, hostId, environment, error) : undefined; if (refused) return refused; throw error }
  return allowed()
}
// With no sudo binding the call is refused as not found, which hides the host from the person. The check keeps that code and says what the role model decided, in that decider's words.
function roleSudoDenial(db: Database.Database, userId: string, hostId: string, environment: NodeJS.ProcessEnv, error: unknown): Answer | undefined {
  const access = effectiveAccess(db, userId, 'ssh-axi', hostId, environment)
  if (!(error instanceof ArtiumError) || error.code !== 'NOT_FOUND' || access?.target !== 'ssh-host' || access.roleLevel === 'none' || access.sudo.command.allowed) return undefined
  const decidedBy = access.sudo.command.decidedBy, { message, next } = decidedBy === 'role'
    ? { message: 'Your role gives this host without sudo.', next: 'Ask an administrator for sudo on this host through your role.' } : accessRefusal(decidedBy, 'host')
  return { answer: 'denied', title: 'Denied', decidedBy, reason: { code: error.code, message, next } }
}

async function answerFrom(ctx: AccessCheckContext, model: AnsweringModel, adapter: Adapter<unknown> | undefined, input: Input, instance: string): Promise<Answer> {
  return answeringFrom(model, async () => {
    try {
      const { userId, target, call } = input
      if (!adapter) return sshAnswer(ctx, model, userId, target, (call as { kind: typeof sshAccessCheckKinds[number] }).kind)
      if ('kind' in call) return await kindAnswer(ctx, adapter, userId, instance, call.kind as typeof accessCheckKinds[number])
      if ('method' in call) return await rawAnswer(ctx, adapter, userId, instance, call)
      return await commandAnswer(ctx, adapter, userId, instance, call)
    } catch (error) { return denied(error) }
  })
}

/**
 * Answers who decides in each state (proposal section 7.3): the role model in `trial` and `final`, the old model in `shadow`,
 * and in `trial-paused` the old model, which enforces, with what the role gives beside it.
 */
export async function checkAccess(ctx: AccessCheckContext, input: Input): Promise<z.infer<typeof adminAccessCheckRoute.response>> {
  const { db } = ctx, { userId, tool, target, call } = input, ssh = tool === 'ssh-axi'
  if (!stmt(db, 'SELECT 1 FROM users WHERE id = ?').get(userId)) throw new ArtiumError('NOT_FOUND', 'No person has this id.')
  const kinds: readonly string[] = ssh ? sshAccessCheckKinds : accessCheckKinds
  if ('kind' in call ? !kinds.includes(call.kind) : ssh) throw new ArtiumError('INVALID_INPUT', 'This call does not apply to this tool.', ssh ? `Check an SSH host with one of: ${kinds.join(', ')}.` : `Give one of: ${kinds.join(', ')}, the exact command, or a raw method and path.`)
  const adapter = ssh ? undefined : ctx.adapters.find(a => a.name === tool)
  if (!ssh && !adapter) throw new ArtiumError('NOT_FOUND', 'This tool is not installed on the server.')
  const instance = ssh ? target : (stmt(db, 'SELECT name FROM credentials WHERE id = ? AND tool = ?').get(target, tool) as { name: string } | undefined)?.name
  if (instance === undefined || (ssh && !stmt(db, 'SELECT 1 FROM ssh_hosts WHERE id = ?').get(target))) throw new ArtiumError('NOT_FOUND', ssh ? 'No SSH host has this id.' : 'This tool has no instance with this id.')
  const model = accessModel(db)
  if (model === 'trial' || model === 'final') return { accessModel: model, answeredBy: 'role-model', result: await answerFrom(ctx, 'role-model', adapter, input, instance) }
  const result = await answerFrom(ctx, 'old-model', adapter, input, instance)
  if (model === 'shadow') return { accessModel: model, answeredBy: 'old-model', result }
  const roleGives = await answerFrom(ctx, 'role-model', adapter, input, instance)
  return { accessModel: model, answeredBy: 'old-model', result: result.answer === 'denied' && roleGives.answer !== 'denied' ? pausedDenial(result) : result, roleGives }
}

export function registerAccessCheck(shell: BrowserShell, authorize: (request: FastifyRequest) => string, ctx: AccessCheckContext): void {
  shell.app.route({ method: adminAccessCheckRoute.method, url: adminAccessCheckRoute.path, handler: async (req, reply) => {
    authorize(req); const input = parseBody(adminAccessCheckRoute.input, req.body); reply.header('Cache-Control', 'no-store')
    return adminAccessCheckRoute.response.parse(await checkAccess(ctx, input))
  } })
}
