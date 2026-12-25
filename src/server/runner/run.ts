import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import { decode, encode } from '@toon-format/toon'
import { parseRunRequest, runInputSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { validateFileInput } from '../../shared/file-input.js'
import { haHostedHelp } from '../adapters/ha.js'
import { hostedStatus } from '../adapters/hosted-status.js'
import { isRestAdapter } from '../adapters/rest.js'
import { prepareRunJournal } from '../adapters/run-journal.js'
import type { Adapter, PreparedCall } from '../adapters/types.js'
import type { RunnerInput } from './input.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import { authorizeDelegatedCall, authorizeDelegatedOperation, credentialIssuingCommand, delegatedDiscovery, delegatedDiscoveryRequest, delegatedInstanceIds, delegationIncludesTool, exactPick, passthroughReadOnly } from '../auth/delegations.js'
import { verifyAccessFamily, verifyAccessToken, verifyPrincipal } from '../auth/tokens.js'
import { toolFailure, toolFailureCode } from '../health/diagnostic.js'
import type { IdentityResolver } from '../policy/identity-resolver.js'
import { checkInstanceChange, checkRawApiPolicy, checkToolPolicy, rawApiCommand, rawApiGranted, roleWriteGranted } from '../policy/policy.js'
import { requestToolSettings, toolLimitRefusal, toolLimits } from '../policy/tool-limits.js'
import { haRawResult, readRawApiCall, upstreamStatus, type RawApiCall } from '../policy/raw-api.js'
import { checkShodanQueryCredits } from '../policy/shodan-stream.js'
import type { ProtectedResults } from '../protected-results.js'
import type { CredentialInstance, CredentialReference } from '../store/credential-store.js'
import { stmt } from '../store/db.js'
import { readCredentialTrust } from '../store/trusted-certificates.js'
import { proxmoxTrust, type ProxmoxAccess } from './proxmox.js'
import { RunnerError, kubernetesRequestCommand, logRun, type Runner, type RunnerLimits, type RunnerResult } from './runner.js'
import { hasDelegationToken } from './scan.js'
import { withRunSettings } from '../policy/call-settings.js'
import { withCallSettings } from '../policy/tool-settings.js'

const awxPreviews = new WeakMap<Database.Database, Set<string>>()
const passthroughUncertainty: Partial<Record<Adapter<unknown>['name'], readonly string[]>> = { 'ado-axi': ['NETWORK_ERROR'], 'az-axi': ['UNKNOWN_OUTCOME'], 'gitea-axi': ['WRITE_OUTCOME_UNKNOWN'], 'hybrid-axi': ['TIMEOUT', 'NETWORK_ERROR'] }
export interface RunContext { requestId: string; clientAddress: string | null; signal?: AbortSignal; protectedResults?: ProtectedResults; proxmox?: ProxmoxAccess }
const unknownWriteResult = (auditId: string, durationMs: number, outputBytes: RunnerResult['outputBytes']): RunnerResult => ({
  stdout: encode({ error: { code: 'OUTCOME_UNKNOWN', auditId, message: 'Write outcome is unknown; do not replay the request' }, help: ['Reconcile the durable intent and remote state before taking further action. The operation was not retried.'] }) + '\n',
  stderr: '', exitCode: 1, durationMs, outputBytes, timedOut: false, truncated: { stdout: false, stderr: false },
})

/** The old model's refusal of a change on a tool whose role needs the writes flag. */
export const roleWriteRefusal = () => new ArtiumError('FLAG_BLOCKED', 'This role does not grant write access to this tool instance.', 'Ask an administrator to grant write access for this role.')
type RunRequestInput = { stdin?: string; files?: { name: string; contentBase64: string }[] }
/** What the run's authorization steps reached. It is filled in as the steps go, so a refusal still names the person, the delegation and the instance. */
export interface RunAuthorization {
  userId: string | null; delegationId: string | null; reference?: CredentialReference; instance?: string; apiCall: RawApiCall | undefined; apiRoute: string | null
  readonly pathPrefix?: (reference: CredentialReference) => Promise<string>
}
export interface AuthorizedRun extends RunAuthorization {
  userId: string; delegation: ReturnType<typeof verifyPrincipal>['delegation']; familyId: string | undefined; readOnly: boolean; instanceReadOnly: boolean; readGrant: boolean; rawReadWrites: boolean
  credentialCommands: string[]; executing: boolean; resolutionFailure?: { error: unknown; credentialId?: string; instance?: string }
  continuation: ReturnType<NonNullable<Adapter<unknown>['kubernetesContinuation']>>; continuationCommand: string | undefined; args: string[]; input: RunRequestInput; decodedFiles: Map<string, Buffer> | undefined
}
export function runAuthorization(adapter: Adapter<unknown>, request: unknown): RunAuthorization {
  const apiArgs = request && typeof request === 'object' && 'args' in request && Array.isArray(request.args) && request.args.every((v: unknown) => typeof v === 'string') ? request.args as string[] : undefined
  const apiInput = runInputSchema.safeParse(request && typeof request === 'object' ? { stdin: 'stdin' in request ? request.stdin : undefined, files: 'files' in request ? request.files : undefined } : {})
  const apiCall = apiArgs && readRawApiCall(adapter, apiArgs, apiInput.success ? apiInput.data : {})
  const pathPrefix = apiCall && apiCall.method !== 'GET' && apiCall.path === null ? adapter.rawApi?.pathPrefix : undefined
  return { userId: null, delegationId: null, apiCall, apiRoute: null, ...(pathPrefix ? { pathPrefix } : {}) }
}
/** Whether the request is a change: its command, a nested operation or a Kubernetes continuation writes or issues a credential, or it is a raw API write. */
export function requestsWrite(adapter: Adapter<unknown>, args: readonly string[], input?: RunnerInput, continuationCommand?: string): boolean {
  const ops = [adapter.classify(args, input), ...(adapter.nestedOperations?.(args, input) ?? []), ...(continuationCommand ? [{ command: continuationCommand, effect: 'write' as const }] : [])]
  const raw = adapter.rawApi?.commands.some(c => ops[0].command === c || args.slice(0, c.split(' ').length).join(' ') === c)
  return ops.some(o => o.effect === 'write' || credentialIssuingCommand(adapter.name, o.command)) || (!!raw && adapter.rawApi?.effect?.(args, input) === 'write')
}

/**
 * The run's authorization steps, in the order a call takes them: the person and any delegation, request and argument validation, Raw API policy and routes,
 * instance resolution, the role and lock on a change, and the tool-limit wrapper. They run no tool, start no process and record nothing.
 * The steps decided while the call is prepared or runs come after this. "Check a call" runs these steps with `authenticate` naming the person.
 */
export async function authorizeRun(db: Database.Database, adapter: Adapter<unknown>, resolver: IdentityResolver, token: string, request: unknown, auth: RunAuthorization,
  authenticate: (db: Database.Database, token: string) => string = verifyAccessToken): Promise<{ discovery: RunnerResult & { instance?: string } } | { run: AuthorizedRun }> {
  const started = Date.now()
  let userId: string, delegation: ReturnType<typeof verifyPrincipal>['delegation'], familyId: string | undefined, readOnly = false
  let instanceReadOnly = false, executing = false, readGrant = false, rawReadWrites = false, credentialCommands: string[] = [], resolutionFailure: AuthorizedRun['resolutionFailure']
  let continuation: AuthorizedRun['continuation'], continuationCommand: string | undefined, decodedFiles: Map<string, Buffer> | undefined
  const resolveReference = async (uid: string, del: { scopeJson: string } | null | undefined, command?: string, eligible?: (c: CredentialInstance) => boolean) => {
    const sel = await resolver.resolveForRun(uid, adapter.name, auth.instance, del, command, eligible); instanceReadOnly = sel.readOnly
    auth.instance = (stmt(db, 'SELECT name FROM credentials WHERE id = ?').get(sel.reference.id) as { name: string } | undefined)?.name; return sel.reference
  }
  const principal = authenticate === verifyAccessToken ? verifyPrincipal(db, token) : null
  auth.userId = userId = principal?.userId ?? authenticate(db, token); delegation = principal?.delegation ?? null; auth.delegationId = delegation?.id ?? null; familyId = principal?.familyId; readOnly = delegation?.readOnly ?? false
  checkToolPolicy(db, userId, adapter.name)
  const parsed = parseRunRequest(request)
  if (parsed.instance !== undefined && adapter.prepareForCaller) throw new ArtiumError('INVALID_INPUT')
  auth.instance = parsed.instance; const args = parsed.args, input: RunRequestInput = { stdin: parsed.stdin, files: parsed.files }
  const writeRequested = () => requestsWrite(adapter, args, input, continuationCommand)
  if (/artd_[A-Za-z0-9_-]{43}/.test(JSON.stringify({ args, stdin: input.stdin, names: input.files?.map(f => f.name) }))) throw new ArtiumError('INVALID_INPUT')
  if (input.files?.length) { decodedFiles = new Map(); for (const f of input.files) { const b = Buffer.from(f.contentBase64, 'base64'); if (hasDelegationToken(b)) throw new ArtiumError('INVALID_INPUT'); decodedFiles.set(f.name, b) } }
  if (principal?.delegation && delegatedDiscoveryRequest(adapter, args, input)) {
    if (!delegationIncludesTool(principal.delegation.scopeJson, adapter.name)) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
    adapter.validateArgs(args.length ? args : ['--help'], input); validateFileInput(adapter.name, args, input)
    if (!adapter.prepareForCaller && (auth.instance !== undefined || resolver.hasInstances(adapter.name))) {
      const vis = auth.instance === undefined ? delegatedDiscovery(db, userId, principal.delegation, [adapter], resolver)[0]?.visibleInstances : undefined
      if (auth.instance === undefined && !vis?.size) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
      auth.reference = await resolveReference(userId, principal.delegation, undefined, vis && (c => vis.has(c.id)))
    }
    const disc = delegatedDiscovery(db, userId, principal.delegation, [adapter], resolver, auth.reference?.id)[0]
    if (!disc && (resolver.hasInstances(adapter.name) || delegatedInstanceIds(principal.delegation, adapter.name) !== undefined || !delegatedDiscovery(db, userId, principal.delegation, [adapter])[0])) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
    const json = args.includes('--json') || args.includes('--format=json') || args.some((a, i) => a === '--format' && args[i + 1] === 'json')
    const stdout = (json ? JSON.stringify : encode)({ tool: adapter.name, commands: disc?.commands ?? [] }) + '\n'
    return { discovery: { instance: auth.reference && auth.instance, stdout, stderr: '', exitCode: 0, durationMs: Date.now() - started, outputBytes: { stdout: Buffer.byteLength(stdout), stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } } }
  }
  adapter.validateArgs(args, input); validateFileInput(adapter.name, args, input)
  auth.apiRoute = checkRawApiPolicy(db, userId, adapter, args, input, undefined, auth.pathPrefix ? 'defer-route' : auth.apiCall).route
  continuation = adapter.kubernetesContinuation?.(args, input)
  let selectionCommand: string | undefined
  if (principal?.delegation) {
    if (continuation && !continuation.help) {
      if (readOnly || !delegationIncludesTool(principal.delegation.scopeJson, adapter.name)) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
      if (!continuation.root) throw new ArtiumError('TEMP_UNAVAILABLE')
      auth.reference = await resolveReference(userId, principal.delegation)
      continuationCommand = await kubernetesRequestCommand(continuation.root, createHash('sha256').update(JSON.stringify({ userId, family: familyId ?? verifyAccessFamily(db, token), reference: auth.reference })).digest('hex'), continuation.key)
      if (!continuationCommand) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
    }
    const ops = authorizeDelegatedCall(db, userId, principal.delegation, adapter, args, input, continuationCommand, undefined, resolver)
    selectionCommand = ops[0]?.command; credentialCommands = [...new Set(ops.filter(o => credentialIssuingCommand(adapter.name, o.command)).map(o => o.command))]
  }
  if (!adapter.prepareForCaller && !auth.reference) {
    const activeDel = delegation, cmd = selectionCommand, callerId = userId; let eligible: ((c: CredentialInstance) => boolean) | undefined
    if (auth.instance === undefined && activeDel && cmd && rawApiCommand(adapter, cmd)) {
      if (adapter.rawApi?.help(args, input)) { const vis = delegatedDiscovery(db, callerId, activeDel, [adapter], resolver)[0]?.apiInstances.get(cmd)?.visible; if (vis?.size) eligible = c => vis.has(c.id) }
      else eligible = c => rawApiGranted(db, callerId, adapter.name, c.id) && (!writeRequested() || (!c.readOnly && !passthroughReadOnly(activeDel.scopeJson, adapter, cmd, c.id)))
    }
    try { auth.reference = await resolveReference(callerId, activeDel, cmd, eligible) }
    catch (error) { const named = auth.instance === undefined ? undefined : stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? AND name = ?').get(adapter.name, auth.instance) as { id: string; name: string } | undefined; resolutionFailure = { error, credentialId: named?.id, instance: named?.name } }
  }
  const reference = auth.reference
  if (reference) {
    const { pathPrefix } = auth
    if (pathPrefix) { checkRawApiPolicy(db, userId, adapter, args, input, reference.id, 'defer-route'); auth.apiCall = readRawApiCall(adapter, args, input, await withCallSettings(adapter.name, requestToolSettings(db, adapter, args, input), () => pathPrefix(reference))) }
    const raw = checkRawApiPolicy(db, userId, adapter, args, input, reference.id, auth.apiCall); rawReadWrites = raw.readWrites; auth.apiRoute = raw.route
  }
  if (!resolutionFailure) {
    executing = writeRequested() && (adapter.executesWrite?.(args, input) ?? (!args.includes('--help') && !args.includes('--dry-run') && args.some(a => /^--(?:confirm|execute)(?:=|$)/.test(a))))
    const execWrite = (instanceReadOnly || adapter.authorizeOperation) && executing
    if (reference) checkInstanceChange(db, userId, adapter.name, reference.id, () => !!execWrite)
    if (execWrite && adapter.authorizeOperation) {
      const limits = toolLimits(adapter, args, input, requestToolSettings(db, adapter, args, input, delegation ? exactPick(delegation.scopeJson, adapter.name, reference?.id) : undefined).native)
      if (limits.command.effect === 'write' && !limits.command.open && adapter.requiresRoleWriteGrant && reference && !roleWriteGranted(db, userId, adapter.name, reference.id)) throw roleWriteRefusal()
      if (limits.refusal !== undefined) throw toolLimitRefusal(limits.refusal)
    }
  }
  if (principal?.delegation && reference) {
    const ops = authorizeDelegatedCall(db, userId, principal.delegation, adapter, args, input, continuationCommand, reference.id, resolver)
    readGrant = !!ops[0] && passthroughReadOnly(principal.delegation.scopeJson, adapter, ops[0].command, reference.id)
  }
  if (adapter.name === 'shodan-axi') checkShodanQueryCredits(db, args)
  return { run: { ...auth, userId, delegation, familyId, readOnly, instanceReadOnly, readGrant, rawReadWrites, credentialCommands, executing, ...(resolutionFailure ? { resolutionFailure } : {}), continuation, continuationCommand, args, input, decodedFiles } }
}

export async function runTool<Credential>(
  db: Database.Database, audit: Audit, runner: Runner, token: string, request: unknown, adapter: Adapter<Credential>,
  resolver: IdentityResolver, context: RunContext, authenticate: (db: Database.Database, token: string) => string = verifyAccessToken,
): Promise<RunnerResult & { instance?: string }> {
  return logRun({ requestId: context.requestId, tool: adapter.name }, async observe => {
    const auth = runAuthorization(adapter, request); let apiDecisionRecorded = false
    const recordApiDecision = (outcome: 'allowed' | 'refused') => {
      const apiCall = auth.apiCall; if (!apiCall || apiDecisionRecorded) return
      const apiAudit = /artd_[A-Za-z0-9_-]{43}/i.test(JSON.stringify(apiCall)) ? { ...apiCall, method: '', path: null, query: [] } : apiCall
      audit.record({ event: 'raw-api', userId: auth.userId, delegationId: auth.delegationId, tool: adapter.name, requestId: context.requestId, clientAddress: context.clientAddress, credentialId: auth.reference?.id, instance: auth.reference ? auth.instance : undefined, outcome, route: outcome === 'allowed' ? auth.apiRoute : null, ...apiAudit })
      apiDecisionRecorded = true
    }
    const started = Date.now(); let result: RunnerResult, authorized: AuthorizedRun
    try {
      const step = await authorizeRun(db, adapter as Adapter<unknown>, resolver, token, request, auth, authenticate)
      if ('discovery' in step) return step.discovery
      authorized = step.run
    } catch (error) {
      recordApiDecision('refused')
      const reqInst = request && typeof request === 'object' && 'instance' in request && typeof request.instance === 'string' ? request.instance : undefined
      const hasInst = !!request && typeof request === 'object' && 'instance' in request && request.instance !== undefined
      const cands = auth.userId ? (reqInst !== undefined ? stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? AND name = ?').all(adapter.name, reqInst) : hasInst || adapter.prepareForCaller ? [] : stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? AND enabled = 1 LIMIT 2').all(adapter.name)) as { id: string; name: string }[] : []
      const named = cands.length === 1 ? cands[0] : undefined
      audit.record({ event: 'denial', userId: auth.userId, delegationId: auth.delegationId, tool: adapter.name, requestId: context.requestId, clientAddress: context.clientAddress, credentialId: auth.reference?.id ?? named?.id, instance: auth.reference ? auth.instance : named?.name, outcome: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR' })
      throw error
    }
    const { userId, delegation, delegationId, familyId, readOnly, instanceReadOnly, readGrant, rawReadWrites, credentialCommands, reference, resolutionFailure, continuation, continuationCommand, args, instance, input, decodedFiles, apiCall } = authorized
    const picked = delegation ? exactPick(delegation.scopeJson, adapter.name, reference?.id) : undefined
    const writeRequested = () => requestsWrite(adapter, args, input, continuationCommand)
    const identity = { userId, delegationId, tool: adapter.name, requestId: context.requestId, clientAddress: context.clientAddress, credentialId: reference?.id ?? resolutionFailure?.credentialId, instance: reference ? instance : resolutionFailure?.instance }
    const family = () => familyId ?? verifyAccessFamily(db, token); let apiResultRecorded = false
    const recordApiResult = (done: RunnerResult | undefined) => { if (!apiCall || !done || apiResultRecorded) return; apiResultRecorded = true; audit.record({ ...identity, event: 'raw-api-result', outcome: done.exitCode === 0 ? 'success' : 'failure', upstreamStatus: upstreamStatus(done.stdout, adapter.name), exitCode: done.exitCode }) }
    for (const cmd of credentialCommands) audit.record({ ...identity, event: 'credential-issue', targetId: cmd, outcome: 'attempt' })
    for (const f of adapter.sensitiveInput?.(args, input) ? [] : input.files ?? []) { const b = decodedFiles!.get(f.name)!; audit.record({ ...identity, event: 'upload', outcome: 'success', args, sensitive: adapter.sensitiveArguments(args), file: { name: f.name, size: b.length, sha256: createHash('sha256').update(b).digest('hex') } }) }
    audit.record({ ...identity, event: 'run-start', outcome: 'started', args, sensitive: adapter.sensitiveArguments(args) })
    let write: PreparedCall['write'], passthroughWrite: string | undefined, journal: Awaited<ReturnType<typeof prepareRunJournal>> | undefined
    let reservation: ReturnType<ProtectedResults['reserve']> | undefined, failure: Extract<AuditEvent, { event: 'run-terminal' }>['failure'], privateBytes: Buffer | undefined, completed: RunnerResult | undefined, nativeErrorCode: string | undefined
    const recordTerminal = (ev: Extract<AuditEvent, { event: 'run-terminal' }> & { outputBytes: RunnerResult['outputBytes'] }, primary?: unknown) => {
      try { audit.record(ev) } catch (e) {
        reservation?.cancel(); if (primary instanceof Error) { Object.defineProperty(primary, 'auditFailure', { value: e }); return }
        const f = Object.assign(new RunnerError('AUDIT_UNAVAILABLE', undefined, ev.completedMutation ? `Native audit ID ${ev.completedMutation.receipt.auditId}; native status ${ev.completedMutation.receipt.status}. Keep the original input and confirmation. Inspect the native journal and trusted state; never replay.` : undefined),
          { recovery: ev.completedMutation, durationMs: ev.durationMs, outputBytes: ev.outputBytes, truncated: completed?.truncated ?? { stdout: false, stderr: false }, processStarted: !!completed || !!ev.completedMutation })
        Object.defineProperty(f, 'cause', { value: e }); throw f
      }
    }
    try {
      if (resolutionFailure) throw resolutionFailure.error
      // Every adapter step of this call, including the runner's callbacks, reads the call's settings. beforeSpawn reads them afresh, so a change since prepare is seen.
      const callSettings = requestToolSettings(db, adapter, args, input, picked)
      if (isRestAdapter(adapter)) {
        let restMeta: { instance?: string; credentialId?: string } = {}
        try {
          const ex = await observe(() => runner.runManaged(identity.userId, context.signal, async sig => { const out = await withCallSettings(adapter.name, callSettings, () => adapter.execute(args, userId, input, { requestId: context.requestId, clientAddress: context.clientAddress, delegationId, delegation: delegation ?? null, delegationReadOnly: readOnly, signal: sig, audit })); restMeta = { instance: out.instance, credentialId: out.credentialId }; return out }, !!delegationId))
          recordTerminal({ ...identity, credentialId: restMeta.credentialId ?? identity.credentialId, instance: restMeta.instance ?? identity.instance, event: 'run-terminal', action: 'unknown', outcome: 'completed', exitCode: ex.exitCode, errorCode: null, durationMs: ex.durationMs, outputBytes: ex.outputBytes })
          return { ...ex, instance: restMeta.instance }
        } catch (e) { if (e && typeof e === 'object') { if ('instance' in e && typeof e.instance === 'string') identity.instance = e.instance; if ('credentialId' in e && typeof e.credentialId === 'string') identity.credentialId = e.credentialId }; throw e }
      }
      const prepared = await withRunSettings(adapter.name, callSettings, () => adapter.prepareForCaller ? adapter.prepareForCaller(args, userId, input) : adapter.prepare(args, reference!, input, { rawReadWrites }))
      const awxReqPrev = adapter.name === 'awx-axi' && !prepared.invocation?.help && !adapter.openPassthroughs?.includes(prepared.invocation?.command ?? '') && (prepared.requiresPreview || /(?:^|[ -])delete$/.test(prepared.invocation?.command ?? ''))
      const awxKey = awxReqPrev && reference ? createHash('sha256').update(JSON.stringify({ userId, delegationId, family: family(), reference, args: args.filter(a => a !== '--dry-run' && a !== '--confirm'), input, settings: { ...stmt(db, 'SELECT revision FROM tools WHERE name = ?').get(adapter.name) as { revision: number }, native_settings: callSettings.nativeText } })).digest('hex') : undefined
      let previews = awxPreviews.get(db); if (!previews) awxPreviews.set(db, previews = new Set())
      if (awxKey && args.includes('--confirm') && !args.includes('--dry-run') && !previews.delete(awxKey)) throw new ArtiumError('FLAG_BLOCKED', 'A matching successful dry-run is required before deletion or security administration.', 'Repeat the same request with --dry-run, then --confirm.')
      const preview = prepared.preview || (prepared.effect === 'read' && !prepared.protectedResult)
      const writes = () => !prepared.invocation?.help && (prepared.effect === 'write' || !!prepared.write || (!preview && writeRequested()))
      if (reference) try { checkInstanceChange(db, userId, adapter.name, reference.id, writes) } catch (e) { audit.record({ ...identity, event: 'denial', outcome: e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR' }); throw e }
      if ((readOnly || instanceReadOnly || readGrant) && !(adapter.name === 'vectra-axi' && preview) && !(instanceReadOnly && !readOnly && prepared.nativeReadOnlyPreview))
        prepared.environment = { ...prepared.environment, [`${adapter.name.toUpperCase().replaceAll('-', '_')}_READ_ONLY`]: 'true' }
      const idScope = () => createHash('sha256').update(JSON.stringify({ userId, family: family(), reference })).digest('hex')
      const kubernetesRequests = prepared.kubernetesWorkflowRoot && reference ? { root: prepared.kubernetesWorkflowRoot, scope: idScope() } : undefined
      const nativeScope = (adapter.name === 'unifi-axi' || adapter.name === 'technitium-axi') && reference ? idScope() : undefined
      const credConfirm = prepared.invocation?.command === 'confirm' && !prepared.invocation.help && kubernetesRequests && continuation && !continuation.help && credentialIssuingCommand(adapter.name, continuationCommand ?? await kubernetesRequestCommand(kubernetesRequests.root, kubernetesRequests.scope, continuation.key) ?? '')
      const protectedResult = prepared.protectedResult?.source === 'pipe' && kubernetesRequests && !credConfirm ? undefined : prepared.protectedResult
      const recheck = (beforeSpawn = false) => {
        if (authenticate === verifyAccessToken) {
          const cur = verifyPrincipal(db, token)
          if (cur.delegation) {
            authorizeDelegatedCall(db, cur.userId, cur.delegation, adapter, args, input, continuationCommand, reference?.id, resolver)
            if (adapter.name === 'proxmox-axi' && protectedResult) authorizeDelegatedOperation(db, cur.userId, cur.delegation, adapter, { command: 'result take', effect: 'write' }, reference?.id)
          }
        } else authenticate(db, token)
        checkToolPolicy(db, userId, adapter.name, reference?.id)
        if (rawReadWrites && !checkRawApiPolicy(db, userId, adapter, args, input, reference?.id, apiCall).readWrites) throw new ArtiumError('RAW_API_DENIED')
        if (!reference) return undefined
        const cur = stmt(db, 'SELECT enabled, revision FROM credentials WHERE id = ? AND tool = ?').get(reference.id, adapter.name) as { enabled: number; revision: number } | undefined
        if (!cur || cur.enabled !== 1 || (beforeSpawn && cur.revision !== reference.revision)) throw new ArtiumError('CREDENTIAL_INVALID')
        checkInstanceChange(db, userId, adapter.name, reference.id, writes)
        if (adapter.requiresRoleWriteGrant && writes() && !adapter.openPassthroughs?.includes(prepared.invocation?.command ?? '')) {
          if (!roleWriteGranted(db, userId, adapter.name, reference.id)) throw roleWriteRefusal()
          if (adapter.authorizeOperation) { const { command } = toolLimits(adapter, args, input, requestToolSettings(db, adapter, args, input, picked).native); if (command.refusal !== undefined) throw toolLimitRefusal(command.refusal) }
        }
        return cur
      }
      if (prepared.preview || prepared.invocation?.help || (!protectedResult && prepared.effect === 'read')) for (const cmd of credentialCommands) audit.record({ ...identity, event: 'credential-issue', targetId: cmd, outcome: 'preview' })
      if (protectedResult) {
        if (adapter.name === 'proxmox-axi') recheck()
        if (!context.protectedResults || !reference) throw new ArtiumError('UNSUPPORTED_INPUT')
        reservation = context.protectedResults.reserve({ userId, credential: reference, operation: protectedResult.operation, delegated: !!delegationId, change: writes(), ...(delegationId || ['pipe', 'proxmox'].includes(protectedResult.source) ? { familyId: family() } : {}), ...(protectedResult.source === 'proxmox' ? { trustRevision: proxmoxTrust(db, reference) } : {}) })
      }
      write = prepared.write
      if (!prepared.invocation?.help && prepared.effect === 'write' && adapter.openPassthroughs?.includes(prepared.invocation?.command ?? '')) passthroughWrite = prepared.invocation!.command
      const preparedJournal = await prepareRunJournal(prepared.environment, adapter.name, prepared.effect, write, !!adapter.openPassthroughs?.includes(prepared.invocation?.command ?? ''))
      journal = preparedJournal; recordApiDecision('allowed')
      result = await observe(async () => {
        if (prepared.preview) {
          const stdout = encode({ preview: prepared.preview, help: ['No operation was sent. Review the exact request, then repeat it with --confirm <confirm> using the value above.', 'Confirmation applies only to this request, input, credential revision and write policy. Never retry an unknown outcome without checking current state.'] }) + '\n'
          return { stdout, stderr: '', exitCode: 0, durationMs: Date.now() - started, outputBytes: { stdout: Buffer.byteLength(stdout), stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
        }
        const invoke = (overrides: Partial<RunnerLimits> = {}) => withCallSettings(adapter.name, callSettings, () => runner.run(adapter.name, identity.userId, prepared.executable, prepared.args, preparedJournal.environment, prepared.secrets,
          { ...prepared.limits, delegated: !!delegationId, publicContent: prepared.publicContent, kubernetesRequests, mutationReceipt: prepared.mutationReceipt, unifiScope: adapter.name === 'unifi-axi' ? nativeScope : undefined, trustedIpc: prepared.trustedIpc, signal: context.signal, credentialTrust: reference ? readCredentialTrust(db, reference) : [],
            protectedResult: protectedResult?.source === 'file' ? { ...protectedResult, receive: b => { privateBytes = b } } : undefined,
            protectedPipe: protectedResult?.source === 'pipe' ? { ...protectedResult, receive: b => { privateBytes = Buffer.from(b) } } : undefined, ...overrides },
          { ...input, fileArguments: prepared.fileArguments, decodedFiles }, prepared.files, () => {
            if (adapter.name === 'shodan-axi') try { checkShodanQueryCredits(db, args) } catch (e) { audit.record({ ...identity, event: 'denial', outcome: e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR' }); throw e }
            recheck(true); const now = requestToolSettings(db, adapter, args, input, picked)
            if (callSettings.showSecrets && !now.showSecrets) throw new ArtiumError('FLAG_BLOCKED', 'The tool\'s safety settings changed while this call was prepared.', 'Run the command again.')
            withCallSettings(adapter.name, now, () => prepared.beforeSpawn?.())
          }, prepared.pathPrefix))
        if (prepared.proxmox && reference && context.proxmox) return context.proxmox.execute({ userId, familyId: family(), credential: reference, requestId: context.requestId, signal: context.signal, delegated: !!delegationId }, prepared, invoke, b => { privateBytes = b })
        if (prepared.proxmox) throw new ArtiumError('UNSUPPORTED_INPUT')
        return invoke()
      })
      if (!prepared.preview) completed = { ...result, outputBytes: { ...result.outputBytes } }
      if (adapter.name === 'ha-axi' && prepared.invocation?.help && result.exitCode === 0) { const stdout = haHostedHelp(result.stdout, delegation ? delegatedDiscovery(db, userId, delegation, [adapter], resolver, reference?.id)[0]?.commands ?? [] : undefined); result = { ...result, stdout, outputBytes: { ...result.outputBytes, stdout: Buffer.byteLength(stdout) } } }
      if (awxKey && args.includes('--dry-run') && result.exitCode === 0 && !result.timedOut && !result.truncated.stdout && !result.truncated.stderr) previews.add(awxKey)
      if (result.exitCode !== 0 && result.completedMutation) throw Object.assign(new RunnerError('UNKNOWN_OUTCOME'), { processStarted: true, durationMs: result.durationMs, outputBytes: result.outputBytes, truncated: result.truncated, recovery: result.completedMutation })
      if (protectedResult?.source === 'projection' && result.exitCode === 0) privateBytes = Buffer.from(result.stdout)
      if (privateBytes && reservation && reference) {
        const cur = recheck(); if (!cur || cur.revision !== reference.revision) throw new ArtiumError('NOT_FOUND')
        const json = result.stdout.trimStart().startsWith('{'), proj = (json ? JSON.parse(result.stdout) : decode(result.stdout)) as Record<string, unknown>, ref = reservation.commit(privateBytes)
        if (result.exitCode === 0) for (const cmd of credentialCommands) audit.record({ ...identity, event: 'credential-issue', targetId: cmd, outcome: 'success' })
        proj.result = ref; result.stdout = (json ? JSON.stringify(proj) : encode(proj)) + '\n'; result.outputBytes.stdout = Buffer.byteLength(result.stdout)
        audit.record({ ...identity, event: 'protected-result', outcome: 'success', result: ref })
      } else reservation?.cancel()
      if (result.exitCode !== 0) failure = { diagnostic: toolFailure(result.stdout, result.stderr, result.exitCode, adapter.name).diagnostic, secrets: prepared.secrets }
      result = hostedStatus(adapter.name, prepared.invocation, result)
      if (adapter.name === 'awx-axi' && write && result.exitCode !== 0) { const code = toolFailureCode(result.stdout, result.stderr); if (code === 'CONTROLLER_UNREACHABLE' || code === 'SERVER_BUSY') { nativeErrorCode = code; throw Object.assign(new RunnerError('UNKNOWN_OUTCOME'), { processStarted: true, durationMs: result.durationMs, outputBytes: result.outputBytes, truncated: result.truncated }) } }
      if (journal.auditId && result.exitCode !== 0 && !toolFailureCode(result.stdout, result.stderr)) result = unknownWriteResult(await journal.auditId(), result.durationMs, result.outputBytes)
    } catch (error) {
      reservation?.cancel(); recordApiDecision('refused'); recordApiResult(completed)
      const re = error instanceof RunnerError ? error : undefined, ex = completed ?? (re?.processStarted ? re : undefined), rec = completed?.completedMutation ?? re?.recovery
      if (write && journal?.auditId && ex && !completed && !rec) result = unknownWriteResult(await journal.auditId(), ex.durationMs ?? Date.now() - started, ex.outputBytes ?? { stdout: 0, stderr: 0 })
      else {
        const unk = (!!write || !!passthroughWrite) && !!ex && (!!completed || (!!re && ['TIMEOUT', 'CANCELLED', 'PROCESS_SIGNAL', 'SECRET_IN_OUTPUT', 'OUTPUT_LIMIT', 'UNKNOWN_OUTCOME', 'TEMP_UNAVAILABLE'].includes(re.code)))
        if (write && unk) {
          const cmd = write.checkArgs.length && ['artium-axi', adapter.name, ...write.checkArgs].map(v => /^[a-zA-Z0-9_./:=,+@%-]+$/.test(v) ? v : `'${v.replaceAll("'", "'\\''")}'`).join(' ')
          const f = Object.assign(new RunnerError(completed && error instanceof ArtiumError ? error.code : 'UNKNOWN_OUTCOME', `Unknown outcome for ${write.operation} ${write.target}.`,
            rec ? `Native audit ID ${rec.receipt.auditId}; native status ${rec.receipt.status}. Keep the original input and confirmation. Reconcile this audit ID with the original binding or inspect state with a trusted read; never replay.`
              : `The operation may have changed state and was not retried. ${cmd ? `Check current state before trying again: ${cmd}${write.afterCheck ? '. ' : ''}` : ''}${write.afterCheck ?? ''}`),
          { durationMs: ex.durationMs, outputBytes: ex.outputBytes, processStarted: true, truncated: ex.truncated, recovery: rec })
          Object.defineProperty(f, 'cause', { value: error }); error = f
        } else if (passthroughWrite && unk) {
          const f = Object.assign(new RunnerError(completed && error instanceof ArtiumError ? error.code : 'UNKNOWN_OUTCOME', `Unknown outcome for ${adapter.name} ${passthroughWrite}.`, 'The request may have changed remote state and was not retried. Check current remote state with a read before sending it again.'),
            { durationMs: ex.durationMs, outputBytes: ex.outputBytes, processStarted: true, truncated: ex.truncated })
          Object.defineProperty(f, 'cause', { value: error }); error = f
        }
        recordTerminal({ ...identity, event: 'run-terminal', action: await journal?.action(false) ?? 'unknown', outcome: unk ? 'UNKNOWN_OUTCOME' : error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR', errorCode: nativeErrorCode ?? (completed && error instanceof ArtiumError ? error.code : undefined), exitCode: rec?.exitCode ?? completed?.exitCode ?? null, nativeAuditId: rec?.receipt.auditId, completedMutation: rec, durationMs: ex?.durationMs ?? Date.now() - started, outputBytes: ex?.outputBytes ?? { stdout: 0, stderr: 0 }, failure }, error)
        throw error
      }
    } finally { privateBytes?.fill(0) }
    recordApiResult(completed)
    const errorCode = result.exitCode === 0 ? null : toolFailureCode(result.stdout, result.stderr) ?? null
    const unc = errorCode !== null && (errorCode === 'OUTCOME_UNKNOWN' || ((passthroughWrite ? passthroughUncertainty[adapter.name] : undefined) ?? ['UNKNOWN_OUTCOME', 'WRITE_OUTCOME_UNKNOWN', 'WRITE_INCOMPLETE']).includes(errorCode) || (passthroughWrite && adapter.name === 'ha-axi' && haRawResult(result.stdout).uncertain))
    recordTerminal({ ...identity, event: 'run-terminal', action: await journal?.action(result.exitCode === 0, result.stdout) ?? 'unknown', outcome: unc ? 'UNKNOWN_OUTCOME' : 'completed', exitCode: result.exitCode, nativeAuditId: result.completedMutation?.receipt.auditId ?? await journal?.auditId?.(), completedMutation: result.completedMutation, errorCode, durationMs: result.durationMs, outputBytes: result.outputBytes, failure })
    return { ...result, instance: reference && instance }
  })
}
