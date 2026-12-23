import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { runRequestSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Adapter } from '../adapters/types.js'
import type { Audit } from '../audit/audit.js'
import { authorizeDelegatedOperation, delegationIncludesTool } from '../auth/delegations.js'
import { verifyPrincipal } from '../auth/tokens.js'
import { checkInstanceChange, checkToolPolicy, kubernetesBinding, type IdentityResolver } from '../policy/policy.js'
import { toolLimitRefusal } from '../policy/tool-limits.js'
import { ProtectedResults } from '../protected-results.js'
import { proxmoxTrust, type ProxmoxAccess } from '../runner/proxmox.js'
import { runTool } from '../runner/run.js'
import type { Runner } from '../runner/runner.js'
import { registerReconciler, stmt, verifiedPrincipal, type MountedShell, type RoutePlugin } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'

export interface ToolRunHooks {
  readonly delegatedReads: Map<AbortController, string>; readonly resultTakes: WeakMap<object, ResultTake>
  readonly onSend: () => Promise<void>; readonly onError: (request: FastifyRequest, reply: FastifyReply, error: Error) => Promise<void>
}
export interface ToolRunDeps {
  readonly runner: Runner; readonly resolver: IdentityResolver; readonly adapters: readonly Adapter<unknown>[]
  readonly protectedResults?: ProtectedResults; readonly proxmox?: ProxmoxAccess; readonly shutdownRunner?: boolean; readonly hooks?: ToolRunHooks; readonly reconciler?: { touch(): void }
}
type ResultTool = 'technitium-axi' | 'awx-axi' | 'ado-axi' | 'kubernetes-axi' | 'proxmox-axi'
type ResultTake = { tool: ResultTool; targetId: string; userId: string | null; delegationId: string | null; credentialId?: string; instance?: string }
const resultTools: readonly ResultTool[] = ['technitium-axi', 'awx-axi', 'ado-axi', 'kubernetes-axi', 'proxmox-axi']

export function createToolRunHooks(db: Database.Database, audit: Audit): ToolRunHooks {
  const delegatedReads = new Map<AbortController, string>(), resultTakes = new WeakMap<object, ResultTake>()
  return {
    delegatedReads, resultTakes,
    async onSend() { for (const [c, tok] of delegatedReads) try { verifyPrincipal(db, tok) } catch { c.abort() } },
    async onError(req, _reply, err) { const a = resultTakes.get(req); if (a) audit.record({ ...a, event: 'protected-result-take', requestId: req.id, clientAddress: req.ip, outcome: err instanceof ArtiumError ? err.code : 'INTERNAL_ERROR' }) },
  }
}

export const toolRunPlugin: RoutePlugin<ToolRunDeps, MountedShell> = {
  name: 'tool-run', prefixes: ['/v1/tools/:tool/run', '/v1/results/'],
  register(shell, deps) {
    const { app, services: { db, audit, bearer, authenticate } } = shell, { runner, resolver, adapters, proxmox } = deps
    const adapterMap = new Map<ToolName, Adapter<unknown>>(adapters.map(a => [a.name, a]))
    const ownsResults = !deps.protectedResults, protectedResults = deps.protectedResults ?? new ProtectedResults()
    const hooks = deps.hooks ?? createToolRunHooks(db, audit), { delegatedReads, resultTakes } = hooks
    const reconciler = deps.reconciler ?? (!deps.hooks ? registerReconciler(app, { hasActive: () => delegatedReads.size > 0, reconcile: hooks.onSend }) : undefined)
    if (!deps.hooks) app.addHook('onError', hooks.onError)

    for (const tool of resultTools) {
      app.get<{ Params: { operation: string; id: string } }>(`/v1/results/${tool}/:operation/:id`, { exposeHeadRoute: false }, async (req, reply) => {
        const attempt: ResultTake = { tool, targetId: req.params.id, userId: null, delegationId: null }; resultTakes.set(req, attempt)
        if ((tool === 'awx-axi' && !['token-create', 'stdout-download'].includes(req.params.operation)) || (tool === 'ado-axi' && req.params.operation !== 'artifact-download') || (tool === 'kubernetes-axi' && req.params.operation !== 'token-create')) throw new ArtiumError('NOT_FOUND')
        const token = bearer(req.headers.authorization), { userId, delegation, familyId } = verifiedPrincipal(db, req, token)
        Object.assign(attempt, { userId, delegationId: delegation?.id ?? null })
        const owner = { userId, tool, operation: req.params.operation, ...(delegation || ['kubernetes-axi', 'proxmox-axi'].includes(tool) ? { familyId, familyOnly: !!delegation } : {}) }
        try { const bound = protectedResults.credential(req.params.id, owner); const inst = stmt(db, 'SELECT name FROM credentials WHERE tool = ? AND id = ?').get(tool, bound.id) as { name: string } | undefined; Object.assign(attempt, { credentialId: bound.id, instance: inst?.name }) }
        catch (e) { if (!(e instanceof ArtiumError && e.code === 'NOT_FOUND')) throw e }
        if (delegation && !delegationIncludesTool(delegation.scopeJson, tool)) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
        checkToolPolicy(db, userId, tool)
        if (delegation && tool === 'proxmox-axi') { const a = adapterMap.get(tool); if (!a) throw new ArtiumError('TOOL_DISABLED'); authorizeDelegatedOperation(db, userId, delegation, a, { command: 'result take', effect: 'write' }) }
        const bound = protectedResults.credential(req.params.id, owner), inst = stmt(db, 'SELECT name FROM credentials WHERE tool = ? AND id = ?').get(tool, bound.id) as { name: string } | undefined
        if (!inst) throw new ArtiumError('NOT_FOUND')
        Object.assign(attempt, { credentialId: bound.id, instance: inst.name })
        const cred = await resolver.resolve(userId, tool, inst.name, delegation)
        if (delegation && tool === 'proxmox-axi') authorizeDelegatedOperation(db, userId, delegation, adapterMap.get(tool)!, { command: 'result take', effect: 'write' }, cred.id)
        verifyPrincipal(db, token); checkToolPolicy(db, userId, tool, cred.id); checkInstanceChange(db, userId, tool, cred.id, false, () => protectedResults.madeByChange(req.params.id, owner))
        if (tool === 'kubernetes-axi') { const { settings } = kubernetesBinding(db, { user: userId, family: familyId }, cred.id); if (settings.allowWrites !== true || settings.acquireCredential !== true) throw toolLimitRefusal(db, new ArtiumError('FLAG_BLOCKED')) }
        const bytes = protectedResults.take(req.params.id, { ...owner, credential: cred, ...(tool === 'proxmox-axi' ? { trustRevision: proxmoxTrust(db, cred) } : {}) },
          () => audit.record({ ...attempt, event: 'protected-result-take', requestId: req.id, clientAddress: req.ip, outcome: 'success' }))
        return reply.headers({ 'cache-control': 'no-store', 'content-disposition': 'attachment; filename="result.bin"', 'x-content-type-options': 'nosniff', 'x-artium-content-sha256': createHash('sha256').update(bytes).digest('hex') }).type('application/octet-stream').send(bytes)
      })
    }

    app.post<{ Params: { tool: string } }>('/v1/tools/:tool/run', async (req, reply) => {
      const name = toolSchema.safeParse(req.params.tool); if (!name.success) throw new ArtiumError('INVALID_INPUT')
      const adapter = adapterMap.get(name.data)
      if (!adapter) {
        let userId: string | null = null
        try { userId = authenticate(db, bearer(req.headers.authorization)); checkToolPolicy(db, userId, name.data); throw new ArtiumError('TOOL_DISABLED') }
        catch (e) {
          const reqInst = req.body && typeof req.body === 'object' && 'instance' in req.body && typeof req.body.instance === 'string' ? req.body.instance : undefined
          const hasInst = !!req.body && typeof req.body === 'object' && 'instance' in req.body && req.body.instance !== undefined
          const cands = userId ? (reqInst !== undefined ? stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? AND name = ?').all(name.data, reqInst) : hasInst ? [] : stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? AND enabled = 1 LIMIT 2').all(name.data)) as { id: string; name: string }[] : []
          audit.record({ event: 'denial', userId, tool: name.data, requestId: req.id, clientAddress: req.ip, credentialId: cands.length === 1 ? cands[0]!.id : undefined, instance: cands.length === 1 ? cands[0]!.name : undefined, outcome: e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR' })
          throw e
        }
      }
      const controller = new AbortController(), disconnect = () => { if (!reply.raw.writableFinished) controller.abort() }
      reply.raw.once('close', disconnect); let expiry: NodeJS.Timeout | undefined
      try {
        const token = bearer(req.headers.authorization), p = verifiedPrincipal(db, req, token), input = runRequestSchema.safeParse(req.body)
        if (p.delegation && input.success && adapter.classify(input.data.args, input.data).effect === 'read') {
          delegatedReads.set(controller, token); reconciler?.touch()
          expiry = setTimeout(() => controller.abort(), Math.min(2_147_483_647, Math.max(0, p.delegation.expiresAt - Date.now()))).unref()
        }
      } catch { expiry = undefined }
      try {
        const { instance, stdout, stderr, exitCode, durationMs, outputBytes, truncated } = await runTool(db, audit, runner, bearer(req.headers.authorization), req.body, adapter, resolver, { requestId: req.id, clientAddress: req.ip, signal: controller.signal, protectedResults, proxmox }, authenticate)
        return { source: adapter.name, instance, stdout, stderr, exitCode, durationMs, outputBytes, truncated }
      } finally { reply.raw.off('close', disconnect); delegatedReads.delete(controller); clearTimeout(expiry) }
    })

    if (ownsResults || deps.shutdownRunner !== false) app.addHook('preClose', async () => { if (ownsResults) protectedResults.clear(); if (deps.shutdownRunner !== false) await runner.shutdown() })
  },
}
