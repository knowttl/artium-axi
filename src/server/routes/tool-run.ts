import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import type { DoneFuncWithErrOrRes, FastifyReply, FastifyRequest } from 'fastify'
import { runRequestSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Adapter } from '../adapters/types.js'
import type { Audit } from '../audit/audit.js'
import { authorizeDelegatedOperation, delegationIncludesTool } from '../auth/delegations.js'
import { verifyPrincipal } from '../auth/tokens.js'
import type { IdentityResolver } from '../policy/identity-resolver.js'
import { kubernetesBinding } from '../policy/kubernetes.js'
import { checkToolPolicy } from '../policy/policy.js'
import { ProtectedResults } from '../protected-results.js'
import { proxmoxTrust, type ProxmoxAccess } from '../runner/proxmox.js'
import { runTool } from '../runner/run.js'
import type { Runner } from '../runner/runner.js'
import type { MountedShell, RoutePlugin } from '../shell.js'

export interface ToolRunHooks {
  readonly delegatedReads: Map<AbortController, string>
  readonly resultTakes: WeakMap<object, ResultTake>
  readonly onSend: (request: FastifyRequest, reply: FastifyReply, payload: unknown, done: DoneFuncWithErrOrRes) => void
  readonly onError: (request: FastifyRequest, reply: FastifyReply, error: Error) => Promise<void>
}

export interface ToolRunDeps {
  readonly runner: Runner
  readonly resolver: IdentityResolver
  readonly adapters: readonly Adapter<unknown>[]
  readonly protectedResults?: ProtectedResults
  readonly proxmox?: ProxmoxAccess
  readonly shutdownRunner?: boolean
  readonly hooks?: ToolRunHooks
}

type ResultTool = 'technitium-axi' | 'awx-axi' | 'ado-axi' | 'kubernetes-axi' | 'proxmox-axi'

type ResultTake = {
  tool: ResultTool
  targetId: string
  userId: string | null
  delegationId: string | null
  credentialId?: string
  instance?: string
}

const resultTools: readonly ResultTool[] = ['technitium-axi', 'awx-axi', 'ado-axi', 'kubernetes-axi', 'proxmox-axi']

export function createToolRunHooks(db: Database.Database, audit: Audit): ToolRunHooks {
  const delegatedReads = new Map<AbortController, string>()
  const resultTakes = new WeakMap<object, ResultTake>()
  return {
    delegatedReads,
    resultTakes,
    onSend(_request, _reply, payload, done) {
      if (delegatedReads.size > 0) {
        for (const [controller, token] of delegatedReads) {
          try { verifyPrincipal(db, token) } catch { controller.abort() }
        }
      }
      done(null, payload)
    },
    async onError(request, _reply, error) {
      const attempt = resultTakes.get(request)
      if (attempt) {
        audit.record({
          ...attempt,
          event: 'protected-result-take',
          requestId: request.id,
          clientAddress: request.ip,
          outcome: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR',
        })
      }
    },
  }
}

export const toolRunPlugin: RoutePlugin<ToolRunDeps, MountedShell> = {
  name: 'tool-run',
  prefixes: ['/v1/tools/:tool/run', '/v1/results/'],
  register(shell, deps) {
    const { app, services } = shell
    const { db, audit, bearer, authenticate } = services
    const { runner, resolver, adapters, proxmox } = deps
    const ownsProtectedResults = !deps.protectedResults
    const protectedResults = deps.protectedResults ?? new ProtectedResults()
    const hooks = deps.hooks ?? createToolRunHooks(db, audit)
    const { delegatedReads, resultTakes } = hooks

    if (!deps.hooks) {
      app.addHook('onSend', hooks.onSend)
      app.addHook('onError', hooks.onError)
    }

    for (const tool of resultTools) {
      app.get<{ Params: { operation: string, id: string } }>(`/v1/results/${tool}/:operation/:id`, { exposeHeadRoute: false }, async (request, reply) => {
        const attempt: ResultTake = { tool, targetId: request.params.id, userId: null, delegationId: null }
        resultTakes.set(request, attempt)
        if (tool === 'awx-axi' && !['token-create', 'stdout-download'].includes(request.params.operation)) throw new ArtiumError('NOT_FOUND')
        if (tool === 'ado-axi' && request.params.operation !== 'artifact-download') throw new ArtiumError('NOT_FOUND')
        if (tool === 'kubernetes-axi' && request.params.operation !== 'token-create') throw new ArtiumError('NOT_FOUND')
        const token = bearer(request.headers.authorization)
        const principal = verifyPrincipal(db, token)
        const { userId, delegation, familyId } = principal
        Object.assign(attempt, { userId, delegationId: delegation?.id ?? null })
        const resultOwner = {
          userId,
          tool,
          operation: request.params.operation,
          ...(delegation || ['kubernetes-axi', 'proxmox-axi'].includes(tool) ? { familyId, familyOnly: !!delegation } : {}),
        }
        try {
          const bound = protectedResults.credential(request.params.id, resultOwner)
          const instance = db.prepare('SELECT name FROM credentials WHERE tool = ? AND id = ?').get(tool, bound.id) as { name: string } | undefined
          Object.assign(attempt, { credentialId: bound.id, instance: instance?.name })
        } catch (error) {
          if (!(error instanceof ArtiumError && error.code === 'NOT_FOUND')) throw error
        }
        if (delegation && !delegationIncludesTool(delegation.scopeJson, tool)) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
        checkToolPolicy(db, userId, tool)
        if (delegation && tool === 'proxmox-axi') {
          const adapter = adapters.find(adapter => adapter.name === tool)
          if (!adapter) throw new ArtiumError('TOOL_DISABLED')
          authorizeDelegatedOperation(db, userId, delegation, adapter, { command: 'result take', effect: 'write' })
        }
        const bound = protectedResults.credential(request.params.id, resultOwner)
        const instance = db.prepare('SELECT name FROM credentials WHERE tool = ? AND id = ?').get(tool, bound.id) as { name: string } | undefined
        if (!instance) throw new ArtiumError('NOT_FOUND')
        Object.assign(attempt, { credentialId: bound.id, instance: instance.name })
        const credential = await resolver.resolve(userId, tool, instance.name, delegation)
        if (delegation && tool === 'proxmox-axi') {
          const adapter = adapters.find(adapter => adapter.name === tool)!
          authorizeDelegatedOperation(db, userId, delegation, adapter, { command: 'result take', effect: 'write' }, credential.id)
        }
        verifyPrincipal(db, token)
        checkToolPolicy(db, userId, tool, credential.id)
        if (tool === 'kubernetes-axi') {
          const { settings } = kubernetesBinding(db, { user: userId, family: familyId }, credential.id)
          if (settings.allowWrites !== true || settings.acquireCredential !== true) throw new ArtiumError('FLAG_BLOCKED')
        }
        const bytes = protectedResults.take(
          request.params.id,
          { ...resultOwner, credential, ...(tool === 'proxmox-axi' ? { trustRevision: proxmoxTrust(db, credential) } : {}) },
          () => audit.record({ ...attempt, event: 'protected-result-take', requestId: request.id, clientAddress: request.ip, outcome: 'success' }),
        )
        return reply.header('cache-control', 'no-store').header('content-disposition', 'attachment; filename="result.bin"')
          .header('x-content-type-options', 'nosniff').header('x-artium-content-sha256', createHash('sha256').update(bytes).digest('hex'))
          .type('application/octet-stream').send(bytes)
      })
    }

    app.post<{ Params: { tool: string } }>('/v1/tools/:tool/run', async (request, reply) => {
      const name = toolSchema.safeParse(request.params.tool)
      if (!name.success) throw new ArtiumError('INVALID_INPUT')
      const adapter = adapters.find(adapter => adapter.name === name.data)
      if (!adapter) {
        let userId: string | null = null
        try {
          userId = authenticate(db, bearer(request.headers.authorization))
          checkToolPolicy(db, userId, name.data)
          throw new ArtiumError('TOOL_DISABLED')
        } catch (error) {
          const requested = request.body && typeof request.body === 'object' && 'instance' in request.body && typeof request.body.instance === 'string' ? request.body.instance : undefined
          const hasInstance = !!request.body && typeof request.body === 'object' && 'instance' in request.body && request.body.instance !== undefined
          const candidates = userId ? (requested !== undefined ? db.prepare('SELECT id, name FROM credentials WHERE tool = ? AND name = ?').all(name.data, requested)
            : hasInstance ? [] : db.prepare('SELECT id, name FROM credentials WHERE tool = ? AND enabled = 1 LIMIT 2').all(name.data)) as { id: string, name: string }[] : []
          const credential = candidates.length === 1 ? candidates[0] : undefined
          audit.record({
            event: 'denial',
            userId,
            tool: name.data,
            requestId: request.id,
            clientAddress: request.ip,
            credentialId: credential?.id,
            instance: credential?.name,
            outcome: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR',
          })
          throw error
        }
      }
      const controller = new AbortController()
      const disconnect = () => { if (!reply.raw.writableFinished) controller.abort() }
      reply.raw.once('close', disconnect)
      let expiry: NodeJS.Timeout | undefined
      try {
        const token = bearer(request.headers.authorization)
        const principal = verifyPrincipal(db, token)
        const input = runRequestSchema.safeParse(request.body)
        if (principal.delegation && input.success && adapter.classify(input.data.args, input.data).effect === 'read') {
          delegatedReads.set(controller, token)
          expiry = setTimeout(() => controller.abort(), Math.min(2_147_483_647, Math.max(0, principal.delegation.expiresAt - Date.now())))
          expiry.unref()
        }
      } catch {
        expiry = undefined
      }
      try {
        const result = await runTool(
          db,
          audit,
          runner,
          bearer(request.headers.authorization),
          request.body,
          adapter,
          resolver,
          { requestId: request.id, clientAddress: request.ip, signal: controller.signal, protectedResults, proxmox },
          authenticate,
        )
        const { instance, stdout, stderr, exitCode, durationMs, outputBytes, truncated } = result
        return { source: adapter.name, instance, stdout, stderr, exitCode, durationMs, outputBytes, truncated }
      } finally {
        reply.raw.off('close', disconnect)
        delegatedReads.delete(controller)
        clearTimeout(expiry)
      }
    })

    if (ownsProtectedResults || deps.shutdownRunner !== false) {
      app.addHook('preClose', async () => {
        if (ownsProtectedResults) protectedResults.clear()
        if (deps.shutdownRunner !== false) await runner.shutdown()
      })
    }
  },
}
