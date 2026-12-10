import type { FastifyRequest } from 'fastify'
import type { z } from 'zod'
import { adminKeyVaultRoutes } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { instanceNameSchema } from '../../shared/instance.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import type { KeyVaultSecrets } from '../key-vault.js'
import type { BrowserShell } from '../shell.js'
import { adminRead } from './forms.js'
import { renderPage } from './render-page.js'

export function registerKeyVaultAdmin(shell: BrowserShell, audit: Audit,
  authorize: (request: FastifyRequest) => string, keyVaults?: KeyVaultSecrets): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  function secrets(): KeyVaultSecrets {
    if (!keyVaults) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    return keyVaults
  }
  function parse<T>(schema: z.ZodType<T>, value: unknown): T {
    const result = schema.safeParse(value)
    if (!result.success) throw new ArtiumError('INVALID_INPUT', result.error.issues.map(issue => issue.message).join(' '))
    return result.data
  }
  function vaultName(request: FastifyRequest): string {
    const result = instanceNameSchema.safeParse((request.params as { name?: unknown }).name)
    if (!result.success) throw new ArtiumError('NOT_FOUND')
    return result.data
  }
  const event = (request: FastifyRequest, actor: string, action: string, targetId: string): AuditEvent =>
    ({ event: 'admin-change', action, targetId, userId: actor, tool: null, outcome: 'success', requestId: request.id, clientAddress: request.ip })

  app.get(adminKeyVaultRoutes.list.path, async request => {
    authorize(request)
    parse(adminKeyVaultRoutes.list.input, request.query)
    return adminKeyVaultRoutes.list.response.parse({ vaults: secrets().vaults.list() })
  })
  app.put(adminKeyVaultRoutes.save.path, async request => {
    const actor = authorize(request)
    const { name, expectedRevision, ...settings } = parse(adminKeyVaultRoutes.save.input, request.body)
    const result = audit.change(event(request, actor, adminKeyVaultRoutes.save.auditEvent, name), () => {
      authorize(request)
      const status = secrets().vaults.save(name, settings, actor, expectedRevision)
      return adminKeyVaultRoutes.save.response.parse({ status, vault: secrets().vaults.list().find(vault => vault.name === name) })
    }).value
    secrets().clear()
    return result
  })
  app.delete(adminKeyVaultRoutes.remove.path, async request => {
    const actor = authorize(request)
    const name = vaultName(request)
    const { expectedRevision } = parse(adminKeyVaultRoutes.remove.input, request.body)
    audit.change(event(request, actor, adminKeyVaultRoutes.remove.auditEvent, name), () => {
      authorize(request)
      secrets().vaults.remove(name, expectedRevision)
    })
    secrets().clear()
    return { removed: true as const }
  })
  app.post(adminKeyVaultRoutes.check.path, async request => {
    const actor = authorize(request)
    const name = vaultName(request)
    parse(adminKeyVaultRoutes.check.input, request.body ?? {})
    const record = event(request, actor, adminKeyVaultRoutes.check.auditEvent, name)
    try { await secrets().check(name) }
    catch (error) {
      audit.record({ ...record, outcome: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR' } as AuditEvent)
      throw error
    }
    audit.record(record)
    return { status: 'ok' as const }
  })
  app.get('/admin/settings/key-vaults', async (request, reply) => {
    requireBrowserAdmin(request, false)
    const current = readBrowserSession(request)
    const { vaults } = await adminRead(app, request, adminKeyVaultRoutes.list.path, adminKeyVaultRoutes.list.response)
    return renderPage(reply, 'Key Vaults', 'keyVaults', { vaults, csrf: reply.generateCsrf() }, current,
      'Read tool secrets from Azure Key Vault with a service principal.')
  })
}
