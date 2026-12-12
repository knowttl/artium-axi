import type { FastifyRequest } from 'fastify'
import { adminKeyVaultRoutes } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { instanceNameSchema } from '../../shared/instance.js'
import type { Audit, AuditEvent } from '../audit/audit.js'
import type { KeyVaultSecrets } from '../key-vault.js'
import type { BrowserShell } from '../shell.js'
import { auditAdminChange, parseBody, parseParam } from './forms.js'
import { renderPage } from './render-page.js'

export function registerKeyVaultAdmin(shell: BrowserShell, audit: Audit, authorize: (request: FastifyRequest) => string, keyVaults?: KeyVaultSecrets): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  const secrets = (): KeyVaultSecrets => { if (!keyVaults) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED'); return keyVaults }
  const parse = <S extends Parameters<typeof parseBody>[0]>(s: S, v: unknown) => parseBody(s, v, err => err.issues.map(i => i.message).join(' '))
  const vaultName = (req: FastifyRequest) => parseParam(instanceNameSchema, (req.params as { name?: unknown }).name)

  app.get(adminKeyVaultRoutes.list.path, async req => { authorize(req); parse(adminKeyVaultRoutes.list.input, req.query); return adminKeyVaultRoutes.list.response.parse({ vaults: secrets().vaults.list() }) })
  app.put(adminKeyVaultRoutes.save.path, async req => {
    authorize(req)
    const { name, expectedRevision, ...settings } = parse(adminKeyVaultRoutes.save.input, req.body)
    const res = auditAdminChange(audit, authorize, req, adminKeyVaultRoutes.save.auditEvent, name, actor => adminKeyVaultRoutes.save.response.parse({ status: secrets().vaults.save(name, settings, actor, expectedRevision), vault: secrets().vaults.list().find(v => v.name === name) }))
    secrets().clear(); return res
  })
  app.delete(adminKeyVaultRoutes.remove.path, async req => {
    authorize(req)
    const name = vaultName(req), { expectedRevision } = parse(adminKeyVaultRoutes.remove.input, req.body)
    auditAdminChange(audit, authorize, req, adminKeyVaultRoutes.remove.auditEvent, name, () => { secrets().vaults.remove(name, expectedRevision) })
    secrets().clear(); return { removed: true as const }
  })
  app.post(adminKeyVaultRoutes.check.path, async req => {
    const actor = authorize(req), name = vaultName(req); parse(adminKeyVaultRoutes.check.input, req.body ?? {})
    const rec: AuditEvent = { event: 'admin-change', action: adminKeyVaultRoutes.check.auditEvent, targetId: name, userId: actor, tool: null, outcome: 'success', requestId: req.id, clientAddress: req.ip }
    try { await secrets().check(name) } catch (e) { audit.record({ ...rec, outcome: e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR' } as AuditEvent); throw e }
    audit.record(rec); return { status: 'ok' as const }
  })
  app.get('/admin/settings/key-vaults', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const { vaults } = adminKeyVaultRoutes.list.response.parse({ vaults: secrets().vaults.list() })
    return renderPage(reply, 'Key Vaults', 'keyVaults', { vaults, csrf: reply.generateCsrf() }, readBrowserSession(req), 'Read tool secrets from Azure Key Vault with a service principal.')
  })
}
