import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { adminAccessRestoreRoutes } from '../../shared/api.js'
import type { Audit } from '../audit/audit.js'
import { previewPath } from '../admin/access-changes.js'
import { auditAdminChange, parseBody } from '../admin/forms.js'
import type { BrowserShell } from '../shell.js'
import { registerAccessMigrationPages } from './pages.js'
import { closeEmptyRestoreReview, resolveRestoreLine, restoreReview } from './restore-review.js'

/** The restore review routes of proposal section 7.3 with their preview twin, and the Needs review and restore review pages. */
export function registerAccessMigrationAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (req: FastifyRequest) => string): void {
  const { app, services: { environment } } = shell
  registerAccessMigrationPages(shell, db)
  const restore = adminAccessRestoreRoutes
  const review = () => { const r = restoreReview(db, environment); return restore.review.response.parse(r ? { open: true, ...r } : { open: false, mode: null, startedAt: null, lines: [] }) }
  app.route({ method: restore.review.method, url: restore.review.path, handler: async (req, reply) => { authorize(req); parseBody(restore.review.input, req.query ?? {}); reply.header('Cache-Control', 'no-store'); return review() } })
  app.route({ method: restore.resolve.method, url: restore.resolve.path, handler: async req => {
    authorize(req); const input = parseBody(restore.resolve.input, req.body)
    return auditAdminChange(audit, authorize, req, restore.resolve.auditEvent, input.line.replaceAll('\0', '/').slice(0, 200), (actor, now) => { resolveRestoreLine(db, environment, input.line, input.action, input.confirmName, actor, now); return review() },
      { tool: null, settingsChanges: [{ path: ['restoreReview', input.action], before: null, after: input.line }] })
  } })
  // Closing changes no access, so its preview twin only shows the review that would close.
  app.route({ method: 'POST', url: previewPath(restore.close), handler: async (req, reply) => { authorize(req); parseBody(restore.close.input, req.body ?? {}); reply.header('Cache-Control', 'no-store'); return review() } })
  app.route({ method: restore.close.method, url: restore.close.path, handler: async req => {
    authorize(req); parseBody(restore.close.input, req.body ?? {})
    return auditAdminChange(audit, authorize, req, restore.close.auditEvent, 'access_restore_review', () => { closeEmptyRestoreReview(db, environment); return review() },
      { tool: null, settingsChanges: [{ path: ['restoreReview'], before: 'open', after: 'closed' }] })
  } })
}
