import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { z } from 'zod'
import { adminAccessMigrationRoutes, adminAccessRestoreRoutes } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit } from '../audit/audit.js'
import { previewPath } from '../admin/access-changes.js'
import { auditAdminChange, parseBody, requireExpectedRevision } from '../admin/forms.js'
import type { Adapter } from '../adapters/types.js'
import type { BrowserShell } from '../shell.js'
import { stmt } from '../store/db.js'
import { readAccessSettings, type AccessModel } from '../store/role-access.js'
import { SshHosts } from '../store/ssh-hosts.js'
import { useOldModelCopyCheck } from './copy.js'
import { setOperationDecision } from './decisions.js'
import { heldStep } from './hold.js'
import { registerAccessMigrationPages } from './pages.js'
import { buildAccessMigrationReport, reportCsv } from './report.js'
import { closeEmptyRestoreReview, readRestoreReview, resolveRestoreLine, restoreReview } from './restore-review.js'
import { AccessMoves, backupDirectoryProblem, moveFailureCode, type AccessBackupDependencies, type AccessMove } from './trial.js'

export const accessMigrationReportRoute = { method: 'GET', path: '/v1/admin/access-migration/report', input: z.strictObject({ format: z.enum(['json', 'csv']).default('json') }) } as const

// The report only lists hosts and reads bindings, which never decrypt, so a missing SSH store is replaced by one without a key.
const noKey = { getKey: () => { throw new ArtiumError('INTERNAL_ERROR') } }
const offered: Record<AccessModel, AccessMove[]> = { shadow: ['trial'], trial: ['pause', 'finish'], 'trial-paused': ['resume'], final: [] }

export interface AccessMigrationAdminDependencies { adapters: readonly Adapter<unknown>[]; sshHosts?: SshHosts; environment: NodeJS.ProcessEnv; backup?: AccessBackupDependencies; holdLimitMs?: number }

/** `GET /v1/admin/access-migration/report`, with the same access rule and no-store header as the audit export, and the moves of proposal section 7.3 with their preview twins. */
export function registerAccessMigrationAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (req: FastifyRequest) => string, deps: AccessMigrationAdminDependencies): void {
  const sshHosts = deps.sshHosts ?? new SshHosts(db, noKey), { app } = shell, routes = adminAccessMigrationRoutes
  useOldModelCopyCheck(db, { adapters: deps.adapters, sshHosts, environment: deps.environment })
  const moves = new AccessMoves(db, { adapters: deps.adapters, sshHosts, environment: deps.environment, ...(deps.backup ? { backup: deps.backup } : {}), ...(deps.holdLimitMs ? { holdLimitMs: deps.holdLimitMs } : {}) })
  registerAccessMigrationPages(shell, db, { adapters: deps.adapters, sshHosts, environment: deps.environment, moves, databaseFile: deps.backup?.databaseFile })
  app.get(accessMigrationReportRoute.path, async (req, reply) => {
    authorize(req); const { format } = parseBody(accessMigrationReportRoute.input, req.query), report = buildAccessMigrationReport(db, { adapters: deps.adapters, sshHosts, environment: deps.environment })
    reply.header('Cache-Control', 'no-store').header('X-Artium-Report-Fingerprint', report.fingerprint)
    return format === 'csv' ? reply.type('text/csv; charset=utf-8').header('Content-Disposition', 'attachment; filename="artium-access-migration.csv"').send(reportCsv(report)) : reply.send(report)
  })

  const state = () => {
    const s = readAccessSettings(db), review = readRestoreReview(db)
    return routes.state.response.parse({ accessModel: s.accessModel, revision: s.revision, backupDirectory: s.backupDirectory, backupDirectoryProblem: backupDirectoryProblem(s.backupDirectory, deps.backup?.databaseFile, { probe: false }), held: heldStep(db) ?? null, moves: offered[s.accessModel], restoreReview: review })
  }
  app.route({ method: routes.state.method, url: routes.state.path, handler: async (req, reply) => { authorize(req); parseBody(routes.state.input, req.query ?? {}); reply.header('Cache-Control', 'no-store'); return state() } })

  app.route({ method: routes.backupDirectory.method, url: routes.backupDirectory.path, handler: async req => {
    authorize(req); const input = parseBody(routes.backupDirectory.input, req.body)
    const problem = input.directory === null ? null : backupDirectoryProblem(input.directory, deps.backup?.databaseFile)
    if (problem) throw new ArtiumError('ACCESS_BACKUP_DIRECTORY_INVALID', problem)
    return auditAdminChange(audit, authorize, req, routes.backupDirectory.auditEvent, 'access_settings', (actor, now) => {
      const before = readAccessSettings(db); requireExpectedRevision(before.revision, input.expectedRevision)
      stmt(db, 'UPDATE access_settings SET backup_directory = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = 1').run(input.directory, now, actor)
      return state()
    }, { tool: null, settingsChanges: [{ path: ['backupDirectory'], before: readAccessSettings(db).backupDirectory, after: input.directory }] })
  } })

  app.route({ method: routes.decision.method, url: routes.decision.path, handler: async req => {
    authorize(req); const input = parseBody(routes.decision.input, req.body)
    return auditAdminChange(audit, authorize, req, routes.decision.auditEvent, `${input.tool}:${input.operation}`, (actor, now) => {
      setOperationDecision(db, input.tool, input.operation, input.choice, actor, now, input.confirmName); return routes.decision.response.parse({ tool: input.tool, operation: input.operation, choice: input.choice })
    }, { tool: input.tool, settingsChanges: [{ path: ['decision', input.tool, input.operation], before: null, after: input.choice }] })
  } })

  for (const move of ['trial', 'pause', 'resume', 'finish'] as const) {
    const route = routes[move]
    app.route({ method: 'POST', url: previewPath(route), handler: async (req, reply) => { authorize(req); parseBody(z.strictObject({}), req.body ?? {}); reply.header('Cache-Control', 'no-store'); return moves.preview(move) } })
    app.route({ method: route.method, url: route.path, handler: async req => {
      const actor = authorize(req), { accessFingerprint } = parseBody(route.input, req.body)
      try {
        return route.response.parse(await moves.run(move, accessFingerprint, actor, (step, settingsChanges) => auditAdminChange(audit, authorize, req, route.auditEvent, 'access_model', step, { tool: null, settingsChanges })))
      } catch (e) {
        audit.record({ event: 'admin-change', action: route.auditEvent, targetId: 'access_model', userId: actor, tool: null, outcome: moveFailureCode(e), requestId: req.id, clientAddress: req.ip })
        throw e
      }
    } })
  }

  const restoreDeps = { adapters: deps.adapters, sshHosts, environment: deps.environment }, restore = adminAccessRestoreRoutes
  const review = () => { const r = restoreReview(db, restoreDeps); return restore.review.response.parse(r ? { open: true, ...r } : { open: false, mode: null, startedAt: null, lines: [] }) }
  app.route({ method: restore.review.method, url: restore.review.path, handler: async (req, reply) => { authorize(req); parseBody(restore.review.input, req.query ?? {}); reply.header('Cache-Control', 'no-store'); return review() } })
  app.route({ method: restore.resolve.method, url: restore.resolve.path, handler: async req => {
    authorize(req); const input = parseBody(restore.resolve.input, req.body)
    return auditAdminChange(audit, authorize, req, restore.resolve.auditEvent, input.line.replaceAll('\0', '/').slice(0, 200), (actor, now) => { resolveRestoreLine(db, restoreDeps, input.line, input.action, input.confirmName, actor, now); return review() },
      { tool: null, settingsChanges: [{ path: ['restoreReview', input.action], before: null, after: input.line }] })
  } })
  // Closing changes no access, so its preview twin only shows the review that would close.
  app.route({ method: 'POST', url: previewPath(restore.close), handler: async (req, reply) => { authorize(req); parseBody(restore.close.input, req.body ?? {}); reply.header('Cache-Control', 'no-store'); return review() } })
  app.route({ method: restore.close.method, url: restore.close.path, handler: async req => {
    authorize(req); parseBody(restore.close.input, req.body ?? {})
    return auditAdminChange(audit, authorize, req, restore.close.auditEvent, 'access_restore_review', () => { closeEmptyRestoreReview(db, restoreDeps); return review() },
      { tool: null, settingsChanges: [{ path: ['restoreReview'], before: 'open', after: 'closed' }] })
  } })
}
