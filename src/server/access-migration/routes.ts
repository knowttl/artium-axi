import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import { parseBody } from '../admin/forms.js'
import type { Adapter } from '../adapters/types.js'
import type { BrowserShell } from '../shell.js'
import { SshHosts } from '../store/ssh-hosts.js'
import { buildAccessMigrationReport, reportCsv } from './report.js'

export const accessMigrationReportRoute = { method: 'GET', path: '/v1/admin/access-migration/report', input: z.strictObject({ format: z.enum(['json', 'csv']).default('json') }) } as const

// The report only lists hosts and reads bindings, which never decrypt, so a missing SSH store is replaced by one without a key.
const noKey = { getKey: () => { throw new ArtiumError('INTERNAL_ERROR') } }

/** `GET /v1/admin/access-migration/report`, with the same access rule and no-store header as the audit export. */
export function registerAccessMigrationAdmin(shell: BrowserShell, db: Database.Database, authorize: (req: FastifyRequest) => string, deps: { adapters: readonly Adapter<unknown>[]; sshHosts?: SshHosts; environment: NodeJS.ProcessEnv }): void {
  const sshHosts = deps.sshHosts ?? new SshHosts(db, noKey)
  shell.app.get(accessMigrationReportRoute.path, async (req, reply) => {
    authorize(req); const { format } = parseBody(accessMigrationReportRoute.input, req.query), report = buildAccessMigrationReport(db, { adapters: deps.adapters, sshHosts, environment: deps.environment })
    reply.header('Cache-Control', 'no-store').header('X-Artium-Report-Fingerprint', report.fingerprint)
    return format === 'csv' ? reply.type('text/csv; charset=utf-8').header('Content-Disposition', 'attachment; filename="artium-access-migration.csv"').send(reportCsv(report)) : reply.send(report)
  })
}
