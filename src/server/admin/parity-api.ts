import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { getAdminReaders } from './forms.js'
import { computeAdminOverview } from './overview.js'

export function registerAdminParityApi(
  shell: BrowserShell,
  db: Database.Database,
  authorize: (request: FastifyRequest) => string,
): void {
  const { app } = shell
  app.get('/v1/admin/overview', async request => {
    authorize(request)
    return computeAdminOverview(db, getAdminReaders(app).listTools())
  })
}
