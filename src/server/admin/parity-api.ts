import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { adminToolRoutes, errorResponseSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { BrowserShell } from '../shell.js'
import { computeAdminOverview } from './overview.js'

export function registerAdminParityApi(
  shell: BrowserShell,
  db: Database.Database,
  authorize: (request: FastifyRequest) => string,
): void {
  const { app } = shell
  app.get('/v1/admin/overview', async request => {
    authorize(request)
    const headers: Record<string, string> = {}
    if (typeof request.headers.authorization === 'string') headers.authorization = request.headers.authorization
    if (typeof request.headers['x-artium-reauth-ticket'] === 'string') headers['x-artium-reauth-ticket'] = request.headers['x-artium-reauth-ticket']
    if (typeof request.headers.cookie === 'string') headers.cookie = request.headers.cookie
    const response = await app.inject({ method: 'GET', url: '/v1/admin/tools', headers })
    if (response.statusCode >= 400) {
      const { error } = errorResponseSchema.parse(response.json())
      throw new ArtiumError(error.code, error.message, error.next)
    }
    const { tools } = adminToolRoutes.list.response.parse(response.json())
    return computeAdminOverview(db, tools)
  })
}
