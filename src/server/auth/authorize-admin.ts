import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit } from '../audit/audit.js'
import { browserCookie, readBrowserSession, requireBrowserAdmin } from './sessions.js'
import { requireRecentAuth, verifyAccessToken } from './tokens.js'

export type AuthorizeAdmin = (request: FastifyRequest) => string

export function createAuthorizeAdmin(db: Database.Database, audit: Audit): AuthorizeAdmin {
  return function authorizeAdmin(request: FastifyRequest): string {
    const token = /^Bearer ([^\s]+)$/.exec(request.headers.authorization ?? '')?.[1] ?? ''
    let userId: string | null = null
    try {
      if (!request.headers.authorization && request.cookies?.[browserCookie]) {
        userId = readBrowserSession(db, request.cookies[browserCookie]!).user_id
        return requireBrowserAdmin(db, request.cookies[browserCookie]!, !['GET', 'HEAD'].includes(request.method))
      }
      userId = verifyAccessToken(db, token)
      const user = db.prepare('SELECT administrator FROM users WHERE id = ?').get(userId) as { administrator: number }
      if (!user.administrator) throw new ArtiumError('ADMIN_REQUIRED')
      const ticket = request.headers['x-artium-reauth-ticket']
      return requireRecentAuth(db, token, typeof ticket === 'string' ? ticket : '')
    } catch (error) {
      if (!db.inTransaction && error instanceof ArtiumError) {
        audit.record({ event: 'denial', userId, tool: null, outcome: error.code, requestId: request.id, clientAddress: request.ip })
      }
      throw error
    }
  }
}
