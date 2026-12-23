import type Database from 'better-sqlite3'
import type { BrowserShell } from '../shell.js'
import { isAccessChangeRoute } from '../../shared/access-change-routes.js'
import { confirmationRouteFor, confirmationRoutes } from '../../shared/confirmation-routes.js'
import { ArtiumError } from '../../shared/errors.js'
import { accessModel } from '../store/role-access.js'
import { checkConfirmation, mintConfirmation } from './confirmation-token.js'
import { stmt } from './forms.js'
import { renderAuthPage } from './render-page.js'

type Fields = Record<string, unknown>
const nameOf = (db: Database.Database, sql: string, id: unknown) => (stmt(db, sql).get(id) as { name: string } | undefined)?.name
export const confirmationNames: Readonly<Record<string, (db: Database.Database, params: Fields, body: Fields) => string | undefined>> = {
  'POST /v1/admin/users/:id/archive': (db, { id }) => nameOf(db, 'SELECT username AS name FROM users WHERE id = ?', id),
  'POST /v1/admin/ssh/credential-delete': (_db, _p, { id }) => typeof id === 'string' ? id : undefined, 'POST /v1/admin/ssh/host-delete': (_db, _p, { id }) => typeof id === 'string' ? id : undefined,
  'DELETE /v1/admin/key-vaults/:name': (db, { name }) => nameOf(db, 'SELECT name FROM key_vaults WHERE name = ?', name),
  'DELETE /v1/admin/roles/:id': (db, { id }) => nameOf(db, 'SELECT name FROM legacy_roles WHERE id = ?', id), 'DELETE /v1/admin/sso/role-rules/:id': (db, { id }) => nameOf(db, 'SELECT value AS name FROM role_rules WHERE id = ?', id),
  'DELETE /v1/admin/tools/:tool/instances/:name': (_db, { name }) => typeof name === 'string' ? name : undefined,
}

function bearerConfirmationName(db: Database.Database, key: string, params: Fields, body: Fields): string | undefined {
  if (key === 'POST /v1/admin/tokens/revoke-all') return 'revoke-all'
  if (key === 'POST /v1/admin/ssh/credential-delete') {
    return typeof body.id === 'string' ? nameOf(db, 'SELECT id AS name FROM ssh_credentials WHERE id = ?', body.id) : undefined
  }
  if (key === 'POST /v1/admin/ssh/host-delete') {
    return typeof body.id === 'string' ? nameOf(db, 'SELECT id AS name FROM ssh_hosts WHERE id = ?', body.id) : undefined
  }
  if (key === 'DELETE /v1/admin/tools/:tool/instances/:name') {
    if (typeof params.tool !== 'string' || typeof params.name !== 'string') return undefined
    return (db.prepare('SELECT name FROM credentials WHERE tool = ? AND name = ?').get(params.tool, params.name) as { name: string } | undefined)?.name
  }
  return confirmationNames[key]?.(db, params, body)
}

export function registerConfirmationGate(shell: BrowserShell, db: Database.Database) {
  const { app, services: { hasBrowserSession, readBrowserSession } } = shell, nativeConfirmations = new WeakMap<object, string>()
  app.addHook('preValidation', async function confirmationGatePreValidation(req, reply) {
    const key = `${req.method} ${req.routeOptions.url}`, path = req.url.split('?')[0]!, native = Boolean(req.headers['content-type']?.startsWith('application/x-www-form-urlencoded')), route = req.routeOptions.url ? confirmationRoutes[key] : undefined
    const unreachable = !req.routeOptions.url && native && req.method === 'POST' && ['PUT', 'PATCH', 'DELETE'].some(m => confirmationRouteFor(m, path))
    if (!route && !unreachable) return
    if (!hasBrowserSession(req)) {
      if (!route || (route.tier !== 3 && key !== 'POST /v1/admin/tokens/revoke-all')) return
      shell.services.authorizeAdmin(req)
      const body = req.body !== null && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body as Fields : {}
      const expected = bearerConfirmationName(db, key, req.params as Fields, body)
      if (expected === undefined) throw new ArtiumError('NOT_FOUND')
      const provided = req.headers['x-artium-confirm-name']
      if (typeof provided !== 'string' || provided !== expected) {
        throw new ArtiumError('CONFIRMATION_REQUIRED', 'Destructive action requires exact confirmation name.', 'Repeat the request with header x-artium-confirm-name set to the exact target name.')
      }
      return
    }
    const session = readBrowserSession(req); let ref: URL | undefined; try { ref = new URL(req.headers.referer ?? '') } catch {}
    const back = ref?.origin === `${req.protocol}://${req.host}` && /^\/[^/\\]/.test(ref.pathname) ? ref.pathname + ref.search : session.administrator ? '/admin' : '/account'
    const scriptRequired = () => { reply.code(409); return renderAuthPage(reply, { title: 'Page script required', mark: { icon: 'alert', tone: 'warn' }, blocks: [{ kind: 'text', parts: ['This change needs the page to finish loading. Nothing was changed. Reload the page, wait for it to finish loading, and submit it again.'] }, { kind: 'buttons', buttons: [{ label: 'Go back', tone: 'primary', href: back }] }] }, session) }
    if (!route) return scriptRequired()
    const body = req.body !== null && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body as Fields : undefined, { _confirm, _confirmName, ...input } = body ?? {}; if (body) req.body = input
    // Outside shadow an access change saves only with the fingerprint of a preview that the page script fetches, so a form posted without it cannot complete.
    if (native && isAccessChangeRoute(req.method, path) && accessModel(db) !== 'shadow' && !Object.hasOwn(input, 'accessFingerprint')) return scriptRequired()
    const name = route.tier === 3 ? confirmationNames[key]?.(db, req.params as Fields, input) : '', state = name === undefined ? 'invalid' : checkConfirmation(_confirm, session.id, req.method, path, name), typed = route.tier === 2 || _confirmName === name
    if (state === 'confirmed' && typed) { if (native) nativeConfirmations.set(req, path.startsWith('/v1/account/') ? '/account' : '/admin'); return }
    if (!native) { if (state === 'lapsed' && typed) reply.header('x-artium-confirmation', mintConfirmation(session.id, req.method, path, name!)); throw new ArtiumError('CONFIRMATION_REQUIRED') }
    if (!route.native) return scriptRequired()
    const text = (f: string) => typeof input[f] === 'string' ? input[f].slice(0, 1000) : '', carried = Object.fromEntries(route.native.flatMap(f => typeof input[f] === 'string' ? [[f, input[f]]] : []))
    return renderAuthPage(reply, { title: text('_confirmTitle') || 'Confirm this change', mark: { icon: 'alert', tone: 'warn' }, blocks: [{ kind: 'text', parts: [text('_confirmText') || 'This change takes effect as soon as you confirm it.'] }, { kind: 'form', action: path, fields: [], post: { csrf: reply.generateCsrf(), hidden: { ...carried, _confirm: mintConfirmation(session.id, req.method, path, '') } }, blocks: [{ kind: 'buttons', row: true, buttons: [{ label: 'Cancel', tone: 'ghost', href: back }, { label: text('_confirmAction') || 'Confirm', tone: 'primary' }] }] }] }, session)
  })
  app.addHook('onSend', async function confirmationGateOnSend(req, reply, payload) { const dest = nativeConfirmations.get(req); if (!dest || reply.statusCode < 200 || reply.statusCode >= 300) return payload; reply.code(303).header('location', dest); return null })
}
