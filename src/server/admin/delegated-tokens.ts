import type Database from 'better-sqlite3'
import type { BrowserShell } from '../shell.js'
import type { Adapter } from '../adapters/types.js'
import type { BrowserSession } from '../auth/sessions.js'
import { delegatedCommands, delegationScopeWithInstanceNames, resolveDelegatedCommand } from '../auth/delegations.js'
import { instanceGranted, instanceNamedChangeable, roleModelDecides, roleModelTools, sshHostChangeable } from '../policy/policy.js'
import { delegationPaused } from '../auth/tokens.js'
import { describe } from './design/status.js'
import { groupBy, stmt } from './forms.js'
import { renderPage } from './render-page.js'
import type { AccountTokensProps } from '../../views/account-tokens.js'

type Token = { id: string, creator_id: string, label: string, scope_json: string, read_only: number, expires_at: number, revoked_at: number | null, consumed_at: number | null, single_use: number }
const tokenState = (db: Database.Database, r: Token) => r.revoked_at ? 'revoked' as const : r.expires_at <= Date.now() ? 'expired' as const : delegationPaused(db, r.creator_id) ? 'paused' as const : r.single_use && r.consumed_at ? 'used' as const : 'active' as const
const tokenRows = (db: Database.Database, userId?: string) => (userId ? stmt(db, 'SELECT * FROM delegations WHERE creator_id = ? ORDER BY created_at DESC').all(userId) : stmt(db, 'SELECT * FROM delegations ORDER BY created_at DESC').all()) as Token[]
const mapToken = (db: Database.Database, r: Token) => ({ id: r.id, label: r.label, writable: !r.read_only, singleUse: Boolean(r.single_use), expiresAt: new Date(r.expires_at).toISOString(), status: describe('token', tokenState(db, r)), revocable: !r.revoked_at, scope: delegationScopeWithInstanceNames(db, r.scope_json).tools })

/** `listed` holds `tool\0instance` for what the Account page lists, so the form offers no instance the person cannot use, such as a disabled one. */
export function accountTokens(db: Database.Database, current: BrowserSession, adapters: readonly Adapter<unknown>[], listed?: ReadonlySet<string>): AccountTokensProps {
  const settings = stmt(db, 'SELECT minting_enabled, max_lifetime_ms FROM delegation_settings WHERE id = 1').get() as { minting_enabled: number, max_lifetime_ms: number }
  const roleModel = roleModelDecides(db)
  const granted = roleModel ? roleModelTools(db, current.user_id).filter(name => (stmt(db, 'SELECT enabled FROM tools WHERE name = ?').get(name) as { enabled: number }).enabled === 1).map(name => ({ name })) : stmt(db, 'SELECT DISTINCT tools.name FROM tools JOIN role_tools ON role_tools.tool = tools.name JOIN user_roles ON user_roles.role_id = role_tools.role_id WHERE user_roles.user_id = ? AND tools.enabled = 1 ORDER BY tools.name').all(current.user_id) as { name: string }[]
  const credsByTool = granted.length ? groupBy(stmt(db, 'SELECT id, name, tool FROM credentials ORDER BY name').all() as { id: string, name: string, tool: string }[], c => c.tool) : new Map<string, { id: string, name: string, tool: string }[]>()
  const adapterMap = new Map(adapters.map(a => [a.name, a]))
  return {
    mintingEnabled: Boolean(settings.minting_enabled), maxLifetimeHours: settings.max_lifetime_ms / 3600000,
    choices: granted.flatMap(({ name }) => {
      const adapter = adapterMap.get(name as Adapter<unknown>['name']); if (!adapter) return []
      const instances = (credsByTool.get(name) ?? []).filter(i => instanceGranted(db, current.user_id, adapter.name, i.id) && (!listed || listed.has(`${name}\0${i.name}`)))
      const offered = (changes: boolean) => [...new Set(delegatedCommands(JSON.stringify({ tools: [{ tool: name }] }), false, adapter, cls => { if (!changes && cls.effect === 'write') throw new Error('read only') }).flatMap(c => { try { return [resolveDelegatedCommand(c.replace(/^(?:prepare|server-dry-run) -- /, ''), adapter)] } catch { return [] } }))].sort()
      // In the role model change commands are offered only for instances, or SSH hosts, where the creator can make a named change. Raw API picks here get read grants.
      const changeable = (id: string) => !roleModel || (name === 'ssh-axi' ? sshHostChangeable(db, current.user_id, id) : instanceNamedChangeable(db, current.user_id, adapter.name, id))
      const all = offered(true), reads = roleModel ? offered(false) : all
      const targets = name === 'ssh-axi' ? (stmt(db, 'SELECT id FROM ssh_hosts').all() as { id: string }[]).map(h => h.id) : instances.map(i => i.id)
      const commands = !roleModel || targets.some(changeable) ? all : reads
      return [{ tool: name, instances: instances.map(i => i.name), commands, instanceCommands: Object.fromEntries(instances.map(i => [i.name, changeable(i.id) ? all : reads])) }]
    }),
    tokens: tokenRows(db, current.user_id).map(r => mapToken(db, r)),
  }
}

export function registerTokenPage(shell: BrowserShell, db: Database.Database): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  app.get('/admin/tokens', async (req, reply) => {
    requireBrowserAdmin(req, false)
    const settings = stmt(db, 'SELECT minting_enabled, max_lifetime_ms, sso_window_ms FROM delegation_settings WHERE id = 1').get() as { minting_enabled: number, max_lifetime_ms: number, sso_window_ms: number }
    return renderPage(reply, 'Temporary access tokens', 'tokens', {
      csrf: reply.generateCsrf(), settings: { mintingEnabled: Boolean(settings.minting_enabled), maxLifetimeHours: settings.max_lifetime_ms / 3600000, ssoWindowDays: settings.sso_window_ms / 86400000 },
      tokens: tokenRows(db).map(r => ({ ...mapToken(db, r), creator: r.creator_id })),
    }, readBrowserSession(req))
  })
}
