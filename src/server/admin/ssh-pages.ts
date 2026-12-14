import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import type { SshAdminHost } from '../../shared/ssh-admin.js'
import { stmt } from './forms.js'
import { renderPage } from './render-page.js'

export function registerSshPages(shell: BrowserShell, db: Database.Database, authorize: (request: FastifyRequest) => string, readHosts: () => { hosts: SshAdminHost[], bindings: unknown[], grants: unknown[] }, readCredentials: () => { credentials: unknown[] }): void {
  const { app, services: { readBrowserSession } } = shell, parent = { href: '/admin/tools/ssh-axi', label: 'SSH' }
  const commonActions = [{ label: 'Execution audit', href: '/admin/ssh/audit', variant: 'secondary' as const, icon: 'list' as const }, { label: 'Tool access', href: '/admin/tools/ssh-axi', variant: 'secondary' as const, icon: 'sliders' as const }]
  app.get('/admin/ssh', async (req, reply) => {
    authorize(req)
    const data = readHosts(), users = stmt(db, 'SELECT id, username FROM users WHERE archived_at IS NULL ORDER BY username').all() as { id: string, username: string }[], names = new Map(users.map(u => [u.id, u.username]))
    return renderPage(reply, 'SSH hosts', 'sshHosts', {
      csrf: reply.generateCsrf(), intro: 'Verify server public keys through an independent trusted route before registration. Ordinary and sudo bindings require different accounts and credentials. Execution requires a writable host and current caller grants; the tool write switch does not gate it. Changing policy or grants fences connections and interrupts active commands; inspect remote state before preparing another uncertain command.',
      hosts: data.hosts.map(h => ({ id: h.id, revision: h.revision, address: h.address, port: h.port, approvedHostKeys: JSON.stringify(h.approvedHostKeys), allowedAddresses: JSON.stringify(h.allowedAddresses), independentVerification: h.independentVerification ?? '', enabled: h.enabled, readOnly: h.readOnly, commandSeconds: h.commandSeconds, outputBytes: h.outputBytes, idleMinutes: h.idleMinutes })),
      credentials: (readCredentials().credentials as { id: string }[]).map(r => r.id), users,
      bindings: (data.bindings as { host: string, sudo: number, username: string, credential: string, revision: number }[]).map(b => ({ ...b, sudo: Boolean(b.sudo) })),
      grants: (data.grants as { user: string, host: string, shell: number, sudo: number }[]).map(g => ({ host: g.host, user: g.user, username: names.get(g.user) ?? null, shell: Boolean(g.shell), sudo: Boolean(g.sudo) })),
    }, readBrowserSession(req), undefined, [{ label: 'Encrypted credentials', href: '/admin/ssh/credentials', variant: 'secondary', icon: 'key' }, ...commonActions], undefined, parent, 'Tools')
  })
  app.get('/admin/ssh/credentials', async (req, reply) => {
    authorize(req)
    return renderPage(reply, 'SSH credentials', 'sshCredentials', { csrf: reply.generateCsrf(), credentials: (readCredentials().credentials as { id: string, revision: number }[]).map(({ id, revision }) => ({ id, revision })) },
      readBrowserSession(req), undefined, [{ label: 'Hosts, bindings and grants', href: '/admin/ssh', variant: 'secondary', icon: 'terminal' }, ...commonActions], undefined, parent, 'Tools')
  })
}
