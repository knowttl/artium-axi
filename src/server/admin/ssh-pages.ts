import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { renderPage } from './render-page.js'

export function registerSshPages(shell: BrowserShell, authorize: (request: FastifyRequest) => string, readCredentials: () => { credentials: unknown[] }): void {
  const { app, services: { readBrowserSession } } = shell, parent = { href: '/admin/tools/ssh-axi', label: 'SSH' }
  const commonActions = [{ label: 'Execution audit', href: '/admin/ssh/audit', variant: 'secondary' as const, icon: 'list' as const }]
  // Hosts are on the SSH tool page, in the same table and sheets as every tool's instances.
  app.get('/admin/ssh', async (req, reply) => { authorize(req); return reply.redirect('/admin/tools/ssh-axi') })
  app.get('/admin/ssh/credentials', async (req, reply) => {
    authorize(req)
    return renderPage(reply, 'SSH credentials', 'sshCredentials', { csrf: reply.generateCsrf(), credentials: (readCredentials().credentials as { id: string, revision: number }[]).map(({ id, revision }) => ({ id, revision })) },
      readBrowserSession(req), undefined, [{ label: 'Hosts', href: '/admin/tools/ssh-axi', variant: 'secondary', icon: 'terminal' }, ...commonActions], undefined, parent, 'Tools')
  })
}
