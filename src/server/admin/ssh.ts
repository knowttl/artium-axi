import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { sshBindingInput, sshCredentialInput, sshDeleteInput, sshGrantInput, sshHostInput, type SshAdminHost } from '../../shared/ssh-admin.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Audit } from '../audit/audit.js'
import { nextSshRevision, type SshHosts } from '../store/ssh-hosts.js'
import { copyLaterLevels } from '../store/role-access.js'
import { accessRouteContext, onAccessChange, refuseReplacedAccessRoute, type AccessReach } from './access-changes.js'
import { auditAdminChange, parseBody, stmt } from './forms.js'
import { registerSshPages } from './ssh-pages.js'

export function registerSshAdmin(shell: BrowserShell, db: Database.Database, audit: Audit, authorize: (request: FastifyRequest) => string, credentials?: SshHosts): void {
  const { app } = shell
  const expected = (table: 'ssh_hosts' | 'ssh_credentials', id: string, rev: number, create = false) => nextSshRevision(db, table, id, rev, create)
  const change = (req: FastifyRequest, action: string, targetId: string, fn: (actor: string) => unknown) => auditAdminChange(audit, authorize, req, action, targetId, actor => fn(actor), { tool: 'ssh-axi' })
  const access = accessRouteContext(shell, db, audit, authorize), hosts: AccessReach = { people: 'everyone', tools: ['ssh-axi'] }
  const readHosts = () => ({
    hosts: (stmt(db, 'SELECT id, address, port, approved_host_keys AS approvedHostKeys, allowed_addresses AS allowedAddresses, enabled, read_only AS readOnly, command_seconds AS commandSeconds, output_bytes AS outputBytes, idle_minutes AS idleMinutes, trust_verification AS independentVerification, revision FROM ssh_hosts ORDER BY id').all() as (Omit<SshAdminHost, 'enabled' | 'readOnly' | 'approvedHostKeys' | 'allowedAddresses'> & { enabled: number, readOnly: number, approvedHostKeys: string, allowedAddresses: string })[]).map(r => ({ ...r, enabled: Boolean(r.enabled), readOnly: Boolean(r.readOnly), approvedHostKeys: JSON.parse(r.approvedHostKeys) as string[], allowedAddresses: JSON.parse(r.allowedAddresses) as string[] })),
    bindings: stmt(db, 'SELECT host_id AS host, username, credential_id AS credential, revision, sudo FROM ssh_bindings ORDER BY host_id, sudo').all(),
    grants: stmt(db, 'SELECT user_id AS user, host_id AS host, shell, sudo FROM ssh_grants ORDER BY host_id, user_id').all(),
  })
  const readCredentials = () => ({ credentials: stmt(db, 'SELECT id, revision, updated_at AS updatedAt, updated_by AS updatedBy FROM ssh_credentials ORDER BY id').all() })

  app.get('/v1/admin/ssh/hosts', async req => { authorize(req); return readHosts() })
  app.get('/v1/admin/ssh/credentials', async req => { authorize(req); return readCredentials() })
  onAccessChange(access, { method: 'POST', path: '/v1/admin/ssh/hosts' }, 'ssh-host-save', async (req, _reply, save) => {
    authorize(req); const i = parseBody(sshHostInput, req.body)
    return save.adminChange(hosts, 'ssh-host-save', i.id, () => {
      const revision = expected('ssh_hosts', i.id, i.expectedRevision, true), created = !stmt(db, 'SELECT 1 FROM ssh_hosts WHERE id = ?').get(i.id)
      stmt(db, 'INSERT INTO ssh_hosts (id, address, port, approved_host_keys, allowed_addresses, enabled, revision, read_only, command_seconds, output_bytes, idle_minutes, trust_verification) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET address=excluded.address, port=excluded.port, approved_host_keys=excluded.approved_host_keys, allowed_addresses=excluded.allowed_addresses, enabled=excluded.enabled, revision=excluded.revision, read_only=excluded.read_only, command_seconds=excluded.command_seconds, output_bytes=excluded.output_bytes, idle_minutes=excluded.idle_minutes, trust_verification=excluded.trust_verification').run(i.id, i.address, i.port, JSON.stringify(i.approvedHostKeys), JSON.stringify(i.allowedAddresses), Number(i.enabled), revision, Number(i.readOnly), i.commandSeconds, i.outputBytes, i.idleMinutes, i.independentVerification)
      if (created) copyLaterLevels(db, 'ssh-axi', i.id)
      return { id: i.id, revision }
    }, { tool: 'ssh-axi' })
  })
  onAccessChange(access, { method: 'POST', path: '/v1/admin/ssh/binding' }, 'ssh-binding-save', async (req, _reply, save) => {
    authorize(req); const i = parseBody(sshBindingInput, req.body)
    return save.adminChange(hosts, 'ssh-binding-save', i.host, () => {
      expected('ssh_hosts', i.host, i.expectedRevision); if (!stmt(db, 'SELECT 1 FROM ssh_credentials WHERE id = ?').get(i.credential)) throw new ArtiumError('NOT_FOUND')
      const other = stmt(db, 'SELECT username, credential_id FROM ssh_bindings WHERE host_id = ? AND sudo != ?').get(i.host, Number(i.sudo)) as { username: string, credential_id: string } | undefined
      if (other && (other.username === i.username || other.credential_id === i.credential)) throw new ArtiumError('INVALID_INPUT', 'Ordinary and sudo bindings require distinct accounts and credentials.')
      stmt(db, 'INSERT INTO ssh_bindings (host_id, sudo, username, credential_id) VALUES (?, ?, ?, ?) ON CONFLICT(host_id, sudo) DO UPDATE SET username=excluded.username, credential_id=excluded.credential_id, revision=ssh_bindings.revision+1').run(i.host, Number(i.sudo), i.username, i.credential)
      stmt(db, 'UPDATE ssh_hosts SET revision=revision+1 WHERE id=?').run(i.host); return { id: i.host, revision: i.expectedRevision + 1 }
    }, { tool: 'ssh-axi' })
  })
  app.post('/v1/admin/ssh/grant', async req => {
    authorize(req); refuseReplacedAccessRoute(db); const i = parseBody(sshGrantInput, req.body)
    return change(req, 'ssh-grant-save', i.host, () => {
      expected('ssh_hosts', i.host, i.expectedRevision); if (!stmt(db, 'SELECT 1 FROM users WHERE id=?').get(i.user)) throw new ArtiumError('NOT_FOUND')
      stmt(db, 'INSERT INTO ssh_grants (user_id, host_id, shell, sudo) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, host_id) DO UPDATE SET shell=excluded.shell, sudo=excluded.sudo').run(i.user, i.host, Number(i.shell), Number(i.sudo))
      stmt(db, 'UPDATE ssh_hosts SET revision=revision+1 WHERE id=?').run(i.host); return { id: i.host, revision: i.expectedRevision + 1 }
    })
  })
  app.post('/v1/admin/ssh/credential', async req => { authorize(req); const { id, expectedRevision, confirm: _c, ...cred } = parseBody(sshCredentialInput, req.body); return change(req, 'ssh-credential-save', id, actor => { if (!credentials) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED'); return { id, revision: credentials.replaceCredential(id, cred, expectedRevision, actor) } }) })
  for (const kind of ['host', 'credential'] as const) onAccessChange(access, { method: 'POST', path: `/v1/admin/ssh/${kind}-delete` }, `ssh-${kind}-delete`, async (req, _reply, save) => {
    authorize(req); const i = parseBody(sshDeleteInput, req.body)
    return save.adminChange(hosts, `ssh-${kind}-delete`, i.id, () => {
      expected(kind === 'host' ? 'ssh_hosts' : 'ssh_credentials', i.id, i.expectedRevision)
      if (kind === 'host') { stmt(db, 'DELETE FROM ssh_grants WHERE host_id=?').run(i.id); stmt(db, 'DELETE FROM ssh_bindings WHERE host_id=?').run(i.id); stmt(db, 'DELETE FROM ssh_hosts WHERE id=?').run(i.id) }
      else { stmt(db, 'UPDATE ssh_hosts SET revision=revision+1 WHERE id IN (SELECT host_id FROM ssh_bindings WHERE credential_id=?)').run(i.id); stmt(db, 'DELETE FROM ssh_bindings WHERE credential_id=?').run(i.id); stmt(db, 'DELETE FROM ssh_credentials WHERE id=?').run(i.id) }
      return { deleted: true }
    }, { tool: 'ssh-axi' })
  })
  registerSshPages(shell, db, authorize, readHosts, readCredentials)
}
