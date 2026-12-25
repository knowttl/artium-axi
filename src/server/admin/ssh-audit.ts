import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { z } from 'zod'
import type { RecordedActivity } from '../audit/admin-actions.js'
import type { SshExecutionRow } from '../ssh-executions.js'
import { sshExecutionStatus } from '../../shared/ssh-execution.js'
import { describe } from './design/status.js'
import { parseBody, stmt } from './forms.js'
import { renderPage } from './render-page.js'

const streamSchema = z.object({ text: z.string().optional(), receivedBytes: z.number().optional(), retainedBytes: z.number().optional(), truncated: z.boolean().optional(), encodingLoss: z.boolean().optional(), withheld: z.boolean().optional() }).passthrough()
const executionSchema = sshExecutionStatus.extend({ account: z.string(), sudo: z.boolean(), command: z.string(), requestId: z.string(), startedAt: z.string(), finishedAt: z.string().nullable(), samples: z.string(), diagnostic: z.string().optional(), stdout: streamSchema.optional(), stderr: streamSchema.optional() })
type ConnEvent = { id: number, connection_id: string, user_id: string, family_id: string, host_id: string, sudo: number, event: string, occurred_at: number, binding: string }
type Denial = { occurred_at: number, user_id: string | null, request_id: string | null, outcome: string }
const streamProps = (s?: z.infer<typeof streamSchema>) => !s ? null : { text: s.text ?? null, counts: [`${s.receivedBytes ?? 0} bytes received`, `${s.retainedBytes ?? 0} retained`, ...(s.truncated ? ['truncated'] : []), ...(s.encodingLoss ? ['encoding loss'] : []), ...(s.withheld ? ['withheld'] : [])].join(' · ') }

export function registerSshAudit(shell: BrowserShell, db: Database.Database, authorize: (req: FastifyRequest) => string, recordRead: (req: FastifyRequest, user: string, action: RecordedActivity, target?: string) => unknown, prune: () => unknown, view: (row: SshExecutionRow, output: boolean) => unknown): void {
  const { app, services: { readBrowserSession } } = shell
  const read = (req: FastifyRequest, output: boolean, action: RecordedActivity) => {
    const user = authorize(req), { before, id } = parseBody(z.object({ before: z.coerce.number().int().positive().optional(), id: z.string().max(64).optional() }).strict(), req.query)
    prune(); recordRead(req, user, action)
    const rows = stmt(db, 'SELECT rowid AS cursor,* FROM ssh_executions WHERE (? IS NULL OR rowid<?) AND (? IS NULL OR id=?) ORDER BY rowid DESC LIMIT 51').all(before ?? null, before ?? null, id ?? null, id ?? null) as (SshExecutionRow & { cursor: number })[]
    return { executions: rows.slice(0, 50).map(r => view(r, output)), count: Math.min(50, rows.length), nextCursor: rows.length > 50 ? rows[49].cursor : null,
      connections: stmt(db, 'SELECT * FROM ssh_connection_events ORDER BY id DESC LIMIT 100').all() as ConnEvent[],
      denials: stmt(db, "SELECT occurred_at,user_id,request_id,outcome FROM audit WHERE tool='ssh-axi' AND event='denial' ORDER BY id DESC LIMIT 100").all() as Denial[] }
  }
  app.get('/v1/admin/ssh/audit', async req => read(req, true, 'ssh-audit-read'))
  app.get('/v1/admin/ssh/audit/export', async (req, reply) => reply.header('content-disposition', 'attachment; filename="ssh-executions.json"').send(read(req, false, 'ssh-audit-export')))
  app.get('/admin/ssh/audit', async (req, reply) => {
    const page = read(req, true, 'ssh-audit-read'), query = new URLSearchParams(req.query as Record<string, string>).toString(), iso = (t: number) => new Date(t).toISOString()
    return renderPage(reply, 'SSH audit', 'sshAudit', {
      executions: page.executions.map(item => { const { stdout, stderr, ...r } = executionSchema.parse(item); return { id: r.id, host: r.host, account: r.account, sudo: r.sudo, command: r.command, outcome: describe('execution', r.outcome), startedAt: r.startedAt, finishedAt: r.finishedAt, requestId: r.requestId, samples: r.samples, termination: r.termination, remoteExit: r.remoteExit !== null ? String(r.remoteExit) : r.remoteSignal ? `Signal ${r.remoteSignal}` : 'Not reported', stdout: streamProps(stdout), stderr: streamProps(stderr), diagnostic: r.diagnostic ?? null, record: JSON.stringify(r, null, 2) } }),
      older: page.nextCursor === null ? null : `/admin/ssh/audit?before=${page.nextCursor}`,
      connections: page.connections.map(e => ({ id: e.id, time: iso(e.occurred_at), event: e.event, host: e.host_id, sudo: Boolean(e.sudo), user: e.user_id, connection: e.connection_id, family: e.family_id, binding: e.binding })),
      denials: page.denials.map(d => ({ time: iso(d.occurred_at), user: d.user_id, requestId: d.request_id, outcome: d.outcome })),
    }, readBrowserSession(req), undefined, [{ label: 'Hosts', href: '/admin/tools/ssh-axi', variant: 'secondary', icon: 'terminal' }, { label: 'Export this page (metadata only)', href: `/v1/admin/ssh/audit/export${query ? `?${query}` : ''}`, variant: 'secondary', icon: 'download' }], undefined, { href: '/admin/tools/ssh-axi', label: 'SSH' }, 'Tools')
  })
}
