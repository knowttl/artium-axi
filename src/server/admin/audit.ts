import type Database from 'better-sqlite3'
import type { BrowserShell } from '../shell.js'
import { adminAuditExportRoute, adminAuditRoute, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { diagnosticCode } from '../../shared/diagnostic.js'
import { auditOutcome } from './design/status.js'
import type { FilterSelect } from '../../views/ui.js'
import { renderPage } from './render-page.js'
import type { Audit, AuditRecord } from '../audit/audit.js'
import { settingsChangesArgumentsSchema } from '../audit/settings-diff.js'
import { parseBody, plural, stmt } from './forms.js'

const ranges = { '24h': { label: '24 h', ms: 24 * 3600_000 }, '7d': { label: '7 days', ms: 7 * 24 * 3600_000 } } as const, timeFields = ['occurred_at', 'checked_at', 'cutoff']

export function registerAuditPage(shell: BrowserShell, db: Database.Database, audit: Audit): void {
  const { app, services: { readBrowserSession, requireBrowserAdmin } } = shell
  app.get('/admin/audit', async (req, reply) => {
    requireBrowserAdmin(req, false)
    // The Time select sends range=any for Any time, so choosing it also drops the custom From and To still in the form.
    const current = readBrowserSession(req), { range: chosenRange, record: selectedId, ...given } = Object.fromEntries(Object.entries(req.query as Record<string, unknown>).filter(([, v]) => v !== ''))
    const range = chosenRange === 'any' ? undefined : chosenRange, { from: _from, to: _to, ...unbounded } = given, query = parseBody(adminAuditRoute.input, chosenRange === 'any' || chosenRange === '24h' || chosenRange === '7d' ? unbounded : given)
    if ((range !== undefined && range !== '24h' && range !== '7d' && range !== 'custom') || (selectedId !== undefined && !/^[1-9]\d{0,15}$/.test(String(selectedId)))) throw new ArtiumError('INVALID_INPUT')
    const preset = range === '24h' || range === '7d' ? ranges[range] : undefined, applied = { ...query, ...(preset ? { from: new Date(Date.now() - preset.ms).toISOString(), to: undefined } : {}) }
    const page = adminAuditRoute.response.parse(audit.query(applied)), users = stmt(db, 'SELECT id, username FROM users ORDER BY username').all() as { id: string, username: string }[]
    const distinct = (col: 'tool' | 'event' | 'outcome' | 'instance', sel?: string) => { const vals = (stmt(db, `SELECT DISTINCT ${col} AS value FROM audit WHERE ${col} IS NOT NULL ORDER BY ${col}`).all() as { value: string }[]).map(r => r.value); return sel && !vals.includes(sel) ? [...vals, sel] : vals }
    const names = new Map(users.map(u => [u.id, u.username] as const)), actor = (id: string | null) => id === null ? 'System' : names.get(id) ?? id
    const state = new URLSearchParams(Object.entries({ ...query, range }).filter(([k, v]) => v !== undefined && k !== 'cursor' && !(k === 'limit' && v === 50)).map(([k, v]) => [k, String(v)]))
    const link = (ch: Record<string, string | undefined>) => { const n = new URLSearchParams(state); for (const [k, v] of Object.entries(ch)) v === undefined ? n.delete(k) : n.set(k, v); return '/admin/audit' + (n.size ? '?' + n : '') }
    const custom = range === 'custom' || (!preset && (query.from !== undefined || query.to !== undefined))
    const select = (name: 'user' | 'tool' | 'instance' | 'event' | 'outcome' | 'errorCode', label: string, options: readonly (readonly [string, string])[]) => ({ name, label, any: `Any ${label.toLowerCase()}`, value: query[name] ?? '', options })
    const filterProps = { requestId: query.requestId ?? '', delegationId: query.delegationId ?? '', selects: [
      { name: 'range', label: 'Time', any: 'Any time', anyValue: 'any', value: preset ? String(range) : custom ? 'custom' : '', options: [['24h', `Last ${ranges['24h'].label}`], ['7d', `Last ${ranges['7d'].label}`], ['custom', 'Custom']] },
      { name: 'failed', label: 'Runs', any: 'All runs', value: query.failed ?? '', options: [['1', 'Failed runs only']] },
      select('user', 'User', users.map(u => [u.id, u.username] as const)), select('tool', 'Tool', [...new Set([...toolSchema.options, ...distinct('tool', query.tool)])].sort().map(t => [t, t] as const)), select('instance', 'Instance', distinct('instance', query.instance).map(i => [i, i] as const)),
      select('event', 'Event', distinct('event', query.event).map(e => [e, e] as const)), select('outcome', 'Outcome', distinct('outcome', query.outcome).map(o => [o, o] as const)),
      ...(query.errorCode ? [select('errorCode', 'Error code', [[query.errorCode, query.errorCode]])] : []),
    ] satisfies FilterSelect[], hidden: query.limit !== 50 ? [{ name: 'limit', value: String(query.limit) }] : [], custom: custom ? { from: query.from ?? '', to: query.to ?? '' } : null, clear: [...state.keys()].some(k => k !== 'limit') }
    const selected = selectedId === undefined ? undefined : stmt(db, 'SELECT * FROM audit WHERE id = ?').get(selectedId) as AuditRecord | undefined; if (selected) selected.error_code = diagnosticCode(selected.error_code)
    const rows = page.records.map(r => ({ href: link({ record: String(r.id), cursor: query.cursor }), current: r.id === selected?.id, time: new Date(r.occurred_at).toISOString(), event: r.event, breakGlass: r.authentication_method === 'break-glass', actor: r.user_id === null ? null : actor(r.user_id), tool: r.tool, instance: r.instance ?? null, outcome: auditOutcome(r) }))
    const settingsChanges = selected?.event === 'admin-change' && selected.arguments !== null ? settingsChangesArgumentsSchema.safeParse(JSON.parse(selected.arguments)).data?.settings : undefined, showSetting = (v: unknown) => v === null ? 'unset' : JSON.stringify(v)
    const detail = selectedId === undefined ? null : { closeHref: link({ cursor: query.cursor }), id: String(selectedId), record: selected ? (() => {
      const outcome = auditOutcome(selected), diag = selected.event === 'run-terminal' ? audit.runDiagnostic(selected.request_id) : undefined
      return { heading: `${selected.event} · ${outcome.tone === 'err' ? 'failed' : outcome.tone === 'ok' ? 'succeeded' : outcome.word}`, time: new Date(selected.occurred_at).toISOString(), number: selected.id, facts: { actor: actor(selected.user_id), tool: selected.tool ?? 'None', instance: selected.instance || null, outcome, requestId: selected.request_id, clientAddress: selected.client_address ?? 'Not recorded', signInMethod: selected.authentication_method ?? 'Not recorded', action: selected.action || null, errorCode: selected.error_code || null }, settingsChanges: (settingsChanges ?? []).map(c => ({ path: c.path.join('.'), text: 'added' in c ? [...c.added.map(i => '+ ' + showSetting(i)), ...c.removed.map(i => '- ' + showSetting(i))].join('\n') : `${showSetting(c.before)} → ${showSetting(c.after)}` })), diagnostic: diag ? JSON.stringify(diag, null, 2) : null, fields: Object.entries(selected).map(([name, value]) => ({ name, value: value === null ? null : timeFields.includes(name) ? new Date(Number(value)).toISOString() : String(value), time: timeFields.includes(name) })) }
    })() : null }
    const exports = new URLSearchParams(Object.entries(applied).filter(([k, v]) => v !== undefined && k !== 'limit' && k !== 'cursor').map(([k, v]) => [k, String(v)])), download = (fmt: 'csv' | 'jsonl') => adminAuditExportRoute.path + '?' + new URLSearchParams([...exports, ['format', fmt]])
    return renderPage(reply, 'Audit log', 'audit', { filters: filterProps, exports: { csv: download('csv'), jsonl: download('jsonl') }, rows, detail, pager: { summary: `Showing ${plural(rows.length, 'record')}`, newest: query.cursor ? link({}) : null, older: page.nextCursor ? link({ cursor: page.nextCursor }) : null } }, current, 'Sign-ins, admin changes and tool calls. Kept for 90 days.')
  })
}
