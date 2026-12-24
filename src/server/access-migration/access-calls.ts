import type Database from 'better-sqlite3'
import { nativeSettingsSchemas, toolSchema, toolWriteAllowList } from '../../shared/api.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import { effectiveAccess, hasTool, namedWriteAllowed, openWriteCommands, parseRawApiRoutes, rawApiCapabilities, type InstanceAccess, type SshHostAccess } from '../policy/policy.js'
import { stmt, type ToolName } from '../store/db.js'
import type { InstanceTool } from '../store/role-access.js'

// The calls the restore procedure of proposal section 7.3 compares, answered by effectiveAccess with people's real enabled and archived states.
// A key names one call as `person\0tool\0target\0call\0detail`, as the exports of earlier releases did, so their exports stay comparable.

export const accessCalls = ['has-tool', 'see', 'read', 'change', 'raw-read', 'raw-change', 'kubernetes-session', 'shodan-stream', 'shodan-scan', 'shodan-scan-with-stream', 'shodan-write', 'shodan-export', 'ssh-list', 'ssh-connect', 'ssh-command'] as const
export type AccessCall = typeof accessCalls[number]
interface Answer { call: AccessCall; detail: string; allowed: boolean }

const collectionStream = 'OP-046'
const settingsOf = (db: Database.Database, tool: ToolName) => JSON.parse((stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string }).native_settings) as Record<string, unknown>

function instanceAnswers(db: Database.Database, tool: InstanceTool, a: InstanceAccess): Answer[] {
  const settings = settingsOf(db, tool), out: Answer[] = [{ call: 'see', detail: '', allowed: a.roleLevel !== 'none' }, { call: 'read', detail: '', allowed: a.level !== 'none' }]
  if (tool !== 'shodan-axi') {
    for (const action of (toolWriteAllowList(tool, settings) ?? ['*']).filter(op => namedWriteAllowed(tool, op, settings))) out.push({ call: 'change', detail: action, allowed: a.level === 'write' })
    for (const command of openWriteCommands[tool] ?? []) out.push({ call: 'change', detail: command, allowed: a.level === 'write' })
  }
  const raw = rawApiCapabilities[tool]
  if (raw) {
    const routes = parseRawApiRoutes((stmt(db, 'SELECT raw_api_routes FROM tools WHERE name = ?').get(tool) as { raw_api_routes: string | null }).raw_api_routes)
    for (const route of routes.get.length ? routes.get : ['*']) out.push({ call: 'raw-read', detail: route, allowed: a.rawApi.level !== 'none' })
    if (raw.writes) for (const route of routes.write.length ? routes.write : raw.openWrites ? ['*'] : []) out.push({ call: 'raw-change', detail: route, allowed: a.rawApi.level === 'write' })
  }
  if (tool === 'kubernetes-axi') for (const kind of kubernetesSessionKind.options) out.push({ call: 'kubernetes-session', detail: kind, allowed: a.kubernetesSessions!.includes(kind) })
  if (tool === 'shodan-axi') {
    const ops = a.shodanOperations!, listed = nativeSettingsSchemas['shodan-axi'].shape.allowedOperations.safeParse(settings.allowedOperations).data ?? {}
    for (const op of listed.streams ?? []) out.push({ call: 'shodan-stream', detail: op, allowed: ops.streams.includes(op) })
    for (const op of listed.scans ?? []) out.push({ call: 'shodan-scan', detail: op, allowed: ops.scans.includes(op) }, { call: 'shodan-scan-with-stream', detail: `${op}+${collectionStream}`, allowed: ops.scans.includes(op) && ops.streams.includes(collectionStream) })
    for (const op of listed.writes ?? []) out.push({ call: 'shodan-write', detail: op, allowed: ops.writes.includes(op) })
    for (const op of listed.exports ?? []) out.push({ call: 'shodan-export', detail: op, allowed: ops.exports.includes(op) })
  }
  return out
}
const sshAnswers = (a: SshHostAccess): Answer[] => [{ call: 'ssh-list', detail: 'ordinary', allowed: a.ordinary.list.allowed },
  ...(['ordinary', 'sudo'] as const).flatMap((detail): Answer[] => [{ call: 'ssh-connect', detail, allowed: a[detail].connect.allowed }, { call: 'ssh-command', detail, allowed: a[detail].command.allowed }])]

/** One call a person can make right now, as `person\0tool\0target\0call\0detail`. */
export const accessKey = (r: { person: string; tool: ToolName; target: string | null; call: AccessCall; detail: string }) => [r.person, r.tool, r.target ?? '', r.call, r.detail].join('\0')
const byCodeUnits = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0

/** Every call each person can make right now, sorted. */
export function allowedAccessKeys(db: Database.Database, environment: NodeJS.ProcessEnv): string[] {
  const people = (stmt(db, 'SELECT id FROM users ORDER BY id').all() as { id: string }[]).map(p => p.id), keys: string[] = []
  const instances = stmt(db, "SELECT tool, id FROM credentials WHERE tool != 'ssh-axi' ORDER BY tool, id").all() as { tool: InstanceTool; id: string }[], hosts = (stmt(db, 'SELECT id FROM ssh_hosts ORDER BY id').all() as { id: string }[]).map(h => h.id)
  for (const person of people) {
    const add = (tool: ToolName, target: string | null, answers: readonly Answer[]) => { for (const a of answers) if (a.allowed) keys.push(accessKey({ person, tool, target, call: a.call, detail: a.detail })) }
    for (const tool of toolSchema.options) add(tool, null, [{ call: 'has-tool', detail: '', allowed: hasTool(db, person, tool) }])
    for (const { tool, id } of instances) { const a = effectiveAccess(db, person, tool, id, environment); if (a) add(tool, id, instanceAnswers(db, tool, a)) }
    for (const id of hosts) { const a = effectiveAccess(db, person, 'ssh-axi', id, environment); if (a) add('ssh-axi', id, sshAnswers(a)) }
  }
  return [...new Set(keys)].sort(byCodeUnits)
}
