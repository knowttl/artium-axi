import type Database from 'better-sqlite3'
import { nativeSettingsSchemas, toolSchema, toolWriteAllowList } from '../../shared/api.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { settingsKeptTools } from '../policy/credential-commands.js'
import { effectiveAccess, hasTool, namedWriteAllowed, openWriteCommands, parseRawApiRoutes, rawApiCapabilities, shodanOperationsAllowed, type InstanceAccess, type SshHostAccess } from '../policy/policy.js'
import { protectedCommandsOf, protectedCommandsRunning, toolSettings, type ToolSettings } from '../policy/tool-settings.js'
import { stmt, type ToolName } from '../store/db.js'
import type { InstanceTool } from '../store/role-access.js'

// The calls the restore procedure of proposal section 7.3 compares, answered by effectiveAccess with people's real enabled and archived states.
// Every answer uses the settings a run of that call gets, so a command that keeps its stored settings with "Restrict commands" off is answered from those.
// A key names one call as `person\0tool\0target\0call\0detail`, as the exports of earlier releases did, so their exports stay comparable.

export const accessCalls = ['has-tool', 'see', 'read', 'change', 'raw-read', 'raw-change', 'kubernetes-session', 'shodan-stream', 'shodan-scan', 'shodan-scan-with-stream', 'shodan-write', 'shodan-export', 'ssh-list', 'ssh-connect', 'ssh-command'] as const
export type AccessCall = typeof accessCalls[number]
interface Answer { call: AccessCall; detail: string; allowed: boolean }

const collectionStream = 'OP-046'
type NamedChangeTool = Exclude<InstanceTool, 'shodan-axi'>

const listed = (settings: ToolSettings, key: string) => settings[key] as { allowWrites?: boolean; operations?: readonly string[] } | undefined
const mgPacks: Record<string, string | undefined> = toolManifests['mg-axi'].adapterBoundary.commandPacks
const awxSecurity = new Set(toolManifests['awx-axi'].commands.filter(c => 'securityAdministration' in c && c.securityAdministration).map(c => c.command))
/** Whether a run of the named change passes the tool's limits: its write switch and allow-list, and the second list or command pack some tools also need. */
function namedChangeRuns(db: Database.Database, tool: NamedChangeTool, operation: string): boolean {
  const settings = toolSettings(db, tool, protectedCommandsRunning(tool, operation)).native
  if (!namedWriteAllowed(tool, operation, settings)) return false
  if (tool === 'proxmox-axi') return !!listed(settings, 'writes')?.operations?.includes(operation)
  if (tool === 'technitium-axi') return listed(settings, 'writes')?.allowWrites === true && !!listed(settings, 'writes')?.operations?.includes(operation)
  if (tool === 'mg-axi') { const pack = mgPacks[operation.replaceAll('.', ' ')]; return !pack || (Array.isArray(settings.enabledPacks) && settings.enabledPacks.includes(pack)) }
  return true
}
/** The named changes that pass the tool's limits. A tool with no operations list has `*`, and each command that keeps its stored settings under its own name, because `*` does not say whether those run. */
function namedChanges(db: Database.Database, tool: NamedChangeTool): string[] {
  const operations = toolWriteAllowList(tool, toolSettings(db, tool).native)
  if (operations) return operations.filter(op => namedChangeRuns(db, tool, op))
  const kept = settingsKeptTools[tool] ? [] : protectedCommandsOf(tool).filter(c => {
    const settings = toolSettings(db, tool, [c]).native
    return namedWriteAllowed(tool, '*', settings) && (tool !== 'awx-axi' || !awxSecurity.has(c) || settings.allowSecurityAdministration === true)
  })
  return [...namedWriteAllowed(tool, '*', toolSettings(db, tool).native) ? ['*'] : [], ...kept]
}

function instanceAnswers(db: Database.Database, tool: InstanceTool, a: InstanceAccess, changes: readonly string[]): Answer[] {
  const applied = toolSettings(db, tool), settings = applied.native, out: Answer[] = [{ call: 'see', detail: '', allowed: a.roleLevel !== 'none' }, { call: 'read', detail: '', allowed: a.level !== 'none' }]
  if (tool !== 'shodan-axi') {
    for (const action of changes) out.push({ call: 'change', detail: action, allowed: a.level === 'write' })
    for (const command of openWriteCommands[tool] ?? []) out.push({ call: 'change', detail: command, allowed: a.level === 'write' })
  }
  const raw = rawApiCapabilities[tool]
  if (raw) {
    const routes = parseRawApiRoutes(applied.rawApiRoutes)
    for (const route of routes.get.length ? routes.get : ['*']) out.push({ call: 'raw-read', detail: route, allowed: a.rawApi.level !== 'none' })
    if (raw.writes) for (const route of routes.write.length ? routes.write : raw.openWrites ? ['*'] : []) out.push({ call: 'raw-change', detail: route, allowed: a.rawApi.level === 'write' })
  }
  if (tool === 'kubernetes-axi') for (const kind of kubernetesSessionKind.options) out.push({ call: 'kubernetes-session', detail: kind, allowed: a.kubernetesSessions!.includes(kind) })
  if (tool === 'shodan-axi') {
    const ops = a.shodanOperations!, lists = nativeSettingsSchemas['shodan-axi'].shape.allowedOperations.safeParse(settings.allowedOperations).data ?? {}
    const runs = (kind: keyof typeof ops, op: string) => ops[kind].includes(op) && shodanOperationsAllowed(settings, kind, [op])
    for (const op of lists.streams ?? []) out.push({ call: 'shodan-stream', detail: op, allowed: runs('streams', op) })
    for (const op of lists.scans ?? []) out.push({ call: 'shodan-scan', detail: op, allowed: runs('scans', op) }, { call: 'shodan-scan-with-stream', detail: `${op}+${collectionStream}`, allowed: runs('scans', op) && runs('streams', collectionStream) })
    for (const op of lists.writes ?? []) out.push({ call: 'shodan-write', detail: op, allowed: runs('writes', op) })
    for (const op of lists.exports ?? []) out.push({ call: 'shodan-export', detail: op, allowed: runs('exports', op) })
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
  // The tool's limits are the same for every person and instance, so each tool's changes are worked out once.
  const changes = new Map([...new Set(instances.map(i => i.tool))].map(tool => [tool, tool === 'shodan-axi' ? [] : namedChanges(db, tool)]))
  for (const person of people) {
    const add = (tool: ToolName, target: string | null, answers: readonly Answer[]) => { for (const a of answers) if (a.allowed) keys.push(accessKey({ person, tool, target, call: a.call, detail: a.detail })) }
    for (const tool of toolSchema.options) add(tool, null, [{ call: 'has-tool', detail: '', allowed: hasTool(db, person, tool) }])
    for (const { tool, id } of instances) { const a = effectiveAccess(db, person, tool, id, environment); if (a) add(tool, id, instanceAnswers(db, tool, a, changes.get(tool)!)) }
    for (const id of hosts) { const a = effectiveAccess(db, person, 'ssh-axi', id, environment); if (a) add('ssh-axi', id, sshAnswers(a)) }
  }
  return [...new Set(keys)].sort(byCodeUnits)
}
