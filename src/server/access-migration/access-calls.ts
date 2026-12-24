import type Database from 'better-sqlite3'
import { falconRtrSettingsSchema, nativeSettingsSchemas, toolSchema, toolWriteAllowList } from '../../shared/api.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { awxCommandLimits } from '../adapters/awx.js'
import { effectiveAccess, hasTool, namedWriteAllowed, openWriteCommands, parseRawApiRoutes, rawApiCapabilities, shodanOperationsAllowed, type InstanceAccess, type SshHostAccess } from '../policy/policy.js'
import { keepsStoredSettings, protectedCommandsRunning, rtrCommands, toolSettings, toolSettingsSnapshot, type ToolSettings } from '../policy/tool-settings.js'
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

/**
 * The switches a change can need besides the write switch and allow-list, each under its own detail with the words a review line uses.
 * An export from an earlier release names an operation without saying whether such a switch let it run, so the switch has a key of its own that those exports lack.
 */
export const changeSwitches = {
  'switch:deletes': 'changes that need Allow deletes', 'switch:security-administration': 'changes that need Allow security administration',
  'switch:credential-commands': 'changes that handle credentials', 'switch:credential-commands-security-administration': 'credential changes that need Allow security administration',
  'switch:second-list': 'changes on both of its write lists', 'switch:pack-security': 'changes in the security pack', 'switch:pack-mail': 'changes in the mail pack',
  'switch:token-acquisition': 'token acquisition', 'switch:bulk-deletion': 'bulk deletion',
  'switch:sessions': 'streams with their limits set', 'switch:scans': 'scans with their limits set', 'switch:writes': 'changes with their limits set', 'switch:exports': 'exports with their limits set',
} as const
type ChangeSwitch = keyof typeof changeSwitches

const listed = (settings: ToolSettings, key: string) => settings[key] as { allowWrites?: boolean; allowDeletes?: boolean; operations?: readonly string[] } | undefined
const mgPacks: Record<string, 'security' | 'mail' | undefined> = toolManifests['mg-axi'].adapterBoundary.commandPacks as Record<string, 'security' | 'mail'>
/** Whether a named change passes the tool's write switch and allow-list, and the switch it also needs, if any and if that lets it run. */
function namedChange(tool: NamedChangeTool, operation: string, settings: ToolSettings): { runs: boolean; needs?: ChangeSwitch } {
  const allowed = namedWriteAllowed(tool, operation, settings), also = (runs: boolean, needs: ChangeSwitch) => ({ runs: allowed && runs, needs }), second = listed(settings, 'writes')
  if (tool === 'proxmox-axi') return also(!!second?.operations?.includes(operation), 'switch:second-list')
  if (tool === 'technitium-axi') return also(second?.allowWrites === true && !!second.operations?.includes(operation), 'switch:second-list')
  if (tool === 'beyondtrust-axi' && operation.split('.').includes('delete')) return also(second?.allowDeletes === true, 'switch:deletes')
  if (tool === 'mg-axi') { const pack = mgPacks[operation.replaceAll('.', ' ')]; if (pack) return also(Array.isArray(settings.enabledPacks) && settings.enabledPacks.includes(pack), `switch:pack-${pack}`) }
  return { runs: allowed }
}
const awxSwitches = { allowDeletes: 'deletes', allowSecurityAdministration: 'security-administration' } as const
const awxPasses = (command: string, settings: Record<string, unknown>) => { try { awxCommandLimits(command, settings); return true } catch { return false } }
/** The switches each AWX write command needs besides Allow writes, asked of AWX's own rule by turning one off at a time. */
const awxNeeds = (command: string) => (Object.keys(awxSwitches) as (keyof typeof awxSwitches)[]).filter(k => !awxPasses(command, { allowDeletes: true, allowSecurityAdministration: true, [k]: false })).map(k => awxSwitches[k])
let awxWrites: { command: string; kept: boolean; needs: ReturnType<typeof awxNeeds> }[] | undefined
const awxWriteCommands = () => awxWrites ??= toolManifests['awx-axi'].commands.filter(c => c.effect === 'write' || c.effect === 'configuration-write').map(({ command }) => ({ command, kept: keepsStoredSettings('awx-axi', command), needs: awxNeeds(command) }))
/** Falcon runs `rtr run` only with RTR on, and only the commands in its list. A list that is not set allows them all. */
function rtrChanges(settings: ToolSettings): string[] {
  const rtr = falconRtrSettingsSchema.safeParse(settings.rtr).data
  return rtr?.enabled ? (rtr.commands ?? rtrCommands).map(c => `rtr run ${c}`) : []
}
/** The changes that pass the tool's limits: its operations, or `*` for a tool with no operations list, and each switch that lets some of them run. */
function namedChanges(db: Database.Database, tool: NamedChangeTool): string[] {
  const settingsFor = toolSettingsSnapshot(db, tool), ordinary = settingsFor([]), operations = toolWriteAllowList(tool, ordinary), switches = new Set<ChangeSwitch>()
  if (operations) {
    const running = operations.filter(op => {
      const by = protectedCommandsRunning(tool, op), { runs, needs } = namedChange(tool, op, settingsFor(by))
      if (runs && by.length) switches.add('switch:credential-commands')
      if (runs && needs) switches.add(needs)
      return runs
    })
    return [...running, ...tool === 'falcon-axi' && running.includes('rtr run') ? rtrChanges(ordinary) : [], ...switches]
  }
  if (tool === 'awx-axi') for (const { command, kept, needs } of awxWriteCommands()) {
    const settings = settingsFor([command]); if (!namedWriteAllowed(tool, '*', settings) || !awxPasses(command, settings)) continue
    if (kept) switches.add(needs.includes('security-administration') ? 'switch:credential-commands-security-administration' : 'switch:credential-commands')
    for (const need of kept ? [] : needs) switches.add(`switch:${need}`)
  }
  const allowed = namedWriteAllowed(tool, '*', ordinary)
  if (tool === 'kubernetes-axi' && allowed) for (const [key, name] of [['acquireCredential', 'switch:token-acquisition'], ['collectionDelete', 'switch:bulk-deletion']] as const) if (ordinary[key] === true) switches.add(name)
  return [...allowed ? ['*'] : [], ...switches]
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
    for (const [kind, block] of [['streams', 'sessions'], ['scans', 'scans'], ['writes', 'writes'], ['exports', 'exports']] as const) out.push({ call: 'change', detail: `switch:${block}`, allowed: (lists[kind] ?? []).some(op => runs(kind, op)) })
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
