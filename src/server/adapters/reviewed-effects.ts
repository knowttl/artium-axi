import { toolSchema } from '../../shared/api.js'
import { mgReadCommands, mgWriteCommands, vectraReadCommands, vectraWriteCommands } from './reviewed-reads.js'

/** Inventory effect labels that fix a command's effect without looking at the call. `blocked` commands are refused, which counts as a write. */
export const readEffectLabels: readonly string[] = ['read', 'local']
export const writeEffectLabels: readonly string[] = ['write', 'configuration-write', 'passthrough-write', 'destructive', 'blocked']

/** Tools whose inventory carries no effect labels, with the reviewed read and write sets that label every command instead. */
export const reviewedEffectSets: Readonly<Record<string, { reads: ReadonlySet<string>; writes: ReadonlySet<string> }>> = {
  'mg-axi': { reads: mgReadCommands, writes: mgWriteCommands },
  'vectra-axi': { reads: vectraReadCommands, writes: vectraWriteCommands },
}
/** Tools with no write path at all, so every command is a read. */
export const readOnlyTools: Readonly<Record<string, string>> = {
  'ldap-axi': 'The pinned ldap-axi has no write path (adapterBoundary.nativeWrites is "read-only upstream design"), and the adapter labels every command read.',
}

/** Commands whose effect is decided per call rather than by their label, keyed "tool command", each with the reviewed reason. */
export const perCallEffects: Readonly<Record<string, string>> = {
  'az-axi api': 'Raw Azure request to the ARM, logs or graph resource: GET and HEAD are reads, and so are six POST lookups (Log Analytics query, Graph getByIds, Resource Graph, deployment what-if, policy state results and Sentinel incident alerts or entities). Any other method is a write (apiWrite in az.ts).',
  'ha-axi api': 'Raw REST passthrough: the method decides, and a write needs a write grant (openPassthroughs).',
  'ha-axi ws': 'Raw WebSocket passthrough: the listed read message types are reads, every other type is a write (openPassthroughs).',
  'technitium-axi dns-client resolve': 'A resolve is a read unless its arguments ask the server to change state (argumentDependentCommands).',
  'gitea-axi issue download': 'A download, refused on ordinary runs and served only by the authenticated download route.',
  'gitea-axi pr download': 'A download, refused on ordinary runs and served only by the authenticated download route.',
  'gitea-axi release download': 'A download, refused on ordinary runs and served only by the authenticated download route.',
  'mg-axi mail attachment save': 'A download, refused on ordinary runs and served only by the authenticated download route.',
  'mg-axi mail message export': 'A download, refused on ordinary runs and served only by the authenticated download route.',
  'shodan-axi radar': 'A hosted Shodan stream, offered at Read only and limited by the stream operation list in effectiveAccess.',
  'shodan-axi stream': 'A hosted Shodan stream, offered at Read only and limited by the stream operation list in effectiveAccess.',
  'shodan-axi threatnet events': 'A hosted Shodan stream, offered at Read only and limited by the stream operation list in effectiveAccess.',
  'shodan-axi threatnet backscatter': 'A hosted Shodan stream, offered at Read only and limited by the stream operation list in effectiveAccess.',
  'shodan-axi threatnet ssh': 'A hosted Shodan stream, offered at Read only and limited by the stream operation list in effectiveAccess.',
}
/**
 * Commands labelled read although they send caller data to the vendor, keyed "tool command", each with the reviewed reason.
 * Any other read in an adapter's sendsCallerData list fails the coverage check.
 */
export const callerDataReads: Readonly<Record<string, string>> = {
  'hybrid-axi quick-scan file': 'Owner decision: Read only roles keep quick scans. They submit a sample for analysis and change nothing the tool manages.',
  'hybrid-axi quick-scan url': 'Owner decision: Read only roles keep quick scans. They submit a URL for analysis and change nothing the tool manages.',
}

/**
 * Commands whose label and the adapter's classify answer for the bare command differ on purpose, keyed "tool command", each with the reviewed reason.
 * Commands decided per call, or listed in the adapter's argumentDependentCommands, are not compared.
 */
export const classifiedDifferently: Readonly<Record<string, string>> = {
  'kubernetes-axi preview': 'Labelled read, but classify treats every workflow as a write, so a Read only role cannot open a saved preview. Relabelling would widen access, so it waits for an owner decision.',
}

type Route = { command: string; effect?: string; canonicalCommand?: string }
const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands', 'hostedRoutes'] as const
/** One tool's inventoried routes by section. `hostedRoutes` holds the routes Artium serves itself, such as the Proxmox stream limits and protected results. */
export type EffectManifest = { [section in typeof sections[number]]?: readonly Route[] }
/** What the check needs from an adapter. */
export interface EffectAdapter { name: string; sendsCallerData: readonly string[]; argumentDependentCommands: readonly string[] | 'all'; classify(args: readonly string[]): { command: string; effect: 'read' | 'write' } }
const labelled = (effect: string | undefined) => effect === undefined ? undefined : readEffectLabels.includes(effect) ? 'read' : writeEffectLabels.includes(effect) ? 'write' : undefined

/**
 * Every problem with the reviewed effects of the inventoried commands, as "tool command: problem".
 * A command needs a reviewed read or write effect, or a reviewed reason to decide it per call, and an adapter's classify answer must match that effect.
 * Every reviewed entry must name a known tool and, for a tool in `manifests`, an inventoried command, and a reviewed caller-data read must still send caller data.
 */
export function unresolvedCommandEffects(manifests: Readonly<Record<string, EffectManifest>>, adapters: readonly EffectAdapter[] = [], effectSets = reviewedEffectSets, knownTools: readonly string[] = toolSchema.options): string[] {
  const problems: string[] = [], seen = new Set<string>(), adapterOf = new Map(adapters.map(a => [a.name, a]))
  for (const [tool, manifest] of Object.entries(manifests)) for (const section of sections) for (const { command, effect, canonicalCommand } of manifest[section] ?? []) {
    const key = `${tool} ${command}`, sets = effectSets[tool], adapter = adapterOf.get(tool); seen.add(key)
    if (sets && perCallEffects[key] && (sets.reads.has(command) || sets.writes.has(command))) { problems.push(`${key}: decided per call and also in a reviewed set`); continue }
    const differs = classifiedDifferently[key], neverCompared = `${key}: reviewed as classified differently but decided per call, so never compared`
    if (perCallEffects[key]) { if (differs) problems.push(neverCompared); continue }
    if (sets && sets.reads.has(command) && sets.writes.has(command)) { problems.push(`${key}: in both the reviewed read and write sets`); continue }
    if (readOnlyTools[tool] && labelled(effect) === 'write') { problems.push(`${key}: labelled ${JSON.stringify(effect)} in a tool reviewed as read only`); continue }
    const resolved = readOnlyTools[tool] ? 'read' : sets ? sets.reads.has(command) ? 'read' : sets.writes.has(command) ? 'write' : undefined : labelled(effect)
    if (!resolved) { problems.push(`${key}: no read or write effect${effect === undefined ? '' : ` for label ${JSON.stringify(effect)}`} and no per-call reason`); continue }
    if (resolved === 'read' && adapter?.sendsCallerData.includes(command) && !callerDataReads[key]) problems.push(`${key}: labelled read but sends caller data, with no reviewed reason`)
    if (resolved !== 'read' && callerDataReads[key]) problems.push(`${key}: reviewed as a caller-data read but labelled write`)
    if (!adapter) continue
    const dependent = adapter.argumentDependentCommands
    if (dependent === 'all' || dependent.includes(command)) { if (differs) problems.push(neverCompared); continue }
    let classified: string
    try { const c = adapter.classify(command.split(' ')); classified = c.command === (canonicalCommand ?? (command || 'home')) ? c.effect : `${c.effect} as ${c.command}` } catch (e) { classified = `an error (${e instanceof Error ? e.message : String(e)})` }
    if (differs && !classified.startsWith('an error (')) { if (classified === resolved) problems.push(`${key}: reviewed as classified differently but classified as labelled`) }
    else if (classified !== resolved) problems.push(`${key}: labelled ${resolved} but classified ${classified}`)
  }
  const reviewedKeys = [...Object.keys(perCallEffects), ...Object.keys(callerDataReads), ...Object.keys(classifiedDifferently), ...Object.entries(effectSets).flatMap(([tool, { reads, writes }]) => [...reads, ...writes].map(c => `${tool} ${c}`))]
  for (const key of reviewedKeys) if (Object.hasOwn(manifests, key.split(' ')[0]!) && !seen.has(key)) problems.push(`${key}: reviewed but not inventoried`)
  for (const tool of new Set([...reviewedKeys.map(k => k.split(' ')[0]!), ...Object.keys(readOnlyTools), ...Object.keys(effectSets)])) if (!knownTools.includes(tool)) problems.push(`${tool}: a reviewed entry names an unknown tool`)
  for (const key of Object.keys(callerDataReads)) { const [tool] = key.split(' '), adapter = adapterOf.get(tool!); if (adapter && !adapter.sendsCallerData.includes(key.slice(tool!.length + 1))) problems.push(`${key}: reviewed as a caller-data read but the adapter no longer sends caller data`) }
  return problems
}
