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
  'az-axi api': 'Raw ARM request: GET and HEAD are reads, any other method is a write (argumentDependentCommands).',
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

type Route = { command: string; effect?: string }
export type EffectManifest = { [section in 'commands' | 'writeCommands' | 'workflows' | 'managedCommands' | 'streamCommands']?: readonly Route[] }
const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const

/** Every inventoried command with no reviewed read or write effect and no reviewed reason for deciding it per call, as "tool command: problem". */
export function unresolvedCommandEffects(manifests: Readonly<Record<string, EffectManifest>>, sendsCallerData: Readonly<Record<string, readonly string[]>> = {}, effectSets = reviewedEffectSets): string[] {
  const problems: string[] = [], seen = new Set<string>()
  const labelled = (effect: string | undefined) => effect === undefined ? undefined : readEffectLabels.includes(effect) ? 'read' : writeEffectLabels.includes(effect) ? 'write' : undefined
  for (const [tool, manifest] of Object.entries(manifests)) for (const section of sections) for (const { command, effect } of manifest[section] ?? []) {
    const key = `${tool} ${command}`, sets = effectSets[tool]; seen.add(key)
    if (perCallEffects[key]) continue
    if (sets && sets.reads.has(command) && sets.writes.has(command)) { problems.push(`${key}: in both the reviewed read and write sets`); continue }
    const resolved = readOnlyTools[tool] ? 'read' : sets ? sets.reads.has(command) ? 'read' : sets.writes.has(command) ? 'write' : undefined : labelled(effect)
    if (!resolved) problems.push(`${key}: no read or write effect${effect === undefined ? '' : ` for label ${JSON.stringify(effect)}`} and no per-call reason`)
    else if (resolved === 'read' && sendsCallerData[tool]?.includes(command) && !callerDataReads[key]) problems.push(`${key}: labelled read but sends caller data, with no reviewed reason`)
  }
  const reviewedKeys = [...Object.keys(perCallEffects), ...Object.keys(callerDataReads), ...Object.entries(effectSets).flatMap(([tool, { reads, writes }]) => [...reads, ...writes].map(c => `${tool} ${c}`))]
  for (const key of reviewedKeys) if (Object.hasOwn(manifests, key.split(' ')[0]) && !seen.has(key)) problems.push(`${key}: reviewed but not inventoried`)
  return problems
}
