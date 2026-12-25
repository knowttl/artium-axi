import { isAbsolute } from 'node:path'
import { z } from 'zod'
import { nativeSettingsSchemas, toolAllowsWrites } from '../../shared/api.js'
import inventory from '../../../tools/inventories/az-axi.json' with { type: 'json' }
import { classifyCommand } from './classify.js'
import { ArtiumError } from '../../shared/errors.js'
import { writePolicy } from './write-policy.js'
import { runnerLimits, toolPaths } from '../config.js'
import type { RunnerInput } from '../runner/input.js'
import type { SecretSource } from '../store/secret-source.js'
import { azureCredentialSchema } from './azure-tokens.js'
import { AzureTokenCache, azureCommandResources, type AzureResourcePlan } from './azure-token-cache.js'
import { loadCredentialProfile } from './credential-profile.js'
import type { Adapter, PreparedCall } from './types.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { createInventoryAdapter, indexInventory, matchPrefixRoute, memoizeParse } from './factory.js'

const settings = nativeSettingsSchemas['az-axi'].shape
export const azCredentialSchema = z.discriminatedUnion('auth', [azureCredentialSchema.options[0].extend(settings), azureCredentialSchema.options[1].extend(settings)])
export type AzCredential = z.infer<typeof azCredentialSchema>
export const azManifest = { ...inventory, ...inventory.adapterBoundary }
export const azWritePolicy = writePolicy({ unlocks: 'Reviewed Azure named writes within configured subscriptions; --execute is still required. ARM api writes need no grant here.', blocked: 'Unscoped named writes, unsupported commands, unsafe overrides, credential-returning actions and non-ARM API writes remain blocked.' })
const openPassthroughs = ['api'], writeMethods = new Set(['PUT', 'PATCH', 'POST', 'DELETE']), index = indexInventory(inventory.commands, azManifest.unsafeOverrides, azManifest.inputFileFlags)
const allowedIndex = indexInventory(inventory.commands.filter(r => r.tokenResources !== null), azManifest.unsafeOverrides, azManifest.inputFileFlags)
const blockedTokenRoutes = inventory.commands.filter(r => r.tokenResources === null).map(r => r.command.split(' ')), globalFlags = new Map(azManifest.globalFlags.map(f => [f.name, f]))
const sensitiveFlags = [...azManifest.sensitiveFlags.map(n => `--${n}`), '-q'], queryRouteWords = ['rg query', 'graph query', 'logs query', 'monitor log-analytics query'].map(c => c.split(' '))
const azureHosts: Record<string, string> = { arm: 'management.azure.com', logs: 'api.loganalytics.io', graph: 'graph.microsoft.com' }

export function azureApiUrl(target: string, resource = 'arm'): URL | undefined {
  const host = azureHosts[resource]; if (!host || !target) return
  try { const u = /^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? new URL(target) : new URL(`https://${host}/${target.replace(/^\/+/, '')}`); if (u.protocol === 'https:' && u.host === host) return u } catch { return }
}
function apiWrite(flags: Record<string, string>, pos: string[]) {
  const method = pos[0]?.toUpperCase(), target = pos[1], resource = flags.resource ?? 'arm'
  if (flags.help === 'true' || !writeMethods.has(method) || !target) return
  const url = azureApiUrl(target, resource); if (!url) return
  const seg = url.pathname.split('/').filter(Boolean).map(s => { try { return decodeURIComponent(s).toLowerCase() } catch { return s.toLowerCase() } }), [s0, s1, s2, s3] = seg, dep = s0 === 'subscriptions' ? seg.slice(s2 === 'resourcegroups' ? 4 : 2) : []
  if (method === 'POST' && (resource === 'logs' && seg.length === 4 && s0 === 'v1' && s1 === 'workspaces' && s3 === 'query' || resource === 'graph' && seg.length === 3 && s0 === 'v1.0' && s1 === 'directoryobjects' && s2 === 'getbyids'
    || resource === 'arm' && (seg.length === 3 && s0 === 'providers' && s1 === 'microsoft.resourcegraph' && s2 === 'resources' || dep.length === 5 && dep[0] === 'providers' && dep[1] === 'microsoft.resources' && dep[2] === 'deployments' && dep[4] === 'whatif'
      || seg.length >= 5 && seg.includes('microsoft.policyinsights') && seg.at(-3) === 'policystates' && seg.at(-2) === 'latest' && seg.at(-1) === 'queryresults'
      || seg.length >= 5 && seg.includes('microsoft.securityinsights') && seg.at(-3) === 'incidents' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(seg.at(-2)!) && ['alerts', 'entities'].includes(seg.at(-1)!)))) return
  return { method, target, url, resource }
}
function azWrite(route: typeof inventory.commands[number], flags: Record<string, string>, pos: string[]): PreparedCall['write'] {
  if (route.handlerCommand === 'api') {
    const req = apiWrite(flags, pos); if (!req || req.resource !== 'arm') return
    const { method, target, url } = req; if (method === 'POST') url.pathname = url.pathname.replace(/\/[^/]+\/?$/, '')
    return { operation: method, target: JSON.stringify(target), checkArgs: ['api', 'GET', target.startsWith('/') ? url.pathname + url.search : url.toString(), ...['api-version', 'query'].flatMap(n => flags[n] ? [`--${n}`, flags[n]] : []), '--full'] }
  }
  if (flags.execute !== 'true' || flags.help === 'true' || !['write', 'destructive'].includes(route.effect)) return
  flags = Object.fromEntries(Object.entries(flags).map(([n, v]) => [n, v.trim()])); flags.subscription = (flags.subscription ?? '').split(',').map(v => v.trim()).filter(Boolean).join(',')
  const hc = route.handlerCommand, enc = encodeURIComponent
  if (hc === 'tag update') { const t = (flags['resource-id'] ?? '').replace(/\/+$/, ''); return { operation: hc, target: JSON.stringify(t), checkArgs: ['api', 'GET', `${t}/providers/Microsoft.Resources/tags/default`, '--api-version', '2021-04-01', '--full'] } }
  if (hc === 'security alert update') { const t = `/subscriptions/${flags.subscription}${flags['resource-group'] === undefined ? '' : `/resourceGroups/${enc(flags['resource-group'])}`}/providers/Microsoft.Security/locations/${enc(flags.location)}/alerts/${enc(flags.name)}`; return { operation: hc, target: JSON.stringify(t), checkArgs: ['api', 'GET', t, '--api-version', '2022-01-01', '--full'] } }
  if (hc === 'network nsg rule create') { const t = `${flags.ids ?? `/subscriptions/${flags.subscription}/resourceGroups/${enc(flags['resource-group'])}/providers/Microsoft.Network/networkSecurityGroups/${enc(flags['nsg-name'])}`}/securityRules/${enc(flags.name)}`; return { operation: hc, target: JSON.stringify(t), checkArgs: ['api', 'GET', t, '--api-version', '2024-05-01', '--full'] } }
  const sel = ({ 'sentinel incident update': ['subscription', 'resource-group', 'workspace-name', 'workspace', 'name', 'incident-id', 'ids'], 'sentinel incident comment create': ['subscription', 'resource-group', 'workspace-name', 'workspace', 'incident-id', 'ids'] } as Record<string, string[]>)[hc]
  if (!sel) throw new ArtiumError('INVALID_INPUT')
  return { operation: hc, target: JSON.stringify(Object.fromEntries(['subscription', 'resource-group', 'workspace-name', 'workspace', 'name', 'incident-id', 'ids', 'nsg-name', 'location'].filter(n => flags[n] !== undefined).map(n => [n, flags[n]]))),
    checkArgs: ['sentinel', 'incident', 'show', ...sel.flatMap(n => flags[n] ? [`--${n}`, flags[n]] : []), '--full'],
    afterCheck: hc === 'sentinel incident comment create' ? "Use the returned incident id as <incident-ARM-id>, then inspect the comments before retrying: artium-axi az-axi api GET '<incident-ARM-id>/comments' --api-version 2025-09-01 --all --full" : "Use the returned incident id as <incident-ARM-id>, then inspect all incident fields before retrying: artium-axi az-axi api GET '<incident-ARM-id>' --api-version 2025-09-01 --full" }
}
function azArguments(args: readonly string[], input: RunnerInput = {}): { args: string[], invocation: NonNullable<PreparedCall['invocation']>, fileArguments: number[], resources: AzureResourcePlan, write?: PreparedCall['write'], rawEffect: 'read' | 'write', effect: 'read' | 'write' } {
  if (args.length === 1 && ['--help', '-h', '--version', '-v', '-V'].includes(args[0])) { const help = args[0].includes('help') || args[0] === '-h'; return { args: [...args], invocation: { command: help ? 'home' : 'version', help }, fileArguments: [], resources: { required: [], optional: [] }, rawEffect: 'read', effect: 'read' } }
  let leading = 0
  while (args[leading]?.startsWith('-')) {
    const tok = args[leading], name = tok.split('=')[0] === '-s' ? 'subscription' : tok.slice(2).split('=')[0], flag = globalFlags.get(name)
    if (flag?.disposition === 'unsafe override') throw new ArtiumError('FLAG_BLOCKED')
    if (!flag || name === 'help') break; leading++; if (!tok.includes('=') && (name !== 'full' || ['true', 'false'].includes(args[leading]))) leading++
  }
  if (leading) { const cmd = args.length > leading ? args.slice(leading) : ['home'], sep = cmd.indexOf('--'); cmd.splice(sep === -1 ? cmd.length : sep, 0, ...args.slice(0, leading)); return azArguments(cmd, input) }
  const matched = args.length === 0 ? allowedIndex.sorted.find(e => e.route.command === 'home') : matchPrefixRoute(allowedIndex, args)
  if (!matched) {
    if (blockedTokenRoutes.some(w => w.every((x, i) => args[i] === x))) throw new ArtiumError('FLAG_BLOCKED', `Command ${args.slice(0, 2).join(' ')} is unavailable through artium.`)
    if (args[0]?.startsWith('-')) throw unknownFlag('az-axi', 'home', args[0], Object.keys(index.byCommand.get('home')!.flags).filter(n => !index.unsafeSet.has(n)))
    throw invalidCommand('az-axi', args, allowedIndex.commands.map(r => r.command))
  }
  const route = matched.route, flags: Record<string, string> = Object.create(null), norm = [...args], fileArguments: number[] = [], pos: string[] = []
  const schema: Record<string, string | undefined> = route.flags, aliases = route.flagAliases as Record<string, string>, shorts: Record<string, string | undefined> = route.shortFlags
  for (let i = args.length === 0 ? 0 : matched.words.length; i < args.length; i++) {
    const tok = args[i]; if (tok === '--') { pos.push(...args.slice(i + 1)); break }; if (!tok.startsWith('-') || tok === '-') { pos.push(tok); continue }
    const eq = tok.indexOf('='), raw = tok.slice(tok.startsWith('--') ? 2 : 1, eq === -1 ? undefined : eq), exp = tok.startsWith('--') ? raw : shorts[raw], name = exp === undefined ? raw : aliases[exp] ?? exp
    if (index.unsafeSet.has(name)) throw new ArtiumError('FLAG_BLOCKED')
    const kind = schema[name]; if (!kind) throw new ArtiumError('INVALID_INPUT', `Unknown flag ${JSON.stringify(tok.split('=')[0]).slice(1, -1)} for az-axi ${route.command}.`, `Valid flags: ${matched.visibleFlags.map(n => `--${n}`).join(', ')}. Run artium-axi az-axi ${route.command} --help.`)
    const inline = eq === -1 ? undefined : tok.slice(eq + 1); let value: string
    if (kind === 'boolean') { value = inline ?? (['true', 'false'].includes(args[i + 1]) ? args[++i] : 'true'); if (!['true', 'false'].includes(value)) throw new ArtiumError('INVALID_INPUT') }
    else {
      const vals = inline === undefined ? [] : [inline]
      if (inline === undefined) while (args[i + 1] !== undefined && (!args[i + 1].startsWith('-') || /^-\d/.test(args[i + 1]) || index.inputFileSet.has(name) && input.files?.some(f => f.name === args[i + 1]))) { vals.push(args[++i]); if (!['list', 'literal-list'].includes(kind) || route.positionalInput) break }
      if (!vals.length || vals.some(v => !v.trim())) throw new ArtiumError('INVALID_INPUT')
      value = vals.join(',')
      if (index.inputFileSet.has(name)) { if (!input.files?.some(f => f.name === value)) throw new ArtiumError('UNSUPPORTED_INPUT'); if (inline !== undefined) { norm.splice(i, 1, `--${name}`, value); return azArguments(norm, input) } fileArguments.push(i) }
    }
    if (Object.hasOwn(flags, name)) { if (['list', 'literal-list'].includes(kind)) value = `${flags[name]},${value}`; else if (flags[name] !== value) throw new ArtiumError('INVALID_INPUT') }
    flags[name] = value
  }
  const write = azWrite(route, flags, pos), rawEffect = route.handlerCommand === 'api' && apiWrite(flags, pos) ? 'write' as const : 'read' as const
  return { args: norm, invocation: { command: route.canonicalCommand, help: flags.help === 'true' }, fileArguments, resources: azureCommandResources(route.command, flags), write, rawEffect, effect: write ? 'write' : 'read' }
}
const parseAz = memoizeParse(azArguments)

// A named write needs the tool's write switch, whether or not the request executes it.
const azLimits = (norm: ReturnType<typeof parseAz>, s: Record<string, unknown>) => { if (norm.write && !openPassthroughs.includes(norm.invocation.command) && !toolAllowsWrites('az-axi', s)) throw new ArtiumError('FLAG_BLOCKED') }
// az-axi 0.2 lets a profile without these settings write, so Artium passes the 0.1 rules explicitly wherever the vendor does not decide the scope.
const azHostedDefaults = { allowWrites: false, writeManagementGroups: [], writeTenant: false }
/**
 * Who decides which scopes a named write may change with the settings of a call. `nobody` means az-axi refuses every call, reads included.
 * Only an absent list leaves it to Azure, and only when the call's settings say the vendor decides it.
 */
export function azureWriteScope({ allowWrites, subscriptions }: Record<string, unknown>, vendorDecidesScope: boolean): 'no writes' | 'azure' | 'list' | 'nobody' {
  if (allowWrites !== true) return 'no writes'
  if (subscriptions === undefined) return vendorDecidesScope ? 'azure' : 'nobody'
  return Array.isArray(subscriptions) && subscriptions.length ? 'list' : 'nobody'
}
export function createAzAdapter(source: SecretSource, writeLog: string, cache = new AzureTokenCache(), profile = loadCredentialProfile('az-axi')): Adapter<AzCredential> {
  if (!isAbsolute(writeLog)) throw new TypeError('Native write log path must be absolute')
  return { knowsShowSecrets: profile?.knowsShowSecrets === true, ...createInventoryAdapter({
    name: 'az-axi', sendsCallerData: [], argumentDependentCommands: ['api'], index, credentialSchema: azCredentialSchema, openPassthroughs, prepareLimits: azLimits, parse: parseAz, invalidateCredential: r => { cache.replace(r.id, r.revision!) },
    sensitiveArguments: args => ({ flags: sensitiveFlags, positions: queryRouteWords.flatMap(w => { const s = args.findIndex((_, i) => w.every((x, o) => args[i + o] === x)); return s < 0 ? [] : args.map((_, i) => i).slice(s + w.length) }) }),
    rawApi: { commands: ['api'], writes: true, effect: c => c.rawEffect },
    classify(a, i) { let re: 'read' | 'write' | undefined; const r = classifyCommand(inventory.commands, (x, y) => { const c = parseAz(x, y); re = c.invocation.command === 'api' ? c.rawEffect : undefined; return c.invocation }, a, i); return re ? { ...r, effect: re } : r },
    async prepare(norm, _a, ref) {
      if (ref.tool !== 'az-axi' || !ref.revision) throw new ArtiumError('CREDENTIAL_INVALID')
      const open = openPassthroughs.includes(norm.invocation.command), namedWrite = !!norm.write && !open
      if (source.getSettings) azLimits(norm, source.getSettings(ref))
      const parsed = azCredentialSchema.safeParse(await source.getCredential(ref)); if (!parsed.success) throw new ArtiumError('CREDENTIAL_INVALID')
      const { tenantId, clientId, auth, subscriptions, managementGroup, workspaces, description, allowWrites } = parsed.data
      if (namedWrite && allowWrites !== true) throw new ArtiumError('FLAG_BLOCKED')
      const readOnly = open ? norm.rawEffect === 'read' : allowWrites !== true, cred = auth === 'secret' ? { tenantId, clientId, auth, clientSecret: parsed.data.clientSecret } : { tenantId, clientId, auth, privateKey: parsed.data.privateKey, thumbprintSha256: parsed.data.thumbprintSha256 }
      const tokens = await cache.acquire({ id: ref.id, revision: ref.revision, credential: cred, trust: source.getTrust?.(ref) }, norm.resources), holders = Object.fromEntries(Object.keys(tokens).map((r, i) => [r, `ARTIUM_SECRET_${i}`]))
      // The profile check below asks for a list wherever Azure does not decide.
      const azureDecides = azureWriteScope({ allowWrites, subscriptions }, source.vendorDecidesScope?.(ref) === true) === 'azure', scopeDefaults = azureDecides ? {} : azHostedDefaults
      const base = { subscriptions, managementGroup, workspaces, description, allowWrites, auth: 'token', tenantId }
      const injection = profile ? profile.prepare('az-axi', Object.fromEntries(Object.entries({ ...base, ...(azureDecides ? { allowWrites: undefined } : {}), ...Object.fromEntries(Object.entries(tokens).map(([r, t]) => [`${r}Token`, t!.accessToken])) }).filter(([, v]) => v !== undefined)), writeLog, readOnly, azureDecides ? { allowWrites } : {}, scopeDefaults) : {
        environment: { AZ_AXI_CONFIG: 'az-profile.json', AZ_AXI_WRITE_LOG: writeLog, AZ_AXI_READ_ONLY: String(readOnly), ...Object.fromEntries(Object.entries(tokens).map(([r, t]) => [holders[r], t!.accessToken])) },
        files: [{ name: 'az-profile.json', content: JSON.stringify({ version: 1, defaultProfile: 'artium', profiles: { artium: { ...scopeDefaults, ...base, allowWrites: allowWrites === true, ...Object.fromEntries(Object.keys(tokens).map(r => [`${r}Token`, { env: holders[r] }])) } } }) }],
      }
      return { executable: toolPaths['az-axi'], args: norm.args, invocation: norm.invocation, fileArguments: norm.fileArguments, write: norm.write, effect: open ? norm.rawEffect : undefined, ...injection,
        secrets: [...new Set([cred.auth === 'secret' ? cred.clientSecret : cred.privateKey, ...Object.values(tokens).flatMap(t => t.secrets)])], limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  }) as Adapter<AzCredential> }
}
