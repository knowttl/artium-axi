import inventory from '../../../tools/inventories/ado-axi.json' with { type: 'json' }
import { classifyCommand } from './classify.js'
import { toolAllowsWrites } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { writePolicy } from './write-policy.js'
import { adoPathPrefix, runnerLimits, toolPaths } from '../config.js'
import type { RunnerInput } from '../runner/input.js'
import type { SecretSource } from '../store/secret-source.js'
import { CredentialProfile } from './credential-profile.js'
import { AzureTokenCache } from './azure-token-cache.js'
import type { Adapter, PreparedCall } from './types.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { checkAdoApiWrite, normalizeAdoApiPath } from './ado-api.js'
import { adoArtifactBridge } from './ado-artifact.js'
import { createInventoryAdapter, indexInventory, loadCheckedCredential, memoizeParse } from './factory.js'

export const adoManifest = { ...inventory, ...inventory.adapterBoundary }, adoWritePolicy = writePolicy({ unlocks: 'Reviewed work-item (including delete/destroy and link removal), pull-request, pipeline, repository, policy and ref writes with host classification and journaling. Raw api writes need no grant here.', blocked: 'Raw api writes require a bounded JSON body. Configuration overrides and unsupported commands remain blocked.' })
const openPassthroughs = ['api'], index = indexInventory(inventory.commands, adoManifest.unsafeOverrides), visibleAllFlags = Object.keys(index.allFlags).filter(n => !index.unsafeSet.has(n))
const sortedCandidates = inventory.commands.flatMap(route => [route.command, ...route.aliases].map(command => ({ route, command, words: command.split(' ') }))).sort((a, b) => b.command.length - a.command.length), allCandidateCommands = sortedCandidates.map(c => c.command)
const sensitiveFlags = ['--body', '--description', '--title', '--set', '--query', '--comment', '--content', '--definition', '--policy-json', '--artifacts', '--source-url']
export const adoProfile = new CredentialProfile({ type: 'object', additionalProperties: false, required: ['org', 'auth'], properties: {
  org: { type: 'string', format: 'ado-org', title: 'Organization', description: 'Azure DevOps organization name or organization-root URL.' }, project: { type: 'string', minLength: 1, title: 'Default project' },
  auth: { enum: ['pat', 'client-secret'], title: 'Authentication' }, token: { type: 'string', 'x-secret': true, title: 'Personal access token' }, tenantId: { type: 'string', format: 'uuid', title: 'Tenant ID' },
  clientId: { type: 'string', format: 'uuid', title: 'Client ID' }, clientSecret: { type: 'string', 'x-secret': true, title: 'Client secret' }, allowWrites: { type: 'boolean' },
}, oneOf: [{ properties: { auth: { const: 'pat' } }, required: ['token'], not: { anyOf: [{ required: ['tenantId'] }, { required: ['clientId'] }, { required: ['clientSecret'] }] } }, { properties: { auth: { const: 'client-secret' } }, required: ['tenantId', 'clientId', 'clientSecret'], not: { required: ['token'] } }] }, 'ado-axi')
export const adoCredentialSchema = adoProfile.credentialSchema

const adoArguments = memoizeParse((args: readonly string[], input: RunnerInput = {}) => {
  if (input.stdin !== undefined || input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (args.some(t => /^--(?:org|profile|config)(?:=|$)/.test(t))) throw new ArtiumError('FLAG_BLOCKED')
  const flags = new Map<string, string>(), pos: string[] = []
  for (let i = 0; i < args.length; i++) {
    const tok = args[i]; if (!tok.startsWith('-')) { pos.push(tok); continue }
    if (['-v', '--version'].includes(tok) && args.length === 1) return { args: ['--version'], invocation: { command: 'version', help: false }, command: 'home', effect: 'read' as const, positionals: [], flags }
    const m = /^--([a-z-]+)(?:=(.*))?$/s.exec(tok === '-X' ? '--method' : tok); if (!m) throw unknownFlag('ado-axi', pos.join(' ') || 'home', tok, visibleAllFlags)
    const [, name, inline] = m
    if (!Object.hasOwn(index.allFlags, name)) throw new ArtiumError('INVALID_INPUT', `Unknown flag --${name} for ado-axi.`, 'Run artium-axi ado-axi --help for managed command guidance.')
    if (flags.has(name)) throw new ArtiumError('INVALID_INPUT', `Flag --${name} was given more than once for ado-axi.`, `Pass --${name} once.`)
    const bool = index.allFlags[name] === 'boolean', val = inline ?? (bool ? (['true', 'false'].includes(args[i + 1]) ? args[++i] : 'true') : args[++i])
    if (val === undefined) throw new ArtiumError('INVALID_INPUT', `Flag --${name} needs a value for ado-axi.`, `Pass a value after --${name}, or use --${name}=<value>.`)
    if (bool && !['true', 'false'].includes(val)) throw new ArtiumError('INVALID_INPUT', `Flag --${name} accepts only true or false for ado-axi.`, `Pass --${name} alone, or use --${name}=true or --${name}=false.`)
    flags.set(name, val)
  }
  pos[0] = (inventory.aliases as Record<string, string>)[pos[0]] ?? pos[0] ?? 'home'
  if (['config', 'update'].includes(pos[0])) throw new ArtiumError('FLAG_BLOCKED')
  if (['work-item', 'pr', 'pipeline', 'repo', 'ref', 'project'].includes(pos[0]) && pos.length === 1) pos.push('list')
  if (pos[0] === 'test' && (!pos[1] || /^\d+$/.test(pos[1]))) pos.splice(1, 0, 'results')
  if ((pos[0] === 'work-item' && ['link', 'links'].includes(pos[1]) || pos[0] === 'pr' && pos[1] === 'thread') && (!pos[2] || /^\d+$/.test(pos[2]))) pos.splice(2, 0, 'list')
  if (pos[0] === 'pr' && pos[1] === 'reviewer' && !pos[2]) pos.push('list')
  const match = sortedCandidates.find(({ words }) => words.length <= pos.length && words.every((w, i) => pos[i] === w)); if (!match) throw invalidCommand('ado-axi', pos, allCandidateCommands)
  const { route, command } = match; if (route.effect === 'blocked') throw new ArtiumError('FLAG_BLOCKED')
  const rest = pos.slice(match.words.length), routeFlags: Record<string, string | undefined> = route.flags
  if (route.command === 'pipeline runs artifact download' && (flags.has('out') || flags.has('force'))) throw new ArtiumError('FLAG_BLOCKED', 'Pipeline artifacts are delivered as a protected result, never written to a caller-chosen path.', 'Remove --out and --force, then retrieve the ZIP once through the returned result path.')
  for (const name of flags.keys()) if (!Object.hasOwn(routeFlags, name)) throw new ArtiumError('INVALID_INPUT', `Unknown flag --${name} for ado-axi ${command}.`, `Valid flags: ${Object.keys(routeFlags).filter(f => !index.unsafeSet.has(f)).map(f => `--${f}`).join(', ')}.`)
  if (rest.length > route.positionals) throw new ArtiumError('INVALID_INPUT', `Too many arguments for ado-axi ${command}.`, `Run artium-axi ado-axi ${command} --help for its usage.`)
  if (command.startsWith('wiki page') && flags.has('file')) throw new ArtiumError('FLAG_BLOCKED')
  if (route.effect === 'write' && command.startsWith('wiki page') && !flags.has('help') && !(flags.has('wiki') && flags.has('path'))) throw new ArtiumError('INVALID_INPUT', 'Wiki page writes require --wiki and --path.')
  let effect: 'read' | 'write' = route.effect === 'write' ? 'write' : 'read'
  if (command === 'api') {
    const verb = /^(GET|POST|PATCH|PUT|DELETE|HEAD|OPTIONS)$/i.test(rest[0] ?? '') ? rest[0].toUpperCase() : undefined, method = flags.get('method')?.toUpperCase() ?? verb ?? 'GET'
    if (verb && method !== verb) throw new ArtiumError('FLAG_BLOCKED')
    if (flags.get('help') !== 'true') {
      const path = rest[verb ? 1 : 0]; if (!path || rest.length !== (verb ? 2 : 1)) throw new ArtiumError('INVALID_INPUT', 'ado-axi api needs one path, optionally after the method.', 'Use artium-axi ado-axi api [METHOD] <path> [--body <json>], or run artium-axi ado-axi api --help.')
      if (method === 'GET') { if (flags.has('body') || flags.has('content-type') || /^[a-z][a-z0-9+.-]*:/i.test(path) || path.startsWith('//')) throw new ArtiumError('FLAG_BLOCKED') }
      else { const norm = normalizeAdoApiPath(path); checkAdoApiWrite(method, flags); pos.splice(1, pos.length - 1, norm); flags.set('method', method); effect = 'write' }
    }
  }
  const help = flags.get('help') === 'true'
  return { args: route.command === 'home' && help ? ['--help'] : [...pos, ...[...flags].flatMap(([n, v]) => routeFlags[n] === 'boolean' || v.startsWith('--') ? [n === 'help' && v === 'true' ? '--help' : `--${n}=${v}`] : [`--${n}`, v])], invocation: { command: route.command, help }, command: route.command, effect: help ? 'read' as const : effect, positionals: rest, flags }
})

function readBack(call: ReturnType<typeof adoArguments>): PreparedCall['write'] {
  if (call.command === 'api') return { operation: 'api', target: 'listed REST resource', checkArgs: ['api', call.args[1], '--full', ...['project', 'api-version'].flatMap(n => call.flags.has(n) ? [`--${n}`, call.flags.get(n)!] : []), ...(call.flags.has('no-project') ? ['--no-project'] : [])], afterCheck: 'Inspect remote state and any related resources before retrying; this read may not prove whether the mutation succeeded' }
  const [group, op] = call.command.split(' '), id = call.positionals[0] ?? call.flags.get('id'), repo = call.flags.get('repo'), enc = encodeURIComponent
  let checkArgs: string[], selectors: string[] = [], afterCheck: string | undefined
  if (group === 'work-item') {
    if (op === 'create' || !id) { checkArgs = ['work-item', 'list', '--state', 'all', '--limit', '1000', ...(call.flags.has('title') ? ['--search', call.flags.get('title')!] : [])]; selectors = ['type'] }
    else if (op === 'comment') { checkArgs = ['api', `_apis/wit/workItems/${enc(id)}/comments`, '--api-version', '7.1-preview.4', '--query', '$order=desc&$top=200', '--full']; afterCheck = 'Inspect complete comment text and follow any continuation token before retrying' }
    else checkArgs = ['api', `_apis/wit/workitems/${enc(id)}`, '--no-project', '--query', '$expand=all', '--full']
  } else if (group === 'pr') {
    if (op === 'create' || !id) { checkArgs = ['pr', 'list', '--status', 'all', '--limit', '1000']; selectors = ['repo', 'source', 'target'] }
    else if (['comment', 'thread'].includes(op)) { checkArgs = ['pr', 'get', id, '--threads', '--full']; selectors = ['repo'] }
    else checkArgs = ['api', repo ? `_apis/git/repositories/${enc(repo)}/pullrequests/${enc(id)}` : `_apis/git/pullrequests/${enc(id)}`, '--full', ...(!repo ? ['--no-project'] : [])]
  } else if (group === 'pipeline') {
    if (['create', 'update', 'delete'].includes(op)) checkArgs = id ? ['pipeline', 'show', id, '--full'] : ['pipeline', 'list', '--limit', '1000']
    else if (op === 'folder') { checkArgs = ['pipeline', 'folder', 'list', '--full']; selectors = ['path'] }
    else if (op === 'release') { checkArgs = ['pipeline', 'release', 'list', '--full', '--limit', '1000']; selectors = ['definition'] }
    else if (op === 'build' || call.command.includes(' tag ')) checkArgs = ['api', `_apis/build/builds/${enc(id!)}`, '--full']
    else { checkArgs = ['pipeline', 'runs', '--limit', '1000', ...((call.flags.get('pipeline') ?? id) ? ['--pipeline', (call.flags.get('pipeline') ?? id)!] : [])]; selectors = ['branch'] }
  } else if (group === 'repo') {
    if (op === 'policy') checkArgs = id ? ['repo', 'policy', 'show', id, '--full'] : ['repo', 'policy', 'list', '--full', '--limit', '1000']
    else if (op === 'create') { checkArgs = ['repo', 'list', '--full', '--limit', '1000']; selectors = ['name'] }
    else if (op === 'update' && call.flags.has('name')) { checkArgs = ['repo', 'list', '--full', '--limit', '1000']; afterCheck = 'Inspect both the original and requested repository names before retrying; absence from a bounded list does not prove the rename failed' }
    else { checkArgs = ['repo', 'show', '--repo', repo!, '--full']; if (op === 'import') afterCheck = 'Inspect repository import requests before retrying; repository details alone do not establish import completion' }
  } else if (group === 'wiki') { checkArgs = ['wiki', 'page', 'get', '--wiki', call.flags.get('wiki')!, '--path', call.flags.get('path')!, '--full']; afterCheck = 'Compare the page content and ETag before retrying; a missing page after create does not prove the write failed' }
  else { checkArgs = ['ref', 'list', '--full']; selectors = ['repo', 'name'] }
  for (const n of [...selectors, 'project']) if (call.flags.has(n)) checkArgs.push(`--${n}`, call.flags.get(n)!)
  if (op === 'create' || group === 'pipeline' || group === 'ref' || group === 'repo' && op === 'policy' && !id) afterCheck = 'Results may be limited; absence from this read does not prove the write failed. Inspect matching resources and any further pages before retrying'
  return { operation: call.command, target: id ?? repo ?? call.flags.get('path') ?? call.flags.get('name') ?? 'new resource', checkArgs, ...(afterCheck ? { afterCheck } : {}) }
}

// A named write needs the tool's write switch.
const adoLimits = (call: ReturnType<typeof adoArguments>, s: Record<string, unknown>) => { if (call.effect === 'write' && !openPassthroughs.includes(call.command) && !toolAllowsWrites('ado-axi', s)) throw new ArtiumError('FLAG_BLOCKED') }
export function createAdoAdapter(source: SecretSource, cache = new AzureTokenCache()): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'ado-axi', sendsCallerData: [], argumentDependentCommands: ['api'], index, credentialProfile: adoProfile, openPassthroughs, prepareLimits: adoLimits, parse: adoArguments, invalidateCredential: r => { cache.replace(r.id, r.revision!) }, rawApi: { commands: ['api'], writes: true },
    sensitiveArguments: a => ({ flags: sensitiveFlags, positions: a.map((_, i) => i).filter(i => i > 0 && !a[i].startsWith('-')) }),
    classify(a, i) { let w = false; const r = classifyCommand(inventory.commands, (x, y) => { const c = adoArguments(x, y), m = c.flags.get('method') ?? (/^(GET|POST|PATCH|PUT|DELETE|HEAD|OPTIONS)$/i.test(c.positionals[0] ?? '') ? c.positionals[0] : 'GET'); w = c.command === 'api' && m.toUpperCase() !== 'GET'; return c.invocation }, a, i); return w ? { ...r, effect: 'write' } : r },
    async prepare(call, _a, ref) {
      if (ref.tool !== 'ado-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const passthrough = call.effect === 'write' && openPassthroughs.includes(call.command), namedWrite = call.effect === 'write' && !passthrough
      if (source.getSettings) adoLimits(call, source.getSettings(ref))
      const value = await loadCheckedCredential('ado-axi', source, ref, adoCredentialSchema); if (namedWrite && !toolAllowsWrites('ado-axi', value)) throw new ArtiumError('FLAG_BLOCKED')
      const isCs = value.auth === 'client-secret'; if (isCs && !ref.revision) throw new ArtiumError('CREDENTIAL_INVALID')
      const minted = isCs ? (await cache.acquire({ id: ref.id, revision: ref.revision!, credential: { auth: 'secret', tenantId: value.tenantId as string, clientId: value.clientId as string, clientSecret: value.clientSecret as string }, trust: source.getTrust?.(ref) }, { required: ['devops'], optional: [] })).devops! : undefined
      const token = minted?.accessToken ?? value.token as string, artDl = call.command === 'pipeline runs artifact download' && !call.invocation.help
      return { executable: artDl ? process.execPath : toolPaths['ado-axi'], invocation: call.invocation, args: artDl ? ['--input-type=module', '-e', adoArtifactBridge, toolPaths['ado-axi'], ...call.args] : call.args,
        ...(artDl ? { protectedResult: { source: 'file' as const, operation: 'artifact-download', name: 'ado-artifact.zip', flag: '--artium-result' } } : {}),
        environment: { ADO_AXI_CONFIG: 'ado-profile.json', ARTIUM_SECRET_0: token, ADO_AXI_WRITES: namedWrite ? '1' : '0', ...(namedWrite ? {} : { ADO_AXI_READ_ONLY: String(!passthrough) }), ...(minted ? { ARTIUM_ADO_EXPIRES_ON: new Date(minted.expiresAt).toISOString().replace('T', ' ').replace('Z', '') } : {}) },
        ...(minted ? { pathPrefix: adoPathPrefix } : {}),
        files: [{ name: 'ado-profile.json', content: JSON.stringify({ defaultProfile: 'artium', profiles: { artium: { org: value.org, ...(value.project ? { project: value.project } : {}), ...(minted ? { auth: 'az' } : { auth: 'pat', patEnv: 'ARTIUM_SECRET_0' }) } } }) }],
        secrets: minted ? [...new Set([value.clientSecret as string, ...minted.secrets])] : [token, Buffer.from(`:${token}`).toString('base64')], effect: call.effect, ...(call.effect === 'write' ? { write: readBack(call) } : {}), limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}
