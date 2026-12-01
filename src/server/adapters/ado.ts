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

export const adoManifest = { ...inventory, ...inventory.adapterBoundary }
export const adoWritePolicy = writePolicy({ unlocks: 'Reviewed work-item (including delete/destroy and link removal), pull-request, pipeline, repository, policy and ref writes with host classification and journaling. Raw api writes need no grant here.',
  blocked: 'Raw api writes require a bounded JSON body. Configuration overrides and unsupported commands remain blocked.' })
const openPassthroughs = ['api']
export const adoProfile = new CredentialProfile({ type: 'object', additionalProperties: false,
  required: ['org', 'auth'], properties: {
    org: { type: 'string', format: 'ado-org', title: 'Organization', description: 'Azure DevOps organization name or organization-root URL.' },
    project: { type: 'string', minLength: 1, title: 'Default project' },
    auth: { enum: ['pat', 'client-secret'], title: 'Authentication' },
    token: { type: 'string', 'x-secret': true, title: 'Personal access token' },
    tenantId: { type: 'string', format: 'uuid', title: 'Tenant ID' },
    clientId: { type: 'string', format: 'uuid', title: 'Client ID' },
    clientSecret: { type: 'string', 'x-secret': true, title: 'Client secret' },
    allowWrites: { type: 'boolean' },
  }, oneOf: [
    { properties: { auth: { const: 'pat' } }, required: ['token'],
      not: { anyOf: [{ required: ['tenantId'] }, { required: ['clientId'] }, { required: ['clientSecret'] }] } },
    { properties: { auth: { const: 'client-secret' } }, required: ['tenantId', 'clientId', 'clientSecret'],
      not: { required: ['token'] } },
  ] }, 'ado-axi')
export const adoCredentialSchema = adoProfile.credentialSchema

function adoArguments(args: readonly string[], input: RunnerInput = {}) {
  if (input.stdin !== undefined || input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (args.some(token => /^--(?:org|profile|config)(?:=|$)/.test(token))) throw new ArtiumError('FLAG_BLOCKED')
  const flags = new Map<string, string>()
  const positionals: string[] = []
  const knownFlags = Object.assign({}, ...inventory.commands.map(route => route.flags)) as Record<string, string>
  for (let index = 0; index < args.length; index++) {
    const token = args[index]
    if (!token.startsWith('-')) { positionals.push(token); continue }
    if (['-v', '--version'].includes(token) && args.length === 1) {
      return { args: ['--version'], invocation: { command: 'version', help: false }, command: 'home', effect: 'read' as const, positionals: [], flags }
    }
    const match = /^--([a-z-]+)(?:=(.*))?$/s.exec(token === '-X' ? '--method' : token)
    if (!match) throw unknownFlag('ado-axi', positionals.join(' ') || 'home', token,
      Object.keys(knownFlags).filter(name => !adoManifest.unsafeOverrides.includes(name)))
    const [, name, inline] = match
    if (!Object.hasOwn(knownFlags, name)) throw new ArtiumError('INVALID_INPUT', `Unknown flag --${name} for ado-axi.`,
      'Run artium-axi ado-axi --help for managed command guidance.')
    if (flags.has(name)) throw new ArtiumError('INVALID_INPUT', `Flag --${name} was given more than once for ado-axi.`, `Pass --${name} once.`)
    const boolean = knownFlags[name] === 'boolean'
    const value = inline ?? (boolean ? ['true', 'false'].includes(args[index + 1]) ? args[++index] : 'true' : args[++index])
    if (value === undefined) throw new ArtiumError('INVALID_INPUT', `Flag --${name} needs a value for ado-axi.`, `Pass a value after --${name}, or use --${name}=<value>.`)
    if (boolean && !['true', 'false'].includes(value)) {
      throw new ArtiumError('INVALID_INPUT', `Flag --${name} accepts only true or false for ado-axi.`, `Pass --${name} alone, or use --${name}=true or --${name}=false.`)
    }
    flags.set(name, value)
  }
  const aliases: Record<string, string> = inventory.aliases
  positionals[0] = aliases[positionals[0]] ?? positionals[0] ?? 'home'
  if (['config', 'update'].includes(positionals[0])) throw new ArtiumError('FLAG_BLOCKED')
  if (['work-item', 'pr', 'pipeline', 'repo', 'ref', 'project'].includes(positionals[0]) && positionals.length === 1) positionals.push('list')
  if (positionals[0] === 'test' && (!positionals[1] || /^\d+$/.test(positionals[1]))) positionals.splice(1, 0, 'results')
  if (positionals[0] === 'work-item' && ['link', 'links'].includes(positionals[1]) || positionals[0] === 'pr' && positionals[1] === 'thread') {
    if (!positionals[2] || /^\d+$/.test(positionals[2])) positionals.splice(2, 0, 'list')
  }
  if (positionals[0] === 'pr' && positionals[1] === 'reviewer' && !positionals[2]) positionals.push('list')
  const candidates = inventory.commands.flatMap(route => [route.command, ...route.aliases].map(command => ({ route, command })))
    .sort((a, b) => b.command.length - a.command.length)
  const match = candidates.find(({ command }) => positionals.slice(0, command.split(' ').length).join(' ') === command)
  if (!match) throw invalidCommand('ado-axi', positionals, candidates.map(({ command }) => command))
  const { route, command } = match
  if (route.effect === 'blocked') throw new ArtiumError('FLAG_BLOCKED')
  const rest = positionals.slice(command.split(' ').length)
  if (route.command === 'pipeline runs artifact download' && (flags.has('out') || flags.has('force'))) throw new ArtiumError('FLAG_BLOCKED',
    'Pipeline artifacts are delivered as a protected result, never written to a caller-chosen path.',
    'Remove --out and --force, then retrieve the ZIP once through the returned result path.')
  const routeFlags: Record<string, string | undefined> = route.flags
  for (const name of flags.keys()) {
    if (!Object.hasOwn(routeFlags, name)) throw new ArtiumError('INVALID_INPUT', `Unknown flag --${name} for ado-axi ${command}.`,
      `Valid flags: ${Object.keys(routeFlags).filter(flag => !adoManifest.unsafeOverrides.includes(flag)).map(flag => `--${flag}`).join(', ')}.`)
  }
  if (rest.length > route.positionals) {
    throw new ArtiumError('INVALID_INPUT', `Too many arguments for ado-axi ${command}.`, `Run artium-axi ado-axi ${command} --help for its usage.`)
  }
  if (command.startsWith('wiki page') && flags.has('file')) throw new ArtiumError('FLAG_BLOCKED')
  if (route.effect === 'write' && command.startsWith('wiki page') && !flags.has('help') && !(flags.has('wiki') && flags.has('path'))) {
    throw new ArtiumError('INVALID_INPUT', 'Wiki page writes require --wiki and --path.')
  }
  let effect = route.effect
  if (command === 'api') {
    const verb = /^(GET|POST|PATCH|PUT|DELETE|HEAD|OPTIONS)$/i.test(rest[0] ?? '') ? rest[0].toUpperCase() : undefined
    const method = flags.get('method')?.toUpperCase() ?? verb ?? 'GET'
    if (verb && method !== verb) throw new ArtiumError('FLAG_BLOCKED')
    if (flags.get('help') !== 'true') {
      const path = rest[verb ? 1 : 0]
      if (!path || rest.length !== (verb ? 2 : 1)) {
        throw new ArtiumError('INVALID_INPUT', 'ado-axi api needs one path, optionally after the method.',
          'Use artium-axi ado-axi api [METHOD] <path> [--body <json>], or run artium-axi ado-axi api --help.')
      }
      if (method === 'GET') {
        if (flags.has('body') || flags.has('content-type') || /^[a-z][a-z0-9+.-]*:/i.test(path) || path.startsWith('//')) {
          throw new ArtiumError('FLAG_BLOCKED')
        }
      } else {
        const normalizedPath = normalizeAdoApiPath(path)
        checkAdoApiWrite(method, flags)
        positionals.splice(1, positionals.length - 1, normalizedPath)
        flags.set('method', method)
        effect = 'write'
      }
    }
  }
  // Put positionals before flags so upstream's greedy boolean parser cannot
  // consume a command or ID as a flag value. SDK help detection needs --help.
  const normalized = route.command === 'home' && flags.get('help') === 'true' ? ['--help'] : [...positionals, ...[...flags].flatMap(([name, value]) =>
    routeFlags[name] === 'boolean' || value.startsWith('--') ? [name === 'help' && value === 'true' ? '--help' : `--${name}=${value}`] : [`--${name}`, value])]
  return { args: normalized, invocation: { command: route.command, help: flags.get('help') === 'true' },
    command: route.command, effect: flags.get('help') === 'true' ? 'read' : effect,
    positionals: rest, flags }
}

function readBack(call: ReturnType<typeof adoArguments>): PreparedCall['write'] {
  if (call.command === 'api') return { operation: 'api', target: 'listed REST resource',
    checkArgs: ['api', call.args[1], '--full', ...['project', 'api-version'].flatMap(name =>
      call.flags.has(name) ? [`--${name}`, call.flags.get(name)!] : []), ...(call.flags.has('no-project') ? ['--no-project'] : [])],
    afterCheck: 'Inspect remote state and any related resources before retrying; this read may not prove whether the mutation succeeded' }
  const [group, operation] = call.command.split(' ')
  const id = call.positionals[0] ?? call.flags.get('id')
  const repo = call.flags.get('repo')
  let checkArgs: string[]
  let selectors: string[] = []
  let afterCheck: string | undefined
  if (group === 'work-item') {
    if (operation === 'create' || !id) {
      checkArgs = ['work-item', 'list', '--state', 'all', '--limit', '1000']
      if (call.flags.has('title')) checkArgs.push('--search', call.flags.get('title')!)
      selectors = ['type']
    } else if (operation === 'comment') {
      checkArgs = ['api', `_apis/wit/workItems/${encodeURIComponent(id)}/comments`, '--api-version', '7.1-preview.4',
        '--query', '$order=desc&$top=200', '--full']
      afterCheck = 'Inspect complete comment text and follow any continuation token before retrying'
    } else {
      checkArgs = ['api', `_apis/wit/workitems/${encodeURIComponent(id)}`, '--no-project', '--query', '$expand=all', '--full']
    }
  } else if (group === 'pr') {
    if (operation === 'create' || !id) {
      checkArgs = ['pr', 'list', '--status', 'all', '--limit', '1000']
      selectors = ['repo', 'source', 'target']
    } else if (['comment', 'thread'].includes(operation)) {
      checkArgs = ['pr', 'get', id, '--threads', '--full']
      selectors = ['repo']
    } else {
      checkArgs = ['api', repo ? `_apis/git/repositories/${encodeURIComponent(repo)}/pullrequests/${encodeURIComponent(id)}`
        : `_apis/git/pullrequests/${encodeURIComponent(id)}`, '--full']
      if (!repo) checkArgs.push('--no-project')
    }
  } else if (group === 'pipeline') {
    if (['create', 'update', 'delete'].includes(operation)) {
      checkArgs = id ? ['pipeline', 'show', id, '--full'] : ['pipeline', 'list', '--limit', '1000']
    } else if (operation === 'folder') {
      checkArgs = ['pipeline', 'folder', 'list', '--full']
      selectors = ['path']
    } else if (operation === 'release') {
      checkArgs = ['pipeline', 'release', 'list', '--full', '--limit', '1000']
      selectors = ['definition']
    } else if (operation === 'build' || call.command.includes(' tag ')) {
      checkArgs = ['api', `_apis/build/builds/${encodeURIComponent(id!)}`, '--full']
    } else {
      checkArgs = ['pipeline', 'runs', '--limit', '1000']
      const pipeline = call.flags.get('pipeline') ?? id
      if (pipeline) checkArgs.push('--pipeline', pipeline)
      selectors = ['branch']
    }
  } else if (group === 'repo') {
    if (operation === 'policy') {
      checkArgs = id ? ['repo', 'policy', 'show', id, '--full'] : ['repo', 'policy', 'list', '--full', '--limit', '1000']
    } else if (operation === 'create') {
      checkArgs = ['repo', 'list', '--full', '--limit', '1000']
      selectors = ['name']
    } else if (operation === 'update' && call.flags.has('name')) {
      checkArgs = ['repo', 'list', '--full', '--limit', '1000']
      afterCheck = 'Inspect both the original and requested repository names before retrying; absence from a bounded list does not prove the rename failed'
    } else {
      checkArgs = ['repo', 'show', '--repo', repo!, '--full']
      if (operation === 'import') afterCheck = 'Inspect repository import requests before retrying; repository details alone do not establish import completion'
    }
  } else if (group === 'wiki') {
    checkArgs = ['wiki', 'page', 'get', '--wiki', call.flags.get('wiki')!, '--path', call.flags.get('path')!, '--full']
    afterCheck = 'Compare the page content and ETag before retrying; a missing page after create does not prove the write failed'
  } else {
    checkArgs = ['ref', 'list', '--full']
    selectors = ['repo', 'name']
  }
  for (const name of [...selectors, 'project']) if (call.flags.has(name)) checkArgs.push(`--${name}`, call.flags.get(name)!)
  if (operation === 'create' || group === 'pipeline' || group === 'ref' || group === 'repo' && operation === 'policy' && !id) {
    afterCheck = 'Results may be limited; absence from this read does not prove the write failed. Inspect matching resources and any further pages before retrying'
  }
  return { operation: call.command, target: id ?? repo ?? call.flags.get('path') ?? call.flags.get('name') ?? 'new resource', checkArgs,
    ...(afterCheck ? { afterCheck } : {}) }
}

export function createAdoAdapter(source: SecretSource, cache = new AzureTokenCache()): Adapter<unknown> {
  return {
    name: 'ado-axi', executable: toolPaths['ado-axi'], credentialSchema: adoCredentialSchema, credentialProfile: adoProfile,
    invalidateCredential: reference => { cache.replace(reference.id, reference.revision!) },
    timeoutMs: runnerLimits.timeoutMs, blockedFlags: adoManifest.unsafeOverrides.map(name => `--${name}`), allowedFlagValues: {},
    sensitiveArguments: args => ({ flags: ['--body', '--description', '--title', '--set', '--query', '--comment', '--content', '--definition', '--policy-json', '--artifacts', '--source-url'],
      positions: args.map((_, index) => index).filter(index => index > 0 && !args[index].startsWith('-')) }),
    validateArgs: (args, input) => { adoArguments(args, input) },
    executesWrite: (args, input) => adoArguments(args, input).effect === 'write',
    rawApi: { commands: ['api'], writes: true, help: (args, input) => adoArguments(args, input).invocation.help },
    openPassthroughs,
    classify(args, input) {
      let apiWrite = false
      const result = classifyCommand(inventory.commands, (a, i) => {
        const call = adoArguments(a, i)
        const method = call.flags.get('method') ?? (/^(GET|POST|PATCH|PUT|DELETE|HEAD|OPTIONS)$/i.test(call.positionals[0] ?? '') ? call.positionals[0] : 'GET')
        apiWrite = call.command === 'api' && method.toUpperCase() !== 'GET'
        return call.invocation
      }, args, input)
      return apiWrite ? { ...result, effect: 'write' } : result
    },
    async prepare(args, reference, input) {
      const call = adoArguments(args, input)
      if (reference.tool !== 'ado-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const passthroughWrite = call.effect === 'write' && openPassthroughs.includes(call.command)
      const namedWrite = call.effect === 'write' && !passthroughWrite
      if (namedWrite && source.getSettings && !toolAllowsWrites('ado-axi', source.getSettings(reference))) {
        throw new ArtiumError('FLAG_BLOCKED')
      }
      const parsed = adoCredentialSchema.safeParse(await source.getCredential(reference))
      if (!parsed.success) throw new ArtiumError('CREDENTIAL_INVALID')
      const value = parsed.data
      if (namedWrite && !toolAllowsWrites('ado-axi', value)) throw new ArtiumError('FLAG_BLOCKED')
      const clientSecret = value.auth === 'client-secret'
      if (clientSecret && !reference.revision) throw new ArtiumError('CREDENTIAL_INVALID')
      const minted = clientSecret ? (await cache.acquire({ id: reference.id, revision: reference.revision!, credential: {
        auth: 'secret', tenantId: value.tenantId as string, clientId: value.clientId as string, clientSecret: value.clientSecret as string,
      }, trust: source.getTrust?.(reference) }, { required: ['devops'], optional: [] })).devops! : undefined
      const token = minted?.accessToken ?? value.token as string
      const artifactDownload = call.command === 'pipeline runs artifact download' && !call.invocation.help
      return { executable: artifactDownload ? process.execPath : toolPaths['ado-axi'], invocation: call.invocation,
        args: artifactDownload ? ['--input-type=module', '-e', adoArtifactBridge, toolPaths['ado-axi'], ...call.args] : call.args,
        ...(artifactDownload ? { protectedResult: { source: 'file' as const, operation: 'artifact-download', name: 'ado-artifact.zip', flag: '--artium-result' } } : {}),
        environment: { ADO_AXI_CONFIG: 'ado-profile.json', ARTIUM_SECRET_0: token,
          ...(namedWrite ? { ADO_AXI_WRITES: '1' } : { ADO_AXI_READ_ONLY: String(!passthroughWrite) }),
          ...(minted ? { ARTIUM_ADO_EXPIRES_ON: new Date(minted.expiresAt).toISOString().replace('T', ' ').replace('Z', '') } : {}) },
        ...(minted ? { pathPrefix: adoPathPrefix } : {}),
        files: [{ name: 'ado-profile.json', content: JSON.stringify({ defaultProfile: 'artium', profiles: {
          artium: { org: value.org, ...(value.project ? { project: value.project } : {}),
            ...(minted ? { auth: 'az' } : { auth: 'pat', patEnv: 'ARTIUM_SECRET_0' }) },
        } }) }], secrets: minted ? [...new Set([value.clientSecret as string, ...minted.secrets])] : [token, Buffer.from(`:${token}`).toString('base64')],
        effect: call.effect as 'read' | 'write', ...(call.effect === 'write' ? { write: readBack(call) } : {}),
        limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  }
}
