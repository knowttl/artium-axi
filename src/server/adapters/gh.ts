import inventory from '../../../tools/inventories/gh-axi.json' with { type: 'json' }
import { createHash } from 'node:crypto'
import { ArtiumError } from '../../shared/errors.js'
import { ghWriteOperations } from '../../shared/api.js'
import { runnerLimits, toolPaths } from '../config.js'
import type { RunnerInput } from '../runner/input.js'
import type { SecretSource } from '../store/secret-source.js'
import { CredentialProfile } from './credential-profile.js'
import type { Adapter, PreparedCall } from './types.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { writePolicy } from './write-policy.js'
import { GithubAppTokenCache } from './github-app-tokens.js'
import { createInventoryAdapter, indexInventory, loadCheckedCredential, matchPrefixRoute, memoizeParse } from './factory.js'

export const ghManifest = { ...inventory, ...inventory.adapterBoundary }
export const ghWritePolicy = writePolicy({ supportedOperations: ghWriteOperations, unlocks: 'Exact collaboration and repository operations, each selected on its own. Preview first, then repeat the same request with its --confirm value.', blocked: 'Deletes, secret set, merge --admin, API non-GET, local git commands, downloads and server file paths remain unavailable. Release upload accepts only files read by the client.' })
const index = indexInventory(inventory.commands, ghManifest.unsafeOverrides), sensitiveFlags = index.allFlagNames.filter(n => n !== '--repo'), allFlagKeys = Object.keys(index.allFlags), repoNameRe = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/
const authorizeOperation = (cmd: string, s: Record<string, unknown>) => { const st = ghWritePolicy.read(s); if (!st.enabled || !st.allowedOperations.includes(cmd)) throw new ArtiumError('FLAG_BLOCKED') }
export const ghProfile = new CredentialProfile({ type: 'object', additionalProperties: false, required: ['origin', 'auth'], properties: {
  origin: { type: 'string', format: 'canonical-https-origin', default: 'https://github.com', title: 'GitHub origin', description: 'https://github.com or your GitHub Enterprise HTTPS origin.' },
  auth: { enum: ['token', 'github-app', 'device'], title: 'Authentication' },
  writes: { type: 'object', additionalProperties: false, required: ['allowWrites', 'operations'], properties: { allowWrites: { type: 'boolean' }, operations: { type: 'array', minItems: 1, maxItems: ghWriteOperations.length, items: { enum: ghWriteOperations } } } },
  accessToken: { type: 'string', 'x-secret': true, description: 'Managed by Connect with GitHub.' }, accessTokenExpiresAt: { type: 'integer', minimum: 1 }, login: { type: 'string', pattern: '^[A-Za-z0-9_-]+$', maxLength: 100 },
  token: { type: 'string', 'x-secret': true, title: 'Personal access token', description: 'Classic or fine-grained PAT. Shared by everyone granted this tool. Classic repo scope permits writes outside Artium.' },
  appId: { type: 'string', pattern: '^[1-9][0-9]*$', title: 'GitHub App ID' }, installationId: { type: 'string', pattern: '^[1-9][0-9]*$', title: 'Installation ID' }, privateKey: { type: 'string', 'x-secret': true, title: 'App private key', description: 'PEM RSA private key, stored encrypted.' },
  repositories: { type: 'array', minItems: 1, maxItems: 500, uniqueItems: true, items: { type: 'string', pattern: '^[A-Za-z0-9_.-]+$' }, description: 'Optional repository names within the installation. Omit to retain the installation selection. Never widens access.' },
  permissions: { type: 'object', minProperties: 1, propertyNames: { pattern: '^[a-z][a-z_]*$' }, additionalProperties: { enum: ['read', 'write'] }, description: 'Optional GitHub permission map to narrow the installation grant, for example {"contents":"read"}.' },
}, oneOf: [
  { properties: { auth: { const: 'token' } }, required: ['token'], not: { anyOf: ['appId', 'installationId', 'privateKey', 'repositories', 'permissions', 'accessToken', 'accessTokenExpiresAt', 'login'].map(n => ({ required: [n] })) } },
  { properties: { auth: { const: 'github-app' } }, required: ['appId', 'installationId', 'privateKey'], not: { anyOf: ['token', 'accessToken', 'accessTokenExpiresAt', 'login'].map(n => ({ required: [n] })) } },
  { properties: { auth: { const: 'device' } }, required: ['accessToken', 'login'], not: { anyOf: ['token', 'appId', 'installationId', 'privateKey', 'repositories', 'permissions'].map(n => ({ required: [n] })) } },
] }, 'gh-axi')
export const ghCredentialSchema = ghProfile.credentialSchema

const parseGhRaw = memoizeParse((args: readonly string[]) => {
  const flags = new Map<string, string>(), fields: string[] = [], pos: string[] = [], posIdx: number[] = []
  const hint = inventory.commands.find(route => {
    const w: string[] = []
    for (let i = 0; i < args.length; i++) {
      const t = args[i]; if (!t.startsWith('-')) { w.push(t); continue }
      const h = t.split('=')[0], n = h === '-R' ? 'repo' : h === '-h' ? 'help' : h.replace(/^--/, ''), tp = (route.flags as Record<string, string | undefined>)[n]
      if (!tp) return false; if (!t.includes('=') && (tp === 'value' || tp === 'boolean-value' && ['true', 'false'].includes(args[i + 1]))) i++
    }
    return w.slice(0, route.command.split(' ').length).join(' ') === route.command
  })
  const allFlags: Record<string, string> = { ...index.allFlags, ...(hint?.flags as Record<string, string> | undefined) }
  for (let i = 0; i < args.length; i++) {
    const tok = args[i]; if (!tok.startsWith('-')) { pos.push(tok); posIdx.push(i); continue }
    const m = /^(--[a-z][a-z-]*|-R|-h)(?:=(.*))?$/s.exec(tok); if (!m) throw unknownFlag('gh-axi', pos.join(' ') || 'home', tok, allFlagKeys)
    const name = m[1] === '-R' ? 'repo' : m[1] === '-h' ? 'help' : m[1].slice(2)
    if (index.unsafeSet.has(name) || name === 'method' && hint?.command !== 'pr merge') throw new ArtiumError('FLAG_BLOCKED')
    if (!Object.hasOwn(allFlags, name)) throw unknownFlag('gh-axi', pos.join(' ') || 'home', tok, allFlagKeys)
    if (flags.has(name) && !(hint?.command === 'workflow run' && name === 'field')) throw new ArtiumError('INVALID_INPUT')
    if (allFlags[name] === 'boolean-value') { const v = m[2] ?? (['true', 'false'].includes(args[i + 1]) ? args[++i] : 'true'); if (!['true', 'false'].includes(v)) throw new ArtiumError('INVALID_INPUT'); flags.set(name, v) }
    else if (allFlags[name] === 'boolean') { if (m[2] !== undefined) throw new ArtiumError('INVALID_INPUT'); flags.set(name, '') }
    else {
      const v = m[2] ?? args[++i], text = ['body', 'notes', 'desc', 'description', 'readme', 'title', 'comment', 'text', 'subject'].includes(name), emptyOk = ['body', 'notes', 'desc', 'description', 'readme', 'text'].includes(name)
      if (v === undefined || v === '' && !emptyOk || v.startsWith('-') && m[2] === undefined || (text ? /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/ : /[\x00-\x1f\x7f]/).test(v)) throw new ArtiumError('INVALID_INPUT')
      flags.set(name, v); if (name === 'field') fields.push(v)
    }
  }
  const matched = matchPrefixRoute(index, pos)
  return { flags, fields, positionals: pos, positionalIndices: posIdx, allFlags, route: matched?.route, routeWords: matched?.words }
})

function ghArguments(args: readonly string[], input: RunnerInput = {}) {
  if (input.files?.length && args.slice(0, 2).join(' ') !== 'release upload' || input.stdin !== undefined && !['gist create', 'gist edit'].includes(args.slice(0, 2).join(' '))) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) return { args: ['--version'], invocation: { command: 'version', help: false }, effect: 'read' as const }
  const { flags: rawFlags, fields, positionals: pos, allFlags, route, routeWords } = parseGhRaw(args), flags = new Map(rawFlags)
  if (pos[0] === 'issue' && ['lock', 'unlock'].includes(pos[1])) throw new ArtiumError('INVALID_INPUT', `Issue lock/unlock is unsupported: gh-axi ${inventory.version} requests the locked issue field, which gh 2.103.3 does not export.`, 'A compatible published upstream release is required. Issue pin and transfer remain available.')
  if (flags.size === 1 && flags.has('help') && !pos.length) return { args: ['--help'], invocation: { command: 'help', help: true }, effect: 'read' as const }
  if (!pos.length || pos[0] === 'home') throw new ArtiumError('INVALID_INPUT', `The GitHub dashboard is unsupported and unverified: gh-axi ${inventory.version} converts failed reads into successful empty results.`, 'Use artium-axi gh-axi issue list -R OWNER/NAME or artium-axi gh-axi pr list -R OWNER/NAME.')
  if (flags.size === 1 && flags.has('help') && pos.length === 1 && inventory.discovery.commands.includes(pos[0])) return { args: [...pos, '--help'], invocation: { command: pos[0], help: true }, effect: 'read' as const }
  if (!route) throw invalidCommand('gh-axi', pos, index.visibleCommands)
  const rest = pos.slice(routeWords!.length), cmd = route.command
  if (route.positionals !== 'variadic' && rest.length > Number(route.positionals) || rest.some(v => /[\x00-\x1f\x7f]/.test(v))) throw new ArtiumError('INVALID_INPUT')
  for (const n of flags.keys()) if (!Object.hasOwn(route.flags, n)) throw unknownFlag('gh-axi', cmd, `--${n}`, Object.keys(route.flags))
  const help = flags.has('help'), stdin = ['gist create', 'gist edit'].includes(cmd) && flags.has('filename') && !help
  if (input.stdin !== undefined && !stdin || stdin && !input.stdin?.trim()) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (!help && route.effect === 'write' && ((route.positionals === 'variadic' ? rest.length < 2 : rest.length !== Number(route.positionals)) || cmd.startsWith('issue subissue ') && rest.some(v => !/^\d+$/.test(v)))) throw new ArtiumError('INVALID_INPUT')
  const uploads = cmd === 'release upload' && !help ? rest.slice(1) : []
  if ((input.files?.length ?? 0) !== uploads.length || new Set(uploads).size !== uploads.length || uploads.some(n => n.includes('#') || !input.files!.some(f => f.name === n))) throw new ArtiumError('UNSUPPORTED_INPUT', 'Release upload accepts only distinct files read by the client, without # labels.')
  if (cmd === 'repo create' && rest.some(v => !repoNameRe.test(v))) throw new ArtiumError('FLAG_BLOCKED')
  if (!help && route.effect === 'write' && cmd.startsWith('project ') && (cmd === 'project copy' ? ['source-owner', 'target-owner'] : ['owner']).some(n => !/^[A-Za-z0-9_-]+$/.test(flags.get(n) ?? ''))) throw new ArtiumError('INVALID_INPUT', 'Project writes require an explicit owner login.', 'Pass --owner OWNER (--source-owner and --target-owner for project copy) for the affected project and its recovery commands.')
  if (!help) {
    if (cmd === 'issue create' && !flags.has('body')) flags.set('body', '')
    if (cmd === 'repo create' && ['public', 'private', 'internal'].filter(n => flags.has(n)).length !== 1 || cmd === 'gist create' && (!stdin || ['public', 'secret'].filter(n => flags.has(n)).length !== 1) || cmd === 'gist edit' && !stdin && !flags.has('desc') || cmd === 'pr create' && ['title', 'body', 'base', 'head'].some(n => !flags.has(n)) || ['issue create', 'project item-create'].includes(cmd) && !flags.has('title') || ['issue comment', 'pr comment', 'discussion comment'].includes(cmd) && !flags.get('body')?.trim() || cmd === 'variable set' && !flags.has('body') || cmd === 'issue transfer' && !flags.has('to-repo') || cmd === 'project item-add' && !flags.has('url') || ['project item-edit', 'project item-archive'].includes(cmd) && !flags.has('id')) throw new ArtiumError('INVALID_INPUT')
  }
  if (['to-repo', 'template', 'repo'].some(f => flags.has(f) && !repoNameRe.test(flags.get(f)!)) || cmd === 'workflow run' && fields.some(v => v.split('=').slice(1).join('=').startsWith('@')) || (['issue', 'pr', 'discussion', 'gist', 'project', 'run'].includes(routeWords![0]) ? rest.slice(0, 1) : cmd.startsWith('repo ') ? rest : []).some(v => v.includes(':') || v.startsWith('//'))) throw new ArtiumError('FLAG_BLOCKED')
  if (route.repository && !help && !flags.has('repo')) throw new ArtiumError('INVALID_INPUT', 'Repository commands require -R OWNER/NAME.', 'Pass -R OWNER/NAME for the managed GitHub host.')
  if (cmd === 'api' && !help) {
    const method = rest.length === 2 ? rest[0].toUpperCase() : 'GET', path = rest.at(-1)
    if (method !== 'GET' || !path || !/^\/?[A-Za-z0-9_]/.test(path) || /[\\:#\s{}]/.test(path) || path.startsWith('//')) throw new ArtiumError('FLAG_BLOCKED')
    let dec: string; try { dec = decodeURIComponent(path.split('?')[0]) } catch { throw new ArtiumError('INVALID_INPUT') }
    if (dec.replace(/^\//, '').split('/').some(p => ['graphql', '.', '..'].includes(p.toLowerCase()))) throw new ArtiumError('FLAG_BLOCKED')
  }
  const nativeGh = !help && (['issue comment', 'pr revert'].includes(cmd) || ['workflow enable', 'workflow disable'].includes(cmd) && /^\d+$/.test(rest[0]) || flags.get('body') === '' && ['issue create', 'issue edit', 'pr create', 'pr edit', 'project item-create', 'project item-edit'].includes(cmd) || flags.get('description') === '' && ['label edit', 'repo edit'].includes(cmd))
  const nativeRepoEdit = nativeGh && cmd === 'repo edit', mutation = route.effect === 'write' && !help ? { route: cmd, rest, flags, confirm: flags.get('confirm') } : undefined
  return { args: [...routeWords!, ...(nativeRepoEdit ? [flags.get('repo')!] : rest), ...[...flags].filter(([n]) => n !== 'confirm' && !(nativeRepoEdit && n === 'repo') && !(cmd === 'project item-edit' && n === 'owner')).flatMap(([n, v]) => n === 'field' ? fields.map(f => `--field=${f}`) : allFlags[n] === 'boolean' ? [nativeGh && cmd === 'issue edit' && n === 'no-type' ? '--remove-type' : `--${n}`] : cmd === 'run view' && ['job', 'conclusion'].includes(n) ? [`--${n}`, v] : [`--${n}=${v}`])],
    fileArguments: uploads.map((_, i) => routeWords!.length + 1 + i), invocation: { command: cmd, help, nativeGh }, mutation, effect: mutation?.confirm ? 'write' as const : 'read' as const }
}

function readBack(call: ReturnType<typeof ghArguments>) {
  const { route, rest, flags } = call.mutation!, [group, action] = route.split(' '), repo = flags.get('repo')
  const checkArgs: string[] = group === 'project'
    ? (() => { const o = flags.get(route === 'project copy' ? 'target-owner' : 'owner')!; return ['project', ...(['edit', 'close'].includes(action) ? ['view', rest[0], '--owner', o] : [...(['create', 'copy', 'item-edit'].includes(action) ? ['list'] : ['item-list', ...rest]), '--owner', o, '--limit', '100'])] })()
    : route.startsWith('issue subissue ') ? ['issue', 'subissue', 'list', rest[0]]
    : group === 'label' || group === 'variable' ? [group, 'list']
    : group === 'workflow' && action === 'run' ? ['run', 'list', '--workflow', rest[0], '--limit', '100']
    : group === 'workflow' ? (/^\d+$/.test(rest[0]) ? ['api', `/repos/${repo}/actions/workflows/${rest[0]}`] : ['api', `/repos/${repo}/actions/workflows?per_page=100`, '--paginate'])
    : route === 'pr revert' || route === 'issue transfer' ? [group, 'list', '--state', 'all', '--limit', '100']
    : route === 'release upload' ? ['api', `/repos/${repo}/releases?per_page=100`, '--paginate', '--jq', `.[] | select(.tag_name == ${JSON.stringify(rest[0])}) | {tag_name, draft, assets: [.assets[] | {name, state, size}]}`]
    : group === 'repo' && action === 'create' ? ['repo', 'list', rest[0].split('/')[0], '--limit', '100']
    : group === 'repo' && action === 'fork' ? ['api', `/repos/${repo}/forks?per_page=100`]
    : action === 'create' ? [group, 'list', '--limit', '100', ...(['issue', 'pr'].includes(group) ? ['--state', 'all'] : [])]
    : [group, 'view', ...(group === 'repo' ? [] : [rest[0]]), ...(['issue', 'pr', 'discussion'].includes(group) ? ['--comments'] : [])]
  if (repo && checkArgs[0] !== 'api') checkArgs.push('-R', route === 'issue transfer' ? flags.get('to-repo')! : repo)
  if (route === 'pr review') checkArgs.push('--reviews')
  return { operation: route, target: repo ?? 'managed GitHub resource', checkArgs, afterCheck: 'Inspect the affected resource, all relevant pages and GitHub audit evidence. A missing result does not prove failure; never blindly replay the write' }
}

// A mutation is authorized while it is previewed as well as when it is confirmed.
const ghLimits = (call: ReturnType<typeof ghArguments>, s: Record<string, unknown>) => { if (call.mutation) authorizeOperation(call.mutation.route, s) }
export function createGhAdapter(source: SecretSource, tokens = new GithubAppTokenCache()): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'gh-axi', sendsCallerData: [], argumentDependentCommands: [], index, credentialProfile: ghProfile, authorizeOperation, prepareLimits: ghLimits, parse: ghArguments, rawApi: { commands: ['api'], writes: false }, invalidateCredential: r => tokens.replace(r.id, r.revision ?? 0),
    sensitiveArguments: args => {
      if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) return { flags: sensitiveFlags, positions: [] }
      const { positionals, positionalIndices, routeWords } = parseGhRaw(args), numSel = ['issue', 'pr', 'discussion', 'run', 'workflow', 'project'].includes(positionals[0])
      return { flags: sensitiveFlags, positions: positionalIndices.slice(routeWords?.length ?? positionals.length).filter((i, ord) => !(numSel && ord === 0 && /^\d+$/.test(args[i]))) }
    },
    async prepare(call, _args, ref, input): Promise<PreparedCall> {
      if (ref.tool !== 'gh-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const settings = source.getSettings?.(ref) ?? {}; ghLimits(call, settings)
      const data = await loadCheckedCredential('gh-axi', source, ref, ghCredentialSchema), host = new URL(data.origin as string).host
      if (data.auth === 'device' && typeof data.accessTokenExpiresAt === 'number' && data.accessTokenExpiresAt <= Date.now()) throw new ArtiumError('CREDENTIAL_EXPIRED')
      const write = call.mutation ? readBack(call) : undefined
      if (call.mutation) {
        const confirm = createHash('sha256').update(JSON.stringify({ args: call.args, input, reference: ref, settings, checkArgs: write!.checkArgs })).digest('hex')
        if (!call.mutation.confirm) return { executable: toolPaths['gh-axi'], args: [], environment: {}, files: [], secrets: [], effect: 'read', preview: { operation: write!.operation, target: write!.target, confirm }, limits: { timeoutMs: runnerLimits.timeoutMs } }
        if (call.mutation.confirm !== confirm) throw new ArtiumError('INVALID_INPUT', 'Confirmation does not match this request, input, credential revision and write policy.', 'Preview the exact request again without --confirm.')
      }
      const token = data.auth === 'github-app' ? await tokens.acquire(ref, data, source.getTrust?.(ref)) : (data.auth === 'device' ? data.accessToken : data.token) as string
      return { ...call, executable: call.invocation.nativeGh ? '/usr/local/bin/gh' : toolPaths['gh-axi'], invocation: { ...call.invocation, ...(write ? { checkArgs: write.checkArgs } : {}), ...(data.auth === 'device' ? { credentialAuth: 'device' as const } : {}) },
        environment: { [host === 'github.com' || host.endsWith('.ghe.com') ? 'GH_TOKEN' : 'GH_ENTERPRISE_TOKEN']: token, GH_HOST: host, GH_BIN: '/usr/local/bin/gh', GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1', GH_NO_EXTENSION_UPDATE_NOTIFIER: '1', GH_SPINNER_DISABLED: '1', GH_TELEMETRY: '0', NO_COLOR: '1', GH_PAGER: 'cat', GOMEMLIMIT: '256MiB' },
        files: [], secrets: [token, ...(data.auth === 'github-app' ? [data.privateKey as string] : [])], effect: write ? 'write' : 'read', ...(write ? { write } : {}), limits: { timeoutMs: runnerLimits.timeoutMs, systemCaBundle: { transport: 'github' } } }
    },
  })
}
