import inventory from '../../../tools/inventories/awx-axi.json' with { type: 'json' }
import { ArtiumError } from '../../shared/errors.js'
import { writePolicy } from './write-policy.js'
import { runnerLimits, toolPaths } from '../config.js'
import type { RunnerInput } from '../runner/input.js'
import type { SecretSource } from '../store/secret-source.js'
import { CredentialProfile } from './credential-profile.js'
import type { Adapter } from './types.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { validateFileInput } from '../../shared/file-input.js'
import { awxInputBridge, awxPrivateOutput } from './awx-input.js'
import { createInventoryAdapter, indexInventory, loadCheckedCredential, matchPrefixRoute } from './factory.js'

export const awxManifest = { ...inventory, ...inventory.adapterBoundary }
const openPassthroughs = inventory.commands.filter(r => r.effect === 'passthrough-write').map(r => r.command), openSet = new Set(openPassthroughs)
const index = indexInventory(inventory.commands, awxManifest.unsafeOverrides), structuredFlagSet = new Set(awxManifest.structuredInputFlags)
export const awxWritePolicy = writePolicy({ allowDeletes: true, allowSecurityAdministration: true,
  unlocks: 'Named AWX writes for this tenant support preview and require explicit confirmation and AWX resource permission. Deletes and bulk host operations additionally require Allow destructive deletes. Security administration additionally requires Allow security administration. Both grants default off. Raw api writes need no grant here; this switch only lets them send launch credential passwords. Use user token-create for protected token delivery.',
  blocked: 'Unsafe overrides remain blocked. File flags upload local bytes privately; structured flags and SCM URLs accept inline text or @local-file. SCM URLs must have no userinfo, credential query parameters or fragments; use --credential and credential create/edit --inputs-file for SCM secrets. Already-retained AWX logs from URLs set outside Artium are AWX-held data, outside Artium SCM input protection. Credential inputs-file and password-file accept stdin (-). Server file paths are refused.' })
export const awxProfile = new CredentialProfile(inventory.credentialSchema, 'awx-axi'), awxCredentialSchema = awxProfile.credentialSchema

function validateScmUrl(content: unknown) {
  const url = typeof content === 'string' ? URL.parse(content) : null
  if (!url || url.username || url.password || url.hash || [...url.searchParams.keys()].some(k => /password|passwd|passphrase|token|secret|credential|authorization|apikey|accesskey|privatekey|signature|^sig$|^auth$|^key$/i.test(k.replace(/[-_]/g, '')))) {
    throw new ArtiumError('UNSUPPORTED_INPUT', 'SCM URLs must be valid URLs without userinfo, credential query parameters or fragments.', 'Use --credential to reference an AWX SCM credential. Supply its secrets through credential create/edit --inputs-file using the secure file channel.')
  }
}

function awxArguments(args: readonly string[], input: RunnerInput = {}) {
  validateFileInput('awx-axi', args, input)
  if (input.stdin !== undefined && args.some(a => ['--help', '--version', '-v', '-V'].includes(a))) throw new ArtiumError('UNSUPPORTED_INPUT')
  const empty = (cmd: string, help: boolean, a: string[]) => ({ args: a, fileArguments: [] as number[], structured: [] as [number, string][], invocation: { command: cmd, help }, effect: 'read' as const, configuration: false, mutation: false })
  if (args.length === 1 && ['--version', '-v', '-V', '--help'].includes(args[0])) return empty(args[0] === '--help' ? 'home' : 'version', args[0] === '--help', [...args])
  const flags = new Map<string, string | true>(), pos: string[] = []
  for (let i = 0; i < args.length; i++) {
    const tok = args[i]; if (!tok.startsWith('-')) { pos.push(tok); continue }
    const m = /^--([a-z-]+)(?:=(.*))?$/s.exec(tok); if (m && index.unsafeSet.has(m[1])) throw new ArtiumError('FLAG_BLOCKED')
    if (!m || !Object.hasOwn(index.allFlags, m[1])) { const mt = matchPrefixRoute(index, pos); throw unknownFlag('awx-axi', mt?.route.command ?? 'home', tok, mt?.visibleFlags ?? []) }
    const [, name, inline] = m, bool = index.allFlags[name] === 'boolean'
    if (flags.has(name) || bool && inline !== undefined) throw new ArtiumError('INVALID_INPUT')
    const val = bool ? true : inline ?? args[++i]; if (val === undefined) throw new ArtiumError('INVALID_INPUT'); flags.set(name, val)
  }
  if (!pos.length) pos.push('home')
  if (pos.length === 1 && flags.has('help') && inventory.discovery.commands.includes(pos[0])) return empty(pos[0], true, [pos[0], '--help'])
  const matched = matchPrefixRoute(index, pos); if (!matched) throw invalidCommand('awx-axi', pos, index.visibleCommands)
  const route = matched.route, schema: Record<string, string | undefined> = route.flags
  if (route.effect === 'blocked' && !flags.has('help')) {
    if (route.command === 'auth logout') throw new ArtiumError('INVALID_INPUT', 'Managed accounts do not retain a verified current PAT id for automatic logout.', 'Use artium-axi awx-axi user token-revoke <numeric-token-id> --dry-run, then repeat with --confirm. Removing an account does not revoke its PAT.')
    throw new ArtiumError('INVALID_INPUT', `Command ${route.command} is not yet supported through Artium.`)
  }
  for (const n of flags.keys()) if (!Object.hasOwn(schema, n)) throw new ArtiumError('INVALID_INPUT', `Unknown flag --${n} for awx-axi ${route.command}.`, `Valid flags: ${Object.keys(schema).filter(k => !k.endsWith('-file')).map(k => `--${k}`).join(', ')}.`)
  if (flags.has('help')) return empty(route.command, true, [...matched.words, '--help'])
  for (const [n, v] of flags) {
    if (typeof v === 'string' && v.startsWith('@') || n.endsWith('-file') && !(v === '-' && (n === 'password-file' || n === 'inputs-file' && pos[0] === 'credential') && input.stdin !== undefined) && !input.files?.some(f => f.name === v)) throw new ArtiumError('UNSUPPORTED_INPUT')
  }
  if (route.command === 'job watch' || flags.has('wait')) {
    const t = flags.get('timeout'), max = inventory.adapterBoundary.waitTimeoutSeconds
    if (t === undefined) flags.set('timeout', String(max))
    else if (!/^[1-9]\d*$/.test(String(t)) || Number(t) > max) throw new ArtiumError('INVALID_INPUT', `Waits last from 1 to ${max} seconds.`, 'Omit --timeout for the default, then resume with job watch if the job is still running.')
  }
  const dl = flags.get('download')
  if (dl !== undefined && (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(String(dl)) || ['tail', 'lines', 'full', 'ansi'].some(n => flags.has(n)))) throw new ArtiumError('INVALID_INPUT', 'job stdout --download takes a plain name of up to 64 characters and no range or format flags.', 'Use --download <name>; the log is delivered through a protected result reference, not written to a path.')
  const rest = pos.slice(matched.words.length), stdinFlags = [...flags].filter(([, v]) => v === '-').map(([n]) => n)
  if (input.stdin !== undefined && (stdinFlags.length !== 1 || !(stdinFlags[0] === 'password-file' || stdinFlags[0] === 'inputs-file' && pos[0] === 'credential'))) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (rest.length > route.positionals.names.length || rest.length < route.positionals.required) throw new ArtiumError('INVALID_INPUT')
  if (route.command === 'api post') { let t: string; try { t = decodeURIComponent(rest[0]) } catch { throw new ArtiumError('INVALID_INPUT') } if (/(?:^|\/)(?:personal_tokens|tokens)\/?$/i.test(t)) throw new ArtiumError('FLAG_BLOCKED', 'Raw AWX calls cannot issue credentials.', 'Use artium-axi awx-axi user token-create for protected token delivery.') }
  const configuration = route.effect === 'configuration-write'
  if (configuration && !flags.has('dry-run') && !flags.has('confirm')) throw new ArtiumError('FLAG_BLOCKED', 'Configuration writes require --confirm.', 'Preview with --dry-run, then repeat with --confirm.')
  const effect = route.effect === 'passthrough-write' || ['write', 'configuration-write'].includes(route.effect) && flags.has('confirm') && !flags.has('dry-run') ? 'write' as const : 'read' as const
  const readGroup = pos[0] === 'inventory' ? (route.command.includes('host-') ? 'host' : route.command.includes('group-') ? 'group' : route.command.includes('source-') || route.command === 'inventory sync' ? 'inventory-source' : 'inventory') : route.command === 'team credential-create' ? 'credential' : pos[0]
  const checkArgs = route.command === 'user token-revoke' ? ['user', 'list', '--limit', '100'] : pos[1] === 'launch' || route.command === 'job relaunch' ? ['job', 'list', '--type', 'all', '--limit', '100']
    : configuration && route.command.startsWith('workflow node-') ? ['workflow', route.command === 'workflow node-create' ? 'template-nodes' : 'template-node', rest[0]]
    : effect === 'write' && rest.length && !(configuration && (/(?:create|copy)$/.test(route.command) || /edit$/.test(route.command) && (flags.has('name') || flags.has('username')))) ? [readGroup, 'show', rest[0], ...(readGroup === 'job' && flags.has('type') ? ['--type', String(flags.get('type'))] : [])] : [readGroup, 'list', '--limit', '100']
  const norm = [...(route.command === 'home' ? [] : pos)], fileArguments: number[] = [], structured: [number, string][] = []
  for (const [n, val] of flags) {
    if (typeof val === 'string' && structuredFlagSet.has(n)) {
      const f = input.files?.find(x => x.name === val), c = f ? Buffer.from(f.contentBase64, 'base64').toString('utf8') : val
      if (c.startsWith('@')) throw new ArtiumError('UNSUPPORTED_INPUT'); if (n === 'scm-url') validateScmUrl(c); norm.push(`--${n}=private-input`); structured.push([norm.length - 1, c])
    } else if (n.endsWith('-file')) {
      if (pos[0] === 'api' && n === 'body-file') { const insp = (x: unknown): void => { if (x && typeof x === 'object') for (const [k, c] of Object.entries(x)) { if (k === 'scm_url') validateScmUrl(c); else insp(c) } }; let b: unknown; try { b = JSON.parse(Buffer.from(input.files!.find(f => f.name === val)!.contentBase64, 'base64').toString('utf8')) } catch {}; insp(b) }
      norm.push(`--${n}`, String(val)); if (val !== '-') fileArguments.push(norm.length - 1)
    } else norm.push(val === true ? `--${n}` : `--${n}=${val}`)
  }
  return { args: norm, fileArguments, structured, effect, configuration, mutation: ['write', 'configuration-write'].includes(route.effect), invocation: { command: route.command, help: false },
    ...(effect === 'write' ? { write: { operation: route.command, target: 'managed resource', ...(pos[0] === 'api' ? { checkArgs: [], afterCheck: 'Inspect the resource targeted or created by the request before retrying; it may differ from the mutation URL' } : { checkArgs, afterCheck: 'Inspect the affected resource and any additional pages before retrying; absence from this limited read does not prove failure' }) } } : {}) }
}

type AwxCall = ReturnType<typeof awxArguments>
const awxSecurityCommand = (command: string) => index.byCommand.get(command)?.securityAdministration === true
const awxDestructiveCommand = (command: string) => !openSet.has(command) && /(?:^|[ -])delete$|^inventory host-bulk-create$/.test(command)
const awxSecurity = (norm: AwxCall) => norm.mutation && awxSecurityCommand(norm.invocation.command)
// Deletes, bulk host creation and security administration need their own switch, on a preview as on a confirmed change.
function awxSwitchLimits(destructive: boolean, security: boolean, s: Record<string, unknown>): void {
  if (destructive && s.allowDeletes !== true) throw new ArtiumError('FLAG_BLOCKED', 'Destructive deletes and bulk host operations are disabled for this tool.', 'Ask an administrator to enable Allow destructive deletes, then preview with --dry-run and repeat with --confirm.')
  if (security && s.allowSecurityAdministration !== true) throw new ArtiumError('FLAG_BLOCKED', 'Security administration is disabled for this tool.', 'Ask an administrator to enable Allow security administration (allowSecurityAdministration), then preview with --dry-run and repeat with --confirm.')
}
const awxMutationLimits = (norm: AwxCall, s: Record<string, unknown>) => awxSwitchLimits(!norm.invocation.help && awxDestructiveCommand(norm.invocation.command), awxSecurity(norm), s)
/** The switches a write command needs besides Allow writes, checked from its name alone for the access preview. */
export const awxCommandLimits = (command: string, s: Record<string, unknown>) => awxSwitchLimits(awxDestructiveCommand(command), awxSecurityCommand(command), s)
const awxLimits = (norm: AwxCall, s: Record<string, unknown>) => { awxMutationLimits(norm, s); if (norm.mutation && !norm.invocation.help && s.allowWrites !== true) throw new ArtiumError('FLAG_BLOCKED') }

// Up to 0.2.0 the CLI itself refused these spellings; other spellings of the route were sent and still are.
const startsBulkLaunch = (path: string) => { try { return /(?:^|\/)bulk\/job_launch$/.test(decodeURIComponent(path).toLowerCase().replace(/\/$/, '')) } catch { return false } }

export function createAwxAdapter(source: SecretSource): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'awx-axi', sendsCallerData: [], argumentDependentCommands: [], index, credentialProfile: awxProfile, openPassthroughs, parse: awxArguments, rawApi: { commands: ['api get', 'api post', 'api put', 'api patch', 'api delete'], writes: true }, prepareLimits: awxLimits,
    sensitiveArguments: a => ({ flags: index.allFlagNames, positions: a.map((_, i) => i).filter(i => i > 1) }),
    async prepare(norm, _a, ref, input) {
      if (ref.tool !== 'awx-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const open = !norm.invocation.help && openSet.has(norm.invocation.command), security = awxSecurity(norm), reqWrite = norm.mutation && !norm.invocation.help, settings = source.getSettings?.(ref)
      if (settings) awxLimits(norm, settings)
      const data = await loadCheckedCredential('awx-axi', source, ref, awxCredentialSchema); awxMutationLimits(norm, data)
      const ro = data.allowWrites !== true; if (reqWrite && ro) throw new ArtiumError('FLAG_BLOCKED')
      if (open && startsBulkLaunch(norm.args[2])) throw new ArtiumError('FLAG_BLOCKED', 'Raw AWX calls cannot start jobs through bulk/job_launch.', 'Launch each job on its own with artium-axi awx-axi template launch or workflow launch.')
      const profile = awxProfile.prepare('awx-axi', data, undefined, ro && !open)
      const granted = norm.mutation && !ro, flag = (on: boolean) => on ? '1' : '0'
      Object.assign(profile.environment, { AWX_AXI_ALLOW_CONFIG_WRITES: flag(granted), AWX_AXI_ALLOW_SECURITY_WRITES: flag(granted), AWX_AXI_ALLOW_CREDENTIAL_PASSWORDS: flag(granted || open && !ro),
        AWX_AXI_ALLOW_DELETES: flag(granted && data.allowDeletes === true && (!settings || settings.allowDeletes === true)) })
      const { structured, ...call } = norm, prefix = ['--input-type=module', '-e', awxInputBridge, toolPaths['awx-axi']], tokenCreate = call.effect === 'write' && call.invocation.command === 'user token-create', stdoutDl = call.invocation.command === 'job stdout' && call.args.some(a => a.startsWith('--download='))
      const bridge = Boolean(structured.length || input?.files?.length || input?.stdin !== undefined || tokenCreate || stdoutDl || !call.invocation.help && (call.invocation.command.startsWith('api ') || ['inventory show', 'inventory constructed-show', 'project show', 'activity-stream show'].includes(call.invocation.command)))
      const output = bridge ? awxPrivateOutput(input ?? {}, structured, call.args) : undefined
      if (output) profile.files.push({ name: 'awx-input.json', content: JSON.stringify({ values: structured, output }) })
      return { executable: bridge ? process.execPath : toolPaths['awx-axi'], ...call, requiresPreview: security,
        ...(tokenCreate ? { protectedResult: { source: 'file' as const, operation: 'token-create', name: 'awx-token.txt', flag: '--artium-result' } } : {}),
        ...(stdoutDl ? { protectedResult: { source: 'file' as const, operation: 'stdout-download', name: 'awx-stdout.log', flag: '--artium-result' } } : {}),
        ...(bridge ? { args: [...prefix, ...call.args], fileArguments: call.fileArguments.map(i => i + prefix.length) } : {}), ...profile, limits: { timeoutMs: runnerLimits.timeoutMs, ...(output ? { privateOutput: output } : {}) } }
    },
  })
}
