import { createHash } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import { ArtiumError } from '../../shared/errors.js'
import { toolAllowsWrites, transferTool, type TransferScope } from '../../shared/api.js'
import { runnerLimits, toolPaths } from '../config.js'
import type { CredentialReference, ToolName } from '../store/credential-store.js'
import type { SecretSource } from '../store/secret-source.js'
import type { RunnerInput } from '../runner/input.js'
import type { CredentialProfile } from './credential-profile.js'
import type { Adapter, PreparedCall, TemporaryFile } from './types.js'
import { classifyCommand } from './classify.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { writePolicy } from './write-policy.js'

export interface InventoryRoute { command: string; effect?: string; canonicalCommand?: string; flags: Record<string, string | undefined>; [key: string]: any }
export interface IndexedRoute<R extends InventoryRoute = InventoryRoute> { route: R; words: readonly string[]; visibleFlags: readonly string[] }
export interface InventoryIndex<R extends InventoryRoute = InventoryRoute> { readonly commands: readonly R[]; readonly sorted: readonly IndexedRoute<R>[]; readonly byCommand: ReadonlyMap<string, R>; readonly allFlags: Readonly<Record<string, string>>; readonly allFlagNames: readonly string[]; readonly unsafeSet: ReadonlySet<string>; readonly blockedFlags: readonly string[]; readonly inputFileSet: ReadonlySet<string>; readonly visibleCommands: readonly string[] }

export function indexInventory<R extends InventoryRoute>(commands: readonly R[], unsafeOverrides: readonly string[] = [], inputFileFlags: readonly string[] = []): InventoryIndex<R> {
  const unsafeSet = new Set(unsafeOverrides), inputFileSet = new Set(inputFileFlags), byCommand = new Map<string, R>(), allFlags: Record<string, string> = Object.create(null), indexed: IndexedRoute<R>[] = [], visibleCommands: string[] = []
  for (const route of commands) {
    byCommand.set(route.command, route); if (route.effect !== 'blocked') visibleCommands.push(route.command)
    const visibleFlags: string[] = []
    for (const [n, k] of Object.entries(route.flags ?? {})) { if (k !== undefined) allFlags[n] = k; if (!unsafeSet.has(n)) visibleFlags.push(n) }
    indexed.push({ route, words: route.command ? route.command.split(' ') : [], visibleFlags })
  }
  return { commands, sorted: [...indexed].sort((a, b) => b.route.command.length - a.route.command.length), byCommand, allFlags, allFlagNames: Object.keys(allFlags).map(n => `--${n}`), unsafeSet, blockedFlags: unsafeOverrides.map(n => `--${n}`), inputFileSet, visibleCommands }
}

export function matchPrefixRoute<R extends InventoryRoute>(index: InventoryIndex<R>, tokens: readonly string[], pred?: (e: IndexedRoute<R>) => boolean): IndexedRoute<R> | undefined {
  for (const e of index.sorted) {
    if (pred && !pred(e)) continue
    if (!e.words.length) { if (!tokens.length || tokens[0].startsWith('-')) return e; continue }
    if (tokens.length >= e.words.length && e.words.every((w, i) => tokens[i] === w)) return e
  }
}

export function memoizeParse<T>(fn: (args: readonly string[], input?: RunnerInput) => T): (args: readonly string[], input?: RunnerInput) => T {
  const cache = new WeakMap<readonly string[], { input: RunnerInput | undefined, result: T }>()
  return (args, input) => { const hit = cache.get(args); if (hit && hit.input === input) return hit.result; const result = fn(args, input); cache.set(args, { input, result }); return result }
}

export function stageUploads(args: readonly string[], fileArguments: readonly number[] | undefined, input: RunnerInput | undefined, pathForFile: (n: string) => string): { args: string[], files: TemporaryFile[] } {
  const nextArgs = [...args], files: TemporaryFile[] = []
  for (const idx of fileArguments ?? []) { const f = input!.files!.find(x => x.name === nextArgs[idx])!, name = pathForFile(f.name); files.push({ name, content: Buffer.from(f.contentBase64, 'base64') }); nextArgs[idx] = `/proc/self/cwd/${name}` }
  return { args: nextArgs, files }
}

export function singleCredentialReader(source: SecretSource, reference: CredentialReference) {
  let loaded = false, raw: unknown
  const getCredential = async () => { if (!loaded) { raw = await source.getCredential(reference); loaded = true } return raw }
  const getSettings = async (): Promise<Record<string, unknown>> => source.getSettings ? source.getSettings(reference) : await getCredential() as Record<string, unknown>
  return { getCredential, getSettings }
}

export function hostWritePolicy(supportedOperations: readonly string[], unlocks: string, blocked: string) {
  const native = writePolicy({ supportedOperations, unlocks, blocked })
  return {
    read: (s: Record<string, unknown>) => native.read({ ...s, writes: s.hostWrites }),
    authorize: (s: Record<string, unknown>, a: (op: string) => boolean) => native.authorize({ ...s, writes: s.hostWrites }, a),
    update(s: Record<string, unknown>, i: Parameters<typeof native.update>[1]) { const { writes: pw, ...rest } = s, { writes, ...upd } = native.update({ ...rest, writes: s.hostWrites }, i); return { ...upd, ...(pw ? { writes: pw } : {}), hostWrites: writes ?? { allowWrites: false, operations: [] } } },
  }
}

export async function loadCheckedCredential<T>(tool: ToolName, source: SecretSource, reference: CredentialReference, schema: { safeParse: (v: unknown) => { success: true, data: T } | { success: false } }): Promise<T> {
  if (reference.tool !== tool) throw new ArtiumError('CREDENTIAL_INVALID')
  const p = schema.safeParse(await source.getCredential(reference)); if (!p.success) throw new ArtiumError('CREDENTIAL_INVALID'); return p.data
}

export const isReadOnlyCall = (tool: ToolName, data: Record<string, unknown>, source: SecretSource, ref: CredentialReference, open = false): boolean =>
  !open && (!toolAllowsWrites(tool, data) || Boolean(source.getSettings && !toolAllowsWrites(tool, source.getSettings(ref))))

export async function prepareArtifactCall(opts: {
  tool: ToolName, source: SecretSource, writeLog: string, profile: CredentialProfile, policy: { authorize: (s: Record<string, unknown>, a: (o: string) => boolean) => void },
  args: string[], reference: CredentialReference, scope: TransferScope, checkTransferTool?: boolean, readOnly?: boolean, patchData: (d: Record<string, unknown>, sc: TransferScope) => Record<string, unknown>,
}): Promise<PreparedCall> {
  const { tool, source, writeLog, profile, policy, args, reference, scope } = opts
  if (reference.tool !== tool || (opts.checkTransferTool && transferTool(scope.selection.operation) !== tool) || reference.revision !== scope.credentialRevision) throw new ArtiumError('REVISION_CONFLICT')
  const r = singleCredentialReader(source, reference); policy.authorize(await r.getSettings(), a => a === scope.selection.operation)
  const p = profile.credentialSchema.safeParse(await r.getCredential()); if (!p.success) throw new ArtiumError('CREDENTIAL_INVALID')
  return { executable: toolPaths[tool], args, ...profile.prepare(tool, opts.patchData(p.data, scope), writeLog, opts.readOnly ?? true), limits: { timeoutMs: runnerLimits.timeoutMs } }
}

export function verifySourceHashes(cache: Map<string, string>, key: string, resolvePath: (rel: string) => string | URL, sources: readonly { path: string, sha256: string }[], extraPrefix = ''): boolean {
  const fp = extraPrefix + sources.map(s => statSync(resolvePath(s.path)).mtimeMs).join(',')
  if (cache.get(key) === fp) return false
  for (const s of sources) if (createHash('sha256').update(readFileSync(resolvePath(s.path))).digest('hex') !== s.sha256) throw new ArtiumError('CREDENTIAL_INVALID')
  cache.set(key, fp); return true
}

export interface StandardParseResult { args: string[]; fileArguments: number[]; invocation: { command: string, help: boolean }; effect: 'read' | 'write'; flags: Map<string, string> }
export interface StandardParseOptions<R extends InventoryRoute> {
  tool: ToolName; index: InventoryIndex<R>; booleanFlags?: ReadonlySet<string>; isBooleanFlag?: (name: string, route: R) => boolean; openPassthroughs?: ReadonlySet<string>
  blockedCommands?: readonly string[]; downloadCommands?: ReadonlySet<string>; allowStdinFileFlags?: ReadonlySet<string>; rejectExtraUploads?: boolean; disallowDuplicateFlags?: boolean; rejectDashValue?: boolean; blockTerminator?: boolean
  keepInlineWhen?: (name: string, tokens: readonly string[], isFile: boolean) => boolean; onRoute?: (route: R, tokens: readonly string[]) => void; onBlockedDownload?: (route: R) => never; onUnknownCommand?: (tokens: readonly string[]) => never
}

export function parseStandardArgs<R extends InventoryRoute>(args: readonly string[], input: RunnerInput = {}, opts: StandardParseOptions<R>): StandardParseResult {
  const { tool, index } = opts, tokens = args.length ? [...args] : ['home']
  if (tokens.length === 1 && ['--version', '-v', '-V', '--help'].includes(tokens[0])) return { args: tokens, fileArguments: [], flags: new Map(), invocation: { command: tokens[0] === '--help' ? 'home' : 'version', help: tokens[0] === '--help' }, effect: 'read' }
  const matched = matchPrefixRoute(index, tokens), route = matched?.route
  if (route && opts.downloadCommands?.has(route.command) && opts.onBlockedDownload) opts.onBlockedDownload(route)
  if (!route) {
    if (opts.onUnknownCommand) opts.onUnknownCommand(tokens)
    if (opts.blockedCommands?.some(c => tokens.join(' ') === c || tokens.join(' ').startsWith(c + ' '))) throw new ArtiumError('FLAG_BLOCKED', `Command ${tokens[0]} is unavailable through artium.`)
    if (tokens[0].startsWith('-')) throw unknownFlag(tool, 'home', tokens[0], Object.keys(index.byCommand.get('home')?.flags ?? {}).filter(n => !index.unsafeSet.has(n)))
    throw invalidCommand(tool, tokens, index.visibleCommands)
  }
  if (route.effect === 'blocked') throw new ArtiumError('FLAG_BLOCKED', `Command ${route.command} is unavailable through ordinary tool runs.`, opts.downloadCommands?.has(route.command) ? 'Use artium-axi download --help for authenticated saving.' : undefined)
  opts.onRoute?.(route, tokens)
  const norm = tokens.slice(0, matched!.words.length), fileArguments: number[] = [], flags = new Map<string, string>(); let usesStdin = false
  for (let i = norm.length; i < tokens.length; i++) {
    const tok = tokens[i]; if (!tok.startsWith('-')) { norm.push(tok); continue }
    const m = /^--([a-z-]+)(?:=(.*))?$/s.exec(tok), name = m?.[1] ?? ''
    if (index.unsafeSet.has(name) || (opts.blockTerminator !== false && tok === '--')) throw new ArtiumError('FLAG_BLOCKED')
    if (!m || !Object.hasOwn(route.flags, name)) throw unknownFlag(tool, route.command, tok, matched!.visibleFlags)
    if (opts.disallowDuplicateFlags !== false && flags.has(name)) throw new ArtiumError('INVALID_INPUT')
    if (opts.isBooleanFlag ? opts.isBooleanFlag(name, route) : opts.booleanFlags?.has(name) ?? route.flags[name] === 'boolean') { if (m[2] !== undefined) throw new ArtiumError('INVALID_INPUT'); flags.set(name, 'true'); norm.push(tok); continue }
    const v = m[2] ?? tokens[++i]; if (v === undefined || (opts.rejectDashValue !== false && v.startsWith('--'))) throw new ArtiumError('INVALID_INPUT')
    flags.set(name, v); const isFile = index.inputFileSet.has(name)
    if (m[2] !== undefined && opts.keepInlineWhen?.(name, tokens, isFile)) norm.push(tok); else norm.push(`--${name}`, v)
    if (isFile) { if (v === '-' && opts.allowStdinFileFlags?.has(name)) usesStdin = true; else { if (!input.files?.some(f => f.name === v)) throw new ArtiumError('UNSUPPORTED_INPUT'); fileArguments.push(norm.length - 1) } }
  }
  if (input.stdin !== undefined && !usesStdin || opts.rejectExtraUploads && input.files?.some(f => !fileArguments.some(idx => norm[idx] === f.name))) throw new ArtiumError('UNSUPPORTED_INPUT')
  const help = flags.has('help')
  return { args: norm, fileArguments, flags, invocation: { command: route.command, help }, effect: route.effect === 'write' && !help && (flags.has('execute') || Boolean(opts.openPassthroughs?.has(route.command))) ? 'write' : 'read' }
}

export interface InventoryAdapterSpec<P extends { invocation: { command: string, help?: boolean }, effect?: 'read' | 'write' }> {
  name: ToolName; executable?: string; index: InventoryIndex; credentialProfile?: CredentialProfile; credentialSchema?: Adapter<unknown>['credentialSchema']; timeoutMs?: number; openPassthroughs?: readonly string[]; requiresRoleWriteGrant?: boolean
  parse: (args: readonly string[], input?: RunnerInput) => P; classifyRoutes?: readonly { command: string, effect?: string, canonicalCommand?: string }[]; classify?: Adapter<unknown>['classify']; argumentDependentCommands: Adapter<unknown>['argumentDependentCommands']; sendsCallerData: Adapter<unknown>['sendsCallerData']; executesWrite?: (p: P, a: readonly string[], i?: RunnerInput) => boolean
  authorizeOperation?: Adapter<unknown>['authorizeOperation']; prepareLimits?: (p: P, settings: Record<string, unknown>, a: readonly string[], i?: RunnerInput) => void; sensitiveArguments?: Adapter<unknown>['sensitiveArguments'] | 'all-flags-and-positions' | 'dynamic-flags-and-positions'; sensitiveInput?: Adapter<unknown>['sensitiveInput']
  rawApi?: { commands: readonly string[], writes: boolean, effect?: (p: P, a: readonly string[], i?: RunnerInput) => 'read' | 'write', pathPrefix?: (ref: CredentialReference) => Promise<string> }
  nestedOperations?: Adapter<unknown>['nestedOperations']; kubernetesContinuation?: Adapter<unknown>['kubernetesContinuation']; invalidateCredential?: Adapter<unknown>['invalidateCredential']; prepareArtifact?: Adapter<unknown>['prepareArtifact']; prepareForCaller?: Adapter<unknown>['prepareForCaller']
  prepare: (p: P, a: readonly string[], ref: CredentialReference, i?: RunnerInput, ctx?: { rawReadWrites: boolean }) => Promise<PreparedCall>
}

export function createInventoryAdapter<P extends { invocation: { command: string, help?: boolean }, effect?: 'read' | 'write' }>(spec: InventoryAdapterSpec<P>): Adapter<unknown> {
  // A bare call answered with help must run as help, because a tool without arguments may read live vendor data.
  const parse = memoizeParse((a, i) => { const call = spec.parse(a, i); return !a.length && call.invocation.help ? spec.parse(['--help'], i) : call })
  const classifyRoutes = spec.classifyRoutes ?? spec.index.commands
  const sensitiveArguments: Adapter<unknown>['sensitiveArguments'] = typeof spec.sensitiveArguments === 'function' ? spec.sensitiveArguments
    : spec.sensitiveArguments === 'dynamic-flags-and-positions' ? a => ({ flags: a.filter(x => x.startsWith('--')).map(x => x.split('=')[0]), positions: a.map((_, i) => i) })
    : a => ({ flags: spec.index.allFlagNames, positions: a.map((_, i) => i) })
  return {
    name: spec.name, executable: spec.executable ?? toolPaths[spec.name], credentialProfile: spec.credentialProfile, credentialSchema: spec.credentialSchema ?? spec.credentialProfile!.credentialSchema,
    timeoutMs: spec.timeoutMs ?? runnerLimits.timeoutMs, blockedFlags: spec.index.blockedFlags, allowedFlagValues: {}, sensitiveArguments,
    ...(spec.openPassthroughs ? { openPassthroughs: spec.openPassthroughs } : {}), ...(spec.requiresRoleWriteGrant ? { requiresRoleWriteGrant: true } : {}),
    ...(spec.sensitiveInput ? { sensitiveInput: spec.sensitiveInput } : {}), ...(spec.authorizeOperation ? { authorizeOperation: spec.authorizeOperation } : {}),
    ...(spec.nestedOperations ? { nestedOperations: spec.nestedOperations } : {}), ...(spec.kubernetesContinuation ? { kubernetesContinuation: spec.kubernetesContinuation } : {}),
    ...(spec.invalidateCredential ? { invalidateCredential: spec.invalidateCredential } : {}), ...(spec.prepareArtifact ? { prepareArtifact: spec.prepareArtifact } : {}),
    ...(spec.prepareForCaller ? { prepareForCaller: spec.prepareForCaller } : {}),
    ...(spec.prepareLimits ? { prepareLimits: (a, i, s) => spec.prepareLimits!(parse(a, i), s, a, i) } : {}),
    ...(spec.rawApi ? { rawApi: { commands: spec.rawApi.commands, writes: spec.rawApi.writes, help: (a, i) => Boolean(parse(a, i).invocation.help), ...(spec.rawApi.effect ? { effect: (a, i) => spec.rawApi!.effect!(parse(a, i), a, i) } : {}), ...(spec.rawApi.pathPrefix ? { pathPrefix: spec.rawApi.pathPrefix } : {}) } } : {}),
    validateArgs: (a, i) => parse(a, i).invocation,
    executesWrite: spec.executesWrite !== undefined ? (a, i) => spec.executesWrite!(parse(a, i), a, i) : (a, i) => parse(a, i).effect === 'write',
    argumentDependentCommands: spec.argumentDependentCommands,
    sendsCallerData: spec.sendsCallerData,
    classify: spec.classify ?? ((a, i) => classifyCommand(classifyRoutes, (x, y) => parse(x, y).invocation, a, i)),
    async prepare(a, ref, i, ctx) { return spec.prepare(parse(a, i), a, ref, i, ctx) },
  }
}
