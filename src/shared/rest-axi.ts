import { z } from 'zod'
import { ArtiumError } from './errors.js'
import { instanceNameSchema } from './instance.js'
import type { RunInput } from './api.js'

export const restAxiMethods = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] as const
export type RestMethod = (typeof restAxiMethods)[number]
export const restAxiDefaults = { timeoutMs: 30_000, maxTimeoutMs: 120_000, maxResponseBytes: 65_536, maxConfiguredResponseBytes: 2 * 1024 * 1024, maxPatterns: 32, maxPatternLength: 256, maxSkillBytes: 32 * 1024 } as const
export const blockedDefaultHeaderNames = new Set(['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'api-key']), blockedCallerHeaderNames = new Set(['host', 'content-length', 'transfer-encoding'])
const ctrlRe = /[\x00-\x1f\x7f]/, headerRe = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
export function assertNever(value: never): never { throw new Error(`Unexpected value: ${String(value)}`) }
export const isInsecureHttpAllowed = (env: NodeJS.ProcessEnv = process.env): boolean => env.ARTIUM_ALLOW_INSECURE_HTTP === '1'

function validateRestUrl(value: string, allowInsecureHttp: boolean, ctx: z.RefinementCtx): string {
  const fail = (message: string) => (ctx.addIssue({ code: 'custom', message }), z.NEVER)
  if (ctrlRe.test(value)) return fail('URL must not contain control characters.')
  let parsed: URL; try { parsed = new URL(value) } catch { return fail('URL must be a valid absolute URL.') }
  if (!(allowInsecureHttp ? ['https:', 'http:'] : ['https:']).includes(parsed.protocol)) return fail(allowInsecureHttp ? 'URL must use https:// or http://.' : 'URL must use https://.')
  if (parsed.username !== '' || parsed.password !== '') return fail('URL must not contain embedded credentials.')
  if (parsed.search !== '' || value.includes('?')) return fail('URL must not contain a query string.')
  if (parsed.hash !== '' || value.includes('#')) return fail('URL must not contain a fragment.')
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`
}
export const createRestUrlSchema = (allowInsecureHttp = false) => z.string().min(1).max(2048).transform((v, ctx) => validateRestUrl(v, allowInsecureHttp, ctx))
export const restPatternSchema = z.string().min(1).max(restAxiDefaults.maxPatternLength).superRefine((p, ctx) => { try { new RegExp(p) } catch { ctx.addIssue({ code: 'custom', message: 'Invalid regular expression.' }) } })
export const restPatternsSchema = z.array(restPatternSchema).max(restAxiDefaults.maxPatterns).default([])

export function createRestAuthSchema(allowInsecureHttp = false) {
  const s = z.string, o = z.strictObject
  return z.discriminatedUnion('type', [
    o({ type: z.literal('none') }), o({ type: z.literal('bearer'), token: s().min(1) }), o({ type: z.literal('basic'), username: s().min(1), password: s().min(1) }),
    o({ type: z.literal('api-key'), in: z.enum(['header', 'query']), name: s().min(1).max(128).refine(v => !ctrlRe.test(v), 'Invalid API key name.'), prefix: s().min(1).max(64).refine(v => !ctrlRe.test(v), 'Invalid API key prefix.').optional(), value: s().min(1) }),
    o({ type: z.literal('oauth2-client-credentials'), tokenUrl: createRestUrlSchema(allowInsecureHttp), clientId: s().min(1), clientSecret: s().min(1), scope: s().min(1).max(512).optional(), audience: s().min(1).max(512).optional(), clientAuth: z.enum(['body', 'basic']).default('body') }),
  ]).superRefine((auth, ctx) => {
    if (auth.type !== 'api-key') return
    if (auth.in === 'query') { if (auth.prefix !== undefined) ctx.addIssue({ code: 'custom', path: ['prefix'], message: 'API key prefix is allowed only when in is header.' }); for (const f of ['name', 'value'] as const) if (/[\uD800-\uDFFF]/u.test(auth[f])) ctx.addIssue({ code: 'custom', path: [f], message: 'API key query fields must contain valid Unicode.' }); return }
    if (!headerRe.test(auth.name)) ctx.addIssue({ code: 'custom', path: ['name'], message: 'API key header name is invalid.' })
    if (ctrlRe.test(auth.value) || /[^\x00-\xff]/.test(auth.value)) ctx.addIssue({ code: 'custom', path: ['value'], message: 'API key value must be valid in an HTTP header.' })
    if (auth.prefix && /[^\x00-\xff]/.test(auth.prefix)) ctx.addIssue({ code: 'custom', path: ['prefix'], message: 'API key prefix must be valid in an HTTP header.' })
  })
}
export const restAuthSchema = createRestAuthSchema(false)
export type RestAuth = z.infer<typeof restAuthSchema>

const restDefaultHeadersSchema = z.record(z.string().min(1).max(128), z.string().max(4096)).superRefine((headers, ctx) => {
  for (const [name, value] of Object.entries(headers)) {
    if (!headerRe.test(name) || ctrlRe.test(value)) ctx.addIssue({ code: 'custom', path: [name], message: 'Invalid default header name or value.' })
    else if (blockedDefaultHeaderNames.has(name.toLowerCase())) ctx.addIssue({ code: 'custom', path: [name], message: 'Authentication or session headers are forbidden in default headers.' })
  }
})

export function createRestInstanceConfigSchema(options?: { allowInsecureHttp?: boolean }) {
  const insecure = options?.allowInsecureHttp ?? false
  return z.strictObject({
    baseUrl: createRestUrlSchema(insecure), auth: createRestAuthSchema(insecure), defaultHeaders: restDefaultHeadersSchema.default({}), allowPatterns: restPatternsSchema, denyPatterns: restPatternsSchema,
    docsUrls: z.array(z.string().url().max(2048)).max(16).default([]), openApiUrl: z.string().url().max(2048).optional(), skill: z.string().refine(v => Buffer.byteLength(v, 'utf8') <= restAxiDefaults.maxSkillBytes, `Skill must be at most ${restAxiDefaults.maxSkillBytes} UTF-8 bytes.`).optional(),
    timeoutMs: z.number().int().min(100).max(restAxiDefaults.maxTimeoutMs).default(restAxiDefaults.timeoutMs), maxResponseBytes: z.number().int().min(1).max(restAxiDefaults.maxConfiguredResponseBytes).default(restAxiDefaults.maxResponseBytes),
  }).superRefine((cfg, ctx) => {
    const keyHdr = cfg.auth.type === 'api-key' ? cfg.auth.name.toLowerCase() : undefined
    for (const name of Object.keys(cfg.defaultHeaders)) {
      if (name.toLowerCase() === keyHdr) ctx.addIssue({ code: 'custom', path: ['defaultHeaders', name], message: 'Authentication or session headers are forbidden in default headers.' })
    }
  })
}
export const restInstanceConfigSchema = createRestInstanceConfigSchema({ allowInsecureHttp: false })
export type RestInstanceConfig = z.infer<typeof restInstanceConfigSchema>
export type SanitizedRestAuth = { type: 'none' } | { type: 'api-key', in: 'header' | 'query', name: string, prefix?: string } | { type: 'bearer' } | { type: 'basic', username: string } | { type: 'oauth2-client-credentials', tokenUrl: string, clientAuth: 'body' | 'basic', scope?: string, audience?: string }

export const sanitizeAuthForDescribe = (auth: RestAuth): SanitizedRestAuth => auth.type === 'none' || auth.type === 'bearer' ? { type: auth.type } : auth.type === 'basic' ? { type: 'basic', username: auth.username } : auth.type === 'api-key' ? { type: 'api-key', in: auth.in, name: auth.name, ...(auth.prefix !== undefined ? { prefix: auth.prefix } : {}) } : auth.type === 'oauth2-client-credentials' ? { type: 'oauth2-client-credentials', tokenUrl: auth.tokenUrl, clientAuth: auth.clientAuth, ...(auth.scope !== undefined ? { scope: auth.scope } : {}), ...(auth.audience !== undefined ? { audience: auth.audience } : {}) } : assertNever(auth)
const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64'), formEncoded = (v: string) => new URLSearchParams([['', v]]).toString().slice(1)
export const restBasicCredential = (a: Extract<RestAuth, { type: 'basic' }>) => b64(`${a.username}:${a.password}`), oauthBasicCredential = (a: Extract<RestAuth, { type: 'oauth2-client-credentials' }>) => b64(`${formEncoded(a.clientId)}:${formEncoded(a.clientSecret)}`)
export function collectRestSecrets(auth: RestAuth, accessToken?: string): string[] {
  const out = new Set<string>(), add = (...vs: (string | undefined)[]) => { for (const v of vs) if (v) out.add(v) }
  if (auth.type === 'api-key') add(auth.value); else if (auth.type === 'bearer') add(auth.token); else if (auth.type === 'basic') add(auth.password, restBasicCredential(auth))
  else if (auth.type === 'oauth2-client-credentials') { add(auth.clientId, auth.clientSecret, accessToken, formEncoded(auth.clientId), formEncoded(auth.clientSecret)); if (auth.clientAuth === 'basic') add(b64(`${auth.clientId}:${auth.clientSecret}`), oauthBasicCredential(auth)) }
  else if (auth.type !== 'none') assertNever(auth)
  return [...out]
}

declare const validatedRestTargetBrand: unique symbol
export interface ValidatedRestTarget { readonly [validatedRestTargetBrand]: 'ValidatedRestTarget'; readonly method: RestMethod; readonly canonicalPath: string; readonly url: URL; readonly query: readonly [string, string][] }
export interface RestCallResponse { status: number; ok: boolean; contentType: string | null; headers?: Record<string, string>; truncated: boolean; bytesRead: number; body: unknown }
export interface RestListEntry { name: string; description: string; baseUrl: string; authType: RestAuth['type']; hasDocs: boolean; hasSkill: boolean; hasFilters: boolean }
export interface RestDescribeOutput { name: string; description: string; baseUrl: string; auth: SanitizedRestAuth; defaultHeaders: Record<string, string>; allowPatterns: string[]; denyPatterns: string[]; docsUrls: string[]; openApiUrl?: string; skill?: string; timeoutMs: number; maxResponseBytes: number }
export type ParsedRestCommand = { command: 'help' } | { command: 'list' } | { command: 'describe' | 'doctor', instance: string } | { command: 'call'; instance: string; method: RestMethod; rawPath: string; query: [string, string][]; headers: [string, string][]; body?: { kind: 'body' | 'json' | 'file' | 'stdin', content: string | Uint8Array }; timeoutMs?: number; maxResponseBytes?: number; includeHeaders: boolean }

const flagMap: Record<string, string> = { '-q': '--query', '--query': '--query', '-H': '--header', '--header': '--header', '-d': '--body', '--body': '--body', '--json': '--json', '-f': '--file', '--file': '--file', '--timeout': '--timeout', '--max-bytes': '--max-bytes' }
type RestToken = { kind: 'help' } | { kind: 'flag', name: string, value?: string, index: number, inline: boolean, raw: string } | { kind: 'unknown', raw: string, index: number }
const isHelp = (a: string) => a === '--help' || a === '-h'
function scanRestCallTokens(args: readonly string[]): RestToken[] {
  const tokens: RestToken[] = []
  for (let i = 4; i < args.length; i++) {
    const raw = args[i]
    if (isHelp(raw)) { tokens.push({ kind: 'help' }); continue }
    if (raw === '--stdin' || raw === '--include-headers') { tokens.push({ kind: 'flag', name: raw, index: i, inline: false, raw }); continue }
    const eq = raw.indexOf('='), head = eq > 0 ? raw.slice(0, eq) : '', eqName = eq > 0 ? (head === '-f' ? '--file' : flagMap[head]) : undefined
    if (eqName && (head.startsWith('--') || head === '-f')) { tokens.push({ kind: 'flag', name: eqName, value: raw.slice(eq + 1), index: i, inline: true, raw }); continue }
    const name = flagMap[raw]; if (name) { const hasVal = i + 1 < args.length; tokens.push({ kind: 'flag', name, value: hasVal ? args[++i] : undefined, index: i, inline: false, raw }); continue }
    tokens.push({ kind: 'unknown', raw, index: i })
  }
  return tokens
}
const parsePosInt = (raw: string, flag: string) => { const n = /^[1-9]\d*$/.test(raw) ? Number(raw) : NaN; if (!Number.isSafeInteger(n) || n <= 0) throw new ArtiumError('INVALID_INPUT', `${flag} must be a positive integer.`); return n }
const parseQuery = (raw: string): [string, string] => { const i = raw.indexOf('='), k = i > 0 ? raw.slice(0, i) : '', v = i > 0 ? raw.slice(i + 1) : ''; if (!k || ctrlRe.test(k) || ctrlRe.test(v)) throw new ArtiumError('INVALID_INPUT', 'Query parameter must use key=value syntax.'); return [k, v] }
const parseHeader = (raw: string): [string, string] => { const i = raw.indexOf(':'), n = i > 0 ? raw.slice(0, i).trim() : '', v = i > 0 ? raw.slice(i + 1).trim() : ''; if (!n || !headerRe.test(n) || ctrlRe.test(v)) throw new ArtiumError('INVALID_INPUT', 'Header must use "Name: Value" syntax.'); if (blockedCallerHeaderNames.has(n.toLowerCase())) throw new ArtiumError('INVALID_INPUT', `Header ${n} cannot be set by caller.`); return [n, v] }

export function parseRestArgs(args: readonly string[], input?: RunInput): ParsedRestCommand {
  if (!args.length || args[0] === 'help' || isHelp(args[0])) return { command: 'help' }
  const sub = args[0], hasExtra = input?.stdin !== undefined || (input?.files?.length ?? 0) > 0
  if (sub === 'list') { if (args.slice(1).some(isHelp)) return { command: 'help' }; if (args.length !== 1 || hasExtra) throw new ArtiumError('INVALID_INPUT', 'Usage: artium-axi rest-axi list'); return { command: 'list' } }
  if (sub === 'describe' || sub === 'doctor') { if (args.slice(1).some(isHelp)) return { command: 'help' }; if (args.length !== 2 || hasExtra) throw new ArtiumError('INVALID_INPUT', `Usage: artium-axi rest-axi ${sub} <instance>`); const inst = instanceNameSchema.safeParse(args[1]); if (!inst.success) throw new ArtiumError('INVALID_INPUT', 'Invalid instance name.'); return { command: sub, instance: inst.data } }
  if (sub !== 'call') throw new ArtiumError('INVALID_INPUT', 'Usage: artium-axi rest-axi call <instance> <METHOD> <path> [flags]')
  if (args.slice(1, 4).some(isHelp)) return { command: 'help' }
  if (args.length < 4) throw new ArtiumError('INVALID_INPUT', 'Usage: artium-axi rest-axi call <instance> <METHOD> <path> [flags]')
  const inst = instanceNameSchema.safeParse(args[1]); if (!inst.success) throw new ArtiumError('INVALID_INPUT', 'Invalid instance name.')
  const method = args[2].toUpperCase() as RestMethod; if (!restAxiMethods.includes(method)) throw new ArtiumError('INVALID_INPUT', `Unsupported HTTP method: ${args[2]}`)
  const query: [string, string][] = [], headers: [string, string][] = [], bodies: Array<{ kind: 'body' | 'json' | 'file' | 'stdin', value?: string }> = []
  let timeoutMs: number | undefined, maxResponseBytes: number | undefined, includeHeaders = false
  for (const tok of scanRestCallTokens(args)) {
    if (tok.kind === 'help') return { command: 'help' }
    if (tok.kind === 'unknown' || (tok.inline && tok.raw.startsWith('-f='))) throw new ArtiumError('INVALID_INPUT', `Unknown flag or argument: ${tok.raw}`)
    if (tok.name === '--stdin') { bodies.push({ kind: 'stdin' }); continue }
    if (tok.name === '--include-headers') { includeHeaders = true; continue }
    if (tok.value === undefined) throw new ArtiumError('INVALID_INPUT', `Missing value for ${tok.raw}.`)
    if (tok.name === '--query') query.push(parseQuery(tok.value))
    else if (tok.name === '--header') headers.push(parseHeader(tok.value))
    else if (tok.name === '--timeout') timeoutMs = parsePosInt(tok.value, '--timeout')
    else if (tok.name === '--max-bytes') maxResponseBytes = parsePosInt(tok.value, '--max-bytes')
    else bodies.push({ kind: tok.name.slice(2) as 'body' | 'json' | 'file', value: tok.value })
  }
  if (bodies.length > 1) throw new ArtiumError('INVALID_INPUT', 'Body flags --body, --json, --file and --stdin are mutually exclusive.')
  let body: { kind: 'body' | 'json' | 'file' | 'stdin', content: string | Uint8Array } | undefined
  if (bodies.length === 1) {
    if (method === 'GET' || method === 'HEAD') throw new ArtiumError('INVALID_INPUT', `Request body is not allowed with ${method}.`)
    const chosen = bodies[0]
    if (chosen.kind === 'body') body = { kind: 'body', content: chosen.value ?? '' }
    else if (chosen.kind === 'json') { try { JSON.parse(chosen.value ?? '') } catch { throw new ArtiumError('INVALID_INPUT', 'Malformed JSON passed to --json.') }; body = { kind: 'json', content: chosen.value ?? '' } }
    else if (chosen.kind === 'stdin') { if (input?.stdin === undefined) throw new ArtiumError('INVALID_INPUT', 'Expected stdin content when --stdin is specified.'); body = { kind: 'stdin', content: input.stdin } }
    else { const f = input?.files?.find(c => c.name === chosen.value); if (!f) throw new ArtiumError('INVALID_INPUT', 'Expected uploaded file for --file.'); body = { kind: 'file', content: Buffer.from(f.contentBase64, 'base64') } }
  } else if (hasExtra) throw new ArtiumError('INVALID_INPUT', 'Unexpected stdin or file upload without --stdin or --file.')
  return { command: 'call', instance: inst.data, method, rawPath: args[3], query, headers, body, timeoutMs, maxResponseBytes, includeHeaders }
}

export const hasRestHelpFlag = (args: readonly string[]): boolean => !args.length || args[0] === 'help' || isHelp(args[0]) || ((args[0] === 'list' || args[0] === 'describe' || args[0] === 'doctor') && args.slice(1).some(isHelp)) || (args[0] === 'call' && (args.slice(1, 4).some(isHelp) || scanRestCallTokens(args).some(t => t.kind === 'help')))

export function scanRestCallCliInput(original: readonly string[]): { args: string[]; fileOption?: { index: number, inline: boolean, path: string }; useStdin: boolean } {
  const args = [...original]; if (args[0] !== 'call' || args.length < 4) return { args, useStdin: false }
  let fileOption: { index: number, inline: boolean, path: string } | undefined, useStdin = false, bodyCount = 0
  for (const tok of scanRestCallTokens(args)) {
    if (tok.kind === 'help') return { args: [...original], useStdin: false }
    if (tok.kind !== 'flag') continue
    if (tok.name === '--stdin') { useStdin = true; bodyCount++ }
    else if (tok.name === '--file') {
      if (tok.inline) { if (tok.raw.startsWith('-f=')) args[tok.index] = `--file=${tok.value!}`; fileOption = { index: tok.index, inline: true, path: tok.value! } }
      else { args[tok.value !== undefined ? tok.index - 1 : tok.index] = '--file'; if (tok.value !== undefined) fileOption = { index: tok.index, inline: false, path: tok.value } }
      bodyCount++
    } else if (tok.name === '--body' || tok.name === '--json') bodyCount++
  }
  return bodyCount > 1 ? { args, useStdin: false } : { args, fileOption, useStdin }
}
