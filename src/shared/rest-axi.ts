import { z } from 'zod'
import { ArtiumError } from './errors.js'
import { instanceNameSchema } from './instance.js'
import type { RunInput } from './api.js'

export const restAxiMethods = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] as const
export type RestMethod = (typeof restAxiMethods)[number]
export const restAxiDefaults = {
  timeoutMs: 30_000, maxTimeoutMs: 120_000, maxResponseBytes: 65_536,
  maxConfiguredResponseBytes: 2 * 1024 * 1024, maxPatterns: 32, maxPatternLength: 256, maxSkillBytes: 32 * 1024,
} as const
export const blockedDefaultHeaderNames = new Set(['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'api-key'])
export const blockedCallerHeaderNames = new Set(['host', 'content-length', 'transfer-encoding'])
const controlCharPattern = /[\x00-\x1f\x7f]/
const headerNamePattern = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

export function assertNever(value: never): never { throw new Error(`Unexpected value: ${String(value)}`) }
export function isInsecureHttpAllowed(environment: NodeJS.ProcessEnv = process.env): boolean {
  return environment.ARTIUM_ALLOW_INSECURE_HTTP === '1'
}

function validateRestUrl(value: string, allowInsecureHttp: boolean, ctx: z.RefinementCtx): string {
  if (controlCharPattern.test(value)) { ctx.addIssue({ code: 'custom', message: 'URL must not contain control characters.' }); return z.NEVER }
  let parsed: URL
  try { parsed = new URL(value) } catch { ctx.addIssue({ code: 'custom', message: 'URL must be a valid absolute URL.' }); return z.NEVER }
  if (!(allowInsecureHttp ? ['https:', 'http:'] : ['https:']).includes(parsed.protocol)) {
    ctx.addIssue({ code: 'custom', message: allowInsecureHttp ? 'URL must use https:// or http://.' : 'URL must use https://.' })
    return z.NEVER
  }
  if (parsed.username !== '' || parsed.password !== '') { ctx.addIssue({ code: 'custom', message: 'URL must not contain embedded credentials.' }); return z.NEVER }
  if (parsed.search !== '' || value.includes('?')) { ctx.addIssue({ code: 'custom', message: 'URL must not contain a query string.' }); return z.NEVER }
  if (parsed.hash !== '' || value.includes('#')) { ctx.addIssue({ code: 'custom', message: 'URL must not contain a fragment.' }); return z.NEVER }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`
}

export function createRestUrlSchema(allowInsecureHttp = false) {
  return z.string().min(1).max(2048).transform((value, ctx) => validateRestUrl(value, allowInsecureHttp, ctx))
}

export const restPatternSchema = z.string().min(1).max(restAxiDefaults.maxPatternLength).superRefine((pattern, ctx) => {
  try { new RegExp(pattern) } catch { ctx.addIssue({ code: 'custom', message: 'Invalid regular expression.' }) }
})
export const restPatternsSchema = z.array(restPatternSchema).max(restAxiDefaults.maxPatterns).default([])

export function createRestAuthSchema(allowInsecureHttp = false) {
  return z.discriminatedUnion('type', [
    z.strictObject({ type: z.literal('none') }),
    z.strictObject({
      type: z.literal('api-key'), in: z.enum(['header', 'query']),
      name: z.string().min(1).max(128).refine(v => !controlCharPattern.test(v), 'Invalid API key name.'),
      prefix: z.string().min(1).max(64).refine(v => !controlCharPattern.test(v), 'Invalid API key prefix.').optional(),
      value: z.string().min(1),
    }),
    z.strictObject({ type: z.literal('bearer'), token: z.string().min(1) }),
    z.strictObject({ type: z.literal('basic'), username: z.string().min(1), password: z.string().min(1) }),
    z.strictObject({
      type: z.literal('oauth2-client-credentials'), tokenUrl: createRestUrlSchema(allowInsecureHttp),
      clientId: z.string().min(1), clientSecret: z.string().min(1),
      scope: z.string().min(1).max(512).optional(), audience: z.string().min(1).max(512).optional(),
      clientAuth: z.enum(['body', 'basic']).default('body'),
    }),
  ]).superRefine((auth, ctx) => {
    if (auth.type === 'api-key' && auth.in === 'query' && auth.prefix !== undefined) {
      ctx.addIssue({ code: 'custom', path: ['prefix'], message: 'API key prefix is allowed only when in is header.' })
    }
    if (auth.type === 'api-key' && auth.in === 'header') {
      if (!headerNamePattern.test(auth.name)) {
        ctx.addIssue({ code: 'custom', path: ['name'], message: 'API key header name is invalid.' })
      }
      if (controlCharPattern.test(auth.value) || /[^\x00-\xff]/.test(auth.value)) {
        ctx.addIssue({ code: 'custom', path: ['value'], message: 'API key value must be valid in an HTTP header.' })
      }
      if (auth.prefix && /[^\x00-\xff]/.test(auth.prefix)) {
        ctx.addIssue({ code: 'custom', path: ['prefix'], message: 'API key prefix must be valid in an HTTP header.' })
      }
    }
    if (auth.type === 'api-key' && auth.in === 'query') {
      for (const field of ['name', 'value'] as const) {
        if (/[\uD800-\uDFFF]/u.test(auth[field])) {
          ctx.addIssue({ code: 'custom', path: [field], message: 'API key query fields must contain valid Unicode.' })
        }
      }
    }
  })
}

export const restAuthSchema = createRestAuthSchema(false)
export type RestAuth = z.infer<typeof restAuthSchema>

export function createRestInstanceConfigSchema(options?: { allowInsecureHttp?: boolean }) {
  const allowInsecureHttp = options?.allowInsecureHttp ?? false
  return z.strictObject({
    baseUrl: createRestUrlSchema(allowInsecureHttp),
    auth: createRestAuthSchema(allowInsecureHttp),
    defaultHeaders: z.record(z.string().min(1).max(128), z.string().max(4096)).default({}),
    allowPatterns: restPatternsSchema,
    denyPatterns: restPatternsSchema,
    docsUrls: z.array(z.string().url().max(2048)).max(16).default([]),
    openApiUrl: z.string().url().max(2048).optional(),
    skill: z.string().refine(v => Buffer.byteLength(v, 'utf8') <= restAxiDefaults.maxSkillBytes,
      `Skill must be at most ${restAxiDefaults.maxSkillBytes} UTF-8 bytes.`).optional(),
    timeoutMs: z.number().int().min(100).max(restAxiDefaults.maxTimeoutMs).default(restAxiDefaults.timeoutMs),
    maxResponseBytes: z.number().int().min(1).max(restAxiDefaults.maxConfiguredResponseBytes).default(restAxiDefaults.maxResponseBytes),
  }).superRefine((config, ctx) => {
    const apiKeyHeader = config.auth.type === 'api-key' ? config.auth.name.toLowerCase() : undefined
    for (const [name, value] of Object.entries(config.defaultHeaders)) {
      if (!headerNamePattern.test(name) || controlCharPattern.test(value)) {
        ctx.addIssue({ code: 'custom', path: ['defaultHeaders', name], message: 'Invalid default header name or value.' })
        continue
      }
      const lower = name.toLowerCase()
      if (blockedDefaultHeaderNames.has(lower) || (apiKeyHeader !== undefined && lower === apiKeyHeader)) {
        ctx.addIssue({ code: 'custom', path: ['defaultHeaders', name], message: 'Authentication or session headers are forbidden in default headers.' })
      }
    }
  })
}

export const restInstanceConfigSchema = createRestInstanceConfigSchema({ allowInsecureHttp: false })
export type RestInstanceConfig = z.infer<typeof restInstanceConfigSchema>

export type SanitizedRestAuth =
  | { type: 'none' }
  | { type: 'api-key', in: 'header' | 'query', name: string, prefix?: string }
  | { type: 'bearer' }
  | { type: 'basic', username: string }
  | { type: 'oauth2-client-credentials', tokenUrl: string, clientAuth: 'body' | 'basic', scope?: string, audience?: string }

export function sanitizeAuthForDescribe(auth: RestAuth): SanitizedRestAuth {
  switch (auth.type) {
    case 'none': return { type: 'none' }
    case 'api-key': return { type: 'api-key', in: auth.in, name: auth.name, ...(auth.prefix !== undefined ? { prefix: auth.prefix } : {}) }
    case 'bearer': return { type: 'bearer' }
    case 'basic': return { type: 'basic', username: auth.username }
    case 'oauth2-client-credentials':
      return { type: 'oauth2-client-credentials', tokenUrl: auth.tokenUrl, clientAuth: auth.clientAuth,
        ...(auth.scope !== undefined ? { scope: auth.scope } : {}), ...(auth.audience !== undefined ? { audience: auth.audience } : {}) }
    default: return assertNever(auth)
  }
}

export function restBasicCredential(auth: Extract<RestAuth, { type: 'basic' }>): string {
  return Buffer.from(`${auth.username}:${auth.password}`, 'utf8').toString('base64')
}

const formEncoded = (value: string) => new URLSearchParams([['', value]]).toString().slice(1)

export function oauthBasicCredential(auth: Extract<RestAuth, { type: 'oauth2-client-credentials' }>): string {
  return Buffer.from(`${formEncoded(auth.clientId)}:${formEncoded(auth.clientSecret)}`, 'utf8').toString('base64')
}

export function collectRestSecrets(auth: RestAuth, accessToken?: string): string[] {
  const values = new Set<string>()
  const add = (value: string | undefined) => { if (value) values.add(value) }
  switch (auth.type) {
    case 'none': break
    case 'api-key': add(auth.value); break
    case 'bearer': add(auth.token); break
    case 'basic': add(auth.password); add(restBasicCredential(auth)); break
    case 'oauth2-client-credentials':
      add(auth.clientId); add(auth.clientSecret); add(accessToken)
      add(formEncoded(auth.clientId)); add(formEncoded(auth.clientSecret))
      if (auth.clientAuth === 'basic') {
        add(Buffer.from(`${auth.clientId}:${auth.clientSecret}`, 'utf8').toString('base64'))
        add(oauthBasicCredential(auth))
      }
      break
    default: assertNever(auth)
  }
  return [...values]
}

declare const validatedRestTargetBrand: unique symbol
export interface ValidatedRestTarget {
  readonly [validatedRestTargetBrand]: 'ValidatedRestTarget'
  readonly method: RestMethod
  readonly canonicalPath: string
  readonly url: URL
  readonly query: readonly [string, string][]
}

export interface RestCallResponse {
  status: number; ok: boolean; contentType: string | null; headers?: Record<string, string>
  truncated: boolean; bytesRead: number; body: unknown
}
export interface RestListEntry {
  name: string; description: string; baseUrl: string; authType: RestAuth['type']
  hasDocs: boolean; hasSkill: boolean; hasFilters: boolean
}
export interface RestDescribeOutput {
  name: string; description: string; baseUrl: string; auth: SanitizedRestAuth; defaultHeaders: Record<string, string>
  allowPatterns: string[]; denyPatterns: string[]; docsUrls: string[]; openApiUrl?: string; skill?: string
  timeoutMs: number; maxResponseBytes: number
}
export type ParsedRestCommand =
  | { command: 'help' }
  | { command: 'list' }
  | { command: 'describe', instance: string }
  | { command: 'doctor', instance: string }
  | {
    command: 'call'; instance: string; method: RestMethod; rawPath: string; query: [string, string][]
    headers: [string, string][]; body?: { kind: 'body' | 'json' | 'file' | 'stdin', content: string | Uint8Array }
    timeoutMs?: number; maxResponseBytes?: number; includeHeaders: boolean
  }

function parsePositiveIntFlag(raw: string, flag: string): number {
  const value = /^[1-9]\d*$/.test(raw) ? Number(raw) : NaN
  if (!Number.isSafeInteger(value) || value <= 0) throw new ArtiumError('INVALID_INPUT', `${flag} must be a positive integer.`)
  return value
}

function parseQueryFlag(raw: string): [string, string] {
  const separator = raw.indexOf('=')
  const key = separator > 0 ? raw.slice(0, separator) : ''
  const value = separator > 0 ? raw.slice(separator + 1) : ''
  if (!key || controlCharPattern.test(key) || controlCharPattern.test(value)) throw new ArtiumError('INVALID_INPUT', 'Query parameter must use key=value syntax.')
  return [key, value]
}

function parseHeaderFlag(raw: string): [string, string] {
  const separator = raw.indexOf(':')
  const name = separator > 0 ? raw.slice(0, separator).trim() : ''
  const value = separator > 0 ? raw.slice(separator + 1).trim() : ''
  if (!name || !headerNamePattern.test(name) || controlCharPattern.test(value)) throw new ArtiumError('INVALID_INPUT', 'Header must use "Name: Value" syntax.')
  if (blockedCallerHeaderNames.has(name.toLowerCase())) throw new ArtiumError('INVALID_INPUT', `Header ${name} cannot be set by caller.`)
  return [name, value]
}

export function parseRestArgs(args: readonly string[], input?: RunInput): ParsedRestCommand {
  if (args.length === 0 || args[0] === 'help' || args[0] === '--help' || args[0] === '-h') return { command: 'help' }
  const subcommand = args[0]
  if (subcommand === 'list') {
    if (args.slice(1).some(arg => arg === '--help' || arg === '-h')) return { command: 'help' }
    if (args.length !== 1 || input?.stdin !== undefined || (input?.files?.length ?? 0) > 0) throw new ArtiumError('INVALID_INPUT', 'Usage: artium-axi rest-axi list')
    return { command: 'list' }
  }
  if (subcommand === 'describe' || subcommand === 'doctor') {
    if (args.slice(1).some(arg => arg === '--help' || arg === '-h')) return { command: 'help' }
    if (args.length !== 2 || input?.stdin !== undefined || (input?.files?.length ?? 0) > 0) throw new ArtiumError('INVALID_INPUT', `Usage: artium-axi rest-axi ${subcommand} <instance>`)
    const instance = instanceNameSchema.safeParse(args[1])
    if (!instance.success) throw new ArtiumError('INVALID_INPUT', 'Invalid instance name.')
    return { command: subcommand, instance: instance.data }
  }
  if (subcommand !== 'call') throw new ArtiumError('INVALID_INPUT', 'Usage: artium-axi rest-axi call <instance> <METHOD> <path> [flags]')
  if (args.slice(1, 4).some(arg => arg === '--help' || arg === '-h')) return { command: 'help' }
  if (args.length < 4) throw new ArtiumError('INVALID_INPUT', 'Usage: artium-axi rest-axi call <instance> <METHOD> <path> [flags]')
  const parsedInstance = instanceNameSchema.safeParse(args[1])
  if (!parsedInstance.success) throw new ArtiumError('INVALID_INPUT', 'Invalid instance name.')
  const upperMethod = args[2].toUpperCase()
  if (!restAxiMethods.includes(upperMethod as RestMethod)) throw new ArtiumError('INVALID_INPUT', `Unsupported HTTP method: ${args[2]}`)
  const method = upperMethod as RestMethod
  const rawPath = args[3]
  const query: [string, string][] = []
  const headers: [string, string][] = []
  const bodyFlags: Array<{ kind: 'body' | 'json' | 'file' | 'stdin', value?: string }> = []
  let timeoutMs: number | undefined
  let maxResponseBytes: number | undefined
  let includeHeaders = false

  for (let index = 4; index < args.length; index++) {
    const token = args[index]
    const nextValue = (flag: string): string => {
      if (index + 1 >= args.length) throw new ArtiumError('INVALID_INPUT', `Missing value for ${flag}.`)
      return args[++index]
    }
    if (token === '--help' || token === '-h') return { command: 'help' }
    if (token === '-q' || token === '--query') query.push(parseQueryFlag(nextValue(token)))
    else if (token.startsWith('--query=')) query.push(parseQueryFlag(token.slice(8)))
    else if (token === '-H' || token === '--header') headers.push(parseHeaderFlag(nextValue(token)))
    else if (token.startsWith('--header=')) headers.push(parseHeaderFlag(token.slice(9)))
    else if (token === '-d' || token === '--body') bodyFlags.push({ kind: 'body', value: nextValue(token) })
    else if (token.startsWith('--body=')) bodyFlags.push({ kind: 'body', value: token.slice(7) })
    else if (token === '--json') bodyFlags.push({ kind: 'json', value: nextValue(token) })
    else if (token.startsWith('--json=')) bodyFlags.push({ kind: 'json', value: token.slice(7) })
    else if (token === '-f' || token === '--file') bodyFlags.push({ kind: 'file', value: nextValue(token) })
    else if (token.startsWith('--file=')) bodyFlags.push({ kind: 'file', value: token.slice(7) })
    else if (token === '--stdin') bodyFlags.push({ kind: 'stdin' })
    else if (token === '--timeout') timeoutMs = parsePositiveIntFlag(nextValue(token), '--timeout')
    else if (token.startsWith('--timeout=')) timeoutMs = parsePositiveIntFlag(token.slice(10), '--timeout')
    else if (token === '--max-bytes') maxResponseBytes = parsePositiveIntFlag(nextValue(token), '--max-bytes')
    else if (token.startsWith('--max-bytes=')) maxResponseBytes = parsePositiveIntFlag(token.slice(12), '--max-bytes')
    else if (token === '--include-headers') includeHeaders = true
    else throw new ArtiumError('INVALID_INPUT', `Unknown flag or argument: ${token}`)
  }

  if (bodyFlags.length > 1) throw new ArtiumError('INVALID_INPUT', 'Body flags --body, --json, --file and --stdin are mutually exclusive.')
  let body: { kind: 'body' | 'json' | 'file' | 'stdin', content: string | Uint8Array } | undefined
  if (bodyFlags.length === 1) {
    if (method === 'GET' || method === 'HEAD') throw new ArtiumError('INVALID_INPUT', `Request body is not allowed with ${method}.`)
    const chosen = bodyFlags[0]
    if (chosen.kind === 'body') body = { kind: 'body', content: chosen.value ?? '' }
    else if (chosen.kind === 'json') {
      const rawJson = chosen.value ?? ''
      try { JSON.parse(rawJson) } catch { throw new ArtiumError('INVALID_INPUT', 'Malformed JSON passed to --json.') }
      body = { kind: 'json', content: rawJson }
    } else if (chosen.kind === 'stdin') {
      if (input?.stdin === undefined) throw new ArtiumError('INVALID_INPUT', 'Expected stdin content when --stdin is specified.')
      body = { kind: 'stdin', content: input.stdin }
    } else {
      const file = input?.files?.find(candidate => candidate.name === chosen.value)
      if (!file) throw new ArtiumError('INVALID_INPUT', 'Expected uploaded file for --file.')
      body = { kind: 'file', content: Buffer.from(file.contentBase64, 'base64') }
    }
  } else if (input?.stdin !== undefined || (input?.files?.length ?? 0) > 0) {
    throw new ArtiumError('INVALID_INPUT', 'Unexpected stdin or file upload without --stdin or --file.')
  }
  return { command: 'call', instance: parsedInstance.data, method, rawPath, query, headers, body, timeoutMs, maxResponseBytes, includeHeaders }
}

const restValueFlags = new Set(['-q', '--query', '-H', '--header', '-d', '--body', '--json', '-f', '--file', '--timeout', '--max-bytes'])

export function hasRestHelpFlag(args: readonly string[]): boolean {
  if (args.length === 0 || args[0] === 'help' || args[0] === '--help' || args[0] === '-h') return true
  if (args[0] === 'list' || args[0] === 'describe' || args[0] === 'doctor') return args.slice(1).some(arg => arg === '--help' || arg === '-h')
  if (args[0] !== 'call') return false
  if (args.slice(1, 4).some(arg => arg === '--help' || arg === '-h')) return true
  for (let index = 4; index < args.length; index++) {
    const token = args[index]
    if (token === '--help' || token === '-h') return true
    if (restValueFlags.has(token)) index++
  }
  return false
}

export function scanRestCallCliInput(original: readonly string[]): {
  args: string[]
  fileOption?: { index: number, inline: boolean, path: string }
  useStdin: boolean
} {
  const args = [...original]
  if (args[0] !== 'call' || args.length < 4) return { args, useStdin: false }
  let fileOption: { index: number, inline: boolean, path: string } | undefined
  let useStdin = false
  let bodyCount = 0
  for (let index = 4; index < args.length; index++) {
    const token = args[index]
    if (token === '--help' || token === '-h') return { args: [...original], useStdin: false }
    if (token === '--stdin') { useStdin = true; bodyCount++; continue }
    if (token === '--include-headers') continue
    if (token === '-f' || token === '--file') {
      args[index] = '--file'
      if (index + 1 < args.length) {
        fileOption = { index: index + 1, inline: false, path: args[index + 1] }
        index++
      }
      bodyCount++
      continue
    }
    if (token.startsWith('-f=')) {
      const path = token.slice(3)
      args[index] = `--file=${path}`
      fileOption = { index, inline: true, path }
      bodyCount++
      continue
    }
    if (token.startsWith('--file=')) {
      fileOption = { index, inline: true, path: token.slice(7) }
      bodyCount++
      continue
    }
    if (token === '-d' || token === '--body' || token === '--json') {
      bodyCount++
      if (index + 1 < args.length) index++
      continue
    }
    if (token.startsWith('--body=') || token.startsWith('--json=')) { bodyCount++; continue }
    if (restValueFlags.has(token)) { if (index + 1 < args.length) index++; continue }
  }
  if (bodyCount > 1) return { args, useStdin: false }
  return { args, fileOption, useStdin }
}
