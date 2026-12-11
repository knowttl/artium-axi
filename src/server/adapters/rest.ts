import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import {
  assertNever, blockedCallerHeaderNames, collectRestSecrets, createRestInstanceConfigSchema,
  isInsecureHttpAllowed, parseRestArgs, restAxiDefaults, restBasicCredential, sanitizeAuthForDescribe,
  type RestAuth, type RestCallResponse, type RestDescribeOutput, type RestInstanceConfig,
  type RestListEntry, type RestMethod, type ValidatedRestTarget,
} from '../../shared/rest-axi.js'
import type { Audit } from '../audit/audit.js'
import { authorizeDelegatedCall, delegatedInstanceIds, passthroughReadOnly } from '../auth/delegations.js'
import { instanceGranted } from '../policy/policy.js'
import { canonicalizePath } from '../policy/raw-api.js'
import { SecretScanner } from '../runner/scan.js'
import { endpointRevision, readCredentialTrust, type CredentialTrust } from '../store/trusted-certificates.js'
import { acquireOAuthToken, OAuthTokenCache } from '../rest-axi/oauth-cache.js'
import { boundedFetch, probeRestEndpoint } from '../rest-axi/transport.js'
import type { CredentialInstance, CredentialStore } from '../store/credential-store.js'
import { EmbeddedSecretSource, type SecretSource } from '../store/secret-source.js'
import type { RunnerInput } from '../runner/input.js'
import type { RunnerResult } from '../runner/runner.js'
import { writePolicy } from './write-policy.js'
import type { Adapter } from './types.js'

const controlCharPattern = /[\x00-\x1f\x7f]/
const sha256 = (value: string | Uint8Array): string => createHash('sha256').update(value).digest('hex')

export const restWritePolicy = writePolicy({
  unlocks: 'REST calls are open by default across HTTP methods; per-instance allowPatterns and denyPatterns restrict routes.',
  blocked: 'Automatic redirects, caller auth-header overrides, full URLs and path traversal remain blocked.',
})

export function canonicalizeRestPath(rawPath: string): { canonicalPath: string, inlineQuery: [string, string][] } {
  if (!rawPath || controlCharPattern.test(rawPath)) throw new ArtiumError('INVALID_INPUT', 'Request path is empty or contains control characters.')
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawPath) || rawPath.startsWith('//')) throw new ArtiumError('INVALID_INPUT', 'Full URLs and scheme-relative paths are forbidden.')
  if (rawPath.includes('#') || rawPath.includes('\\') || !rawPath.startsWith('/')) throw new ArtiumError('INVALID_INPUT', 'Request path must be a relative path starting with /.')
  const queryIndex = rawPath.indexOf('?')
  const pathPart = queryIndex < 0 ? rawPath : rawPath.slice(0, queryIndex)
  const queryPart = queryIndex < 0 ? undefined : rawPath.slice(queryIndex + 1)
  let canonicalPath: string
  if (pathPart === '/') canonicalPath = '/'
  else {
    try { canonicalPath = `/${canonicalizePath(pathPart.slice(1))}` }
    catch { throw new ArtiumError('INVALID_INPUT', 'Request path contains invalid, empty, traversal or encoded-separator segments.') }
  }
  const inlineQuery: [string, string][] = []
  if (queryPart) {
    for (const [key, value] of new URLSearchParams(queryPart)) {
      if (controlCharPattern.test(key) || controlCharPattern.test(value)) throw new ArtiumError('INVALID_INPUT', 'Query parameter contains control characters.')
      inlineQuery.push([key, value])
    }
  }
  return { canonicalPath, inlineQuery }
}

export function validateCallerHeaders(headers: readonly [string, string][], auth: RestAuth): void {
  for (const [name, value] of headers) {
    const lower = name.toLowerCase()
    if (blockedCallerHeaderNames.has(lower) || controlCharPattern.test(value)) throw new ArtiumError('INVALID_INPUT', `Header ${name} cannot be set by caller.`)
    if (auth.type !== 'none' && lower === 'authorization') throw new ArtiumError('INVALID_INPUT', 'Authorization header cannot be overridden on authenticated instances.')
    if (auth.type === 'api-key' && auth.in === 'header' && lower === auth.name.toLowerCase()) throw new ArtiumError('INVALID_INPUT', `API key header ${auth.name} cannot be overridden by caller.`)
  }
}

export function validateAndBuildRestTarget(
  config: RestInstanceConfig,
  request: { method: RestMethod, rawPath: string, query: readonly [string, string][] },
): ValidatedRestTarget {
  const { canonicalPath, inlineQuery } = canonicalizeRestPath(request.rawPath)
  const combinedQuery: [string, string][] = [...inlineQuery, ...request.query]
  if (config.auth.type === 'api-key' && config.auth.in === 'query') {
    const reserved = config.auth.name
    if (combinedQuery.some(([key]) => key === reserved)) {
      throw new ArtiumError('INVALID_INPUT', `API key query parameter ${reserved} cannot be overridden by caller.`)
    }
  }
  const matchTarget = `${request.method} ${canonicalPath}`
  if (config.denyPatterns.some(pattern => new RegExp(pattern).test(matchTarget))) throw new ArtiumError('ROUTE_BLOCKED')
  if (config.allowPatterns.length > 0 && !config.allowPatterns.some(pattern => new RegExp(pattern).test(matchTarget))) throw new ArtiumError('ROUTE_BLOCKED')
  const url = new URL(`${config.baseUrl}${canonicalPath}`)
  for (const [key, value] of combinedQuery) url.searchParams.append(key, value)
  return { method: request.method, canonicalPath, url, query: combinedQuery } as unknown as ValidatedRestTarget
}

export function restSecretForms(secrets: readonly string[]): string[] {
  const forms = new Set<string>()
  for (const secret of secrets) {
    const bytes = Buffer.from(secret, 'utf8')
    forms.add(secret); forms.add(bytes.toString('base64')); forms.add(bytes.toString('base64url'))
    forms.add(encodeURIComponent(secret)); forms.add(JSON.stringify(secret).slice(1, -1))
  }
  return [...forms].filter(form => form.length > 0).sort((a, b) => b.length - a.length)
}

export function scrubRestSecrets(text: string, secrets: readonly string[]): string {
  if (secrets.length === 0) return text
  const forms = restSecretForms(secrets)
  if (forms.length === 0) return text
  return scrubMergedText(text, text.length, forms)
}

function truncateUtf8Safe(text: string, maxBytes: number): string {
  const bytes = Buffer.from(text, 'utf8')
  if (bytes.length <= maxBytes) return text
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, maxBytes), { stream: true })
}

function kmpPrefixLengths(pattern: string): Uint32Array {
  const lengths = new Uint32Array(pattern.length)
  let length = 0
  for (let index = 1; index < pattern.length; index++) {
    while (length > 0 && pattern.charCodeAt(index) !== pattern.charCodeAt(length)) length = lengths[length - 1]!
    if (pattern.charCodeAt(index) === pattern.charCodeAt(length)) length++
    lengths[index] = length
  }
  return lengths
}

function findMergedFormSpans(decoded: string, cutIndex: number, pattern: string): number[] {
  const spans: number[] = []
  const patternLength = pattern.length
  if (patternLength === 0 || cutIndex <= 0) return spans
  const scanEnd = Math.min(decoded.length, cutIndex + patternLength - 1)
  if (scanEnd < patternLength) return spans
  const prefixes = kmpPrefixLengths(pattern)
  let matched = 0
  for (let index = 0; index < scanEnd; index++) {
    const code = decoded.charCodeAt(index)
    while (matched > 0 && code !== pattern.charCodeAt(matched)) matched = prefixes[matched - 1]!
    if (code === pattern.charCodeAt(matched)) matched++
    if (matched === patternLength) {
      const start = index - patternLength + 1
      const end = index + 1
      if (spans.length > 0 && start < spans[spans.length - 1]!) {
        if (end > spans[spans.length - 1]!) spans[spans.length - 1] = end
      } else {
        spans.push(start, end)
      }
      matched = prefixes[matched - 1]!
    }
  }
  return spans
}

function scrubMergedText(decoded: string, cutIndex: number, forms: readonly string[], maxBytes?: number): string {
  const formSpans = forms.map(form => findMergedFormSpans(decoded, cutIndex, form))
  const cursors = new Int32Array(forms.length)
  const parts: string[] = []
  let outputBytes = 0
  let position = 0
  while (position < cutIndex && (maxBytes === undefined || outputBytes < maxBytes)) {
    let spanStart = -1
    let spanEnd = -1
    for (let index = 0; index < formSpans.length; index++) {
      const spans = formSpans[index]!
      let cursor = cursors[index]!
      while (cursor < spans.length && spans[cursor]! < position) cursor += 2
      cursors[index] = cursor
      if (cursor >= spans.length) continue
      const start = spans[cursor]!
      if (spanStart === -1 || start < spanStart) {
        spanStart = start
        spanEnd = spans[cursor + 1]!
      }
    }
    if (spanStart === -1) {
      const tail = decoded.slice(position, cutIndex)
      parts.push(tail)
      outputBytes += Buffer.byteLength(tail, 'utf8')
      break
    }
    let extended = true
    while (extended) {
      extended = false
      const limit = Math.min(spanEnd, cutIndex)
      for (let index = 0; index < formSpans.length; index++) {
        const spans = formSpans[index]!
        let cursor = cursors[index]!
        while (cursor < spans.length && spans[cursor]! < limit) {
          const end = spans[cursor + 1]!
          if (end > spanEnd) {
            spanEnd = end
            extended = true
          }
          cursor += 2
        }
        cursors[index] = cursor
      }
    }
    const prefix = decoded.slice(position, spanStart)
    parts.push(prefix, '[redacted]')
    outputBytes += Buffer.byteLength(prefix, 'utf8') + 10
    position = spanEnd
  }
  const combined = parts.join('')
  return maxBytes === undefined ? combined : truncateUtf8Safe(combined, maxBytes)
}

function scrubTruncatedText(rawBytes: Buffer, decoded: string, maxBytes: number, forms: readonly string[]): string {
  let cutText: string
  try { cutText = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes.subarray(0, maxBytes), { stream: true }) }
  catch { throw new ArtiumError('SECRET_IN_OUTPUT') }
  return scrubMergedText(decoded, cutText.length, forms, maxBytes)
}

function setHeader(headers: Record<string, string>, name: string, value: string): void {
  const lower = name.toLowerCase()
  for (const existing of Object.keys(headers)) if (existing.toLowerCase() === lower) delete headers[existing]
  headers[name] = value
}

function isJsonContentType(contentType: string | null): boolean {
  const mime = contentType?.split(';', 1)[0]?.trim().toLowerCase() ?? ''
  return mime === 'application/json' || mime.endsWith('+json')
}

function parseHex4(text: string, start: number): number {
  if (start + 4 > text.length) return -1
  let value = 0
  for (let offset = 0; offset < 4; offset++) {
    const code = text.charCodeAt(start + offset)
    let digit: number
    if (code >= 48 && code <= 57) digit = code - 48
    else if (code >= 65 && code <= 70) digit = code - 55
    else if (code >= 97 && code <= 102) digit = code - 87
    else return -1
    value = (value << 4) | digit
  }
  return value
}

function decodeJsonEscapesWithMask(text: string): { decoded: string, escapedPrefix: Int32Array } | null {
  if (!text.includes('\\')) return null
  const parts: string[] = []
  const escapedRuns: number[] = []
  let segmentStart = 0
  let decodedLength = 0
  let index = 0
  while (index < text.length) {
    if (text.charCodeAt(index) !== 92 || index + 1 >= text.length) {
      index++
      continue
    }
    const next = text.charCodeAt(index + 1)
    let replacement: string | null = null
    let advance = 2
    if (next === 34) replacement = '"'
    else if (next === 92) replacement = '\\'
    else if (next === 47) replacement = '/'
    else if (next === 98) replacement = '\b'
    else if (next === 102) replacement = '\f'
    else if (next === 110) replacement = '\n'
    else if (next === 114) replacement = '\r'
    else if (next === 116) replacement = '\t'
    else if (next === 117) {
      const unit = parseHex4(text, index + 2)
      if (unit >= 0) {
        if (unit >= 0xd800 && unit <= 0xdbff && index + 7 < text.length && text.charCodeAt(index + 6) === 92 && text.charCodeAt(index + 7) === 117) {
          const low = parseHex4(text, index + 8)
          if (low >= 0xdc00 && low <= 0xdfff) {
            replacement = String.fromCharCode(unit, low)
            advance = 12
          }
        }
        if (replacement === null) {
          replacement = String.fromCharCode(unit)
          advance = 6
        }
      }
    }
    if (replacement !== null) {
      if (index > segmentStart) {
        parts.push(text.slice(segmentStart, index))
        decodedLength += index - segmentStart
      }
      parts.push(replacement)
      escapedRuns.push(decodedLength, decodedLength + replacement.length)
      decodedLength += replacement.length
      index += advance
      segmentStart = index
    } else {
      index++
    }
  }
  if (escapedRuns.length === 0) return null
  if (segmentStart < text.length) {
    parts.push(text.slice(segmentStart))
    decodedLength += text.length - segmentStart
  }
  const escapedPrefix = new Int32Array(decodedLength + 1)
  for (let run = 0; run < escapedRuns.length; run += 2) {
    for (let pos = escapedRuns[run]!; pos < escapedRuns[run + 1]!; pos++) escapedPrefix[pos + 1] = 1
  }
  for (let pos = 1; pos <= decodedLength; pos++) escapedPrefix[pos] = escapedPrefix[pos]! + escapedPrefix[pos - 1]!
  return { decoded: parts.join(''), escapedPrefix }
}

function containsEscapedSecretForm(text: string, forms: readonly string[]): boolean {
  const decodedWithMask = decodeJsonEscapesWithMask(text)
  if (!decodedWithMask) return false
  const { decoded, escapedPrefix } = decodedWithMask
  for (const form of forms) {
    const spans = findMergedFormSpans(decoded, decoded.length, form)
    for (let index = 0; index < spans.length; index += 2) {
      if (escapedPrefix[spans[index + 1]!]! > escapedPrefix[spans[index]!]!) return true
    }
  }
  return false
}

function scrubValue(value: unknown, secrets: readonly string[]): unknown {
  if (typeof value === 'string') return scrubRestSecrets(value, secrets)
  if (typeof value === 'number' && secrets.length > 0) {
    const asText = String(value)
    return scrubRestSecrets(asText, secrets) !== asText ? '[redacted]' : value
  }
  if (Array.isArray(value)) return value.map(item => scrubValue(item, secrets))
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [scrubRestSecrets(k, secrets), scrubValue(v, secrets)]))
  }
  return value
}

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === 'string') { out.push(value); return }
  if (typeof value === 'number') { out.push(String(value)); return }
  if (Array.isArray(value)) { for (const item of value) collectStrings(item, out); return }
  if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) { out.push(k); collectStrings(v, out) }
  }
}

function collectEffectiveRestSecrets(auth: RestAuth, tokens: readonly string[]): string[] {
  const values = new Set<string>([...collectRestSecrets(auth), ...tokens])
  const headerSecret = auth.type === 'bearer' ? auth.token : auth.type === 'api-key' && auth.in === 'header' ? auth.value : undefined
  if (headerSecret !== undefined) {
    const trailingTrimmed = headerSecret.replace(/[ \t\r\n]+$/g, '')
    if (trailingTrimmed.length > 0) values.add(trailingTrimmed)
    const trimmed = trailingTrimmed.replace(/^[ \t\r\n]+/g, '')
    if (trimmed.length > 0) values.add(trimmed)
  }
  if (auth.type === 'api-key' && auth.in === 'query') {
    values.add(new URLSearchParams([['', auth.value]]).toString().slice(1))
  }
  return [...values]
}

export async function executeRestRequest(
  target: ValidatedRestTarget,
  options: {
    config: RestInstanceConfig; callerHeaders: readonly [string, string][]
    body?: { content: string | Uint8Array, isJson?: boolean }
    timeoutMs?: number; maxResponseBytes?: number; includeHeaders?: boolean; signal?: AbortSignal
    trust?: readonly CredentialTrust[]; oauth?: ReturnType<OAuthTokenCache['forInstance']>
    onRequestPending?: (pending: boolean) => void
  },
): Promise<{ response: RestCallResponse, serialized: string }> {
  const { config } = options
  const timeoutMs = options.timeoutMs ?? config.timeoutMs
  if (timeoutMs > config.timeoutMs) throw new ArtiumError('INVALID_INPUT', `Requested timeout exceeds instance limit (${config.timeoutMs} ms).`)
  const maxResponseBytes = options.maxResponseBytes ?? config.maxResponseBytes
  if (maxResponseBytes > config.maxResponseBytes) throw new ArtiumError('INVALID_INPUT', `Requested max-bytes exceeds instance limit (${config.maxResponseBytes} bytes).`)
  const headers: Record<string, string> = Object.setPrototypeOf({ ...config.defaultHeaders }, null)
  for (const [name, value] of options.callerHeaders) setHeader(headers, name, value)
  if (options.body?.isJson && !Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) headers['Content-Type'] = 'application/json'
  const url = new URL(target.url)
  const { auth } = config
  switch (auth.type) {
    case 'none': break
    case 'bearer': setHeader(headers, 'Authorization', `Bearer ${auth.token}`); break
    case 'api-key':
      if (auth.in === 'header') setHeader(headers, auth.name, `${auth.prefix ?? ''}${auth.value}`)
      else url.searchParams.set(auth.name, auth.value)
      break
    case 'basic': setHeader(headers, 'Authorization', `Basic ${restBasicCredential(auth)}`); break
    case 'oauth2-client-credentials': break
    default: assertNever(auth)
  }
  const oauth = options.oauth
  const tokens: string[] = []
  const send = async () => {
    const secrets = collectEffectiveRestSecrets(auth, tokens)
    const secretForms = restSecretForms(secrets)
    const maxSecretFormBytes = secretForms.reduce((max, form) => Math.max(max, Buffer.byteLength(form, 'utf8'), form.length * 6), 0)
    const overlapBytes = Math.min(restAxiDefaults.maxConfiguredResponseBytes, maxSecretFormBytes)
    if (options.signal?.aborted) throw new ArtiumError('CANCELLED')
    options.onRequestPending?.(true)
    const fetched = await boundedFetch(url, {
      method: target.method, headers, body: options.body?.content, timeoutMs, maxResponseBytes: maxResponseBytes + overlapBytes,
      signal: options.signal, trust: options.trust,
    })
    options.onRequestPending?.(false)
    return { fetched, secrets, secretForms, maxSecretFormBytes, overlapBytes }
  }
  const sendWithAuth = async () => {
    if (auth.type !== 'oauth2-client-credentials') return send()
    const acquire = () => oauth ? oauth.get(timeoutMs, options.signal) : acquireOAuthToken(auth, options.trust ?? [], timeoutMs, options.signal)
    const sendWithToken = (token: Awaited<ReturnType<typeof acquire>>) => {
      tokens.push(token.value)
      setHeader(headers, 'Authorization', `Bearer ${token.value}`)
      return send()
    }
    const token = await acquire()
    const first = await sendWithToken(token)
    if (first.fetched.status !== 401 || !token.cached) return first
    oauth?.evict(token)
    const replacement = await acquire()
    const second = await sendWithToken(replacement)
    if (second.fetched.status === 401) oauth?.evict(replacement)
    return second
  }
  const { fetched, secrets, secretForms, maxSecretFormBytes, overlapBytes } = await sendWithAuth()
  const truncated = fetched.truncated || fetched.bytesRead > maxResponseBytes
  const reportedBytesRead = Math.min(fetched.bytesRead, maxResponseBytes)
  const rawContentType = fetched.headers.get('content-type')
  const contentType = rawContentType === null ? null : scrubRestSecrets(rawContentType, secrets)
  let body: unknown = null
  if (fetched.status !== 204 && target.method !== 'HEAD' && fetched.bytesRead > 0) {
    if (secrets.length > 0) {
      if (truncated && overlapBytes < maxSecretFormBytes) throw new ArtiumError('SECRET_IN_OUTPUT')
      let decoded: string
      try {
        const decoder = new TextDecoder('utf-8', { fatal: true })
        decoded = fetched.truncated ? decoder.decode(fetched.rawBytes, { stream: true }) : decoder.decode(fetched.rawBytes)
      } catch { throw new ArtiumError('SECRET_IN_OUTPUT') }
      if (isJsonContentType(rawContentType)) {
        if (truncated) throw new ArtiumError('SECRET_IN_OUTPUT')
        try { body = scrubValue(JSON.parse(decoded), secrets) }
        catch { throw new ArtiumError('SECRET_IN_OUTPUT') }
      } else {
        if (containsEscapedSecretForm(decoded, secretForms)) throw new ArtiumError('SECRET_IN_OUTPUT')
        body = truncated ? scrubTruncatedText(fetched.rawBytes, decoded, maxResponseBytes, secretForms) : scrubRestSecrets(decoded, secrets)
      }
    } else {
      const decoder = new TextDecoder('utf-8', { fatal: false })
      const decoded = truncated ? decoder.decode(fetched.rawBytes, { stream: true }) : decoder.decode(fetched.rawBytes)
      if (!truncated && isJsonContentType(rawContentType)) {
        try { body = JSON.parse(decoded) }
        catch { body = decoded }
      } else {
        body = truncated ? truncateUtf8Safe(decoded, maxResponseBytes) : decoded
      }
    }
  }
  const responseHeaders = options.includeHeaders
    ? Object.fromEntries([...fetched.headers.entries()].map(([k, v]) => [scrubRestSecrets(k, secrets), k === 'set-cookie' ? '[redacted]' : scrubRestSecrets(v, secrets)]))
    : undefined
  if (secrets.length > 0) {
    const strings: string[] = []
    if (contentType !== null) strings.push(contentType)
    if (responseHeaders) collectStrings(responseHeaders, strings)
    collectStrings(body, strings)
    if (new SecretScanner(secrets).scan('stdout', Buffer.from(strings.join('\n'), 'utf8'))) throw new ArtiumError('SECRET_IN_OUTPUT')
  }
  const envelope: RestCallResponse = {
    status: fetched.status, ok: fetched.status >= 200 && fetched.status < 300, contentType,
    ...(responseHeaders ? { headers: responseHeaders } : {}),
    truncated, bytesRead: reportedBytesRead, body,
  }
  return { response: envelope, serialized: `${JSON.stringify(envelope)}\n` }
}

export interface RestExecutionContext {
  requestId: string
  clientAddress: string | null
  delegationId: string | null
  delegation?: { id: string, scopeJson: string, readOnly: boolean, expiresAt: number } | null
  delegationReadOnly?: boolean
  signal?: AbortSignal
  audit: Audit
}

export interface RestAdapter extends Adapter<RestInstanceConfig> {
  execute(args: readonly string[], userId: string, input: RunnerInput, context: RestExecutionContext):
    Promise<RunnerResult & { instance?: string, credentialId?: string }>
}

export function isRestAdapter(adapter: Adapter<unknown>): adapter is RestAdapter {
  return adapter.name === 'rest-axi' && 'execute' in adapter && typeof (adapter as Partial<RestAdapter>).execute === 'function'
}

const jsonResult = (stdout: string, started: number, extra?: { instance?: string, credentialId?: string }) => ({
  stdout, stderr: '', exitCode: 0, durationMs: Date.now() - started,
  outputBytes: { stdout: Buffer.byteLength(stdout, 'utf8'), stderr: 0 },
  timedOut: false, truncated: { stdout: false, stderr: false }, ...extra,
})

export function createRestAdapter(
  db: Database.Database,
  store: Pick<CredentialStore, 'listInstances' | 'readCredential'>,
  environment: NodeJS.ProcessEnv = process.env,
  source: SecretSource = new EmbeddedSecretSource(store),
): RestAdapter {
  const oauthCache = new OAuthTokenCache()
  const allowInsecureHttp = () => isInsecureHttpAllowed(environment)
  const credentialSchema = createRestInstanceConfigSchema({ allowInsecureHttp: allowInsecureHttp() })
  const parseConfig = (raw: unknown): RestInstanceConfig => {
    const parsed = createRestInstanceConfigSchema({ allowInsecureHttp: allowInsecureHttp() }).safeParse(raw)
    if (!parsed.success) throw new ArtiumError('CREDENTIAL_INVALID')
    return parsed.data
  }
  const grantedEnabled = (userId: string, delegation?: { scopeJson: string } | null, command?: string): CredentialInstance[] => {
    const scoped = delegatedInstanceIds(delegation, 'rest-axi', command)
    return store.listInstances('rest-axi').filter(instance =>
      (!scoped || scoped.has(instance.id)) && instance.enabled && instanceGranted(db, userId, 'rest-axi', instance.id))
  }
  const requireInstance = (userId: string, name: string, delegation?: { scopeJson: string } | null, command?: string): CredentialInstance => {
    const found = grantedEnabled(userId, delegation, command).find(instance => instance.name === name)
    if (!found) throw new ArtiumError('INSTANCE_NOT_FOUND')
    return found
  }

  const adapter: RestAdapter = {
    name: 'rest-axi', executable: 'rest-axi', credentialSchema, timeoutMs: restAxiDefaults.timeoutMs,
    blockedFlags: [], allowedFlagValues: {}, openPassthroughs: ['call'],
    sensitiveArguments: args => ({
      flags: ['-H', '--header', '-q', '--query', '-d', '--body', '--json'],
      positions: args[0] === 'call' && args[3]?.includes('?') ? [3] : [],
    }),
    validateArgs(args, input) {
      const parsed = parseRestArgs(args, input)
      if (parsed.command === 'call') canonicalizeRestPath(parsed.rawPath)
      if (parsed.command === 'help') return { help: true }
    },
    classify(args, input) {
      if (args[0] === 'list') return { command: 'list', effect: 'read' }
      if (args[0] === 'describe' || args[0] === 'doctor') return { command: args[0], effect: 'read' }
      if (args[0] === 'call') {
        const method = (args[2] ?? '').toUpperCase()
        return { command: 'call', effect: !method || ['GET', 'HEAD', 'OPTIONS', '--HELP', '-H'].includes(method) ? 'read' : 'write' }
      }
      const parsed = parseRestArgs(args, input)
      return parsed.command === 'call'
        ? { command: 'call', effect: ['GET', 'HEAD', 'OPTIONS'].includes(parsed.method) ? 'read' : 'write' }
        : { command: parsed.command, effect: 'read' }
    },
    async prepare() { throw new ArtiumError('TOOL_NOT_GRANTED') },
    async prepareForCaller() { throw new ArtiumError('INTERNAL_ERROR') },
    async execute(args, userId, input, context) {
      const started = Date.now()
      const parsed = parseRestArgs(args, input)
      if (parsed.command === 'help') {
        return jsonResult('Usage: artium-axi rest-axi list | describe <instance> | doctor <instance> | call <instance> <METHOD> <path> [flags]\n', started)
      }
      if (parsed.command === 'list') {
        const instances: RestListEntry[] = grantedEnabled(userId, context.delegation, 'list').map(instance => {
          const config = parseConfig(store.readCredential(instance))
          return {
            name: instance.name, description: instance.description, baseUrl: config.baseUrl, authType: config.auth.type,
            hasDocs: config.docsUrls.length > 0 || config.openApiUrl !== undefined,
            hasSkill: Boolean(config.skill), hasFilters: config.allowPatterns.length > 0 || config.denyPatterns.length > 0,
          }
        })
        return jsonResult(`${JSON.stringify({ instances })}\n`, started)
      }
      if (parsed.command === 'describe') {
        const instance = requireInstance(userId, parsed.instance, context.delegation, 'describe')
        if (context.delegation) authorizeDelegatedCall(db, userId, context.delegation, adapter, args, input, undefined, instance.id)
        const config = parseConfig(store.readCredential(instance))
        const output: RestDescribeOutput = {
          name: instance.name, description: instance.description, baseUrl: config.baseUrl,
          auth: sanitizeAuthForDescribe(config.auth), defaultHeaders: config.defaultHeaders,
          allowPatterns: config.allowPatterns, denyPatterns: config.denyPatterns, docsUrls: config.docsUrls,
          ...(config.openApiUrl !== undefined ? { openApiUrl: config.openApiUrl } : {}),
          ...(config.skill !== undefined ? { skill: config.skill } : {}),
          timeoutMs: config.timeoutMs, maxResponseBytes: config.maxResponseBytes,
        }
        return jsonResult(`${JSON.stringify(output)}\n`, started, { instance: instance.name, credentialId: instance.id })
      }
      if (parsed.command === 'doctor') {
        const instance = requireInstance(userId, parsed.instance, context.delegation, 'doctor')
        if (context.delegation) authorizeDelegatedCall(db, userId, context.delegation, adapter, args, input, undefined, instance.id)
        const config = parseConfig(await source.getCredential(instance))
        const trust = readCredentialTrust(db, instance)
        try {
          await probeRestEndpoint(new URL(config.baseUrl), trust, config.timeoutMs, context.signal)
          if (config.auth.type === 'oauth2-client-credentials') {
            await probeRestEndpoint(new URL(config.auth.tokenUrl), trust, config.timeoutMs, context.signal)
            await acquireOAuthToken(config.auth, trust, config.timeoutMs, context.signal)
          }
        } catch (error) {
          throw error instanceof Error ? Object.assign(error, { instance: instance.name, credentialId: instance.id }) : error
        }
        return jsonResult(`${JSON.stringify({ instance: instance.name, ok: true })}\n`, started,
          { instance: instance.name, credentialId: instance.id })
      }
      canonicalizeRestPath(parsed.rawPath)
      const instance = requireInstance(userId, parsed.instance, context.delegation, 'call')
      const isWrite = !['GET', 'HEAD', 'OPTIONS'].includes(parsed.method)
      if (context.delegation) {
        authorizeDelegatedCall(db, userId, context.delegation, adapter, args, input, undefined, instance.id)
        if (isWrite && (context.delegationReadOnly || passthroughReadOnly(context.delegation.scopeJson, adapter, 'call', instance.id))) {
          throw new ArtiumError('DELEGATED_SCOPE_DENIED')
        }
      }
      if (instance.readOnly && isWrite) throw new ArtiumError('FLAG_BLOCKED', 'This REST instance is read-only.')
      const config = parseConfig(await source.getCredential(instance))
      validateCallerHeaders(parsed.headers, config.auth)
      const target = validateAndBuildRestTarget(config, { method: parsed.method, rawPath: parsed.rawPath, query: parsed.query })
      if (context.signal?.aborted) {
        throw Object.assign(new ArtiumError('CANCELLED'), { instance: instance.name, credentialId: instance.id })
      }
      const bodyContent = parsed.body?.content ?? ''
      const auditIdentity = {
        userId, delegationId: context.delegationId, tool: 'rest-axi' as const,
        requestId: context.requestId, clientAddress: context.clientAddress, credentialId: instance.id, instance: instance.name,
      }
      context.audit.record({
        ...auditIdentity, event: 'raw-api', outcome: 'allowed', route: target.canonicalPath,
        method: target.method, path: target.canonicalPath,
        query: target.query.map(([name, value]) => ({ name, sha256: sha256(value) })),
        bodySha256: sha256(bodyContent), bodyBytes: Buffer.byteLength(bodyContent),
      })
      let executed: { response: RestCallResponse, serialized: string }
      let requestPending = false
      try {
        const trust = readCredentialTrust(db, instance)
        const oauth = config.auth.type === 'oauth2-client-credentials'
          ? oauthCache.forInstance(instance, endpointRevision(db, instance.id, config.auth.tokenUrl), config.auth, trust) : undefined
        executed = await executeRestRequest(target, {
          config, callerHeaders: parsed.headers, trust, oauth,
          onRequestPending: pending => { requestPending = pending },
          body: parsed.body ? { content: parsed.body.content, isJson: parsed.body.kind === 'json' } : undefined,
          timeoutMs: parsed.timeoutMs, maxResponseBytes: parsed.maxResponseBytes, includeHeaders: parsed.includeHeaders, signal: context.signal,
        })
      } catch (error) {
        context.audit.record({ ...auditIdentity, event: 'raw-api-result', outcome: 'failure', upstreamStatus: null, exitCode: 1 })
        if (isWrite && requestPending && error instanceof ArtiumError && (error.code === 'UPSTREAM_TIMEOUT' || error.code === 'CANCELLED')) {
          throw Object.assign(
            new ArtiumError('UNKNOWN_OUTCOME', 'The REST write timed out or was cancelled after dispatch; upstream state may have changed.',
              'Check current upstream state with a read before deciding whether to send the write again. Do not blindly replay.'),
            { instance: instance.name, credentialId: instance.id },
          )
        }
        throw error instanceof Error ? Object.assign(error, { instance: instance.name, credentialId: instance.id }) : error
      }
      context.audit.record({ ...auditIdentity, event: 'raw-api-result', outcome: 'success', upstreamStatus: executed.response.status, exitCode: 0 })
      return jsonResult(executed.serialized, started, { instance: instance.name, credentialId: instance.id })
    },
  }
  return adapter
}
