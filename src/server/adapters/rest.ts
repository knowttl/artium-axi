import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import { assertNever, blockedCallerHeaderNames, collectRestSecrets, createRestInstanceConfigSchema, isInsecureHttpAllowed, parseRestArgs, restAxiDefaults, restBasicCredential, sanitizeAuthForDescribe, type RestAuth, type RestCallResponse, type RestDescribeOutput, type RestInstanceConfig, type RestListEntry, type RestMethod, type ValidatedRestTarget } from '../../shared/rest-axi.js'
import type { Audit } from '../audit/audit.js'
import { authorizeDelegatedCall, delegatedInstanceIds, passthroughReadOnly } from '../auth/delegations.js'
import { checkInstanceChange, instanceGranted } from '../policy/policy.js'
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

const ctrlRe = /[\x00-\x1f\x7f]/, sha256 = (v: string | Uint8Array) => createHash('sha256').update(v).digest('hex')
const schemas = { strict: createRestInstanceConfigSchema({ allowInsecureHttp: false }), insecure: createRestInstanceConfigSchema({ allowInsecureHttp: true }) }
const reCache = new Map<string, RegExp>(), compileRe = (p: string) => { let r = reCache.get(p); if (!r) { if (reCache.size >= 512) reCache.clear(); reCache.set(p, r = new RegExp(p)) } return r }
export const restWritePolicy = writePolicy({ unlocks: 'REST calls are open by default across HTTP methods; per-instance allowPatterns and denyPatterns restrict routes.', blocked: 'Automatic redirects, caller auth-header overrides, full URLs and path traversal remain blocked.' })

export function canonicalizeRestPath(rawPath: string): { canonicalPath: string, inlineQuery: [string, string][] } {
  if (!rawPath || ctrlRe.test(rawPath)) throw new ArtiumError('INVALID_INPUT', 'Request path is empty or contains control characters.')
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawPath) || rawPath.startsWith('//')) throw new ArtiumError('INVALID_INPUT', 'Full URLs and scheme-relative paths are forbidden.')
  if (rawPath.includes('#') || rawPath.includes('\\') || !rawPath.startsWith('/')) throw new ArtiumError('INVALID_INPUT', 'Request path must be a relative path starting with /.')
  const qi = rawPath.indexOf('?'), pathPart = qi < 0 ? rawPath : rawPath.slice(0, qi), queryPart = qi < 0 ? '' : rawPath.slice(qi + 1)
  let canonicalPath = '/'
  if (pathPart !== '/') { try { canonicalPath = `/${canonicalizePath(pathPart.slice(1))}` } catch { throw new ArtiumError('INVALID_INPUT', 'Request path contains invalid, empty, traversal or encoded-separator segments.') } }
  const inlineQuery: [string, string][] = []
  if (queryPart) for (const [k, v] of new URLSearchParams(queryPart)) { if (ctrlRe.test(k) || ctrlRe.test(v)) throw new ArtiumError('INVALID_INPUT', 'Query parameter contains control characters.'); inlineQuery.push([k, v]) }
  return { canonicalPath, inlineQuery }
}

export function validateCallerHeaders(headers: readonly [string, string][], auth: RestAuth): void {
  for (const [name, value] of headers) {
    const lower = name.toLowerCase()
    if (blockedCallerHeaderNames.has(lower) || ctrlRe.test(value)) throw new ArtiumError('INVALID_INPUT', `Header ${name} cannot be set by caller.`)
    if (auth.type !== 'none' && lower === 'authorization') throw new ArtiumError('INVALID_INPUT', 'Authorization header cannot be overridden on authenticated instances.')
    if (auth.type === 'api-key' && auth.in === 'header' && lower === auth.name.toLowerCase()) throw new ArtiumError('INVALID_INPUT', `API key header ${auth.name} cannot be overridden by caller.`)
  }
}

export function validateAndBuildRestTarget(config: RestInstanceConfig, req: { method: RestMethod, rawPath: string, query: readonly [string, string][] }, compiled?: { allow: readonly RegExp[], deny: readonly RegExp[] }): ValidatedRestTarget {
  const { canonicalPath, inlineQuery } = canonicalizeRestPath(req.rawPath), query: [string, string][] = [...inlineQuery, ...req.query]
  if (config.auth.type === 'api-key' && config.auth.in === 'query') {
    const reserved = config.auth.name
    if (query.some(([k]) => k === reserved)) throw new ArtiumError('INVALID_INPUT', `API key query parameter ${reserved} cannot be overridden by caller.`)
  }
  const target = `${req.method} ${canonicalPath}`, deny = compiled?.deny ?? config.denyPatterns.map(compileRe), allow = compiled?.allow ?? config.allowPatterns.map(compileRe)
  if (deny.some(r => r.test(target)) || (allow.length > 0 && !allow.some(r => r.test(target)))) throw new ArtiumError('ROUTE_BLOCKED')
  const url = new URL(`${config.baseUrl}${canonicalPath}`)
  for (const [k, v] of query) url.searchParams.append(k, v)
  return { method: req.method, canonicalPath, url, query } as unknown as ValidatedRestTarget
}

export function restSecretForms(secrets: readonly string[]): string[] {
  const forms = new Set<string>()
  for (const s of secrets) { const b = Buffer.from(s, 'utf8'); forms.add(s); forms.add(b.toString('base64')); forms.add(b.toString('base64url')); forms.add(encodeURIComponent(s)); forms.add(JSON.stringify(s).slice(1, -1)) }
  return [...forms].filter(f => f.length > 0).sort((a, b) => b.length - a.length)
}

interface CompiledForm { form: string, prefixes: Uint32Array }
interface RestScrubber { forms: readonly CompiledForm[], minLength: number, maxSecretFormBytes: number }
function compileRestScrubber(secrets: readonly string[]): RestScrubber {
  let minLength = Infinity, maxSecretFormBytes = 0
  const forms = (secrets.length ? restSecretForms(secrets) : []).map(form => {
    if (form.length < minLength) minLength = form.length
    maxSecretFormBytes = Math.max(maxSecretFormBytes, Buffer.byteLength(form, 'utf8'), form.length * 6)
    const prefixes = new Uint32Array(form.length)
    for (let i = 1, l = 0; i < form.length; i++) { while (l > 0 && form.charCodeAt(i) !== form.charCodeAt(l)) l = prefixes[l - 1]!; if (form.charCodeAt(i) === form.charCodeAt(l)) l++; prefixes[i] = l }
    return { form, prefixes }
  })
  return { forms, minLength, maxSecretFormBytes }
}
function findSpans(decoded: string, cut: number, { form, prefixes }: CompiledForm): number[] {
  const spans: number[] = [], m = form.length, end = Math.min(decoded.length, cut + m - 1)
  if (!m || cut <= 0 || end < m) return spans
  for (let i = 0, k = 0; i < end; i++) {
    const c = decoded.charCodeAt(i)
    while (k > 0 && c !== form.charCodeAt(k)) k = prefixes[k - 1]!
    if (c === form.charCodeAt(k)) k++
    if (k === m) { const s = i - m + 1, e = i + 1; if (spans.length && s < spans[spans.length - 1]!) { if (e > spans[spans.length - 1]!) spans[spans.length - 1] = e } else spans.push(s, e); k = prefixes[k - 1]! }
  }
  return spans
}
const truncUtf8 = (t: string, max: number) => { const b = Buffer.from(t, 'utf8'); return b.length <= max ? t : new TextDecoder('utf-8', { fatal: false }).decode(b.subarray(0, max), { stream: true }) }
function scrubMerged(decoded: string, cut: number, scrubber: RestScrubber, maxBytes?: number): string {
  if (!scrubber.forms.length || decoded.length < scrubber.minLength) { const out = cut < decoded.length ? decoded.slice(0, cut) : decoded; return maxBytes === undefined ? out : truncUtf8(out, maxBytes) }
  if (maxBytes === undefined && cut === decoded.length && !scrubber.forms.some(({ form }) => decoded.includes(form))) return decoded
  const formSpans = scrubber.forms.map(e => findSpans(decoded, cut, e)), cursors = new Int32Array(scrubber.forms.length), parts: string[] = []; let outBytes = 0, pos = 0
  while (pos < cut && (maxBytes === undefined || outBytes < maxBytes)) {
    let sStart = -1, sEnd = -1
    for (let i = 0; i < formSpans.length; i++) { const sp = formSpans[i]!; let c = cursors[i]!; while (c < sp.length && sp[c]! < pos) c += 2; cursors[i] = c; if (c < sp.length && (sStart === -1 || sp[c]! < sStart)) { sStart = sp[c]!; sEnd = sp[c + 1]! } }
    if (sStart === -1) { parts.push(decoded.slice(pos, cut)); break }
    for (let ext = true; ext;) { ext = false; const lim = Math.min(sEnd, cut); for (let i = 0; i < formSpans.length; i++) { const sp = formSpans[i]!; let c = cursors[i]!; while (c < sp.length && sp[c]! < lim) { if (sp[c + 1]! > sEnd) { sEnd = sp[c + 1]!; ext = true } c += 2 } cursors[i] = c } }
    const prefix = decoded.slice(pos, sStart); parts.push(prefix, '[redacted]'); outBytes += Buffer.byteLength(prefix, 'utf8') + 10; pos = sEnd
  }
  const combined = parts.join(''); return maxBytes === undefined ? combined : truncUtf8(combined, maxBytes)
}
export const scrubRestSecrets = (text: string, secrets: readonly string[]) => secrets.length === 0 ? text : scrubMerged(text, text.length, compileRestScrubber(secrets))
const setHeader = (h: Record<string, string>, n: string, v: string) => { const l = n.toLowerCase(); for (const k of Object.keys(h)) if (k.toLowerCase() === l) delete h[k]; h[n] = v }
const isJsonCt = (ct: string | null) => { const m = ct?.split(';', 1)[0]?.trim().toLowerCase() ?? ''; return m === 'application/json' || m.endsWith('+json') }
const singleEsc: Record<number, string> = { 34: '"', 92: '\\', 47: '/', 98: '\b', 102: '\f', 110: '\n', 114: '\r', 116: '\t' }, hex4 = /^[0-9a-fA-F]{4}$/
function containsEscapedSecret(text: string, scrubber: RestScrubber): boolean {
  if (!text.includes('\\') || !scrubber.forms.length) return false
  const parts: string[] = [], runs: number[] = []; let seg = 0, len = 0, i = 0
  while (i < text.length) {
    if (text.charCodeAt(i) !== 92 || i + 1 >= text.length) { i++; continue }
    const next = text.charCodeAt(i + 1); let rep: string | undefined = singleEsc[next], adv = 2
    if (next === 117 && i + 6 <= text.length && hex4.test(text.slice(i + 2, i + 6))) {
      const u = parseInt(text.slice(i + 2, i + 6), 16)
      if (u >= 0xd800 && u <= 0xdbff && i + 12 <= text.length && text.charCodeAt(i + 6) === 92 && text.charCodeAt(i + 7) === 117 && hex4.test(text.slice(i + 8, i + 12))) { const low = parseInt(text.slice(i + 8, i + 12), 16); if (low >= 0xdc00 && low <= 0xdfff) { rep = String.fromCharCode(u, low); adv = 12 } }
      if (rep === undefined) { rep = String.fromCharCode(u); adv = 6 }
    }
    if (rep !== undefined) { if (i > seg) { parts.push(text.slice(seg, i)); len += i - seg } parts.push(rep); runs.push(len, len + rep.length); len += rep.length; i += adv; seg = i } else i++
  }
  if (!runs.length) return false
  if (seg < text.length) { parts.push(text.slice(seg)); len += text.length - seg }
  if (len < scrubber.minLength) return false
  const pre = new Int32Array(len + 1)
  for (let r = 0; r < runs.length; r += 2) for (let p = runs[r]!; p < runs[r + 1]!; p++) pre[p + 1] = 1
  for (let p = 1; p <= len; p++) pre[p] = pre[p]! + pre[p - 1]!
  const decoded = parts.join('')
  return scrubber.forms.some(e => { const sp = findSpans(decoded, decoded.length, e); for (let s = 0; s < sp.length; s += 2) if (pre[sp[s + 1]!]! > pre[sp[s]!]!) return true; return false })
}
function scrubValue(v: unknown, s: RestScrubber): unknown {
  if (typeof v === 'string') return scrubMerged(v, v.length, s)
  if (typeof v === 'number' && s.forms.length) { const t = String(v); return scrubMerged(t, t.length, s) !== t ? '[redacted]' : v }
  if (Array.isArray(v)) return v.map(x => scrubValue(x, s))
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, val]) => [scrubMerged(k, k.length, s), scrubValue(val, s)]))
  return v
}
function collectStrings(v: unknown, out: string[]): void {
  if (typeof v === 'string' || typeof v === 'number') out.push(String(v))
  else if (Array.isArray(v)) for (const x of v) collectStrings(x, out)
  else if (v && typeof v === 'object') for (const [k, val] of Object.entries(v)) { out.push(k); collectStrings(val, out) }
}
function effectiveSecrets(auth: RestAuth, tokens: readonly string[]): string[] {
  const vals = new Set<string>([...collectRestSecrets(auth), ...tokens])
  const hs = auth.type === 'bearer' ? auth.token : auth.type === 'api-key' && auth.in === 'header' ? auth.value : undefined
  if (hs !== undefined) { const tr = hs.replace(/[ \t\r\n]+$/g, ''); if (tr) vals.add(tr); const tm = tr.replace(/^[ \t\r\n]+/g, ''); if (tm) vals.add(tm) }
  if (auth.type === 'api-key' && auth.in === 'query') vals.add(new URLSearchParams([['', auth.value]]).toString().slice(1))
  return [...vals]
}

export async function executeRestRequest(target: ValidatedRestTarget, options: {
  config: RestInstanceConfig; callerHeaders: readonly [string, string][]; body?: { content: string | Uint8Array, isJson?: boolean }
  timeoutMs?: number; maxResponseBytes?: number; includeHeaders?: boolean; signal?: AbortSignal
  trust?: readonly CredentialTrust[]; oauth?: ReturnType<OAuthTokenCache['forInstance']>; onRequestPending?: (pending: boolean) => void
}): Promise<{ response: RestCallResponse, serialized: string }> {
  const { config } = options, timeoutMs = options.timeoutMs ?? config.timeoutMs, maxResponseBytes = options.maxResponseBytes ?? config.maxResponseBytes
  if (timeoutMs > config.timeoutMs) throw new ArtiumError('INVALID_INPUT', `Requested timeout exceeds instance limit (${config.timeoutMs} ms).`)
  if (maxResponseBytes > config.maxResponseBytes) throw new ArtiumError('INVALID_INPUT', `Requested max-bytes exceeds instance limit (${config.maxResponseBytes} bytes).`)
  const headers: Record<string, string> = Object.setPrototypeOf({ ...config.defaultHeaders }, null)
  for (const [n, v] of options.callerHeaders) setHeader(headers, n, v)
  if (options.body?.isJson && !Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) headers['Content-Type'] = 'application/json'
  const url = new URL(target.url), { auth } = config
  if (auth.type === 'bearer') setHeader(headers, 'Authorization', `Bearer ${auth.token}`)
  else if (auth.type === 'basic') setHeader(headers, 'Authorization', `Basic ${restBasicCredential(auth)}`)
  else if (auth.type === 'api-key') { if (auth.in === 'header') setHeader(headers, auth.name, `${auth.prefix ?? ''}${auth.value}`); else url.searchParams.set(auth.name, auth.value) }
  else if (auth.type !== 'none' && auth.type !== 'oauth2-client-credentials') assertNever(auth)
  const tokens: string[] = []
  const send = async () => {
    const secrets = effectiveSecrets(auth, tokens), scrubber = compileRestScrubber(secrets), overlapBytes = Math.min(restAxiDefaults.maxConfiguredResponseBytes, scrubber.maxSecretFormBytes)
    if (options.signal?.aborted) throw new ArtiumError('CANCELLED')
    options.onRequestPending?.(true)
    const fetched = await boundedFetch(url, { method: target.method, headers, body: options.body?.content, timeoutMs, maxResponseBytes: maxResponseBytes + overlapBytes, signal: options.signal, trust: options.trust })
    options.onRequestPending?.(false)
    return { fetched, secrets, scrubber, overlapBytes }
  }
  const { fetched, secrets, scrubber, overlapBytes } = await (async () => {
    if (auth.type !== 'oauth2-client-credentials') return send()
    const acq = () => options.oauth ? options.oauth.get(timeoutMs, options.signal) : acquireOAuthToken(auth, options.trust ?? [], timeoutMs, options.signal)
    const run = (t: Awaited<ReturnType<typeof acq>>) => { tokens.push(t.value); setHeader(headers, 'Authorization', `Bearer ${t.value}`); return send() }
    const t1 = await acq(), r1 = await run(t1); if (r1.fetched.status !== 401 || !t1.cached) return r1
    options.oauth?.evict(t1); const t2 = await acq(), r2 = await run(t2); if (r2.fetched.status === 401) options.oauth?.evict(t2); return r2
  })()
  const truncated = fetched.truncated || fetched.bytesRead > maxResponseBytes, bytesRead = Math.min(fetched.bytesRead, maxResponseBytes)
  const rawCt = fetched.headers.get('content-type'), contentType = rawCt === null ? null : scrubMerged(rawCt, rawCt.length, scrubber)
  let body: unknown = null
  if (fetched.status !== 204 && target.method !== 'HEAD' && fetched.bytesRead > 0) {
    if (secrets.length > 0) {
      if (truncated && overlapBytes < scrubber.maxSecretFormBytes) throw new ArtiumError('SECRET_IN_OUTPUT')
      let decoded: string; try { const d = new TextDecoder('utf-8', { fatal: true }); decoded = fetched.truncated ? d.decode(fetched.rawBytes, { stream: true }) : d.decode(fetched.rawBytes) } catch { throw new ArtiumError('SECRET_IN_OUTPUT') }
      if (isJsonCt(rawCt)) { if (truncated) throw new ArtiumError('SECRET_IN_OUTPUT'); try { body = scrubValue(JSON.parse(decoded), scrubber) } catch { throw new ArtiumError('SECRET_IN_OUTPUT') } }
      else {
        if (containsEscapedSecret(decoded, scrubber)) throw new ArtiumError('SECRET_IN_OUTPUT')
        if (truncated) { let cut: string; try { cut = new TextDecoder('utf-8', { fatal: true }).decode(fetched.rawBytes.subarray(0, maxResponseBytes), { stream: true }) } catch { throw new ArtiumError('SECRET_IN_OUTPUT') } body = scrubMerged(decoded, cut.length, scrubber, maxResponseBytes) }
        else body = scrubMerged(decoded, decoded.length, scrubber)
      }
    } else {
      const d = new TextDecoder('utf-8', { fatal: false }), decoded = truncated ? d.decode(fetched.rawBytes, { stream: true }) : d.decode(fetched.rawBytes)
      if (!truncated && isJsonCt(rawCt)) { try { body = JSON.parse(decoded) } catch { body = decoded } } else body = truncated ? truncUtf8(decoded, maxResponseBytes) : decoded
    }
  }
  const responseHeaders = options.includeHeaders ? Object.fromEntries([...fetched.headers.entries()].map(([k, v]) => [scrubMerged(k, k.length, scrubber), k === 'set-cookie' ? '[redacted]' : scrubMerged(v, v.length, scrubber)])) : undefined
  if (secrets.length > 0) {
    const strings: string[] = []; if (contentType !== null) strings.push(contentType); if (responseHeaders) collectStrings(responseHeaders, strings); collectStrings(body, strings)
    if (new SecretScanner(secrets).scan('stdout', Buffer.from(strings.join('\n'), 'utf8'))) throw new ArtiumError('SECRET_IN_OUTPUT')
  }
  const response: RestCallResponse = { status: fetched.status, ok: fetched.status >= 200 && fetched.status < 300, contentType, ...(responseHeaders ? { headers: responseHeaders } : {}), truncated, bytesRead, body }
  return { response, serialized: `${JSON.stringify(response)}\n` }
}

export interface RestExecutionContext { requestId: string; clientAddress: string | null; delegationId: string | null; delegation?: { id: string, scopeJson: string, readOnly: boolean, expiresAt: number } | null; delegationReadOnly?: boolean; signal?: AbortSignal; audit: Audit }
export interface RestAdapter extends Adapter<RestInstanceConfig> { execute(args: readonly string[], userId: string, input: RunnerInput, context: RestExecutionContext): Promise<RunnerResult & { instance?: string, credentialId?: string }> }
export const isRestAdapter = (a: Adapter<unknown>): a is RestAdapter => a.name === 'rest-axi' && 'execute' in a && typeof (a as Partial<RestAdapter>).execute === 'function'
const jsonResult = (stdout: string, started: number, extra?: { instance?: string, credentialId?: string }) => ({ stdout, stderr: '', exitCode: 0, durationMs: Date.now() - started, outputBytes: { stdout: Buffer.byteLength(stdout, 'utf8'), stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false }, ...extra })

export function createRestAdapter(db: Database.Database, store: Pick<CredentialStore, 'listInstances' | 'readCredential'>, environment: NodeJS.ProcessEnv = process.env, source: SecretSource = new EmbeddedSecretSource(store)): RestAdapter {
  const oauthCache = new OAuthTokenCache(), routeCache = new Map<string, { allow: RegExp[], deny: RegExp[] }>()
  const schemaForEnv = () => isInsecureHttpAllowed(environment) ? schemas.insecure : schemas.strict
  const parseConfig = (raw: unknown): RestInstanceConfig => { const p = schemaForEnv().safeParse(raw); if (!p.success) throw new ArtiumError('CREDENTIAL_INVALID'); return p.data }
  const compiledRoutes = (i: CredentialInstance, c: RestInstanceConfig) => { const k = `${i.id}:${i.revision}`; let e = routeCache.get(k); if (!e) { if (routeCache.size >= 256) routeCache.clear(); routeCache.set(k, e = { allow: c.allowPatterns.map(compileRe), deny: c.denyPatterns.map(compileRe) }) } return e }
  const grantedEnabled = (u: string, d?: { scopeJson: string } | null, cmd?: string) => { const sc = delegatedInstanceIds(d, 'rest-axi', cmd); return store.listInstances('rest-axi').filter(i => (!sc || sc.has(i.id)) && i.enabled && instanceGranted(db, u, 'rest-axi', i.id)) }
  const adapter: RestAdapter = {
    name: 'rest-axi', sendsCallerData: [], argumentDependentCommands: ['call'], executable: 'rest-axi', credentialSchema: schemaForEnv(), timeoutMs: restAxiDefaults.timeoutMs, blockedFlags: [], allowedFlagValues: {}, openPassthroughs: ['call'],
    sensitiveArguments: args => ({ flags: ['-H', '--header', '-q', '--query', '-d', '--body', '--json'], positions: args[0] === 'call' && args[3]?.includes('?') ? [3] : [] }),
    validateArgs(args, input) { const p = parseRestArgs(args, input); if (p.command === 'call') canonicalizeRestPath(p.rawPath); if (p.command === 'help') return { help: true } },
    classify(args, input) {
      if (['list', 'describe', 'doctor'].includes(args[0])) return { command: args[0], effect: 'read' }
      if (args[0] === 'call') { const m = (args[2] ?? '').toUpperCase(); return { command: 'call', effect: !m || ['GET', 'HEAD', 'OPTIONS', '--HELP', '-H'].includes(m) ? 'read' : 'write' } }
      const p = parseRestArgs(args, input)
      return p.command === 'call' ? { command: 'call', effect: ['GET', 'HEAD', 'OPTIONS'].includes(p.method) ? 'read' : 'write' } : { command: p.command, effect: 'read' }
    },
    async prepare() { throw new ArtiumError('TOOL_NOT_GRANTED') },
    async prepareForCaller() { throw new ArtiumError('INTERNAL_ERROR') },
    async execute(args, userId, input, context) {
      const started = Date.now(), parsed = parseRestArgs(args, input)
      if (parsed.command === 'help') return jsonResult('Usage: artium-axi rest-axi list | describe <instance> | doctor <instance> | call <instance> <METHOD> <path> [flags]\n', started)
      if (parsed.command === 'list') return jsonResult(`${JSON.stringify({ instances: grantedEnabled(userId, context.delegation, 'list').map((i): RestListEntry => { const c = parseConfig(store.readCredential(i)); return { name: i.name, description: i.description, baseUrl: c.baseUrl, authType: c.auth.type, hasDocs: c.docsUrls.length > 0 || c.openApiUrl !== undefined, hasSkill: Boolean(c.skill), hasFilters: c.allowPatterns.length > 0 || c.denyPatterns.length > 0 } }) })}\n`, started)
      const instance = grantedEnabled(userId, context.delegation, parsed.command).find(i => i.name === parsed.instance); if (!instance) throw new ArtiumError('INSTANCE_NOT_FOUND')
      const meta = { instance: instance.name, credentialId: instance.id }; if (context.delegation) authorizeDelegatedCall(db, userId, context.delegation, adapter, args, input, undefined, instance.id)
      if (parsed.command === 'describe') { const c = parseConfig(store.readCredential(instance)); const out: RestDescribeOutput = { name: instance.name, description: instance.description, baseUrl: c.baseUrl, auth: sanitizeAuthForDescribe(c.auth), defaultHeaders: c.defaultHeaders, allowPatterns: c.allowPatterns, denyPatterns: c.denyPatterns, docsUrls: c.docsUrls, ...(c.openApiUrl !== undefined ? { openApiUrl: c.openApiUrl } : {}), ...(c.skill !== undefined ? { skill: c.skill } : {}), timeoutMs: c.timeoutMs, maxResponseBytes: c.maxResponseBytes }; return jsonResult(`${JSON.stringify(out)}\n`, started, meta) }
      if (parsed.command === 'doctor') { const c = parseConfig(await source.getCredential(instance)), trust = readCredentialTrust(db, instance); try { await probeRestEndpoint(new URL(c.baseUrl), trust, c.timeoutMs, context.signal); if (c.auth.type === 'oauth2-client-credentials') { await probeRestEndpoint(new URL(c.auth.tokenUrl), trust, c.timeoutMs, context.signal); await acquireOAuthToken(c.auth, trust, c.timeoutMs, context.signal) } } catch (e) { throw e instanceof Error ? Object.assign(e, meta) : e } return jsonResult(`${JSON.stringify({ instance: instance.name, ok: true })}\n`, started, meta) }
      if (parsed.command !== 'call') throw new ArtiumError('INVALID_INPUT')
      canonicalizeRestPath(parsed.rawPath)
      const isWrite = !['GET', 'HEAD', 'OPTIONS'].includes(parsed.method)
      if (context.delegation && isWrite && (context.delegationReadOnly || passthroughReadOnly(context.delegation.scopeJson, adapter, 'call', instance.id))) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
      checkInstanceChange(db, userId, 'rest-axi', instance.id, instance.readOnly, () => isWrite, () => new ArtiumError('FLAG_BLOCKED', 'This REST instance is read-only.'))
      const config = parseConfig(await source.getCredential(instance))
      validateCallerHeaders(parsed.headers, config.auth)
      const target = validateAndBuildRestTarget(config, { method: parsed.method, rawPath: parsed.rawPath, query: parsed.query }, compiledRoutes(instance, config))
      if (context.signal?.aborted) throw Object.assign(new ArtiumError('CANCELLED'), meta)
      const bodyContent = parsed.body?.content ?? '', auditId = { userId, delegationId: context.delegationId, tool: 'rest-axi' as const, requestId: context.requestId, clientAddress: context.clientAddress, ...meta }
      context.audit.record({ ...auditId, event: 'raw-api', outcome: 'allowed', route: target.canonicalPath, method: target.method, path: target.canonicalPath, query: target.query.map(([name, value]) => ({ name, sha256: sha256(value) })), bodySha256: sha256(bodyContent), bodyBytes: Buffer.byteLength(bodyContent) })
      let executed: { response: RestCallResponse, serialized: string }, pending = false
      try {
        const trust = readCredentialTrust(db, instance), oauth = config.auth.type === 'oauth2-client-credentials' ? oauthCache.forInstance(instance, endpointRevision(db, instance.id, config.auth.tokenUrl), config.auth, trust) : undefined
        executed = await executeRestRequest(target, { config, callerHeaders: parsed.headers, trust, oauth, onRequestPending: p => { pending = p }, body: parsed.body ? { content: parsed.body.content, isJson: parsed.body.kind === 'json' } : undefined, timeoutMs: parsed.timeoutMs, maxResponseBytes: parsed.maxResponseBytes, includeHeaders: parsed.includeHeaders, signal: context.signal })
      } catch (e) {
        context.audit.record({ ...auditId, event: 'raw-api-result', outcome: 'failure', upstreamStatus: null, exitCode: 1 })
        if (isWrite && pending && e instanceof ArtiumError && (e.code === 'UPSTREAM_TIMEOUT' || e.code === 'CANCELLED')) throw Object.assign(new ArtiumError('UNKNOWN_OUTCOME', 'The REST write timed out or was cancelled after dispatch; upstream state may have changed.', 'Check current upstream state with a read before deciding whether to send the write again. Do not blindly replay.'), meta)
        throw e instanceof Error ? Object.assign(e, meta) : e
      }
      context.audit.record({ ...auditId, event: 'raw-api-result', outcome: 'success', upstreamStatus: executed.response.status, exitCode: 0 })
      return jsonResult(executed.serialized, started, meta)
    },
  }
  return adapter
}
