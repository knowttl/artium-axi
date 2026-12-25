import { createHash, randomUUID } from 'node:crypto'
import { decode } from '@toon-format/toon'
import type Database from 'better-sqlite3'
import adoInventory from '../../../tools/inventories/ado-axi.json' with { type: 'json' }
import awxInventory from '../../../tools/inventories/awx-axi.json' with { type: 'json' }
import azInventory from '../../../tools/inventories/az-axi.json' with { type: 'json' }
import falconInventory from '../../../tools/inventories/falcon-axi.json' with { type: 'json' }
import ghInventory from '../../../tools/inventories/gh-axi.json' with { type: 'json' }
import giteaInventory from '../../../tools/inventories/gitea-axi.json' with { type: 'json' }
import haInventory from '../../../tools/inventories/ha-axi.json' with { type: 'json' }
import hybridInventory from '../../../tools/inventories/hybrid-axi.json' with { type: 'json' }
import kubernetesInventory from '../../../tools/inventories/kubernetes-axi.json' with { type: 'json' }
import mgInventory from '../../../tools/inventories/mg-axi.json' with { type: 'json' }
import tenableInventory from '../../../tools/inventories/tenable-axi.json' with { type: 'json' }
import vectraInventory from '../../../tools/inventories/vectra-axi.json' with { type: 'json' }
import { rawApiRoutesSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { azureApiUrl } from '../adapters/az.js'
import { hybridBooleanFlags } from '../adapters/hybrid.js'
import { tenableBooleanFlags } from '../adapters/tenable.js'
import type { Adapter } from '../adapters/types.js'
import { vectraApiWrite } from '../adapters/vectra.js'
import { diffSettings, type Audit } from '../audit/audit.js'
import type { RunnerInput } from '../runner/input.js'

export interface RawApiRoutes { get: string[]; write: string[] }
export interface RawApiCall { method: string; path: string | null; query: { name: string; sha256: string }[]; bodySha256: string; bodyBytes: number }
const sha256 = (v: string | Uint8Array) => createHash('sha256').update(v).digest('hex'), writeMethods = ['POST', 'PATCH', 'PUT', 'DELETE']
export const canonicalizePath = (path: string) => path.split('/').map(seg => {
  let d: string; try { d = decodeURIComponent(seg) } catch { throw new ArtiumError('FLAG_BLOCKED') }
  if (!d || ['.', '..'].includes(d) || /[/%?#\\:\x00-\x1f\x7f]/.test(d)) throw new ArtiumError('FLAG_BLOCKED')
  try { return encodeURIComponent(d) } catch { throw new ArtiumError('FLAG_BLOCKED') }
}).join('/')
const routePath = (t: string) => { const p = t.replace(/^\//, '').replace(/\/$/, ''); if (!p || /[?#\\\s:]/.test(p)) return null; try { return canonicalizePath(p) } catch { return null } }

interface Inventory { commands: readonly { command: string; flags?: Readonly<Record<string, string | undefined>>; shortFlags?: Readonly<Record<string, string | undefined>> }[] }
interface Reader { inventory: Inventory; booleans?: readonly string[]; shorts?: Readonly<Record<string, string>>; queryFlags?: readonly string[]; request(pos: string[], flags: Map<string, string[]>, input: RunnerInput): { method: string; target: string; body: string | Uint8Array; query?: [string, string][] } }
interface ScanSpec { values: ReadonlySet<string>; shorts: Readonly<Record<string, string>>; booleans: ReadonlySet<string> }
const scanSpecCache = new WeakMap<object, Map<string, ScanSpec>>()
function getScanSpec(cacheKey: object, routes: Inventory['commands'], reader: Pick<Reader, 'booleans' | 'shorts'>, raw: readonly string[]): ScanSpec {
  const rawKey = raw.join('\0'); let byRaw = scanSpecCache.get(cacheKey); if (!byRaw) scanSpecCache.set(cacheKey, byRaw = new Map())
  let spec = byRaw.get(rawKey)
  if (!spec) {
    const isRaw = (c: string) => raw.some(n => c === n || c.startsWith(`${n} `)), ordered = [...routes.filter(r => !isRaw(r.command)), ...routes.filter(r => isRaw(r.command))]
    const types: Record<string, string> = Object.assign({}, ...ordered.map(r => r.flags)), booleans = new Set(reader.booleans ?? [])
    const values = new Set(Object.keys(types).filter(n => !['boolean', 'boolean-value'].includes(types[n]) && !booleans.has(n)))
    const shorts: Record<string, string> = Object.assign({}, ...ordered.map(r => Object.fromEntries(Object.entries(r.shortFlags ?? {}).map(([s, n]) => [`-${s}`, n]))), reader.shorts)
    byRaw.set(rawKey, spec = { values, shorts, booleans })
  }
  return spec
}
function scan(args: readonly string[], { values, shorts, booleans }: ScanSpec) {
  const positionals: string[] = [], flags = new Map<string, string[]>()
  for (let i = 0; i < args.length; i++) {
    const tok = args[i]
    if (tok === '--') { positionals.push(...args.slice(i + 1)); break }
    if (!tok.startsWith('-') || tok === '-') { positionals.push(tok); continue }
    const short = tok.slice(0, 2), [flag, ...inline] = tok.length > 2 && values.has(shorts[short]) ? [short, tok.slice(tok[2] === '=' ? 3 : 2)] : tok.split('=')
    const name = shorts[flag] ?? flag.replace(/^--?/, ''), val = inline.length ? inline.join('=') : values.has(name) ? args[++i] ?? '' : !booleans.has(name) && ['true', 'false'].includes(args[i + 1]) ? args[++i] : 'true'
    const ex = flags.get(name); if (ex) ex.push(val); else flags.set(name, [val])
  }
  return { positionals, flags }
}

const verb = /^(GET|POST|PATCH|PUT|DELETE|HEAD|OPTIONS)$/i, last = (f: Map<string, string[]>, n: string) => f.get(n)?.at(-1)
const uploadedBody = (n: string | undefined, files: RunnerInput['files']): string | Uint8Array => { const f = files?.find(x => x.name === n); return f ? Buffer.from(f.contentBase64, 'base64') : '' }
const fileBody = (n: string | undefined, i: RunnerInput) => n === '-' ? i.stdin ?? '' : uploadedBody(n, i.files), bodyFile = (f: Map<string, string[]>, i: RunnerInput) => fileBody(last(f, 'body-file'), i)
export const kubernetesRawDelete = 'native -- delete'
const kubernetesRoute = (pos: readonly string[]) => kubernetesInventory.commands.filter(r => r.command.startsWith('native -- ') && r.command.split(' ').slice(2).every((w, i) => pos[i] === w)).sort((a, b) => b.command.length - a.command.length)[0]
const jsonQuery = (n: string | undefined, i: RunnerInput): [string, string][] => { if (n === undefined) return []; try { return Object.entries(JSON.parse(Buffer.from(fileBody(n, i)).toString()) as Record<string, unknown>).flatMap(([k, v]) => (Array.isArray(v) ? v : [v]).map((x): [string, string] => [k, String(x)])) } catch { return [] } }
const nativeReq: Reader['request'] = (pos, f, i) => ({ method: pos[1]?.toLowerCase() === 'write' ? (last(f, 'method') ?? '').toUpperCase() : 'GET', target: last(f, 'path') ?? '', body: bodyFile(f, i), query: jsonQuery(last(f, 'query-file'), i) })

const readers: Record<string, Reader> = {
  'ado-axi': { inventory: adoInventory, shorts: { '-X': 'method' }, queryFlags: ['query'], request: (p, f) => { const vs = [last(f, 'method')?.toUpperCase(), verb.test(p[1] ?? '') ? p[1].toUpperCase() : undefined]; return { method: vs.find(v => v && v !== 'GET') ?? 'GET', target: p[vs[1] ? 2 : 1] ?? '', body: last(f, 'body') ?? '' } } },
  'gh-axi': { inventory: ghInventory, shorts: { '-R': 'repo' }, request: (p, f) => ({ method: (last(f, 'method') ?? (p.length === 3 ? p[1] : 'GET')).toUpperCase(), target: p.at(-1) ?? '', body: '' }) },
  'gitea-axi': { inventory: giteaInventory, request: (p, f, i) => { const [pn, ...q] = (p.at(-1) ?? '').split('?'), b = pn.replace(/^\//, ''); return { method: (p.length === 3 ? p[1] : last(f, 'method') ?? 'GET').toUpperCase(), target: [b.startsWith('api/v1/') || b === 'swagger.v1.json' ? b : `api/v1/${b}`, ...q].join('?'), body: f.has('input') ? fileBody(last(f, 'input'), i) : [...f.get('field') ?? [], ...f.get('raw-field') ?? []].join('&') } } },
  'az-axi': { inventory: azInventory, queryFlags: ['query'], request: (p, f, i) => { const m0 = p[1]?.toUpperCase(), hasM = m0 && (m0 === 'GET' || m0 === 'HEAD' || writeMethods.includes(m0)), u = azureApiUrl(p[hasM ? 2 : 1] ?? '', last(f, 'resource')); return { method: hasM ? m0 : 'GET', target: u ? u.pathname + u.search : '', body: last(f, 'body') ?? (f.has('body-file') ? bodyFile(f, i) : i.stdin ?? '') } } },
  'awx-axi': { inventory: awxInventory, queryFlags: ['query'], request: (p, f, i) => ({ method: (p[1] ?? '').toUpperCase(), target: p[2] ?? '', body: bodyFile(f, i) }) },
  'mg-axi': { inventory: mgInventory, queryFlags: ['query', 'odata'], request: (p, f) => ({ method: (p[1] ?? '').toUpperCase(), target: p[2] ?? '', body: last(f, 'body') ?? '' }) },
  'vectra-axi': { inventory: vectraInventory, queryFlags: ['query'], request: (_, f) => ({ method: 'GET', target: last(f, 'path') ?? '', body: '' }) },
  'hybrid-axi': { inventory: hybridInventory, booleans: hybridBooleanFlags, request: (p, f) => { const m = (p[1] ?? '').toUpperCase(), path = p[2] ?? ''; return { method: m, target: m === 'GET' || !path || path.startsWith('?') ? path : `/api/${f.has('labs') ? 'labs' : 'v2'}/${path.replace(/^\//, '')}`, body: last(f, 'body') ?? last(f, 'form') ?? '' } } },
  'falcon-axi': { inventory: falconInventory, queryFlags: ['query'], request: nativeReq },
  'ha-axi': { inventory: haInventory, request: (p, f, i) => {
    const body = uploadedBody(last(f, p[0] === 'ws' ? 'payload-file' : 'body-file'), i.files)
    if (p[0] === 'ws') return { method: haInventory.webSocketReads.includes(p[1] ?? '') ? 'GET' : 'POST', target: '', body }
    const target = p[2] ?? '', query = (f.get('query') ?? []).flatMap((pair): [string, string][] => { const s = pair.indexOf('='), n = s > 0 ? pair.slice(0, s).trim() : ''; return n ? [[n, pair.slice(s + 1)]] : [] })
    return { method: (p[1] ?? '').toUpperCase(), target: target.includes('?') ? '' : (target.startsWith('/') ? target : `/api/${target}`).replace(/\/{2,}/g, '/'), body, query }
  } },
  'tenable-axi': { inventory: tenableInventory, booleans: tenableBooleanFlags, queryFlags: ['query'], request: nativeReq },
  'kubernetes-axi': { inventory: kubernetesInventory, request: (p, f) => {
    const route = kubernetesRoute(p), query = ['namespace', 'selector', 'field-selector'].flatMap(n => (f.get(n) ?? []).map((v): [string, string] => [n, v]))
    if (route?.effect === 'write') { const path = last(f, 'raw') ?? ''; return route.command === kubernetesRawDelete && path.startsWith('/') ? { method: 'DELETE', target: path, body: '', query } : { method: p[0].toUpperCase(), target: '', body: last(f, 'patch') ?? last(f, 'overrides') ?? '', query } }
    const res = p.slice(route ? route.command.split(' ').length - 2 : 1); return { method: p[0].toUpperCase(), target: res.length > 1 && res.some(r => r.includes('/')) ? '' : res.join('/'), body: '', query }
  } },
}
const rawApiCall = (method: string, target: string, body: string | Uint8Array, query: [string, string][]): RawApiCall => ({ method, path: routePath(target), query: query.map(([name, value]) => ({ name, sha256: sha256(value) })), bodySha256: sha256(body), bodyBytes: Buffer.byteLength(body) })
/** A call to a target that may carry its own query string, with any further query texts and parsed parameters. */
export const rawApiTargetCall = (method: string, target: string, body: string | Uint8Array, queryTexts: string[] = [], query: [string, string][] = []): RawApiCall =>
  rawApiCall(method, target.split('?')[0], body, [...[target.split('?').slice(1).join('?'), ...queryTexts].flatMap(t => [...new URLSearchParams(t)]), ...query])
export function readRawApiCall(adapter: Adapter<unknown>, args: readonly string[], input: RunnerInput = {}, pathPrefix?: string): RawApiCall | undefined {
  const reader = readers[adapter.name]; if (!adapter.rawApi || !reader) return undefined
  if (adapter.name === 'vectra-axi') { try { const w = vectraApiWrite(args); if (w) { if (w.help) return undefined; const t = w.path.startsWith('/') ? w.path : pathPrefix ? pathPrefix + w.path : ''; return rawApiCall(w.method, /[?#]/.test(t) ? '' : t, w.body, w.query) } } catch { return undefined } }
  const native = adapter.name === 'kubernetes-axi'; if (native && (args[0] !== 'native' || !args.includes('--'))) return undefined
  const scanned = native ? args.slice(args.indexOf('--') + 1) : args
  let { positionals, flags } = scan(scanned, getScanSpec(reader, reader.inventory.commands, reader, adapter.rawApi.commands))
  const nativeRoute = native ? kubernetesRoute(positionals) : undefined
  if (nativeRoute) ({ positionals, flags } = scan(scanned, getScanSpec(nativeRoute, [nativeRoute], reader, adapter.rawApi.commands)))
  if (!(native ? !!positionals[0] : adapter.rawApi.commands.some(c => positionals.slice(0, c.split(' ').length).join(' ').toLowerCase() === c))) return undefined
  try { if (adapter.rawApi.help(args, input)) return undefined } catch {}
  const { method, target, body, query = [] } = reader.request(positionals, flags, input)
  return rawApiTargetCall(method, target, body, (reader.queryFlags ?? []).flatMap(n => flags.get(n) ?? []), query)
}
function parsePattern(entry: string, write: boolean): { method?: string; segments: (string | null)[]; prefix: boolean } {
  const [method, pattern, ...extra] = write ? entry.split(' ') : [undefined, entry]
  if (extra.length || (write && !writeMethods.includes(method!)) || !pattern || pattern.startsWith('/')) throw new ArtiumError('INVALID_INPUT')
  const segments = pattern.split('/'), prefix = segments.at(-1) === '**'
  if (prefix) segments.pop(); if (segments.includes('**')) throw new ArtiumError('INVALID_INPUT')
  return { method, prefix, segments: segments.map(s => s === '*' ? null : canonicalizePath(s)) }
}
export function validateRawApiRoutes(routes: RawApiRoutes): void {
  for (const [list, write] of [[routes.get, false], [routes.write, true]] as const) for (const entry of list) {
    try { parsePattern(entry, write) } catch { throw new ArtiumError('INVALID_INPUT', `Invalid ${write ? 'write' : 'GET'} route pattern ${JSON.stringify(entry)}.`, write ? 'Use METHOD path, for example PATCH _apis/wit/workitems/*. METHOD is POST, PATCH, PUT or DELETE. A final ** matches any deeper path.' : 'Use a relative path such as _apis/wit/*. A final ** matches any deeper path.') }
  }
}
export function matchRawApiRoute(list: readonly string[], write: boolean, call: Pick<RawApiCall, 'method' | 'path'>): string | undefined {
  if (call.path === null) return undefined
  const actual = call.path.split('/')
  return list.find(entry => { try { const { method, segments, prefix } = parsePattern(entry, write); return (method === undefined || method === call.method) && (prefix ? actual.length >= segments.length : actual.length === segments.length) && segments.every((s, i) => s === null || s === actual[i]) } catch { return false } })
}
/**
 * Whether the list already lets every request of the route pattern through. Each `*` is tried as a segment no stored route can name, and a final `**` at every depth the list tells apart,
 * so the run's own matcher answers for the whole pattern.
 */
export function rawApiRouteCovered(list: readonly string[], write: boolean, route: string): boolean {
  const { method, segments, prefix } = parsePattern(route, write), unnamed = ' ', path = segments.map(s => s ?? unnamed)
  const deepest = prefix ? Math.max(path.length, ...list.map(entry => entry.split('/').length)) + 1 : path.length
  for (let depth = path.length; depth <= deepest; depth++) if (!matchRawApiRoute(list, write, { method: method ?? 'GET', path: [...path, ...Array<string>(depth - path.length).fill(unnamed)].join('/') })) return false
  return true
}
/** Whether the list lets at least one request of the route pattern through: some path matches both it and a pattern of the list. */
export function rawApiRouteOverlaps(list: readonly string[], write: boolean, route: string): boolean {
  const a = parsePattern(route, write)
  return list.some(entry => {
    const b = parsePattern(entry, write), depth = Math.max(a.segments.length, b.segments.length)
    return a.method === b.method && [a, b].every(p => p.prefix || p.segments.length === depth) && a.segments.every((s, i) => { const o = b.segments[i]; return s === null || o == null || s === o })
  })
}
/** Whether the list lets every request through whose path Artium can match. */
export const rawApiEveryRouteCovered = (list: readonly string[], write: boolean): boolean => (write ? writeMethods.map(m => `${m} **`) : ['**']).every(route => rawApiRouteCovered(list, write, route))
export function haRawResult(stdout: string): { status: number | null; uncertain: boolean } {
  try {
    const { request, status, error, help } = decode(stdout) as { request?: unknown; status?: unknown; error?: { code?: unknown }; help?: unknown }
    return { status: typeof request === 'string' && typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 599 ? status : null, uncertain: typeof error?.code === 'string' && Array.isArray(help) && help.includes('The write outcome is unknown. Check Home Assistant state before sending it again.') }
  } catch { return { status: null, uncertain: false } }
}
export function upstreamStatus(stdout: string, tool?: Adapter<unknown>['name']): number | null {
  if (tool === 'ha-axi') return haRawResult(stdout).status
  const s = /^api_response:\r?\n(?:  .*\r?\n)*?  status: ([1-5]\d\d)\r?$/m.exec(stdout)?.[1]; return s === undefined ? null : Number(s)
}
export function migrateAdoApiWritePaths(db: Database.Database, audit: Audit, env: NodeJS.ProcessEnv = process.env): boolean {
  const configured = env.ARTIUM_AXI_ADO_API_WRITE_PATHS, row = db.prepare("SELECT raw_api_routes FROM tools WHERE name = 'ado-axi'").get() as { raw_api_routes: string | null } | undefined
  if (configured === undefined || !row || row.raw_api_routes !== null) return false
  let rules: unknown; try { rules = JSON.parse(configured) } catch { rules = {} }
  const write = (rules && typeof rules === 'object' && !Array.isArray(rules) ? Object.entries(rules) : []).filter(([m]) => writeMethods.includes(m))
    .flatMap(([m, pats]) => (Array.isArray(pats) ? pats : []).flatMap((p: unknown) => {
      if (typeof p !== 'string') return []
      const e = `${m} ${p.split('/').map(s => s === '**' ? '%2A%2A' : s).join('/')}`; try { validateRawApiRoutes({ get: [], write: [e] }); return [e] } catch { return [] }
    })).reduce<string[]>((acc, e) => rawApiRoutesSchema.safeParse({ get: [], write: [...acc, e] }).success ? [...acc, e] : acc, [])
  const routes = { get: [], write }
  audit.change({ event: 'admin-change', action: 'migrate-tool-raw-api-routes', targetId: 'ado-axi', userId: null, tool: 'ado-axi', outcome: 'success', requestId: randomUUID(), clientAddress: null, settingsChanges: diffSettings({ get: [], write: [] }, routes, ['rawApiRoutes']) },
    () => { db.prepare("UPDATE tools SET raw_api_routes = ?, revision = revision + 1, updated_at = ? WHERE name = 'ado-axi'").run(JSON.stringify(routes), Date.now()) })
  return true
}
