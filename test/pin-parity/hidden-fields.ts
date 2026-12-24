import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Observation } from './harness.js'

// Generated vendor answers for comparing which returned values a re-pinned tool prints.
// Each value is unique, so its occurrences in the output say whether it was hidden. Long values also appear inside a text field, so an echo is checked too.

export type Canary = { key: string, type: string, value: string }
/** `control` is ordinary text and `code` stands where a vendor puts its own error code. The vendor fake places both, and they are counted like the generated values. */
export type Chunk = { body: Record<string, unknown>, canaries: Canary[], control: string, code: string }

const words = ['password', 'passwd', 'passphrase', 'pass_phrase', 'passcode', 'secret', 'token', 'key', 'otp', 'code', 'authorization', 'credential',
  'cookie', 'jwt', 'bearer', 'cert', 'pem', 'auth', 'api_key', 'access_key', 'secret_key', 'private_key', 'client_secret', 'access_token', 'refresh_token',
  'sas_token', 'accountkey', 'hmac_key', 'webhook_url', 'session', 'label']
const prefixes = ['', 'api_', 'x_', 'next_page_']
const suffixes = ['', '_name', '_type', '_count', 's', '_last_set']
const spellings = (key: string) => [key, key.replace(/_(.)/g, (_, c: string) => c.toUpperCase())]
export const hiddenFieldKeys = [...new Set(words.flatMap(w => prefixes.flatMap(p => suffixes.flatMap(s => spellings(p + w + s)))))]
const types = ['long', 'short', 'number', 'nested', 'list', 'deep'] as const
const letters: Record<string, string> = { long: 'L', nested: 'N', list: 'A', deep: 'D' }

/** Vendor bodies of at most `size` generated fields each, marked with `prefix` so they never collide with fixture values. `keys` can add a vendor's own secret field names. */
export function hiddenFieldChunks(prefix: string, size = 600, base: Record<string, unknown> = {}, keys: readonly string[] = hiddenFieldKeys): Chunk[] {
  const fields: { key: string, type: string, value: string }[] = []
  let n = 0
  // Type by type, so a chunk never holds one key twice.
  for (const type of types) for (const key of keys) {
    const id = (n++).toString(36).padStart(4, '0')
    fields.push({ key, type, value: type === 'short' ? `S${id}` : type === 'number' ? String(7_000_000 + n) : `${prefix}${letters[type]}${id}vendorvalue` })
  }
  const chunks: Chunk[] = []
  for (let i = 0; i < fields.length; i += size) {
    const part = fields.slice(i, i + size), body: Record<string, unknown> = { ...base }, deep: Record<string, unknown> = {}
    for (const f of part) {
      const value = f.type === 'number' ? Number(f.value) : f.type === 'nested' ? { value: f.value } : f.type === 'list' ? [f.value] : f.value
      if (f.type === 'deep') deep[f.key] = value; else body[f.key] = value
    }
    body.deep = { inner: [deep] }
    body.summary = `echo ${part.filter(f => f.type === 'long').map(f => f.value).join(' ')}`
    const at = String(chunks.length).padStart(3, '0'), control = `${prefix}shown${at}vendorcontrol`, code = `${prefix}code${at}vendorcontrol`
    chunks.push({ body, control, code, canaries: [...part.map(({ key, type, value }) => ({ key, type, value })), { key: 'control', type: 'control', value: control }, { key: 'code', type: 'code', value: code }] })
  }
  return chunks
}

const countsPath = (tool: string) => join(process.cwd(), `test/pin-parity/${tool}.hidden-fields.json`)
const printed = (o: Observation) => o.outcome === 'ran' ? [o.stdout, o.stderr, ...o.results ?? []].join('\n') : ''
const occurrences = (text: string, value: string) => value.length < 8 && /^\d+$/.test(value) ? (text.match(new RegExp(`(?<!\\d)${value}(?!\\d)`, 'g')) ?? []).length : text.split(value).length - 1

/** Per surface and value, how often the output printed it. One observation per chunk, in chunk order. */
export function hiddenFieldCounts(surfaces: Record<string, Observation[]>, chunks: Chunk[]): Record<string, Record<string, number>> {
  return Object.fromEntries(Object.entries(surfaces).map(([surface, observed]) => {
    if (observed.length !== chunks.length) throw new Error(`${surface}: expected ${chunks.length} observations`)
    return [surface, Object.fromEntries(chunks.flatMap((chunk, i) => chunk.canaries.map(c => [c.value, occurrences(printed(observed[i]!), c.value)])))]
  }))
}

/** Per surface, how many observations ran the tool, so a comparison of refusals alone cannot pass. */
export function hiddenFieldRuns(surfaces: Record<string, Observation[]>): Record<string, number> {
  return Object.fromEntries(Object.entries(surfaces).map(([surface, observed]) => [surface, observed.filter(o => o.outcome === 'ran').length]))
}

export type HiddenFields = { version: string, runs: Record<string, number>, counts: Record<string, Record<string, number>> }

export function recordHiddenFields(tool: string, recorded: HiddenFields): void {
  writeFileSync(countsPath(tool), JSON.stringify({ tool, ...recorded }) + '\n')
}

export function earlierHiddenFields(tool: string): HiddenFields {
  return JSON.parse(readFileSync(countsPath(tool), 'utf8')) as HiddenFields
}

/** Every value the re-pinned tool prints more often than the earlier one, as `surface key type value earlier->now`. */
export function newlyShown(earlier: Record<string, Record<string, number>>, now: Record<string, Record<string, number>>, chunks: Chunk[]): string[] {
  const byValue = new Map(chunks.flatMap(chunk => chunk.canaries.map(c => [c.value, c])))
  return Object.entries(now).flatMap(([surface, counts]) => {
    if (!earlier[surface]) throw new Error(`No earlier counts for ${surface}`)
    return Object.entries(counts).filter(([value, count]) => count > (earlier[surface]![value] ?? Infinity))
      .map(([value, count]) => { const c = byValue.get(value)!; return `${surface} ${c.key} ${c.type} ${value} ${earlier[surface]![value]}->${count}` })
  })
}

/** The surfaces that printed the control text of at least one chunk. On any other surface a comparison of hidden values proves nothing by itself. */
export function controlSurfaces(counts: Record<string, Record<string, number>>, chunks: Chunk[]): string[] {
  return Object.entries(counts).filter(([, values]) => chunks.some(chunk => (values[chunk.control] ?? 0) > 0)).map(([surface]) => surface)
}
