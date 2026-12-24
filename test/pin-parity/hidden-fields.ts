import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Observation } from './harness.js'

// Generated vendor answers for comparing which returned values a re-pinned tool prints.
// Each value is unique, so its occurrences in the output say whether it was hidden. Long values also appear inside a text field, so an echo is checked too.

export type Canary = { key: string, type: string, value: string }
export type Chunk = { body: Record<string, unknown>, canaries: Canary[] }

const words = ['password', 'passwd', 'passphrase', 'pass_phrase', 'passcode', 'secret', 'token', 'key', 'otp', 'code', 'authorization', 'credential',
  'cookie', 'jwt', 'bearer', 'cert', 'pem', 'auth', 'api_key', 'access_key', 'secret_key', 'private_key', 'client_secret', 'access_token', 'refresh_token',
  'sas_token', 'accountkey', 'hmac_key', 'webhook_url', 'session', 'label']
const prefixes = ['', 'api_', 'x_', 'next_page_']
const suffixes = ['', '_name', '_type', '_count', 's', '_last_set']
const spellings = (key: string) => [key, key.replace(/_(.)/g, (_, c: string) => c.toUpperCase())]
export const hiddenFieldKeys = [...new Set(words.flatMap(w => prefixes.flatMap(p => suffixes.flatMap(s => spellings(p + w + s)))))]
const types = ['long', 'short', 'number', 'nested', 'list', 'deep'] as const
const letters: Record<string, string> = { long: 'L', nested: 'N', list: 'A', deep: 'D' }

/** Vendor bodies of at most `size` generated fields each, marked with `prefix` so they never collide with fixture values. */
export function hiddenFieldChunks(prefix: string, size = 600, base: Record<string, unknown> = {}): Chunk[] {
  const fields: { key: string, type: string, value: string }[] = []
  let n = 0
  // Type by type, so a chunk never holds one key twice.
  for (const type of types) for (const key of hiddenFieldKeys) {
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
    chunks.push({ body, canaries: part.map(({ key, type, value }) => ({ key, type, value })) })
  }
  return chunks
}

/** Seeded texts that mix secret-named keys, signatures, account keys, bearer forms, URLs, JSON, YAML and quotes in random order, so one pattern may swallow what another needs. */
export function randomTexts(prefix: string, seed: number, amount: number): { text: string, values: string[] }[] {
  let state = seed, n = 0
  const random = (size: number) => { state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff; return (state >> 8) % size }
  const pick = <T>(list: readonly T[]) => list[random(list.length)]!
  const names = ['password', 'dbPassword', 'password2', 'api_key', 'access_key', 'client_secret', 'token', 'next_token', 'max_tokens', 'require_password', 'passphrase', 'Authorization', 'region', 'sig', 'AccountKey']
  return Array.from({ length: amount }, () => {
    const values: string[] = []
    const fragment = () => {
      const id = (n++).toString(36), value = pick([`${prefix}${id}vendorvalue`, `${prefix}${id}vendorvalue`, `${prefix}${id}q`, `${prefix}${id}vendorvalue==`, `eyJ${prefix}${id}aa.bb.cc`]), name = pick(names), quote = pick(['', '"', "'", '\\"'])
      values.push(value)
      return pick([`${quote}${name}${quote}${pick([': ', ':', '=', ' = '])}${quote}${value}${quote}`, `sig=${value}`, `?sig=${value}`, `https://host.example.test/p?a=1&sig=${value}#${name}=${value}`, `AccountName=x;AccountKey=${value};EndpointSuffix=y`, `${pick(['Bearer', 'bearer', 'Basic'])} ${value}`, `Authorization: Bearer ${value}`,
        `https://${pick(['user:', '', 'a@b:'])}${value}@host.example.test/p`, `https://host.example.test/p?${name}=${value}#${name}=${value}`, `$encrypted$${value}`, `-----BEGIN PRIVATE KEY-----\n${value}\n-----END PRIVATE KEY-----`, JSON.stringify({ [name]: value }), JSON.stringify(JSON.stringify({ [name]: value })), `${name}: |\n  ${value}\n`, value])
    }
    const text = Array.from({ length: 1 + random(4) }, () => fragment() + pick([' ', '\n', ',', ';', '&', '}', '"', "'"])).join('')
    return { text, values: [...new Set(values)] }
  })
}

const countsPath = (tool: string) => join(process.cwd(), `test/pin-parity/${tool}.hidden-fields.json`)
const printed = (o: Observation) => o.outcome === 'ran' ? [o.stdout, o.stderr, ...o.results ?? []].join('\n') : ''
const occurrences = (text: string, value: string) => value.length < 8 && /^\d+$/.test(value) ? (text.match(new RegExp(`(?<!\\d)${value}(?!\\d)`, 'g')) ?? []).length : text.split(value).length - 1

/** Vendor bodies and the observations of one surface that returned them, in the same order. */
export type Surface = { chunks: Chunk[], observed: Observation[] }
/** Per surface, how often the output printed each value, in value order and one base 36 digit each. `values` identifies that order. */
export type SurfaceCounts = { values: string, runs: number, counts: string }

export function countSurface(name: string, { chunks, observed }: Surface): SurfaceCounts {
  if (observed.length !== chunks.length) throw new Error(`${name}: expected ${chunks.length} observations`)
  const counts = chunks.flatMap((chunk, i) => chunk.canaries.map(c => Math.min(occurrences(printed(observed[i]!), c.value), 35).toString(36))).join('')
  return { values: createHash('sha256').update(JSON.stringify(chunks.map(c => c.canaries.map(x => x.value)))).digest('hex'), runs: observed.filter(o => o.outcome === 'ran').length, counts }
}

export type HiddenFields = { version: string, surfaces: Record<string, SurfaceCounts> }

export function recordHiddenFields(tool: string, recorded: HiddenFields): void {
  writeFileSync(countsPath(tool), JSON.stringify({ tool, ...recorded }, null, 1) + '\n')
}

export function earlierHiddenFields(tool: string): HiddenFields {
  return JSON.parse(readFileSync(countsPath(tool), 'utf8')) as HiddenFields
}

/** Every value the re-pinned tool prints more often than the earlier one, as `surface key type value earlier->now`. A value without a recorded count throws. */
export function newlyShown(name: string, earlier: SurfaceCounts | undefined, now: SurfaceCounts, chunks: Chunk[]): string[] {
  const canaries = chunks.flatMap(chunk => chunk.canaries)
  if (!earlier || earlier.values !== now.values || earlier.counts.length !== canaries.length || now.counts.length !== canaries.length) throw new Error(`No earlier counts for every value of ${name}`)
  return canaries.flatMap((c, i) => {
    const before = parseInt(earlier.counts[i]!, 36), after = parseInt(now.counts[i]!, 36)
    return after > before ? [`${name} ${c.key} ${c.type} ${c.value} ${before}->${after}`] : []
  })
}

/** Whether every body's control value was printed, so a surface that prints nothing is not mistaken for one that hides everything. */
export function controlsPrinted({ counts }: SurfaceCounts, chunks: Chunk[]): boolean {
  const canaries = chunks.flatMap(chunk => chunk.canaries), controls = canaries.flatMap((c, i) => c.type === 'control' ? [i] : [])
  if (controls.length < chunks.length) throw new Error('Every vendor body needs a control value')
  return controls.every(i => counts[i] !== '0')
}
