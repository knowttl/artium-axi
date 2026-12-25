import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Observation } from './harness.js'
import type { Chunk } from './hidden-fields.js'

// awx-axi compares many more surfaces than the other tools, so its counts are kept as one digit per value, and seeded random texts are added.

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
