import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { createShodanAdapter } from '../../src/server/adapters/shodan.js'
import { toolPaths } from '../../src/server/config.js'
import { earlierRecording, parityHarness, type Observation, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'
import { apiKey, readAnswer } from './shodan-vendor.js'

// Every object the vendor returns also holds the fields of the current generated chunk, and every text starts with the control value.
const control = 'shown-control', chunks = hiddenFieldChunks('P', 1200).map(chunk => ({ ...chunk, body: { ...chunk.body, summary: `${control} ${String(chunk.body.summary)}` } }))
const world = { chunk: chunks[0]!, error: false }
const vendor: Vendor = ({ path }, res) => {
  if (world.error) { res.statusCode = 503; res.end(JSON.stringify({ error: world.chunk.body.summary })); return }
  res.end(readAnswer(new URL(path, 'https://vendor.invalid'), world.chunk)!.body)
}
const surfaces: Record<string, string[]> = { 'account profile': ['account', 'profile'], host: ['host', '192.0.2.7'], search: ['search', 'port:443', '--allow-operation', 'OP-003', '--query-credit-budget', '1', '--full', '--limit', '1'], 'tools headers': ['tools', 'headers'],
  'query list': ['query', 'list'], 'notifier list': ['notifier', 'list'], 'notifier get': ['notifier', 'get', 'notifier-a'], 'org info': ['org', 'info'], 'alert info': ['alert', 'info', 'alert-a'], error: ['info'] }

const installed = process.env.ARTIUM_PARITY_RECORD_PACKAGE ?? join(process.cwd(), 'tools/node_modules/@knowttl/shodan-axi'), previous = toolPaths['shodan-axi']
let harness: Awaited<ReturnType<typeof parityHarness>>
beforeAll(async () => {
  Object.assign(toolPaths, { 'shodan-axi': join(installed, 'bin/shodan-axi.js') })
  harness = await parityHarness({ tool: 'shodan-axi', adapter: source => createShodanAdapter(source), bin: 'bin/shodan-axi.js', transport: 'test/fake-service/shodan-transport.mjs', credential: { auth: 'api-key', origin: 'https://api.shodan.io', apiKey }, vendor })
}, 60_000)
afterAll(async () => { await harness?.close(); Object.assign(toolPaths, { 'shodan-axi': previous }) })

test('re-pinned shodan-axi prints no returned value the earlier version hid', async () => {
  const observed: Record<string, Observation[]> = {}
  for (const [surface, args] of Object.entries(surfaces)) {
    observed[surface] = []; world.error = surface === 'error'
    for (const [i, chunk] of chunks.entries()) {
      world.chunk = chunk
      observed[surface].push(...(await harness.observe([{ name: `${surface} ${i}`, access: { settings: {} }, steps: [{ args: [...args, '--json'] }] }]))[`${surface} ${i}`]!)
    }
  }
  const counts = hiddenFieldCounts(observed, chunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('shodan-axi')
  expect(missingControls(observed, () => control)).toEqual([])
  if (!earlier) { recordHiddenFields('shodan-axi', { version: (JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')) as { version: string }).version, runs, counts }); return }
  const before = earlierHiddenFields('shodan-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, chunks)).toEqual([])
}, 600_000)
