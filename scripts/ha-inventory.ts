import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'

interface Command { name: string, effect: string, grantId?: string, summary: string }
const root = new URL('../tools/', import.meta.url)
const source = (path: string) => new URL(`node_modules/@knowttl/ha-axi/${path}`, root)
const pkg = JSON.parse(readFileSync(source('package.json'), 'utf8')) as { name: string, version: string }
const pins = JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8')) as Record<string, { version: string, integrity: string }>
if (pkg.name !== '@knowttl/ha-axi' || pkg.version !== pins[pkg.name]?.version) throw new Error('Home Assistant pin mismatch')
const upstream = JSON.parse(readFileSync(source('artium-inventory.json'), 'utf8')) as
  { tool: string, commands: Command[], confirmedWrites: string[], blockedCommands: string[] }
const writeOperations = [...upstream.confirmedWrites].sort()
if (upstream.tool !== 'ha-axi' || !writeOperations.length
  || upstream.commands.some(entry => entry.effect === 'write' && (!entry.grantId || !writeOperations.includes(entry.grantId)))) {
  throw new Error('Home Assistant inventory needs an adapter review')
}
const { WS_READS } = await import(source('dist/core/transport/ws.js').href) as { WS_READS: string[] }
const { READ_POSTS } = await import(source('dist/core/transport/rest.js').href) as { READ_POSTS: string[] }
const { HELPERS } = await import(source('dist/features/helpers/types.js').href) as { HELPERS: { clearable: string[] }[] }
const helperClearFlags = Object.fromEntries([...new Set(HELPERS.flatMap(helper => helper.clearable))].sort()
  .map(field => [`clear-${field}`, 'boolean']))
const writeFlags = { execute: 'boolean', confirm: 'value', 'request-id': 'value' }
const payloadWriteFlags = { 'payload-file': 'value', ...writeFlags }
const unsafeOverrides = ['config', 'profile']
const flags: Record<string, Record<string, string>> = {
  'logs list': { level: 'value' },
  'history get': { since: 'value' },
  'logbook list': { entity: 'value', since: 'value' },
  'states list': { domain: 'value' },
  'states set': payloadWriteFlags,
  'actions list': { domain: 'value' },
  'actions call': { ...payloadWriteFlags, 'return-response': 'boolean' },
  'events fire': payloadWriteFlags,
  'automations create': payloadWriteFlags,
  'automations update': payloadWriteFlags,
  'automations delete': writeFlags,
  'scripts create': payloadWriteFlags,
  'scripts update': payloadWriteFlags,
  'scripts delete': writeFlags,
  'scenes create': payloadWriteFlags,
  'scenes update': payloadWriteFlags,
  'scenes delete': writeFlags,
  'registries entities list': { domain: 'value', area: 'value', device: 'value', label: 'value' },
  'registries entities update': payloadWriteFlags,
  'registries devices list': { area: 'value', label: 'value', manufacturer: 'value' },
  'registries devices update': payloadWriteFlags,
  'registries areas list': { floor: 'value', label: 'value' },
  'registries areas create': payloadWriteFlags,
  'registries areas update': payloadWriteFlags,
  'registries areas delete': writeFlags,
  'registries floors create': payloadWriteFlags,
  'registries floors update': payloadWriteFlags,
  'registries floors delete': writeFlags,
  'registries labels create': payloadWriteFlags,
  'registries labels update': payloadWriteFlags,
  'registries labels delete': writeFlags,
  'helpers list': { type: 'value' },
  'helpers create': payloadWriteFlags,
  'helpers update': { ...payloadWriteFlags, ...helperClearFlags },
  'helpers delete': writeFlags,
  'dashboards get': { 'url-path': 'value' },
  'dashboards create': payloadWriteFlags,
  'dashboards update': { 'url-path': 'value', ...payloadWriteFlags },
  'dashboards save': { 'url-path': 'value', 'replace-strategy': 'boolean', ...payloadWriteFlags },
  'dashboards delete': { 'url-path': 'value', ...writeFlags },
  api: { query: 'value', header: 'value', 'body-file': 'value', 'max-bytes': 'value', timeout: 'value' },
  ws: { 'payload-file': 'value', timeout: 'value' },
}
const blockedCommands = [...upstream.blockedCommands, 'writes status', 'writes pending', 'config path']
const commands = upstream.commands.filter(entry => !blockedCommands.includes(entry.name))
  .map(entry => ({ command: entry.name, effect: entry.effect, ...(entry.grantId ? { grantId: entry.grantId } : {}),
    flags: { help: 'boolean', ...flags[entry.name] } }))
const sources = ['package.json', 'artium-inventory.json', 'axi-credential.schema.json', 'skills/ha-axi/SKILL.md', 'dist/cli.js',
  'dist/core/output/command.js', 'dist/core/credentials/config.js', 'dist/core/transport/rest.js', 'dist/core/transport/ws.js',
  'dist/core/transport/mutate.js', 'dist/core/transport/mutate-ws.js',
  'dist/core/writes/coordinator.js', 'dist/core/writes/journal.js', 'dist/core/writes/passthrough.js',
  'dist/features/core/commands.js', 'dist/features/diagnostics/commands.js',
  'dist/features/states/commands.js', 'dist/features/actions/commands.js',
  'dist/features/automations/commands.js', 'dist/features/stored-configs/resource.js',
  'dist/features/registries/resource.js', 'dist/features/helpers/commands.js', 'dist/features/helpers/types.js',
  'dist/features/dashboards/commands.js', 'dist/features/raw/classify.js', 'dist/features/raw/commands.js'].map(path => ({ path,
  sha256: createHash('sha256').update(readFileSync(source(path))).digest('hex') }))
const output = JSON.stringify({ generatedBy: 'scripts/ha-inventory.ts', tool: 'ha-axi', package: pkg.name, ...pins[pkg.name], sources,
  credentialSchema: JSON.parse(readFileSync(source('axi-credential.schema.json'), 'utf8')), writeOperations, commands,
  blockedCommands, readPosts: READ_POSTS, webSocketReads: WS_READS,
  discovery: { commands: commands.map(entry => entry.command), example: ['status'],
    help: 'Managed Home Assistant reads, confirmed dedicated writes and open api and ws passthroughs. Run artium-axi ha-axi help for the native command list.\nDedicated writes preview without --execute and require administrator write enablement, the matching grant ID and --execute --confirm <digest> to execute with the native intent journal.\nRaw api and ws writes pass through when the Raw API mode, grants and route policy allow them. Artium refuses writes under a read-only token, read grant or read-only instance. Reads run with HA_AXI_READ_ONLY=true, so the native CLI refuses any request it classifies as a write.\nProfile changes, config path, native journal commands and configuration overrides are unavailable.\n' },
  adapterBoundary: { inputFileFlags: ['body-file', 'payload-file'], unsafeOverrides } }, null, 2) + '\n'
const destination = new URL('inventories/ha-axi.json', root)
if (process.argv.includes('--write')) writeFileSync(destination, output)
else if (readFileSync(destination, 'utf8') !== output) throw new Error('Home Assistant inventory is stale')
console.log(`inventory: ha-axi ${pkg.version}, ${commands.length} commands`)
