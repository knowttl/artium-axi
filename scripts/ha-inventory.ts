import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'

interface Command { name: string, effect: string, summary: string }
const root = new URL('../tools/', import.meta.url)
const source = (path: string) => new URL(`node_modules/@knowttl/ha-axi/${path}`, root)
const pkg = JSON.parse(readFileSync(source('package.json'), 'utf8')) as { name: string, version: string }
const pins = JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8')) as Record<string, { version: string, integrity: string }>
if (pkg.name !== '@knowttl/ha-axi' || pkg.version !== pins[pkg.name]?.version) throw new Error('Home Assistant pin mismatch')
const upstream = JSON.parse(readFileSync(source('artium-inventory.json'), 'utf8')) as
  { tool: string, commands: Command[], confirmedWrites: string[], blockedCommands: string[] }
if (upstream.tool !== 'ha-axi' || upstream.confirmedWrites.length) throw new Error('Home Assistant inventory needs an adapter review')
const { WS_READS } = await import(source('dist/core/transport/ws.js').href) as { WS_READS: string[] }
const { READ_POSTS } = await import(source('dist/core/transport/rest.js').href) as { READ_POSTS: string[] }
const unsafeOverrides = ['config', 'profile']
const flags: Record<string, Record<string, string>> = {
  'logs list': { level: 'value' },
  'history get': { since: 'value' },
  'logbook list': { entity: 'value', since: 'value' },
  api: { query: 'value', header: 'value', 'body-file': 'value', 'max-bytes': 'value', timeout: 'value' },
  ws: { 'payload-file': 'value', timeout: 'value' },
}
const blockedCommands = [...upstream.blockedCommands, 'writes status', 'writes pending', 'config path']
const commands = upstream.commands.filter(entry => !blockedCommands.includes(entry.name))
  .map(entry => ({ command: entry.name, effect: entry.effect, flags: { help: 'boolean', ...flags[entry.name] } }))
const sources = ['package.json', 'artium-inventory.json', 'axi-credential.schema.json', 'skills/ha-axi/SKILL.md', 'dist/cli.js',
  'dist/core/output/command.js', 'dist/core/credentials/config.js', 'dist/core/transport/rest.js', 'dist/core/transport/ws.js',
  'dist/core/writes/passthrough.js', 'dist/features/core/commands.js', 'dist/features/diagnostics/commands.js',
  'dist/features/raw/classify.js', 'dist/features/raw/commands.js'].map(path => ({ path,
  sha256: createHash('sha256').update(readFileSync(source(path))).digest('hex') }))
const output = JSON.stringify({ generatedBy: 'scripts/ha-inventory.ts', tool: 'ha-axi', package: pkg.name, ...pins[pkg.name], sources,
  credentialSchema: JSON.parse(readFileSync(source('axi-credential.schema.json'), 'utf8')), commands,
  blockedCommands, readPosts: READ_POSTS, webSocketReads: WS_READS,
  discovery: { commands: commands.map(entry => entry.command), example: ['status'],
    help: 'Managed Home Assistant reads and open api and ws passthroughs. Run artium-axi ha-axi help for the native command list.\nRaw api and ws writes pass through when the Raw API mode, grants and route policy allow them. Artium refuses writes under a read-only token, read grant or read-only instance. Reads run with HA_AXI_READ_ONLY=true, so the native CLI refuses any request it classifies as a write.\nProfile changes, config path, native journal commands and configuration overrides are unavailable.\n' },
  adapterBoundary: { inputFileFlags: ['body-file', 'payload-file'], unsafeOverrides } }, null, 2) + '\n'
const destination = new URL('inventories/ha-axi.json', root)
if (process.argv.includes('--write')) writeFileSync(destination, output)
else if (readFileSync(destination, 'utf8') !== output) throw new Error('Home Assistant inventory is stale')
console.log(`inventory: ha-axi ${pkg.version}, ${commands.length} commands`)
