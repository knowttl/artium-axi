import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'

interface Command { name: string, effect: string, grantId?: string, callEffects?: unknown, summary: string }
const root = new URL('../tools/', import.meta.url)
const source = (path: string) => new URL(`node_modules/@knowttl/ha-axi/${path}`, root)
const pkg = JSON.parse(readFileSync(source('package.json'), 'utf8')) as { name: string, version: string }
const pins = JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8')) as Record<string, { version: string, integrity: string }>
if (pkg.name !== '@knowttl/ha-axi' || pkg.version !== pins[pkg.name]?.version) throw new Error('Home Assistant pin mismatch')
const upstream = JSON.parse(readFileSync(source('artium-inventory.json'), 'utf8')) as
  { tool: string, commands: Command[], confirmedWrites: string[], blockedCommands: string[] }
const review = (what: string, found: readonly string[], reviewed: readonly string[]) => {
  const changed = [...found.filter(name => !reviewed.includes(name)).map(name => `+${name}`), ...reviewed.filter(name => !found.includes(name)).map(name => `-${name}`)]
  if (changed.length) throw new Error(`Home Assistant inventory needs an adapter review of ${what}: ${changed.join(', ')}`)
}
// Commands, grants and options the tool has and Artium does not offer. Any other new one stops this script until someone reviews it.
const heldBackCommands = ['integrations get', 'integrations handlers', 'integrations flows list', 'integrations subentries list', 'integrations reload', 'integrations disable',
  'integrations enable', 'integrations remove', 'integrations subentries delete', 'integrations flows start', 'integrations options start', 'integrations subentries start',
  'integrations flows resume', 'integrations flows step', 'integrations flows abort', 'integrations flows ignore']
const heldBackOperations = ['integrations.delete', 'integrations.flow', 'integrations.manage']
const passthroughs = ['api', 'ws']
const writeOperations = ['actions.call', 'automations.delete', 'automations.write', 'dashboards.delete', 'dashboards.write', 'events.fire', 'helpers.create', 'helpers.delete',
  'helpers.update', 'registries.delete', 'registries.write', 'scenes.delete', 'scenes.write', 'scripts.delete', 'scripts.write', 'states.set']
const crud = (noun: string) => ['list', 'create', 'update', 'delete'].map(verb => `${noun} ${verb}`)
const admittedCommands = ['help', 'auth status', 'profile list', 'doctor', 'status', 'config check', 'logs list', 'repairs list', 'integrations list', 'template render', 'history get', 'logbook list',
  'states list', 'states get', 'states set', 'actions list', 'actions call', 'events fire', ...['automations', 'scripts', 'scenes', 'dashboards'].flatMap(noun => [`${noun} get`, ...crud(noun)]),
  'automations traces', 'automations trace-get', 'dashboards resources', 'dashboards save', ...crud('helpers'), ...['areas', 'floors', 'labels'].flatMap(kind => crud(`registries ${kind}`)),
  'registries entities list', 'registries entities update', 'registries devices list', 'registries devices update', ...passthroughs]
const nativeOptions: Record<string, string> = {
  'core/output/command.js': 'config profile payload-file stdin', 'core/writes/coordinator.js': 'execute confirm request-id', 'features/actions/commands.js': 'domain return-response',
  'features/core/commands.js': 'origin token-env token-file allow-insecure-http allow-writes allow-op', 'features/dashboards/commands.js': 'url-path replace-strategy',
  'features/diagnostics/commands.js': 'level since entity since', 'features/helpers/commands.js': 'type',
  'features/integrations/commands.js': 'domain type search all', 'features/integrations/flows.js': 'reconfigure reconfigure kind entry-id menu-option secret-env secret-file kind entry-id kind title',
  'features/raw/commands.js': 'timeout request-id query header body-file stdin max-bytes timeout request-id', 'features/registries/resource.js': 'domain area device label floor manufacturer',
  'features/states/commands.js': 'domain',
}
const scripts = readdirSync(source('dist/'), { recursive: true }).map(path => String(path).replaceAll('\\', '/')).filter(path => path.endsWith('.js')).sort()
const blockedCommands = [...upstream.blockedCommands, 'writes status', 'writes pending', 'config path']
if (upstream.tool !== 'ha-axi') throw new Error('Home Assistant inventory needs an adapter review')
review('commands', upstream.commands.map(entry => entry.name), [...admittedCommands, ...heldBackCommands, ...blockedCommands])
review('write grants', upstream.confirmedWrites, [...writeOperations, ...heldBackOperations])
review('commands without a grant', upstream.commands.filter(entry => entry.effect !== 'read' && !entry.grantId).map(entry => entry.name), [...passthroughs, ...upstream.blockedCommands])
review('options', scripts.flatMap(path => {
  const options = [...readFileSync(source(`dist/${path}`), 'utf8').matchAll(/["']?([a-z][a-zA-Z-]*)["']?: \{ type: "(?:string|boolean)"/g)].map(match => match[1])
  return options.length ? [`${path} ${options.join(' ')}`] : []
}), Object.entries(nativeOptions).map(([path, options]) => `${path} ${options}`))
// The reads of a hosted run. The tool's own list for direct runs is wider.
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
const commands = upstream.commands.filter(entry => admittedCommands.includes(entry.name))
  .map(entry => ({ command: entry.name, effect: passthroughs.includes(entry.name) ? 'passthrough' : entry.effect, ...(entry.grantId ? { grantId: entry.grantId } : {}),
    flags: { help: 'boolean', ...flags[entry.name] } }))
const sources = ['package.json', 'artium-inventory.json', 'axi-credential.schema.json', 'skills/ha-axi/SKILL.md', ...scripts.map(path => `dist/${path}`)].map(path => ({ path,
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
