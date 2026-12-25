import { createHash } from 'node:crypto'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'

type Flag = { type: 'boolean' | 'string', short?: string, gap?: string, multiple?: boolean }
type Command = { path: string[], effect: string, flags: Record<string, Flag> }
type Route = { path: string, method: string, operation: string, effect: string, body?: 'bytes' }
const root = new URL('../tools/', import.meta.url)
const read = (path: string): string => readFileSync(new URL(`node_modules/@knowttl/gitea-axi/${path}`, root), 'utf8')
const pkg = JSON.parse(read('package.json')) as { name: string, version: string }
const pins = JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8')) as Record<string, { version: string, integrity: string }>
if (pins[pkg.name].version !== pkg.version) throw new Error('Gitea installed version differs from its pin')
const inventory = JSON.parse(read('generated/host-inventory.json')) as { commands: Command[] }
const unsafeOverrides = ['config', 'profile', 'hostname', 'origin', 'token', 'api-key', 'password', 'authorization', 'allow-insecure-http',
  'header', 'source', 'push', 'remote', 'clone', 'workspace', 'dir', 'output', 'clobber']
// 0.2 labels raw calls by method, downloads as local writes, and admin and download routes as ordinary ones.
// Artium keeps its own classes: raw writes go through the Raw API policy, downloads through managed transfers, and those routes stay closed.
const commandEffect = ({ path, effect }: Command): string => path.join(' ') === 'api' ? 'read' : path.at(-1) === 'download' ? 'download' : effect
const routeEffect = ({ path, effect, body }: Route): string => path.startsWith('/api/v1/admin/') ? 'admin' : body && effect === 'read' ? 'download' : effect
const commands = inventory.commands.map(entry => ({ ...entry, effect: commandEffect(entry) })).filter(entry => (['read', 'download'].includes(entry.effect) || entry.effect === 'write'
  && ['repo', 'release', 'pr', 'issue', 'label', 'secret', 'variable'].includes(entry.path[0]))
  && (!['auth', 'profile', 'config', 'write', 'workflow'].includes(entry.path[0]) || entry.path.join(' ') === 'write reconcile')
  && !(entry.path[0] === 'search' && entry.path[1] === 'code')
  && !(entry.path[0] === 'run' && entry.path[1] !== 'list')).map(entry => ({ command: entry.path.join(' '), effect: entry.effect,
    flags: Object.fromEntries(Object.entries(entry.flags).filter(([name, flag]) => !unsafeOverrides.includes(name) && !flag.gap)
      .map(([name, flag]) => [name, flag.type === 'boolean' ? 'boolean' : 'value'])),
    shortFlags: Object.fromEntries(Object.entries(entry.flags).filter(([name, flag]) => flag.short && !unsafeOverrides.includes(name) && !flag.gap)
      .map(([name, flag]) => [flag.short!, name])),
    repeatableFlags: Object.entries(entry.flags).filter(([name, flag]) => flag.multiple && !unsafeOverrides.includes(name) && !flag.gap).map(([name]) => name) }))
const sources = ['package.json', 'axi-credential.schema.json', 'README.md', 'generated/SKILL.md', 'generated/host-inventory.json',
  'generated/routes.json', 'generated/help.txt', 'schemas/vendor.json', 'schemas/responses.json', 'schemas/catalogue.json',
  ...readdirSync(new URL('node_modules/@knowttl/gitea-axi/dist/', root), { recursive: true }).map(String).sort().filter(path => path.endsWith('.js')).map(path => `dist/${path}`)]
const checksWatchTimeoutSeconds = 50
const data = { generatedBy: 'scripts/gitea-inventory.ts', tool: 'gitea-axi', package: pkg.name, ...pins[pkg.name],
  sources: sources.map(path => ({ path, sha256: createHash('sha256').update(read(path)).digest('hex') })),
  credentialSchema: JSON.parse(read('axi-credential.schema.json')) as Record<string, unknown>,
  apiRoutes: (JSON.parse(read('generated/routes.json')) as Route[]).map(route => ({ path: route.path, method: route.method, operation: route.operation, effect: routeEffect(route) })),
  adapterBoundary: { unsafeOverrides, nativeWrites: 'Named writes are exact administrator-selected native operations with preview/confirmation and durable receipts. API POST, PUT, PATCH and DELETE send once without a grant, preview or confirmation in Raw API read-writes mode with a role grant; administrative and credential routes stay refused and GITEA_AXI_READ_ONLY refuses them.',
    inputFileFlags: ['input', 'body-file', 'notes-file', 'file', 'attach'], blockedCommands: ['auth', 'profile', 'config', 'setup', 'update'], checksWatchTimeoutSeconds },
  commands: [{ command: '', effect: 'read', flags: { help: 'boolean', repo: 'value' }, shortFlags: { R: 'repo' }, repeatableFlags: [] }, ...commands],
  discovery: { commands: commands.map(entry => entry.command), example: ['repo', 'view', '--repo', '<owner/name>'],
    help: `Gitea managed reads and administrator-selected writes. Repository commands require --repo OWNER/NAME or their native positional selector; secret/variable commands also support --org.\nNamed writes are off by default; select exact native operation IDs with --allow-write and use --preview, then repeat the same request with --confirm <confirmation>.\nAPI POST, PUT, PATCH and DELETE send once without --allow-write, --preview or --confirm when Raw API read-writes is granted; administrative and credential routes stay refused.\nAfter an uncertain named write, use write reconcile <confirmation> with the preview confirmation UUID. Do not replay the mutation. After an uncertain API write, check current remote state with a read before sending it again.\nUse pr checks --watch with --timeout from 1 to ${checksWatchTimeoutSeconds} seconds.\nText/JSON input accepts managed uploads or explicit stdin. Secret values require --input and never argv. Attachments upload with --file or --attach within Artium input limits.\nDownload one exact asset with artium-axi download and its selected gitea.*.download operation; ordinary downloads and output paths are refused. Local workflows and identity overrides are unavailable.\n` } }
const output = JSON.stringify(data, null, 2) + '\n'
const target = new URL('inventories/gitea-axi.json', root)
if (process.argv.includes('--write')) writeFileSync(target, output)
else if (readFileSync(target, 'utf8') !== output) throw new Error('Gitea inventory is stale')
