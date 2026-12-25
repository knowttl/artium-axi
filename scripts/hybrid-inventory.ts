import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { catalogue, hostedHelp, mutationOperations } from '../tools/node_modules/@knowttl/hybrid-axi/dist/src/catalogue.js'
import { downloadOperations } from '../tools/node_modules/@knowttl/hybrid-axi/dist/src/download-catalogue.js'

const root = new URL('../tools/', import.meta.url)
const packageRoot = new URL('node_modules/@knowttl/hybrid-axi/', root)
const pkg = JSON.parse(readFileSync(new URL('package.json', packageRoot), 'utf8')) as { name: string, version: string }
const pin = (JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8')) as Record<string, { version: string, integrity: string }>)[pkg.name]
if (pkg.version !== pin.version) throw new Error('Pin mismatch for hybrid-axi')
const unsafeOverrides = ['config', 'profile', 'origin', 'output']
const inputFileFlags = ['file', 'body-file', 'hashes-file']
const blockedCommands = ['setup', 'setup hooks', 'config path', 'profile list', 'hash file', 'report file']
const reviewedDownloads = ['hash-download-bin', 'report-download-bin', 'report-download-dropped-files', 'report-download-memory']
if (JSON.stringify(Object.keys(downloadOperations).sort()) !== JSON.stringify(reviewedDownloads)
  || reviewedDownloads.some(operation => !Object.hasOwn(mutationOperations, operation))) {
  throw new Error('Review changed native download catalogue before enabling hosted operations')
}
const commands = Object.entries(catalogue).sort(([a], [b]) => a.localeCompare(b)).map(([command, entry]) => ({
  command, effect: blockedCommands.includes(command) ? 'blocked' : entry.effect,
  // Artium runs the tool hosted, so the flag texts are those of a hosted run.
  flags: Object.fromEntries(Object.entries((hostedHelp({ command, ...entry }) as typeof entry).flags).map(([flag, description]) => [flag.slice(2), description])),
}))
type SettingsSchema = { properties?: Record<string, SettingsSchema> }
const credentialSchema = JSON.parse(readFileSync(new URL('axi-credential.schema.json', packageRoot), 'utf8')) as SettingsSchema
const operations = Object.keys(mutationOperations).sort()
// Every new command, flag, operation or credential setting needs a decision before Artium can offer it.
const settings = (schema: SettingsSchema, prefix = ''): string[] => Object.entries(schema.properties ?? {}).flatMap(([name, child]) => [`setting ${prefix}${name}`, ...settings(child, `${prefix}${name}.`)])
const surfaceOf = (entries: typeof commands, names: string[], schema: SettingsSchema) => [
  ...entries.flatMap(entry => [`command ${entry.command} (${entry.effect})`, ...Object.keys(entry.flags).map(flag => `flag ${entry.command} --${flag}`)]),
  ...names.map(name => `operation ${name}`), ...settings(schema)].sort()
const surface = surfaceOf(commands, operations, credentialSchema), reviewedSurface = '79a3457c0ac26e54be9e768cf109dd8a052fe02fd669a3ff390459ef2778e518'
if (createHash('sha256').update(JSON.stringify(surface)).digest('hex') !== reviewedSurface) {
  const before = JSON.parse(readFileSync(new URL('inventories/hybrid-axi.json', root), 'utf8')) as { commands: typeof commands, nativeWriteSettings: { supportedOperations: string[] }, credentialSchema: SettingsSchema }
  const reviewed = surfaceOf(before.commands, before.nativeWriteSettings.supportedOperations, before.credentialSchema)
  throw new Error(`Review the changed hybrid-axi access before hosting it. New: ${surface.filter(entry => !reviewed.includes(entry)).join(', ') || 'none'}. Gone: ${reviewed.filter(entry => !surface.includes(entry)).join(', ') || 'none'}`)
}
const skill = readFileSync(new URL('skills/hybrid-axi/SKILL.md', packageRoot), 'utf8')
const sources = readdirSync(new URL('dist/', packageRoot), { recursive: true, encoding: 'utf8' }).filter(path => path.endsWith('.js')).sort()
  .map(path => ({ path: `dist/${path}`, sha256: createHash('sha256').update(readFileSync(new URL(`dist/${path}`, packageRoot))).digest('hex') }))
const data = { generatedBy: 'scripts/hybrid-inventory.ts', tool: 'hybrid-axi', ...pin,
  parserEvidence: 'Published command catalogue, mutation registry and reviewed native parsers and transport gates', sources,
  credentialSchema,
  skillSha256: createHash('sha256').update(skill).digest('hex'),
  nativeWriteSettings: { supportedOperations: operations.filter(name => !name.includes('-download-') || reviewedDownloads.includes(name)) },
  adapterBoundary: { unsafeOverrides, inputFileFlags, blockedCommands,
    inputs: { stdin: 'body-file - only', files: 'uploaded leaves only', downloads: 'artium-axi download only; authenticated one-shot CLI verified save' },
    nativeWrites: 'Named writes use native preview, operation allow-list, execute, exact confirm and durable journal. API post, put, patch and delete send once without preview, confirmation or journal; HYBRID_AXI_READ_ONLY and the environment-profile bar still refuse them. Hosted API writes require read-writes mode, an instance role raw grant and a match to any configured write routes.' },
  discovery: { commands: [...new Set(commands.filter(route => route.effect !== 'blocked').map(route => route.command.split(' ')[0]))],
    example: ['quota'],
    help: 'hybrid-axi quota\nArtium manages the API key and fixed Hybrid Analysis origin. Submissions, YARA mutations, consuming matches and the four reviewed archive downloads are off by default and selected independently; administrator-enabled operations still require native preview, --execute, exact --confirm and journal. API writes send once when the Raw API mode and role allow it. Quick scans transmit the supplied sample or URL as read exceptions. File flags accept uploaded leaves; body-file also accepts explicit stdin (-). Use artium-axi download --help for authenticated one-shot CLI verified saving and live-malware warnings.\n' },
  suggestionFields: ['help'], format: 'TOON', commands }
for (const [path, contents] of [['inventories/hybrid-axi.json', JSON.stringify(data, null, 2) + '\n'], ['skills/hybrid-axi/SKILL.md', skill]]) {
  const destination = new URL(path, root)
  if (process.argv.includes('--write')) { mkdirSync(new URL('./', destination), { recursive: true }); writeFileSync(destination, contents) }
  else if (readFileSync(destination, 'utf8') !== contents) throw new Error('Inventory out of date: hybrid-axi; review pinned commands and effects')
}
console.log(`inventory: hybrid-axi ${pkg.version}, ${commands.length} commands`)
