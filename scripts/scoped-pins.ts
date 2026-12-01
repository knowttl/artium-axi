import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parse } from 'yaml'

const scoped: Record<string, string> = { 'ha-axi': '@knowttl/ha-axi' }
const tools = process.argv[2] ?? fileURLToPath(new URL('../tools/', import.meta.url))
const sections = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const
type Dependencies<T> = Partial<Record<typeof sections[number], Record<string, T>>>

function dependencyEntries<T>(source: Dependencies<T>) {
  return sections.flatMap(section => Object.entries(source[section] ?? {}))
}

const alias = (reference: unknown) => typeof reference === 'string' && reference.startsWith('npm:') ? reference.slice(4) : undefined
const unscopedName = (reference: unknown) => typeof reference === 'string' ? reference.split('@', 1)[0] : undefined
const manifest = JSON.parse(readFileSync(join(tools, 'package.json'), 'utf8')) as Dependencies<string>
const lockfile = parse(readFileSync(join(tools, 'pnpm-lock.yaml'), 'utf8')) as {
  importers?: Record<string, Dependencies<{ specifier?: string, version?: string }>>
  packages?: Record<string, unknown>
  snapshots?: Record<string, Dependencies<string>>
}
const names = new Set([
  ...dependencyEntries(manifest).flatMap(([name, specifier]) => [name, unscopedName(alias(specifier))]),
  ...Object.values(lockfile.importers ?? {}).flatMap(importer => dependencyEntries(importer).flatMap(([name, { specifier, version }]) =>
    [name, unscopedName(alias(specifier)), unscopedName(alias(version) ?? version)])),
  ...[...Object.keys(lockfile.packages ?? {}), ...Object.keys(lockfile.snapshots ?? {})].map(unscopedName),
  ...Object.values(lockfile.snapshots ?? {}).flatMap(snapshot => dependencyEntries(snapshot).flatMap(([name, version]) =>
    [name, unscopedName(alias(version) ?? version)])),
])
const refused = Object.keys(scoped).filter(name => names.has(name))
for (const name of refused) {
  console.error(`scoped pins: tools/package.json or tools/pnpm-lock.yaml pins the unscoped npm name ${name}, which belongs to an unrelated publisher.`)
  console.error(`Fix: remove ${name}, pin ${scoped[name]} at the reviewed version and run pnpm --dir tools install.`)
}
if (refused.length) process.exitCode = 1
else console.log(`scoped pins: ${Object.keys(scoped).length} reserved names checked, none pinned unscoped`)
