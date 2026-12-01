import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const scoped: Record<string, string> = { 'ha-axi': '@knowttl/ha-axi' }
const tools = process.argv[2] ?? fileURLToPath(new URL('../tools/', import.meta.url))
const dependencies = Object.keys((JSON.parse(readFileSync(join(tools, 'package.json'), 'utf8')) as
  { dependencies?: Record<string, string> }).dependencies ?? {})
const lockfile = readFileSync(join(tools, 'pnpm-lock.yaml'), 'utf8')
const refused = Object.keys(scoped).filter(name => dependencies.includes(name)
  || new RegExp(`^\\s+'?${name}(?:@[^\\s:']*)?'?:`, 'm').test(lockfile))
for (const name of refused) {
  console.error(`scoped pins: tools/package.json or tools/pnpm-lock.yaml pins the unscoped npm name ${name}, which belongs to an unrelated publisher.`)
  console.error(`Fix: remove ${name}, pin ${scoped[name]} at the reviewed version and run pnpm --dir tools install.`)
}
if (refused.length) process.exitCode = 1
else console.log(`scoped pins: ${Object.keys(scoped).length} reserved names checked, none pinned unscoped`)
