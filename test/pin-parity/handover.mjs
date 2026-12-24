// Loaded into the tool's own process by the parity harness. Records what Artium handed over: the tool's
// environment variables, hosted marker included, and the settings files Artium wrote for this call.
import { appendFileSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'

const out = process.env.ARTIUM_PARITY_HANDOVER, prefix = process.env.ARTIUM_PARITY_PREFIX
if (out && prefix) {
  const environment = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.startsWith(prefix)).sort(([a], [b]) => a.localeCompare(b)))
  const files = {}
  for (const entry of readdirSync(process.cwd(), { recursive: true, withFileTypes: true }))
    if (entry.isFile() && entry.name.endsWith('.json')) {
      const path = join(entry.parentPath, entry.name)
      files[relative(process.cwd(), path)] = JSON.parse(readFileSync(path, 'utf8'))
    }
  appendFileSync(out, JSON.stringify({ environment, files: Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b))) }) + '\n')
}
