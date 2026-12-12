import { spawn } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { build } from 'esbuild'
import { buildAdminClient } from './build-admin-client.mjs'
import { buildInputs, digest } from './build-inputs.mjs'

function collectEntries(dir, predicate, out = []) {
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules') continue
    const file = join(dir, entry.name)
    if (entry.isDirectory()) collectEntries(file, predicate, out)
    else if (predicate(file)) out.push(file)
  }
  return out
}

function runNode(script) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script], { stdio: 'inherit' })
    child.on('error', reject)
    child.on('close', code => code === 0 ? resolve() : reject(new Error(`${script} failed with exit ${code}`)))
  })
}

const isRuntimeTs = file => /\.(?:ts|tsx)$/.test(file) && !/(?:\.test|\.type-test|\.d)\.(?:ts|tsx)$/.test(file)

const started = performance.now()
await buildAdminClient()
const inputs = buildInputs()
const stamp = 'dist/.build-evidence.json'
let reusable = false
try {
  const previous = JSON.parse(readFileSync(stamp, 'utf8'))
  reusable = JSON.stringify(previous.inputs) === JSON.stringify(inputs) && previous.output === digest(['dist/'])
} catch { /* A missing or damaged build must be rebuilt. */ }

if (reusable) {
  console.log(`build: reused ${inputs.head} inputs=${inputs.inputs} elapsedMs=${Math.round(performance.now() - started)}`)
} else {
  rmSync('dist', { recursive: true, force: true })
  const entryPoints = [
    ...collectEntries('src', isRuntimeTs),
    ...collectEntries('scripts', file => /-inventory\.ts$/.test(file)),
    ...collectEntries('test/fake-service', isRuntimeTs),
    ...collectEntries('test/fixtures', isRuntimeTs),
    ...collectEntries('test/fake-tool', isRuntimeTs),
  ]
  const jsonAssets = collectEntries('src', file => file.endsWith('.json'))
  await Promise.all([
    build({
      entryPoints,
      format: 'esm',
      platform: 'node',
      target: 'node24',
      jsx: 'automatic',
      bundle: false,
      outbase: '.',
      outdir: 'dist',
    }),
    runNode('scripts/build-cli.mjs'),
  ])
  for (const file of jsonAssets) {
    const target = join('dist', file)
    mkdirSync(dirname(target), { recursive: true })
    cpSync(file, target)
  }
  cpSync('package.json', 'dist/package.json')
  if (existsSync('tools/inventories')) cpSync('tools/inventories', 'dist/tools/inventories', { recursive: true })
  if (existsSync('src/server/store/migrations')) cpSync('src/server/store/migrations', 'dist/src/server/store/migrations', { recursive: true })
  if (existsSync('src/server/admin/client')) cpSync('src/server/admin/client', 'dist/src/server/admin/client', { recursive: true })
  if (existsSync('test/fake-service')) cpSync('test/fake-service', 'dist/test/fake-service', { recursive: true, filter: path => !path.endsWith('.ts') })
  if (JSON.stringify(buildInputs()) !== JSON.stringify(inputs)) throw new Error('Build inputs changed during compilation')
  writeFileSync(stamp, JSON.stringify({ inputs, output: digest(['dist/']) }))
  console.log(`build: ${inputs.head} inputs=${inputs.inputs} elapsedMs=${Math.round(performance.now() - started)}`)
}
