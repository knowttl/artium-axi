import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildSync } from 'esbuild'
import { digestPaths, packageManifestsFor, readEvidence, verifyBuildWithExactInputs, withFixtureLock, writeEvidence, type InputKey } from './fixture-cache.js'

type AdminClientEvidence = {
  root: string
  inputPaths: string[]
  inputs: InputKey
  output: string
}

const wrapperPath = fileURLToPath(import.meta.url)

const adminClientStaticInputs = [
  'package.json',
  'pnpm-lock.yaml',
  'tsconfig.json',
  'scripts/build-admin-client.mjs',
  'src/shared/transport-codes.ts',
  'src/server/admin/design/',
  'node_modules/@astryxdesign/core/src/reset.css',
  'node_modules/@astryxdesign/core/dist/astryx.css',
  'node_modules/@astryxdesign/theme-neutral/dist/theme.css',
  'node_modules/@fontsource/figtree/files/figtree-latin-400-normal.woff2',
  'node_modules/@fontsource/figtree/files/figtree-latin-500-normal.woff2',
  'node_modules/@fontsource/figtree/files/figtree-latin-600-normal.woff2',
  'node_modules/@fontsource/figtree/files/figtree-latin-700-normal.woff2',
  'node_modules/@fontsource/figtree/LICENSE',
  'node_modules/esbuild/package.json',
  wrapperPath,
]

let workerPrepared: { directory: string; rebuilt: boolean } | undefined

function discoverAdminClientInputs(root: string): string[] {
  const analysis = buildSync({
    entryPoints: ['src/client/hydrate.tsx'],
    absWorkingDir: root,
    bundle: true,
    write: false,
    metafile: true,
    platform: 'browser',
    format: 'iife',
    target: 'es2022',
    jsx: 'automatic',
    define: { 'process.env.NODE_ENV': '"production"' },
    external: ['node:os', 'node:util'],
  })
  const bundledInputs = Object.keys(analysis.metafile.inputs).filter(path => !path.startsWith('<'))
  const manifests = packageManifestsFor(bundledInputs, root)
  return [...new Set([...bundledInputs, ...manifests, ...adminClientStaticInputs])].sort()
}

function isReusable(evidencePath: string, outputDirectory: string, root: string): boolean {
  if (!existsSync(outputDirectory)) return false
  const previous = readEvidence<AdminClientEvidence>(evidencePath)
  if (!previous) return false
  if (previous.root !== root || previous.inputs.node !== process.version) return false
  try {
    if (digestPaths(previous.inputPaths, root) !== previous.inputs.inputs) return false
    return previous.output === digestPaths([`${outputDirectory}/`], root)
  } catch {
    return false
  }
}

export function ensureAdminClient(options?: {
  root?: string
  cacheDirectory?: string
  outputDirectory?: string
}): { directory: string; rebuilt: boolean } {
  if (options === undefined && workerPrepared !== undefined && existsSync(workerPrepared.directory)) {
    return { directory: workerPrepared.directory, rebuilt: false }
  }
  const root = resolve(options?.root ?? process.cwd())
  const cacheDirectory = resolve(options?.cacheDirectory ?? join(root, '.tmp-fixture-cache'))
  const outputDirectory = resolve(options?.outputDirectory ?? join(root, 'src/server/admin/client'))
  const evidencePath = join(cacheDirectory, 'admin-client.evidence.json')
  if (isReusable(evidencePath, outputDirectory, root)) {
    const result = { directory: outputDirectory, rebuilt: false }
    if (options === undefined) workerPrepared = result
    return result
  }
  const result = withFixtureLock(join(cacheDirectory, 'admin-client.lock.sqlite'), () => {
    if (isReusable(evidencePath, outputDirectory, root)) {
      return { directory: outputDirectory, rebuilt: false }
    }
    const previous = readEvidence<AdminClientEvidence>(evidencePath)
    const verified = verifyBuildWithExactInputs(root, previous?.inputPaths, () => {
      const inputPaths = discoverAdminClientInputs(root)
      execFileSync(process.execPath, [resolve(root, 'scripts/build-admin-client.mjs')], { cwd: root, stdio: 'inherit' })
      return { inputPaths, value: outputDirectory }
    })
    const output = digestPaths([`${outputDirectory}/`], root)
    writeEvidence(evidencePath, {
      root,
      inputPaths: verified.inputPaths,
      inputs: { inputs: verified.inputDigest, node: process.version },
      output,
    } satisfies AdminClientEvidence)
    return { directory: outputDirectory, rebuilt: true }
  })
  if (options === undefined) workerPrepared = result
  return result
}
