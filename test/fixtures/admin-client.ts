import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { digestPaths, isTestSource, readEvidence, withFixtureLock, writeEvidence, type InputKey } from './fixture-cache.js'

type AdminClientEvidence = {
  inputs: InputKey
  output: string
}

const wrapperPath = fileURLToPath(import.meta.url)

const adminClientInputPaths = [
  'package.json',
  'pnpm-lock.yaml',
  'tsconfig.json',
  'scripts/build-admin-client.mjs',
  'src/client/',
  'src/views/',
  'src/shared/',
  'src/server/admin/design/',
  'node_modules/@astryxdesign/core/',
  'node_modules/@astryxdesign/theme-neutral/',
  'node_modules/@stylexjs/stylex/',
  'node_modules/@fontsource/figtree/',
  'node_modules/react/',
  'node_modules/react-dom/',
  'node_modules/esbuild/',
  wrapperPath,
]

let workerPrepared: { directory: string; rebuilt: boolean } | undefined

function computeAdminClientKey(root: string): InputKey {
  return {
    inputs: digestPaths(adminClientInputPaths, root, isTestSource),
    node: process.version,
  }
}

function isReusable(evidencePath: string, outputDirectory: string, root: string, key: InputKey): boolean {
  if (!existsSync(outputDirectory)) return false
  const previous = readEvidence<AdminClientEvidence>(evidencePath)
  if (!previous) return false
  if (JSON.stringify(previous.inputs) !== JSON.stringify(key)) return false
  try {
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
  const key = computeAdminClientKey(root)
  if (isReusable(evidencePath, outputDirectory, root, key)) {
    const result = { directory: outputDirectory, rebuilt: false }
    if (options === undefined) workerPrepared = result
    return result
  }
  const result = withFixtureLock(join(cacheDirectory, 'admin-client.lock'), () => {
    const lockedKey = computeAdminClientKey(root)
    if (isReusable(evidencePath, outputDirectory, root, lockedKey)) {
      return { directory: outputDirectory, rebuilt: false }
    }
    execFileSync(process.execPath, [resolve(root, 'scripts/build-admin-client.mjs')], { cwd: root, stdio: 'inherit' })
    const afterKey = computeAdminClientKey(root)
    if (JSON.stringify(afterKey) !== JSON.stringify(lockedKey)) {
      throw new Error('Admin client inputs changed during build')
    }
    const output = digestPaths([`${outputDirectory}/`], root)
    writeEvidence(evidencePath, { inputs: lockedKey, output } satisfies AdminClientEvidence)
    return { directory: outputDirectory, rebuilt: true }
  })
  if (options === undefined) workerPrepared = result
  return result
}
