import { execFileSync } from 'node:child_process'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { digestPaths, isTestSource, readEvidence, replaceDirectory, withFixtureLock, writeEvidence, type InputKey } from './fixture-cache.js'

type ClientInputsEvidence = {
  inputs: InputKey
  output: string
  bundle: string
  tarball: string
}

const wrapperPath = fileURLToPath(import.meta.url)

const clientInputsPaths = [
  'package.json',
  'pnpm-lock.yaml',
  'tools/pnpm-lock.yaml',
  'tsconfig.json',
  'README.md',
  'LICENSE',
  'scripts/build-npm.mjs',
  'scripts/build-cli.mjs',
  'src/cli/',
  'src/shared/',
  'src/server/config.ts',
  'src/server/runner/scan.ts',
  'skill/artium-axi/',
  'tools/inventories/',
  'tools/node_modules/@knowttl/ssh-axi/',
  'node_modules/zod/',
  'node_modules/@toon-format/toon/',
  'node_modules/esbuild/',
  wrapperPath,
]

let workerCache: { bundle: string; tarball: string } | undefined

function computeClientInputsKey(root: string): InputKey {
  return {
    inputs: digestPaths(clientInputsPaths, root, isTestSource),
    node: process.version,
  }
}

function readReusable(
  evidencePath: string,
  outputDirectory: string,
  root: string,
  key: InputKey,
): { bundle: string; tarball: string } | null {
  if (!existsSync(outputDirectory)) return null
  const previous = readEvidence<ClientInputsEvidence>(evidencePath)
  if (!previous) return null
  if (JSON.stringify(previous.inputs) !== JSON.stringify(key)) return null
  const bundle = join(outputDirectory, previous.bundle)
  const tarball = join(outputDirectory, previous.tarball)
  if (!existsSync(bundle) || !existsSync(tarball)) return null
  try {
    if (previous.output !== digestPaths([`${outputDirectory}/`], root)) return null
    return { bundle, tarball }
  } catch {
    return null
  }
}

export function ensureClientInputs(options?: {
  root?: string
  cacheDirectory?: string
}): { bundle: string; tarball: string; rebuilt: boolean } {
  const root = resolve(options?.root ?? process.cwd())
  const cacheDirectory = resolve(options?.cacheDirectory ?? join(root, '.tmp-fixture-cache'))
  const outputDirectory = join(cacheDirectory, 'client-inputs')
  const evidencePath = join(cacheDirectory, 'client-inputs.evidence.json')
  const key = computeClientInputsKey(root)
  const cached = readReusable(evidencePath, outputDirectory, root, key)
  if (cached) return { ...cached, rebuilt: false }
  return withFixtureLock(join(cacheDirectory, 'client-inputs.lock.sqlite'), () => {
    const lockedKey = computeClientInputsKey(root)
    const lockedCached = readReusable(evidencePath, outputDirectory, root, lockedKey)
    if (lockedCached) return { ...lockedCached, rebuilt: false }
    mkdirSync(cacheDirectory, { recursive: true })
    const staging = mkdtempSync(join(cacheDirectory, '.staging-client-inputs-'))
    try {
      const stagedNpm = join(staging, 'npm')
      execFileSync(process.execPath, [resolve(root, 'scripts/build-npm.mjs'), stagedNpm], { cwd: root, stdio: 'inherit' })
      const packCache = join(staging, 'cache')
      const [packed] = JSON.parse(execFileSync('npm', ['pack', stagedNpm, '--json', '--pack-destination', staging,
        '--offline', '--ignore-scripts', '--cache', packCache], {
        cwd: root,
        encoding: 'utf8',
        env: { PATH: process.env.PATH, HOME: staging, NPM_CONFIG_UPDATE_NOTIFIER: 'false' },
      })) as [{ filename: string }]
      rmSync(packCache, { recursive: true, force: true })
      const stagedBundle = join(stagedNpm, 'bin/artium-axi.mjs')
      const stagedTarball = join(staging, packed.filename)
      chmodSync(stagedBundle, 0o444)
      chmodSync(stagedTarball, 0o444)
      const afterKey = computeClientInputsKey(root)
      if (JSON.stringify(afterKey) !== JSON.stringify(lockedKey)) {
        throw new Error('Client fixture inputs changed during build')
      }
      replaceDirectory(staging, outputDirectory)
      const output = digestPaths([`${outputDirectory}/`], root)
      const bundleRelative = 'npm/bin/artium-axi.mjs'
      const tarballRelative = packed.filename
      writeEvidence(evidencePath, {
        inputs: lockedKey,
        output,
        bundle: bundleRelative,
        tarball: tarballRelative,
      } satisfies ClientInputsEvidence)
      return {
        bundle: join(outputDirectory, bundleRelative),
        tarball: join(outputDirectory, tarballRelative),
        rebuilt: true,
      }
    } catch (error) {
      rmSync(staging, { recursive: true, force: true })
      throw error
    }
  })
}

export function copyClientInput(input: 'bundle' | 'tarball', destination: string) {
  workerCache ??= ensureClientInputs()
  copyFileSync(workerCache[input], destination)
  chmodSync(destination, 0o644)
  return destination
}
