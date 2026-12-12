import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

declare module 'vitest' {
  export interface ProvidedContext {
    clientInputs: { bundle: string, tarball: string, commands: string }
  }
}

let cachedHash: string | undefined

function hashDir(hash: ReturnType<typeof createHash>, dir: string) {
  if (!existsSync(dir)) return
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const file = join(dir, entry.name)
    if (entry.isDirectory()) hashDir(hash, file)
    else if (!entry.name.endsWith('.test.ts')) {
      hash.update(file).update('\0').update(readFileSync(file))
    }
  }
}

function clientInputHash() {
  if (cachedHash) return cachedHash
  const hash = createHash('sha256')
  for (const file of ['package.json', 'scripts/build-cli.mjs', 'scripts/build-npm.mjs']) {
    if (existsSync(file)) hash.update(file).update('\0').update(readFileSync(file))
  }
  hashDir(hash, 'skill')
  hashDir(hash, 'src/cli')
  hashDir(hash, 'src/shared')
  hashDir(hash, 'tools/inventories')
  cachedHash = hash.digest('hex').slice(0, 16)
  return cachedHash
}

function cacheDir() {
  const dir = join(tmpdir(), `artium-client-inputs-cache-${process.getuid?.() ?? 0}`, clientInputHash())
  mkdirSync(dir, { recursive: true })
  return dir
}

export function clientInputPaths() {
  const dir = cacheDir()
  return {
    bundle: join(dir, 'artium-axi.mjs'),
    commands: join(dir, 'artium-axi-commands.mjs'),
    tarball: join(dir, 'artium-axi.tgz'),
  }
}

function buildOnce(target: string, produce: (stagingFile: string, stagingDir: string) => void) {
  if (existsSync(target)) return target
  const dir = cacheDir()
  const staging = mkdtempSync(join(dir, '.staging-'))
  try {
    const out = join(staging, 'artifact')
    produce(out, staging)
    chmodSync(out, 0o444)
    try {
      renameSync(out, target)
    } catch {
      if (!existsSync(target)) throw new Error(`Failed to materialize ${target}`)
    }
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
  return target
}

export function ensureClientInput(input: 'bundle' | 'commands' | 'tarball'): string {
  const paths = clientInputPaths()
  if (input === 'bundle') {
    return buildOnce(paths.bundle, out => {
      execFileSync(process.execPath, ['scripts/build-cli.mjs', out], { stdio: 'inherit' })
    })
  }
  if (input === 'commands') {
    return buildOnce(paths.commands, out => {
      execFileSync(process.execPath, ['scripts/build-cli.mjs', '--entry', 'src/cli/commands.ts', out], { stdio: 'inherit' })
    })
  }
  return buildOnce(paths.tarball, (out, staging) => {
    const npmDir = join(staging, 'npm')
    execFileSync(process.execPath, ['scripts/build-npm.mjs', npmDir], { stdio: 'inherit' })
    const [packed] = JSON.parse(execFileSync('npm', ['pack', npmDir, '--json', '--pack-destination', staging,
      '--offline', '--ignore-scripts', '--cache', join(staging, 'cache')], {
      encoding: 'utf8', env: { PATH: process.env.PATH, HOME: staging, NPM_CONFIG_UPDATE_NOTIFIER: 'false' },
    }))
    renameSync(join(staging, packed.filename), out)
  })
}

// Only private copies leave this boundary; installs and tests may mutate them.
export function copyClientInput(input: 'bundle' | 'tarball', destination: string) {
  const source = ensureClientInput(input)
  // Also materialize commands when bundle is requested so inject('clientInputs').commands is ready.
  if (input === 'bundle') ensureClientInput('commands')
  copyFileSync(source, destination)
  chmodSync(destination, 0o644)
  return destination
}
