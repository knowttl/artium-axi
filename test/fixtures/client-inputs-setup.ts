import { execFileSync } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { build } from 'esbuild'
import type { TestProject } from 'vitest/node'

export default async function setup(project: TestProject) {
  if (!project.isRootProject()) return
  const directory = mkdtempSync(join(tmpdir(), 'artium-client-inputs-'))
  const cleanup = () => rmSync(directory, { recursive: true, force: true })
  try {
    const staging = join(directory, 'npm')
    execFileSync(process.execPath, ['scripts/build-npm.mjs', staging], { stdio: 'inherit' })
    const [packed] = JSON.parse(execFileSync('npm', ['pack', staging, '--json', '--pack-destination', directory,
      '--offline', '--ignore-scripts', '--cache', join(directory, 'cache')], {
      encoding: 'utf8', env: { PATH: process.env.PATH, HOME: directory, NPM_CONFIG_UPDATE_NOTIFIER: 'false' },
    }))
    const bundle = join(staging, 'bin/artium-axi.mjs')
    const tarball = join(directory, packed.filename)
    const commands = join(directory, 'artium-axi-commands.mjs')
    await build({
      entryPoints: ['src/cli/commands.ts'],
      outfile: commands,
      bundle: true,
      platform: 'node',
      format: 'esm',
      target: 'node24.11',
      loader: { '.md': 'text' },
    })
    chmodSync(bundle, 0o444)
    chmodSync(tarball, 0o444)
    chmodSync(commands, 0o444)
    project.provide('clientInputs', { bundle, tarball, commands })
    return cleanup
  } catch (error) {
    cleanup()
    throw error
  }
}
