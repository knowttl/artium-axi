import { chmodSync, existsSync, mkdirSync, mkdtempSync, readlinkSync, rmSync, symlinkSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildSync } from 'esbuild'
import { ensureAdminClient } from './admin-client.js'
import { digestPaths, packageManifestsFor, readEvidence, replaceDirectory, verifyBuildWithExactInputs, withFixtureLock, writeEvidence, type InputKey } from './fixture-cache.js'

type ServerBundleEvidence = {
  root: string
  inputPaths: string[]
  inputs: InputKey
  output: string
}

const wrapperPath = fileURLToPath(import.meta.url)

const extraConfigInputs = ['tsconfig.json', 'package.json', 'pnpm-lock.yaml', 'tools/pnpm-lock.yaml', 'node_modules/esbuild/package.json']

let workerBundle: string | undefined

function symlinksMatch(directory: string, root: string): boolean {
  const expected: [string, string][] = [
    ['node_modules', join(root, 'node_modules')],
    ['migrations', join(root, 'src/server/store/migrations')],
    ['client', join(root, 'src/server/admin/client')],
  ]
  for (const [name, target] of expected) {
    try {
      if (readlinkSync(join(directory, name)) !== target) return false
    } catch {
      return false
    }
  }
  return true
}

function isReusable(evidencePath: string, outputDirectory: string, root: string): boolean {
  const bundle = join(outputDirectory, 'server.mjs')
  if (!existsSync(bundle) || !symlinksMatch(outputDirectory, root)) return false
  const previous = readEvidence<ServerBundleEvidence>(evidencePath)
  if (!previous) return false
  if (previous.root !== root || previous.inputs.node !== process.version) return false
  try {
    if (digestPaths(previous.inputPaths, root) !== previous.inputs.inputs) return false
    return digestPaths([bundle], root) === previous.output
  } catch {
    return false
  }
}

export function ensureServerBundle(options?: {
  root?: string
  cacheDirectory?: string
}): { bundle: string; rebuilt: boolean } {
  const root = resolve(options?.root ?? process.cwd())
  const cacheDirectory = resolve(options?.cacheDirectory ?? join(root, '.tmp-fixture-cache'))
  const outputDirectory = join(cacheDirectory, 'server-bundle')
  const evidencePath = join(cacheDirectory, 'server-bundle.evidence.json')
  ensureAdminClient({ root, cacheDirectory })
  if (isReusable(evidencePath, outputDirectory, root)) {
    return { bundle: join(outputDirectory, 'server.mjs'), rebuilt: false }
  }
  return withFixtureLock(join(cacheDirectory, 'server-bundle.lock.sqlite'), () => {
    if (isReusable(evidencePath, outputDirectory, root)) {
      return { bundle: join(outputDirectory, 'server.mjs'), rebuilt: false }
    }
    const previous = readEvidence<ServerBundleEvidence>(evidencePath)
    mkdirSync(cacheDirectory, { recursive: true })
    const buildOnce = () => {
      const staging = mkdtempSync(join(cacheDirectory, '.staging-server-bundle-'))
      try {
        symlinkSync(join(root, 'node_modules'), join(staging, 'node_modules'), 'dir')
        symlinkSync(join(root, 'src/server/store/migrations'), join(staging, 'migrations'), 'dir')
        symlinkSync(join(root, 'src/server/admin/client'), join(staging, 'client'), 'dir')
        const stagedBundle = join(staging, 'server.mjs')
        const result = buildSync({
          stdin: {
            contents: `
              import { Server } from 'node:net';
              import { serverDefaults } from './src/server/config.ts';
              if (process.env.ARTIUM_TEST_SERVER_EPHEMERAL === '1') {
                Object.assign(serverDefaults, {
                  host: '127.0.0.1',
                  port: 0,
                  ...(process.env.ARTIUM_TEST_SERVER_TEMP_DIR ? { temporaryDirectory: process.env.ARTIUM_TEST_SERVER_TEMP_DIR } : {}),
                });
                const listen = Server.prototype.listen;
                Server.prototype.listen = function (...args) {
                  this.once('listening', () => process.stdout.write(JSON.stringify(this.address()) + '\\n'));
                  return listen.apply(this, args);
                };
              }
              await import('./src/server/main.ts');
            `,
            resolveDir: root,
          },
          outfile: stagedBundle,
          absWorkingDir: root,
          bundle: true,
          metafile: true,
          platform: 'node',
          format: 'esm',
          banner: { js: 'import { createRequire as __createRequire } from "node:module"; const require = __createRequire(import.meta.url);' },
          external: ['argon2', 'better-sqlite3', 'ssh2'],
        })
        chmodSync(stagedBundle, 0o444)
        const extraInputs = extraConfigInputs.filter(path => existsSync(resolve(root, path)))
        const metafileInputs = Object.keys(result.metafile.inputs).filter(path => !path.startsWith('<'))
        const manifests = packageManifestsFor(metafileInputs, root)
        const inputPaths = [...new Set([...metafileInputs, ...manifests, ...extraInputs, wrapperPath])].sort()
        return { inputPaths, value: staging }
      } catch (error) {
        rmSync(staging, { recursive: true, force: true })
        throw error
      }
    }
    const verified = verifyBuildWithExactInputs(
      root,
      previous?.inputPaths,
      buildOnce,
      staging => rmSync(staging, { recursive: true, force: true }),
    )
    try {
      replaceDirectory(verified.value, outputDirectory)
    } catch (error) {
      rmSync(verified.value, { recursive: true, force: true })
      throw error
    }
    const bundle = join(outputDirectory, 'server.mjs')
    const outputDigest = digestPaths([bundle], root)
    writeEvidence(evidencePath, {
      root,
      inputPaths: verified.inputPaths,
      inputs: { inputs: verified.inputDigest, node: process.version },
      output: outputDigest,
    } satisfies ServerBundleEvidence)
    return { bundle, rebuilt: true }
  })
}

export function serverBundlePath() {
  workerBundle ??= ensureServerBundle().bundle
  return workerBundle
}
