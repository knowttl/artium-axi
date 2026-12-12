import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { buildSync } from 'esbuild'

let cachedBundlePath: string | undefined

function hashDir(hash: ReturnType<typeof createHash>, dir: string) {
  if (!existsSync(dir)) return
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (entry.name === 'node_modules' || entry.name === 'client') continue
    const file = join(dir, entry.name)
    if (entry.isDirectory()) hashDir(hash, file)
    else if (!entry.name.endsWith('.test.ts')) {
      hash.update(file).update('\0').update(readFileSync(file))
    }
  }
}

export function serverBundlePath(): string {
  if (cachedBundlePath && existsSync(cachedBundlePath)) return cachedBundlePath
  if (!existsSync('src/server/admin/client/hydrate.js')) {
    execFileSync(process.execPath, ['scripts/build-admin-client.mjs'], { stdio: 'inherit' })
  }
  const hash = createHash('sha256')
  hashDir(hash, 'src/server')
  hashDir(hash, 'src/shared')
  hashDir(hash, 'src/views')
  const key = hash.digest('hex').slice(0, 16)
  const root = join(tmpdir(), `artium-server-bundle-cache-${process.getuid?.() ?? 0}`)
  const target = join(root, key)
  const bundle = join(target, 'server.mjs')
  if (existsSync(bundle)) {
    cachedBundlePath = bundle
    return bundle
  }
  mkdirSync(root, { recursive: true })
  const staging = mkdtempSync(join(root, `.staging-${key}-`))
  try {
    symlinkSync(join(process.cwd(), 'node_modules'), join(staging, 'node_modules'), 'dir')
    if (existsSync(join(process.cwd(), 'src/server/store/migrations'))) {
      symlinkSync(join(process.cwd(), 'src/server/store/migrations'), join(staging, 'migrations'), 'dir')
    }
    symlinkSync(join(process.cwd(), 'src/server/admin/client'), join(staging, 'client'), 'dir')
    const stagedBundle = join(staging, 'server.mjs')
    buildSync({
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
        resolveDir: process.cwd(),
      },
      outfile: stagedBundle,
      bundle: true,
      platform: 'node',
      format: 'esm',
      banner: { js: 'import { createRequire as __createRequire } from "node:module"; const require = __createRequire(import.meta.url);' },
      external: ['argon2', 'better-sqlite3', 'ssh2'],
    })
    chmodSync(stagedBundle, 0o444)
    try {
      renameSync(staging, target)
    } catch {
      if (!existsSync(bundle)) throw new Error(`Failed to materialize ${bundle}`)
    }
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
  cachedBundlePath = bundle
  return bundle
}
