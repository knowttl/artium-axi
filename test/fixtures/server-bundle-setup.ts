import { chmodSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { build } from 'esbuild'
import type { TestProject } from 'vitest/node'

export default async function setup(project: TestProject) {
  if (!project.isRootProject()) return
  const directory = mkdtempSync(join(tmpdir(), 'artium-server-bundle-'))
  const cleanup = () => rmSync(directory, { recursive: true, force: true })
  try {
    symlinkSync(join(process.cwd(), 'node_modules'), join(directory, 'node_modules'), 'dir')
    symlinkSync(join(process.cwd(), 'src/server/store/migrations'), join(directory, 'migrations'), 'dir')
    symlinkSync(join(process.cwd(), 'src/server/admin/client'), join(directory, 'client'), 'dir')
    const bundle = join(directory, 'server.mjs')
    await build({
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
      outfile: bundle,
      bundle: true,
      platform: 'node',
      format: 'esm',
      banner: { js: 'import { createRequire as __createRequire } from "node:module"; const require = __createRequire(import.meta.url);' },
      external: ['argon2', 'better-sqlite3', 'ssh2'],
    })
    chmodSync(bundle, 0o444)
    project.provide('serverBundle', bundle)
    return cleanup
  } catch (error) {
    cleanup()
    throw error
  }
}
