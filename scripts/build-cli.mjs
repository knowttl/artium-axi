import { build } from 'esbuild'
import { randomUUID } from 'node:crypto'
import { readFileSync, renameSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'

const output = process.argv[2] ?? 'dist/cli/artium-axi.mjs'
const outDir = dirname(output)
const sshLicense = readFileSync('tools/node_modules/@knowttl/ssh-axi/LICENSE', 'utf8')
const externalLazyChunks = {
  name: 'external-lazy-cli-chunks',
  setup(pluginBuild) {
    pluginBuild.onResolve({ filter: /^\.\/admin\/index\.js$/ }, () => ({ path: './admin.mjs', external: true }))
    pluginBuild.onResolve({ filter: /^\.\/account\.js$/ }, () => ({ path: './account.mjs', external: true }))
  },
}

const bundles = [
  {
    entry: 'src/cli/main.ts',
    dest: output,
    plugins: [externalLazyChunks],
    banner: `#!/usr/bin/env node\n/* Bundled @knowttl/ssh-axi argument parser\n${sshLicense}*/`,
  },
  {
    entry: 'src/cli/admin/index.ts',
    dest: join(outDir, 'admin.mjs'),
    plugins: [],
    banner: '',
  },
  {
    entry: 'src/cli/account.ts',
    dest: join(outDir, 'account.mjs'),
    plugins: [],
    banner: '',
  },
]

for (const item of bundles) {
  const temporary = join(outDir, `.artium-axi-${randomUUID()}.mjs`)
  try {
    await build({
      entryPoints: [item.entry],
      outfile: temporary,
      bundle: true,
      platform: 'node',
      format: 'esm',
      target: 'node24.11',
      loader: { '.md': 'text' },
      plugins: item.plugins,
      ...(item.banner ? { banner: { js: item.banner } } : {}),
    })
    renameSync(temporary, item.dest)
  } finally {
    rmSync(temporary, { force: true })
  }
}
