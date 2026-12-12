import { build, transform } from 'esbuild'
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { transportCodes } from '../src/shared/transport-codes.ts'

export const adminClientDirectory = 'src/server/admin/client'

const fonts = [400, 500, 600, 700].map(weight => ({ weight, name: `fonts/figtree-${weight}.woff2` }))
const fontLicense = 'fonts/figtree-OFL.txt'
const outputs = [...fonts.map(font => font.name), fontLicense, 'hydrate.js', 'astryx.css']

function computeSourceHash() {
  const hash = createHash('sha256')
  const files = [
    'scripts/build-admin-client.mjs',
    'src/client/hydrate.tsx',
    'src/server/admin/design/admin.css',
    'src/shared/transport-codes.ts',
    'src/shared/diagnostic.ts',
    'src/shared/errors.ts',
    ...readdirSync('src/views').filter(f => f.endsWith('.ts')).sort().map(f => join('src/views', f)),
  ]
  for (const file of files) {
    if (existsSync(file)) hash.update(file).update('\0').update(readFileSync(file))
  }
  return hash.digest('hex')
}

export async function buildAdminClient(directory = adminClientDirectory) {
  mkdirSync(directory, { recursive: true })
  const hashFile = join(directory, '.build-hash')
  const currentHash = computeSourceHash()
  if (existsSync(hashFile) && readFileSync(hashFile, 'utf8').trim() === currentHash
    && outputs.every(name => existsSync(join(directory, name)))) {
    return
  }
  const staging = mkdtempSync(join(dirname(directory), `.${basename(directory)}-build-`))
  try {
    await build({
      entryPoints: ['src/client/hydrate.tsx'],
      outfile: join(staging, 'hydrate.js'),
      bundle: true,
      minify: true,
      treeShaking: true,
      platform: 'browser',
      format: 'iife',
      target: 'es2022',
      plugins: [{
        name: 'transport-codes',
        setup(builder) {
          builder.onLoad({ filter: /[/\\]transport-codes\.ts$/ }, () => ({ contents: `export const transportCodes = ${JSON.stringify(transportCodes)}` }))
        },
      }],
    })
    const figtreeFaces = fonts.map(({ weight, name }) => `@font-face{font-family:Figtree;font-style:normal;font-weight:${weight};font-display:swap;src:url(${name}) format('woff2')}`)
    const rawCss = [readFileSync('src/server/admin/design/admin.css', 'utf8'), ...figtreeFaces].join('\n')
    const { code: minifiedCss } = await transform(rawCss, { loader: 'css', minify: true })
    writeFileSync(join(staging, 'astryx.css'), minifiedCss)
    mkdirSync(join(staging, 'fonts'))
    for (const { weight, name } of fonts) copyFileSync(`node_modules/@fontsource/figtree/files/figtree-latin-${weight}-normal.woff2`, join(staging, name))
    copyFileSync('node_modules/@fontsource/figtree/LICENSE', join(staging, fontLicense))
    mkdirSync(join(directory, 'fonts'), { recursive: true })
    for (const name of outputs) renameSync(join(staging, name), join(directory, name))
    writeFileSync(hashFile, currentHash)
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await buildAdminClient()
