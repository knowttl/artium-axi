import { build } from 'esbuild'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { transportCodes } from '../src/shared/transport-codes.ts'

export const adminClientDirectory = 'src/server/admin/client'

export async function buildAdminClient(directory = adminClientDirectory) {
  mkdirSync(directory, { recursive: true })
  const staging = mkdtempSync(join(dirname(directory), `.${basename(directory)}-build-`))
  try {
    await build({ entryPoints: ['src/client/hydrate.tsx'], outfile: join(staging, 'hydrate.js'), bundle: true, minify: true,
      platform: 'browser', format: 'iife', target: 'es2022', jsx: 'automatic', define: { 'process.env.NODE_ENV': '"production"' },
      plugins: [{ name: 'transport-codes', setup(builder) {
        builder.onLoad({ filter: /[/\\]transport-codes\.ts$/ }, () => ({ contents: `export const transportCodes = ${JSON.stringify(transportCodes)}` }))
      } }] })
    const designStylesheets = ['tokens', 'base', 'frame', 'forms', 'tables', 'cards', 'dialogs'].map(name => `src/server/admin/design/${name}.css`)
    const stylesheets = ['@astryxdesign/core/src/reset.css', '@astryxdesign/core/dist/astryx.css', '@astryxdesign/theme-neutral/dist/theme.css']
    const fonts = [400, 500, 600, 700].map(weight => ({ weight, name: `fonts/figtree-${weight}.woff2` }))
    const fontLicense = 'fonts/figtree-OFL.txt'
    const figtreeFaces = fonts.map(({ weight, name }) => `@font-face{font-family:Figtree;font-style:normal;font-weight:${weight};font-display:swap;src:url(${name}) format('woff2')}`)
    writeFileSync(join(staging, 'astryx.css'), [...designStylesheets.map(path => readFileSync(path, 'utf8')), ...stylesheets.map(path => readFileSync(join('node_modules', path), 'utf8')), ...figtreeFaces].join('\n'))
    mkdirSync(join(staging, 'fonts'))
    for (const { weight, name } of fonts) copyFileSync(`node_modules/@fontsource/figtree/files/figtree-latin-${weight}-normal.woff2`, join(staging, name))
    copyFileSync('node_modules/@fontsource/figtree/LICENSE', join(staging, fontLicense))
    mkdirSync(join(directory, 'fonts'), { recursive: true })
    for (const name of [...fonts.map(font => font.name), fontLicense, 'hydrate.js', 'astryx.css']) renameSync(join(staging, name), join(directory, name))
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await buildAdminClient()
