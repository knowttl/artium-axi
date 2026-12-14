import { execFile, execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { cliVersion } from '../src/shared/version.js'

const execute = promisify(execFile)
let directory: string

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-startup-'))
})

afterEach(() => {
  rmSync(directory, { recursive: true, force: true })
})

test('artium-axi --version never loads admin.mjs or account.mjs, while admin --help loads admin.mjs', async () => {
  const bundle = join(directory, 'artium-axi.mjs')
  execFileSync(process.execPath, [resolve('scripts/build-cli.mjs'), bundle], { stdio: 'inherit' })

  const hookFile = join(directory, 'record-hook.mjs')
  const logVersion = join(directory, 'loaded-version.txt')
  const logAdmin = join(directory, 'loaded-admin.txt')
  writeFileSync(hookFile, [
    "import { registerHooks } from 'node:module'",
    "import { appendFileSync } from 'node:fs'",
    'const logFile = process.env.ARTIUM_LOAD_LOG',
    'registerHooks({',
    '  load(url, context, nextLoad) {',
    '    if (logFile) appendFileSync(logFile, url + "\\n")',
    '    return nextLoad(url, context)',
    '  },',
    '})',
  ].join('\n'))

  const hookUrl = pathToFileURL(hookFile).href
  const baseEnv = { PATH: process.env.PATH, HOME: directory, XDG_CONFIG_HOME: directory, NODE_OPTIONS: `--import=${hookUrl}` }

  const versionRes = await execute(process.execPath, [bundle, '--version'], {
    cwd: directory,
    env: { ...baseEnv, ARTIUM_LOAD_LOG: logVersion },
    timeout: 10_000,
  })
  expect(versionRes.stdout).toBe(`${cliVersion}\n`)
  expect(versionRes.stderr).toBe('')
  const versionLoaded = readFileSync(logVersion, 'utf8').trim().split('\n')
  expect(versionLoaded.some(url => url.endsWith('/admin.mjs'))).toBe(false)
  expect(versionLoaded.some(url => url.endsWith('/account.mjs'))).toBe(false)

  const adminRes = await execute(process.execPath, [bundle, 'admin', '--help'], {
    cwd: directory,
    env: { ...baseEnv, ARTIUM_LOAD_LOG: logAdmin },
    timeout: 10_000,
  })
  expect(adminRes.stdout).toContain('artium-axi admin')
  expect(adminRes.stderr).toBe('')
  const adminLoaded = readFileSync(logAdmin, 'utf8').trim().split('\n')
  expect(adminLoaded.some(url => url.endsWith('/admin.mjs'))).toBe(true)
  expect(adminLoaded.some(url => url.endsWith('/account.mjs'))).toBe(false)
})
