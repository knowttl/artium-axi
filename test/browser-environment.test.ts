import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { browserEnvironment } from './fixtures/browser-environment.js'

let directory: string
let absentChrome: string
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'browser-environment-'))
  absentChrome = join(directory, 'absent-chrome')
})
afterEach(() => rmSync(directory, { recursive: true, force: true }))

function install(name: string, mode = 0o755, script = '') {
  const file = join(directory, name)
  writeFileSync(file, `#!/bin/sh\n${script}\n`)
  chmodSync(file, mode)
  return file
}

test('the harness starts the pinned helper from this repository', () => {
  const root = resolve(import.meta.dirname, '..')
  const { devDependencies, dependencies } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  const helper = browserEnvironment({ PATH: '' }, install('chrome')).CHROME_DEVTOOLS_AXI_MCP_PATH!
  expect(helper.startsWith(join(root, 'node_modules'))).toBe(true)
  const version = spawnSync(process.execPath, [helper, '--version'], { encoding: 'utf8' })
  expect(version.stdout.trim()).toBe(devDependencies['chrome-devtools-mcp'])
  expect(dependencies).not.toHaveProperty('chrome-devtools-mcp')
})

test('Chrome at its default location needs no executable path', () => {
  install('chromium')
  expect(browserEnvironment({ PATH: directory }, install('chrome'))).not.toHaveProperty('CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH')
})

test.each(['chromium', 'chromium-browser'])('%s on PATH is used when Chrome is absent', name => {
  const browser = install(name)
  expect(browserEnvironment({ PATH: directory }, absentChrome).CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH).toBe(browser)
})

test('Chrome on PATH comes before Chromium', () => {
  install('chromium')
  const chrome = install('google-chrome')
  expect(browserEnvironment({ PATH: directory }, absentChrome).CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH).toBe(chrome)
})

test('values the caller set are left alone', () => {
  install('chromium')
  const browser = install('caller-browser')
  expect(browserEnvironment({ PATH: directory, CHROME_DEVTOOLS_AXI_MCP_PATH: '/caller/mcp.js', CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH: browser }, absentChrome)).toEqual({})
  expect(browserEnvironment({ PATH: directory, CHROME_DEVTOOLS_AXI_CHANNEL: 'beta' }, absentChrome)).not.toHaveProperty('CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH')
})

test('a missing browser is named at once', () => {
  install('chromium', 0o644)
  expect(() => browserEnvironment({ PATH: directory }, absentChrome)).toThrow(/No browser found.*Google Chrome.*chromium.*CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH/)
})

test('a browser that does not start is named at once with its error', () => {
  const failing = (name: string) => install(name, 0o755, 'echo "cannot open tools directory" >&2; exit 1')
  const chromium = failing('chromium')
  expect(() => browserEnvironment({ PATH: directory }, absentChrome)).toThrow(`${chromium} does not start for the browser tests: cannot open tools directory`)
  const chrome = failing('chrome')
  expect(() => browserEnvironment({ PATH: directory }, chrome)).toThrow(`${chrome} does not start`)
  const chosen = failing('caller-browser')
  expect(() => browserEnvironment({ PATH: directory, CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH: chosen }, absentChrome)).toThrow(`${chosen} does not start`)
  expect(() => browserEnvironment({ PATH: directory, CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH: absentChrome }, absentChrome)).toThrow(/absent-chrome does not start.*ENOENT/)
})
