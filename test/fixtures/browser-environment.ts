import { spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, readFileSync, statSync } from 'node:fs'
import { delimiter, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const defaultChrome = '/opt/google/chrome/chrome'
const browserNames = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']

function pinnedMcpPath() {
  const manifest = fileURLToPath(import.meta.resolve('chrome-devtools-mcp/package.json'))
  const { bin } = JSON.parse(readFileSync(manifest, 'utf8')) as { bin: Record<string, string> }
  return join(dirname(manifest), bin['chrome-devtools-mcp']!)
}

function findOnPath(name: string, path = '') {
  return path.split(delimiter).filter(Boolean).map(directory => join(directory, name)).find(file => {
    try {
      accessSync(file, constants.X_OK)
      return statSync(file).isFile()
    } catch { return false }
  })
}

// A browser can be installed and still refuse to start inside the network isolation, as a snap Chromium does.
function assertStarts(browser: string) {
  const { error, signal, status, stderr } = spawnSync(browser, ['--version'], { encoding: 'utf8', timeout: 10_000, killSignal: 'SIGKILL' })
  if (!error && status === 0) return
  const reason = error?.message ?? (stderr.trim() || (signal ? `killed by ${signal}` : `exit code ${status}`))
  throw new Error(`The browser ${browser} does not start for the browser tests: ${reason}. ` +
    'Install Google Chrome or a Chromium that is not a snap, or set CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH to a browser that starts.')
}

/** The variables chrome-devtools-axi needs to run the pinned helper and an installed browser. Values the caller set win. */
export function browserEnvironment(env: NodeJS.ProcessEnv, installedChrome = defaultChrome): Record<string, string> {
  const found: Record<string, string> = {}
  if (!env.CHROME_DEVTOOLS_AXI_MCP_PATH?.trim()) found.CHROME_DEVTOOLS_AXI_MCP_PATH = pinnedMcpPath()
  const chosen = env.CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH?.trim()
  // The helper finds Chrome at its default location, or the release channel the caller chose, without an executable path.
  if (!chosen && env.CHROME_DEVTOOLS_AXI_CHANNEL?.trim()) return found
  if (chosen || existsSync(installedChrome)) {
    assertStarts(chosen || installedChrome)
    return found
  }
  const browser = browserNames.map(name => findOnPath(name, env.PATH)).find(file => file !== undefined)
  if (!browser) {
    throw new Error(`No browser found for the browser tests: Google Chrome is not installed at ${installedChrome} and PATH has none of ${browserNames.join(', ')}. ` +
      'Install Google Chrome or Chromium, or set CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH to a browser executable.')
  }
  assertStarts(browser)
  return { ...found, CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH: browser }
}
