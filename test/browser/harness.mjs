import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { createServer } from 'node:net'
import { createInterface } from 'node:readline'
import { after, before } from 'node:test'
import { ensureClientInput } from '../fixtures/client-inputs.ts'
import { assertEgressIsolated } from '../fixtures/egress-isolation.ts'

export const clientBundle = () => ensureClientInput('bundle')

export function useAdminBrowser(name, fixture = '') {
  const environment = { ...process.env, ARTIUM_BROWSER_FIXTURE: fixture, CHROME_DEVTOOLS_AXI_SESSION: `artium-${name}-${process.pid}`, CHROME_DEVTOOLS_AXI_CHROME_ARGS: '--ignore-certificate-errors' }
  let server
  let base = ''
  const served = {}
  let debugPort

  const chrome = (args, input) => {
    const result = spawnSync('chrome-devtools-axi', args, { env: environment, input, encoding: 'utf8', timeout: 90_000 })
    assert.equal(result.error, undefined)
    assert.equal(result.status, 0, result.stdout + result.stderr)
    return result.stdout
  }

  const browser = script => chrome(['run'], `const base = ${JSON.stringify(base)};
    const check = (value, message) => { if (!value) throw new Error(message); };
    const wait = page.wait.bind(page);
    page.wait = async (...args) => {
      try { await wait(...args); }
      catch (error) {
        if (!error.message.includes('Execution context was destroyed')) throw error;
        await wait(...args);
      }
    };
    // A confirmed change reloads the page, so a check that runs during the reload loses its document. It is read again on the new one.
    const evaluate = page.eval.bind(page);
    page.eval = async (...args) => {
      for (let attempt = 0; ; attempt++) {
        try { return await evaluate(...args); }
        catch (error) {
          if (attempt === 20 || !error.message.includes('Execution context was destroyed')) throw error;
          await wait(100);
        }
      }
    };
    ${script}`)

  before(async () => {
    assertEgressIsolated()
    const reservation = createServer()
    reservation.listen(0, '127.0.0.1')
    await once(reservation, 'listening')
    environment.CHROME_DEVTOOLS_AXI_PORT = String(reservation.address().port)
    await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()))
    reservation.listen(0, '127.0.0.1')
    await once(reservation, 'listening')
    debugPort = reservation.address().port
    await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()))
    environment.CHROME_DEVTOOLS_AXI_CHROME_ARGS += ` --remote-debugging-port=${debugPort}`

    server = spawn(process.execPath, ['test/fake-service/browser-auth.mjs'], { stdio: ['ignore', 'pipe', 'inherit'], env: environment })
    const lines = createInterface({ input: server.stdout })
    try {
      const [line] = await once(lines, 'line', { signal: AbortSignal.timeout(15_000) })
      Object.assign(served, JSON.parse(line)); base = served.url
    } finally { lines.close() }
    browser(`
      await page.open(base + '/login');
      await page.fill('[name=username]', 'synthetic-user');
      await page.fill('[name=password]', 'CANARY-local-password');
      await page.click('button');
      await page.wait('[name=newPassword]');
      await page.fill('[name=newPassword]', 'CANARY-browser-password');
      await page.click('form[action="/password"] button');
      await page.wait('[name=username]');
      await page.fill('[name=username]', 'synthetic-user');
      await page.fill('[name=password]', 'CANARY-browser-password');
      await page.click('button');
      await page.wait('nav[aria-label=Administration] a[href="/admin"][aria-current=page]');
    `)
  })

  after(async () => {
    try {
      if (server && server.exitCode === null && server.signalCode === null) {
        const exited = once(server, 'exit')
        server.kill('SIGTERM')
        await exited
      }
    } finally { chrome(['stop']) }
  })

  const browserTarget = async path => {
    const response = await fetch(`http://127.0.0.1:${debugPort}/json/list`)
    const targets = await response.json()
    const target = targets.find(page => page.url === base + path)
    assert.ok(target, `Expected an open browser tab at ${path}`)
    return target.webSocketDebuggerUrl
  }

  const resize = (width, height) => chrome(['resize', String(width), String(height)])

  return { browser, browserTarget, resize, chrome, served, fixture: () => ({ base, ca: served.ca }) }
}
