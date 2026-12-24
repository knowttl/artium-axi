import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { createServer } from 'node:net'
import { createInterface } from 'node:readline'
import { after, before } from 'node:test'
import { browserEnvironment } from '../fixtures/browser-environment.ts'
import { ensureClientInput } from '../fixtures/client-inputs.ts'
import { assertEgressIsolated } from '../fixtures/egress-isolation.ts'

export const clientBundle = () => ensureClientInput('bundle')

export function useAdminBrowser(name, fixture = '') {
  const environment = { ...process.env, ...browserEnvironment(process.env), ARTIUM_BROWSER_FIXTURE: fixture, CHROME_DEVTOOLS_AXI_SESSION: `artium-${name}-${process.pid}`, CHROME_DEVTOOLS_AXI_CHROME_ARGS: '--ignore-certificate-errors' }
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
    const contextLost = error => String(error?.message ?? '').includes('Execution context was destroyed');
    const wait = page.wait.bind(page);
    page.wait = async (...args) => {
      try { await wait(...args); }
      catch (error) {
        if (!contextLost(error)) throw error;
        await wait(...args);
      }
    };
    // An access change enables its Confirm button once the preview has loaded, and a click before that does nothing.
    const click = page.click.bind(page);
    page.click = async (selector, ...rest) => {
      if (/^#confirmation .*\\[(?:value=confirmed|data-confirm-button)\\]$/.test(selector)) await wait(selector + ':enabled');
      return click(selector, ...rest);
    };
    // A confirmed change reloads the page, so a check sent during the reload can lose its document.
    // Each check marks sessionStorage when it starts and when it ends. After a lost document it is sent again only when the mark still shows the previous check ended,
    // which proves this one never started. A started, cleared, unreadable or missing mark fails closed, so a change is never made twice.
    {
      const evaluate = page.eval.bind(page), nl = String.fromCharCode(10);
      let evals = 0, previous = null;
      const mark = value => 'try { sessionStorage.setItem("artium-eval", ' + JSON.stringify(value) + '); } catch {}';
      const readMark = async () => {
        for (let attempt = 0; ; attempt++) {
          try { return await evaluate('() => { try { return sessionStorage.getItem("artium-eval"); } catch { return null; } }'); }
          catch (error) { if (attempt === 20 || !contextLost(error)) return null; await wait(100); }
        }
      };
      page.eval = async js => {
        if (previous === null) previous = await evaluate('() => { ' + mark('done:start') + ' return sessionStorage.getItem("artium-eval") === "done:start" ? "start" : null; }').catch(() => null);
        const id = String(++evals) + ':' + Math.random(), before = previous;
        const marked = 'async () => { ' + mark('started:' + id) + ' try { const value = (' + nl + String(js) + nl + '); return await (typeof value === "function" ? value() : value); } finally { ' + mark('done:' + id) + ' } }';
        for (let attempt = 0; ; attempt++) {
          try { const result = await evaluate(marked); previous = id; return result; }
          catch (error) {
            if (!contextLost(error)) { previous = id; throw error; }
            await wait(100);
            if (attempt === 20 || before === null || await readMark() !== 'done:' + before) { previous = null; throw new Error('The page navigated while a check ran, or it cannot be shown not to have started, so it is not sent again: ' + error.message); }
          }
        }
      };
    }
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
