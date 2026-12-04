import assert from 'node:assert/strict'
import { X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { spawn, spawnSync, type ChildProcessByStdio } from 'node:child_process'
import { on, once } from 'node:events'
import { createInterface } from 'node:readline'
import { createServer, type AddressInfo } from 'node:net'
import type { Readable } from 'node:stream'
import { after, afterEach, before, beforeEach, test, type TestContext } from 'node:test'
import { tokenCreation, waitForReauthPills, waitForTime } from './harness.mjs'

type Fixture = {
  url: string
  clock: string
  certificatePem: string
  caFile: string
}

const environment: NodeJS.ProcessEnv = { ...process.env, CHROME_DEVTOOLS_AXI_SESSION: `artium-shell-${process.pid}`,
  LANG: 'en_US.UTF-8', LC_ALL: 'en_US.UTF-8', TZ: 'America/Phoenix',
  CHROME_DEVTOOLS_AXI_CHROME_ARGS: '--ignore-certificate-errors --lang=en-US' }
let server: ChildProcessByStdio<null, Readable, null>
let fixture: Fixture
const pickerWithLateHydration = 'operation picker is inert until late hydration and then follows edits'
const trackChangesWithLateHydration = 'role tool grants ignore a click made before late hydration'
const actionsWithLateHydration = 'admin forms are inert until delayed hydration and native confirmation works'
const filtersWithLateHydration = 'admin filters and provider chooser wait for hydration'
const instanceSheetWithLateHydration = 'Add instance accepts a credential draft after modal promotion'
const credentialEditorWithLateHydration = 'the credential editor applies selections after delayed hydration'
const connectionDraftWithLateHydration = 'the instance connection applies certificate edits after delayed hydration'
const editedOverrides = ' endpoint changes keep explicitly edited certificate overrides'
const resizeCadence = 'confirmation expiry survives resizing across the mobile breakpoint'
const graphCertificateRotation = 'certificate inspection pins and replaces the selected Graph endpoint'
let chromeDebugPort: number

before(async () => {
  // Session-name hashes can collide with other browser workers on this host.
  const reservation = createServer()
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  environment.CHROME_DEVTOOLS_AXI_PORT = String((reservation.address() as AddressInfo).port)
  await new Promise<void>((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()))
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  chromeDebugPort = (reservation.address() as AddressInfo).port
  await new Promise<void>((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()))
  environment.CHROME_DEVTOOLS_AXI_CHROME_ARGS += ' --remote-debugging-port=' + chromeDebugPort
})

function chrome(args: string[], input?: string) {
  const result = spawnSync('chrome-devtools-axi', args, { env: environment, input, encoding: 'utf8', timeout: 90_000 })
  assert.equal(result.error, undefined)
  assert.equal(result.status, 0, result.stdout + result.stderr)
  return result.stdout
}

function pemSelection(selector: string, content: string) {
  return JSON.stringify(`(() => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([${JSON.stringify(content)}], 'synthetic.pem'));
    const input = document.querySelector(${JSON.stringify(selector)});
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  })()`)
}

function browser(script: string) {
  return chrome(['run'], `const base = ${JSON.stringify(fixture.url)};
    const check = (value, message) => { if (!value) throw new Error(message); };
    const openAccountMenu = async () => {
      const layout = await page.eval(() => {
        if (document.querySelector('.frame-mobile-nav')) return matchMedia('(max-width: 767px)').matches ? 'mobile' : 'desktop';
        return document.querySelector('.menu-open')?.getClientRects().length ? 'legacy-mobile' : 'legacy';
      });
      if (layout === 'mobile') await page.click('[data-testid=mobile-nav-toggle]');
      if (layout === 'legacy-mobile') await page.click('.menu-open');
      const menu = layout === 'mobile' ? '.frame-mobile-nav .account-menu' : layout === 'desktop' ? '.frame-side .account-menu' : '.account-menu';
      await page.click(menu + ' summary');
      return menu;
    };
    const openInstance = (tool, name = 'default') => page.open(base + '/admin/tools/' + tool + '/instances/' + name);
    const addInstance = async (tool, name = 'default') => {
      await page.open(base + '/admin/tools/' + tool + '?sheet=add-instance');
      await page.fill('[name=name]', name);
    };
    const createInstance = async (tool, value, name = 'default') => {
      await page.open(base + '/admin/tools/' + tool);
      const status = await page.eval('async () => (' + (async (tool, value, name) => {
        const form = document.querySelector('form[action="/v1/admin/tools/' + tool + '/instances"]');
        const body = { name, description: '', value, expectedToolRevision: Number(form.elements.expectedToolRevision.value),
          _csrf: form.elements._csrf.value, _confirm: form.dataset.confirmToken };
        const response = await fetch(form.action, { method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) });
        return response.status;
      }).toString() + ')(...' + JSON.stringify([tool, value, name]) + ')');
      if (status !== 200) throw new Error('Could not create the ' + tool + ' instance: ' + status);
      await openInstance(tool, name);
    };
    const falconValue = { clientId: 'CANARY-falcon-client', clientSecret: 'CANARY-falcon-secret', region: 'us-1' };
    const wait = page.wait.bind(page);
    page.wait = async (...args) => {
      try { await wait(...args); }
      catch (error) {
        if (!error.message.includes('Execution context was destroyed')) throw error;
        // A form reload destroys the old document's observer. Re-query the new document.
        await wait(...args);
      }
    };
    const resumeHydration = () => page.eval(() => new Promise(resolve => {
      document.addEventListener('astryx-hydrated', () => resolve(true), { once: true });
      const script = document.createElement('script');
      script.src = '/admin/assets/hydrate.js?resume';
      document.head.append(script);
    }));
    const dismissSheet = async (sheet, opener, closeButton) => {
      await page.wait(sheet + ':modal');
      await page.eval('() => { document.sheetClosed = new Promise(resolve => document.querySelector(' + JSON.stringify(sheet) + ').addEventListener("close", () => resolve(true), { once: true })); }');
      if (closeButton) await page.click(sheet + ' ' + closeButton);
      else await page.press('Escape');
      await page.wait(sheet + ':not([open])');
      await page.eval(() => document.sheetClosed);
      check(await page.eval('() => document.activeElement === document.querySelector(' + JSON.stringify(opener) + ')'), 'Closing ' + sheet + ' did not return focus to ' + opener);
    };
    ${script}`)
}

beforeEach(async context => {
  server = spawn(process.execPath, ['test/fake-service/browser-auth.mjs'], {
    env: { ...process.env, ARTIUM_TEST_GRAPH_CERTIFICATES: context.name === graphCertificateRotation ? '1' : '0',
      ARTIUM_TEST_SKIP_HYDRATION: [pickerWithLateHydration, trackChangesWithLateHydration,
      actionsWithLateHydration, filtersWithLateHydration, instanceSheetWithLateHydration, credentialEditorWithLateHydration, connectionDraftWithLateHydration,
      resizeCadence].includes(context.name) || context.name.endsWith(editedOverrides) ? '1' : '0' },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const lines = createInterface({ input: server.stdout })
  try {
    const [line] = await once(lines, 'line', { signal: AbortSignal.timeout(15_000) })
    fixture = JSON.parse(line)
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
    await page.open(base + '/admin/users');
    await page.wait('form[action="/v1/admin/users"]');
  `)
})

afterEach(async () => {
  if (server.exitCode !== null || server.signalCode !== null) return
  const exited = once(server, 'exit')
  server.kill('SIGTERM')
  await exited
})

after(() => chrome(['stop']))

async function expireConfirmation() {
  const response = await fetch(fixture.clock, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ advanceMs: 900_000 }) })
  assert.equal(response.status, 200)
}

test('SSH password form saves and rotates write-only credentials through confirmation', () => {
  browser(`
    await page.open(base + '/admin/ssh/credentials');
    check(await page.eval(() => !!document.querySelector('[name=password][autocomplete=off]')), 'SSH password choice is missing');
    await page.click('details:has(#new-credential-password) > summary');
    await page.fill('form:has(#new-credential-password) [name=id]', 'synthetic-password');
    await page.fill('#new-credential-password', 'CANARY-ssh-browser-password');
    check(await page.eval(() => document.querySelector('#new-credential-password').type === 'password'
      && !document.querySelector('form:has(#new-credential-password) [name=privateKey], form:has(#new-credential-password) [name=passphrase]')
      && document.querySelector('form:has(#new-credential-password)').innerText.includes('longer password avoids unexpected refusals')), 'Password form contract is wrong');
    await page.click('form:has(#new-credential-password) button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => !document.querySelector('#confirmation').textContent.includes('CANARY-ssh-browser-password')), 'Confirmation exposed the password');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('#stored-credential-synthetic-password-password');
    check(await page.eval(() => [...document.querySelectorAll('input[type=password], textarea[name=privateKey]')].every(input => input.value === '')
      && !document.documentElement.outerHTML.includes('CANARY-ssh-browser-password')
      && !location.href.includes('CANARY')), 'Saved secret was redisplayed');
    await page.click('details:has(#stored-credential-synthetic-password-password) > summary');
    await page.fill('#stored-credential-synthetic-password-password', 'x');
    await page.click('form:has(#stored-credential-synthetic-password-password) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has(#stored-credential-synthetic-password-password) [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('#stored-credential-synthetic-password-password').value === ''), 'Short password rotation did not stay write-only');
    await page.fill('#stored-credential-synthetic-password-privateKey', 'CANARY-ssh-browser-key');
    await page.click('form:has(#stored-credential-synthetic-password-privateKey) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has(#stored-credential-synthetic-password-privateKey) [name=expectedRevision][value="3"]');
    check(await page.eval(() => document.querySelector('#stored-credential-synthetic-password-privateKey').value === ''), 'Key replacement did not stay write-only');
  `)
})

test('the overview hydrates under the admin content security policy and keeps its server-rendered styles', () => {
  browser(`
    await page.open(base + '/admin');
    await page.wait('html[data-astryx-theme]');
    check(await page.eval(() => document.querySelectorAll('[data-inline-style]').length === 0), 'Hoisted styles were not handed to the elements');
    check(await page.eval(() => getComputedStyle(document.querySelector('[data-astryx-root] ol li > div:last-child > div')).paddingInlineStart !== '0px'),
      'Hoisted styles did not apply');
    check(await page.eval(() => getComputedStyle(document.querySelector('.learn-panel h2')).marginBottom === '8px'), 'Hydration changed the shell styles');
    check(await page.eval(() => {
      const widths = [...document.querySelectorAll('section[aria-labelledby=overview-summary] > div > div')].map(card => Math.round(card.getBoundingClientRect().width));
      return widths.length === 4 && new Set(widths).size === 1 && widths[0] > 100;
    }), 'The summary cards are not equal width');
  `)
})

test('sign-in input borders meet 3:1 contrast in both themes', () => {
  browser(`
    await page.open(base + '/admin');
    const menu = await openAccountMenu();
    await page.click(menu + ' form[action="/logout"] button');
    await page.wait('form[action="/login"]');
  `)
  for (const theme of ['light', 'dark']) {
    browser(`
      await page.open(base + '/login');
      await page.click('form[action="/theme"] button[value="${theme}"]');
      await page.wait('form[action="/theme"] button[value="${theme}"][aria-pressed="true"]');
      const ratios = await page.eval(() => [...document.querySelectorAll('form[action="/login"] input:not([type=hidden])')].map(input => {
        const field = input.closest('.astryx-text-input');
        const style = getComputedStyle(field);
        let surface = field;
        while (surface && getComputedStyle(surface).backgroundColor === 'rgba(0, 0, 0, 0)') surface = surface.parentElement;
        const luminance = colour => {
          const channels = colour.match(/\\d+/g).slice(0, 3).map(value => Number(value) / 255)
            .map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
          return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
        };
        const values = [luminance(style.borderTopColor), luminance(getComputedStyle(surface).backgroundColor)].sort((a, b) => b - a);
        return style.borderTopWidth === '0px' ? 0 : (values[0] + 0.05) / (values[1] + 0.05);
      }));
      check(ratios.length === 2 && ratios.every(ratio => ratio >= 3), 'Input contrast below 3:1: ' + ratios);
    `)
  }
})

test('theme choices control visible colours across navigation', () => {
  for (const preference of ['light', 'dark']) {
    chrome(['emulate', '--color-scheme', preference])
    for (const choice of ['light', 'dark', 'system']) {
      const effective = choice === 'system' ? preference : choice
      browser(`
        await page.open(base + '/admin');
        await page.click('.frame-controls-header form[action="/theme"] button[value="${choice}"]');
        await page.wait('.frame-controls-header form[action="/theme"] button[value="${choice}"][aria-pressed="true"]');
        const colours = () => {
          const style = getComputedStyle(document.body);
          return [style.backgroundColor, style.color];
        };
        const expected = ${JSON.stringify(effective === 'dark' ? ['rgb(9, 9, 11)', 'rgb(250, 250, 250)'] : ['rgb(255, 255, 255)', 'rgb(9, 9, 11)'])};
        check(JSON.stringify(await page.eval(colours)) === JSON.stringify(expected), 'Wrong theme colours after selection');
        const astryxColour = () => getComputedStyle(document.querySelector('[data-astryx-root] h2:not(#overview-summary)')).color;
        const isDarkText = colour => colour.match(/\\d+/g).slice(0, 3).reduce((sum, value) => sum + Number(value), 0) < 384;
        check(isDarkText(await page.eval(astryxColour)) === ${effective === 'light'}, 'Wrong Astryx colour after selection');
        await page.open(base + '/account');
        check(JSON.stringify(await page.eval(colours)) === JSON.stringify(expected), 'Wrong theme colours after navigation');
        await page.open(base + '/admin');
        check(isDarkText(await page.eval(astryxColour)) === ${effective === 'light'}, 'Wrong Astryx colour after navigation');
      `)
    }
  }
  chrome(['emulate', '--color-scheme', 'auto'])
})

test('theme colours are correct before hydration on sign-in and overview', async () => {
  const reservation = createServer()
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  const port = String((reservation.address() as AddressInfo).port)
  await new Promise<void>((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()))
  const env = { ...environment, CHROME_DEVTOOLS_AXI_SESSION: `artium-theme-${process.pid}`, CHROME_DEVTOOLS_AXI_PORT: port,
    CHROME_DEVTOOLS_AXI_CHROME_ARGS: '--ignore-certificate-errors --blink-settings=scriptEnabled=false' }
  const run = (args: string[], input?: string) => {
    const result = spawnSync('chrome-devtools-axi', args, { env, input, encoding: 'utf8', timeout: 90_000 })
    assert.equal(result.error, undefined)
    assert.equal(result.status, 0, result.stdout + result.stderr)
  }
  try {
    run(['open', fixture.url + '/login'])
    for (const preference of ['light', 'dark']) {
      run(['emulate', '--color-scheme', preference])
      for (const choice of ['light', 'dark', 'system']) {
        const effective = choice === 'system' ? preference : choice
        const expected = effective === 'dark' ? ['rgb(9, 9, 11)', 'rgb(250, 250, 250)'] : ['rgb(255, 255, 255)', 'rgb(9, 9, 11)']
        run(['run'], `
          await page.click('form[action="/theme"] button[value="${choice}"]');
          await page.wait('form[action="/theme"] button[value="${choice}"][aria-pressed="true"]');
          const actual = await page.eval(() => [getComputedStyle(document.body).backgroundColor, getComputedStyle(document.body).color]);
          if (JSON.stringify(actual) !== JSON.stringify(${JSON.stringify(expected)})) throw new Error('Wrong first-paint colours: ' + actual);
        `)
      }
    }
    run(['run'], `
      await page.fill('[name=username]', 'synthetic-user');
      await page.fill('[name=password]', 'CANARY-browser-password');
      await page.click('form[action="/login"] button');
      await page.wait('[data-astryx-root]');
      const state = await page.eval(() => [document.documentElement.hasAttribute('data-astryx-theme'), getComputedStyle(document.body).backgroundColor]);
      if (state[0] || state[1] !== 'rgb(9, 9, 11)') throw new Error('Incorrect pre-hydration overview: ' + state);
    `)
    for (const preference of ['light', 'dark']) {
      run(['emulate', '--color-scheme', preference])
      for (const choice of ['light', 'dark', 'system']) {
        const effective = choice === 'system' ? preference : choice
        run(['run'], `
          await page.click('.frame-controls-header form[action="/theme"] button[value="${choice}"]');
          await page.wait('.frame-controls-header form[action="/theme"] button[value="${choice}"][aria-pressed="true"]');
          const state = await page.eval(() => [document.documentElement.hasAttribute('data-astryx-theme'),
            getComputedStyle(document.querySelector('[data-astryx-root] h2:not(#overview-summary)')).color]);
          const darkText = state[1].match(/\\d+/g).slice(0, 3).reduce((sum, value) => sum + Number(value), 0) < 384;
          if (state[0] || darkText !== ${effective === 'light'}) throw new Error('Incorrect pre-hydration Astryx colour: ' + state);
        `)
      }
    }
    run(['resize', '320', '900'])
    run(['run'], `
      const width = await page.eval(() => document.querySelector('[role=main]').getBoundingClientRect().width);
      if (width < 240) throw new Error('Overview is too narrow without JavaScript: ' + width);
      await page.click('[data-testid=mobile-nav-toggle]');
      await page.wait('.frame-mobile-nav details[open]');
      await page.click('.frame-mobile-nav a[href="/admin/users"]');
      if (await page.eval(() => location.pathname) !== '/admin/users') throw new Error('Navigation did not work without JavaScript');
    `)
  } finally { run(['stop']) }
})

test('POST errors do not offer a theme switch', () => {
  browser(`
    await page.open(base + '/reauth');
    await page.fill('[name=password]', 'CANARY-wrong-password');
    await page.click('form[action="/reauth"] button[type="submit"]');
    await page.wait('h1');
    check(await page.eval(() => document.querySelector('h1').textContent) === 'Request failed', 'Expected POST error');
    check(await page.eval(() => !document.querySelector('form[action="/theme"]')), 'POST error offered a theme switch');
    await page.open(base + '/admin/missing');
    check(await page.eval(() => Boolean(document.querySelector('form[action="/theme"]'))), 'GET error lacks a theme switch');
  `)
})

test('request-failed page request ID copies', () => {
  browser(`
    await page.open(base + '/admin/missing');
    await page.eval(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async text => { window.copied = text; } } }));
    await page.click('[aria-label="Copy request ID"]');
    check(await page.eval(() => window.copied !== '' && window.copied === document.querySelector('[data-copy-scope]').firstElementChild.textContent &&
      document.querySelector('[data-copy-status]').textContent === 'Copied.'), 'Request-failed page request ID copy failed');
  `)
})

test('request-failed page go back button appears with history and returns to the previous page', () => {
  browser(`
    await page.open(base + '/admin');
    await page.open(base + '/admin/missing');
    await page.wait('[data-history-back]:not([hidden])');
    await page.click('[data-history-back]');
    await page.wait('section[aria-labelledby=overview-summary]');
    check(await page.eval(() => location.pathname === '/admin'), 'Go back did not return to the previous page');
  `)
})

test('request-failed page keeps Go back hidden without history', async () => {
  const blankTabs = () => [...chrome(['pages']).matchAll(/^\s*(\d+),about:blank,(?:true|false)$/gm)].map(match => match[1])
  const existing = new Set(blankTabs())
  const created = await fetch(`http://127.0.0.1:${chromeDebugPort}/json/new?about:blank`, { method: 'PUT' })
  assert.equal(created.status, 200)
  const id = blankTabs().find(pageId => !existing.has(pageId))
  assert.ok(id)
  try {
    chrome(['selectpage', id])
    browser(`
      await page.eval('() => location.replace(' + JSON.stringify(base + '/admin/missing') + ')');
      await page.wait('html[data-astryx-theme]');
      await page.eval(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => {} } }));
      await page.click('[aria-label="Copy request ID"]');
      await page.wait('[data-copy-status]:not(:empty)');
      check(await page.eval(() => history.length === 1), 'The fresh tab had a previous history entry');
      check(await page.eval(() => document.querySelector('[data-history-back]').getClientRects().length === 0),
        'Go back was visible in a hydrated tab without history');
    `)
  } finally { chrome(['closepage', id]) }
})

test('account CLI command copies its text', () => {
  browser(`
    await page.open(base + '/account');
    await page.eval(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async text => { window.copied = text; } } }));
    await page.click('.copyblock [data-copy]');
    check(await page.eval(() => window.copied === document.querySelector('.copyblock pre').textContent && window.copied !== '' &&
      document.querySelector('.copyblock [data-copy-status]').textContent === 'Copied.'), 'Account CLI command copy failed');
  `)
})

async function verifyReauthCadence() {
  const response = await fetch(fixture.clock, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ advanceMs: 812_000 }) })
  assert.equal(response.status, 200)
  browser(`${waitForReauthPills}
    await page.open(base + '/admin');
    await page.eval(() => {
      document.addEventListener('astryx-hydrated', () => {
        document.documentElement.dataset.reauthTestHydrated = String(performance.now());
      }, { once: true });
      const script = document.createElement('script');
      script.src = '/admin/assets/hydrate.js?resume';
      document.head.append(script);
    });
    await page.wait('html[data-reauth-test-hydrated]');
    await waitForReauthPills('Changes unlocked · 2 min', 'on');`)
  const targets: { url: string, webSocketDebuggerUrl: string }[] = await (await fetch(`http://127.0.0.1:${chromeDebugPort}/json/list`)).json()
  const target = targets.find(page => page.url === fixture.url + '/admin')
  assert.ok(target)
  const socket = new WebSocket(target.webSocketDebuggerUrl)
  let nextId = 0
  type ClockMessage = { id?: number, method?: string, error?: { message: string }, result?: { result?: { value?: number } } }
  const waitForMessage = async (matches: (message: ClockMessage) => boolean) => {
    for await (const [event] of on(socket, 'message', { signal: AbortSignal.timeout(5000) })) {
      const message: ClockMessage = JSON.parse(event.data)
      if (matches(message)) return message
    }
    throw new Error('Browser clock connection closed')
  }
  const send = async (method: string, params: object) => {
    const id = ++nextId
    const reply = waitForMessage(message => message.id === id)
    socket.send(JSON.stringify({ id, method, params }))
    const response = await reply
    assert.equal(response.error, undefined)
    return response.result
  }
  const advance = async (budget: number) => {
    const expired = waitForMessage(message => message.method === 'Emulation.virtualTimeBudgetExpired')
    await Promise.all([send('Emulation.setVirtualTimePolicy', { policy: 'advance', budget }), expired])
  }
  try {
    await once(socket, 'open', { signal: AbortSignal.timeout(5000) })
    await send('Emulation.setVirtualTimePolicy', { policy: 'pause' })
    const clock = await send('Runtime.evaluate', {
      expression: 'performance.now() - Number(document.documentElement.dataset.reauthTestHydrated)', returnByValue: true,
    })
    const elapsed = clock?.result?.value
    assert.ok(elapsed !== undefined && elapsed >= 0 && elapsed < 29_750, `Unexpected time since hydration: ${elapsed}`)

    await advance(29_750 - elapsed)
    browser(`${waitForReauthPills} await waitForReauthPills('Changes unlocked · 2 min', 'on', 0);`)
    await advance(500)
    browser(`${waitForReauthPills}
      await waitForReauthPills('Changes unlocked · 1 min', 'on', 0);
      await page.eval(() => { const now = Date.now.bind(Date); Date.now = () => now() + 45_000; });`)
    await advance(29_500)
    browser(`${waitForReauthPills} await waitForReauthPills('Changes unlocked · 1 min', 'on', 0);`)
    await advance(500)
    browser(`${waitForReauthPills} await waitForReauthPills('Changes locked', 'off', 0);`)
    browser(`await page.eval(() => { const now = Date.now.bind(Date); Date.now = () => now() - 120_000; });`)
    await advance(30_000)
    browser(`${waitForReauthPills} await waitForReauthPills('Changes locked', 'off', 0);`)
  } finally { socket.close() }
}

test('the overview shows the local execution time after hydration', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/overview'), { method: 'POST' })).status, 200)
  browser(`
    ${waitForTime}
    await page.open(base + '/admin');
    const iso = '2026-01-01T00:00:00.000Z';
    await waitForTime('li time[datetime="' + iso + '"]', iso);
  `)
})

test('audit list and detail show the local date and time', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/audit'), { method: 'POST' })).status, 200)
  const targets: { url: string, webSocketDebuggerUrl: string }[] = await (await fetch(`http://127.0.0.1:${chromeDebugPort}/json/list`)).json()
  const target = targets.find(page => page.url === fixture.url + '/admin/users')
  assert.ok(target)
  const socket = new WebSocket(target.webSocketDebuggerUrl)
  try {
    await once(socket, 'open', { signal: AbortSignal.timeout(5000) })
    const overrides = [
      { method: 'Emulation.setLocaleOverride', params: { locale: 'de_DE' } },
      { method: 'Emulation.setTimezoneOverride', params: { timezoneId: 'America/Phoenix' } },
    ]
    for (const [id, override] of overrides.entries()) {
      const reply = once(socket, 'message', { signal: AbortSignal.timeout(5000) })
      socket.send(JSON.stringify({ id, ...override }))
      const [message] = await reply
      assert.deepEqual(JSON.parse(message.data), { id, result: {} })
    }
    browser(`
      ${waitForTime}
      const iso = '2026-01-01T00:00:00.000Z';
      const expected = '31.12.2025, 17:00';
      await page.open(base + '/admin/audit?event=run-start&limit=1');
      await waitForTime('tbody th a time', iso, expected);
      await page.click('tbody th a');
      await waitForTime('#record .sheet-head time', iso, expected);
    `)
  } finally { socket.close() }
})

test('the overview keeps landmarks and reachable controls across the drawer breakpoint', () => {
  try {
    for (const [width, choice] of [[1280, 'dark'], [768, 'light'], [767, 'dark'], [390, 'light'], [320, 'dark']] as const) {
      const region = width < 768 ? '.frame-controls-drawer' : '.frame-controls-header'
      chrome(['resize', String(width), '900'])
      browser(`
        await page.open(base + '/admin');
        await page.wait('html[data-astryx-theme]');
        check(await page.eval(() => document.querySelector('[data-testid=mobile-nav-toggle]')?.checkVisibility() === ${width < 768}), 'Unexpected mobile navigation toggle visibility at ${width}px');
        const landmarks = () => {
          const visible = element => element.getClientRects().length > 0 && getComputedStyle(element).visibility !== 'hidden';
          const banners = [...document.querySelectorAll('[role=banner], body > header')].filter(visible);
          const mains = [...document.querySelectorAll('main, [role=main]')].filter(visible);
          const navs = [...document.querySelectorAll('nav, [role=navigation]')].filter(visible);
          return banners.length === 1 && mains.length === 1 && navs.length === 1 && navs[0].getAttribute('aria-label') === 'Administration';
        };
        check(await page.eval(landmarks), 'Overview landmarks changed with navigation closed');
        ${width < 768 ? "await page.click('[data-testid=mobile-nav-toggle]'); await page.wait('.frame-mobile-nav details[open]');" : ''}
        check(await page.eval(landmarks), 'Overview landmarks changed with navigation open');
        check(await page.eval(() => [...document.querySelectorAll('nav[aria-label=Administration] a[href="/admin/users"]')].some(link => link.getClientRects().length > 0)), 'Administration links are not reachable');
        ${width < 768 ? "await page.click('[data-testid=mobile-nav-toggle]'); await page.wait('.frame-mobile-nav details:not([open])');" : ''}
        check(await page.eval(() => {
          const header = document.querySelector('.frame-topbar').getBoundingClientRect();
          const main = document.querySelector('[role=main]').getBoundingClientRect();
          const controls = [...document.querySelectorAll('.frame-topbar .unlock, .frame-topbar .learn > summary, .frame-topbar form[action="/theme"], .frame-topbar [data-testid=mobile-nav-toggle]')]
            .filter(control => control.checkVisibility());
          return header.bottom <= main.top && controls.every(control => {
            const bounds = control.getBoundingClientRect();
            return bounds.top >= header.top && bounds.bottom <= header.bottom && bounds.left >= header.left && bounds.right <= header.right;
          });
        }), 'Header controls overflow the frame or overlap the content');
        ${width < 768 ? `check(await page.eval(() => {
          const toggle = document.querySelector('[data-testid=mobile-nav-toggle]').getBoundingClientRect();
          const centre = element => { const bounds = element.getBoundingClientRect(); return (bounds.top + bounds.bottom) / 2; };
          const row = [...document.querySelectorAll('.frame-topbar .crumbs, .frame-topbar .learn > summary')].map(centre);
          const hidden = [...document.querySelectorAll('.frame-topbar .unlock, .frame-topbar form[action="/theme"]')].filter(control => control.checkVisibility());
          return row.length === 2 && row.every(value => Math.abs(value - (toggle.top + toggle.bottom) / 2) < 4) && hidden.length === 0;
        }), 'The narrow header is not one row without the pill and theme switch');
        await page.click('[data-testid=mobile-nav-toggle]'); await page.wait('.frame-mobile-nav details[open]');` : ''}
        const placement = await page.eval(() => {
          const visible = selector => [...document.querySelectorAll(selector)].filter(element => element.checkVisibility());
          return [visible('form[action="/theme"]').map(form => [Boolean(form.closest('${region}')), form.elements.next.value]), visible('.unlock').map(pill => Boolean(pill.closest('${region}')))];
        });
        check(placement[0].length === 1 && placement[0][0][0] && placement[0][0][1] === '/admin' && placement[1].length === 1 && placement[1][0], 'Theme switch and confirmation pill are not in ${region}: ' + JSON.stringify(placement));
        check(await page.eval(() => { const button = document.querySelector('${region} form[action="/theme"] button[value=${choice}]'); button.focus(); return document.activeElement === button && button.getAttribute('aria-pressed') === 'false'; }), 'Theme choice must be keyboard focusable and change');
        await page.click('${region} form[action="/theme"] button[value=${choice}]');
        await page.wait('${region} form[action="/theme"] button[value=${choice}][aria-pressed=true]');
        await page.open(base + '/admin');
        check(await page.eval(() => document.documentElement.dataset.theme === '${choice}' && document.querySelector('${region} form[action="/theme"] button[value=${choice}]').getAttribute('aria-pressed') === 'true'), 'Theme choice did not survive navigation');
      `)
    }
  } finally { chrome(['resize', '1280', '900']) }
})

test('mobile navigation keeps account controls reachable on short screens', () => {
  try {
    for (const [width, height] of [[320, 400], [390, 400], [320, 600]]) {
      chrome(['resize', String(width), String(height)])
      browser(`
        await page.open(base + '/admin');
        await page.click('[data-testid=mobile-nav-toggle]');
        await page.eval(() => { const menu = document.querySelector('.frame-mobile-menu'); menu.scrollTop = menu.scrollHeight; });
        check(await page.eval(() => {
          const menu = document.querySelector('.frame-mobile-menu').getBoundingClientRect();
          const account = document.querySelector('.frame-mobile-nav .account-menu summary').getBoundingClientRect();
          return menu.bottom <= innerHeight && account.top >= menu.top && account.bottom <= menu.bottom;
        }), 'Navigation or account control extends below the viewport');
        await page.click('.frame-mobile-nav .account-menu summary');
        await page.click('.frame-mobile-nav .account-menu a[href="/account"]');
        check(await page.eval(() => location.pathname === '/account'), 'Account link is unreachable');
      `)
    }
  } finally { chrome(['resize', '1280', '900']) }
})

test(resizeCadence, async () => {
  try {
    chrome(['resize', '1280', '900'])
    await verifyReauthCadence()
    chrome(['resize', '390', '900'])
    browser(`
      ${waitForReauthPills}
      await page.wait('[data-testid=mobile-nav-toggle]');
      await waitForReauthPills('Changes locked', 'off');
    `)
    chrome(['resize', '1280', '900'])
    browser(`
      ${waitForReauthPills}
      await page.wait('.astryx-app-shell-sidenav');
      await waitForReauthPills('Changes locked', 'off');
    `)
  } finally { chrome(['stop']) }
})

test('Figtree loads from the same origin under the admin content security policy', () => {
  browser(`
    check(await page.eval(async () => {
      const link = document.createElement('link');
      link.rel = 'stylesheet';
      link.href = '/admin/assets/astryx.css';
      await new Promise((resolve, reject) => { link.onload = resolve; link.onerror = reject; document.head.append(link); });
      const faces = await Promise.all([400, 500, 600, 700].map(weight => document.fonts.load(weight + ' 16px Figtree')));
      return faces.every(face => face.length >= 1 && face.every(item => item.status === 'loaded'));
    }), 'Figtree did not load under the content security policy');
  `)
})

const createdTokenDialog = `
    ${tokenCreation}
    const closeCreatedToken = async (action = 'Done') => {
      if (action === 'Escape') await page.press('Escape');
      else {
        const done = [...(await page.snapshot()).matchAll(/uid=(\\S+) button "([^"]+)"/g)].find(([, , name]) => name === 'Done')?.[1];
        check(done, 'The token dialog did not show Done');
        await page.click('@' + done);
      }
      await page.wait('tr[data-token]');
    };
`

test('administrators can disable and re-enable token creation', () => {
  browser(`
    await page.open(base + '/admin/tokens');
    check(await page.eval(() => document.querySelector('[name=mintingEnabled]').checked), 'Minting is not enabled by default');
    await page.click('[name=mintingEnabled]');
    await page.fill('[name=maxLifetimeHours]', '2');
    await page.fill('[name=ssoWindowDays]', '3.5');
    await page.click('form[action="/v1/admin/token-settings"] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=maxLifetimeHours][value="2"]');
    await page.open(base + '/account');
    check(await page.eval(() => !document.querySelector('form[action="/v1/account/tokens"]')), 'Minting remained available');
    await page.open(base + '/admin/tokens');
    check(await page.eval(() => !document.querySelector('[name=mintingEnabled]').checked), 'Disabled setting was not saved');
    check(await page.eval(() => document.querySelector('[name=ssoWindowDays]').value === '3.5'), 'SSO sign-in window was not saved in days');
    await page.click('[name=mintingEnabled]');
    await page.click('form[action="/v1/admin/token-settings"] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=mintingEnabled][checked]');
    await page.open(base + '/account');
    check(await page.eval(() => !!document.querySelector('form[action="/v1/account/tokens"]')), 'Minting did not become available');
  `)
})

test('ordinary users can create temporary tokens after recent authentication expires', async () => {
  browser(`
    await page.open(base + '/admin/tools/falcon-axi');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    await page.open(base + '/admin');
    const menu = await openAccountMenu();
    await page.click(menu + ' form[action="/logout"] button');
    await page.wait('[name=username]');
    await page.fill('[name=username]', 'synthetic-ordinary');
    await page.fill('[name=password]', 'CANARY-local-password');
    await page.click('button');
    await page.wait('form[action="/v1/account/tokens"]');
  `)
  await expireConfirmation()
  browser(`
    ${waitForReauthPills}
    ${createdTokenDialog}
    await page.open(base + '/account');
    await page.wait('html[data-astryx-theme]');
    await waitForReauthPills('Changes locked', 'off');
    await page.eval(() => { window.sameDocument = true; });
    await page.fill('form[action="/v1/account/tokens"] [name=label]', 'Synthetic token');
    await page.fill('[name=duration]', '2.5');
    await openFalconScope();
    await page.click('details[open] [name="command:falcon-axi"][value="detection list"]');
    const submittedAt = await page.eval(() => {
      const now = Date.now();
      Date.now = () => now;
      return now;
    });
    await submitToken();
    await page.wait('#reauth-dialog[open]');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-local-password');
    await page.click('#reauth-dialog button:not([type=button])');
    await expectCreatedToken();
    await waitForReauthPills('Changes unlocked · 15 min', 'on');
    check(await page.eval(() => window.sameDocument === true), 'Confirmation reloaded the page instead of refreshing the pill');
    await closeCreatedToken();
    const saved = await page.eval(() => {
      const row = document.querySelector('tr[data-token]');
      return { text: row.innerText, scope: [...row.querySelectorAll('.token-scope li')].map(item => item.innerText), expiresAt: row.querySelector('time').dateTime };
    });
    check(saved.text.includes('Synthetic token'), 'Token was not listed');
    check(saved.text.includes('Read-only · Single use'), 'Default token access and reuse were not saved');
    check(saved.scope.length === 1 && saved.scope[0] === 'falcon-axi: detection list', 'The saved token did not grant only the selected command');
    check(Date.parse(saved.expiresAt) === submittedAt + 9_000_000, 'The saved token did not expire two and a half hours after submission');
  `)
})

test('token creation applies tool instances to all selections', () => {
  browser(`
    ${createdTokenDialog}
    await page.open(base + '/admin/tools/falcon-axi');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    await page.open(base + '/account');
    await page.fill('form[action="/v1/account/tokens"] [name=label]', 'Split token');
    await page.click('[name=readOnly]');
    await page.click('[name=reusable]');
    await openFalconScope();
    await page.click('details[open] [name="tool:falcon-axi"]');
    await page.click('details[open] [name="instance:falcon-axi"][value="lab"]');
    await page.click('details[open] [name="command:falcon-axi"][value="detection list"]');
    await page.click('details[open] [name="command:falcon-axi"][value="detection show"]');
    await submitToken();
    await expectCreatedToken();
    await closeCreatedToken();
    check(await page.eval(() => document.querySelector('tr[data-token] .token-access').innerText.includes('Writes allowed · Reusable')), 'Selected token access and reuse were not saved');
    const scope = await page.eval(() => {
      const row = [...document.querySelectorAll('tr[data-token]')].find(item => item.innerText.includes('Split token'));
      return [...row.querySelectorAll('.token-scope li')].map(item => item.innerText).sort();
    });
    check(JSON.stringify(scope) === JSON.stringify([
      'falcon-axi (instances: lab): Tool-wide',
      'falcon-axi (instances: lab): detection list, detection show',
    ]), 'The saved grants did not match the selected instance and commands');
  `)
})

test('token creation by date and time expires the token at that moment', () => {
  browser(`
    ${createdTokenDialog}
    await page.open(base + '/admin/tools/falcon-axi');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    await page.open(base + '/account');
    const expiry = await page.eval(() => {
      const date = new Date();
      date.setDate(date.getDate() + 2);
      date.setHours(12, 0, 0, 0);
      const pad = value => String(value).padStart(2, '0');
      return { field: date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate()) + 'T12:00', iso: date.toISOString() };
    });
    await page.fill('form[action="/v1/account/tokens"] [name=label]', 'Dated token');
    await page.fill('form[action="/v1/account/tokens"] [name=expiryType]', 'date');
    await page.fill('form[action="/v1/account/tokens"] [name=expiryDate]', expiry.field);
    await openFalconScope();
    await page.click('details[open] [name="tool:falcon-axi"]');
    await submitToken();
    await expectCreatedToken();
    await closeCreatedToken();
    check(await page.eval('() => (' + (iso => [...document.querySelectorAll('tr')].find(row => row.innerText.includes('Dated token'))?.querySelector('time')?.dateTime === iso).toString() + ')(' + JSON.stringify(expiry.iso) + ')'), 'The token did not expire at the chosen date and time');
  `)
})

for (const action of ['Done', 'Escape']) {
  test(`the one-time token clears on ${action} before the account reloads`, async context => {
    await observeHydration(context, '/account')
    browser(`
      ${createdTokenDialog}
      await page.open(base + '/admin/tools/falcon-axi');
      await page.click('form:has([name=enabled]) button');
      await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
      await page.wait('[name=enabled][value=false]');
      await page.open(base + '/account');
      await page.fill('form[action="/v1/account/tokens"] [name=label]', 'Dismissed token');
      await openFalconScope();
      await page.click('details[open] [name="tool:falcon-axi"]');
      await submitToken();
      await expectCreatedToken();
      await page.eval(() => {
        const field = document.querySelector('#created-token input');
        window.addEventListener('beforeunload', () => {
          sessionStorage.setItem('test-token-cleared-before-unload', String(field.value === ''));
        }, { once: true });
      });
      await closeCreatedToken(${JSON.stringify(action)});
      await page.wait('html[data-test-hydrated]');
      check(await page.eval(() => performance.getEntriesByType('navigation')[0].type === 'reload'), 'Dismissal did not reload the account');
      check(await page.eval(() => sessionStorage.getItem('test-token-cleared-before-unload') === 'true'), 'Dismissal did not clear the token before pagehide');
      check(await page.eval(() => !document.querySelector('#created-token').open && document.querySelector('#created-token input').value === ''), 'The token dialog was open or populated after reload');
    `)
  })
}

for (const persisted of [true, false]) {
  test(`the one-time token field clears on pagehide (persisted: ${persisted})`, () => {
    browser(`
      ${createdTokenDialog}
      await page.open(base + '/admin/tools/falcon-axi');
      await page.click('form:has([name=enabled]) button');
      await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
      await page.wait('[name=enabled][value=false]');
      await page.open(base + '/account');
      check(await page.eval(() => document.querySelector('#created-token input').value === ''), 'The token field was not empty on load');
      await page.fill('form[action="/v1/account/tokens"] [name=label]', 'Pagehide token');
      await openFalconScope();
      await page.click('details[open] [name="tool:falcon-axi"]');
      await submitToken();
      await expectCreatedToken();
      check(await page.eval(() => !document.documentElement.outerHTML.includes(document.querySelector('#created-token input').value)), 'The token is in the page markup');
      check(await page.eval(() => !JSON.stringify([...Object.entries(sessionStorage), ...Object.entries(localStorage)]).includes('artd_') && !location.href.includes('artd_')), 'The token reached browser storage or the URL');
      await page.eval(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: ${persisted} })));
      check(await page.eval(() => document.querySelector('#created-token input').value === ''), 'The token stayed in the field when the page was hidden');
    `)
  })
}

test('People role links and stretched person and tool rows keep independent pointer targets', () => {
  browser(`
    check(await page.eval(() => {
      const role = document.querySelector('tbody a.row-chip');
      role.focus();
      const style = getComputedStyle(role);
      return style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
    }), 'Focused role link has no visible outline');
    check(await page.eval(() => {
      const person = document.querySelector('tbody a.row-link');
      person.focus();
      const style = getComputedStyle(person, '::after');
      return style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
    }), 'Focused person row has no visible outline');
    check(await page.eval(() => {
      const chip = document.querySelector('tbody tr:first-child a.row-chip');
      const box = chip.getBoundingClientRect();
      return document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2).closest('a') === chip;
    }), 'Person overlay covers role link');
    await page.click('tbody tr:first-child a.row-chip[href="/admin/roles/synthetic-role"]');
    await page.wait('form[action="/v1/admin/roles/synthetic-role"]');
    await page.open(base + '/admin/users');
    check(await page.eval(() => {
      const row = document.querySelector('tbody tr');
      const box = row.querySelector('td.num').getBoundingClientRect();
      return document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2).closest('a') === row.querySelector('.row-link');
    }), 'Person row is not linked');
    await page.click('tbody tr:first-child .row-link');
    await page.wait('form[action^="/v1/admin/users/"]');
    check(await page.eval(() => location.pathname.startsWith('/admin/users/')), 'Row did not open person');
    await page.open(base + '/admin/tools/falcon-axi');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    await page.open(base + '/admin');
    check(await page.eval(() => {
      const tool = document.querySelector('[role=main] tbody a[href="/admin/tools/falcon-axi"]');
      tool.focus();
      const style = getComputedStyle(tool, '::after');
      return style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
    }), 'Focused tool row has no visible outline');
    check(await page.eval(() => {
      const link = document.querySelector('[role=main] tbody a[href="/admin/tools/falcon-axi"]');
      const cells = [...link.closest('tr').cells];
      return cells.every(cell => {
        const box = cell.getBoundingClientRect();
        return document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2)?.closest('a') === link;
      });
    }), 'Tool row is not linked across its cells');
    await page.eval(() => {
      const cell = document.querySelector('[role=main] tbody a[href="/admin/tools/falcon-axi"]').closest('tr').lastElementChild;
      const box = cell.getBoundingClientRect();
      document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2).click();
    });
    await page.wait('form[data-save-tool]');
    check(await page.eval(() => location.pathname) === '/admin/tools/falcon-axi', 'Row did not open Falcon');
  `)
})

test('disabled People rows preserve person and role pointer targets', () => {
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=true]');
  `)
  for (const theme of ['light', 'dark']) {
    chrome(['resize', '1280', '900'])
    browser(`
      await page.open(base + '/admin/users');
      await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
      await page.wait('.frame-controls-header form[action="/theme"] button[value="${theme}"][aria-pressed="true"]');
    `)
    for (const width of [1280, 420]) {
      chrome(['resize', String(width), '900'])
      browser(`
      await page.open(base + '/admin/users');
      check(await page.eval(() => {
        const disabled = document.querySelector('a[href="/admin/users/synthetic-ordinary"]').closest('tr');
        const enabled = [...document.querySelectorAll('tbody tr')].find(row => row !== disabled);
        return Number(getComputedStyle(disabled).opacity) < 1 && Number(getComputedStyle(enabled).opacity) === 1;
      }), 'Disabled person is not visibly dimmer than an enabled person');
      check(await page.eval(() => {
        const row = document.querySelector('tr.dim');
        const link = row.querySelector('.row-link');
        return [...row.cells].every(cell => {
          const box = cell.getBoundingClientRect();
          return document.elementFromPoint(box.right - 2, box.y + box.height / 2)?.closest('a') === link;
        });
      }), 'Disabled person cells cover the person link');
      check(await page.eval(() => {
        const chip = document.querySelector('tr.dim a.row-chip');
        const box = chip.getBoundingClientRect();
        return document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2)?.closest('a') === chip;
      }), 'Disabled person overlay covers the role link');
      await page.click('tr.dim a.row-chip');
      await page.wait('form[action="/v1/admin/roles/synthetic-role"]');
      `)
    }
  }
})

test('GitHub device connection creates an instance, cancels an attempt and saves a reconnect', () => {
  browser(`
    await page.open(base + '/admin/tools/gh-axi');
    await page.eval(async () => { await fetch('/test/trust-ca', { method: 'POST' }); });
    await page.fill('[data-connect-github] [name=instance]', 'default');
    await page.fill('[data-connect-github] [name=origin]', base);
    await page.click('[data-connect-github] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-github-authorization]:not([hidden])');
    check(await page.eval(() => document.querySelector('[data-github-code]').textContent === 'ABCD-EFGH'), 'Device code missing');
    check(await page.eval(() => document.querySelector('[data-github-link]').href === location.origin + '/login/device'), 'Wrong verification URL');
    check(await page.eval(() => {
      const data = document.querySelector('[data-astryx-props]').textContent;
      const html = document.documentElement.outerHTML;
      return html.split('ABCD-EFGH').length === 2 && !data.includes('ABCD-EFGH') && !data.includes('/login/device') && !html.includes('CANARY-browser-device')
        && !location.href.includes('ABCD-EFGH') && !location.href.includes('CANARY-browser-device');
    }), 'The device code or link left its elements, or the private device code reached the page');
    await page.wait('tbody a[href="/admin/tools/gh-axi/instances/default"]');
    check(await page.eval(() => !document.documentElement.outerHTML.includes('gho_CANARY-browser-device') && !document.documentElement.outerHTML.includes('ABCD-EFGH')),
      'The Instances tab exposed the token or the device code');
    await openInstance('gh-axi');
    await page.wait('[data-connect-github] [name=expectedRevision][value="1"]');
    check(await page.eval(() => document.body.innerText.includes('Connected account: synthetic-machine')), 'Connected identity missing');
    check(await page.eval(() => !document.documentElement.outerHTML.includes('gho_CANARY-browser-device') && !document.documentElement.outerHTML.includes('ABCD-EFGH')), 'Token was exposed');
    const instanceId = await page.eval(() => document.querySelector('[data-connect-github] [name=expectedId]').value);
    await page.eval(async () => {
      const originalFetch = window.fetch.bind(window);
      const credential = await (await originalFetch('/v1/admin/tools/gh-axi/instances/default', { headers: { Accept: 'application/json' } })).json();
      let releasePoll;
      let pollOptions;
      window.fetch = async (url, options) => {
        if (url === '/v1/admin/tools/gh-axi/device/poll') {
          pollOptions = options;
          document.body.dataset.githubPoll = 'waiting';
          return new Promise(resolve => { releasePoll = resolve; });
        }
        const response = await originalFetch(url, options);
        if (url === '/v1/admin/tools/gh-axi/device/cancel') {
          const poll = await originalFetch('/v1/admin/tools/gh-axi/device/poll', pollOptions);
          const outcome = await poll.json();
          document.body.dataset.cancelledPoll = poll.status + ':' + outcome.error?.code;
          releasePoll(Response.json({ status: 'connected', credential: { ...credential, revision: credential.revision + 1 } }));
        }
        return response;
      };
    });
    await page.click('[data-connect-github] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-github-authorization]:not([hidden])');
    await page.wait('body[data-github-poll="waiting"]');
    await page.click('form:has([name=enabled]) button');
    check(await page.eval(() => !document.querySelector('#confirmation[open]')), 'An Enabled submit interrupted the pending connection');
    await page.click('[data-cancel-github]');
    await page.wait('[data-cancel-github][aria-disabled=true]');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent.includes('Connection cancelled.')), 'Cancellation not confirmed');
    check(await page.eval(() => document.body.dataset.cancelledPoll === '404:NOT_FOUND'), 'The API accepted a poll for the cancelled attempt');
    await page.wait('[data-connect-github] button[type=submit]:not(:disabled)');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=cancel]');
    await openInstance('gh-axi');
    await page.wait('[data-connect-github] [name=expectedRevision][value="1"]');
    check(await page.eval(() => document.body.innerText.includes('Connected account: synthetic-machine')), 'Cancellation changed the saved account');
    await page.eval(() => {
      const send = window.fetch.bind(window);
      window.fetch = async (url, options) => {
        const response = await send(url, options);
        if (url === '/v1/admin/tools/gh-axi/device' && response.ok) {
          const connection = await response.clone().json();
          document.body.dataset.githubExpiresAt = String(connection.expiresAt);
        }
        if (url === '/v1/admin/tools/gh-axi/device/poll' && response.ok && (await response.clone().json()).status === 'connected') {
          document.body.dataset.githubPoll = 'saved';
          return new Promise(resolve => { window.finishGithubPoll = () => resolve(response); });
        }
        return response;
      };
    });
    await page.click('[data-connect-github] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('body[data-github-poll="saved"]');
    const statusAtDeadline = await page.eval(() => new Promise(resolve => {
      const status = document.querySelector('[data-github-status]');
      const now = Date.now;
      const observer = new MutationObserver(() => {
        Date.now = now;
        observer.disconnect();
        resolve(status.textContent);
      });
      observer.observe(status, { characterData: true, childList: true, subtree: true });
      Date.now = () => Number(document.body.dataset.githubExpiresAt);
    }));
    check(statusAtDeadline === 'Checking the result from GitHub.', 'The card reported expiry before the poll settled');
    check(await page.eval(() => document.querySelector('[data-connect-github] button[type=submit]').disabled), 'Connect unlocked before the poll settled');
    await page.eval(() => window.finishGithubPoll());
    await page.wait('[data-connect-github] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[data-connect-github] [name=expectedId]').value) === instanceId, 'Reconnect changed the instance identity');
    check(await page.eval(() => document.body.innerText.includes('Connected account: synthetic-replacement.')), 'Reconnect did not save the replacement account');
  `)
})

const stubGithubDevice = (expiresInMs: number, poll: string) => `
    await page.open(base + '/admin/tools/gh-axi');
    await page.eval(() => {
      const send = window.fetch.bind(window);
      let polls = 0;
      window.fetch = async (url, options) => {
        if (url === '/v1/admin/tools/gh-axi/device') {
          const expiresAt = Date.now() + ${expiresInMs};
          document.body.dataset.githubExpiresAt = String(expiresAt);
          return Response.json({ connectionId: '123e4567-e89b-42d3-a456-426614174000', userCode: 'WXYZ-2345', verificationUri: 'https://github.example/login/device',
            expiresAt, interval: 1 });
        }
        if (url === '/v1/admin/tools/gh-axi/device/poll') {
          polls++;
          document.body.dataset.githubPolls = String(polls);
          ${poll}
        }
        return send(url, options);
      };
    });
    await page.fill('[data-connect-github] [name=instance]', 'stub');
    await page.fill('[data-connect-github] [name=origin]', 'https://github.example');
    await page.click('[data-connect-github] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-github-authorization]:not([hidden])');
  `

test('GitHub device connection retries a poll after reauthentication and stops with the server error', () => {
  browser(stubGithubDevice(900_000, `
          if (polls === 1) return Response.json({ error: { code: 'REAUTH_REQUIRED', source: 'artium-axi', requestId: 'req-1',
            message: 'Recent identity confirmation is required.', next: 'In the browser, confirm at /reauth using Microsoft for SSO or your local password. Local CLI users confirm their password through /v1/auth/reauth.' } }, { status: 401 });
          return Response.json({ error: { code: 'UPSTREAM_AUTH_FAILED', source: 'artium-axi', requestId: 'req-2',
            message: 'GitHub authorization was denied or device flow is unavailable.', next: 'Start a new connection, or use a personal access token or GitHub App.' } }, { status: 503 });`) + `
    check(await page.eval(() => document.querySelector('[data-github-code]').textContent === 'WXYZ-2345'
      && document.querySelector('[data-github-link]').href === 'https://github.example/login/device'), 'The code or link was not shown');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent.startsWith('Waiting for GitHub approval. Code expires in ')), 'The countdown was not shown');
    await page.wait('#reauth-dialog[open]');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
    await page.click('#reauth-dialog button:not([type=button])');
    await page.wait('body[data-github-polls="2"]');
    await page.wait('.astryx-toast[data-type=error]');
    check(await page.eval(() => document.querySelector('.astryx-toast').textContent.includes('GitHub authorization was denied or device flow is unavailable. Start a new connection, or use a personal access token or GitHub App. (UPSTREAM_AUTH_FAILED)')), 'The server error was not reported');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent.startsWith('Connection stopped.')), 'The connection did not stop');
    await page.wait('[data-cancel-github][aria-disabled=true]');
    await page.wait('[data-connect-github] button[type=submit]:not(:disabled)');
  `)
})

test('GitHub device connection reports an expired code and stops polling', () => {
  browser(stubGithubDevice(5000, `
          document.body.dataset.githubPolledAt = String(Date.now());
          const submit = document.querySelector('[data-connect-github] button[type=submit]');
          const observer = new MutationObserver(() => {
            if (submit.disabled) return;
            document.body.dataset.githubUnlockedAt = String(Date.now());
            observer.disconnect();
          });
          observer.observe(submit, { attributeFilter: ['disabled'] });
          return Response.json({ status: 'pending', interval: 30 });`) + `
    await page.wait('body[data-github-unlocked-at]');
    await page.wait('[data-cancel-github][aria-disabled=true]');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent === 'Code expired. Start a new connection.'), 'Expiry was not reported');
    const { githubPolls, githubPolledAt, githubExpiresAt, githubUnlockedAt } = await page.eval(() => ({ ...document.body.dataset }));
    check(githubPolls === '1' && Number(githubPolledAt) < Number(githubExpiresAt), 'Expected exactly one poll before expiry');
    const unlockDelay = Number(githubUnlockedAt) - Number(githubExpiresAt);
    check(unlockDelay >= 0 && unlockDelay < 2000, 'The page did not unlock at expiry');
    await page.wait('[data-connect-github] button[type=submit]:not(:disabled)');
  `)
})

test('GitHub device connection does not confirm cancellation after session expiry', async () => {
  browser(stubGithubDevice(900_000, `return Response.json({ status: 'pending', interval: 30 });`))
  const response = await fetch(fixture.clock, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ advanceMs: 24 * 60 * 60 * 1000 }) })
  assert.equal(response.status, 200)
  browser(`
    await page.click('[data-cancel-github]');
    await page.wait('[data-cancel-github][aria-disabled=true]');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent === 'Cancellation could not be confirmed. Reload to check the credential.'), 'Cancellation was reported as confirmed after session expiry');
    await page.wait('[data-connect-github] button[type=submit]:not(:disabled)');
  `)
})

test('user detail designates a break-glass administrator and removing it signs them out', () => {
  browser(`await page.open(base + '/admin/users/synthetic-development-user');
    await page.wait('form[action="/v1/admin/users/synthetic-development-user"] [name=breakGlass]');
    await page.click('.more-menu summary');
    await page.click('form:has([name=breakGlass]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has([name=breakGlass][value=false])');
    check(await page.eval(() => document.querySelector('.frame-side .account-menu summary').innerText.includes('Break-glass')), 'Designation was not shown');
    await page.click('.more-menu summary');
    await page.click('form:has([name=breakGlass]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action="/login"]');
    await page.open(base + '/admin');
    await page.wait('form[action="/login"]');`)
})

async function observeHydration(context: TestContext, path: string) {
  const targets: { url: string, webSocketDebuggerUrl: string }[] = await (await fetch('http://127.0.0.1:' + chromeDebugPort + '/json/list')).json()
  const target = targets.find(page => page.url === fixture.url + '/admin/users')
  assert.ok(target, 'The browser fixture did not open the users page')
  const socket = new WebSocket(target.webSocketDebuggerUrl)
  context.after(() => socket.close())
  await once(socket, 'open', { signal: AbortSignal.timeout(5000) })
  let nextId = 0
  const send = async (method: string, params: object = {}) => {
    const id = ++nextId
    const messages = on(socket, 'message', { signal: AbortSignal.timeout(5000) })
    socket.send(JSON.stringify({ id, method, params }))
    for await (const [message] of messages) {
      const reply = JSON.parse(message.data)
      if (reply.id !== id) continue
      assert.equal(reply.error, undefined, JSON.stringify(reply.error))
      return reply.result
    }
  }
  await send('Page.enable')
  const result = await send('Page.addScriptToEvaluateOnNewDocument', { source: `
    document.addEventListener('astryx-hydrated', () => {
      if (location.origin === ${JSON.stringify(fixture.url)} && location.pathname === ${JSON.stringify(path)}) {
        document.documentElement.dataset.testHydrated = '';
      }
    }, { once: true });` })
  assert.ok(result?.identifier, 'Chrome did not register the hydration observer')
}

const invitationResult = `
    const watchInvitationResponse = () => page.eval(() => {
      const original = window.fetch.bind(window);
      window.fetch = async (input, options) => {
        const response = await original(input, options);
        const path = new URL(response.url).pathname;
        const endpoint = '/v1/admin/sso/invitations';
        if (options?.method === 'POST' && response.ok &&
            (path === endpoint || (path.startsWith(endpoint + '/') && path.endsWith('/resend')))) {
          document.invitationResult = await response.clone().json();
        }
        return response;
      };
    });
    const readClaimLink = async () => {
      await page.wait('#invitation-link:modal input[aria-label="Invitation link"]:focus');
      const { claimPath, expiresAt, value } = await page.eval(() => ({
        claimPath: document.invitationResult?.claimPath,
        expiresAt: document.invitationResult?.invitation.expiresAt,
        value: document.querySelector('#invitation-link input[aria-label="Invitation link"]').value,
      }));
      check(claimPath?.startsWith('/auth/sso/') && value === base + claimPath, 'The dialog did not show the claim link returned by the submission');
      return { value, expiresAt };
    };
    const clickClaimAction = async label => {
      const button = [...(await page.snapshot()).matchAll(/uid=(\\S+) button "([^"]+)"/g)]
        .find(([, , name]) => name === label)?.[1];
      check(button, 'The claim link dialog did not show ' + label);
      await page.click('@' + button);
    };
    const createInvitationConfirmation = ['Create invitation', 'Create link',
      'Create a one-time invitation link? It is shown once; copy it before closing the result and send it securely yourself.'];
    const checkInvitationConfirmation = async (title, action, consequence) => {
      await page.wait('#confirmation:modal');
      const shown = await page.eval(() => {
        const dialog = document.querySelector('#confirmation');
        return {
          title: dialog.querySelector('h2')?.innerText,
          action: dialog.querySelector('button[value=confirmed]')?.innerText,
          text: dialog.innerText,
        };
      });
      check(shown.title === title && shown.action === action && shown.text.includes(consequence),
        'Incorrect confirmation copy for ' + title);
    };
    const closeClaimLink = async (close, url, expiresAt) => {
      await page.eval(() => { document.documentElement.dataset.beforeInvitationReload = ''; });
      await close();
      await page.wait('html[data-test-hydrated]:not([data-before-invitation-reload]) #invitation-link');
      const { href, type } = await page.eval(() => ({ href: location.href, type: performance.getEntriesByType('navigation')[0].type }));
      check(href === url && type === 'reload', 'Closing the claim link did not reload the same URL');
      check(await page.eval(() => {
        const dialog = document.querySelector('#invitation-link');
        return !dialog.open && dialog.querySelector('input[aria-label="Invitation link"]').value === '';
      }), 'The claim link dialog was open or retained the link after hydration');
      await page.wait('tr[data-invitation] time');
      const expiry = await page.eval(() => document.querySelector('tr[data-invitation] time').dateTime);
      check(Date.parse(expiry) === expiresAt, 'The reloaded row did not show the saved invitation expiry');
      return expiry;
    };
`

test('invitations show each new link once and allow resend and revoke through the real forms', async context => {
  await observeHydration(context, '/admin/invitations')
  browser(`
    await page.open(base + '/admin/settings/sign-in?add=entra');
    await page.fill('[name=name]', 'Synthetic provider');
    await page.fill('[name=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.click('form[action="/v1/admin/sso/providers"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('a[href^="/admin/settings/sign-in/"]');
    await page.open(base + '/admin');
    await page.click('a[href="/admin/invitations"]');
    await page.wait('form[action="/v1/admin/sso/invitations"]');
    ${invitationResult}
    await watchInvitationResponse();
    check(await page.eval(() => document.querySelector('[role=main] .astryx-banner-frame').innerText.includes('can’t be claimed yet')), 'Missing disabled-provider banner');
    const newInvitation = 'a[data-sheet="sheet-new-invitation"]';
    await page.click(newInvitation);
    await dismissSheet('#sheet-new-invitation', newInvitation);
    await page.press('Enter');
    await page.wait('#sheet-new-invitation:modal');
    await page.fill('[name=displayName]', 'Synthetic invited user');
    await page.fill('[name=expectedUsername]', 'synthetic@identity.example');
    await page.click('[name=roleIds][type=checkbox]');
    for (const value of ['0', '31', '1.5']) {
      await page.fill('#sheet-new-invitation [name=expiresInDays]', value);
      await page.click('#sheet-new-invitation form button[type=submit]');
      check(await page.eval(() => !document.querySelector('#confirmation').open), 'Invalid creation lifetime opened confirmation');
    }
    await page.fill('#sheet-new-invitation [name=expiresInDays]', '1');
    const createUrl = await page.eval(() => location.href);
    await page.click('form[action="/v1/admin/sso/invitations"] button');
    await checkInvitationConfirmation(...createInvitationConfirmation);
    await page.click('#confirmation button[value=confirmed]');
    const first = await readClaimLink();
    check(await page.eval(() => !document.querySelector('#sheet-new-invitation').open), 'The creation sheet stayed open under the claim link');
    check(await page.eval(() => {
      const link = document.querySelector('#invitation-link input[aria-label="Invitation link"]');
      return link.selectionStart === 0 && link.selectionEnd === link.value.length;
    }), 'Invitation link was not selected for copying');
    await page.eval(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async text => { window.copied = text; } } }));
    await clickClaimAction('Copy');
    await page.wait('#invitation-link p[role=status]:not(:empty)');
    check(await page.eval(() => window.copied === document.querySelector('#invitation-link input[aria-label="Invitation link"]').value &&
      document.querySelector('#invitation-link p[role=status]').textContent === 'Copied.'), 'Invitation link copy failed');
    await closeClaimLink(() => clickClaimAction('Done'), createUrl, first.expiresAt);
    await watchInvitationResponse();
    check(await page.eval(() => document.querySelector('tr[data-invitation]').innerText.includes('Synthetic Role')), 'Direct role was not retained');
    const resend = 'tr[data-invitation] a[data-sheet^="sheet-resend-"]';
    const resendSheet = 'dialog[id^="sheet-resend-"]';
    await page.click(resend);
    await dismissSheet(resendSheet, resend, '.sheet-foot [data-sheet-close]');
    await page.press('Enter');
    await page.wait(resendSheet + ':modal');
    for (const value of ['0', '31', '1.5']) {
      await page.fill('form[action$="/resend"] [name=expiresInDays]', value);
      await page.click('form[action$="/resend"] button');
      check(await page.eval(() => !document.querySelector('#confirmation').open), 'Invalid resend lifetime opened confirmation');
    }
    await page.fill('form[action$="/resend"] [name=expiresInDays]', '30');
    const resendUrl = await page.eval(() => location.href);
    await page.click('form[action$="/resend"] button');
    await checkInvitationConfirmation('Resend invitation', 'Resend',
      'Replace this invitation link? The old link immediately stops working. Send the new link securely yourself.');
    const resendStarted = Date.now();
    await page.click('#confirmation button[value=confirmed]');
    const second = await readClaimLink();
    check(await page.eval(() => !document.querySelector('dialog[id^="sheet-resend-"][open]')), 'The resend sheet stayed open under the claim link');
    check(second.value !== first.value, 'Resend reused the old link');
    const resendFinished = Date.now();
    const expiry = await closeClaimLink(() => page.press('Escape'), resendUrl, second.expiresAt);
    const thirtyDays = 30 * 86_400_000;
    check(Date.parse(expiry) >= resendStarted + thirtyDays && Date.parse(expiry) <= resendFinished + thirtyDays,
      'The reloaded row did not show the new 30-day expiry');
    await page.click('form[action$="/revoke"] button');
    await checkInvitationConfirmation('Revoke invitation', 'Revoke',
      'Revoke this invitation? The link can no longer be claimed. Existing accounts and access are unchanged.');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('tr[data-invitation]:not(:has(form))');
    check(await page.eval(() => document.querySelector('tr[data-invitation]').innerText.includes('Revoked')), 'Invitation was not revoked');
    check(await page.eval(() => document.querySelector('tr[data-invitation] time').dateTime) === expiry, 'Revocation hid or changed expiry');
    check(await page.eval(async () => (await (await fetch('/v1/admin/sso/providers')).json()).providers.every(provider => !provider.enabled)), 'Invitations enabled SSO');
  `)
})

test('invitations link an existing local user through its detail page and recent-auth confirmation', async context => {
  await observeHydration(context, '/admin/invitations')
  browser(`
    await page.open(base + '/admin/settings/sign-in?add=entra');
    await page.fill('[name=name]', 'Synthetic provider');
    await page.fill('[name=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.click('form[action="/v1/admin/sso/providers"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('a[href^="/admin/settings/sign-in/"]');
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('a[href^="/admin/invitations?userId="]');
    await dismissSheet('#sheet-new-invitation', 'a[data-sheet="sheet-new-invitation"]');
    await page.press('Enter');
    await page.wait('#sheet-new-invitation:modal');
    await page.wait('[name=userId]');
    check(await page.eval(() => document.querySelector('[name=userId]').value === 'synthetic-ordinary'), 'Wrong account selected for linking');
    check(await page.eval(() => document.querySelector('[name=displayName]').value === 'Ordinary'), 'Display name was not prefilled');
    await page.fill('[name=expectedUsername]', 'synthetic@identity.example');
  `)
  await expireConfirmation()
  browser(`
    ${invitationResult}
    await watchInvitationResponse();
    const linkUrl = await page.eval(() => location.href);
    check(new URL(linkUrl).searchParams.get('userId') === 'synthetic-ordinary', 'The linking URL lost the selected account before submission');
    await page.click('form[action="/v1/admin/sso/invitations"] button');
    await checkInvitationConfirmation(...createInvitationConfirmation);
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('#reauth-dialog[open]');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
    await page.click('#reauth-dialog button:not([type=button])');
    const result = await readClaimLink();
    check(await page.eval(() => !document.querySelector('#sheet-new-invitation').open), 'The account-linking sheet stayed open under the claim link');
    await closeClaimLink(() => clickClaimAction('Done'), linkUrl, result.expiresAt);
    const invitations = await page.eval(async () => (await (await fetch('/v1/admin/sso/invitations')).json()).invitations);
    check(invitations.length === 1 && invitations[0].userId === 'synthetic-ordinary', 'Link invitation did not bind the existing account');
    const user = await page.eval(async () => (await (await fetch('/v1/admin/users/synthetic-ordinary')).json()));
    check(user.source === 'local' && user.enabled, 'Preparing the link changed local access');
  `)
})

test('sign-in settings stores, edits and removes a rule through recent-auth confirmation', async context => {
  context.after(() => chrome(['stop']))
  chrome(['resize', '420', '900'])
  browser(`
    await page.open(base + '/admin/settings/sign-in?add=entra');
    await page.fill('[name=name]', 'Synthetic provider');
    await page.fill('[name=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.click('form[action="/v1/admin/sso/providers"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-provider] a:has(> strong)');
    const provider = await page.eval(() => document.querySelector('[data-provider] a:has(> strong)').getAttribute('href'));
    await page.open(base + provider + '?tab=rules');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('No role rules')), 'Missing rule empty state');
    const addRule = 'a[href$="rule=new"]';
    await page.click(addRule);
    await dismissSheet('#sheet-add-rule', addRule);
    await page.press('Enter');
    await page.wait('#sheet-add-rule:modal');
    await page.fill('form[action="/v1/admin/sso/role-rules"] [name=value]', 'Artium.Readers');
    await page.fill('form[action="/v1/admin/sso/role-rules"] [name=roleId]', 'synthetic-role');
  `)
  await expireConfirmation()
  browser(`
    await page.click('form[action="/v1/admin/sso/role-rules"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('#reauth-dialog[open]');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
    await page.click('#reauth-dialog button:not([type=button])');
    await page.wait('[data-rule]');
    check(await page.eval(() => document.querySelector('[data-rule]').innerText.includes('CrowdStrike Falcon')), 'Missing target tool access');
    await page.click('a[href$="rule=new"]');
    await page.wait('#sheet-add-rule:modal');
    await page.fill('#sheet-add-rule [name=value]', 'Artium.Admins');
    await page.fill('#sheet-add-rule [name=roleId]', 'synthetic-role');
    await page.click('#sheet-add-rule form button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    const row = '[data-rule]:nth-child(2)';
    await page.wait(row);
    check(await page.eval(() => document.querySelector('[data-rule]:nth-child(2)').innerText.includes('Artium.Readers')), 'Readers should be the second rule');
    await page.click(row + ' .more-menu summary');
    await page.click(row + ' .more-menu a[href*="rule="]');
    await page.wait('dialog.sheet:modal form[data-method=PATCH]');
    check(await page.eval(() => !new URL(location.href).searchParams.has('rule')), 'Edit rule query stayed in the address');
    await page.press('Escape');
    await page.wait(row + ' .more-menu summary:focus');
    await page.press('Enter');
    await page.click(row + ' .more-menu a[href*="rule="]');
    await page.wait('dialog.sheet:modal form[data-method=PATCH]');
    await page.fill('dialog[open] form[data-method=PATCH] [name=value]', 'Artium.Analysts');
    await page.click('dialog[open] form[data-method=PATCH] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('body:not(:has(dialog.sheet[open])) ' + row + ' form[data-method=DELETE] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[data-rule]:nth-child(2)').innerText.includes('Artium.Analysts')), 'Rule edit was not saved');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'Rule list overflows at 420px');
    await page.click(row + ' .more-menu summary');
    await page.click(row + ' form[data-method=DELETE] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('[data-confirm-button]').getAttribute('aria-disabled') === 'true'), 'Removal did not require the typed value');
    await page.click('#confirmation button[value=cancel]');
    check(await page.eval(() => document.querySelector('[data-rule]:nth-child(2)')?.innerText.includes('Artium.Analysts')), 'Cancel removed the rule');
    await page.click(row + ' form[data-method=DELETE] button');
    await page.wait('#confirmation[open]');
    await page.fill('#confirmation-name', 'Artium.Analysts');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-rule]:only-child');
    check(await page.eval(() => document.querySelector('[data-rule]').innerText.includes('Artium.Admins')), 'Removal did not preserve the other rule');
    check(await page.eval(async () => {
      const providers = (await (await fetch('/v1/admin/sso/providers')).json()).providers;
      const audit = (await (await fetch('/v1/admin/audit?event=admin-change')).json()).records;
      return providers[0].enabled === false && [['create-role-rule', 2], ['update-role-rule', 1], ['delete-role-rule', 1]].every(([action, count]) =>
        audit.filter(row => row.action === action && row.outcome === 'success').length === count);
    }), 'Rule audit missing or provider enabled');
  `)
})

for (const [add, close] of [['choose', 'Escape'], ['entra', 'Close'], ['oidc', 'Cancel']]) test('closing the ' + add + ' provider sheet keeps it closed after reload', () => {
  browser(`
    await page.open(base + '/admin/settings/sign-in?add=${add}');
    await page.wait('dialog.sheet:modal');
    ${close === 'Escape' ? "await page.press('Escape');" : `await page.click('dialog.sheet ${close === 'Close' ? '.sheet-head' : '.sheet-foot'} [data-sheet-close]');`}
    await page.wait('dialog.sheet:not([open])');
    await page.wait('a[href$="add=choose"]:not(.astryx-empty-state a):focus');
    check(await page.eval(() => !new URL(location.href).searchParams.has('add')), 'Provider query stayed in the address');
    await page.open(await page.eval(() => location.href));
    check(await page.eval(() => !document.querySelector('dialog.sheet[open]')), 'Provider sheet reopened after reload');
  `)
})

test('provider sheets return focus to the empty-state Add provider button', () => {
  browser(`
    await page.open(base + '/admin/settings/sign-in');
    const opener = '.astryx-empty-state a';
    await page.click(opener);
    await page.wait('#sheet-add-provider:modal');
    check(await page.eval(() => !location.search), 'Chooser opening parameters stayed in the address');
    await page.press('Escape');
    await page.wait(opener + ':focus');
    for (const kind of ['entra', 'oidc']) {
      await page.press('Enter');
      await page.wait('#sheet-add-provider:modal');
      await page.click('#sheet-add-provider [name=add][value=' + kind + ']');
      await page.click('#sheet-add-provider button[type=submit]');
      await page.wait('#sheet-add-' + kind + ':modal');
      await page.click('#sheet-add-' + kind + ' .sheet-foot [data-sheet-close]');
      await page.wait(opener + ':focus');
      check(await page.eval(() => !location.search), 'Provider opening parameters stayed in the address');
    }
  `)
})

test('sign-in settings creates a disabled provider and saves a certificate without redisplaying its key', async () => {
  chrome(['resize', '420', '900'])
  browser(`
    await page.open(base + '/admin/settings/sign-in');
    await page.wait('[role=main] a[href$="add=choose"]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('New providers start disabled')), 'Missing disabled-sign-in guidance');
    await page.click('[role=main] a[href$="add=choose"]');
    await page.wait('#sheet-add-provider:modal [name=add][value=entra]:checked:enabled');
    await page.click('dialog[open] form button');
    await page.wait('#sheet-add-entra:modal [name=tenantId]:enabled');
    await page.fill('[name=name]', 'Synthetic provider');
    await page.fill('[name=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.click('form[action="/v1/admin/sso/providers"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-provider] a:has(> strong)');
    await page.click('[data-provider] a:has(> strong)');
    await page.wait('.vsteps');
    check(await page.eval(() => !document.querySelector('form[action$="/activation"]') && document.querySelector('[role=main]').innerText.includes('Set up this provider') && document.querySelector('[role=main]').innerText.includes('Not ready to enable')), 'Activation offered before completing setup');
    await page.click('nav[aria-label=Sections] a[href$="tab=credential"]');
    await page.wait('[data-certificate-pem]');
    check(await page.eval(() => document.querySelector('[data-profile-field=auth]').value === '"certificate"'), 'Certificate is not the default');
    await page.fill('[data-profile-field=clientId]', '22222222-2222-4222-8222-222222222222');
    await page.eval(${pemSelection('[data-certificate-file]', fixture.certificatePem)});
    await page.wait('[data-profile-field=privateKey]:not([required])');
    await page.click('form[action$="/credential"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/credential"] [name=expectedRevision][value="1"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=privateKey]').value === '' && document.querySelector('[data-certificate-pem]').value === ''), 'Private key redisplayed');
    check(await page.eval(() => document.querySelector('[data-profile-field=thumbprintSha256]').value) === ${JSON.stringify(new X509Certificate(fixture.certificatePem).fingerprint256.replaceAll(':', '').toLowerCase())}, 'Incorrect fingerprint');
    await page.eval(${pemSelection('[data-certificate-file]', fixture.certificatePem)});
    await page.eval(() => {
      const field = document.querySelector('[data-certificate-pem]');
      return field.value || new Promise(resolve => field.addEventListener('input', () => resolve(field.value), { once: true }));
    });
    await page.fill('[data-certificate-pem]', 'CANARY-invalid-replacement');
    await page.click('form[action$="/credential"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('.astryx-toast[data-type=error]');
    check(await page.eval(() => document.querySelector('form[action$="/credential"] [name=expectedRevision]').value === '1' &&
      document.querySelector('[data-certificate-pem]').value === 'CANARY-invalid-replacement'), 'The rejected paste changed the saved credential or lost the draft');
    await page.fill('[data-certificate-pem]', '');
    await page.click('form[action$="/credential"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/credential"] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'Settings page overflows at 420px');
    await page.click('nav[aria-label=Sections] a[href$="tab=settings"]');
    await page.wait('form:has([name=name])');
    await page.fill('form:has([name=name]) [name=name]', 'Renamed provider');
    await page.click('form:has([name=name]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=name][value="Renamed provider"]');
    check(await page.eval(async () => {
      const providers = (await (await fetch('/v1/admin/sso/providers')).json()).providers;
      const credential = await (await fetch('/v1/admin/sso/providers/' + providers[0].id + '/credential')).json();
      const audit = await (await fetch('/v1/admin/audit?event=admin-change')).json();
      return providers[0].enabled === false && credential.configured && !JSON.stringify(credential).includes('PRIVATE KEY') &&
        audit.records.filter(row => row.action === 'replace-provider-credential' && row.outcome === 'success').length === 2 &&
        audit.records.some(row => row.action === 'update-provider' && row.outcome === 'success');
    }), 'Provider state or audit incorrect');
  `)
})

test('sign-in settings can save a client secret and requires a replacement when the client changes', () => {
  browser(`
    await page.open(base + '/admin/settings/sign-in?add=entra');
    await page.fill('[name=name]', 'Synthetic secret provider');
    await page.fill('[name=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.click('form[action="/v1/admin/sso/providers"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-provider] a:has(> strong)');
    const provider = await page.eval(() => document.querySelector('[data-provider] a:has(> strong)').getAttribute('href'));
    await page.open(base + provider + '?tab=credential');
    await page.wait('[data-profile-field=auth]');
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"secret"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.wait('[data-certificate][hidden]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('less secure than certificates')), 'Missing secret warning or conditional fields');
    await page.fill('[data-profile-field=clientId]', '22222222-2222-4222-8222-222222222222');
    await page.fill('[data-profile-field=clientSecret]', 'CANARY-provider-secret');
    await page.click('form[action$="/credential"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/credential"] [name=expectedRevision][value="1"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=clientSecret]').value === '' && !document.documentElement.outerHTML.includes('CANARY-provider-secret')), 'Secret redisplayed');
    check(await page.eval(() => !document.querySelector('[data-profile-field=clientSecret]').required), 'Saved client required a replacement secret');
    await page.fill('[data-profile-field=clientId]', '33333333-3333-4333-8333-333333333333');
    await page.wait('[data-profile-field=clientSecret][required]');
  `)
})

test('a typed provider credential secret reaches only the rejected form submission and is cleared when the page is left', () => {
  browser(`
    await page.open(base + '/admin/settings/sign-in?add=entra');
    await page.fill('[name=name]', 'Synthetic leak provider');
    await page.fill('[name=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.click('form[action="/v1/admin/sso/providers"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-provider] a:has(> strong)');
    const provider = await page.eval(() => document.querySelector('[data-provider] a:has(> strong)').getAttribute('href'));
    await page.open(base + provider + '?tab=credential');
    await page.wait('[data-profile-field=auth]');
    await page.eval(() => {
      window.leaks = [];
      window.sent = [];
      const note = (kind, value) => { if (String(value).includes('CANARY-typed-browser-secret')) window.leaks.push(kind); };
      for (const method of ['log', 'info', 'warn', 'error', 'debug']) {
        const original = console[method];
        console[method] = (...args) => { args.forEach(arg => note('console.' + method, typeof arg === 'string' ? arg : JSON.stringify(arg))); original.apply(console, args); };
      }
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key, value) { note('storage', key + value); return setItem.call(this, key, value); };
      const send = window.fetch;
      window.fetch = (input, init) => { window.sent.push([String(input instanceof Request ? input.url : input), String(init && init.body || '')]); return send(input, init); };
      navigator.sendBeacon = (url, body) => { note('beacon', body); return false; };
      const input = document.querySelector('[data-profile-field=auth]'); input.value = '"secret"'; input.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await page.fill('[data-profile-field=clientId]', '22222222-2222-4222-8222-222222222222');
    await page.fill('[data-profile-field=tenantId]', '33333333-3333-4333-8333-333333333333');
    await page.fill('[data-profile-field=clientSecret]', 'CANARY-typed-browser-secret');
    check(await page.eval(() => document.querySelector('[data-profile-field=clientSecret]').tagName === 'TEXTAREA'), 'The typed secret is not in its native field');
    await page.click('form[action$="/credential"] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => !document.querySelector('#confirmation').textContent.includes('CANARY-typed-browser-secret')), 'Confirmation exposed the secret');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('.astryx-toast[data-type=error]');
    check(await page.eval(() => {
      const sent = window.sent.filter(([, body]) => body.includes('CANARY-typed-browser-secret')).map(([url]) => new URL(url, location.href).pathname);
      return sent.length === 1 && sent[0].endsWith('/credential') && window.leaks.length === 0
        && !document.querySelector('.astryx-toast[data-type=error]').textContent.includes('CANARY-typed-browser-secret')
        && !document.documentElement.outerHTML.replace(/<textarea[^>]*data-profile-field="?clientSecret[\\s\\S]*?<\\/textarea>/, '').includes('CANARY-typed-browser-secret')
        && !location.href.includes('CANARY') && !JSON.stringify(sessionStorage).includes('CANARY') && !JSON.stringify(localStorage).includes('CANARY');
    }), 'The rejected save leaked the typed secret');
    await page.eval(() => window.dispatchEvent(new Event('pagehide')));
    check(await page.eval(() => document.querySelector('[data-profile-field=clientSecret]').value === ''), 'Leaving the page kept the typed secret');
  `)
})

test('Proxmox stored password administration saves one credential without a separate login step', () => {
  browser(`
    await addInstance('proxmox-axi');
    check(await page.eval(() => JSON.stringify([...document.querySelector('[data-profile-field=auth]').options].filter(option => option.value).map(option => JSON.parse(option.value))) === JSON.stringify(['api-token', 'password'])), 'Unexpected authentication choices');
    await page.fill('[data-profile-field=origin]', 'https://synthetic.invalid');
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"password"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.fill('[data-profile-field=userId]', 'automation@pve');
    await page.fill('[data-profile-field=password]', 'CANARY-proxmox-browser-password');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-test-result]:not(:empty)');
    await openInstance('proxmox-axi');
    await page.wait('form[action$="/credential"] [name=expectedRevision][value="1"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=password]').value === '' && !document.documentElement.outerHTML.includes('CANARY-proxmox-browser-password')), 'Password redisplayed');
    check(await page.eval(() => document.querySelector('[data-profile-field=auth]').value === '"password"' && document.querySelector('[data-profile-field=userId]').value === 'automation@pve'), 'Selected identity was not saved');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('signs in automatically') && !document.querySelector('form[action*="/connect"]')), 'Automatic authentication guidance missing');
    check(await page.eval(() => !document.querySelector('[data-profile-field=password]').required), 'Saved username required a new password');
    await page.fill('[data-profile-field=userId]', 'different@pve');
    await page.wait('[data-profile-field=password][required]');
  `)
})

test(instanceSheetWithLateHydration, () => {
  browser(`
    await page.open(base + '/admin/tools/falcon-axi?sheet=add-instance');
    await page.wait('#sheet-add-instance[open]:not(:modal)');
    check(await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=clientSecret]').matches(':disabled')), 'Add instance accepted a secret before hydration');
    await resumeHydration();
    await page.wait('#sheet-add-instance:modal');
    await page.wait('#sheet-add-instance [data-profile-field=clientSecret]:enabled');
    await page.fill('#sheet-add-instance [data-profile-field=clientSecret]', 'CANARY-promotion-draft');
    check(await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=clientSecret]').value === 'CANARY-promotion-draft'), 'The hydrated sheet did not accept the draft');
    await page.press('Escape');
    await page.wait('a[data-sheet="sheet-add-instance"]:focus');
    check(await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=clientSecret]').value === ''), 'Dismissing the modal kept the draft');
  `)
})

test('instance names lab and lab-opener open their own sheets in place', () => {
  browser(`
    await createInstance('falcon-axi', falconValue, 'lab-opener');
    await page.open(base + '/admin/tools/falcon-axi');
    await page.wait('html[data-astryx-theme]');
    await page.eval(() => { document.instanceOpenerDocument = true; });
    for (const name of ['lab', 'lab-opener']) {
      const id = 'sheet-edit-' + name;
      const opener = 'a[data-sheet="' + id + '"]';
      await page.click(opener);
      await page.wait('#' + id + ':modal');
      check(await page.eval(() => document.instanceOpenerDocument === true), 'Editing an instance replaced the document');
      await page.press('Escape');
      await page.wait(opener + ':focus');
    }
  `)
})

test('a typed credential secret reaches only the rejected form submission and is cleared when the Add instance sheet closes', () => {
  browser(`
    await addInstance('falcon-axi');
    await page.eval(() => {
      window.leaks = [];
      window.sent = [];
      const note = (kind, value) => { if (String(value).includes('CANARY-typed-browser-secret')) window.leaks.push(kind); };
      for (const method of ['log', 'info', 'warn', 'error', 'debug']) {
        const original = console[method];
        console[method] = (...args) => { args.forEach(arg => note('console.' + method, typeof arg === 'string' ? arg : JSON.stringify(arg))); original.apply(console, args); };
      }
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key, value) { note('storage', key + value); return setItem.call(this, key, value); };
      const send = window.fetch;
      window.fetch = (input, init) => { window.sent.push([String(input instanceof Request ? input.url : input), String(init && init.body || '')]); return send(input, init); };
      navigator.sendBeacon = (url, body) => { note('beacon', body); return false; };
    });
    await page.fill('[data-profile-field=clientId]', 'synthetic-client');
    await page.fill('[data-profile-field=region]', 'us-1');
    await page.fill('[data-profile-field=clientSecret]', 'CANARY-typed-browser-secret');
    check(await page.eval(() => document.querySelector('[data-profile-field=clientSecret]').value === 'CANARY-typed-browser-secret' && document.querySelector('[data-profile-field=clientSecret]').tagName === 'TEXTAREA'), 'The typed secret is not in its native field');
    await page.eval(() => { document.querySelector('#sheet-add-instance [name=expectedToolRevision]').value = '999'; });
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => !document.querySelector('#confirmation').textContent.includes('CANARY-typed-browser-secret')), 'Confirmation exposed the secret');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-sheet-message]:not(:empty)');
    check(await page.eval(() => {
      const sent = window.sent.filter(([, body]) => body.includes('CANARY-typed-browser-secret')).map(([url]) => new URL(url, location.href).pathname);
      return JSON.stringify(sent) === JSON.stringify(['/v1/admin/tools/falcon-axi/instances']) && window.leaks.length === 0
        && !document.documentElement.outerHTML.includes('CANARY-typed-browser-secret') && !location.href.includes('CANARY')
        && !JSON.stringify(sessionStorage).includes('CANARY') && !JSON.stringify(localStorage).includes('CANARY');
    }), 'The rejected save leaked the typed secret');
    await page.click('#sheet-add-instance .sheet-foot [data-sheet-close]');
    check(await page.eval(() => document.querySelector('[data-profile-field=clientSecret]').value === ''), 'Closing the sheet kept the typed secret');
  `)
})

for (const [entry, noun] of [['paste', 'a pasted'], ['upload', 'an uploaded']]) test(noun + ' trusted certificate reaches only the rejected form submission and is cleared when the Add instance sheet closes', () => {
  browser(`
    await addInstance('kubernetes-axi');
    await page.eval(() => {
      window.leaks = [];
      window.sent = [];
      const note = (kind, value) => { if (String(value).includes('CANARY-typed-browser-certificate')) window.leaks.push(kind); };
      for (const method of ['log', 'info', 'warn', 'error', 'debug']) {
        const original = console[method];
        console[method] = (...args) => { args.forEach(arg => note('console.' + method, typeof arg === 'string' ? arg : JSON.stringify(arg))); original.apply(console, args); };
      }
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key, value) { note('storage', key + value); return setItem.call(this, key, value); };
      const send = window.fetch;
      window.fetch = (input, init) => { window.sent.push([String(input instanceof Request ? input.url : input), String(init && init.body || '')]); return send(input, init); };
      navigator.sendBeacon = (url, body) => { note('beacon', body); return false; };
    });
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"token"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.fill('[data-profile-field=origin]', 'https://cluster.example');
    await page.fill('[data-profile-field=token]', 'synthetic-token');
    if (${JSON.stringify(entry)} === 'paste') await page.fill('[data-profile-field=certificateAuthority]', 'CANARY-typed-browser-certificate');
    else {
      await page.eval(() => { const transfer = new DataTransfer(); transfer.items.add(new File(['CANARY-typed-browser-certificate'], 'synthetic.pem')); const input = document.querySelector('[data-tls-file]'); input.files = transfer.files; input.dispatchEvent(new Event('change', { bubbles: true })); });
      await page.eval(async () => { const field = document.querySelector('[data-profile-field=certificateAuthority]'); for (let attempt = 0; attempt < 100 && !field.value; attempt++) await new Promise(resolve => setTimeout(resolve, 20)); });
    }
    check(await page.eval(() => document.querySelector('[data-profile-field=certificateAuthority]').value === 'CANARY-typed-browser-certificate' && document.querySelector('[data-profile-field=certificateAuthority]').tagName === 'TEXTAREA'), 'The certificate is not in its native field');
    await page.eval(() => { document.querySelector('#sheet-add-instance [name=expectedToolRevision]').value = '999'; });
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => !document.querySelector('#confirmation').textContent.includes('CANARY-typed-browser-certificate')), 'Confirmation exposed the certificate');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-sheet-message]:not(:empty)');
    check(await page.eval(() => {
      const sent = window.sent.filter(([, body]) => body.includes('CANARY-typed-browser-certificate')).map(([url]) => new URL(url, location.href).pathname);
      return JSON.stringify(sent) === JSON.stringify(['/v1/admin/tools/kubernetes-axi/instances']) && window.leaks.length === 0
        && !document.documentElement.outerHTML.includes('CANARY-typed-browser-certificate') && !location.href.includes('CANARY')
        && !JSON.stringify(sessionStorage).includes('CANARY') && !JSON.stringify(localStorage).includes('CANARY');
    }), 'The rejected save leaked the typed certificate');
    await page.click('#sheet-add-instance .sheet-foot [data-sheet-close]');
    check(await page.eval(() => document.querySelector('[data-profile-field=certificateAuthority]').value === '' && document.querySelector('[data-tls-file]').files.length === 0), 'Closing the sheet kept the typed certificate');
  `)
})

test('closing the Add instance sheet clears the certificate file and permits selecting it again', () => {
  browser(`
    await page.open(base + '/admin/tools/az-axi');
    await page.click('[data-sheet="sheet-add-instance"]');
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"certificate"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.eval('(() => { const transfer = new DataTransfer(); transfer.items.add(new File([' + ${JSON.stringify(JSON.stringify(fixture.certificatePem))} + '], "synthetic-identity.pem")); const input = document.querySelector("[data-certificate-file]"); input.files = transfer.files; input.dispatchEvent(new Event("change", { bubbles: true })); })()');
    await page.wait('[data-profile-field=privateKey]:not([required])');
    check(await page.eval(() => document.querySelector('[data-certificate-pem]').value !== ''), 'Certificate file was not loaded');
    await page.click('#sheet-add-instance .sheet-foot [data-sheet-close]');
    check(await page.eval(() => document.querySelector('[data-certificate-file]').files.length === 0 && document.querySelector('[data-certificate-pem]').value === ''), 'Closing the sheet retained certificate data');
    await page.click('[data-sheet="sheet-add-instance"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=privateKey]').required && document.querySelector('[data-profile-field=thumbprintSha256]').required), 'Reopening the sheet did not require certificate credentials');
    await page.eval('(() => { const transfer = new DataTransfer(); transfer.items.add(new File([' + ${JSON.stringify(JSON.stringify(fixture.certificatePem))} + '], "synthetic-identity.pem")); const input = document.querySelector("[data-certificate-file]"); input.files = transfer.files; input.dispatchEvent(new Event("change", { bubbles: true })); })()');
    await page.wait('[data-profile-field=privateKey]:not([required])');
    check(await page.eval(() => document.querySelector('[data-certificate-pem]').value === ${JSON.stringify(fixture.certificatePem)}), 'Reselected certificate was not loaded');
  `)
})

for (const [tool, upload, field] of [
  ['az-axi', '[data-certificate-file]', '[data-certificate-pem]'],
  ['kubernetes-axi', '[data-tls-file]', '[data-profile-field="certificateAuthority"]'],
]) test(tool + ' discards a pending certificate upload when the sheet closes', () => {
  browser(`
    await page.open(base + '/admin/tools/${tool}');
    await page.click('[data-sheet="sheet-add-instance"]');
    await page.eval(() => {
      window.releaseCertificateRead = null;
      File.prototype.text = function () { return new Promise(resolve => { window.releaseCertificateRead = resolve; }); };
      const transfer = new DataTransfer();
      transfer.items.add(new File(['synthetic certificate'], 'synthetic.pem'));
      const input = document.querySelector('${upload}');
      input.files = transfer.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await page.click('#sheet-add-instance .sheet-foot [data-sheet-close]');
    await page.eval(async () => { window.releaseCertificateRead('synthetic certificate'); await Promise.resolve(); });
    await page.click('[data-sheet="sheet-add-instance"]');
    check(await page.eval(() => document.querySelector('${upload}').files.length === 0 && document.querySelector('${field}').value === ''), 'A discarded certificate upload was restored');
  `)
})

for (const [tool, value, saved, secret, typed, field, entry] of [
  ['falcon-axi', { clientId: 'synthetic-client', clientSecret: 'CANARY-stored-secret', region: 'us-1' }, 'CANARY-stored-secret', 'clientSecret', 'clientSecret', 'CANARY-typed-browser-secret', 'a typed secret'],
  ['kubernetes-axi', { origin: 'https://cluster.example', auth: 'token', token: 'CANARY-stored-token', certificateAuthority: 'CANARY-stored-ca' }, 'CANARY-stored-token', 'token', 'certificateAuthority',
    'CANARY-typed-browser-certificate', 'a typed trusted certificate'],
]) test(entry + ' on the ' + tool + ' instance page reaches only the rejected save and is cleared when the page is left', () => {
  browser(`
    await createInstance(${JSON.stringify(tool)}, ${JSON.stringify(value)});
    await page.eval(() => {
      window.leaks = [];
      window.sent = [];
      const note = (kind, value) => { if (String(value).includes('CANARY-typed-browser')) window.leaks.push(kind); };
      for (const method of ['log', 'info', 'warn', 'error', 'debug']) {
        const original = console[method];
        console[method] = (...args) => { args.forEach(arg => note('console.' + method, typeof arg === 'string' ? arg : JSON.stringify(arg))); original.apply(console, args); };
      }
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key, value) { note('storage', key + value); return setItem.call(this, key, value); };
      const send = window.fetch;
      window.fetch = (input, init) => { window.sent.push([String(input instanceof Request ? input.url : input), String(init && init.body || '')]); return send(input, init); };
      navigator.sendBeacon = (url, body) => { note('beacon', body); return false; };
    });
    check(await page.eval(() => !document.documentElement.outerHTML.includes(${JSON.stringify(saved)})
      && document.querySelector('[data-profile-field=${secret}]').value === '' && document.querySelector('[data-profile-field=${secret}]').tagName === 'TEXTAREA'
      && document.querySelector('[data-profile-field=${secret}]').autocomplete === 'off'), 'The stored secret reached the instance page');
    await page.eval(() => { for (const details of document.querySelectorAll('details')) details.open = true; });
    await page.fill('[data-profile-field=${typed}]', ${JSON.stringify(field)});
    check(await page.eval(() => document.querySelector('[data-profile-field=${typed}]').value === ${JSON.stringify(field)} && document.querySelector('[data-profile-field=${typed}]').tagName === 'TEXTAREA'), 'The typed value is not in a native textarea');
    await page.eval(() => { document.querySelector('form[data-save-tool] [name=expectedRevision]').value = '999'; });
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => !document.querySelector('#confirmation').textContent.includes('CANARY-typed-browser')), 'Confirmation exposed the typed value');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('.astryx-toast[data-type=error]');
    check(await page.eval(() => {
      const sent = window.sent.filter(([, body]) => body.includes('CANARY-typed-browser')).map(([url]) => new URL(url, location.href).pathname);
      return JSON.stringify(sent) === JSON.stringify(['/v1/admin/tools/${tool}/instances/default/credential']) && window.leaks.length === 0
        && !document.documentElement.outerHTML.includes('CANARY-typed-browser') && !document.querySelector('.astryx-toast[data-type=error]').textContent.includes('CANARY')
        && !location.href.includes('CANARY') && !JSON.stringify(sessionStorage).includes('CANARY') && !JSON.stringify(localStorage).includes('CANARY');
    }), 'The rejected save leaked the typed value');
    await page.eval(() => window.dispatchEvent(new Event('pagehide')));
    check(await page.eval(() => document.querySelector('[data-profile-field=${typed}]').value === ''), 'Leaving the page kept the typed value');
    await openInstance(${JSON.stringify(tool)});
    check(await page.eval(() => document.querySelector('form[data-save-tool] [name=expectedRevision]').value === '1' && !document.documentElement.outerHTML.includes('CANARY-typed-browser')), 'The rejected save changed the instance or echoed the value');
  `)
})

test('saving an instance connection with a blank secret sends no secret and keeps the stored one', async () => {
  browser(`
    await createInstance('falcon-axi', { clientId: 'synthetic-client', clientSecret: 'CANARY-stored-secret', region: 'us-1' });
    await page.eval(() => {
      const sent = [];
      const send = window.fetch;
      window.fetch = (input, init) => { sent.push([String(input instanceof Request ? input.url : input), String(init && init.body || '')]); window.name = JSON.stringify(sent); return send(input, init); };
    });
    await page.click('[data-save-and-test]');
    await page.fill('[data-profile-field=region]', 'eu-2');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => {
      const saves = JSON.parse(window.name).filter(([url]) => url.endsWith('/instances/default/credential'));
      return saves.length === 1 && !saves[0][1].includes('clientSecret') && !saves[0][1].includes('CANARY') && JSON.parse(saves[0][1]).value.region === 'eu-2';
    }), 'The blank secret was sent or the region was not');
    check(await page.eval(() => document.querySelector('[data-profile-field=region]').value === 'eu-2' && document.querySelector('[data-profile-field=clientSecret]').value === ''), 'The saved values are not shown');
  `)
  const response = await fetch(fixture.clock.replace('/test/clock', '/test/tools/falcon-axi'))
  const { stored } = await response.json() as { stored: Record<string, unknown> }
  assert.equal(stored.clientSecret, 'CANARY-stored-secret')
  assert.equal(stored.region, 'eu-2')
})

test('SSH credential secret fields are cleared when the page is hidden', () => {
  browser(`
    await page.open(base + '/admin/ssh/credentials');
    await page.fill('#new-credential-privateKey', 'CANARY-ssh-pagehide-key');
    await page.fill('#new-credential-passphrase', 'CANARY-ssh-pagehide-passphrase');
    await page.click('details:has(#new-credential-password) > summary');
    await page.fill('#new-credential-password', 'CANARY-ssh-pagehide-password');
    check(await page.eval(() => document.querySelector('#new-credential-privateKey').value !== ''), 'The key was not typed');
    await page.eval(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
    check(await page.eval(() => [...document.querySelectorAll('[name=privateKey], [name=passphrase], [name=password]')].every(field => field.value === '')), 'Secret fields kept their values when the page was hidden');
  `)
})

test('SSH administration explains dedicated identities without offering generic credential or trust overrides', () => {
  chrome(['resize', '420', '900'])
  browser(`
    await page.open(base + '/admin/tools/ssh-axi');
    await page.wait('[role=main]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Dedicated SSH identity')), 'Missing SSH identity guidance');
    check(await page.eval(() => !document.querySelector('form[action$="/credential"], [data-save-tool], [data-test-tool], [data-sheet="sheet-add-instance"]')), 'Generic SSH credential, instance or test form was offered');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'SSH connection page overflows at 420px');
    check(await page.eval(() => !document.querySelector('.utabs a[href$="tab=certificates"], form[action*="/certificates"]')), 'HTTPS trust controls were offered for SSH');
  `)
})

test('SSH dedicated administration provisions credentials, verified hosts and revision-checked bindings and grants', () => {
  chrome(['resize', '320', '900'])
  browser(`
    await page.open(base + '/admin/ssh/credentials');
    await page.fill('[name=id]', 'new-credential');
    await page.fill('[name=privateKey]', 'CANARY-browser-ssh-key');
    await page.click('form[action$="/credential"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/credential"] [name=expectedRevision][value="1"]');
    check(await page.eval(() => [...document.querySelectorAll('[name=privateKey]')].every(input => input.value === '') && !document.documentElement.outerHTML.includes('CANARY-browser-ssh-key')), 'SSH key was redisplayed');
    check(await page.eval(() => [...document.querySelectorAll('[role=main] label[for]')].filter(label => label.closest('form')).every(label => label.control?.form === label.closest('form'))), 'Credential labels target controls in another form');
    await page.open(base + '/admin/ssh');
    check(await page.eval(() => !document.querySelector('[name=enabled]').checked && document.querySelector('[name=readOnly]').checked), 'New hosts must start disabled and read only');
    await page.fill('[name=id]', 'new-host');
    await page.fill('[name=address]', '127.0.0.1');
    await page.fill('[name=approvedHostKeys]', '["ssh-ed25519 YWJj"]');
    await page.fill('[name=allowedAddresses]', '["127.0.0.1"]');
    await page.fill('[name=independentVerification]', 'Synthetic offline browser verification');
    await page.click('[name=enabled]');
    await page.click('form[action$="/hosts"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/binding"] [name=expectedRevision][value="1"]');
    await page.click('.all-fields > summary');
    check(await page.eval(() => [...document.querySelectorAll('.ssh-limits')].length === 2 && [...document.querySelectorAll('.ssh-limits')].every(grid => {
      const bounds = grid.getBoundingClientRect();
      return [...grid.children].every(field => field.getBoundingClientRect().right <= bounds.right + 1);
    })), 'Host limit fields overflow their forms at 320px');
    check(await page.eval(() => [...document.querySelectorAll('[role=main] label[for]')].filter(label => label.closest('form')).every(label => label.control?.form === label.closest('form'))), 'Host labels target controls in another form');
    await page.fill('form[action$="/binding"] [name=username]', 'ordinary');
    await page.eval(() => { document.querySelector('form[action$="/binding"] [name=credential]').value = 'new-credential'; });
    await page.click('form[action$="/binding"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/grant"] [name=expectedRevision][value="2"]');
    await page.eval(() => { document.querySelector('form[action$="/grant"] [name=user]').value = 'synthetic-development-user'; });
    await page.click('form[action$="/grant"] [name=shell]');
    await page.click('form[action$="/grant"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/grant"] [name=expectedRevision][value="3"]');
    check(await page.eval(async () => {
      const data = await (await fetch('/v1/admin/ssh/hosts')).json();
      return data.hosts[0].readOnly && data.hosts[0].enabled && data.bindings[0].credential === 'new-credential' && data.grants[0].shell === 1;
    }), 'Saved host, binding and grant did not persist');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'SSH host administration overflows at 320px');
  `)
})

test('SSH write permissions default off and save without creating shared credentials', () => {
  chrome(['resize', '420', '900'])
  browser(`
    await page.open(base + '/admin/tools/ssh-axi?tab=writes');
    await page.wait('[data-write-access]');
    check(await page.eval(() => !document.querySelector('[data-write-access] [role=switch]').checked), 'SSH writes enabled by default');
    check(await page.eval(() => document.querySelector('[data-write-access]').innerText.includes('a writable host and current caller grants')), 'SSH host policy guidance missing');
    await page.click('[data-write-access] [role=switch]');
    await page.click('form[action$="/write-access"] button:not([form], [data-ops-select])');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/write-access"] [name=expectedRevision][value="2"]');
    check(await page.eval(async () => (await (await fetch('/v1/admin/tools/ssh-axi')).json()).writeAccess.enabled), 'SSH write setting did not persist');
    check(await page.eval(async () => !(await (await fetch('/v1/admin/tools/ssh-axi/credential')).json()).configured), 'Enabling writes created a credential');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'SSH write page overflows at 420px');
  `)
})

test('SSH audit escapes retained output and exports only recorded metadata', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/ssh-audit'), { method: 'POST' })).status, 200)
  chrome(['resize', '420', '900'])
  browser(`
    await page.open(base + '/admin/ssh/audit');
    await page.wait('[role=main] article.execution');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('<script>window.syntheticOutputExecuted=true</script>')), 'Retained output was not displayed as text');
    check(await page.eval(() => window.syntheticOutputExecuted !== true), 'Untrusted output executed');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'SSH audit overflows at 420px');
    const exported = await page.eval(async () => await (await fetch('/v1/admin/ssh/audit/export')).json());
    check(exported.executions[0].id === 'exec_browser_fixture' && exported.executions[0].samples === 'omitted', 'Metadata export missing');
    check(!JSON.stringify(exported).includes('syntheticOutputExecuted'), 'Metadata export included output');
    const actions = await page.eval(async () => (await (await fetch('/v1/admin/audit?event=admin-change')).json()).records.map(row => row.action));
    check(actions.includes('ssh-audit-read') && actions.includes('ssh-audit-export'), 'Audit read or export was not recorded');
  `)
})

test('Kubernetes certificate editor saves separate fields and requires a key when the certificate changes', () => {
  browser(`
    await addInstance('kubernetes-axi');
    await page.fill('[data-profile-field=origin]', 'https://cluster.example');
    await page.fill('[data-profile-field=certificateAuthority]', 'CANARY-cluster-CA');
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"certificate"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    check(await page.eval(() => document.querySelector('[data-certificate]').hidden), 'Unsupported combined certificate upload is visible');
    check(await page.eval(() => document.querySelector('[data-profile-field=clientCertificate]').tagName === 'TEXTAREA'), 'Client certificate must preserve PEM lines');
    await page.fill('[data-profile-field=clientCertificate]', 'CANARY-client-certificate');
    await page.fill('[data-profile-field=privateKey]', 'CANARY-client-private-key');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-test-result]:not(:empty)');
    await openInstance('kubernetes-axi');
    await page.wait('form[action$="/credential"] [name=expectedRevision][value="1"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=privateKey]').value === '' && !document.documentElement.outerHTML.includes('CANARY-client-private-key')), 'Private key redisplayed');
    check(await page.eval(() => !document.querySelector('[data-profile-field=privateKey]').required), 'Unchanged identity cannot retain its stored key');
    await page.fill('[data-profile-field=clientCertificate]', 'CANARY-replacement-certificate');
    check(await page.eval(() => document.querySelector('[data-profile-field=privateKey]').required), 'Changed certificate does not require a replacement key');
  `)
})

test(connectionDraftWithLateHydration, () => {
  browser(`
    const savedOrigin = 'https://cluster.example';
    const savedCertificate = 'synthetic-saved-certificate';
    await createInstance('kubernetes-axi', { origin: savedOrigin, auth: 'certificate', certificateAuthority: 'CANARY-cluster-CA',
      clientCertificate: savedCertificate, privateKey: 'CANARY-stored-key' });
    check(await page.eval(() => document.querySelector('[data-profile-field=origin]').matches(':disabled')
      && document.querySelector('[data-profile-field=clientCertificate]').matches(':disabled')), 'The connection allowed edits before hydration');
    await resumeHydration();
    const key = '[data-profile-field=privateKey]:enabled';
    await page.wait(key + ':not([required])');
    for (const [field, replacement, saved] of [
      ['origin', 'https://other-cluster.example', savedOrigin],
      ['clientCertificate', 'synthetic-replacement\\ncertificate', savedCertificate],
    ]) {
      const input = '[data-profile-field=' + field + ']:enabled';
      await page.fill(input, replacement);
      await page.wait(key + '[required]');
      await page.fill(input, saved);
      await page.wait(key + ':not([required])');
    }
  `)
})

test('audit request ID copies and offers manual selection when clipboard is unavailable', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/audit'), { method: 'POST' })).status, 200)
  browser(`
    await page.open(base + '/admin/audit?event=run-start&limit=1');
    await page.click('tbody th a');
    await page.wait('#record');
    await page.eval(() => {
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
        writeText: async text => { window.copied = text; }
      } });
    });
    await page.click('[aria-label="Copy request ID"]');
    check(await page.eval(() => window.copied === 'synthetic-run-102' &&
      document.querySelector('[data-copy-status]').textContent === 'Copied.'), 'Request ID copy failed');
    await page.eval(() => {
      navigator.clipboard.writeText = async () => { throw new Error('Clipboard unavailable'); };
    });
    await page.click('[aria-label="Copy request ID"]');
    check(await page.eval(() => document.activeElement.value === 'synthetic-run-102' &&
      document.activeElement.selectionStart === 0 && document.activeElement.selectionEnd === 'synthetic-run-102'.length &&
      document.querySelector('[data-copy-status]').textContent === 'Copy unavailable. Copy the selected text manually.'), 'Request ID not selected for manual copying');
  `)
})

test('audit event filter, pagination and expanded details retain the selected search', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/audit'), { method: 'POST' })).status, 200)
  chrome(['resize', '420', '900'])
  browser(`
    await page.open(base + '/admin/audit?limit=1');
    await page.wait('form.filters [type=submit][hidden]');
    check(await page.eval(() => document.querySelector('form.filters [type=submit]').getClientRects().length === 0), 'Ordinary audit filters did not hide Apply');
    await page.eval(() => { const event = document.querySelector('[name=event]'); event.value = 'run-start'; event.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.wait('.filter.set [name=event]');
    check(await page.eval(() => document.querySelectorAll('tbody tr').length === 1 && document.querySelector('tbody').textContent.includes('run-start')), 'Event filter failed');
    check(await page.eval(() => [...document.querySelectorAll('tbody th, tbody td')].every(cell => cell.scrollWidth <= cell.clientWidth + 1)), 'A cell clips its value');
    await page.click('tbody th a');
    await page.wait('#record');
    await page.click('#record .all-fields summary');
    check(await page.eval(() => document.querySelector('#record .all-fields').open && document.querySelector('#record dd').textContent), 'Record details did not open');
    check(await page.eval(() => document.querySelector('#record .all-fields dl').textContent.includes('synthetic-run-102') && document.querySelector('#record .all-fields dl').textContent.includes('[redacted]')), 'Safe details missing');
    check(await page.eval(() => document.querySelector('#record .all-fields dl').getBoundingClientRect().width >= 320), 'Expanded audit fields are too narrow to read');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'Expanded audit record overflows the narrow screen');
    await page.click('.card-foot a[href*="cursor="]');
    await page.wait('.card-foot a:not([href*="cursor="])');
    await page.click('tbody th a');
    await page.wait('#record');
    check(await page.eval(() => document.querySelector('[name=event]').value === 'run-start' && document.querySelector('#record .all-fields dl').textContent.includes('synthetic-run-101')), 'Older page lost the filter');
    await page.click('.card-foot a:not([href*="cursor="])');
    await page.wait('.card-foot [aria-disabled]');
    await page.click('tbody th a');
    await page.wait('#record');
    check(await page.eval(() => document.querySelector('#record .all-fields dl').textContent.includes('synthetic-run-102')), 'Newest did not restart the search');
    await page.click('form.filters a[href="/admin/audit"]');
    await page.wait('[name=event]');
    check(await page.eval(() => document.querySelector('[name=event]').value === ''), 'Clear filters failed');
    await page.open(base + '/admin/audit?failed=1&range=7d');
    await page.wait('form.filters [type=submit][hidden]');
    await page.eval(() => { const tool = document.querySelector('[name=tool]'); tool.value = 'falcon-axi'; tool.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.wait('.filter.set [name=tool]');
    check(await page.eval(() => {
      const query = new URLSearchParams(location.search);
      return query.get('tool') === 'falcon-axi' && query.get('failed') === '1' && query.get('range') === '7d';
    }), 'Changing a dropdown lost the failed-run filter or time preset');
  `)
})

test('audit downloads export every filtered page with safe fields and explain their scope', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/audit'), { method: 'POST' })).status, 200)
  browser(`
    await page.open(base + '/admin/audit?event=run-start&user=synthetic-ordinary&tool=falcon-axi&outcome=started&from=2026-01-01T00:00:00Z&to=2026-01-01T00:00:00Z&limit=1');
    await page.click('a[href*="cursor="]');
    await page.wait('tbody tr');
    await page.click('.page-help summary');
    check(await page.eval(() => document.querySelector('.page-help').textContent.includes('across every page')), 'Missing export help');
    const result = await page.eval(async () => {
      const downloads = [];
      for (const link of document.querySelectorAll('a[download]')) {
        const response = await fetch(link.href);
        downloads.push({ text: await response.text(), status: response.status, disposition: response.headers.get('content-disposition') });
      }
      return downloads;
    });
    check(result.length === 2 && result.every(file => file.status === 200 && file.disposition.startsWith('attachment;')), 'Missing download response');
    check(result.every(file => !file.text.includes('CANARY-audit-secret') && file.text.includes('[redacted]')), 'Secret leaked in export');
    const records = result[1].text.trimEnd().split('\\n').map(line => JSON.parse(line));
    check(records.length === 103 && records.every(record => record.event === 'run-start' && record.user_id === 'synthetic-ordinary'), 'JSON-lines download was paginated or unfiltered');
    check(result[0].text.split('\\r\\n').length === 105 && result[0].text.startsWith('id,occurred_at,event,'), 'CSV download was paginated');
  `)
})

test('an open audit record leaves every cell of its row fully inside the list at every width', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/audit'), { method: 'POST' })).status, 200)
  try {
    for (const width of [420, 1024, 1280, 1440]) {
      chrome(['resize', String(width), '900'])
      browser(`
        await page.open(base + '/admin/audit?requestId=synthetic-long-values');
        await page.click('tbody th a');
        await page.wait('#record');
        const clipped = await page.eval(() => {
          const list = document.querySelector('.audit-list').getBoundingClientRect();
          const cells = [...document.querySelectorAll('tbody tr.sel th, tbody tr.sel td')];
          return { count: cells.length, outcome: cells.at(-1).textContent,
            outcomeLabel: getComputedStyle(cells.at(-1), '::before').content,
            cards: getComputedStyle(cells.at(-1).parentElement).display === 'flex',
            outside: cells.filter(cell => { const box = cell.getBoundingClientRect(); return box.left < list.left - 1 || box.right > list.right + 1 || cell.scrollWidth > cell.clientWidth + 1; }).length,
            scrolls: document.querySelector('.audit-list').scrollWidth > document.querySelector('.audit-list').clientWidth + 1 };
        });
        check(clipped.count === 6 && clipped.outcome === 'PERMISSION_DENIED', 'The open record row lost a cell');
        check(!clipped.cards || clipped.outcomeLabel.trim() === '"Outcome "', 'The outcome label is missing from the card');
        check(clipped.outside === 0 && !clipped.scrolls, 'A cell of the open record row is clipped at ${width}px');
      `)
    }
    browser(`
      const layouts = await page.eval(() => {
        const sheet = [...document.styleSheets].find(sheet => sheet.ownerNode?.tagName === 'STYLE');
        const index = sheet.cssRules.length;
        return [879.5, 880].map(width => {
          sheet.insertRule('.audit-list { width: ' + width + 'px !important; box-sizing: content-box !important; }', index);
          const layout = getComputedStyle(document.querySelector('.audit-list tbody tr')).display;
          sheet.deleteRule(index);
          return layout;
        });
      });
      check(layouts[0] === 'flex' && layouts[1] === 'table-row', 'Audit layout changed at the wrong list width');
    `)
  } finally { chrome(['resize', '1280', '900']) }
})

test('navigation exposes contextual help and one sign-out on every admin screen at desktop and narrow widths', () => {
  for (const width of [1280, 420]) {
    chrome(['resize', String(width), '900'])
    browser(`
    for (const path of ['/admin', '/admin/users', '/admin/users/synthetic-ordinary', '/admin/roles', '/admin/roles/synthetic-role', '/admin/tools', '/admin/credentials', '/admin/tools/falcon-axi', '/admin/tools/vectra-axi', '/admin/tools/az-axi', '/admin/tools/mg-axi', '/admin/tools/ldap-axi', '/admin/audit', '/account', '/password', '/reauth']) {
      await page.open(base + path);
      await page.click('.page-help summary');
      check(await page.eval(() => document.querySelector('.page-help').open), 'Help did not open on ' + path);
      if (await page.eval(() => Boolean(document.querySelector('.account-menu')))) await openAccountMenu();
      check(await page.eval(() => [...document.querySelectorAll('form[action="/logout"]')].filter(form => form.getClientRects().length > 0).length === 1), 'Sign-out is missing or duplicated on ' + path);
      check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'Horizontal overflow on ' + path);
      // Interstitials use the auth card, which names the signed-in person beside its sign-out link.
      check(await page.eval(() => [...document.querySelectorAll('.account-menu summary, form.auth-foot[action="/logout"]')].some(element => element.getClientRects().length > 0 && (element.textContent.includes('Password') || element.textContent.includes('Synthetic User')))), 'Missing signed-in identity on ' + path);
    }
    await page.open(base + '/admin');
    const menu = await openAccountMenu();
    await page.click(menu + ' a[href="/account"]');
    await page.wait('a[href="/password"]');
    check(await page.eval(() => location.pathname === '/account'), 'Account navigation failed');
    `)
  }
})

const toolCredentials: {
  tool: string
  fields: Record<string, string>
  secret: string
  settings: Record<string, unknown>
}[] = [
  { tool: 'falcon-axi', fields: { clientId: 'synthetic-client', clientSecret: 'CANARY-falcon-secret', region: 'us-1' }, secret: 'clientSecret', settings: {} },
  { tool: 'vectra-axi', fields: { kind: 'qux', apiVersion: '2.5', origin: 'https://appliance.example', auth: 'token', token: 'CANARY-vectra-token' }, secret: 'token', settings: { writes: { allowWrites: true, operations: ['notes.set'] } } },
  { tool: 'az-axi', fields: { tenantId: '11111111-1111-4111-8111-111111111111', clientId: '22222222-2222-4222-8222-222222222222', auth: 'secret', clientSecret: 'CANARY-azure-secret' }, secret: 'clientSecret', settings: { description: 'Synthetic settings' } },
  { tool: 'mg-axi', fields: { mode: 'application', tenantId: '11111111-1111-4111-8111-111111111111', clientId: '22222222-2222-4222-8222-222222222222', auth: 'client-secret', clientSecret: 'CANARY-graph-secret' }, secret: 'clientSecret', settings: { preview: true } },
  { tool: 'ldap-axi', fields: { url: 'ldaps://directory.example', auth: 'simple', bindDn: 'cn=reader,dc=example', bindPassword: 'CANARY-ldap-password' }, secret: 'bindPassword', settings: {} },
]

test('certificate inspection reviews the saved endpoint and trusts it in one confirmation', () => {
  chrome(['resize', '420', '900'])
  browser(`
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-certificate-review' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-test-result]:not(:empty)');
    await page.wait('[data-inspect-certificate]:not([hidden])');
    await page.click('[data-inspect-certificate] button');
    await page.wait('#certificate-inspection[open]');
    check(await page.eval(() => document.querySelector('[data-certificate-details]').innerText.includes('Hostname: localhost')), 'Saved hostname missing');
    check(await page.eval(() => {
      const details = document.querySelector('[data-certificate-details]').innerText;
      return details.includes('Leaf expires: ' + ${JSON.stringify(new Date(new X509Certificate(fixture.certificatePem).validTo).toISOString())})
        && /Trust anchor expires: \\d{4}-\\d{2}-\\d{2}T/.test(details);
    }), 'Leaf or trust anchor expiry missing');
    check(await page.eval(() => {
      const warnings = [...document.querySelectorAll('[data-certificate-details] [role=alert]')].map(node => node.textContent);
      return warnings.some(text => text.startsWith('Leaf expires within seven days'))
        && warnings.some(text => text.startsWith('Trust anchor expires within seven days'));
    }), 'Short-lived leaf or anchor warning missing');
    check(await page.eval(() => document.querySelector('[data-certificate-details] input[readonly]').value) === ${JSON.stringify(new X509Certificate(fixture.certificatePem).fingerprint256)}, 'Incorrect full fingerprint');
    check(await page.eval(() => document.querySelector('#certificate-inspection').innerText.includes('interception')), 'Network-path warning missing');
    check(await page.eval(() => document.querySelector('[data-trust-certificate] [name=mode]').value === 'ca'), 'CA trust is not the default');
    check(await page.eval(() => !document.querySelector('[data-trust-certificate] option[value=pin]').disabled), 'Strict pinning is unavailable');
    check(await page.eval(() => document.querySelector('#certificate-inspection').scrollWidth <= document.querySelector('#certificate-inspection').clientWidth), 'Certificate dialog overflows the narrow screen');
    await page.click('[data-trust-certificate] button');
    check(await page.eval(() => document.querySelector('#certificate-inspection').open), 'Trust saved without fingerprint confirmation');
    await page.click('[name=confirmedFingerprint]');
    await page.click('[data-trust-certificate] button');
    await page.wait('form[data-method=DELETE][action$="/certificates"]');
    await page.eval(async () => {
      // The reloaded form can appear before the stylesheet finishes loading.
      if (document.readyState !== 'complete') await new Promise(resolve => window.addEventListener('load', resolve, { once: true }));
    });
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'Trusted fingerprint overflows the narrow screen');
    check(await page.eval(() => !document.querySelector('#confirmation[open]')), 'Trust requires an extra confirmation');
    check(await page.eval(async () => {
      const result = await (await fetch('/v1/admin/tools/vectra-axi/instances/default/certificates')).json();
      const audit = await (await fetch('/v1/admin/audit?event=admin-change')).json();
      return result.certificates.length === 1 && result.certificates[0].mode === 'ca' && audit.records.some(row => row.action === 'trust-certificate' && row.target_id === result.certificates[0].certificate.fingerprint);
    }), 'Trust or fingerprint audit missing');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent === 'Connected'), 'Automatic credential test did not connect after trust');
    await page.eval(async () => {
      const response = await fetch('/test/trust-ca', { method: 'POST' });
      if (!response.ok) throw new Error('Could not install the fixture CA');
    });
    await page.click('[data-inspect-certificate] button');
    await page.wait('#certificate-inspection[open]');
    check(await page.eval(() => document.querySelector('[data-certificate-details]').textContent.includes('No trust is needed')), 'Default trust was not explained');
    check(await page.eval(() => !document.querySelector('[data-trust-certificate]')), 'Already verified endpoint offers trust');
    await page.click('[data-close-certificate]');
    await page.click('form[data-method=DELETE][action$="/certificates"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-inspect-certificate][hidden]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('No certificates trusted')), 'Removed trust remains displayed');
  `)
})

test(graphCertificateRotation, () => {
  browser(`
    const firstFingerprint = ${JSON.stringify(new X509Certificate(fixture.certificatePem).fingerprint256)};
    const inspectGraph = async fingerprint => {
      await page.eval(() => {
        const select = document.querySelector('[name=endpointIndex]');
        const option = [...select.options].find(option => option.textContent === 'graph.microsoft.com');
        if (!option || option.disabled) throw new Error('The saved Graph endpoint is unavailable');
        select.value = option.value;
        select.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await page.click('[data-inspect-certificate] button');
      await page.wait('#certificate-inspection[open]');
      check(await page.eval(() => document.querySelector('[data-certificate-details]').innerText.includes('Hostname: graph.microsoft.com')), 'Inspection used the wrong saved endpoint');
      check(await page.eval(() => document.querySelector('[data-certificate-details] input[readonly]').value) === fingerprint, 'Inspection showed the wrong leaf fingerprint');
    };
    const confirmPin = async label => {
      check(await page.eval(() => document.querySelector('[data-trust-certificate] button').textContent) === label, 'Unexpected trust action');
      await page.click('[name=confirmedFingerprint]');
      await page.click('[data-trust-certificate] button');
      await page.wait('#certificate-inspection:not([open])');
      await page.wait('[data-test-result]:not(:empty)');
      check(await page.eval(() => document.querySelector('[data-test-result]').textContent) === 'Connected', 'Connection retest failed after saving the pin');
    };
    const savedPin = async fingerprint => {
      const certificates = await page.eval(async () => {
        const response = await fetch('/v1/admin/tools/mg-axi/instances/default/certificates');
        return (await response.json()).certificates;
      });
      check(certificates.length === 1 && certificates[0].endpoint === 'https://graph.microsoft.com/'
        && certificates[0].mode === 'pin' && certificates[0].leafFingerprint === fingerprint, 'Expected one strict pin for the selected Graph leaf');
    };
    await createInstance('mg-axi', { mode: 'application', tenantId: '11111111-1111-4111-8111-111111111111',
      clientId: '22222222-2222-4222-8222-222222222222', auth: 'client-secret', clientSecret: 'CANARY-graph-pin' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-inspect-certificate]:not([hidden])');
    await inspectGraph(firstFingerprint);
    await page.eval(() => {
      const mode = document.querySelector('#certificate-trust-mode');
      if (mode.querySelector('option[value=pin]').disabled) throw new Error('Strict pinning is unavailable');
      mode.value = 'pin';
      mode.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await confirmPin('Trust this certificate');
    await savedPin(firstFingerprint);
    const rotated = await page.eval(async () => (await (await fetch('/test/rotate-graph-certificate', { method: 'POST' })).json()).fingerprint);
    check(rotated !== firstFingerprint, 'The fake upstream did not rotate its certificate');
    await inspectGraph(rotated);
    check(await page.eval(() => document.querySelector('#certificate-trust-mode').value === 'pin'
      && document.querySelector('#certificate-trust-mode option[value=ca]').disabled), 'Replacement offered a change of trust mode');
    await confirmPin('Replace trusted certificate');
    await savedPin(rotated);
  `)
})

test('a rejected trust reports inside the certificate dialog and keeps it open', () => {
  browser(`
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-rejected' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-inspect-certificate]:not([hidden])');
    await page.click('[data-inspect-certificate] button');
    await page.wait('#certificate-inspection[open]');
    await page.eval(() => {
      const original = window.fetch.bind(window);
      window.fetch = async (url, options) => String(url).endsWith('/certificates/trust')
        ? Response.json({ error: { code: 'INVALID_INPUT', source: 'artium-axi', requestId: 'synthetic-request', message: 'Synthetic rejection.', next: 'Inspect the certificate again.' } }, { status: 400 })
        : original(url, options);
    });
    await page.click('[name=confirmedFingerprint]');
    await page.click('[data-trust-certificate] button');
    await page.wait('#certificate-inspection [role=alert]:focus');
    check(await page.eval(() => document.activeElement.textContent) === 'Synthetic rejection. Inspect the certificate again. (INVALID_INPUT)', 'Trust rejection missing from the certificate dialog');
    check(await page.eval(() => document.querySelector('#certificate-inspection').open), 'Trust rejection closed the dialog');
    check(await page.eval(() => ![...document.querySelectorAll('.astryx-toast')].some(toast => toast.textContent.includes('Synthetic rejection'))), 'Trust rejection used a toast');
  `)
})

test('certificate inspection offers the certificate name for an IP endpoint and saves it', async () => {
  browser(`
    await createInstance('technitium-axi', { origin: base.replace('localhost', '127.0.0.1'), auth: 'token', tokenKind: 'api', token: 'CANARY-name' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-inspect-certificate]:not([hidden])');
    await page.click('[data-inspect-certificate] button');
    await page.wait('#certificate-inspection[open]');
    check(await page.eval(() => document.querySelector('[data-use-certificate-name]').textContent) === 'Use localhost as the name and keep connecting to 127.0.0.1', 'Certificate name offer missing');
    await page.click('[data-use-certificate-name]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => !document.querySelector('#certificate-inspection[open]')), 'Certificate dialog stayed open after the name change');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/technitium-axi'))).json() as { stored: { origin: string, tlsServerName?: string } }
  assert.equal(stored.tlsServerName, 'localhost')
  assert.equal(new URL(stored.origin).hostname, '127.0.0.1')
})

test('trust automatically tests credentials and displays the exact failure', () => {
  browser(`
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-invalid' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-inspect-certificate]:not([hidden])');
    await page.click('[data-inspect-certificate] button');
    await page.wait('#certificate-inspection[open]');
    await page.click('[name=confirmedFingerprint]');
    await page.click('[data-trust-certificate] button');
    await page.wait('form[data-method=DELETE][action$="/certificates"]');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent.includes('The tool exited unsuccessfully.')), 'Exact test failure missing');
    check(await page.eval(() => document.querySelector('[data-check-diagnostic]').textContent.includes('tool run') && !document.querySelector('[data-check-diagnostic]').textContent.includes('Tool exited with status 1.')), 'Structured tool failure missing');
  `)
})

for (const [failure, expected] of [
  ['network', 'Connection test: Could not reach the artium admin server.'],
  ['parse', 'Connection test: response was not valid JSON. HTTP 200.'],
  ['structured', 'Connection test: HTTP 503. The tool exited unsuccessfully. (TOOL_FAILED). Failed step: token acquisition. Code: EHOSTUNREACH. Transport: EHOSTUNREACH. Provider: AADSTS7000222. Upstream HTTP 503.'],
]) test('automatic retest reports a safe ' + failure + ' detail', () => {
  browser(`
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-valid' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-inspect-certificate]:not([hidden])');
    await page.click('[data-inspect-certificate] button');
    await page.wait('#certificate-inspection[open]');
    await page.click('[name=confirmedFingerprint]');
    await page.eval(() => {
      const original = window.fetch.bind(window);
      window.fetch = async (...args) => {
        if (String(args[0]).endsWith('/test')) {
          ${failure === 'network' ? "throw new TypeError('Échec réseau CANARY-private-value', { cause: { code: 'ECONNREFUSED' } });" : failure === 'structured'
            ? "return Response.json({ error: { code: 'TOOL_FAILED', message: 'CANARY-private-value', diagnostic: { stage: 'token acquisition', toolCode: 'EHOSTUNREACH', transportCode: 'EHOSTUNREACH', providerCode: 'AADSTS7000222', upstreamStatus: 503, message: 'CANARY-private-value' } } }, { status: 503 });"
            : "return new Response('CANARY-private-value', { status: 200 });"}
        }
        return original(...args);
      };
    });
    await page.click('[data-trust-certificate] button');
    await page.wait('form[data-method=DELETE][action$="/certificates"]');
    await page.wait('[data-test-result]:not(:empty)');
    const message = await page.eval(() => document.querySelector('[data-test-result]').textContent);
    check(message.startsWith('${expected}'), 'Missing safe failure category: ' + message);
    check(!message.includes('CANARY-private-value'), 'Client failure exposed response or exception text');
  `)
})

test('disabled tool retains cached test outcomes after reloading the instance', () => {
  browser(`
    await page.open(base + '/admin/tools/vectra-axi');
    check(await page.eval(() => document.querySelector('form:has([name=enabled]) [role=switch]').getAttribute('aria-checked') === 'false'), 'Tool must start disabled');
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-cached-test' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-check-failure]:not([hidden]) [data-check-error]:not(:empty)');
    const error = await page.eval(() => document.querySelector('[data-check-error]').textContent);
    check(error === 'UPSTREAM_TLS_FAILED', 'Loopback fixture must fail on its untrusted certificate');
    const diagnostic = await page.eval(() => document.querySelector('[data-check-diagnostic]').textContent.trim());
    check(diagnostic.length > 0, 'Failure must explain the error');
    await openInstance('vectra-axi');
    check(await page.eval(() => !document.querySelector('[data-check-failure]').hidden), 'Cached failure callout hidden after navigation');
    check(await page.eval(() => document.querySelector('[data-check-diagnostic]').textContent.trim()) === diagnostic, 'Cached diagnostic changed');
    check(await page.eval(() => document.querySelector('[data-check-summary]').textContent.trim().length > 0), 'Cached failure explanation missing');
    check(await page.eval(() => document.querySelector('[data-check-error]').textContent) === error, 'Cached failure category changed');
    check(await page.eval(() => document.querySelector('[data-tool-state]').textContent.includes('Failing')), 'Detail badge lost the failure');
    check(await page.eval(() => document.querySelector('[data-test-checklist]').textContent.includes('Failing:')), 'Setup lost the failed outcome');
    check(await page.eval(async () => (await (await fetch('/v1/admin/tools/vectra-axi')).json()).enabled === false), 'Testing enabled the tool');
    await page.open(base + '/admin/tools/vectra-axi');
    await page.wait('tbody a[href="/admin/tools/vectra-axi/instances/default"]');
    check(await page.eval(() => document.querySelector('tbody').textContent.includes('Failing')), 'Instances tab lost the failed outcome');
    await page.open(base + '/admin/tools');
    await page.wait('tbody a[href="/admin/tools/vectra-axi"]');
    check(await page.eval(() => document.querySelector('tbody a[href="/admin/tools/vectra-axi"]').closest('tr').querySelector('[data-label=State]').textContent.includes('Failing')), 'List lost the failed outcome');
    await page.open(base + '/admin/tools?show=attention');
    await page.wait('tbody a[href="/admin/tools/vectra-axi"]');
    check(await page.eval(() => document.querySelector('tbody a[href="/admin/tools/vectra-axi"]').closest('tr').querySelector('[data-label=State]').textContent.includes('Failing')), 'Needs attention lost the failed disabled tool');
    await page.eval(async () => {
      const response = await fetch('/test/trust-ca', { method: 'POST' });
      if (!response.ok) throw new Error('Could not install the fixture CA');
    });
    await openInstance('vectra-axi');
    await page.wait('[data-inspect-certificate]:not([hidden])');
    await page.click('form[data-test-tool] button');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent === 'Test passed.'), 'Loopback test did not pass after trust');
    check(await page.eval(() => document.querySelector('[data-inspect-certificate]').hidden), 'The passing test retained the cached certificate offer');
    await openInstance('vectra-axi');
    check(await page.eval(() => document.querySelector('[data-tool-state]').textContent.includes('Healthy')), 'Detail lost the successful outcome');
    check(await page.eval(() => document.querySelector('[data-check-failure]').hidden), 'Successful test retained the failure callout');
    check(await page.eval(() => document.querySelector('[data-test-checklist]').textContent.includes('Passed')), 'Setup lost the successful outcome');
    check(await page.eval(async () => (await (await fetch('/v1/admin/tools/vectra-axi')).json()).enabled === false), 'Successful test enabled the tool');
    await page.open(base + '/admin/tools');
    await page.wait('tbody a[href="/admin/tools/vectra-axi"]');
    check(await page.eval(() => document.querySelector('tbody a[href="/admin/tools/vectra-axi"]').closest('tr').querySelector('[data-label=State]').textContent.includes('Healthy')), 'List lost the successful outcome');
  `)
})

test('retesting replaces a failed result with a passing one without reloading', () => {
  browser(`
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-retest' });
    check(await page.eval(() => document.querySelector('[data-inspect-certificate]').hidden), 'Certificate inspection was offered before any failure');
    await page.click('form[data-test-tool] button');
    await page.wait('[data-check-failure]:not([hidden]) [data-check-error]:not(:empty)');
    check(await page.eval(() =>
      document.querySelector('[data-test-result]').textContent === 'Test failed.' &&
      document.querySelector('[data-tool-state]').textContent === 'Failing' &&
      document.querySelector('[data-test-checklist]').textContent.includes('Failing: UPSTREAM_TLS_FAILED') &&
      document.querySelector('[data-test-checklist]').classList.contains('fail') &&
      document.querySelector('[data-check-summary]').textContent === 'The upstream certificate could not be verified. Ask an administrator to check the host, certificate chain and trusted CA configuration.' &&
      !document.querySelector('[data-inspect-certificate]').hidden &&
      document.querySelector('[data-inspect-certificate]').parentElement.textContent.includes('Compare the fingerprint with the one the appliance shows before trusting.')
    ), 'The failed result was not rendered');
    await page.wait('form[data-test-tool] button:not([disabled])');
    await page.fill('[data-profile-field=token]', 'CANARY-unsaved-retest-draft');
    await page.eval(async () => {
      const response = await fetch('/test/trust-ca', { method: 'POST' });
      if (!response.ok) throw new Error('Could not install the fixture CA');
    });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-check-failure][hidden]');
    check(await page.eval(() =>
      document.querySelector('[data-test-result]').textContent === 'Test passed.' &&
      document.querySelector('[data-tool-state]').textContent === 'Healthy' &&
      document.querySelector('[data-test-checklist]').textContent.includes('Passed') &&
      document.querySelector('[data-test-checklist] [data-step-state]').textContent === 'Done: ' &&
      document.querySelector('[data-test-checklist]').classList.contains('done') &&
      document.querySelector('[data-inspect-certificate]').hidden &&
      document.querySelector('[data-inspect-certificate]').parentElement.textContent.includes('Inspection is offered after a connection test fails with a certificate error.')
    ), 'The retest did not replace the failed result');
    check(await page.eval(() => document.querySelector('[data-profile-field=token]').value === 'CANARY-unsaved-retest-draft'), 'The retest lost the unsaved credential draft');
  `)
})

for (const reopen of [false, true]) {
  test('a rejected retest preserves certificate inspection after a ' + (reopen ? 'reopened' : 'live') + ' TLS failure', () => {
    browser(`
      ${waitForTime}
      await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-retest' });
      await page.click('form[data-test-tool] button');
      await page.wait('[data-inspect-certificate]:not([hidden])');
      await page.wait('form[data-test-tool] button:not([disabled])');
      if (${reopen}) await openInstance('vectra-axi');
      await page.eval(() => {
        const original = window.fetch.bind(window);
        window.fetch = async (url, options) => new URL(url, location.href).pathname === '/v1/admin/tools/vectra-axi/instances/default/test'
          ? Response.json({ error: { code: 'TOO_MANY_CALLS', source: 'artium-axi', requestId: 'synthetic-request',
            message: 'The concurrent call limit was reached.', next: 'Wait for an active call to finish.',
            diagnostic: { stage: 'configuration', message: 'Details unavailable.', checkedAt: 1700000000000, credentialRevision: 1 } } }, { status: 429 })
          : original(url, options);
      });
      await page.click('form[data-test-tool] button');
      await waitForTime('[data-check-time] time', '2023-11-14T22:13:20.000Z');
      check(await page.eval(() => {
        const inspect = document.querySelector('[data-inspect-certificate]');
        return document.querySelector('[data-check-error]').textContent === 'TOO_MANY_CALLS' && !inspect.hidden &&
          inspect.parentElement.textContent.includes('Compare the fingerprint with the one the appliance shows before trusting.');
      }), 'The rejected attempt did not report the error and preserve certificate inspection');
    `)
  })
}

test('a connection test revision conflict offers to reload the latest instance', () => {
  browser(`
    await createInstance('falcon-axi', falconValue);
    await page.eval(() => {
      const original = window.fetch.bind(window);
      window.fetch = async (url, options) => new URL(url, location.href).pathname === '/v1/admin/tools/falcon-axi/instances/default/test'
        ? Response.json({ error: { code: 'REVISION_CONFLICT', source: 'artium-axi', requestId: 'synthetic-request',
          message: 'The record changed since it was read.', next: 'Read the current record revision and retry your edit.' } }, { status: 409 })
        : original(url, options);
    });
    await page.click('form[data-test-tool] button');
    await page.wait('.astryx-toast[data-type=error]');
    check(await page.eval(() => {
      const toast = document.querySelector('.astryx-toast[data-type=error]');
      return toast.textContent.includes('(REVISION_CONFLICT)') && [...toast.querySelectorAll('button')].some(button => button.textContent === 'Reload latest');
    }), 'Connection test conflict did not offer to reload the latest instance');
  `)
})

for (const action of ['save', 'test', 'trust']) {
  test('credential diagnostics retain the current ' + action + ' response over cached health', () => {
    browser(`
      ${waitForTime}
      const action = ${JSON.stringify(action)};
      await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-cached-test' });
      if (action === 'trust') {
        await page.click('form[data-test-tool] button');
        await page.wait('[data-inspect-certificate]:not([hidden])');
        await page.click('[data-inspect-certificate] button');
        await page.wait('#certificate-inspection[open]');
        await page.click('[name=confirmedFingerprint]');
      }
      await page.eval(() => {
        const original = window.fetch.bind(window);
        window.fetch = async (url, options) => {
          if (new URL(url, location.href).pathname !== '/v1/admin/tools/vectra-axi/instances/default/test') return original(url, options);
          if (${action === 'trust'} && new Headers(options.headers).get('X-Artium-Retest') !== '1') throw new Error('Missing certificate retest header');
          const response = await original(url, options);
          const cached = await response.json();
          if (${action === 'trust'}) {
            if (!response.ok || cached.status !== 'ok') throw new Error('Expected a cached loopback success');
            return Response.json({ ...cached, checkedAt: 1700000000000 });
          }
          if (cached.error?.code !== 'UPSTREAM_TLS_FAILED' || !cached.error.diagnostic?.checkedAt) throw new Error('Expected a cached loopback TLS failure');
          return Response.json({ error: { code: 'TOO_MANY_CALLS', message: 'A check is already running.', next: 'Try again later.',
            diagnostic: { stage: 'configuration', message: 'This credential check was not admitted.', checkedAt: 1700000000000,
              credentialRevision: 1 } } }, { status: 429 });
        };
      });
      if (action === 'save') {
        await page.click('form[data-save-tool] button');
        await page.wait('#confirmation[open]');
        await page.click('#confirmation button[value=confirmed]');
      } else if (action === 'test') {
        await page.click('form[data-test-tool] button');
      } else {
        await page.click('[data-trust-certificate] button');
        await page.wait('form[data-method=DELETE][action$="/certificates"]');
      }
      await waitForTime('[data-check-time] time', '2023-11-14T22:13:20.000Z');
      if (action === 'trust') {
        check(await page.eval(() => document.querySelector('[data-test-result]').textContent === 'Connected'), 'Automatic credential test did not connect after trust');
      } else {
        check(await page.eval(() => document.querySelector('[data-check-diagnostic]').textContent === 'configuration'), 'Current test diagnostic was replaced');
        check(await page.eval(() => document.querySelector('[data-check-error]').textContent === 'TOO_MANY_CALLS'), 'Current test category was replaced');
        check(await page.eval(() => document.querySelector('[data-test-checklist] [data-step-state]').textContent === 'Failed: '), 'Failed test marked the checklist complete');
        check(await page.eval(() => !document.querySelector('[data-check-failure]').hidden), 'Failure callout hidden');
      }
    `)
  })
}

for (const action of ['save', 'test']) {
  for (const outcome of ['redirect', 'html', 'invalid-health', 'ok']) {
    test(action + ' credential test validates ' + outcome + ' response', () => {
      browser(`
        await createInstance('falcon-axi', falconValue);
        await page.wait('[data-credential-editor]');
        await page.eval(() => {
          const original = window.fetch.bind(window);
          window.fetch = async (url, options) => {
            if (new URL(url, location.href).pathname !== '/v1/admin/tools/falcon-axi/instances/default/test') return original(url, options);
            const outcome = ${JSON.stringify(outcome)};
            if (outcome === 'redirect') {
              // Revoke without clearing cookies so the test request receives a browser redirect.
              const account = new DOMParser().parseFromString(await (await original('/account')).text(), 'text/html');
              const revoked = await original('/v1/account/sessions/revoke', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ _csrf: document.querySelector('form[data-test-tool] [name=_csrf]').value,
                  _confirm: account.querySelector('form[action="/v1/account/sessions/revoke"]').dataset.confirmToken }) });
              if (!revoked.ok) throw new Error('Could not revoke the browser session');
              const response = await original(url, options);
              if (!response.redirected) throw new Error('Expected a browser sign-in redirect');
              return response;
            }
            if (outcome === 'html') return new Response('<html>Sign in</html>', { headers: { 'Content-Type': 'text/html' } });
            return Response.json(outcome === 'ok'
              ? { status: 'ok', checkedAt: Date.now(), credentialRevision: 1, errorCode: null }
              : { status: 'unknown', checkedAt: null, credentialRevision: null, errorCode: null });
          };
        });
        if (${JSON.stringify(action)} === 'save') {
          await page.fill('[data-profile-field="clientId"]', 'CANARY-falcon-client');
          await page.fill('[data-profile-field="clientSecret"]', 'CANARY-falcon-secret');
          await page.fill('[data-profile-field="region"]', 'us-1');
          await page.click('form[data-save-tool] button');
          await page.wait('#confirmation[open]');
          await page.click('#confirmation button[value=confirmed]');
        } else {
          await page.click('form[data-test-tool] button');
        }
        if (${JSON.stringify(outcome)} === 'redirect') {
          await page.wait('form[action="/login"]');
          check(await page.eval(() => sessionStorage.getItem('credential-test:/admin/tools/falcon-axi/instances/default') === null), 'Redirect retained a success result');
        } else if (${JSON.stringify(action)} === 'save') {
          await page.wait('[data-test-result]:not(:empty)');
          const expected = ${JSON.stringify(outcome === 'ok' ? 'Saved. Test passed.' : 'Saved. Test could not complete. Run Test connection again.')};
          check(await page.eval(() => document.querySelector('[data-test-result]').textContent) === expected, 'Incorrect save-and-test result');
        } else if (${JSON.stringify(outcome)} === 'ok') {
          await page.wait('[data-test-result]:not(:empty)');
          check(await page.eval(() => document.querySelector('[data-test-result]').textContent === 'Test passed.'), 'Valid health was rejected');
        } else {
          await page.wait('.astryx-toast[data-type=error]');
          check(await page.eval(() => document.querySelector('[data-test-result]').textContent === ''), 'Invalid health reported success');
        }
      `);
    });
  }
}

for (const delayed of [false, true]) test(delayed ? credentialEditorWithLateHydration : 'Graph federated authentication hides incompatible fields before entering a token', () => {
  browser(`
    await page.open(base + '/admin/tools/mg-axi?sheet=add-instance');
    if (${delayed}) {
      check(await page.eval(() => document.querySelector('[data-profile-field=mode]').matches(':disabled')
        && document.querySelector('[data-profile-field=auth]').matches(':disabled')), 'The credential editor accepted selections before hydration');
      await resumeHydration();
    }
    await page.wait('#sheet-add-instance:modal select[data-profile-field=mode]:enabled');
    await page.eval(() => document.querySelector('select[data-profile-field=mode]').focus());
    await page.press('End');
    await page.wait('#sheet-add-instance:modal select[data-profile-field=auth]:enabled');
    await page.eval(() => document.querySelector('select[data-profile-field=auth]').focus());
    await page.press('Home');
    await page.press('ArrowDown');
    await page.wait('[data-profile-field=thumbprintSha256]:enabled[required]');
    await page.press('End');
    await page.wait('[data-profile-field=token]:enabled[required]');
    check(await page.eval(() => {
      const token = document.querySelector('[data-profile-field=token]');
      return token.value === '' && token.checkVisibility();
    }), 'Federated token must be available and required while blank');
    for (const name of ['privateKey', 'clientSecret', 'thumbprintSha256']) {
      check(await page.eval('(() => { const input = document.querySelector(' + JSON.stringify('[data-profile-field=' + name + ']') + '); return input.disabled && input.closest("[data-credential-field]").hidden; })()'), name + ' remained visible or enabled');
    }
  `)
})

for (const entry of toolCredentials) test(entry.tool + ' guided credential save keeps secrets and native settings and tests inline', async () => {
  browser(`
    await page.open(base + '/admin/tools');
    await page.click('tbody a[href="/admin/tools/${entry.tool}"]');
    await page.wait('[data-credential-editor]');
    check(await page.eval(() => ['Instances', 'Write permissions', 'Access', 'Advanced'].every(tab => [...document.querySelectorAll('nav[aria-label="Tool sections"] a')].some(link => link.textContent.includes(tab)))), 'Tool tabs missing');
    await page.open(base + '/admin/tools/${entry.tool}?tab=advanced');
    await page.fill('[name=nativeSettings]', ${JSON.stringify(JSON.stringify(entry.settings))});
    await page.click('form:has([name=nativeSettings]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has([name=nativeSettings]) [name=expectedRevision][value="2"]');
    await addInstance('${entry.tool}');
    await page.wait('form[data-save-tool] [name=expectedToolRevision][value="2"]');
    const fields = ${JSON.stringify(entry.fields)};
    for (const [name, value] of Object.entries(fields)) {
      const selector = '[data-profile-field="' + name + '"]';
      if (await page.eval('(() => document.querySelector(' + JSON.stringify(selector) + ').tagName === "SELECT")()')) {
        await page.eval('(() => { const input = document.querySelector(' + JSON.stringify(selector) + '); input.value = ' + JSON.stringify(JSON.stringify(value)) + '; input.dispatchEvent(new Event("change", { bubbles: true })); })()');
      } else await page.fill(selector, String(value));
    }
    check(await page.eval(() => document.querySelector('[data-save-and-test]').checked), 'Test after saving is not on by default');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => location.pathname === '/admin/tools/${entry.tool}' &&
      document.querySelector('[data-test-result]').textContent === 'Saved. Test passed.'), 'The tool page did not restore the successful connection test');
    check(await page.eval(async () => {
      const response = await fetch('/v1/admin/audit?event=credential-test&tool=${entry.tool}&instance=default');
      const { records } = await response.json();
      return records.some(record => record.event === 'credential-test' && record.tool === '${entry.tool}' &&
        record.instance === 'default' && record.credential_revision === 1 && record.outcome === 'success');
    }), 'Add instance did not run a successful explicit credential test');
    await openInstance('${entry.tool}');
    check(await page.eval(() => document.querySelector('[data-profile-field="${entry.secret}"]').value === ''), 'Stored secret was displayed');
    await page.click('[data-save-and-test]');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[data-profile-field="${entry.secret}"]').value === ''), 'Retained secret was displayed');
    await page.open(base + '/admin/tools/${entry.tool}?tab=advanced');
    await page.fill('[name=nativeSettings]', ${JSON.stringify(JSON.stringify(entry.settings))});
    await page.click('form:has([name=nativeSettings]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has([name=nativeSettings]) [name=expectedRevision][value="3"]');
  `)
  const response = await fetch(fixture.clock.replace('/test/clock', '/test/tools/' + entry.tool))
  const { stored } = await response.json() as { stored: Record<string, unknown> }
  assert.equal(stored[entry.secret], entry.fields[entry.secret])
  browser(`check(await page.eval(() => JSON.stringify(JSON.parse(document.querySelector('[name=nativeSettings]').value))) === ${JSON.stringify(JSON.stringify(entry.settings))}, 'Credential save changed native settings');`)
})

for (const saveAndTest of [false, true]) {
test('credential save' + (saveAndTest ? ' and test' : '') + ' shows normalization notices and canonical public values after reload', () => {
  browser(`
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: 'https://appliance.example', auth: 'token', token: 'CANARY-initial-token' });
    await page.eval(() => {
      const original = window.fetch.bind(window);
      window.fetch = async (url, options) => {
        if (new URL(url, location.href).pathname !== '/v1/admin/tools/vectra-axi/instances/default/test') return original(url, options);
        return Response.json({ error: { code: 'UPSTREAM_NETWORK_FAILED', message: 'The upstream service could not be reached.',
          next: 'Check the diagnostic host and stage.', diagnostic: { stage: 'DNS', host: 'appliance.example',
            message: 'Synthetic DNS failure.', checkedAt: 1700000000000, credentialRevision: 1 } } }, { status: 503 });
      };
    });
    for (const [name, value] of Object.entries({ kind: 'qux', apiVersion: '2.5', auth: 'token' })) {
      await page.eval('(() => { const input = document.querySelector(' + JSON.stringify('[data-profile-field="' + name + '"]') + '); input.value = ' + JSON.stringify(JSON.stringify(value)) + '; input.dispatchEvent(new Event("change", { bubbles: true })); })()');
    }
    await page.fill('[data-profile-field=origin]', 'https://Appliance.Example:443/');
    await page.fill('[data-profile-field=token]', ' CANARY-normalized-token ');
    if (!${saveAndTest}) await page.click('[data-save-and-test]');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=origin]').value === 'https://appliance.example'), 'Stored canonical origin missing');
    check(await page.eval(() => document.querySelector('[data-profile-field=token]').value === ''), 'Stored secret was displayed');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent.includes('origin: canonicalized format.')), 'Origin normalization notice missing');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent.includes('token: removed surrounding whitespace.')), 'Secret normalization notice missing');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent.startsWith(${JSON.stringify(saveAndTest ? 'Saved. Test failed.' : 'Saved.')})), 'Save result missing');
    if (${saveAndTest}) check(await page.eval(() => document.querySelector('[data-check-diagnostic]').textContent === 'DNS'), 'Current diagnostic missing');
    check(await page.eval(() => !document.querySelector('[role=main]').innerText.includes('CANARY-normalized-token')), 'Secret appeared in notice');
  `)
})
}

test('LDAP saves the pasted CA PEM after an upload and delivers multi-line secrets unchanged', async () => {
  const savedPem = '-----BEGIN CERTIFICATE-----\nCANARY-stored-ca\n-----END CERTIFICATE-----\n'
  const pem = '-----BEGIN CERTIFICATE-----\nCANARY-first-line\nCANARY-second-line\n-----END CERTIFICATE-----\n'
  const password = 'CANARY-first-line\nCANARY-second-line\n'
  browser(`
    await createInstance('ldap-axi', { url: 'ldaps://directory.example', auth: 'simple', bindDn: 'cn=reader,dc=example', bindPassword: 'CANARY-original', caFile: ${JSON.stringify(savedPem)} });
    await page.click('details:has([data-tls-file="caFile"]) > summary');
    await page.eval(${pemSelection('[data-tls-file="caFile"]', readFileSync(fixture.caFile, 'utf8'))});
    await page.eval(() => {
      const field = document.querySelector('textarea[data-profile-field=caFile]');
      return field.value || new Promise(resolve => field.addEventListener('input', () => resolve(field.value), { once: true }));
    });
    await page.fill('textarea[data-profile-field=caFile]', ${JSON.stringify(pem)});
    await page.fill('textarea[data-profile-field=bindPassword]', ${JSON.stringify(password)});
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent === 'Saved. Test passed.'), 'LDAP test failed: ' + await page.eval(() => document.querySelector('[data-test-result]').textContent));
    await openInstance('ldap-axi');
    check(await page.eval(() => document.querySelector('fieldset pre').textContent === ${JSON.stringify(pem)} &&
      !document.querySelector('fieldset pre').isContentEditable && document.querySelector('textarea[data-profile-field=caFile]').value === ''), 'Saved PEM or separate replacement input was incorrect');
  `)
  const { stored, delivered } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/ldap-axi'))).json() as {
    stored: Record<string, unknown>
    delivered: Record<string, unknown>
  }
  assert.equal(stored.caFile, pem)
  assert.equal(stored.bindPassword, password)
  assert.equal(delivered.caFile, pem)
  assert.equal(delivered.bindPassword, password)
})

for (const tool of ['technitium-axi', 'unifi-axi', 'kubernetes-axi']) for (const edited of [false, true]) test(tool + (edited ? editedOverrides : ' endpoint changes omit untouched certificate overrides'), async () => {
  const certificate = fixture.certificatePem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)![0]
  const tls = { trustedCertificatePem: certificate, peerFingerprintSha256: new X509Certificate(certificate).fingerprint256.replaceAll(':', ''), connectAddress: '127.0.0.1' }
  const value = tool === 'unifi-axi'
    ? { origin: 'https://controller.example', apiKey: 'CANARY-key', tls }
    : tool === 'kubernetes-axi'
      ? { origin: 'https://cluster.example', auth: 'token', token: 'CANARY-token', certificateAuthority: certificate, tlsServerName: 'cluster.example' }
      : { origin: 'https://dns.example', auth: 'token', tokenKind: 'api', token: 'CANARY-token', tlsServerName: 'dns.example' }
  const field = tool === 'unifi-axi' ? 'tls.connectAddress' : 'tlsServerName'
  const savedOverride = tool === 'unifi-axi' ? tls.connectAddress : value.tlsServerName
  browser(`
    await createInstance('${tool}', ${JSON.stringify(value)});
    if (${edited}) await resumeHydration();
    await page.wait('[data-save-and-test]:enabled');
    await page.click('[data-save-and-test]');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[data-profile-field="${field}"]').value === ${JSON.stringify(savedOverride)}), 'Unchanged override was lost');
    if (${edited}) {
      check(await page.eval(() => document.querySelector('[data-profile-field="${field}"]').matches(':disabled')), 'The override accepted edits before hydration');
      await resumeHydration();
      await page.wait('[data-profile-field="${field}"]:enabled');
      await page.fill('[data-profile-field="${field}"]', ${JSON.stringify(tool === 'unifi-axi' ? '127.0.0.2' : 'replacement.example')});
      await page.fill('[data-profile-field="${field}"]', ${JSON.stringify(savedOverride)});
    }
    await page.wait('[data-profile-field=origin]:enabled');
    await page.fill('[data-profile-field=origin]', 'https://replacement.example');
    await page.fill('[data-profile-field=${tool === 'unifi-axi' ? 'apiKey' : 'token'}]', 'CANARY-new-secret');
    ${tool === 'kubernetes-axi' ? `await page.click('details:has([data-profile-field="certificateAuthority"]) summary'); await page.fill('[data-profile-field="certificateAuthority"]', ${JSON.stringify(certificate)});` : ''}
    ${tool === 'unifi-axi' && edited ? `
      await page.click('details:has([data-profile-field="tls.trustedCertificatePem"]) summary');
      await page.fill('[data-profile-field="tls.peerFingerprintSha256"]', ${JSON.stringify(tls.peerFingerprintSha256)});
      await page.eval(() => {
        const pending = new Promise(resolve => { window.finishPemRead = resolve; });
        const read = File.prototype.text;
        File.prototype.text = async function () { await pending; return read.call(this); };
      });
      await page.eval(${pemSelection('[data-tls-file="tls.trustedCertificatePem"]', certificate)});
    ` : ''}
    await page.click('[data-save-and-test]');
    await page.click('form[data-save-tool] button');
    ${tool === 'unifi-axi' && edited ? `await page.wait('html[data-submit-pending]'); await page.eval(() => window.finishPemRead());` : ''}
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="3"]');
    check(await page.eval(() => document.querySelector('[data-profile-field="${field}"]').value === ${JSON.stringify(edited ? savedOverride : '')}), 'Endpoint override was incorrect');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/' + tool))).json() as {
    stored: { origin: string; tls?: unknown; tlsServerName?: string }
  }
  assert.equal(stored.origin, 'https://replacement.example')
  if (tool === 'unifi-axi') assert.deepEqual(stored.tls, edited ? tls : undefined)
  else assert.equal(stored.tlsServerName, edited ? savedOverride : undefined)
})

for (const field of ['certificate', 'fingerprint']) test('UniFi ' + field + ' replacement requires both trust values', async () => {
  const certificate = fixture.certificatePem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)![0]
  const fingerprint = new X509Certificate(certificate).fingerprint256.replaceAll(':', '')
  const tls = { trustedCertificatePem: certificate, peerFingerprintSha256: fingerprint }
  browser(`
    await createInstance('unifi-axi', ${JSON.stringify({ origin: 'https://controller.example', apiKey: 'CANARY-key', tls })});
    await page.click('[data-save-and-test]');
    await page.click('details:has([data-profile-field="tls.trustedCertificatePem"]) summary');
    await page.fill('[data-profile-field="${field === 'certificate' ? 'tls.trustedCertificatePem' : 'tls.peerFingerprintSha256'}"]', ${JSON.stringify(field === 'certificate' ? certificate : fingerprint)});
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('.astryx-toast[data-type=error]');
    check(await page.eval(() => document.querySelector('.astryx-toast[data-type=error]').textContent.includes('Enter the trusted certificate and SHA-256 fingerprint together.')), 'Missing paired trust error');
    await page.fill('[data-profile-field="${field === 'certificate' ? 'tls.peerFingerprintSha256' : 'tls.trustedCertificatePem'}"]', ${JSON.stringify(field === 'certificate' ? fingerprint : certificate)});
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/unifi-axi'))).json() as { stored: { tls: unknown } }
  assert.deepEqual(stored.tls, tls)
})

test('REST admin validates API-key input and preserves a blank secret on edit', async () => {
  browser(`
    await addInstance('rest-axi');
    const sheet = '#sheet-add-instance';
    const field = name => sheet + ' [data-profile-field=' + name + ']';
    const confirm = async submit => {
      await page.click(submit);
      await page.wait('#confirmation[open]');
      await page.click('#confirmation button[value=confirmed]');
    };
    const key = 'CANARY-browser-rest-key';
    const auth = value => JSON.stringify({ type: 'api-key', in: 'header', name: 'X-Service-Key', value });
    check(await page.eval(() => !document.querySelector('#sheet-add-instance [data-save-and-test]')), 'REST create offers a connection test');
    await page.fill(field('baseUrl'), 'https://service.example.test/v1');
    await page.fill(field('auth'), auth(key + String.fromCharCode(10)));
    await page.fill(field('skill'), '# Getting started');
    await page.fill(field('docsUrls'), 'https://service.example.test/docs');
    await page.fill(field('timeoutMs'), '1500');
    await confirm(sheet + ' button[type=submit]');
    await page.wait(sheet + ' [data-sheet-message]:focus');
    check(await page.eval(() => document.activeElement.textContent.includes('auth.value') && !document.activeElement.textContent.includes('CANARY')), 'API-key error did not identify the field safely');
    await page.fill(field('auth'), auth(key));
    await confirm(sheet + ' button[type=submit]');
    await page.wait('a[href="/admin/tools/rest-axi/instances/default"]');
    check(await page.eval(() => !document.querySelector('form[action$="/instances/default/test"]')), 'REST list offers a connection test');
    await openInstance('rest-axi');
    const editor = 'form[data-save-tool]';
    await page.wait(editor + ' [data-profile-field=skill]');
    check(await page.eval(() => {
      const form = document.querySelector('form[data-save-tool]');
      return form.querySelector('[data-profile-field=auth]').value === ''
        && form.querySelector('[data-profile-field=docsUrls]').value === 'https://service.example.test/docs'
        && form.querySelector('[data-profile-field=timeoutMs]').value === '1500'
        && !document.querySelector('form[action$="/instances/default/test"], [data-save-and-test]')
        && !form.outerHTML.includes('CANARY-browser-rest-key');
    }), 'REST detail exposed a credential, lost saved metadata, or offers a connection test');
    await page.fill(editor + ' [data-profile-field=skill]', '# Updated skill');
    await page.fill(editor + ' [data-profile-field=docsUrls]', '');
    await confirm(editor + ' button[type=submit]');
    await page.wait(editor + ' [name=expectedRevision][value="2"]');
    check(await page.eval(() => {
      const form = document.querySelector('form[data-save-tool]');
      return form.querySelector('[data-profile-field=auth]').value === ''
        && form.querySelector('[data-profile-field=skill]').value === '# Updated skill'
        && form.querySelector('[data-profile-field=docsUrls]').value === '';
    }), 'REST edit did not persist the metadata changes with a blank secret field');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/rest-axi'))).json()
  assert.deepEqual(stored.auth, { type: 'api-key', in: 'header', name: 'X-Service-Key', value: 'CANARY-browser-rest-key' })
})

test('UniFi Add instance accepts a typed URL and saves the new instance', async () => {
  browser(`
    await page.open(base + '/admin/tools/unifi-axi');
    await page.wait('a[data-sheet="sheet-add-instance"]');
    await page.click('a[data-sheet="sheet-add-instance"]');
    await page.wait('#sheet-add-instance:modal');
    await page.fill('#sheet-add-instance [name=name]', 'default');
    await page.fill('#sheet-add-instance [data-profile-field="tls.connectAddress"]', '127.0.0.1');
    check(await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=origin]').required), 'URL should remain required when Connect via IP address is set');
    await page.fill('#sheet-add-instance [data-profile-field="tls.connectAddress"]', '');
    await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=origin]').focus());
    await page.type('https://unifi.example');
    check(await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=origin]').value === 'https://unifi.example'), 'Typed URL was not preserved');
    await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=siteId]').focus());
    await page.type('default');
    check(await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=siteId]').value === 'default'), 'Typed Site ID was not preserved');
    await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=apiKey]').focus());
    await page.type('CANARY-typed-unifi-key');
    await page.click('#sheet-add-instance [data-save-and-test]');
    await page.click('#sheet-add-instance button[type=submit]');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('a[href="/admin/tools/unifi-axi/instances/default"]');
    await page.open(base + '/admin/tools/gitea-axi');
    await page.wait('a[data-sheet="sheet-add-instance"]');
    await page.click('a[data-sheet="sheet-add-instance"]');
    await page.wait('#sheet-add-instance:modal');
    await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=origin]').focus());
    await page.type('https://gitea.example');
    check(await page.eval(() => document.querySelector('#sheet-add-instance [data-profile-field=origin]').value === 'https://gitea.example'), 'Other tool Add instance URL did not accept typed input');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/unifi-axi'))).json() as {
    stored: { origin: string; siteId?: string; apiKey: string }
  }
  assert.equal(stored.origin, 'https://unifi.example')
  assert.equal(stored.siteId, 'default')
  assert.equal(stored.apiKey, 'CANARY-typed-unifi-key')
})

test('editing a saved UniFi instance URL via typing requires a new API key', async () => {
  browser(`
    await createInstance('unifi-axi', { origin: 'https://controller.example', apiKey: 'CANARY-initial-key' });
    await page.wait('form[action$="/credential"] [name=expectedRevision][value="1"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=origin]').value === 'https://controller.example'), 'Saved URL was not prefilled');
    check(await page.eval(() => !document.querySelector('[data-profile-field=apiKey]').required), 'Unchanged URL should not require a new API key');
    await page.eval(() => {
      const origin = document.querySelector('[data-profile-field=origin]');
      origin.focus();
      origin.setSelectionRange(origin.value.length, origin.value.length);
    });
    await page.type('2');
    await page.wait('[data-profile-field=apiKey][required]');
    check(await page.eval(() => document.querySelector('[data-profile-field=origin]').value === 'https://controller.example2'), 'Typed URL edit was not preserved');
    check(await page.eval(() => {
      const form = document.querySelector('form[action$="/credential"]');
      const key = document.querySelector('[data-profile-field=apiKey]');
      const hint = document.querySelector('[data-stored-secret]').textContent;
      return !form.checkValidity() && key.validity.valueMissing && hint.includes('Identity changed. Enter a new secret before saving.');
    }), 'Changing saved URL did not require a new API key');
    await page.press('Backspace');
    await page.wait('[data-profile-field=apiKey]:not([required])');
  `)
})

for (const tool of ['az-axi', 'mg-axi']) test(tool + ' certificate PEM calculates the fingerprint and saves the matching key', async () => {
  browser(`
    await addInstance('${tool}');
    ${tool === 'mg-axi' ? `await page.eval(() => { const input = document.querySelector('[data-profile-field=mode]'); input.value = '"application"'; input.dispatchEvent(new Event('change', { bubbles: true })); });` : ''}
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"certificate"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    check(await page.eval(() => document.querySelector('[data-profile-field=clientSecret]').disabled), 'Client secret remained active');
    await page.fill('[data-profile-field=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.fill('[data-profile-field=clientId]', '22222222-2222-4222-8222-222222222222');
    await page.eval('(() => { const transfer = new DataTransfer(); transfer.items.add(new File([' + ${JSON.stringify(JSON.stringify(fixture.certificatePem))} + '], "synthetic-identity.pem", { type: "application/x-pem-file" })); const input = document.querySelector("[data-certificate-file]"); input.files = transfer.files; input.dispatchEvent(new Event("change", { bubbles: true })); })()');
    await page.wait('[data-profile-field=privateKey]:not([required])');
    await page.click('[data-save-and-test]');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-test-result]:not(:empty)');
    await openInstance('${tool}');
    check(await page.eval(() => document.querySelector('[data-profile-field=privateKey]').value === ''), 'Private key exposed');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/' + tool))).json() as {
    stored: { thumbprintSha256: string; privateKey: string }
  }
  const certificate = new X509Certificate(fixture.certificatePem)
  assert.equal(stored.thumbprintSha256, certificate.fingerprint256.replaceAll(':', '').toLowerCase())
  assert.equal(stored.privateKey, fixture.certificatePem.match(/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC )?PRIVATE KEY-----/)![0] + '\n')
})

test('malformed certificate PEM keeps the draft and leaves the credential unconfigured', async () => {
  browser(`
    await addInstance('az-axi');
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"certificate"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.fill('[data-profile-field=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.fill('[data-profile-field=clientId]', '22222222-2222-4222-8222-222222222222');
    await page.fill('[data-certificate-pem]', 'CANARY-invalid-pem');
    await page.click('[data-save-and-test]');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[data-sheet-message]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-sheet-message]').textContent.includes('INVALID_INPUT')), 'Missing PEM error');
    check(await page.eval(() => document.querySelector('[data-certificate-pem]').value === 'CANARY-invalid-pem'), 'PEM draft lost');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/az-axi'))).json() as { stored: unknown }
  assert.equal(stored, null)
})

test('tool detail enablement and granting roles lead to the role access editor', () => {
  browser(`
    await page.open(base + '/admin/tools/falcon-axi');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=true]');
    check(await page.eval(() => document.querySelector('form:has([name=enabled]) [role=switch]').getAttribute('aria-checked') === 'false'), 'Switch does not show the disabled state');
    await page.click('nav[aria-label="Tool sections"] a[href$="?tab=access"]');
    const instances = 'a[data-sheet="sheet-instances-synthetic-role"]';
    await page.click(instances);
    await dismissSheet('#sheet-instances-synthetic-role', instances);
    await page.click('a[href="/admin/roles/synthetic-role"]');
    await page.wait('[name=tools][value="falcon-axi"]');
    check(await page.eval(() => document.querySelector('[name=tools][value="falcon-axi"]').checked), 'Role did not grant the tool');
  `)
})

const trackedChanges = `
  const tile = '[name=tools][type=checkbox]';
  const state = () => page.eval(() => {
    const form = document.querySelector('form[action$="/tools"]');
    return { canSave: form.querySelector('button[type=submit]').getAttribute('aria-disabled') !== 'true',
      canDiscard: getComputedStyle(form.querySelector('button[type=reset]')).display !== 'none' };
  });
  const expectState = async (canSave, canDiscard, message) => {
    const { canSave: saveNow, canDiscard: discardNow } = await state();
    check(saveNow === canSave && discardNow === canDiscard, message + ': Save enabled ' + saveNow + ', Discard visible ' + discardNow);
  };
`

test('role tool grants enable Save and show Discard only while the selection differs', () => {
  browser(trackedChanges + `
    await page.open(base + '/admin/roles/synthetic-role');
    await page.wait('form[action$="/tools"] button[type=submit][aria-disabled=true]');
    await expectState(false, false, 'Untouched form');
    await page.click(tile);
    await expectState(true, true, 'Edited form');
    await page.click(tile);
    await expectState(false, false, 'Selection restored by hand');
    await page.click(tile);
    await expectState(true, true, 'Edited again');
    await page.click('form[action$="/tools"] button[type=reset]');
    await page.wait('form[action$="/tools"] button[type=submit][aria-disabled=true]');
    check(await page.eval('document.querySelector(' + JSON.stringify(tile) + ').checked'), 'Discard did not restore the granted tool');
    await expectState(false, false, 'Discarded form');
    await page.click(tile);
    await expectState(true, true, 'Edited after discarding');
  `)
})

test(trackChangesWithLateHydration, () => {
  browser(trackedChanges + `
    await page.open(base + '/admin/roles/synthetic-role');
    check(await page.eval(() => document.querySelector('[name=tools][type=checkbox]').matches(':disabled')), 'The grants form accepted edits before hydration');
    await page.click(tile);
    await resumeHydration();
    await page.wait('form[action$="/tools"] [name=tools][type=checkbox]:enabled');
    await expectState(false, false, 'Form clicked before hydration');
  `)
})

test(actionsWithLateHydration, () => {
  const fingerprint = new X509Certificate(fixture.certificatePem).fingerprint256.replaceAll(':', '').toLowerCase()
  browser(`
    const confirm = async () => {
      await page.wait('#confirmation[open]');
      await page.click('#confirmation button[value=confirmed]');
    };

    const testButton = 'form[data-test-tool] button[type=submit]';
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-cached-test' });
    check(await page.eval(() => document.querySelector('form[data-test-tool] button[type=submit]').matches(':disabled')), 'The connection test could submit before hydration');
    await resumeHydration();
    await page.wait(testButton + ':enabled');
    await page.click(testButton);
    await page.wait('[data-check-failure]:not([hidden]) [data-check-error]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-check-error]').textContent) === 'UPSTREAM_TLS_FAILED', 'The untrusted loopback certificate did not reach the connection health result');

    const assignment = 'form[action$="/synthetic-ordinary/roles"]';
    await page.open(base + '/admin/users/synthetic-ordinary');
    const readPerson = () => page.eval(async () => {
      const response = await fetch('/v1/admin/users/synthetic-ordinary');
      if (!response.ok) throw new Error('Could not read the synthetic person');
      return response.json();
    });
    const initial = await readPerson();
    check(JSON.stringify(initial.roleIds) === '["synthetic-role"]', 'The synthetic person must start with one role');
    check(await page.eval(() => document.querySelector('form[action$="/synthetic-ordinary/roles"] [name=roleIds][value=synthetic-role]').matches(':disabled')), 'The role assignment accepted edits before hydration');
    await resumeHydration();
    await page.wait(assignment + ' [name=roleIds][value=synthetic-role]:enabled');
    await page.click(assignment + ' [name=roleIds][value=synthetic-role]');
    await page.eval(() => {
      const form = document.querySelector('form[action$="/synthetic-ordinary/roles"]');
      form.querySelector('button[type=submit]').click();
      form.querySelector('[name=roleIds][value="synthetic-role"]').click();
    });
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('[name=roleIds][value="synthetic-role"]').checked), 'The later edit was not visible while confirming');
    const unconfirmed = await readPerson();
    check(unconfirmed.revision === initial.revision && JSON.stringify(unconfirmed.roleIds) === '["synthetic-role"]', 'Role assignment changed before confirmation');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait(assignment + ' [name=expectedRevision][value="' + (initial.revision + 1) + '"]');
    const saved = await readPerson();
    check(saved.revision === initial.revision + 1 && saved.roleIds.length === 0, 'The role selection from the first submit did not persist');

    const creation = '#sheet-new-role';
    await page.open(base + '/admin/roles?sheet=new-role');
    check(await page.eval(() => document.querySelector('#sheet-new-role [name=name]').matches(':disabled')
      && document.querySelector('#sheet-new-role button[type=submit]').matches(':disabled')), 'The new role form was enabled before hydration');
    await resumeHydration();
    await page.wait(creation + ':modal [name=name]:enabled');
    await page.fill(creation + ' [name=name]', 'Synthetic readers');
    await page.click(creation + ' button[type=submit]');
    await page.wait('[name=tools]');
    check(await page.eval(() => document.querySelector('h1').textContent) === 'Synthetic readers', 'Role creation did not open the new role');

    const rename = '#sheet-rename-role';
    const rolePath = await page.eval(() => location.pathname);
    await page.open(base + rolePath + '?sheet=rename-role');
    const roleRevision = await page.eval(() => Number(document.querySelector('#sheet-rename-role [name=expectedRevision]').value));
    check(await page.eval(() => document.querySelector('#sheet-rename-role [name=name]').matches(':disabled')
      && document.querySelector('#sheet-rename-role button[type=submit]').matches(':disabled')), 'The rename form was enabled before hydration');
    await resumeHydration();
    await page.wait(rename + ':modal [name=name]:enabled');
    await page.fill(rename + ' [name=name]', 'Synthetic reviewers');
    await page.click(rename + ' button[type=submit]');
    await page.wait(rename + ' [name=expectedRevision][value="' + (roleRevision + 1) + '"]');
    check(await page.eval(() => document.querySelector('h1').textContent) === 'Synthetic reviewers', 'Role rename did not save the staged name');

    await createInstance('az-axi', { tenantId: '11111111-1111-4111-8111-111111111111', clientId: '22222222-2222-4222-8222-222222222222',
      auth: 'certificate', thumbprintSha256: 'a'.repeat(64), privateKey: 'CANARY-original-key' });
    check(await page.eval(() => document.querySelector('[data-certificate-file]').matches(':disabled')
      && document.querySelector('[data-save-and-test]').matches(':disabled')
      && document.querySelector('form[data-save-tool] button[type=submit]').matches(':disabled')), 'The connection form was enabled before hydration');
    await resumeHydration();
    await page.wait('[data-certificate]:not([hidden]) [data-certificate-file]:enabled');
    await page.wait('[data-save-and-test]:enabled');
    await page.eval(${pemSelection('[data-certificate-file]', fixture.certificatePem)});
    await page.click('[data-save-and-test]');
    await page.click('form[data-save-tool] button');
    await confirm();
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=thumbprintSha256]').value) === ${JSON.stringify(fingerprint)}, 'Save lost the selected certificate');

    const revoke = 'form[action="/v1/admin/tokens/revoke-all"]';
    await page.open(base + '/admin/tokens');
    await page.click(revoke + ' button[type=submit]');
    await page.wait(revoke + ' [name=_confirm]');
    check(await page.eval(() => document.body.innerText.includes('Revoke all tokens and their sessions?')), 'The native token confirmation did not open while React was delayed');
  `)
})

test('native settings status follows the JSON as it is edited', () => {
  browser(`
    await page.open(base + '/admin/tools/kubernetes-axi?tab=advanced');
    const status = '[data-json-status]';
    await page.wait(status + '[data-valid=true]');
    check(await page.eval(() => document.querySelector('[data-json-status]').textContent === 'Valid JSON object.'), 'Saved settings are not reported as valid');
    const edits = [
      ['{', false, text => text.startsWith('Not valid JSON: ')],
      ['{}', true, text => text === 'Valid JSON object.'],
      ['[]', false, text => text === 'Enter a JSON object, such as {}.'],
      ['{"a": 1}', true, text => text === 'Valid JSON object.'],
      ['null', false, text => text === 'Enter a JSON object, such as {}.'],
    ];
    for (const [value, valid, expected] of edits) {
      await page.fill('[data-json-check]', value);
      await page.wait(status + '[data-valid=' + valid + ']');
      check(expected(await page.eval(() => document.querySelector('[data-json-status]').textContent)), 'Wrong status for ' + value);
    }
  `)
})

test('tools show capability and current write state including fixed read-only reasons', () => {
  browser(`
    await page.open(base + '/admin/tools');
    const tools = await page.eval(async () => (await (await fetch('/v1/admin/tools')).json()).tools);
    for (const tool of tools) {
      const writes = await page.eval('document.querySelector(' + JSON.stringify('a[href="/admin/tools/' + tool.name + '"]') + ').closest("tr").querySelector("[data-label=Writes]").innerText.trim()');
      const expected = tool.readOnly ? (tool.writeAccess.capable ? 'Read-only' : 'Always read-only') : 'Writes on';
      check(writes === expected, tool.name + ' write state should be ' + expected + ', got ' + writes);
      await page.open(base + '/admin/tools/' + tool.name + '?tab=writes');
      await page.wait('[data-write-access]');
      const state = await page.eval(() => document.querySelector('[data-write-access]').innerText);
      check(state.includes(tool.writeAccess.blocked), tool.name + ' blocked actions missing');
      const grant = tool.readOnly ? 'No write actions are currently granted.' : 'No operations are enabled by this switch.';
      check(state.includes(grant), tool.name + ' current grant missing');
      check(await page.eval(() => Boolean(document.querySelector('form[action$="/write-access"]'))) === tool.writeAccess.capable, tool.name + ' incorrect switch availability');
      if (tool.writeAccess.reason) check(state.includes(tool.writeAccess.reason), tool.name + ' detail reason missing');
      await page.open(base + '/admin/tools');
    }
  `)
})

test('Kubernetes mutation workflows default off and require the administrator switch', () => {
  browser(`
    await page.open(base + '/admin/tools/kubernetes-axi?tab=writes');
    await page.wait('form[action$="/write-access"]');
    check(await page.eval(() => document.querySelector('[data-write-access] input[role=switch]').checked === false), 'Kubernetes writes enabled by default');
    check(await page.eval(() => document.querySelector('[data-write-access]').innerText.includes('confirm exact digests')), 'Native confirmation guidance missing');
    await page.click('[data-write-access] input[role=switch]');
    await page.click('form[action$="/write-access"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/write-access"] [name=expectedRevision][value="2"]');
    await page.open(base + '/admin/tools/kubernetes-axi?tab=writes');
    await page.wait('form[action$="/write-access"]');
    check(await page.eval(() => document.querySelector('[data-write-access] input[role=switch]').checked === true), 'Administrator permission did not persist');
    await page.open(base + '/admin/tools/kubernetes-axi?tab=advanced');
    await page.wait('[name=nativeSettings]');
    check(await page.eval(() => {
      const settings = JSON.parse(document.querySelector('[name=nativeSettings]').value);
      return settings.allowWrites === true && settings.collectionDelete !== true && settings.acquireCredential !== true;
    }), 'Master switch enabled bulk deletion');
    check(await page.eval(() => document.querySelector('[role=main], main').innerText.includes('server-dry-run')), 'Native workflow settings guidance missing');
    await page.fill('[name=nativeSettings]', JSON.stringify({ allowWrites: true, acquireCredential: true, sessions: {
      lifetimeSeconds: 300, outputBytes: 65536,
    } }));
    await page.click('form:has([name=nativeSettings]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has([name=nativeSettings]) [name=expectedRevision][value="3"]');
    await page.open(base + '/admin/tools/kubernetes-axi?tab=advanced');
    await page.wait('[name=nativeSettings]');
    check(await page.eval(() => {
      const settings = JSON.parse(document.querySelector('[name=nativeSettings]').value);
      return settings.allowWrites === true && settings.collectionDelete !== true && settings.acquireCredential === true
        && !('grants' in settings.sessions)
        && settings.sessions.lifetimeSeconds === 300 && settings.sessions.outputBytes === 65536;
    }), 'Session limits did not persist');
    await page.open(base + '/admin/tools/kubernetes-axi?tab=access&sheet=grants-sessions-add');
    await dismissSheet('#sheet-grants-sessions-add', 'a[data-sheet="sheet-grants-sessions-add"]', '.sheet-foot [data-sheet-close]');
    await page.press('Enter');
    await page.wait('#sheet-grants-sessions-add:modal');
    await page.eval(() => { document.querySelector('#sheet-grants-sessions-add [name=userId]').value = 'synthetic-development-user'; });
    await page.click('#sheet-grants-sessions-add [name=operations][value=exec]');
    await page.click('#sheet-grants-sessions-add [name=operations][value=logs]');
    await page.click('#sheet-grants-sessions-add [name=operations][value=port-forward]');
    await page.click('#sheet-grants-sessions-add form button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    const editGrant = 'a[data-sheet="sheet-grants-sessions-synthetic-development-user"]';
    await page.wait(editGrant);
    check(await page.eval(() => document.querySelector('[role=main], main').innerText.includes('logs, exec, port-forward')), 'Session grants did not persist');
    await page.click(editGrant);
    await dismissSheet('#sheet-grants-sessions-synthetic-development-user', editGrant);
  `)
})

test('Falcon offers exact lifecycle and RTR capabilities off by default', () => {
  browser(`
    await page.open(base + '/admin/tools/falcon-axi?tab=writes');
    await page.wait('[data-write-access]');
    for (const operation of ['search start', 'search stop', 'host usb', 'identity activity', 'identity rule create', 'identity rule delete', 'identity traffic-exclusion remove', 'malquery search', 'rtr run']) {
      check(await page.eval('document.querySelector(' + JSON.stringify('[name=operations][value="' + operation + '"]') + ')?.checked === false'), operation + ' missing or selected by default');
    }
    check(await page.eval(() => document.querySelector('[data-write-access] input[role=switch]').checked === false), 'Falcon writes enabled by default');
    check(await page.eval(() => document.querySelector('[data-write-access]').innerText.includes('exact --execute/--confirm')), 'Native RTR confirmation guidance missing');
  `)
})

test('write switch confirms identity, preserves native settings, refreshes JSON and audits on and off', async () => {
  browser(`
    await page.open(base + '/admin/tools/az-axi?tab=advanced');
    check(await page.eval(() => document.body.innerText.includes('Omitting write settings disables the permissions those settings control.')), 'JSON replacement warning missing');
    await page.fill('[name=nativeSettings]', JSON.stringify({ description: 'Synthetic scope', subscriptions: ['11111111-1111-4111-8111-111111111111'] }));
    await page.click('form:has([name=nativeSettings]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has([name=nativeSettings]) [name=expectedRevision][value="2"]');
    await page.open(base + '/admin/tools/az-axi?tab=writes');
    await page.wait('form[action$="/write-access"] [name=expectedRevision][value="2"]');
    check(await page.eval(() => !document.querySelector('[data-write-access] [role=switch]').checked), 'Writes did not default off');
  `)
  await expireConfirmation()
  browser(`
    await page.click('[data-write-access] [role=switch]');
    await page.click('form[action$="/write-access"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=cancel]');
    check(await page.eval(async () => !(await (await fetch('/v1/admin/tools/az-axi')).json()).writeAccess.enabled), 'Cancel changed writes');
    await page.click('form[action$="/write-access"] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('#reauth-dialog[open]');
    check(await page.eval(async () => !(await (await fetch('/v1/admin/tools/az-axi')).json()).writeAccess.enabled), 'Writes bypassed identity confirmation');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
    await page.click('#reauth-dialog button:not([type=button])');
    await page.wait('form[action$="/write-access"] [name=expectedRevision][value="3"]');
    check(await page.eval(() => document.querySelector('[data-write-access] [role=switch]').checked), 'Switch not on');
    check(await page.eval(() => document.querySelector('[data-write-access]').innerText.includes('Current grant: Reviewed Azure named writes')), 'Grant summary missing');
    await page.open(base + '/admin/tools/az-axi?tab=advanced');
    check(await page.eval(() => JSON.parse(document.querySelector('[name=nativeSettings]').value).allowWrites), 'JSON state stale');
    await page.open(base + '/admin/tools/az-axi?tab=writes');
    await page.click('[data-write-access] [role=switch]');
    await page.click('form[action$="/write-access"] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/write-access"] [name=expectedRevision][value="4"]');
    const tool = await page.eval(async () => (await (await fetch('/v1/admin/tools/az-axi')).json()));
    check(!tool.writeAccess.enabled && tool.nativeSettings.allowWrites === false, 'Writes not off');
    check(tool.nativeSettings.description === 'Synthetic scope' && tool.nativeSettings.subscriptions[0] === '11111111-1111-4111-8111-111111111111', 'Other settings lost');
    const audit = await page.eval(async () => (await (await fetch('/v1/admin/audit?event=tool-write-access')).json()));
    check(audit.records.length === 2 && audit.records.every(event => event.tool === 'az-axi'), 'Dedicated audit events missing');
    check(!JSON.stringify(audit).includes('CANARY-'), 'Audit contains secret material');
  `)
})

for (const tool of ['unifi-axi', 'proxmox-axi']) test(tool + ' operation picker labels stay within their desktop grid cells', () => {
  chrome(['resize', '1280', '900'])
  browser(`
    await page.open(base + '/admin/tools/${tool}?tab=writes');
    const overflowing = await page.eval(() => {
      document.querySelectorAll('[data-ops-group]').forEach(group => { group.open = true; });
      return [...document.querySelectorAll('label.op')].filter(label => {
        const bounds = label.getBoundingClientRect();
        const range = document.createRange();
        range.selectNodeContents(label.querySelector('span'));
        return [...range.getClientRects()].some(rect => rect.left < bounds.left - 1 || rect.right > bounds.right + 1);
      }).map(label => label.textContent.trim());
    });
    check(overflowing.length === 0, 'Operation labels overflow their cells: ' + overflowing.join(', '));
  `)
})

for (const tool of ['mg-axi', 'vectra-axi', 'gitea-axi', 'unifi-axi', 'proxmox-axi']) test(tool + ' operation picker matches the pinned catalogue and saves the selection', () => {
  browser(`
    await page.open(base + '/admin/tools/${tool}?tab=writes');
    await page.wait('.ops-actions:not([hidden])');
    const initial = await page.eval(async () => (await (await fetch('/v1/admin/tools/${tool}')).json()));
    const choices = await page.eval(() => [...document.querySelectorAll('[name=operations]')].map(input => input.value));
    check(JSON.stringify([...choices].sort()) === JSON.stringify([...initial.writeAccess.supportedOperations].sort()), 'Picker differs from pinned catalogue');
    check(await page.eval(() => [...document.querySelectorAll('[name=operations]')].every(input => !input.checked)), 'Unexpected initial selection');
    await page.click('[data-write-access] [role=switch]');
    await page.click('form[action$="/write-access"] button:not([form], [data-ops-select])');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('.astryx-toast[data-type=error]');
    check(await page.eval(() => document.querySelector('.astryx-toast[data-type=error]').innerText.includes('Select at least one')), 'Empty enabled allow-list accepted');
    await page.click('[name=operations]');
    await page.click('form[action$="/write-access"] button:not([form], [data-ops-select])');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/write-access"] [name=expectedRevision][value="2"]');
    const saved = await page.eval(async () => (await (await fetch('/v1/admin/tools/${tool}')).json()));
    check(saved.writeAccess.enabled && JSON.stringify(saved.writeAccess.allowedOperations) === JSON.stringify([choices[0]]), 'Selection not saved');
    check(await page.eval(() => document.querySelector('[name=operations]').checked), 'Selection not reflected');
    check(await page.eval(() => document.querySelector('[data-ops-group]').open), 'Group with a selection is collapsed');
    await page.click('[data-write-access] [role=switch]');
    await page.click('[name=operations]');
    await page.click('form[action$="/write-access"] button:not([form], [data-ops-select])');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action$="/write-access"] [name=expectedRevision][value="3"]');
    const cleared = await page.eval(async () => (await (await fetch('/v1/admin/tools/${tool}')).json()));
    check(!cleared.writeAccess.enabled && cleared.writeAccess.allowedOperations.length === 0, 'Empty selection not saved');
  `)
})

test(pickerWithLateHydration, () => {
  browser(`
    await page.open(base + '/admin/tools/mg-axi?tab=writes');
    const mark = '[name=operations][value="mail.message.mark"]';
    const folderDelete = '[name=operations][value="mail.folder.delete"]';
    const ruleDelete = '[name=operations][value="mail.rule.delete"]';
    const mail = 'details:has(' + mark + ')';
    const groups = 'details:has([name=operations][value="mg.entra.group.member.add"])';
    const hydrate = async () => {
      await resumeHydration();
      await page.wait('.ops-actions:not([hidden]) button:enabled');
      await page.wait('input[name=q]:enabled');
    };
    const save = async revision => {
      await page.click('form[action$="/write-access"] button:not([form], [data-ops-select])');
      await page.wait('#confirmation[open]');
      await page.click('#confirmation button[value=confirmed]');
      await page.wait('form[action$="/write-access"] [name=expectedRevision][value="' + revision + '"]');
    };
    const inert = async () => {
      const invalid = await page.eval(() => {
        const form = document.querySelector('form[action$="/write-access"]');
        return ['[name=operations]', '[name=q]', '[name=show]', 'button[form=ops-filter]', '[role=switch]', 'button[type=submit]:not([form])']
          .filter(selector => {
            const controls = [...form.querySelectorAll(selector)];
            return !controls.length || controls.some(control => !control.matches(':disabled'));
          });
      });
      check(invalid.length === 0, 'Missing or enabled picker controls before hydration: ' + invalid.join(', '));
    };
    await inert();
    await hydrate();
    await page.click(mail + ' > summary');
    await page.click(mark);
    await page.click(folderDelete);
    await page.click('[data-write-access] [role=switch]');
    await save(2);

    await inert();
    await page.click(mail + ' > summary');
    await page.click(groups + ' > summary');
    await hydrate();
    check(await page.eval(() => !document.querySelector('details:has([value="mail.message.mark"])').open
      && document.querySelector('details:has([value="mg.entra.group.member.add"])').open), 'Hydration lost the edited group disclosure state');
    await page.fill('[name=q]', 'mail.');
    await page.click('label:has([name=show][value=selected])');
    const picker = await page.eval(() => ({
      query: document.querySelector('[name=q]').value,
      view: document.querySelector('[name=show]:checked').value,
      shown: [...document.querySelectorAll('[data-op]:not([hidden]) [name=operations]')].map(input => input.value).sort(),
    }));
    check(picker.query === 'mail.' && picker.view === 'selected', 'The picker did not apply the edited filter');
    check(JSON.stringify(picker.shown) === JSON.stringify(['mail.folder.delete', 'mail.message.mark']), 'The picker did not show the saved selection');
    await page.fill('[name=q]', 'mail.message.mark');
    const matches = await page.eval(() => [...document.querySelectorAll('[data-op]:not([hidden]) [name=operations]')].map(input => input.value));
    check(JSON.stringify(matches) === JSON.stringify(['mail.message.mark']), 'Selected search showed the wrong operations: ' + matches.join(', '));
    check(await page.eval(() => {
      const row = document.querySelector('[data-op]:has([name=operations][value="mail.message.mark"])');
      return row.closest('[data-ops-group]').open && row.checkVisibility({ visibilityProperty: true });
    }), 'Selected search result is not visible: mail.message.mark');
    await page.fill('[name=q]', '');
    await page.click('label:has([name=show][value=all])');
    await page.click(folderDelete);
    await page.click(ruleDelete);
    await save(3);
    const saved = await page.eval(async () => (await (await fetch('/v1/admin/tools/mg-axi')).json()).writeAccess.allowedOperations.sort());
    check(JSON.stringify(saved) === JSON.stringify(['mail.message.mark', 'mail.rule.delete']), 'Save did not preserve the edited selection');
  `)
})

const pickerOperations = [
  ['mg-axi', 'mail.message.mark', 'mail.message.flag'],
  ['vectra-axi', 'qux.detection.note.add', 'qux.detection.note.edit'],
] as const

for (const [tool, operation, sibling] of pickerOperations) test(tool + ' group controls select and clear only shown operations', () => {
  browser(`
    await page.open(base + '/admin/tools/${tool}?tab=writes');
    await page.wait('.ops-actions:not([hidden])');
    const groupSelector = 'details:has([name=operations][value="${operation}"])';
    const state = () => page.eval(() => {
      const group = document.querySelector('details:has([name=operations][value="${operation}"])');
      const operations = [...group.querySelectorAll('[data-op]')];
      return { total: operations.length, checked: operations.filter(operation => operation.querySelector('input').checked).length,
        shown: operations.filter(operation => !operation.hidden).map(operation => operation.querySelector('input').value).sort(),
        hiddenChecked: operations.filter(operation => operation.hidden && operation.querySelector('input').checked).length,
        otherChecked: [...document.querySelectorAll('[data-ops-group]')].filter(other => other !== group).flatMap(other => [...other.querySelectorAll('[data-op] input:checked')]).length };
    });
    await page.fill('[name=q]', '${operation}');
    check(JSON.stringify((await state()).shown) === JSON.stringify(['${operation}']), 'Group filter showed the wrong operations');
    await page.click(groupSelector + ' [data-ops-select=all]');
    const selected = await page.eval(() => new FormData(document.querySelector('form[action$="/write-access"]')).getAll('operations'));
    check(JSON.stringify(selected) === JSON.stringify(['${operation}']), 'Group Select all must select only the matching operation');
    await page.fill('[name=q]', '');
    await page.click(groupSelector + ' [data-ops-select=all]');
    const all = await state();
    check(all.checked === all.total, 'Select all must include every operation in the group');
    check(all.otherChecked === 0, 'Select all changed another group');
    await page.fill('[name=q]', '${operation}');
    await page.click(groupSelector + ' [data-ops-select=none]');
    const filteredClear = await state();
    check(filteredClear.checked === all.checked - 1 && filteredClear.hiddenChecked === filteredClear.checked, 'Clear all must clear only the shown operations');
    await page.fill('[name=q]', '');
    await page.click(groupSelector + ' [data-ops-select=none]');
    await page.click('[name=operations][value="${operation}"]');
    await page.click('[name=operations][value="${sibling}"]');
    await page.click('label:has([name=show][value=selected])');
    check(JSON.stringify((await state()).shown) === JSON.stringify(['${operation}', '${sibling}'].sort()), 'Selected view showed the wrong group operations');
    await page.click('[name=operations][value="${sibling}"]');
    check(JSON.stringify((await state()).shown) === JSON.stringify(['${operation}']), 'Selected view showed the wrong group operations after unchecking');
    await page.click(groupSelector + ' [data-ops-select=none]');
    check(await page.eval(() => document.querySelector('[data-ops-empty]').hidden === false && !document.querySelector('[data-ops-group]:not([hidden])')), 'Cleared operations remain visible in Selected view');
  `)
})

test('the operation filter matches a catalogue label and Enter reopens its group in place', () => {
  browser(`
    await page.open(base + '/admin/tools/mg-axi?tab=writes');
    await page.wait('.ops-actions:not([hidden])');
    check(await page.eval(() => document.querySelector('button[form=ops-filter]').hidden), 'Apply stays visible once the page is interactive');
    const groups = 'details:has([name=operations][value="mg.entra.group.member.add"])';
    const isOpen = () => page.eval(() => document.querySelector('details:has([name=operations][value="mg.entra.group.member.add"])').open);
    check(!await isOpen(), 'Groups must start collapsed');
    await page.fill('[name=q]', 'Add member');
    const shown = await page.eval(() => [...document.querySelectorAll('[data-op]:not([hidden]) [name=operations]')].map(input => input.value));
    check(JSON.stringify(shown) === JSON.stringify(['mg.entra.group.member.add']), 'Label filter showed the wrong operations');
    check(await isOpen() && await page.eval(() => document.querySelectorAll('[data-ops-group]:not([hidden])').length) === 1, 'Filter did not open Groups and hide the others');
    await page.click(groups + ' > summary');
    check(!await isOpen(), 'Groups did not close');
    await page.click('[name=q]');
    await page.press('Enter');
    check(await isOpen(), 'Enter did not reopen Groups');
    check(await page.eval(() => location.search === '?tab=writes'), 'Enter reloaded the page');
  `)
})

test('the Deletes view shows exactly the pinned Graph Mail deletes from a deep link and a radio change', () => {
  browser(`
    await page.open(base + '/admin/tools/mg-axi?tab=writes&show=deletes');
    await page.wait('.ops-actions:not([hidden])');
    check(await page.eval(() => document.querySelector('[name=show][value=deletes]').checked), 'Deep link did not start on the Deletes view');
    const shown = () => page.eval(() => [...document.querySelectorAll('[data-op]:not([hidden]) [name=operations]')].map(input => input.value).sort());
    const deletes = ['mail.folder.delete', 'mail.message.trash', 'mail.rule.delete'];
    check(JSON.stringify(await shown()) === JSON.stringify(deletes), 'Deletes deep link showed the wrong operations');
    await page.click('label:has([name=show][value=all])');
    check((await shown()).length === 19, 'All view did not restore the Graph operations');
    await page.click('label:has([name=show][value=deletes])');
    check(JSON.stringify(await shown()) === JSON.stringify(deletes), 'Deletes radio showed the wrong operations');
  `)
})

test('a writes deep link with repeated search keys opens the unfiltered picker', () => {
  browser(`
    await page.open(base + '/admin/tools/mg-axi?tab=writes&q=note&q=close');
    await page.wait('.ops-actions:not([hidden])');
    check(await page.eval(() => document.querySelector('[name=q]').value === ''
      && document.querySelectorAll('[data-op]:not([hidden]) [name=operations]').length === 19), 'Repeated query keys did not leave the picker unfiltered');
  `)
})

for (const [tool, operation, sibling] of pickerOperations) test(tool + ' card-level controls act on every shown operation and keep the selected counts live', () => {
  browser(`
    await page.open(base + '/admin/tools/${tool}?tab=writes');
    await page.wait('.ops-actions:not([hidden])');
    const state = () => page.eval(() => {
      const operations = [...document.querySelectorAll('[data-op]')];
      const checked = operations.filter(operation => operation.querySelector('input').checked);
      return { total: operations.length, checked: checked.length, shown: operations.filter(operation => !operation.hidden).map(operation => operation.querySelector('input').value).sort(),
        hiddenChecked: checked.filter(operation => operation.hidden).length,
        collapsedChecked: checked.filter(operation => !operation.closest('[data-ops-group]').open).length,
        header: document.querySelector('[data-ops-selected]').textContent, headline: document.querySelector('[data-ops-selected]').parentElement.textContent,
        groupCounts: [...document.querySelectorAll('[data-ops-group]')].every(group => group.querySelector('[data-ops-picked]').textContent === (group.querySelectorAll('[data-op] input:checked').length ? ' · ' + group.querySelectorAll('[data-op] input:checked').length + ' selected' : '')) };
    });
    const none = await state();
    check(none.checked === 0 && none.header === '0', 'Unexpected initial selection');
    await page.fill('[name=q]', '${operation}');
    check(JSON.stringify((await state()).shown) === JSON.stringify(['${operation}']), 'Card filter showed the wrong operations');
    await page.click('[aria-label="Select all shown operations"]');
    const selected = await page.eval(() => new FormData(document.querySelector('form[action$="/write-access"]')).getAll('operations'));
    check(JSON.stringify(selected) === JSON.stringify(['${operation}']), 'Card Select all must select only the matching operation');
    await page.fill('[name=q]', '');
    await page.click('[aria-label="Select all shown operations"]');
    const all = await state();
    check(all.checked === all.total && all.collapsedChecked > 0, 'Card-level Select all must reach every group, collapsed ones included');
    check(all.header === String(all.total) && all.headline.startsWith(all.total + ' of ' + all.total + ' selected'), 'Header count stale after Select all: ' + all.headline);
    check(all.groupCounts, 'Group counts stale after Select all');
    await page.fill('[name=q]', '${operation}');
    await page.click('[aria-label="Clear all shown operations"]');
    const filtered = await state();
    check(filtered.checked === all.total - 1 && filtered.hiddenChecked === filtered.checked, 'Card-level Clear all must clear only shown operations');
    check(filtered.header === String(filtered.checked) && filtered.groupCounts, 'Counts stale after filtered Clear all');
    await page.fill('[name=q]', '');
    await page.click('label:has([name=show][value=selected])');
    const supported = await page.eval(async () => (await (await fetch('/v1/admin/tools/${tool}')).json()).writeAccess.supportedOperations.sort());
    const expected = supported.filter(id => id !== '${operation}');
    const selectedView = await state();
    check(JSON.stringify(selectedView.shown) === JSON.stringify(expected) && selectedView.header === String(expected.length), 'Selected view disagrees with the selected catalogue operations');
    await page.click('[name=operations][value="${sibling}"]');
    const unchecked = await state();
    check(JSON.stringify(unchecked.shown) === JSON.stringify(expected.filter(id => id !== '${sibling}')), 'Selected view showed the wrong operations after unchecking');
    check(unchecked.header === String(selectedView.checked - 1) && unchecked.groupCounts, 'Header count stale after an individual change');
  `)
})

test('changing Vectra authentication requires new secrets and saves only the selected method', async () => {
  browser(`
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: 'https://appliance.example', auth: 'token', token: 'CANARY-original-token' });
    await page.wait('form[data-save-tool] [name=expectedRevision][value="1"]');
    await page.eval(() => { const input = document.querySelector('[data-profile-field=auth]'); input.value = '"oauth"'; input.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.click('[data-save-and-test]');
    check(await page.eval(() => document.querySelector('[data-profile-field=token]').disabled), 'Old token remains active');
    check(await page.eval(() => document.querySelector('[data-profile-field=clientSecret]').required), 'New secret is not required');
    await page.click('form[data-save-tool] button');
    check(await page.eval(() => !document.querySelector('#confirmation').open), 'Empty new secret passed validation');
    await page.fill('[data-profile-field=clientId]', 'synthetic-oauth-client');
    await page.fill('[data-profile-field=clientSecret]', 'CANARY-new-oauth-secret');
    await page.click('form[data-save-tool] button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
  `)
  const { stored } = await (await fetch(fixture.clock.replace('/test/clock', '/test/tools/vectra-axi'))).json() as {
    stored: { auth: string; clientSecret: string }
  }
  assert.equal(stored.auth, 'oauth')
  assert.equal(stored.clientSecret, 'CANARY-new-oauth-secret')
  assert.equal(Object.hasOwn(stored, 'token'), false)
})

test('expired confirmation resumes the populated action exactly once after a wrong password is corrected', async () => {
  await expireConfirmation()
  browser(`
    await page.open(base + '/admin/roles?dialog=new-role');
    await page.wait('#sheet-new-role:modal');
    check(await page.eval(() => !new URL(location.href).searchParams.has('sheet')), 'New role query stayed in the address');
    await page.fill('form[action="/v1/admin/roles"] [name=name]', 'Synthetic resumed role');
    await page.click('form[action="/v1/admin/roles"] button');
    await page.wait('#reauth-dialog[open]');
    check(await page.eval(() => location.pathname === '/admin/roles'), 'Reauth navigated away');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-wrong-password');
    await page.click('#reauth-dialog button:not([type=button])');
    await page.wait('#reauth-dialog [data-reauth-error]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-reauth-error]').innerText.includes('SIGN_IN_FAILED')), 'Missing error code');
    check(await page.eval(() => document.querySelector('form[action="/v1/admin/roles"] [name=name]').value === 'Synthetic resumed role'), 'Draft was lost');
    await page.eval(() => { document.querySelector('#reauth-dialog [name=password]').value = 'CANARY-browser-password'; });
    await page.click('#reauth-dialog button:not([type=button])');
    await page.wait('form[action$="/tools"]');
    check(await page.eval(() => document.querySelector('h1').innerText === 'Synthetic resumed role'), 'Pending role was not created');
    const mobile = await page.eval(() => document.querySelector('[data-testid=mobile-nav-toggle]').getClientRects().length > 0);
    if (mobile) await page.click('[data-testid=mobile-nav-toggle]');
    const controls = mobile ? '.frame-controls-drawer' : '.frame-controls-header';
    check(await page.eval('() => document.querySelector(' + JSON.stringify(controls + ' .unlock') + ').innerText.includes("Changes unlocked")'), 'Confirmation window was not refreshed');
    check(await page.eval(async () => {
      const { records } = await (await fetch('/v1/admin/audit')).json();
      return records.filter(record => record.action === 'create-role').length === 1;
    }), 'Pending mutation ran more than once');
  `)
})

test('cancelled reauth preserves the draft and does not create a role', async () => {
  await expireConfirmation()
  browser(`
    await page.open(base + '/admin/roles');
    await page.click('a[data-sheet=sheet-new-role]');
    await page.fill('form[action="/v1/admin/roles"] [name=name]', 'Synthetic cancelled role');
    await page.click('form[action="/v1/admin/roles"] button');
    await page.wait('#reauth-dialog[open]');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-unused-password');
    await page.click('[data-reauth-cancel]');
    await page.wait('#reauth-dialog:not([open])');
    check(await page.eval(() => document.querySelector('#reauth-dialog [name=password]').value === ''), 'Cancelled confirmation retained the password');
    check(await page.eval(() => document.querySelector('form[action="/v1/admin/roles"] [name=name]').value === 'Synthetic cancelled role'), 'Cancelled draft was lost');
    check(await page.eval(async () => {
      const { roles } = await (await fetch('/v1/admin/roles')).json();
      return !roles.some(role => role.name === 'Synthetic cancelled role');
    }), 'Cancel submitted the mutation');
  `)
})

test('confirmation names the affected user and cancellation leaves the account enabled', () => {
  browser(`
    await page.click('a[href="/admin/users/synthetic-ordinary"]');
    const selector = 'form[action="/v1/admin/users/synthetic-ordinary"]:has([name=enabled])';
    await page.wait(selector);
    await page.click(selector + ' button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('[data-consequence]').textContent.includes('synthetic-ordinary')), 'Missing confirmation target');
    check(await page.eval(() => document.querySelector('[data-consequence]').textContent.includes('all their browser and CLI sessions')), 'Missing consequence');
    await page.click('#confirmation button[value=cancel]');
    await page.wait('#confirmation:not([open])');
    await page.open(base + '/admin/users/synthetic-ordinary');
    check(await page.eval(() => document.querySelector('form:has([name=enabled]) button').textContent === 'Disable…'), 'Cancel changed enabled state');
  `)
})

test('role rename saves without a dialog and stale drafts offer a reload recovery', () => {
  browser(`
    await page.open(base + '/admin/roles/synthetic-role');
    const selector = 'form[action="/v1/admin/roles/synthetic-role"]';
    const rename = 'a[data-sheet=sheet-rename-role]';
    await page.click(rename);
    await dismissSheet('#sheet-rename-role', rename, '.sheet-head [data-sheet-close]');
    await page.press('Enter');
    await page.wait('#sheet-rename-role:modal');
    await page.fill(selector + ' [name=name]', 'Synthetic renamed role');
    await page.click(selector + ' button');
    await page.wait('input[name=name][value="Synthetic renamed role"]');
    check(await page.eval(() => document.querySelector('h1').textContent === 'Synthetic renamed role'), 'Rename did not save');
    await page.eval(async () => {
      const form = document.querySelector('form[action="/v1/admin/roles/synthetic-role"]');
      const fields = new FormData(form);
      await fetch(form.action, { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({
        _csrf: fields.get('_csrf'), name: 'Synthetic newer role', expectedRevision: Number(fields.get('expectedRevision')),
      }) });
    });
    await page.click(rename);
    await page.fill(selector + ' [name=name]', 'Synthetic stale role');
    await page.click(selector + ' button');
    await page.wait('[data-sheet-message] button');
    check(await page.eval(() => document.querySelector('[data-sheet-message]').innerText.includes('REVISION_CONFLICT')), 'Missing stale-edit error');
    await page.click('[data-sheet-message] button');
    await page.wait('input[name=name][value="Synthetic newer role"]');
    check(await page.eval(() => document.querySelector('h1').textContent === 'Synthetic newer role'), 'Reload did not recover current values');
  `)
})

test('account menu sign-out ends the browser session', () => {
  browser(`
    await page.open(base + '/admin');
    const menu = await openAccountMenu();
    await page.click(menu + ' form[action="/logout"] button');
    await page.wait('[name=username]');
    await page.open(base + '/admin');
    await page.wait('[name=username]');
    check(await page.eval(() => location.pathname === '/login'), 'Signed-out session still opens administration');
  `)
})

test('ordinary accounts have account help and no administration navigation', () => {
  browser(`
    await page.open(base + '/admin');
    const menu = await openAccountMenu();
    await page.click(menu + ' form[action="/logout"] button');
    await page.wait('[name=username]');
    await page.fill('[name=username]', 'synthetic-ordinary');
    await page.fill('[name=password]', 'CANARY-local-password');
    await page.click('button');
    await page.wait('.account-menu');
    check(await page.eval(() => location.pathname === '/account'), 'Ordinary account did not open');
    check(await page.eval(() => !document.querySelector('nav[aria-label=Administration]')), 'Ordinary account has admin navigation');
    await page.click('.page-help summary');
    check(await page.eval(() => document.querySelector('.page-help').open), 'Missing account help');
  `)
})

test('user search combines filters, retains them through pagination and explains empty results', () => {
  browser(`
    await page.open(base + '/admin/users?limit=1');
    await page.wait('form.filters [type=submit][hidden]');
    check(await page.eval(() => document.querySelector('form.filters [type=submit]').getClientRects().length === 0), 'People filters did not hide Apply');
    await page.fill('[name=q]', 'synthetic');
    await page.eval(() => {
      const form = document.querySelector('form.filters');
      form.elements.source.value = 'local';
      form.elements.status.value = 'enabled';
      form.elements.role.value = 'synthetic-role';
      form.elements.role.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await page.wait('.filter.set [name=role]');
    check(await page.eval(() => new URLSearchParams(location.search).get('role') === 'synthetic-role'), 'Changing the role did not apply the filter');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Showing 1 of 2')), 'Missing filtered count');
    await page.click('a[href*="cursor="]');
    await page.wait('a[href="/admin/users/synthetic-ordinary"]');
    check(await page.eval(() => ['q', 'source', 'status', 'role'].every(name => new URLSearchParams(location.search).has(name))), 'Pagination lost filters');
    await page.wait('form.filters [type=submit][hidden]');
    await page.fill('[name=q]', 'no-matching-person');
    await page.eval(() => {
      const role = document.querySelector('form.filters [name=role]');
      role.value = '';
      role.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await page.wait('.filter:not(.set) [name=role]');
    check(await page.eval(() => {
      const query = new URLSearchParams(location.search);
      return query.get('q') === 'no-matching-person' && !query.has('role');
    }), 'Search text was lost or the empty role was sent');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Nobody matches these filters')), 'Missing empty-state guidance');
    check(await page.eval(() => !new URLSearchParams(location.search).has('cursor')), 'Search retained old cursor');
  `)
})

test(filtersWithLateHydration, () => {
  browser(`
    const forms = [
      ['/admin/users', 'form.filters', ['[name=q]', '[name=source]', '[name=status]', '[name=role]', 'button[type=submit]']],
      ['/admin/audit', 'form.filters', ['[name=requestId]', '[name=delegationId]', '[name=event]', 'button[type=submit]']],
      ['/admin/audit?range=custom', 'form.filters', ['[name=from]', '[name=to]', 'button[type=submit]']],
      ['/admin/tools?show=attention', 'form.filters', ['[name=q]']],
      ['/admin/settings/sign-in?add=choose&addFrom=empty', '#sheet-add-provider form', ['[name=add][value=entra]', '[name=add][value=oidc]', 'button[type=submit]']],
    ];
    for (const [path, form, controls] of forms) {
      await page.open(base + path);
      for (const control of controls) {
        const selector = form + ' ' + control;
        check(await page.eval('() => document.querySelector(' + JSON.stringify(selector) + ')?.matches(":disabled")'), selector + ' was enabled before hydration on ' + path);
      }
      await resumeHydration();
      for (const control of controls) await page.wait(form + ' ' + control + ':enabled');
    }
    await page.wait('#sheet-add-provider:modal');
    await page.click('#sheet-add-provider [name=add][value=oidc]');
    await page.click('#sheet-add-provider button[type=submit]');
    await page.wait('#sheet-add-oidc[open]');
    check(await page.eval(() => new URL(location.href).searchParams.get('addFrom') === 'empty'), 'Provider chooser lost its launch source');
  `)
})

test('tool search and the audit custom range submit through the hydrated filter form', () => {
  browser(`
    await page.open(base + '/admin/tools?show=attention');
    await page.wait('form.filters [name=q]:enabled');
    await page.fill('[name=q]', 'vectra');
    await page.press('Enter');
    await page.wait('form.filters a[href="/admin/tools?show=attention&q=vectra"][aria-current=page]');
    check(await page.eval(() => {
      const query = new URLSearchParams(location.search);
      return location.pathname === '/admin/tools' && query.get('q') === 'vectra' && query.get('show') === 'attention';
    }), 'Tool search lost the view or the text');
    await page.wait('form.filters [name=q]:enabled');
    await page.fill('[name=q]', '');
    await page.press('Enter');
    await page.wait('form.filters a[href="/admin/tools?show=attention"][aria-current=page]');
    check(await page.eval(() => location.pathname === '/admin/tools' && location.search === '?show=attention'), 'Clearing tool search sent q or lost the view');
    await page.open(base + '/admin/audit?range=custom');
    await page.wait('form.filters [name=from]:enabled');
    await page.fill('[name=from]', '2026-01-01T00:00:00Z');
    const apply = (await page.snapshot()).match(/uid=(\\S+) button "Apply"/)?.[1];
    check(apply, 'Custom range hid Apply');
    await page.click('@' + apply);
    await page.wait('form.filters a[href*="from=2026-01-01T00%3A00%3A00Z"][href*="failed=1"]');
    check(await page.eval(() => {
      const query = new URLSearchParams(location.search);
      return query.size === 2 && query.get('from') === '2026-01-01T00:00:00Z' && query.get('range') === 'custom';
    }), 'Audit filter lost the custom start or sent empty fields');
  `)
})

test('a local user can be created from the table and its profile edited from detail', () => {
  browser(`
    const create = 'form[action="/v1/admin/users"]';
    await page.click('a[data-sheet="sheet-add-user"]');
    await page.wait('#sheet-add-user[open]');
    await page.press('Escape');
    await page.wait('a[data-sheet="sheet-add-user"]:focus');
    await page.press('Enter');
    await page.wait('#sheet-add-user[open]');
    await page.fill(create + ' [name=username]', 'synthetic-new');
    await page.fill(create + ' [name=displayName]', 'New analyst');
    await page.fill(create + ' [name=temporaryPassword]', 'CANARY-temporary-password');
    check(await page.eval(() => document.querySelector('#sheet-add-user [name=temporaryPassword]').type === 'password'
      && !document.querySelector('#sheet-add-user [data-generate-password]')), 'Add user must keep manual passwords masked');
    await page.click(create + ' button:not([type=button])');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('tbody a.row-link:not([href="/admin/users/synthetic-development-user"]):not([href="/admin/users/synthetic-ordinary"])');
    const href = await page.eval(() => [...document.querySelectorAll('tbody tr')].find(row => row.innerText.includes('synthetic-new')).querySelector('a.row-link').getAttribute('href'));
    await page.click('a[href="' + href + '"]');
    await page.wait('form[action="' + href.replace('/admin/', '/v1/admin/') + '"] [name=displayName]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Password change required')), 'New user did not require password change');
    await page.fill('[name=displayName]', 'Updated analyst');
    await page.click('[name=administrator]');
    await page.click('form:has([name=displayName]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=displayName][value="Updated analyst"]');
    check(await page.eval(() => document.querySelector('[name=administrator]').checked), 'Administrator edit was not saved');
    await page.click('.crumbs a[href="/admin/users"]');
    await page.wait('tbody');
    check(await page.eval(() => [...document.querySelectorAll('tbody tr')].some(row => row.innerText.includes('Updated analyst') && row.innerText.includes('Admin'))), 'Table did not reflect profile');
  `)
})

test('a sheet opened from a menu closes the menu and returns focus to its summary', () => {
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('.more-menu summary');
    await page.eval(() => { document.resetPasswordLauncherDocument = true; });
    await page.click('a[data-sheet="sheet-reset-password"]');
    await page.wait('#sheet-reset-password:modal');
    check(await page.eval(() => document.resetPasswordLauncherDocument === true), 'Opening Reset password replaced the document');
    check(await page.eval(() => !document.querySelector('.more-menu').open && !location.search), 'The menu stayed open or the address changed');
    await page.press('Escape');
    await page.wait('.more-menu summary:focus');
    check(await page.eval(() => !document.querySelector('#sheet-reset-password').open), 'Escape did not close the sheet');
  `)
})

test('the add-user sheet opened from its query view becomes a modal that survives hydration and returns focus on Escape', () => {
  browser(`
    await page.open(base + '/admin/users?sheet=add-user');
    await page.wait('html[data-astryx-theme]');
    await page.wait('#sheet-add-user:modal');
    check(await page.eval(() => {
      const sheet = document.querySelector('#sheet-add-user');
      const bounds = sheet.getBoundingClientRect();
      return Math.abs(bounds.right - document.documentElement.clientWidth) < 1 && bounds.top === 0;
    }), 'Add user did not open as a right-aligned side sheet');
    check(await page.eval(() => !new URL(location.href).searchParams.has('sheet')), 'Add user query stayed in the address');
    check(await page.eval(() => getComputedStyle(document.querySelector('#sheet-add-user [name=username]')).fontFamily
      !== getComputedStyle(document.querySelector('#sheet-add-user [name=displayName]')).fontFamily), 'Username does not use the monospaced font');
    check(await page.eval(() => document.activeElement.name === 'displayName'), 'Query-opened sheet did not focus its first field');
    await page.wait('[data-sheet-scrim][hidden]');
    await page.press('Escape');
    await page.wait('a[data-sheet="sheet-add-user"]:focus');
    check(await page.eval(() => !document.querySelector('#sheet-add-user').open), 'Escape did not close the sheet');
  `)
})

test('closing New role from the empty state returns focus to that button', () => {
  browser(`
    await page.open(base + '/admin/roles?cursor=synthetic-role');
    await page.wait('html[data-astryx-theme]');
    const launcher = '.astryx-empty-state a[href$="sheet=new-role"]';
    await page.click(launcher);
    await page.wait('#sheet-new-role:modal');
    await page.eval(() => {
      const sheet = document.querySelector('#sheet-new-role');
      document.newRoleSheetClosed = new Promise(resolve => sheet.addEventListener('close', () => resolve(true), { once: true }));
    });
    await page.press('Escape');
    await page.eval(() => document.newRoleSheetClosed);
    check(await page.eval(() => document.activeElement.matches('.astryx-empty-state a[href$="sheet=new-role"]')), 'Focus moved away from the empty-state launcher');
  `)
})

test('role tables align desktop columns and retain narrow member labels', () => {
  chrome(['resize', '1280', '900'])
  browser(`
    for (const path of ['/admin/roles', '/admin/roles/synthetic-role']) {
      await page.open(base + path);
      check(await page.eval(() => {
        const table = document.querySelector('.roles-list table, .people-list table');
        const headings = [...table.querySelectorAll('thead th')];
        const cells = [...table.querySelector('tbody tr').children];
        return getComputedStyle(table).display === 'table' && headings.every((heading, index) =>
          Math.abs(heading.getBoundingClientRect().x - cells[index].getBoundingClientRect().x) < 1);
      }), 'Role table columns do not align');
    }
  `)
  chrome(['resize', '420', '900'])
  browser(`
    for (const path of ['/admin/roles']) {
      await page.open(base + path);
      check(await page.eval(() => {
        const table = document.querySelector('.roles-list table');
        const row = table.querySelector('tbody tr');
        return getComputedStyle(row).display === 'flex' &&
          [...row.querySelectorAll('[data-label]')].every(cell =>
            getComputedStyle(cell, '::before').content.includes(cell.dataset.label)) &&
          [...row.querySelectorAll('th, td[data-label]')].every(cell => cell.getBoundingClientRect().width > 0) &&
          document.documentElement.scrollWidth <= innerWidth;
      }), 'Narrow role table layout is broken');
    }
  `)
})

test('disabled person status takes precedence over a retained lockout', async () => {
  for (let attempt = 0; attempt < 5; attempt++) {
    const response = await fetch(fixture.clock.replace('/test/clock', '/v1/auth/login'), {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'synthetic-ordinary', password: 'CANARY-wrong-password' }),
    })
    assert.equal(response.status, 401)
  }
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    check(await page.eval(() => document.querySelector('.person-identity').innerText.includes('Locked')), 'Initial lockout is missing');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=true]');
    check(await page.eval(() => document.querySelector('.person-identity').innerText.includes('Disabled')), 'Lockout hides disabled status');
    check(await page.eval(() => [...document.querySelectorAll('.kv dt')].find(term => term.textContent === 'Locked').nextElementSibling.textContent.startsWith('Until ')), 'Lockout details were lost');
    await page.open(base + '/admin/users');
    check(await page.eval(() => document.querySelector('a[href="/admin/users/synthetic-ordinary"]').closest('tr').innerText.includes('Disabled')), 'List status disagrees with detail');
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    check(await page.eval(() => document.querySelector('.person-identity').innerText.includes('Locked')), 'Re-enabling hides the retained lockout');
  `)
})

test('user detail can disable and re-enable sign-in', () => {
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=true]');
    check(await page.eval(() => document.querySelector('form:has([name=enabled]) button').textContent === 'Enable…'), 'Disable was not saved');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    check(await page.eval(() => document.querySelector('form:has([name=enabled]) button').textContent === 'Disable…'), 'Enable was not saved');
  `)
})

test('user detail unlock clears a lockout caused by failed sign-ins', async () => {
  for (let attempt = 0; attempt < 5; attempt++) {
    const response = await fetch(fixture.clock.replace('/test/clock', '/v1/auth/login'), {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'synthetic-ordinary', password: 'CANARY-wrong-password' }),
    })
    assert.equal(response.status, 401)
  }
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    const failures = () => [...document.querySelectorAll('.kv dt')].find(term => term.textContent === 'Failed sign-ins').nextElementSibling.textContent;
    check(await page.eval(failures) === '5' && await page.eval(() => document.querySelector('.person-identity').innerText.includes('Locked')), 'Lockout was not shown');
    await page.click('form[action$="/unlock"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=expectedRevision][value="2"]');
    check(await page.eval(failures) === '0' && await page.eval(() => !document.querySelector('form[action$="/unlock"]')), 'Unlock did not clear attempts');
  `)
})

test('SSO user direct-role edits preserve rule access and offer no password reset', async () => {
  assert.equal((await fetch(fixture.clock.replace('/test/clock', '/test/sso'), { method: 'POST' })).status, 200)
  browser(`
    await page.open(base + '/admin/users?source=sso');
    check(await page.eval(() => document.querySelectorAll('tbody tr').length === 1 && document.querySelector('tbody').innerText.includes('SSO')), 'SSO source filter failed');
    await page.click('a[href="/admin/users/synthetic-sso"]');
    await page.wait('form[action$="/roles"]');
    check(await page.eval(() => !document.querySelector('form[action$="/password-reset"]')), 'SSO account offers a local password');
    check(await page.eval(() => !document.querySelector('[name=roleIds][type=checkbox]').checked), 'Rule grant was treated as a direct grant');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Synthetic Role · SSO rule')), 'Rule access was not shown');
    await page.click('form[action$="/roles"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('falcon-axi') && document.querySelector('[role=main]').innerText.includes('Synthetic Role · SSO rule')), 'Saving empty direct roles removed rule access');
    await page.click('[name=roleIds][type=checkbox]');
    await page.click('form[action$="/roles"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=expectedRevision][value="3"]');
    check(await page.eval(() => document.querySelector('[name=roleIds][type=checkbox]').checked), 'Direct role was not saved alongside rule grant');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Synthetic Role · Direct, SSO rule')), 'Effective tools lost an overlapping grant origin');
    await page.open(base + '/admin/roles/synthetic-role');
    check(await page.eval(() => document.querySelector('a[href="/admin/users/synthetic-sso"]').closest('tr').innerText.match(/Direct|SSO rule/g).join() === 'Direct,SSO rule'), 'Role membership lost an overlapping grant origin');
    await page.open(base + '/admin/users/synthetic-sso');
    await page.click('[name=roleIds][type=checkbox]');
    await page.click('form[action$="/roles"] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=expectedRevision][value="4"]');
    check(await page.eval(() => !document.querySelector('[name=roleIds][type=checkbox]').checked && document.querySelector('[role=main]').innerText.includes('Synthetic Role · SSO rule')), 'Removing direct role did not retain rule grant');
    await page.click('form[action$="/archive"] button');
    await page.wait('#confirmation[open]');
    await page.fill('#confirmation [data-confirm-name-input]', 'synthetic-sso');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action="/v1/admin/users"]');
    await page.open(base + '/admin/users/synthetic-sso');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Synthetic Role · SSO rule')
      && document.querySelector('[role=main]').innerText.includes('From Entra ID rule')
      && !document.querySelector('[role=main] form, [role=main] input')), 'Archived user lost read-only rule provenance');
  `)
})

test('user detail resets a password and the person must change it at sign-in', () => {
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('.more-menu summary');
    await page.click('a[data-sheet="sheet-reset-password"]');
    await page.wait('#sheet-reset-password[open]');
    await page.fill('[name=temporaryPassword]', 'CANARY-reset-password');
    check(await page.eval(() => document.querySelector('#sheet-reset-password [name=temporaryPassword]').type === 'password'
      && !document.querySelector('#sheet-reset-password [data-generate-password]')), 'Reset password must keep manual passwords masked');
    await page.click('form[action$="/password-reset"] button:not([type=button])');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Password change required')), 'Reset did not require password change');
    await page.open(base + '/admin');
    const menu = await openAccountMenu();
    await page.click(menu + ' form[action="/logout"] button');
    await page.wait('[name=username]');
    await page.fill('[name=username]', 'synthetic-ordinary');
    await page.fill('[name=password]', 'CANARY-reset-password');
    await page.click('button');
    await page.wait('[name=newPassword]');
    check(await page.eval(() => location.pathname === '/password'), 'Reset password did not open forced change');
  `)
})

test('R2: role creation errors stay accessible in the dialog and preserve the draft', () => {
  browser(`
    await page.open(base + '/admin/roles');
    const name = await page.eval(() => document.querySelector('tbody th a').textContent);
    await page.click('a[data-sheet=sheet-new-role]');
    await page.fill('#sheet-new-role [name=name]', name);
    await page.click('#sheet-new-role button[type=submit]');
    await page.wait('#sheet-new-role [data-sheet-message]:focus');
    check(await page.eval(() => document.querySelector('#sheet-new-role').matches(':modal') && document.activeElement.textContent.includes('INVALID_INPUT') && document.activeElement.getAttribute('role') === 'alert'), 'Duplicate-name error is inaccessible');
    check(await page.eval(() => document.querySelector('#sheet-new-role [name=name]').value) === name, 'Duplicate-name error lost the draft');
    await page.eval(() => { window.fetch = async () => { throw new TypeError('Synthetic network failure'); }; });
    await page.click('#sheet-new-role button[type=submit]');
    await page.wait('#sheet-new-role [data-sheet-message]:focus');
    check(await page.eval(() => document.activeElement.textContent.includes('Request could not complete.')), 'Network error is inaccessible');
    check(await page.eval(() => document.querySelector('#sheet-new-role [name=name]').value) === name, 'Network error lost the draft');
  `)
})

test('role and member tables align columns on desktop and stack readable rows on narrow screens', () => {
  for (const width of [1280, 420]) {
    chrome(['resize', String(width), '900'])
    browser(`
      for (const path of ['/admin/roles', '/admin/roles/synthetic-role']) {
        await page.open(base + path);
        check(await page.eval(() => {
          const table = document.querySelector('table');
          const headings = [...table.tHead.rows[0].cells];
          const rows = [...table.tBodies[0].rows];
          return rows.every(row => [...row.cells].every((cell, index) => {
            const bounds = cell.getBoundingClientRect();
            if (innerWidth > 760) {
              const heading = headings[index].getBoundingClientRect();
              return Math.abs(bounds.left - heading.left) < 1 && Math.abs(bounds.right - heading.right) < 1;
            }
            return index === 0 || bounds.width === 0 || bounds.top >= row.cells[0].getBoundingClientRect().bottom;
          })) && document.documentElement.scrollWidth <= innerWidth;
        }), 'Table layout broke on ' + path + ' at width ' + ${width});
      }
    `)
  }
})

test('role tool grants and membership explain effective tools and an empty role can be deleted', () => {
  browser(`
    await page.open(base + '/admin/roles');
    await page.click('a[data-sheet=sheet-new-role]');
    await page.fill('form[action="/v1/admin/roles"] [name=name]', 'Synthetic readers');
    await page.click('form[action="/v1/admin/roles"] button');
    await page.wait('[name=tools]');
    check(await page.eval(() => document.querySelector('h1').textContent === 'Synthetic readers'), 'New role did not open its page');
    await page.wait('.astryx-toast:not([data-type=error])');
    check(await page.eval(() => document.querySelector('.astryx-toast:not([data-type=error])').textContent === 'Role created. Choose the tools it grants.'), 'The role destination did not show its configured success message');
    const roleHref = await page.eval(() => location.pathname);
    await page.click('[name=tools][value="falcon-axi"]');
    await page.click('form:has([name=tools]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has([name=tools]) [name=expectedRevision][value="2"]');
    await page.open(base + '/admin/users/synthetic-ordinary');
    const roleId = roleHref.split('/').pop();
    await page.click('[name=roleIds][value="' + roleId + '"]');
    await page.click('form:has([name=roleIds]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('td a[href="' + roleHref + '"]');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('Direct')), 'Missing grant origin');
    await page.click('td a[href="' + roleHref + '"]');
    await page.wait('tbody a[href="/admin/users/synthetic-ordinary"]');
    check(await page.eval(() => !document.querySelector('form[data-method=DELETE]')), 'Nonempty role offered deletion');
    await page.click('tbody a[href="/admin/users/synthetic-ordinary"]');
    await page.wait('[name=roleIds]');
    await page.click('[name=roleIds][value="' + roleId + '"]');
    await page.click('form:has([name=roleIds]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form:has([name=roleIds]) [name=expectedRevision][value="3"]');
    await page.open(base + roleHref);
    await page.click('form[data-method=DELETE] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('#confirmation button[value=confirmed]').getAttribute('aria-disabled') === 'true'), 'Delete is enabled before the name is typed');
    await page.fill('[data-confirm-name-input]', 'Synthetic readers');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action="/v1/admin/roles"]');
    check(await page.eval(() => !document.querySelector('[role=main]').innerText.includes('Synthetic readers')), 'Deleted role remains in table');
  `)
})

async function cliSession(username = 'synthetic-ordinary', password = 'CANARY-local-password') {
  const response = await fetch(fixture.clock.replace('/test/clock', '/v1/auth/login'), {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }),
  })
  assert.equal(response.status, 200)
  return response.json() as Promise<{ accessToken: string; refreshToken: string }>
}

test('user detail revokes the selected CLI session while another session stays usable', async () => {
  const session = await cliSession()
  const second = await cliSession()
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('.session-table tbody form[action$="/revoke"] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('[data-consequence]').textContent.includes('access and refresh tokens')), 'Missing revoke consequence');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('.session-table tbody tr:only-child');
  `)
  const responses = await Promise.all([session, second].map(tokens => fetch(fixture.clock.replace('/test/clock', '/v1/me'), {
    headers: { authorization: 'Bearer ' + tokens.accessToken },
  })))
  assert.deepEqual(responses.map(response => response.status).sort(), [200, 401])
})

test('sign out everywhere on user detail ends the current browser and CLI sessions', async () => {
  const session = await cliSession('synthetic-user', 'CANARY-browser-password')
  browser(`
    await page.open(base + '/admin/users/synthetic-development-user');
    await page.click('form[action$="/sessions/revoke"]:not(.popover form) button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('[data-consequence]').textContent.includes('this browser')), 'Missing self sign-out consequence');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=username]');
    check(await page.eval(() => location.pathname === '/login'), 'Current browser was not signed out');
  `)
  const refresh = await fetch(fixture.clock.replace('/test/clock', '/v1/auth/refresh'), {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ refreshToken: session.refreshToken }),
  })
  assert.equal(refresh.status, 401)
})

test('archiving from detail hides the user and shows retained history when reopened', () => {
  browser(`
    await page.open(base + '/admin/users/synthetic-ordinary');
    await page.click('form[action$="/archive"] button');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('#confirmation button[value=confirmed]').getAttribute('aria-disabled') === 'true'), 'Archive did not require the typed username');
    await page.fill('#confirmation [data-confirm-name-input]', 'synthetic-ordinar');
    check(await page.eval(() => document.querySelector('#confirmation button[value=confirmed]').getAttribute('aria-disabled') === 'true'), 'Archive accepted a partial username');
    await page.click('#confirmation button[value=cancel]');
    check(await page.eval(() => !!document.querySelector('form[action$="/archive"]')), 'Cancel changed the user');
    await page.click('form[action$="/archive"] button');
    await page.wait('#confirmation[open]');
    await page.fill('#confirmation [data-confirm-name-input]', 'synthetic-ordinary');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action="/v1/admin/users"]');
    check(await page.eval(() => !document.querySelector('tbody a[href="/admin/users/synthetic-ordinary"]')), 'Archived user remains in table');
    await page.open(base + '/admin/users/synthetic-ordinary');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes('history is retained')), 'Archived state is missing');
    check(await page.eval(() => !document.querySelector('[role=main] form, [role=main] input')), 'Archived detail offers editing controls');
    check(await page.eval(() => document.querySelector('[role=main] a[href^="/admin/roles/"]').textContent === 'Synthetic Role · Direct'
      && document.querySelector('.card-meta').innerText.includes('Revision 2.')), 'Archived detail lost roles or change history');
    check(await page.eval(async () => {
      const response = await fetch('/v1/admin/users/synthetic-ordinary');
      return (await response.json()).roleIds.join(',') === 'synthetic-role';
    }), 'Archived detail changed retained membership');
  `)
})

test('ordinary account shows role tools and usable CLI guidance and can revoke its current browser', () => {
  chrome(['resize', '420', '900'])
  browser(`
    await page.open(base + '/admin');
    const menu = await openAccountMenu();
    await page.click(menu + ' form[action="/logout"] button');
    await page.wait('[name=username]');
    await page.fill('[name=username]', 'synthetic-ordinary');
    await page.fill('[name=password]', 'CANARY-local-password');
    await page.click('button');
    await page.wait('a[href="/cli/artium-axi.mjs"]');
    check(await page.eval(() => location.pathname === '/account'), 'Ordinary user did not reach account');
    await page.click('details.disclosure > summary');
    check(await page.eval(() => {
      const text = document.querySelector('[role=main]').innerText;
      return text.includes('Live malware: this archive may contain executable malware. Save only; do not extract or execute. Password protection is unverified; bytes are saved exactly as provided.')
        && text.includes('artium-axi download --help') && text.includes('250 MiB')
        && text.includes('Missing verified-save receipt remains unconfirmed.')
        && !document.querySelector('a[href^="/v1/transfers/"]');
    }), 'Archive guidance lost its warning, limits, receipt distinction or CLI-only save boundary');
    check(await page.eval(() => document.querySelector('.tool-grid').innerText.includes('CrowdStrike Falcon')), 'Granted tools are missing');
    check(await page.eval(() => document.querySelector('pre').textContent.includes(location.origin)), 'CLI uses wrong server');
    check(await page.eval(() => document.querySelector('[role=main]').innerText.includes("login --username 'synthetic-ordinary'")), 'CLI username is missing');
    check(await page.eval(() => {
      const help = document.querySelector('.page-help').textContent;
      return help.includes('your local username') && help.includes('Change password') && !help.includes('login --sso');
    }), 'Local account help lost its username or password guidance');
    check(await page.eval(() => {
      const table = document.querySelector('.session-table');
      const labels = [...table.querySelectorAll('time, button')].flatMap(control => {
        const walker = document.createTreeWalker(control, NodeFilter.SHOW_TEXT);
        const texts = [];
        while (walker.nextNode()) if (walker.currentNode.textContent.trim()) texts.push(walker.currentNode);
        return texts;
      });
      return labels.length > 0 && labels.every(label => {
        const range = document.createRange();
        range.selectNodeContents(label);
        return range.getClientRects().length === 1;
      });
    }), 'Session dates or revoke controls wrap into fragments at 420px');
    check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'Account page overflows the page');
    await page.click('form[action^="/v1/account/sessions/"]:not([action="/v1/account/sessions/revoke"]) button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=username]');
    check(await page.eval(() => location.pathname === '/login'), 'Revoked browser retained access');
  `)
})
