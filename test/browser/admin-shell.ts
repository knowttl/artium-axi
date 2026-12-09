import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

const { browser } = useAdminBrowser('smoke')

test('local password sign-in opens the administration overview', () => {
  browser(`
    check(await page.eval(() => location.pathname === '/admin'), 'Expected the signed-in overview');
  `)
})

test('activating Save on clean role tool grants neither submits nor opens confirmation', () => {
  browser(`
    await page.open(base + '/admin/roles/synthetic-role');
    await page.wait('form[action$="/tools"] [name=tools][type=checkbox]:enabled');
    const { submitted, confirmationOpen } = await page.eval(async () => {
      const form = document.querySelector('form[action$="/tools"]');
      let submitted = false;
      form.addEventListener('submit', () => { submitted = true; }, { once: true });
      const save = form.querySelector('button[type=submit]');
      if (save.getAttribute('aria-disabled') !== 'true') throw new Error('Clean Save is not marked disabled');
      save.click();
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return { submitted, confirmationOpen: document.querySelector('#confirmation').open };
    });
    check(!submitted && !confirmationOpen, 'Clean Save: form submitted ' + submitted + ', confirmation opened ' + confirmationOpen);
  `)
})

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

test('a connection check runs the synthetic Vectra tool and shows a passing result', () => {
  browser(`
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
      await page.open(base + '/admin/tools/' + tool + '/instances/' + name);
    };
    const trusted = await page.eval(async () => (await fetch('/test/trust-ca', { method: 'POST' })).ok);
    check(trusted, 'Could not install the loopback fixture CA');
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-browser-smoke' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent === 'Test passed.'), 'The synthetic tool run did not pass');
  `)
})

test('a created token stays in its one-time dialog without a document event', () => {
  browser(`
    await page.open(base + '/admin/tools/vectra-axi');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=enabled][value=false]');
    for (const dismissal of [true, false, 'Done', 'Escape']) {
      await page.open(base + '/account');
      check(await page.eval(() => document.querySelector('#created-token input').value === ''), 'The token field was not empty on load');
      await page.fill('form[action="/v1/account/tokens"] [name=label]', 'One-time token ' + dismissal);
      await page.click('details:has([name="tool:vectra-axi"]) > summary');
      await page.click('details[open] [name="tool:vectra-axi"]');
      await page.eval(() => {
        document.addEventListener('artium-created-token', () => { document.testCreatedTokenEvent = true; }, { once: true });
        const fetch = window.fetch;
        window.fetch = async (input, options) => {
          const response = await fetch.call(window, input, options);
          if (options?.method === 'POST' && response.ok && new URL(response.url).pathname === '/v1/account/tokens') {
            window.fetch = fetch;
            document.testIssuedToken = (await response.clone().json()).token;
          }
          return response;
        };
      });
      await page.click('form[action="/v1/account/tokens"] button');
      await page.wait('#created-token:modal input:focus');
      check(await page.eval(() => {
        const issued = document.testIssuedToken;
        delete document.testIssuedToken;
        return typeof issued === 'string' && issued.startsWith('artd_') && document.querySelector('#created-token input').value === issued;
      }), 'The dialog did not show the issued token');
      check(await page.eval(() => !document.testCreatedTokenEvent), 'Token creation broadcast a document event');
      check(await page.eval(() => !document.documentElement.outerHTML.includes(document.querySelector('#created-token input').value)), 'The token is in the page markup');
      check(await page.eval(() => !JSON.stringify([...Object.entries(sessionStorage), ...Object.entries(localStorage)]).includes('artd_') && !location.href.includes('artd_')), 'The token reached browser storage or the URL');
      if (typeof dismissal === 'boolean') {
        await page.eval('() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: ' + dismissal + ' }))');
        check(await page.eval(() => document.querySelector('#created-token input').value === ''), 'The token stayed in the field when the page was hidden');
      } else {
        await page.eval(() => {
          const field = document.querySelector('#created-token input');
          document.documentElement.setAttribute('data-test-dismissing', '');
          sessionStorage.removeItem('test-token-cleared-before-unload');
          window.addEventListener('beforeunload', () => {
            sessionStorage.setItem('test-token-cleared-before-unload', String(field.value === ''));
          }, { once: true });
        });
        if (dismissal === 'Escape') await page.press('Escape');
        else await page.click('#created-token button');
        await page.wait('html:not([data-test-dismissing]) tr[data-token]');
        check(await page.eval(() => performance.getEntriesByType('navigation')[0].type === 'reload'), 'Dismissal did not reload the account');
        check(await page.eval(() => sessionStorage.getItem('test-token-cleared-before-unload') === 'true'), 'Dismissal did not clear the token before pagehide');
        check(await page.eval(() => !document.querySelector('#created-token').open && document.querySelector('#created-token input').value === ''), 'The token dialog was open or populated after reload');
      }
    }
  `)
})
