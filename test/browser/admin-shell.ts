import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

const { browser } = useAdminBrowser('smoke')

test('local password sign-in opens the administration overview', () => {
  browser(`
    check(await page.eval(() => location.pathname === '/admin'), 'Expected the signed-in overview');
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

for (const confirm of [false, true]) test(`overlapping GitHub cancel and poll challenges ${confirm ? 'retry only cancellation after reauthentication' : 'release the form after dismissing reauthentication'}`, () => {
  browser(`
    await page.open(base + '/admin/tools/gh-axi');
    await page.eval(() => {
      const send = window.fetch.bind(window);
      const device = '/v1/admin/tools/gh-axi/device';
      const challenge = () => Response.json({ error: { code: 'REAUTH_REQUIRED', source: 'artium-axi', requestId: 'req-1',
        message: 'Recent identity confirmation is required.', next: 'Confirm your identity.' } }, { status: 401 });
      let polls = 0;
      let cancels = 0;
      window.fetch = async (url, options) => {
        if (url === device) return Response.json({ connectionId: '123e4567-e89b-42d3-a456-426614174000',
          userCode: 'WXYZ-2345', verificationUri: 'https://github.example/login/device', expiresAt: Date.now() + 900_000, interval: 1 });
        if (url === device + '/poll') {
          document.body.dataset.githubPolls = String(++polls);
          if (polls > 1) return Response.json({ status: 'pending', interval: 30 });
          return new Promise(resolve => {
            window.finishGithubPoll = () => {
              const response = challenge();
              const copy = response.clone();
              response.clone = () => ({ json: async () => {
                const body = await copy.json();
                document.body.dataset.pollChallengeRead = '';
                return body;
              } });
              resolve(response);
            };
          });
        }
        if (url === device + '/cancel') return ++cancels === 1 ? challenge() : Response.json({ status: 'cancelled' });
        return send(url, options);
      };
    });
    await page.fill('[data-connect-github] [name=instance]', 'stub');
    await page.fill('[data-connect-github] [name=origin]', 'https://github.example');
    await page.click('[data-connect-github] button');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('body[data-github-polls="1"]');
    await page.click('[data-cancel-github]');
    await page.wait('#reauth-dialog[open]');
    await page.eval(() => window.finishGithubPoll());
    await page.wait('body[data-poll-challenge-read]');
    ${confirm ? `await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
    await page.click('#reauth-dialog button:not([type=button])');` : "await page.click('[data-reauth-cancel]');"}
    await page.wait('#reauth-dialog:not([open])');
    check(await page.eval(() => document.body.dataset.githubPolls === '1'), 'A poll was retried after Cancel connection');
    await page.wait('[data-connect-github] button[type=submit]:not(:disabled)');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent === ${JSON.stringify(confirm
      ? 'Connection cancelled. The saved credential is unchanged.' : 'Cancellation could not be confirmed. Reload to check the credential.')}),
      'The form did not report the cancellation result');
  `)
})
