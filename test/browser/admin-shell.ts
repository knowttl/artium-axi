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

test('the Graph operation picker filters pinned IDs and clears only the chosen group', () => {
  browser(`
    const deletes = ['mail.folder.delete', 'mail.message.trash', 'mail.rule.delete'];
    const member = 'mg.entra.group.member.add';
    const mark = 'mail.message.mark';
    const flag = 'mail.message.flag';
    const operation = id => '[name=operations][value="' + id + '"]';
    const mail = 'details:has(' + operation(mark) + ')';
    const view = value => page.click('label:has([name=show][value=' + value + '])');
    const equals = (actual, expected, message) => check(JSON.stringify(actual) === JSON.stringify(expected), message + ': ' + JSON.stringify(actual));
    const visible = () => page.eval(() => [...document.querySelectorAll('details[open]:not([hidden]) [data-op]:not([hidden]) [name=operations]')].map(input => input.value).sort());
    const checked = () => page.eval(() => new FormData(document.querySelector('form[action$="/write-access"]')).getAll('operations').sort());
    const closeMail = async () => {
      await page.click(mail + ' > summary');
      await page.wait(mail + ':not([open])');
    };

    await page.open(base + '/admin/tools/mg-axi?tab=writes&show=deletes');
    await page.wait('.ops-actions:not([hidden])');
    equals(await visible(), deletes, 'Deletes deep link showed the wrong operations');
    await view('all');
    await closeMail();
    await view('deletes');
    equals(await visible(), deletes, 'Deletes did not reopen Mail with the right operations');

    await view('all');
    await page.click(operation(mark));
    await page.click(operation(flag));
    await closeMail();
    await view('selected');
    equals(await visible(), [flag, mark], 'Selected did not reopen Mail with the checked operations');
    await page.click(operation(flag));
    equals(await visible(), [mark], 'Selected did not update after unchecking an operation');

    await view('all');
    await page.fill('[name=q]', 'Add member');
    equals(await visible(), [member], 'The label filter showed the wrong operations');
    await page.click(operation(member));
    await page.fill('[name=q]', '');
    equals(await checked(), [mark, member], 'The two groups did not start checked');
    await page.click(mail + ' [data-ops-select=none]');
    equals(await checked(), [member], 'Group Clear all left the wrong operations checked');
  `)
})
