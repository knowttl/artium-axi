import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

// The journey from proposal section 2.2: an administrator changes a person's role after seeing what changes, reads what the person can use and why, checks calls, and the person then sees only what they can use.
// It runs on the access fixture: Maya Okafor on SOC Analyst (production Read/write, lab Read only), with eu-prod and restricted given by no role.
const { browser, resize } = useAdminBrowser('person-access', 'access')
const person = '/admin/users/synthetic-maya'
const helpers = `
  const rows = () => page.eval(() => [...document.querySelectorAll('[data-access-row]')].map(r => [...r.children].map(c => c.innerText.replace(/\\s+/g, ' ').trim())));
  const focused = () => page.eval(() => document.activeElement.textContent.trim() || document.activeElement.value);
  const fitsWidth = () => page.eval(() => document.documentElement.scrollWidth <= innerWidth);
  // Every row is a card and every labelled cell shows its column name before the value.
  const stacked = heading => page.eval('(' + (h => { const t = document.querySelector(h).closest('section').querySelector('table'), rows = [...t.tBodies[0].rows]; return rows.length > 0 && getComputedStyle(t.tHead).position === 'absolute' && rows.every(r => getComputedStyle(r).display === 'flex' && [...r.cells].filter(c => c.dataset.label).every(c => getComputedStyle(c, '::before').content === JSON.stringify(c.dataset.label + ' '))) }) + ')(' + JSON.stringify(heading) + ')');
`

test('Change role opens on the current role with nothing left of a choice or preview that was closed', () => {
  browser(`${helpers}
    const sheet = () => page.eval(() => { const s = document.getElementById('sheet-change-role'), save = s.querySelector('.sheet-foot button[type=submit]'); return [s.querySelector('[name=role]:checked').value, document.activeElement.value, s.querySelectorAll('li').length, save.textContent.trim(), save.disabled].join(); });
    const open = async () => { await page.eval(() => document.getElementById('change-role-opener').focus()); await page.press('Enter'); await page.wait('#sheet-change-role:modal'); };
    const closed = async () => { await page.wait('#sheet-change-role:not([open])'); check(await page.eval(() => document.activeElement.id === 'change-role-opener'), 'Closing the sheet did not return focus to Change role'); };
    const failures = [], fresh = async after => { if (await sheet() !== 'soc-analyst,soc-analyst,0,Save role,true') failures.push('After ' + after + ', it opened as ' + await sheet()); };
    await page.open(base + '${person}');
    await page.wait('#effective-access-title');
    await open();
    await page.press('ArrowUp');
    await page.press('Escape');
    await closed();
    await open();
    await fresh('Escape on another role');

    await page.open(base + '${person}?sheet=change-role&role=responder');
    await page.wait('#sheet-change-role:modal');
    check(await sheet() === 'responder,responder,2,Save role: Responder,false', 'The preview does not show the proposed role: ' + await sheet());
    await page.eval(() => [...document.querySelectorAll('#sheet-change-role .sheet-foot a')].find(a => a.textContent.trim() === 'Cancel').click());
    await closed();
    await open();
    await fresh('Cancel on a preview');
    check(!failures.length, failures.join(String.fromCharCode(10)));
  `)
})

test('the administrator changes the role by keyboard after seeing what changes, and the table gives each instance with its reason', () => {
  browser(`${helpers}
    await page.open(base + '${person}');
    await page.wait('#effective-access-title');
    check(JSON.stringify(await rows()) === JSON.stringify([
      ['VE Vectra', 'lab', 'Read only', 'Reads only', 'From role SOC Analyst.'],
      ['VE Vectra', 'production', 'Read/write', 'Reads only', 'From role SOC Analyst.'],
    ]), 'Wrong effective access: ' + JSON.stringify(await rows()));

    await page.wait('#change-role-opener');
    await page.eval(() => document.getElementById('change-role-opener').focus());
    await page.press('Enter');
    await page.wait('#sheet-change-role:modal');
    check(await page.eval(() => document.activeElement.name === 'role' && document.activeElement.value === 'soc-analyst' && document.activeElement.checked), 'Opening the sheet did not focus the current role');
    await page.press('ArrowUp');
    check(await page.eval(() => document.activeElement.value === 'responder' && document.activeElement.checked), 'The arrow key did not go from the current role to its neighbour');
    await page.press('Tab');
    check(await focused() === 'Show what changes', 'Tab after the role did not reach Show what changes: ' + await focused());
    await page.press('Enter');
    await page.wait('#change-role-preview');
    await page.wait('#sheet-change-role .sheet-foot button[type=submit]:not(:disabled)');
    const preview = await page.eval(() => [...document.querySelectorAll('#sheet-change-role li')].map(li => li.innerText.trim()));
    check(JSON.stringify(preview) === JSON.stringify(['Vectra eu-prod: No access → Read only. Raw API: No → Reads only', 'Vectra lab: Read only → Read/write']), 'Wrong preview: ' + JSON.stringify(preview));
    const saveButton = () => page.eval(() => { const b = document.querySelector('#sheet-change-role .sheet-foot button[type=submit]'); return b.disabled + ' ' + b.textContent.trim(); });
    const showButton = () => page.eval(() => document.querySelector('#sheet-change-role [data-preview-again]').textContent.trim());
    check(await page.eval(() => document.activeElement.name === 'role' && document.activeElement.value === 'responder'), 'The previewed role is not focused');
    await page.press('ArrowDown');
    check(await saveButton() === 'true Save role: Responder' && await showButton() === 'Show what changes again', 'Choosing another role kept the save of the previewed one: ' + await saveButton() + ' / ' + await showButton());
    await page.press('ArrowUp');
    check(await saveButton() === 'false Save role: Responder' && await showButton() === 'Show what changes', 'Choosing the previewed role again did not restore its save: ' + await saveButton());
    await page.press('Tab'); await page.press('Tab'); await page.press('Tab');
    check(await focused() === 'Save role: Responder', 'Tab did not reach Save role: ' + await focused());
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    check((await page.eval(() => document.querySelector('#confirmation').innerText)).includes('2 access changes apply on their next call. Their role goes from SOC Analyst to Responder.'), 'The confirmation does not name the change');
    check(await page.eval(async () => (await fetch('/test/lock-instance', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'lab' }) })).ok), 'Could not lock lab');
    await page.press('Tab');
    check(await focused() === 'Change role', 'Tab in the confirmation did not reach Change role');
    await page.press('Enter');
    await page.wait('#sheet-change-role[open] [role=alert]');
    const stale = await page.eval(() => document.getElementById('sheet-change-role').innerText);
    check(stale.includes('What this change does changed since your preview. Nothing was saved.') && stale.includes('Vectra lab: Read only → Read only (locked read only)'), 'The stale save did not reopen with the new effect: ' + stale);
    await page.eval(() => document.querySelector('#sheet-change-role .sheet-foot button[type=submit]').focus());
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    await page.press('Tab'); await page.press('Enter');
    await page.wait('#sheet-change-role:not([open])');
    for (let i = 0; i < 50 && !(await page.eval(() => document.body.innerText.includes('Role changed.'))); i++) await page.wait(100);
    check(await page.eval(() => document.body.innerText.includes('Role changed.')), 'No Role changed message');
    check(JSON.stringify((await rows()).map(r => r[1] + ' ' + r[2] + ' ' + r[4])) === JSON.stringify(['eu-prod Read only From role Responder.', 'lab Read only Responder gives read/write, but this instance is locked read only for everyone.', 'production Read/write From role Responder.']),
      'The table did not follow the new role: ' + JSON.stringify(await rows()));
  `)
})

test('Check a call answers each kind with what decided, and names the Safety limits for an allowed change', () => {
  const ask = (instance: string, call: string) => `
    await page.open(base + '${person}');
    await page.wait('#check-a-call');
    await page.eval(() => {
      const form = document.getElementById('check-a-call');
      form.elements.target.value = [...form.elements.target.options].find(o => o.textContent === 'Vectra: ${instance}').value;
      form.elements.call.value = '${call}';
      [...form.querySelectorAll('button')].find(b => b.textContent.trim() === 'Check').focus();
    });
    await page.press('Enter');
    await page.wait('#check-answer');
    answer = await page.eval(() => document.getElementById('check-answer').innerText);
    sentence = await page.eval(() => document.querySelector('#check-answer input').value);
  `
  browser(`${helpers} let answer, sentence;
    ${ask('eu-prod', 'change')}
    check(answer.includes('Denied') && answer.includes('The role'), 'A change on Read only was not denied by the role: ' + answer);
    check(sentence === 'Maya Okafor, Vectra eu-prod, a change: Denied. Your role gives Read only on this instance. Ask an administrator for Read/write on this instance through your role.', 'Wrong sentence: ' + sentence);
    ${ask('production', 'change')}
    check(answer.includes('Allowed for listed actions'), 'A change on Read/write was not allowed for the listed actions: ' + answer);
    check(await page.eval(() => document.querySelector('#check-answer a[href="/admin/tools/vectra-axi?tab=limits"]') !== null), 'No link to the Safety limits');
    ${ask('restricted', 'read')}
    check(answer.includes('Denied') && answer.includes('The role gives no access here'), 'A read on an instance no role gives was not denied: ' + answer);
  `)
})

test('the person page fits 390px in both themes, with each row of the table a stacked card that names its columns', () => {
  for (const theme of ['light', 'dark']) {
    resize(390, 844)
    browser(`${helpers}
      await page.open(base + '${person}');
      await page.wait('#effective-access-title');
      await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
      await page.wait('html[data-theme="${theme}"]');
      await page.wait('#effective-access-title');
      check(await fitsWidth(), 'The person page overflows 390px in ${theme}');
      check(await stacked('#effective-access-title'), 'The person table is not stacked cards in ${theme}');
    `)
    resize(1280, 800)
  }
})

test('after a restore, the administrator accepts one line by name and applies the reduction of the other', () => {
  browser(`
    await page.eval(() => fetch('/test/restore-review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }).then(r => r.json()));
    await page.open(base + '/admin/access-restore');
    await page.wait('#restore-line-1');
    const titles = () => page.eval(() => [...document.querySelectorAll('main tbody strong')].map(e => e.textContent.trim()));
    const both = await titles();
    check(both.length === 2 && both[0].includes('Vectra has other limits') && both[1].includes('restricted'), 'Wrong lines: ' + JSON.stringify(both));
    await page.fill('#restore-line-0', 'vectra-axi');
    await page.eval(() => document.querySelector('#restore-line-0').form.querySelector('button').click());
    await page.click('#confirmation [value=confirmed]');
    await page.wait('main tbody tr:only-child');
    check(JSON.stringify(await titles()) === JSON.stringify([both[1]]), 'Accepting the limits left: ' + JSON.stringify(await titles()));
    await page.eval(() => [...document.querySelectorAll('main tbody form')].find(f => f.querySelector('[name=action]').value === 'reduce').querySelector('button').click());
    await page.click('#confirmation [value=confirmed]');
    for (let i = 0; i < 50 && !(await page.eval(() => document.querySelector('main').innerText)).includes('No restore review is open'); i++) await page.wait(100);
    check((await page.eval(() => document.querySelector('main').innerText)).includes('No restore review is open'), 'The review did not close');
  `)
})

test('signed in as the person, the Account page lists what they can use with the CLI line and never names the hidden instance', () => {
  browser(`${helpers}
    await page.eval(() => document.querySelector('form[action="/logout"]').submit());
    await page.wait('[name=username]');
    await page.fill('[name=username]', 'maya.okafor');
    await page.fill('[name=password]', 'CANARY-local-password');
    await page.click('button');
    await page.wait('#your-access-title');
    const listed = await page.eval(() => [...document.querySelector('[aria-labelledby=your-access-title]').querySelectorAll('tbody tr')].map(r => r.innerText.replace(/\\s+/g, ' ').trim()));
    check(JSON.stringify(listed) === JSON.stringify([
      'VE Vectra eu-prod Read only Reads only artium-axi --instance eu-prod vectra-axi',
      'VE Vectra lab Read only Locked read only for everyone Reads only artium-axi --instance lab vectra-axi',
      'VE Vectra production Read/write Reads only artium-axi --instance production vectra-axi',
    ]), 'Wrong Account access: ' + JSON.stringify(listed));
    check(await page.eval(() => !document.documentElement.outerHTML.includes('restricted')), 'The Account page names the hidden instance');
  `)
  for (const theme of ['light', 'dark']) {
    resize(390, 844)
    browser(`${helpers}
      await page.open(base + '/account');
      await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
      await page.wait('html[data-theme="${theme}"]');
      await page.wait('#your-access-title');
      check(await fitsWidth(), 'The Account page overflows 390px in ${theme}');
      check(await stacked('#your-access-title'), 'The Account table is not stacked cards in ${theme}');
    `)
    resize(1280, 800)
  }
})
