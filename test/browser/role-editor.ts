import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

// Expected behaviour comes from the proposal: section 2.3 (the requested demonstration), 2.2 (one review sheet, stale previews reopen it)
// and 2.5 (radio groups that work from the keyboard, focus held in the sheet and returned, 390px and both themes).

const { browser, resize } = useAdminBrowser('role-editor', 'role-editor')
const page = '/admin/roles/soc-analyst'
const radios = `
  const q = selector => JSON.stringify(selector);
  const radioName = instance => page.eval('[...document.querySelectorAll(' + q('[data-tool="gh-axi"] [data-target]') + ')].find(r => r.querySelector("strong").textContent === ' + q(instance) + ').querySelector("input[type=radio]").name');
  const level = async instance => page.eval('document.querySelector(' + q('input[name="' + await radioName(instance) + '"]:checked') + ')?.value');
  const press = async (instance, from, key) => { await page.eval('document.querySelector(' + q('input[name="' + await radioName(instance) + '"][value="' + from + '"]') + ').focus()'); await page.press(key); };
  const post = async (path, body) => { const status = await page.eval('fetch(' + q(path) + ', { method: "POST", headers: { "content-type": "application/json" }, body: ' + q(JSON.stringify(body)) + ' }).then(r => r.status)'); check(status === 200, path + ' answered ' + status); };
  const member = (userId, roleId) => post('/test/role-member', { userId, roleId });
  const socStart = async () => {
    await post('/test/role-access', { roleId: 'soc-analyst', tools: { 'gh-axi': { instances: { production: 'read', lab: 'read', 'eu-prod': 'read' } } } });
    for (const id of ['maya', 'tessa', 'lee']) await member(id, 'soc-analyst');
    await member('noor', null);
  };
  const hydrated = '[data-tool="gh-axi"] [data-tool-toggle]:not([hidden])';
  const openTool = () => page.eval(() => { if (document.querySelector('#tool-gh-axi-body').hidden) document.querySelector('[data-tool="gh-axi"] [data-tool-toggle]').click(); });
  const barText = () => page.eval(() => document.querySelector('[data-save-bar]').hidden ? '' : document.querySelector('[data-save-count]').textContent);
`

test('the keyboard sets Read/write, Read only and No access on three instances, and the review saves them for the three people', () => {
  browser(`${radios}
    await socStart();
    await page.open(base + '${page}');
    await page.wait('[data-tool="gh-axi"] [data-tool-toggle]:not([hidden])');
    check(await page.eval(() => document.querySelector('[data-save-bar]').hidden), 'The save bar shows before anything changed');
    await page.eval(() => document.querySelector('[data-tool="gh-axi"] [data-tool-toggle]').focus()); await page.press('Enter');
    check(await page.eval(() => !document.querySelector('#tool-gh-axi-body').hidden), 'Enter did not open the GitHub row');
    await press('production', 'read', 'ArrowRight');
    await press('eu-prod', 'read', 'ArrowLeft');
    const levels = [await level('production'), await level('lab'), await level('eu-prod')].join(',');
    check(levels === 'write,read,none', 'Arrow keys left the levels at ' + levels);
    const bar = await page.eval(() => [document.querySelector('[data-save-bar]').hidden, document.querySelector('[data-save-count]').textContent]);
    check(!bar[0] && bar[1] === '2 unsaved changes', 'Save bar: ' + JSON.stringify(bar));
    check(await page.eval(() => document.querySelector('[data-tool="gh-axi"] [data-per-instance]').hidden === false), 'Differing instances do not show Per instance');

    await page.eval(() => document.querySelector('#review-and-save').focus()); await page.press('Enter');
    await page.wait('#sheet-review[open] [data-review-content] h3');
    check(await page.eval(() => document.querySelector('#sheet-review').contains(document.activeElement)), 'Focus is not inside the review sheet');
    const review = await page.eval(() => document.querySelector('[data-review-content]').innerText);
    for (const text of ['2 access changes', 'GitHub production', 'GitHub eu-prod', 'This gives new read/write access', '3 people affected', 'read/write on GitHub production', 'access to GitHub eu-prod', 'Lee Tanaka', 'Maya Okafor', 'Tessa Brandt'])
      check(review.includes(text), 'The review does not say ' + text + ': ' + review);
    await page.press('Escape');
    check(await page.eval(() => !document.querySelector('#sheet-review').open && document.activeElement.id === 'review-and-save'), 'Escape did not close the review and return focus to Review and save');
    check(await level('production') === 'write', 'Closing the review lost the draft');

    await page.press('Enter');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    await page.eval(() => document.querySelector('[data-review-save]').focus()); await page.press('Enter');
    await page.wait('.toast');
    check(await page.eval(() => document.activeElement.tagName === 'H1' && document.querySelector('.toast').textContent.startsWith('SOC Analyst saved')), 'After the save focus is not on the heading with the result announced');
    const saved = [await level('production'), await level('lab'), await level('eu-prod')].join(',');
    check(saved === 'write,read,none', 'Saved levels: ' + saved);
    check(await page.eval(() => document.querySelector('[data-save-bar]').hidden), 'The save bar stays after the save');

    await page.open(base + '${page}?tab=history');
    await page.wait('.versions');
    const latest = await page.eval(() => document.querySelector('.versions > li').innerText);
    check(latest.includes('Current') && latest.includes('Synthetic User') && latest.includes('GitHub production') && latest.includes('GitHub eu-prod') && !latest.includes('GitHub lab'), 'History: ' + latest);
  `)
})

test('a change to the role’s people after the preview reopens the review with the new effect, and saving it then works', () => {
  browser(`${radios}
    await socStart();
    await page.open(base + '${page}');
    await page.wait('[data-tool="gh-axi"] [data-tool-toggle]:not([hidden])');
    await page.eval(() => { if (document.querySelector('#tool-gh-axi-body').hidden) document.querySelector('[data-tool="gh-axi"] [data-tool-toggle]').click(); });
    await press('lab', 'read', 'ArrowLeft');
    await page.click('#review-and-save');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    check((await page.eval(() => document.querySelector('[data-review-content]').innerText)).includes('3 people affected'), 'The first preview does not count three people');
    await member('noor', 'soc-analyst');
    await page.click('[data-review-save]');
    await page.wait('#sheet-review [data-review-content] [role=alert]');
    const stale = await page.eval(() => [document.querySelector('#sheet-review').open, document.activeElement.matches('[role=alert]'), document.querySelector('[data-review-content]').innerText]);
    check(stale[0] && stale[1], 'The stale review is not open with focus on its notice');
    check(stale[2].includes('changed since you opened the review') && stale[2].includes('4 people affected') && stale[2].includes('Noor Haddad'), 'The review does not show the new effect: ' + stale[2]);
    check(await level('lab') === 'none', 'The refused save changed the draft');
    await page.click('[data-review-save]');
    await page.wait('.toast');
    check(await level('lab') === 'none', 'The save after the new review did not keep lab at No access');
  `)
})

test('the role page fits 390px in light and dark themes, with every level control inside the screen', () => {
  try {
    for (const theme of ['light', 'dark']) {
      resize(1280, 900)
      browser(`
        await page.open(base + '${page}');
        await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
        await page.wait('html[data-theme="${theme}"]');
      `)
      resize(390, 844)
      browser(`
        await page.open(base + '${page}');
        await page.wait('html[data-theme="${theme}"] [data-tool="gh-axi"] .level-seg');
        const fit = await page.eval(() => {
          const shown = e => e.getClientRects().length > 0 && !e.closest('[hidden]');
          const out = [...document.querySelectorAll('.role-editor .level-seg label, .role-editor h3, .tabs a')].filter(shown).filter(e => { const r = e.getBoundingClientRect(); return r.left < 0 || r.right > innerWidth; }).map(e => e.textContent);
          const small = [...document.querySelectorAll('.role-editor .level-seg label')].filter(shown).filter(e => { const r = e.getBoundingClientRect(); return r.height < 24 || r.width < 24; }).length;
          return { overflow: document.documentElement.scrollWidth - innerWidth, out, small };
        });
        check(fit.overflow <= 0 && fit.out.length === 0 && fit.small === 0, '${theme} at 390px: ' + JSON.stringify(fit));
        const selected = await page.eval(() => { const s = getComputedStyle(document.querySelector('[data-tool="gh-axi"] .level-seg label:has(input:checked)')); return [s.borderTopWidth, s.borderTopColor, s.color]; });
        check(selected[0] === '1px' && selected[1] === selected[2], '${theme}: the selected level has no border in the text colour: ' + selected);
      `)
    }
  } finally { resize(1280, 900) }
})

test('All instances sets every instance at once, and Undo changes to this tool puts the tool back', () => {
  browser(`${radios}
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'gh-axi': { instances: { production: 'read', lab: 'read' } } } });
    await page.open(base + '/admin/roles/night-shift');
    await page.wait(hydrated); await openTool();
    check([await level('production'), await level('lab'), await level('eu-prod')].join(',') === 'read,read,none', 'The role did not start at read,read,none');
    await page.click('input[name="all.gh-axi"][value="write"]');
    const all = [await level('production'), await level('lab'), await level('eu-prod')].join(',');
    check(all === 'write,write,write', 'All instances left ' + all);
    check(await barText() === '3 unsaved changes', 'Save bar: ' + await barText());
    check(await page.eval(() => document.querySelector('[data-tool="gh-axi"] [data-per-instance]').hidden), 'Per instance shows when every instance has one level');
    await page.click('[data-tool="gh-axi"] [data-tool-undo]');
    const back = [await level('production'), await level('lab'), await level('eu-prod')].join(',');
    check(back === 'read,read,none', 'Undo left ' + back);
    check(await barText() === '', 'The save bar stays after Undo');
    check(await page.eval(() => document.activeElement.matches('[data-tool="gh-axi"] input:checked') && document.querySelector('[data-tool="gh-axi"] [data-tool-undo]').hidden), 'Undo did not move focus into the tool and hide itself');
  `)
})

test('a role with sudo on a host that has no sudo account opens with nothing unsaved and keeps that sudo through an unrelated save', () => {
  browser(`${radios}
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'gh-axi': { instances: { production: 'read' } } }, sshHosts: { 'build-02': { sudo: true } } });
    await page.open(base + '/admin/roles/night-shift');
    await page.wait(hydrated);
    check(await barText() === '', 'Opening the role shows unsaved changes: ' + await barText());
    const sudo = () => page.eval(() => { const s = document.querySelector('input[name="sudo.build-02"]'); return [s.checked, s.disabled]; });
    check(JSON.stringify(await sudo()) === '[true,true]', 'The stored sudo is not shown ticked and disabled: ' + await sudo());
    await openTool(); await press('production', 'read', 'ArrowRight');
    await page.click('#review-and-save'); await page.wait('#sheet-review[open] [data-review-save]:enabled');
    const review = await page.eval(() => document.querySelector('[data-review-content]').innerText);
    check(!review.includes('sudo'), 'The review lists a sudo change nobody made: ' + review);
    await page.click('[data-review-save]'); await page.wait('.toast');
    check(JSON.stringify(await sudo()) === '[true,true]', 'The unrelated save dropped the sudo: ' + await sudo());
  `)
})

test('on a host with no sudo account, moving the host to No access and back to Read/write restores the saved sudo and leaves nothing unsaved', () => {
  browser(`${radios}
    await post('/test/role-access', { roleId: 'night-shift', tools: {}, sshHosts: { 'build-02': { sudo: true } } });
    await page.open(base + '/admin/roles/night-shift');
    await page.wait('[data-tool="ssh-axi"] [data-tool-toggle]:not([hidden])');
    const sudo = () => page.eval(() => { const s = document.querySelector('input[name="sudo.build-02"]'); return JSON.stringify([s.checked, s.disabled]); });
    const host = level => page.eval('document.querySelector(' + q('input[name="host.build-02"][value="' + level + '"]') + ').click()');
    await host('none');
    check(await sudo() === '[false,true]', 'No access leaves sudo ticked or enabled: ' + await sudo());
    check(await barText() !== '', 'No access on the host shows nothing unsaved');
    await host('write');
    check(await sudo() === '[true,true]', 'Back at its saved level the host lost its saved sudo: ' + await sudo());
    check(await barText() === '', 'Back at the saved level the page still shows unsaved changes: ' + await barText());
  `)
})

test('Restore this version loads it as a draft for the one review, and Discard drops the draft and its banner', () => {
  browser(`${radios}
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'gh-axi': { instances: { production: 'write' } } } });
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'gh-axi': { instances: { production: 'read' } } } });
    await page.open(base + '/admin/roles/night-shift?tab=history');
    await page.wait('.versions');
    await page.eval(() => [...document.querySelectorAll('.versions > li')][1].querySelector('a[href*="restore="]').click());
    await page.wait('[data-restore-banner]'); await page.wait(hydrated);
    check(await barText() === '1 unsaved change', 'The restored draft shows: ' + await barText());
    check(await level('production') === 'write', 'The draft does not hold the restored level');
    await page.click('#review-and-save'); await page.wait('#sheet-review[open] [data-review-save]:enabled');
    const review = await page.eval(() => document.querySelector('[data-review-content]').innerText);
    check(review.includes('GitHub production') && review.includes('Read/write'), 'The review does not list the restored level: ' + review);
    await page.press('Escape');
    check(await page.eval(() => document.activeElement.id === 'review-and-save'), 'Escape did not return focus to Review and save');
    await page.click('[data-save-bar] button[type=reset]');
    check(await barText() === '' && await level('production') === 'read', 'Discard left the draft');
    check(await page.eval(() => !document.querySelector('[data-restore-banner]') && !location.search.includes('restore')), 'Discard left the draft banner or the restore address');
  `)
})

test('the save bar offers Discard and Review and save, and leaving with a draft asks first', () => {
  browser(`${radios}
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'gh-axi': { instances: { production: 'read' } } } });
    await page.open(base + '/admin/roles/night-shift');
    await page.wait(hydrated); await openTool();
    await press('production', 'read', 'ArrowRight');
    const buttons = await page.eval(() => [...document.querySelectorAll('[data-save-bar] button')].map(b => b.textContent.trim()));
    check(JSON.stringify(buttons) === '["Discard","Review and save"]', 'Save bar buttons: ' + JSON.stringify(buttons));
    const dialog = () => page.eval(() => { const d = document.querySelector('dialog[open]'); return d ? [d.querySelector('h2').textContent, ...[...d.querySelectorAll('button')].map(b => b.textContent.trim())].join('|') : ''; });
    await page.click('.tabs a[href*="tab=history"]');
    check(await dialog() === 'Leave without saving?|Keep editing|Discard changes', 'Leaving with a draft did not ask: ' + await dialog());
    await page.click('#leave [data-leave-stay]');
    check(await dialog() === '' && await level('production') === 'write' && await page.eval(() => !location.search.includes('tab=')), 'Keep editing did not keep the draft on the page');
    await page.click('.tabs a[href*="tab=history"]');
    await page.click('#leave [data-leave-go]'); await page.wait('.versions');
    check(await page.eval(() => location.search.includes('tab=history')), 'Discard changes did not leave');
  `)
})

test('Add people shows what each chosen person gains, asks again when that changed, and adds them', () => {
  browser(`${radios}
    await post('/test/role-access', { roleId: 'soc-analyst', tools: {} });
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'gh-axi': { instances: { lab: 'read' } } } });
    await member('maya', 'soc-analyst'); await member('noor', null);
    await page.open(base + '/admin/roles/night-shift?tab=people');
    await page.wait('a[data-sheet-trigger], a[href*="sheet=add-people"]');
    await page.eval(() => [...document.querySelectorAll('a, button')].find(b => b.textContent.trim() === 'Add people').click());
    await page.wait('#sheet-add-people[open] [data-candidate] input:enabled');
    await page.fill('[data-candidate-filter]', 'nobody-by-this-name');
    const empty = await page.eval(() => [...document.querySelectorAll('#sheet-add-people [data-candidates-empty]')].map(e => [e.hidden, e.textContent]));
    check(JSON.stringify(empty) === JSON.stringify([[false, 'Nobody listed matches. Press Enter to search everyone.']]), 'A filter matching nobody listed shows: ' + JSON.stringify(empty));
    await page.fill('[data-candidate-filter]', 'may');
    const visible = () => page.eval(() => [...document.querySelectorAll('[data-candidate]')].filter(c => !c.hidden).map(c => c.dataset.candidate).join(','));
    check(await visible() === 'maya', 'Search shows ' + await visible());
    await page.click('[data-candidate=maya] input');
    await page.wait('[data-candidate=maya] [data-candidate-effect] li');
    const effect = () => page.eval(() => document.querySelector('[data-candidate=maya]').innerText);
    check((await effect()).includes('Leaves SOC Analyst') && (await effect()).includes('read access to GitHub lab'), 'Maya: ' + await effect());
    await page.fill('[data-candidate-filter]', 'noor');
    check(await visible() === 'maya,noor', 'Search hid the chosen person: ' + await visible());
    await page.wait('[data-add-submit]:not([aria-disabled])');
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'gh-axi': { instances: { lab: 'write' } } } });
    await page.click('[data-add-submit]');
    await page.wait('#sheet-add-people [data-sheet-message]:not(:empty)');
    const stale = await page.eval(() => [document.querySelector('#sheet-add-people [data-sheet-message]').textContent, document.querySelector('[data-candidate=maya]').innerText]);
    check(stale[0].includes('changed since the preview') && stale[1].includes('read/write on GitHub lab'), 'The stale add: ' + JSON.stringify(stale));
    await page.click('[data-add-submit]');
    await page.wait('.toast');
    check(await page.eval(() => [...document.querySelectorAll('tbody tr strong')].some(s => s.textContent === 'Maya Okafor')), 'Maya is not listed after adding');
  `)
})

test('Remove reviews who leaves the role, Escape returns focus to that Remove, and removing saves', () => {
  browser(`${radios}
    await member('maya', 'night-shift');
    await page.open(base + '/admin/roles/night-shift?tab=people');
    await page.wait('fieldset.inline-gate:enabled [data-remove-member=maya]');
    await page.click('[data-remove-member=maya]');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    const review = await page.eval(() => document.querySelector('[data-review-content]').innerText);
    check(review.includes('Maya Okafor') && review.includes('1 person affected'), 'The remove review: ' + review);
    await page.press('Escape');
    check(await page.eval(() => document.activeElement.matches('[data-remove-member=maya]')), 'Escape did not return focus to Remove');
    await page.click('[data-remove-member=maya]');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    await page.click('[data-review-save]');
    await page.wait('.toast');
    check(await page.eval(() => ![...document.querySelectorAll('tbody tr strong')].some(s => s.textContent === 'Maya Okafor')), 'Maya is still listed after removing');
  `)
})

test('in shadow the After the move preview still filters its tools once scripts load', () => {
  browser(`${radios}
    await post('/test/access-model', { model: 'shadow' });
    try {
      await page.open(base + '/admin/roles/soc-analyst?view=after-move&show=all');
      await page.wait('form[data-role-filter] [data-hide-on-hydrate][hidden]');
      await page.fill('[data-tool-filter]', 'ssh');
      const shown = await page.eval(() => [[...document.querySelectorAll('section[data-tool]')].filter(t => !t.hidden).map(t => t.dataset.tool).join(','), document.querySelector('[data-tools-shown]').textContent]);
      check(shown[0] === 'ssh-axi' && shown[1].startsWith('1 of '), 'The preview filter shows ' + JSON.stringify(shown));
    } finally { await post('/test/access-model', { model: 'trial' }); }
  `)
})
