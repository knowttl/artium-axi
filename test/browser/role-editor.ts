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
`

test('the keyboard sets Read/write, Read only and No access on three instances, and the review saves them for the three people', () => {
  browser(`${radios}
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
    check(!bar[0] && bar[1] === '2 unsaved changes to SOC Analyst', 'Save bar: ' + JSON.stringify(bar));
    check(await page.eval(() => document.querySelector('[data-tool="gh-axi"] [data-per-instance]').hidden === false), 'Differing instances do not show Per instance');

    await page.eval(() => document.querySelector('[data-review]').focus()); await page.press('Enter');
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
    await page.open(base + '${page}');
    await page.wait('[data-tool="gh-axi"] [data-tool-toggle]:not([hidden])');
    await page.eval(() => { if (document.querySelector('#tool-gh-axi-body').hidden) document.querySelector('[data-tool="gh-axi"] [data-tool-toggle]').click(); });
    await press('lab', 'read', 'ArrowLeft');
    await page.click('[data-review]');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    check((await page.eval(() => document.querySelector('[data-review-content]').innerText)).includes('3 people affected'), 'The first preview does not count three people');
    await page.eval(() => fetch('/test/role-member', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ userId: 'noor', roleId: 'soc-analyst' }) }));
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
