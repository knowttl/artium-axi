import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

const { browser } = useAdminBrowser('controls')

const helpers = `
  const settle = () => page.eval(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const text = selector => page.eval('() => document.querySelector(' + JSON.stringify(selector) + ')?.textContent.replace(/\\\\s+/g, " ").trim() ?? null');
  const clickText = async (selector, label) => {
    const found = await page.eval('() => { const el = [...document.querySelectorAll(' + JSON.stringify(selector) + ')].find(e => e.textContent.trim() === ' + JSON.stringify(label) + ' && !e.closest("[hidden]")); if (el) el.click(); return Boolean(el); }');
    check(found, 'No ' + selector + ' labelled ' + label);
  };
  const saveBar = () => page.eval(() => {
    const bar = [...document.querySelectorAll('[role=region][aria-label="Unsaved changes"]')].find(b => !b.hidden && b.getClientRects().length);
    if (!bar) return null;
    const buttons = [...bar.querySelectorAll('button')].filter(b => !b.hidden).map(b => b.textContent.trim());
    return { text: bar.textContent.replace(/\\s+/g, ' ').trim(), buttons };
  });
  const openDialog = () => page.eval(() => {
    const d = [...document.querySelectorAll('dialog[open]')].at(-1);
    return d ? { title: d.querySelector('h2')?.textContent.trim(), buttons: [...d.querySelectorAll('button')].filter(b => !b.hidden && b.getClientRects().length).map(b => b.textContent.trim()) } : null;
  });
  const hydrated = () => page.wait('fieldset[data-hydration-gate]:not([disabled])');
`

test('O4: Raw API on a role is a checkbox in one tracked form, saved once through the save bar', () => {
  browser(`${helpers}
    await page.open(base + '/admin/roles/synthetic-role');
    await hydrated();
    const control = await page.eval(() => {
      const box = document.querySelector('input[aria-label="Allow Raw API for Vectra"]');
      return box && { type: box.type, role: box.getAttribute('role'), sameForm: box.form === document.querySelector('input[name=tools][value="vectra-axi"]').form };
    });
    check(control && control.type === 'checkbox' && control.role === null, 'Raw API control is not a plain checkbox: ' + JSON.stringify(control));
    check(control.sameForm, 'Raw API and tool grants are separate forms');
    check(await saveBar() === null, 'Save bar is shown before any change');
    check(await page.eval(() => ![...document.querySelectorAll('main button')].some(b => /^Save/.test(b.textContent.trim()) && b.getClientRects().length && !b.disabled && b.getAttribute('aria-disabled') !== 'true')), 'An enabled Save button is shown on a clean page');

    await page.click('input[aria-label="Allow Raw API for Vectra"]');
    await settle();
    const bar = await saveBar();
    check(bar && bar.text.startsWith('1 unsaved change') && JSON.stringify(bar.buttons) === '["Discard","Save"]', 'Wrong save bar after one change: ' + JSON.stringify(bar));

    await page.click('nav[aria-label=Administration] a[href="/admin/users"]');
    await settle();
    const leave = await openDialog();
    check(leave && leave.title === 'Leave without saving?' && leave.buttons.includes('Keep editing') && leave.buttons.includes('Discard changes'), 'No leave prompt: ' + JSON.stringify(leave));
    await clickText('dialog[open] button', 'Keep editing');
    await settle();
    check(await page.eval(() => location.pathname === '/admin/roles/synthetic-role' && document.querySelector('input[aria-label="Allow Raw API for Vectra"]').checked), 'Keep editing lost the page or the draft');

    await page.click('input[name=tools][value="az-axi"]');
    await settle();
    check((await saveBar())?.text.startsWith('2 unsaved changes'), 'Save bar does not count both changes');
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    const confirm = await openDialog();
    check(confirm.title.endsWith('?') && confirm.buttons.includes('Save changes'), 'Wrong role save confirmation: ' + JSON.stringify(confirm));
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('input[aria-label="Allow Raw API for Vectra"][checked]');
    await hydrated();
    const saved = await page.eval(() => ({ raw: document.querySelector('input[aria-label="Allow Raw API for Vectra"]').checked, azure: document.querySelector('input[name=tools][value="az-axi"]').checked }));
    check(saved.raw && !saved.azure, 'One save did not apply both changes: ' + JSON.stringify(saved));
    check(await saveBar() === null, 'Save bar is still shown after saving');

    await page.click('input[aria-label="Allow Raw API for Vectra"]');
    await settle();
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
    await settle();
    check(await page.eval(() => document.querySelector('input[aria-label="Allow Raw API for Vectra"]').checked), 'Discard did not restore the saved value');
    check(await saveBar() === null, 'Save bar is still shown after Discard');

    await page.click('input[aria-label="Allow Raw API for Vectra"]');
    await settle();
    await page.click('nav[aria-label=Administration] a[href="/admin/users"]');
    await settle();
    await clickText('dialog[open] button', 'Discard changes');
    await page.wait('nav[aria-label=Administration] a[href="/admin/users"][aria-current=page]');
    await page.open(base + '/admin/roles/synthetic-role');
    check(await page.eval(() => document.querySelector('input[aria-label="Allow Raw API for Vectra"]').checked), 'Discard changes saved the abandoned draft');
  `)
})

test('O4: the save bar is readable in both themes', () => {
  for (const theme of ['light', 'dark']) {
    browser(`${helpers}
      await page.open(base + '/admin/roles/synthetic-role');
      await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
      await page.wait('html[data-theme="${theme}"][data-astryx-theme]');
      await hydrated();
      await page.click('input[name=tools][value="az-axi"]');
      await settle();
      const ratio = await page.eval(() => {
        const bar = document.querySelector('[role=region][aria-label="Unsaved changes"]:not([hidden])');
        const rgb = c => c.match(/[\\d.]+/g).slice(0, 3).map(Number).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
        const lum = c => { const [r, g, b] = rgb(c); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
        const s = getComputedStyle(bar), a = lum(s.color), b = lum(s.backgroundColor);
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      });
      check(ratio >= 4.5, 'Save bar text contrast in ${theme} is ' + ratio);
      await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
    `)
  }
})

test('O5: the tool switch confirmation names the action as a question and repeats the verb', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi');
    await hydrated();
    await page.click('form[action="/v1/admin/tools/vectra-axi"] button[role=switch]');
    await page.wait('#confirmation[open]');
    let dialog = await openDialog();
    check(dialog.title === 'Turn on Vectra?' && dialog.buttons.includes('Turn on') && !dialog.buttons.includes('Enabled'), 'Wrong turn-on confirmation: ' + JSON.stringify(dialog));
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('form[action="/v1/admin/tools/vectra-axi"] button[role=switch][aria-checked=true]');
    await hydrated();
    await page.click('form[action="/v1/admin/tools/vectra-axi"] button[role=switch]');
    await page.wait('#confirmation[open]');
    dialog = await openDialog();
    check(dialog.title === 'Turn off Vectra?' && dialog.buttons.includes('Turn off'), 'Wrong turn-off confirmation: ' + JSON.stringify(dialog));
    await page.click('#confirmation [data-confirm-cancel]');
  `)
})

test('O6: Write permissions text follows Allow writes and an empty selection fails before confirmation', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    const allow = 'form[action$="/write-access"] input[name=enabled]';
    check(await page.eval(() => { const box = document.querySelector('form[action$="/write-access"] input[name=enabled]'); return box.type === 'checkbox' && box.getAttribute('role') === null; }), 'Allow writes is still a switch inside a form with Save');
    const hint = () => page.eval(() => document.getElementById(document.querySelector('form[action$="/write-access"] input[name=enabled]').getAttribute('aria-describedby'))?.textContent.trim() ?? '');
    check((await hint()).startsWith('Off.'), 'Initial Allow writes text: ' + await hint());
    await page.click(allow);
    await settle();
    check((await hint()).startsWith('On.'), 'Allow writes text does not follow the control: ' + await hint());

    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await settle();
    check(await page.eval(() => !document.querySelector('#confirmation').open), 'Confirmation opened before validation');
    const error = await page.eval(() => { const e = [...document.querySelectorAll('[data-field-error]')].find(e => e.textContent.trim() && !e.hidden); return e && { text: e.textContent.trim(), near: Boolean(e.closest('section')?.querySelector('input[name=operations]')) }; });
    check(error && error.near && /operation/i.test(error.text) && !/[A-Z]{3,}_[A-Z]/.test(error.text), 'No plain validation next to the operations: ' + JSON.stringify(error));

    await page.eval(() => document.querySelector('input[name=operations]').click());
    await settle();
    check(await page.eval(() => ![...document.querySelectorAll('[data-field-error]')].some(e => e.textContent.trim() && !e.hidden)), 'Validation message stays after fixing the field');
    await page.eval(() => { document.querySelector('form[action$="/write-access"] input[name=expectedRevision]').value = '999'; });
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('form[action$="/write-access"] [data-sheet-message]:not(:empty)');
    const failure = await page.eval(() => { const m = document.querySelector('form[action$="/write-access"] [data-sheet-message]'); return { sentence: m.querySelector('[data-message-text]')?.textContent ?? m.textContent, detail: m.querySelector('[data-message-detail]')?.textContent ?? '' }; });
    check(!/REVISION_CONFLICT/.test(failure.sentence) && /REVISION_CONFLICT/.test(failure.detail), 'Error code is in the sentence: ' + JSON.stringify(failure));
    check(await page.eval(() => document.querySelector('form[action$="/write-access"] input[name=enabled]').checked), 'A failed save dropped the draft');
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');

    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    await page.click(allow);
    await page.eval(() => document.querySelector('input[name=operations]').click());
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('form[action$="/write-access"] input[name=enabled][checked]');
    const after = await page.eval(() => ({ hint: document.getElementById(document.querySelector('form[action$="/write-access"] input[name=enabled]').getAttribute('aria-describedby')).textContent.trim(), tab: [...document.querySelectorAll('nav.tabs a')].find(a => a.textContent.includes('Write permissions')).textContent.trim() }));
    check(after.hint.startsWith('On.') && after.tab === 'Write permissions 1 on', 'Saved state disagrees: ' + JSON.stringify(after));
  `)
})

test('O7: a switch never sits in a form with its own Save, and clean Saves are never enabled', () => {
  browser(`${helpers}
    for (const path of ['/admin/roles/synthetic-role', '/admin/users/synthetic-development-user', '/admin/tools/vectra-axi?tab=writes', '/admin/tokens', '/admin/tools/vectra-axi?tab=raw-api', '/admin/tools/vectra-axi?tab=advanced']) {
      await page.open(base + path);
      await hydrated();
      const offenders = await page.eval(() => [...document.querySelectorAll('[role=switch]')].filter(s => {
        const form = s.closest('form');
        return form && [...form.querySelectorAll('button[type=submit], button:not([type])')].some(b => b !== s);
      }).map(s => s.getAttribute('aria-label') || s.name || s.textContent.trim()));
      check(offenders.length === 0, path + ' has a switch inside a form with a separate Save: ' + offenders.join(', '));
      const enabledSave = await page.eval(() => [...document.querySelectorAll('main form button[type=submit]')].filter(b => /^(Save|Replace)/.test(b.textContent.trim()) && b.getClientRects().length && !b.disabled && b.getAttribute('aria-disabled') !== 'true').map(b => b.textContent.trim()));
      check(enabledSave.length === 0, path + ' shows an enabled Save with nothing changed: ' + enabledSave.join(', '));
    }

    await page.open(base + '/admin/users/synthetic-development-user');
    await hydrated();
    const opened = await page.eval(async () => {
      const save = [...document.querySelectorAll('form[action$="/roles"] button')].find(b => b.textContent.trim().startsWith('Save'));
      save?.click();
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return document.querySelector('#confirmation').open;
    });
    check(!opened, 'A clean person roles Save opened a confirmation');
  `)
})

test('O9: the pager is hidden when the list fits on one page', () => {
  browser(`${helpers}
    for (const path of ['/admin/users', '/admin/roles', '/admin/roles/synthetic-role']) {
      await page.open(base + path);
      const pager = await page.eval(() => [...document.querySelectorAll('nav[aria-label=Pages]')].filter(n => n.getClientRects().length).map(n => n.textContent.trim()));
      check(pager.length === 0, path + ' shows a pager for one page: ' + pager.join(' | '));
    }
  `)
})

test('O12: pages show no internal change wording', () => {
  browser(`${helpers}
    for (const path of ['/admin/roles/synthetic-role', '/admin/users/synthetic-development-user']) {
      await page.open(base + path);
      const main = await text('main');
      check(!/Not recorded|Revision \\d|by System/.test(main), path + ' shows internal wording: ' + main.match(/[^.]*(Not recorded|Revision \\d|by System)[^.]*\\./)?.[0]);
    }
  `)
})

test('O8: table rows and option cards are aligned', () => {
  browser(`${helpers}
    await page.open(base + '/admin/roles/synthetic-role');
    const borders = await page.eval(() => [...document.querySelectorAll('table[aria-label^="Members of"] tbody tr')].map(r => [...r.children].map(c => getComputedStyle(c).borderBottomWidth + ' ' + getComputedStyle(c).borderBottomStyle)));
    check(borders.every(r => r.every(b => b === r[0])), 'Row borders do not span the row: ' + JSON.stringify(borders));
    await page.open(base + '/admin/tools/vectra-axi?tab=access&sheet=instances-synthetic-role');
    await page.wait('dialog.sheet[open] label.option');
    await settle();
    const cards = await page.eval(() => [...document.querySelectorAll('dialog.sheet[open] label.option')].map(l => {
      const i = l.querySelector('input'), lr = l.getBoundingClientRect(), ir = i.getBoundingClientRect(), s = getComputedStyle(i), c = getComputedStyle(l);
      return { inset: [Math.round(ir.left - lr.left), Math.round(ir.top - lr.top)], radio: [s.width, s.height, s.outlineStyle === 'none' ? 'no ring' : 'ring ' + s.outlineOffset].join(' '), border: c.borderTopWidth };
    }));
    check(cards.length === 2 && JSON.stringify(cards[0].inset) === JSON.stringify(cards[1].inset) && cards[0].border === cards[1].border, 'Option cards differ: ' + JSON.stringify(cards));
    check(cards[0].radio === cards[1].radio, 'Option radios are styled differently: ' + JSON.stringify(cards));
    check(await page.eval(() => getComputedStyle(document.activeElement.closest('label.option')).outlineStyle !== 'none'), 'The focused option card shows no focus ring');
  `)
})

test('WCAG 3.3.8: password fields accept paste and password managers', () => {
  browser(`${helpers}
    await page.open(base + '/admin/users');
    const result = await page.eval(async () => {
      const signIn = new DOMParser().parseFromString(await (await fetch('/login', { credentials: 'omit' })).text(), 'text/html').querySelector('input[name=password]');
      const reauth = document.querySelector('#reauth-password');
      const data = new DataTransfer(); data.setData('text/plain', 'CANARY-pasted');
      const event = new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true });
      reauth.dispatchEvent(event);
      return { signIn: signIn && [signIn.type, signIn.getAttribute('autocomplete'), signIn.hasAttribute('onpaste'), signIn.readOnly], reauth: [reauth.type, reauth.getAttribute('autocomplete'), event.defaultPrevented, reauth.readOnly] };
    });
    check(JSON.stringify(result) === JSON.stringify({ signIn: ['password', 'current-password', false, false], reauth: ['password', 'current-password', false, false] }), 'Password fields block paste or password managers: ' + JSON.stringify(result));
  `)
})
