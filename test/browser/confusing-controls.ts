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
  // Keeps the page when a script navigates away, and records where it was going.
  const holdNavigation = () => page.eval(() => { window.__heldNavigation = null; navigation.addEventListener('navigate', e => { if (e.cancelable) { window.__heldNavigation = e.destination.url; e.preventDefault(); } }); });
  const unloadBlocked = () => page.eval(() => { const e = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; });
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
    const opCount = await page.eval(() => document.querySelectorAll('form[action$="/write-access"] input[type=checkbox][name=operations]').length);
    const picked = () => page.eval(() => document.querySelector('[data-ops-selected]').textContent.trim());
    check(opCount > 1 && await picked() === '0', 'The fixture needs several unselected operations: ' + opCount);
    await page.click('button[aria-label="Select all shown operations"]');
    await settle();
    check((await saveBar())?.text.startsWith(opCount + ' unsaved changes') && await picked() === String(opCount), 'Select all is not tracked: ' + JSON.stringify(await saveBar()));
    check(await page.eval(() => document.querySelector('form[action$="/write-access"] [data-dirty-submit]').getAttribute('aria-disabled') !== 'true'), 'Save stays disabled after Select all');
    await page.click('nav[aria-label=Administration] a[href="/admin/users"]');
    await settle();
    check((await openDialog())?.title === 'Leave without saving?', 'No leave prompt after Select all');
    await clickText('dialog[open] button', 'Keep editing');
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
    await settle();
    check(await saveBar() === null && await picked() === '0', 'Discard did not undo Select all');

    await page.click(allow);
    await settle();
    check((await hint()).startsWith('On.'), 'Allow writes text does not follow the control: ' + await hint());

    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await settle();
    check(await page.eval(() => !document.querySelector('#confirmation').open), 'Confirmation opened before validation');
    const error = await page.eval(() => { const e = [...document.querySelectorAll('[data-field-error]')].find(e => e.textContent.trim() && !e.hidden); return e && { text: e.textContent.trim(), near: Boolean(e.closest('section')?.querySelector('input[name=operations]')) }; });
    check(error && error.near && /operation/i.test(error.text) && !/[A-Z]{3,}_[A-Z]/.test(error.text), 'No plain validation next to the operations: ' + JSON.stringify(error));

    const fieldError = () => page.eval(() => [...document.querySelectorAll('[data-field-error]')].some(e => e.textContent.trim() && !e.hidden));
    await page.click('button[aria-label="Select all shown operations"]');
    await settle();
    check(!await fieldError(), 'Validation message stays after Select all');
    check((await saveBar())?.text.startsWith((opCount + 1) + ' unsaved changes') && await picked() === String(opCount), 'Select all after a validation error is miscounted: ' + JSON.stringify(await saveBar()));
    await page.click('button[aria-label="Clear all shown operations"]');
    await settle();
    check((await saveBar())?.text.startsWith('1 unsaved change') && await picked() === '0', 'Clear all is not tracked: ' + JSON.stringify(await saveBar()));

    await page.eval(() => document.querySelector('input[name=operations]').click());
    await settle();
    check(!await fieldError(), 'Validation message stays after fixing the field');
    await page.eval(() => { document.querySelector('form[action$="/write-access"] input[name=expectedRevision]').value = '999'; });
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    // The access preview meets the conflict first, so the confirmation closes and the form says why.
    await page.wait('form[action$="/write-access"] [data-sheet-message]:not(:empty)');
    check(await page.eval(() => !document.querySelector('#confirmation').open), 'The confirmation stayed open after its preview failed');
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

    await hydrated();
    await page.click('button[aria-label="Clear all shown operations"]');
    await settle();
    check((await saveBar())?.text.startsWith('1 unsaved change') && await picked() === '0', 'Clear all as the only edit is not tracked: ' + JSON.stringify(await saveBar()));
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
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
      return { signIn: signIn && [signIn.type, signIn.getAttribute('autocomplete'), signIn.hasAttribute('onpaste'), signIn.readOnly], reauth: [reauth.type, reauth.getAttribute('autocomplete'), reauth.readOnly] };
    });
    check(JSON.stringify(result) === JSON.stringify({ signIn: ['password', 'current-password', false, false], reauth: ['password', 'current-password', false] }), 'Password fields block password managers: ' + JSON.stringify(result));
    await hydrated();
    await page.eval(async () => {
      document.querySelector('#reauth-dialog').showModal();
      document.querySelector('#reauth-password').focus();
      await navigator.clipboard.writeText('CANARY-pasted');
    });
    await page.press('Control+V');
    await settle();
    const pasted = await page.eval(() => { const f = document.querySelector('#reauth-password'), v = f.value; f.value = ''; document.querySelector('#reauth-dialog').close(); return v; });
    check(pasted === 'CANARY-pasted', 'A real paste did not reach the password field: ' + JSON.stringify(pasted));
  `)
})

test('WCAG 2.4.11: the save bar never covers the focused control', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    await page.eval(() => { for (const d of document.querySelectorAll('[data-ops-group]')) d.open = true; });
    await page.eval(() => document.querySelector('form[action$="/write-access"] input[name=enabled]').click());
    await settle();
    check(await saveBar(), 'No save bar after a change');
    const placed = await page.eval(() => {
      const boxes = [...document.querySelectorAll('form[action$="/write-access"] input[type=checkbox][name=operations]')].filter(b => b.getClientRects().length);
      const k = boxes.findIndex((b, i) => i > 0 && i >= boxes.length / 2 && b.closest('[data-ops-group]') === boxes[i - 1].closest('[data-ops-group]'));
      if (k < 0) return null;
      const target = boxes[k].closest('label') ?? boxes[k];
      window.scrollBy(0, target.getBoundingClientRect().bottom - (innerHeight - 24));
      boxes[k - 1].focus({ preventScroll: true });
      boxes[k].dataset.focusTarget = '';
      const bar = document.querySelector('[role=region][aria-label="Unsaved changes"]:not([hidden])').getBoundingClientRect();
      return { underBar: target.getBoundingClientRect().bottom > bar.top };
    });
    check(placed?.underBar, 'The test could not place a control under the save bar: ' + JSON.stringify(placed));
    await page.press('Tab');
    await settle();
    const result = await page.eval(() => {
      const focused = document.activeElement, target = (focused.closest('label') ?? focused).getBoundingClientRect();
      const bar = document.querySelector('[role=region][aria-label="Unsaved changes"]:not([hidden])').getBoundingClientRect();
      return { moved: focused.hasAttribute('data-focus-target'), targetBottom: target.bottom, barTop: bar.top };
    });
    check(result.moved && result.targetBottom <= result.barTop, 'The save bar covers the focused control: ' + JSON.stringify(result));
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
  `)
})

test('a role save that stops after an earlier part saved says so and offers Reload latest', () => {
  const failures = {
    network: ['return Promise.reject(new TypeError("Failed to fetch"))', 'Raw API access for Vectra was saved. Tool access could not be confirmed. Reload latest to see what was saved.'],
    reauth: ['return Response.json({ error: { code: "REAUTH_REQUIRED", message: "Confirm it is you.", next: "Enter your password." } }, { status: 401 })', 'Raw API access for Vectra was saved. Tool access was not saved because the confirmation was cancelled. Reload latest to see what was saved.'],
    refused: ['return Response.json({ error: { code: "REVISION_CONFLICT", message: "This role changed since you opened it.", next: "Reload latest and try again." } }, { status: 409 })', 'Raw API access for Vectra was saved. Tool access was not saved. This role changed since you opened it. Reload latest and try again.'],
  }
  for (const [kind, [failure, expected]] of Object.entries(failures)) {
    browser(`${helpers}
      await page.open(base + '/admin/roles/synthetic-role');
      await hydrated();
      await page.eval(() => {
        const action = document.querySelector('input[name=tools]').form.getAttribute('action'), orig = window.fetch.bind(window);
        window.fetch = async (url, opts) => { if (url === action && opts?.method === 'PUT') { ${failure} } return orig(url, opts); };
      });
      await page.click('input[aria-label="Allow Raw API for Vectra"]');
      await page.click('input[name=tools][value="az-axi"]');
      await settle();
      await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
      await page.wait('#confirmation[open]');
      await page.click('#confirmation [data-confirm-button]');
      ${kind === 'reauth' ? "await page.wait('#reauth-dialog[open]'); await page.click('[data-reauth-cancel]');" : ''}
      await page.wait('form[action$="/tools"] [data-sheet-message] [data-message-text]');
      const message = await page.eval(() => { const m = document.querySelector('form[action$="/tools"] [data-sheet-message]'); return { text: m.querySelector('[data-message-text]').textContent, reload: [...m.querySelectorAll('button')].some(b => b.textContent.trim() === 'Reload latest') }; });
      check(message.text === ${JSON.stringify(expected)} && message.reload, '${kind} after a saved part does not name what was saved: ' + JSON.stringify(message));
    `)
  }
})

test('a role save sent to sign in after an earlier part saved stays to say what was saved', () => {
  browser(`${helpers}
    await page.open(base + '/admin/roles/synthetic-role');
    await hydrated();
    await page.eval(() => {
      const action = document.querySelector('input[name=tools]').form.getAttribute('action'), orig = window.fetch.bind(window);
      window.fetch = async (url, opts) => url === action && opts?.method === 'PUT' ? orig('/admin/credentials') : orig(url, opts);
    });
    await page.click('input[aria-label="Allow Raw API for Vectra"]');
    await page.click('input[name=tools][value="az-axi"]');
    await settle();
    await holdNavigation();
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('form[action$="/tools"] [data-sheet-message] [data-message-text]');
    const message = await page.eval(() => { const m = document.querySelector('form[action$="/tools"] [data-sheet-message]'); return { text: m.querySelector('[data-message-text]').textContent, reload: [...m.querySelectorAll('button')].some(b => b.textContent.trim() === 'Reload latest'), to: window.__heldNavigation }; });
    await page.eval(() => { for (const f of document.querySelectorAll('form[data-tracked]')) f.reset(); });
    check(message.text === 'Raw API access for Vectra was saved. Tool access was not saved. Reload latest to see what was saved.' && message.reload && message.to === null, 'A sign-in redirect after a saved part hides what was saved or leaves before it is read: ' + JSON.stringify(message));
  `)
})

test('a role save skips the Raw API part of a tool the same save removes', () => {
  browser(`${helpers}
    await page.open(base + '/admin/roles/synthetic-role');
    await hydrated();
    await page.eval(() => {
      sessionStorage.setItem('__requests', '[]');
      const orig = window.fetch.bind(window);
      window.fetch = async (url, opts) => { sessionStorage.setItem('__requests', JSON.stringify([...JSON.parse(sessionStorage.getItem('__requests')), (opts?.method ?? 'GET') + ' ' + url])); return orig(url, opts); };
    });
    await page.click('input[aria-label="Allow Raw API for Vectra"]');
    await page.click('input[name=tools][value="vectra-axi"]');
    await settle();
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('input[name=tools][value="vectra-axi"]:not([checked])');
    const requests = await page.eval(() => JSON.parse(sessionStorage.getItem('__requests')));
    check(requests.some(r => /^PUT .*\\/tools$/.test(r)) && !requests.some(r => r.includes('/raw-api')), 'Wrong requests for a removed tool: ' + JSON.stringify(requests));
    check(await page.eval(() => !document.querySelector('input[aria-label="Allow Raw API for Vectra"]')), 'The removed tool still offers Raw API');
  `)
})

test('a selection error focuses the first operation the filter still shows', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    check(await page.eval(() => document.querySelector('form[action$="/write-access"] input[name=enabled]').checked), 'This test expects writes saved on by the O6 test');
    await page.click('button[aria-label="Clear all shown operations"]');
    const last = await page.eval(() => [...document.querySelectorAll('[data-op]')].at(-1).dataset.opSearch);
    await page.fill('input[name=q]', last);
    await settle();
    check(await page.eval(() => document.querySelector('[data-op]').hidden), 'The filter still shows the first operation');
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await settle();
    const focused = await page.eval(() => { const el = document.activeElement; return { name: el.name, visible: Boolean(el.getClientRects().length) && !el.closest('[hidden]') }; });
    check(focused.name === 'operations' && focused.visible, 'Focus did not move to a shown operation: ' + JSON.stringify(focused));
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
  `)
})

test('a select left on the option the browser shows first is not an unsaved change', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/mg-axi');
    const status = await page.eval(async () => {
      const form = document.querySelector('form[action="/v1/admin/tools/mg-axi/instances"]');
      const body = { name: 'select-default', description: '', value: { mode: 'delegated', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002', token: 'CANARY-mg-token' },
        expectedToolRevision: Number(form.elements.expectedToolRevision.value), _csrf: form.elements._csrf.value, _confirm: form.dataset.confirmToken };
      return (await fetch(form.action, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) })).status;
    });
    check(status === 200, 'Could not create the instance: ' + status);
    await page.open(base + '/admin/tools/mg-axi/instances/select-default');
    await hydrated();
    await settle();
    const unselected = await page.eval(async () => [...new DOMParser().parseFromString(await (await fetch(location.href)).text(), 'text/html').querySelectorAll('form[data-tracked] select')].filter(s => ![...s.options].some(o => o.hasAttribute('selected'))).map(s => s.name));
    check(unselected.includes('profile.cloud'), 'The fixture needs a connection select with no saved choice: ' + JSON.stringify(unselected));
    check(await saveBar() === null, 'An untouched connection form shows unsaved changes: ' + JSON.stringify(await saveBar()));
    await page.eval(() => { const s = document.querySelector('select[name="profile.cloud"]'); s.value = 'commercial'; s.dispatchEvent(new Event('change', { bubbles: true })); });
    await settle();
    check((await saveBar())?.text.startsWith('1 unsaved change'), 'Changing the select is not tracked: ' + JSON.stringify(await saveBar()));
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
    await settle();
    check(await saveBar() === null && await page.eval(() => document.querySelector('select[name="profile.cloud"]').value === ''), 'Discard did not restore the shown choice: ' + JSON.stringify(await saveBar()));

    await page.open(base + '/admin/tools/kubernetes-axi?tab=access&sheet=grants-sessions-add');
    await page.wait('dialog.sheet[open] select[name=userId]');
    await hydrated();
    await settle();
    check(await page.eval(() => document.querySelector('dialog.sheet[open] [data-dirty-submit]').getAttribute('aria-disabled') === 'true'), 'An untouched grant sheet offers Save');
    await page.eval(() => document.querySelector('dialog.sheet[open] input[type=checkbox][name=operations]').click());
    await settle();
    check(await page.eval(() => document.querySelector('dialog.sheet[open] [data-dirty-submit]').getAttribute('aria-disabled') !== 'true'), 'Picking an operation does not offer Save');
    await page.eval(() => document.querySelector('dialog.sheet[open] input[type=checkbox][name=operations]').click());
  `)
})

test('saving one form warns before it reloads away another form’s draft', () => {
  browser(`${helpers}
    await page.open(base + '/admin/users/synthetic-development-user');
    await hydrated();
    const roles = 'form[action$="/roles"] input[type=checkbox][name=roleIds]', name = 'form[action="/v1/admin/users/synthetic-development-user"] input[name=displayName]';
    const draft = () => page.eval(() => ({ role: document.querySelector('form[action$="/roles"] input[type=checkbox][name=roleIds]').checked, name: document.querySelector('input[name=displayName]').value, confirm: document.querySelector('#confirmation').open }));
    const roleWas = (await draft()).role;
    await page.click(roles);
    await page.fill(name, 'Synthetic Renamed');
    await settle();
    await page.eval(() => [...document.querySelectorAll('form[action="/v1/admin/users/synthetic-development-user"] button')].find(b => b.textContent.trim() === 'Save').click());
    await settle();
    const asked = await openDialog();
    check(asked && asked.title === 'Discard your other changes?' && asked.buttons.includes('Keep editing') && asked.buttons.includes('Discard changes'), 'Saving the profile did not warn about the roles draft: ' + JSON.stringify(asked));
    check(await page.eval(() => !document.querySelector('#confirmation').open), 'The save confirmation opened before the draft warning was answered');
    const described = await page.eval(() => document.getElementById(document.querySelector('#leave').getAttribute('aria-describedby'))?.textContent.trim() ?? null);
    check(described === 'Saving reloads this page, so your unsaved changes in other sections of it will be lost.', 'The draft warning does not describe itself to assistive technology: ' + JSON.stringify(described));
    await clickText('dialog[open] button', 'Keep editing');
    await settle();
    const kept = await draft();
    check(kept.role === !roleWas && kept.name === 'Synthetic Renamed' && !kept.confirm, 'Keep editing lost a draft or went on saving: ' + JSON.stringify(kept));

    await page.eval(() => [...document.querySelectorAll('form[action="/v1/admin/users/synthetic-development-user"] button')].find(b => b.textContent.trim() === 'Save').click());
    await page.wait('#leave[open]');
    await clickText('dialog[open] button', 'Discard changes');
    await page.wait('#confirmation[open]');
    await page.eval(() => { sessionStorage.removeItem('__unloadWarned'); window.addEventListener('beforeunload', e => sessionStorage.setItem('__unloadWarned', String(e.defaultPrevented))); });
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('input[name=displayName][value="Synthetic Renamed"]');
    await hydrated();
    check((await draft()).role === roleWas, 'The discarded roles draft was saved');
    check(await page.eval(() => sessionStorage.getItem('__unloadWarned')) === 'false', 'The reload after the save warned about the saved and discarded drafts');

    await page.click(roles);
    await settle();
    check(await unloadBlocked(), 'Leaving with a roles draft does not warn');
    await page.eval(() => {
      const orig = window.fetch.bind(window);
      window.fetch = (url, opts) => String(url).endsWith('/roles') && opts?.method === 'PUT' ? new Promise(() => {}) : orig(url, opts);
    });
    await clickText('form[action$="/roles"] [role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    check(await unloadBlocked(), 'Closing the page while the save confirmation is open does not warn about its draft');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('form[action$="/roles"][data-submit-pending]');
    check(await unloadBlocked(), 'Closing the page before the save succeeds does not warn about its draft');
    await page.fill(name, 'Synthetic Edited While Saving');
    await settle();
    check(await unloadBlocked(), 'A pending save hides another form’s draft from the leave warning');
    await page.fill(name, 'Synthetic Renamed');
    await page.eval(() => document.querySelector('form[action$="/roles"]').reset());
    await settle();
  `)
})

test('agreeing to discard other drafts keeps them until the save succeeds', () => {
  const failures = {
    cancelled: '',
    reauth: 'return Response.json({ error: { code: "REAUTH_REQUIRED", message: "Confirm it is you.", next: "Enter your password." } }, { status: 401 })',
    conflict: 'return Response.json({ error: { code: "REVISION_CONFLICT", message: "This person changed since you opened it.", next: "Reload latest and try again." } }, { status: 409 })',
    server: 'return Response.json({ error: { code: "INTERNAL_ERROR", message: "The request failed.", next: "Try again." } }, { status: 500 })',
    network: 'return Promise.reject(new TypeError("Failed to fetch"))',
    archive: '',
  }
  for (const [kind, failure] of Object.entries(failures)) {
    browser(`${helpers}
      await page.open(base + '/admin/users/synthetic-development-user');
      await hydrated();
      const roleDraft = () => page.eval(() => { const box = document.querySelector('form[action$="/roles"] input[type=checkbox][name=roleIds]'); return { changed: box.checked !== box.defaultChecked, bar: !box.form.querySelector('[data-save-bar]').hidden }; });
      await page.eval(() => {
        const orig = window.fetch.bind(window);
        window.fetch = async (url, opts) => { if (String(url).endsWith('/v1/admin/users/synthetic-development-user') && opts?.method === 'PATCH') { ${failure || 'return orig(url, opts)'} } return orig(url, opts); };
      });
      await page.click('form[action$="/roles"] input[type=checkbox][name=roleIds]');
      ${kind === 'archive'
        ? `await page.eval(() => [...document.querySelectorAll('form[action$="/archive"] button')].find(b => b.textContent.trim().startsWith('Archive')).click());`
        : `await page.fill('input[name=displayName]', 'Synthetic Not Saved');
      await settle();
      await page.eval(() => [...document.querySelectorAll('form[action="/v1/admin/users/synthetic-development-user"] button')].find(b => b.textContent.trim() === 'Save').click());`}
      await page.wait('#leave[open]');
      await clickText('dialog[open] button', 'Discard changes');
      // Archiving the last administrator is refused by its access preview, before there is anything to confirm.
      ${kind === 'archive' ? "await page.wait('.toast'); check((await page.eval(() => document.querySelector('.toast').innerText)).includes('LAST_ADMINISTRATOR'), 'archive: the preview refusal is not shown');" : "await page.wait('#confirmation[open]');"}
      check((await roleDraft()).changed, '${kind}: the roles draft was discarded before the save was confirmed');
      ${kind === 'cancelled' ? "await page.click('#confirmation [data-confirm-cancel]');" : kind === 'archive' ? '' : "await page.click('#confirmation [data-confirm-button]');"}
      ${kind === 'reauth' ? "await page.wait('#reauth-dialog[open]'); await page.click('[data-reauth-cancel]');" : ''}
      ${kind === 'conflict' || kind === 'server' || kind === 'network' ? `await page.wait('form[action="/v1/admin/users/synthetic-development-user"] [data-sheet-message]:not(:empty)');` : ''}
      await settle();
      const left = await roleDraft();
      check(left.changed && left.bar, '${kind}: the roles draft was lost although nothing was saved: ' + JSON.stringify(left));
      check(await unloadBlocked(), '${kind}: leaving does not warn about the kept draft');
      await page.eval(() => { for (const f of document.querySelectorAll('form[data-tracked]')) f.reset(); });
      await settle();
    `)
  }
})

test('invalid JSON is reported before any confirmation opens', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=advanced');
    await hydrated();
    await page.fill('textarea[name=nativeSettings]', '{');
    await settle();
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await settle();
    check(await page.eval(() => !document.querySelector('#confirmation').open && !document.querySelector('#leave').open), 'A confirmation opened for invalid JSON');
    check(await text('[data-sheet-message] [data-message-text]') === 'Enter valid JSON in nativeSettings.', 'Invalid JSON is not reported next to the form: ' + await text('[data-sheet-message]'));
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
  `)
})

test('a cancelled sheet keeps its draft and leaving the page warns about it', () => {
  browser(`${helpers}
    await page.open(base + '/admin/roles/synthetic-role');
    await hydrated();
    await page.eval(() => document.querySelector('[data-sheet="sheet-rename-role"]').click());
    await page.wait('dialog.sheet[open] input[name=name]');
    await page.fill('dialog.sheet[open] input[name=name]', 'Synthetic Draft Name');
    await clickText('dialog.sheet[open] a', 'Cancel');
    await settle();
    await page.click('nav[aria-label=Administration] a[href="/admin/users"]');
    await settle();
    check((await openDialog())?.title === 'Leave without saving?', 'Leaving with a cancelled sheet draft does not warn');
    await clickText('dialog[open] button', 'Discard changes');
    await page.wait('nav[aria-label=Administration] a[href="/admin/users"][aria-current=page]');
  `)
})

test('Discard refreshes the native settings JSON check', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=advanced');
    await hydrated();
    const status = () => page.eval(() => { const s = document.querySelector('[data-json-status]'); return s.dataset.valid + ' ' + s.textContent.trim(); });
    const saved = await status();
    check(saved.startsWith('true '), 'The saved settings are not valid JSON: ' + saved);
    await page.fill('textarea[name=nativeSettings]', '{');
    await settle();
    check((await status()).startsWith('false Not valid JSON'), 'Invalid JSON is not reported: ' + await status());
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
    await settle();
    check(await status() === saved, 'Discard left a stale JSON check: ' + await status());
  `)
})

test('the save bar moves the control it appears over into view', () => {
  browser(`${helpers}
    await page.open(base + '/admin/roles/synthetic-role');
    await hydrated();
    check(await saveBar() === null, 'The role page starts with unsaved changes');
    const placed = await page.eval(() => {
      const box = document.querySelector('form[action$="/tools"] input[type=checkbox][name=tools]'), target = box.closest('label') ?? box;
      for (const place of ['before', 'after']) { const room = document.createElement('div'); room.style.height = '150vh'; box.form[place](room); }
      window.scrollBy(0, target.getBoundingClientRect().bottom - (innerHeight - 24));
      box.focus({ preventScroll: true });
      box.click();
      return Math.abs(target.getBoundingClientRect().bottom - (innerHeight - 24)) < 2;
    });
    check(placed, 'The test could not place a tool near the bottom of the window');
    await settle();
    const result = await page.eval(() => {
      const focused = document.activeElement, target = (focused.closest('label') ?? focused).getBoundingClientRect();
      const bar = document.querySelector('form[action$="/tools"] [role=region][aria-label="Unsaved changes"]:not([hidden])')?.getBoundingClientRect();
      return { bar: Boolean(bar), targetBottom: target.bottom, barTop: bar?.top };
    });
    check(result.bar && result.targetBottom <= result.barTop, 'The save bar appeared over the control just edited: ' + JSON.stringify(result));
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
  `)
})

test('an edit made while its save is pending is still guarded after the save succeeds', () => {
  const form = 'form[action="/v1/admin/users/synthetic-development-user"]'
  browser(`${helpers}
    await page.open(base + '/admin/users/synthetic-development-user');
    await hydrated();
    await page.eval(() => {
      const orig = window.fetch.bind(window);
      window.fetch = (url, opts) => String(url).endsWith('/v1/admin/users/synthetic-development-user') && opts?.method === 'PATCH'
        ? new Promise(resolve => { window.__releaseSave = () => resolve(Response.json({ revision: 99 })); }) : orig(url, opts);
    });
    await page.fill('${form} input[name=displayName]', 'Synthetic Submitted Name');
    await settle();
    await page.eval(() => [...document.querySelectorAll('${form} button')].find(b => b.textContent.trim() === 'Save').click());
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('${form}[data-submit-pending]');
    await page.eval(() => { const field = document.querySelector('${form} input[name=displayName]'); field.focus(); field.select(); });
    await page.type('Synthetic Edited While Saving');
    await holdNavigation();
    await page.eval(() => window.__releaseSave());
    await page.wait('${form}:not([data-submit-pending])');
    const held = await page.eval(() => window.__heldNavigation);
    const guarded = await unloadBlocked();
    await page.eval(() => { sessionStorage.removeItem('artium-toast'); for (const f of document.querySelectorAll('form[data-tracked]')) f.reset(); });
    check(held && guarded, 'Leaving after the save does not warn about an edit made while it was pending: ' + JSON.stringify({ held, guarded }));
  `)
})

test('a Save ignored because another save is pending leaves its edited draft guarded', () => {
  const profile = 'form[action="/v1/admin/users/synthetic-development-user"]', rolesForm = 'form[action$="/roles"]', roles = rolesForm + ' input[type=checkbox][name=roleIds]'
  browser(`${helpers}
    await page.open(base + '/admin/users/synthetic-development-user');
    await hydrated();
    await page.eval(() => {
      const orig = window.fetch.bind(window);
      window.fetch = (url, opts) => String(url).endsWith('/v1/admin/users/synthetic-development-user') && opts?.method === 'PATCH'
        ? new Promise(resolve => { window.__releaseSave = () => resolve(Response.json({ revision: 99 })); }) : orig(url, opts);
    });
    await page.click('${roles}');
    await page.fill('${profile} input[name=displayName]', 'Synthetic Ignored Save');
    await settle();
    await page.eval(() => [...document.querySelectorAll('${profile} button')].find(b => b.textContent.trim() === 'Save').click());
    await page.wait('#leave[open]');
    await clickText('dialog[open] button', 'Discard changes');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('${profile}[data-submit-pending]');
    await page.click('${roles}');
    await page.click('${roles}');
    await settle();
    await page.eval(() => [...document.querySelectorAll('${rolesForm} button')].find(b => b.textContent.trim() === 'Save' && !b.closest('[hidden]')).click());
    const ignored = await page.eval(() => !document.querySelector('${rolesForm}').hasAttribute('data-submit-pending'));
    await holdNavigation();
    await page.eval(() => window.__releaseSave());
    await page.wait('${profile}:not([data-submit-pending])');
    const after = { ignored, held: await page.eval(() => window.__heldNavigation), guarded: await unloadBlocked() };
    await page.eval(() => { sessionStorage.removeItem('artium-toast'); for (const f of document.querySelectorAll('form[data-tracked]')) f.reset(); });
    check(after.ignored && after.held && after.guarded, 'An ignored Save let the edited draft be reloaded away: ' + JSON.stringify(after));
  `)
})

test('typing in the operation filter while a save is pending is not an edit that holds the reload', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    await page.eval(() => {
      const orig = window.fetch.bind(window);
      window.fetch = (url, opts) => String(url).endsWith('/write-access') && opts?.method === 'PATCH'
        ? new Promise(resolve => { window.__releaseSave = () => resolve(Response.json({ revision: 99 })); }) : orig(url, opts);
    });
    await page.click('form[action$="/write-access"] input[name=enabled]');
    await page.eval(() => [...document.querySelectorAll('form[action$="/write-access"] input[name=operations]')].find(b => b.getClientRects().length && !b.checked)?.click());
    await settle();
    await clickText('form[action$="/write-access"] [role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('form[action$="/write-access"][data-submit-pending]');
    await page.eval(() => document.querySelector('input[name=q]').focus());
    await page.type('zz');
    await holdNavigation();
    await page.eval(() => window.__releaseSave());
    await page.wait('form[action$="/write-access"]:not([data-submit-pending])');
    const after = { held: await page.eval(() => window.__heldNavigation), guarded: await unloadBlocked() };
    await page.eval(() => { sessionStorage.removeItem('artium-toast'); for (const f of document.querySelectorAll('form[data-tracked]')) f.reset(); });
    check(after.held && !after.guarded, 'Filtering during the save left a warning on the saved form: ' + JSON.stringify(after));
  `)
})

test('retired saved operations are one unsaved change that only Save removes', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    check(await saveBar() === null, 'The write permissions start with unsaved changes');
    check(await page.eval(async () => (await fetch('/test/retired-operation', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ tool: 'vectra-axi', operation: 'qux.retired.operation' }) })).ok), 'The fixture could not save a retired operation');
    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    await settle();
    const retired = () => page.eval(() => document.body.textContent.includes('Unsupported operations saved'));
    check(await retired() && (await saveBar())?.text.startsWith('1 unsaved change'), 'Retired operations are not offered as a change to save: ' + JSON.stringify(await saveBar()));
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Discard');
    await settle();
    check((await saveBar())?.text.startsWith('1 unsaved change'), 'Discard hid the retired operations that only a save removes');
    await clickText('[role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('[data-toast-region] .toast');
    await hydrated();
    await settle();
    check(!await retired() && await saveBar() === null, 'Saving did not remove the retired operations: ' + JSON.stringify(await saveBar()));
  `)
})

test('another draft or a Select all made while a save is pending is still guarded after the save succeeds', () => {
  const profile = 'form[action="/v1/admin/users/synthetic-development-user"]', roles = 'form[action$="/roles"] input[type=checkbox][name=roleIds]'
  browser(`${helpers}
    await page.open(base + '/admin/users/synthetic-development-user');
    await hydrated();
    await page.eval(() => {
      const orig = window.fetch.bind(window);
      window.fetch = (url, opts) => String(url).endsWith('/v1/admin/users/synthetic-development-user') && opts?.method === 'PATCH'
        ? new Promise(resolve => { window.__releaseSave = () => resolve(Response.json({ revision: 99 })); }) : orig(url, opts);
    });
    await page.click('${roles}');
    await page.fill('${profile} input[name=displayName]', 'Synthetic Submitted Name');
    await settle();
    await page.eval(() => [...document.querySelectorAll('${profile} button')].find(b => b.textContent.trim() === 'Save').click());
    await page.wait('#leave[open]');
    await clickText('dialog[open] button', 'Discard changes');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('${profile}[data-submit-pending]');
    await page.click('${roles}');
    await page.click('${roles}');
    await holdNavigation();
    await page.eval(() => window.__releaseSave());
    await page.wait('${profile}:not([data-submit-pending])');
    const otherDraft = { held: await page.eval(() => window.__heldNavigation), guarded: await unloadBlocked() };
    await page.eval(() => { sessionStorage.removeItem('artium-toast'); for (const f of document.querySelectorAll('form[data-tracked]')) f.reset(); });
    check(otherDraft.held && otherDraft.guarded, 'Leaving after the save does not warn about another draft edited while it was pending: ' + JSON.stringify(otherDraft));

    await page.open(base + '/admin/tools/vectra-axi?tab=writes');
    await hydrated();
    await page.eval(() => {
      for (const d of document.querySelectorAll('[data-ops-group]')) d.open = true;
      const orig = window.fetch.bind(window);
      window.fetch = (url, opts) => String(url).endsWith('/write-access') && opts?.method === 'PATCH'
        ? new Promise(resolve => { window.__releaseSave = () => resolve(Response.json({ revision: 99 })); }) : orig(url, opts);
    });
    await page.click('form[action$="/write-access"] input[name=enabled]');
    await page.eval(() => [...document.querySelectorAll('form[action$="/write-access"] input[name=operations]')].find(b => b.getClientRects().length && !b.checked).click());
    await settle();
    await clickText('form[action$="/write-access"] [role=region][aria-label="Unsaved changes"] button', 'Save');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('form[action$="/write-access"][data-submit-pending]');
    const selectAll = 'form[action$="/write-access"] .ops-actions:not([hidden]) button[data-ops-select="all"]';
    const before = await page.eval(() => document.querySelector('[data-ops-selected]').textContent);
    await page.eval('() => document.querySelector(' + JSON.stringify(selectAll) + ').focus()');
    await page.press('Enter');
    await settle();
    check(await page.eval(() => document.querySelector('[data-ops-selected]').textContent) !== before, 'Select all changed nothing while the save was pending');
    await holdNavigation();
    await page.eval(() => window.__releaseSave());
    await page.wait('form[action$="/write-access"]:not([data-submit-pending])');
    const selected = { held: await page.eval(() => window.__heldNavigation), guarded: await unloadBlocked() };
    await page.eval(() => { sessionStorage.removeItem('artium-toast'); for (const f of document.querySelectorAll('form[data-tracked]')) f.reset(); });
    check(selected.held && selected.guarded, 'Leaving after the save does not warn about a Select all made while it was pending: ' + JSON.stringify(selected));
  `)
})
