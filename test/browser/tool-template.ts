import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

// The tool template from proposal section 2.5 and line 826, on Vectra, SSH and Kubernetes.
// The fixture gives SOC Analyst Vectra production and lab at Read/write with later instances at Read/write, Readers lab at Read only, and locks lab and the SSH host build-02.
const { browser, browserTarget, resize } = useAdminBrowser('tool-template', 'tool-template')
const helpers = `
  const q = value => JSON.stringify(value);
  const rows = label => page.eval('[...document.querySelectorAll("table[aria-label=" + ' + q(q(label)) + ' + "] tbody tr")].map(r => [...r.children].map(c => c.innerText.replace(/\\\\s+/g, " ").trim()))');
  const tabs = () => page.eval(() => [...document.querySelectorAll('nav.tabs a')].map(a => a.textContent.replace(/\\s+/g, ' ').trim()));
  const focused = () => page.eval(() => { const e = document.activeElement; return (e.matches('input, textarea, select') ? e.name : e.textContent.trim() || e.getAttribute('aria-label') || '').replace(/\\s+/g, ' '); });
  // Each grid cell's level, without the supporting line that says why.
  const levels = label => page.eval('[...document.querySelectorAll("table[aria-label=" + ' + q(q(label)) + ' + "] tbody tr")].map(r => [...r.children].map(c => (c.querySelector(".badge") ?? c).innerText.replace(/\\\\s+/g, " ").trim()))');
  const fitsWidth = () => page.eval(() => document.documentElement.scrollWidth <= innerWidth);
  const tabTo = async (label, limit = 90) => { for (let i = 0; i < limit && await focused() !== label; i++) await page.press('Tab'); check(await focused() === label, 'Tab did not reach ' + label + ': ' + await focused()); };
  const hydrated = () => page.wait('fieldset[data-hydration-gate]:not([disabled])');
  const confirmByKeyboard = async () => {
    await page.wait('#confirmation[open] [data-confirm-button]:enabled');
    await tabTo(await page.eval(() => document.querySelector('#confirmation [data-confirm-button]').textContent.trim()), 6);
    await page.press('Enter');
    for (let i = 0; i < 50; i++) {
      if (await page.eval(() => document.querySelector('#reauth-dialog')?.open === true)) {
        await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
        await page.click('#reauth-dialog button[type=submit]');
        break;
      }
      if (!(await page.eval(() => document.querySelector('#confirmation').open))) break;
      await page.wait(100);
    }
  };
`

test('Vectra: the same four tabs, an instance unlocked from its More menu by keyboard, and the Access grid then shows the level the role gives', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi');
    await hydrated();
    check(JSON.stringify(await tabs()) === q(['Instances 3', 'Access 2', 'Safety limits', 'Advanced']), 'Wrong tabs: ' + JSON.stringify(await tabs()));
    const before = await rows('Vectra instances');
    check(JSON.stringify(before.map(r => [r[0].split(' ')[0], r[2], r[3]])) === q([['eu-prod', 'Not locked', '0'], ['lab', 'Locked read only', '2'], ['production', 'Not locked', '1']]), 'Wrong instance table: ' + JSON.stringify(before));
    await page.eval(() => document.querySelector('summary[aria-label="More actions for lab"]').focus());
    await page.press('Enter');
    await page.wait('details.menu[open]');
    await tabTo('Unlock', 3);
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('#confirmation h2').textContent.trim()) === 'Unlock lab?', 'The confirmation is not the question');
    await page.wait('#confirmation[open] [data-access-effect]');
    await confirmByKeyboard();
    for (let i = 0; i < 50 && (await rows('Vectra instances'))[1]?.[2] !== 'Not locked'; i++) await page.wait(100);
    check((await rows('Vectra instances'))[1][2] === 'Not locked', 'lab stayed locked: ' + JSON.stringify(await rows('Vectra instances')));

    await page.eval(() => [...document.querySelectorAll('nav.tabs a')].find(a => a.textContent.includes('Access')).focus());
    await page.press('Enter');
    await page.wait('table[aria-label="Who can use Vectra"]');
    const grid = await levels('Who can use Vectra');
    check(JSON.stringify(grid.map(r => r.slice(0, 5))) === q([['Readers', '1', 'No access', 'Read only', 'No access'], ['SOC Analyst', '1', 'No access', 'Read/write', 'Read/write']]), 'Wrong grid: ' + JSON.stringify(grid));
    check(await page.eval(() => [...document.querySelectorAll('table[aria-label="Who can use Vectra"] a.row-link')].map(a => a.getAttribute('href')).join()) === '/admin/roles/readers,/admin/roles/soc-analyst', 'The grid does not link to each role');
    check(await page.eval(() => !document.querySelector('main form[action^="/v1/admin/roles"]')), 'The grid edits a role');
    await tabTo('Check a call');
    await page.press('Enter');
    await page.wait('#sheet-check-readers[open]');
    const picked = await page.eval(() => [...document.querySelectorAll('#sheet-check-readers select')].map(s => [s.name, [...s.options].map(o => o.textContent.trim())]));
    check(JSON.stringify(picked) === q([['checkPerson', ['Lee Tanaka (lee)']], ['check', ['lab']]]), 'The picker does not list the people and instances of Readers: ' + JSON.stringify(picked));
    await tabTo('Open Check a call', 8);
    await page.press('Enter');
    await page.wait('#check-a-call');
    check(await page.eval(() => location.pathname === '/admin/users/lee' && new URLSearchParams(location.search).get('check')?.startsWith('vectra-axi:') && document.querySelector('#check-a-call select[name=target]').value === new URLSearchParams(location.search).get('check')), 'Check a call did not open the person with the tool chosen');
  `)
})

test('Vectra: the Add instance sheet names who gets the new instance and keeps the connection collapsed', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi');
    await hydrated();
    await tabTo('Add instance');
    await page.press('Enter');
    await page.wait('#sheet-add-instance[open]');
    const roles = await page.eval(() => [...document.querySelectorAll('#sheet-add-instance [data-new-instance-roles] li')].map(li => li.innerText.replace(/\\s+/g, ' ').trim()));
    check(JSON.stringify(roles) === q(['Readers Read only', 'SOC Analyst Read/write (starts locked read only)']), 'Wrong roles: ' + JSON.stringify(roles));
    check(await page.eval(() => { const d = document.querySelector('#sheet-add-instance details.connection-details'); return d && !d.open; }), 'Connection details is not collapsed');
    await page.press('Escape');
    await page.wait('#sheet-add-instance:not([open])');
  `)
})

test('SSH: a host is edited from structured fields by keyboard and locked from its More menu, on the same table', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/ssh-axi');
    await hydrated();
    check(JSON.stringify(await tabs()) === q(['Hosts 2', 'Access 1', 'Safety limits', 'Advanced']), 'Wrong tabs: ' + JSON.stringify(await tabs()));
    check(JSON.stringify((await rows('SSH hosts')).map(r => r[2])) === q(['Not locked', 'Locked: commands blocked']), 'Wrong lock column');
    await page.eval(() => document.querySelector('a[href$="sheet=edit-bastion-01"]').focus());
    await page.press('Enter');
    await page.wait('#sheet-edit-bastion-01[open]');
    await tabTo('Connection details');
    await page.press('Enter');
    await tabTo('allowedAddresses', 10);
    await page.eval(() => { const t = document.activeElement; t.setSelectionRange(t.value.length, t.value.length); });
    await page.press('Enter');
    await page.type('192.0.2.99');
    await tabTo('Save host', 20);
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    await confirmByKeyboard();
    let host;
    for (let i = 0; i < 50 && !host?.allowedAddresses.includes('192.0.2.99'); i++) { await page.wait(100); host = await page.eval(() => fetch('/v1/admin/ssh/hosts').then(r => r.json()).then(b => b.hosts.find(h => h.id === 'bastion-01'))); }
    check(host?.allowedAddresses.at(-1) === '192.0.2.99' && host.approvedHostKeys.length === 1, 'The addresses were not saved as a list: ' + JSON.stringify(host));

    await page.open(base + '/admin/tools/ssh-axi');
    await hydrated();
    await page.eval(() => document.querySelector('summary[aria-label="More actions for bastion-01"]').focus());
    await page.press('Enter');
    await tabTo('Lock: block commands', 4);
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    await confirmByKeyboard();
    for (let i = 0; i < 50 && (await rows('SSH hosts'))[0]?.[2] !== 'Locked: commands blocked'; i++) await page.wait(100);
    check((await rows('SSH hosts'))[0][2] === 'Locked: commands blocked', 'bastion-01 was not locked');
    host = await page.eval(() => fetch('/v1/admin/ssh/hosts').then(r => r.json()).then(b => b.hosts.find(h => h.id === 'bastion-01')));
    check(host.allowedAddresses.includes('192.0.2.99') && host.enabled, 'Locking changed the rest of the host: ' + JSON.stringify(host));
  `)
})

test('Kubernetes: Safety limits lists the session kinds anyone may start, and Add instance has no raw JSON field', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/kubernetes-axi?tab=limits');
    await page.wait('table[aria-label="Sessions"]');
    const kinds = Object.fromEntries((await rows('Sessions')).map(r => [r[0], r[1]]));
    check(kinds.logs === 'Allowed' && kinds.exec === 'Allowed' && kinds.attach === 'Not allowed', 'Wrong session kinds: ' + JSON.stringify(kinds));
    check(await page.eval(() => Boolean(document.querySelector('form[action$="/write-access"]'))), 'No write access on Safety limits');
    check(await page.eval(() => !document.querySelector('form[action$="/restrict-commands"]') && document.querySelector('main').innerText.includes('Kubernetes keeps these limits whatever Restrict commands says')), 'Kubernetes offers to turn its limits off');
    await page.open(base + '/admin/tools/kubernetes-axi?sheet=add-instance');
    await page.wait('#sheet-add-instance[open]');
    check(await page.eval(() => !document.querySelector('#sheet-add-instance [data-type=json], #sheet-add-instance [data-profile-type=json]:not(select)')), 'The Add instance sheet has a raw JSON field');
  `)
})

test('Vectra: Restrict commands sits at the top of Safety limits, and turning it off by keyboard previews the writes that open, then keeps only the limits that still apply until it is on again', () => {
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=limits');
    await hydrated();
    const headings = () => page.eval(() => [...document.querySelectorAll('main h2, main h3')].map(h => h.textContent.trim()));
    check((await headings())[0] === 'Restrict commands', 'Restrict commands is not first: ' + JSON.stringify(await headings()));
    check(await page.eval(() => Boolean(document.querySelector('form[action$="/write-access"]'))), 'The limits are hidden while Restrict commands is on');
    await tabTo('Restrict commands');
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('#confirmation h2').textContent.trim()) === 'Turn off Restrict commands for Vectra?', 'The confirmation is not the question');
    await page.wait('#confirmation[open] [data-access-effect]');
    for (let i = 0; i < 50 && await page.eval(() => Boolean(document.querySelector('#confirmation [data-access-checking]'))); i++) await page.wait(100);
    const effect = await page.eval(() => document.querySelector('#confirmation [data-access-effect]').innerText.replace(/\\s+/g, ' ').trim());
    check(effect.length > 0 && !effect.includes('Checking'), 'The preview did not load: ' + effect);
    check(/\\d+ commands become allowed/.test(effect) && effect.includes('Read/write is held by') && !effect.includes('Nobody'), 'The preview does not name the writes that open: ' + effect);
    await confirmByKeyboard();
    for (let i = 0; i < 50 && !(await page.eval(() => Boolean(document.querySelector('[data-limits-still-apply]')))); i++) await page.wait(100);
    check(await page.eval(() => Boolean(document.querySelector('[data-limits-still-apply] form[action$="/write-access"]')) && document.querySelector('[data-limits-still-apply] h2').textContent.trim() === 'Limits that still apply'), 'The write settings that still apply are not shown under their heading');
    const text = await page.eval(() => document.querySelector('main').innerText.replace(/\\s+/g, ' '));
    check(text.includes("Off. Vectra's own permissions decide, and commands that handle credentials stay limited."), 'The off sentence is missing: ' + text);
    check(text.includes("A command that only sets a password or key, such as creating a user with a password, is allowed for Read/write and follows the vendor's permissions."), 'The set-only sentence is missing: ' + text);
    check(await page.eval(() => document.querySelector('[data-show-secrets]') !== null) && !text.includes('It has no effect while Restrict commands is on'), 'Show secrets does not say it now applies: ' + text);
    check(await page.eval(() => document.querySelector('form[action$="/restrict-commands"] button[role=switch]')?.getAttribute('aria-checked')) === 'false', 'The switch does not show off');
    check(await fitsWidth(), 'Safety limits overflows');
    await tabTo('Restrict commands');
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    check(await page.eval(() => document.querySelector('#confirmation h2').textContent.trim()) === 'Turn on Restrict commands for Vectra?', 'The confirmation to turn it on is not the question');
    await confirmByKeyboard();
    for (let i = 0; i < 50 && await page.eval(() => Boolean(document.querySelector('[data-limits-still-apply]'))); i++) await page.wait(100);
    check(await page.eval(() => [...document.querySelectorAll('input[name=operations][checked]')].map(i => i.value).join()) === 'qux.account.note.add', 'The stored operations did not come back');
  `)
})

test('Vectra: with Restrict commands off, Safety limits fits 390px and a long command name wraps inside the screen', () => {
  resize(390, 844)
  browser(`${helpers}
    await page.open(base + '/admin/tools/vectra-axi?tab=limits');
    await hydrated();
    await tabTo('Restrict commands');
    await page.press('Enter');
    await page.wait('#confirmation[open] [data-access-effect]');
    for (let i = 0; i < 50 && await page.eval(() => Boolean(document.querySelector('#confirmation [data-access-checking]'))); i++) await page.wait(100);
    check(await page.eval(() => [...document.querySelectorAll('#confirmation [data-access-effect] code')].every(c => c.getBoundingClientRect().right <= innerWidth)), 'A command name in the preview runs off the screen');
    await confirmByKeyboard();
    for (let i = 0; i < 50 && !(await page.eval(() => Boolean(document.querySelector('[data-limits-still-apply]')))); i++) await page.wait(100);
    check(await fitsWidth(), 'Safety limits with Restrict commands off overflows 390px');
    // The pinned Proxmox catalogue has names far longer than Vectra's, so one is added to the list the page shows.
    const wraps = await page.eval(() => { const list = document.querySelector('[data-limits-still-apply] .item-list'), li = document.createElement('li'), code = document.createElement('code'); code.textContent = 'duplex create /nodes/{node}/qemu/{vmid}/termproxy/'.repeat(3); li.append(code); list.append(li); const r = code.getBoundingClientRect(); return r.right <= innerWidth && document.documentElement.scrollWidth <= innerWidth; });
    check(wraps, 'A long command name runs off the screen');
    await tabTo('Restrict commands');
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    await confirmByKeyboard();
    for (let i = 0; i < 50 && await page.eval(() => Boolean(document.querySelector('[data-limits-still-apply]'))); i++) await page.wait(100);
  `)
  resize(1280, 800)
})

test('Vectra: with Restrict commands on, Safety limits operation rows and badges stay inside the panel at 390px and stay single-line at 1440px', () => {
  try {
    resize(390, 844)
    browser(`${helpers}
      await page.open(base + '/admin/tools/vectra-axi?tab=limits');
      await hydrated();
      check(await fitsWidth(), 'Safety limits overflows 390px');
      const clipped = await page.eval(() => {
        const targets = ['qux.detection.tag.bulk-delete', 'qux.account.tag.bulk-delete'];
        const seen = [], bad = [];
        for (const op of document.querySelectorAll('details.ops-group[open] label.op')) {
          const value = op.querySelector('input[name=operations]')?.value;
          if (targets.includes(value)) seen.push(value);
          const panel = op.closest('.ops-body').getBoundingClientRect();
          for (const child of op.children) {
            const r = child.getBoundingClientRect();
            if (r.left < panel.left - 1 || r.right > panel.right + 1 || r.right > innerWidth) bad.push(value + ':' + child.textContent.trim());
          }
        }
        return { seen, bad };
      });
      check(clipped.seen.length === 2, 'Expected both bulk-delete rows open: ' + JSON.stringify(clipped.seen));
      check(clipped.bad.length === 0, 'Operation row children clipped at 390px: ' + JSON.stringify(clipped.bad));
    `)
    resize(1440, 900)
    browser(`${helpers}
      await page.open(base + '/admin/tools/vectra-axi?tab=limits');
      await hydrated();
      const wrapped = await page.eval(() => {
        const targets = ['qux.detection.tag.bulk-delete', 'qux.account.tag.bulk-delete'];
        const bad = [];
        for (const value of targets) {
          const op = document.querySelector('label.op:has(input[value=' + JSON.stringify(value) + '])');
          const ys = [...op.children].map(c => { const r = c.getBoundingClientRect(); return Math.round(r.top + r.height / 2); });
          if (Math.max(...ys) - Math.min(...ys) > 4) bad.push(value + ':' + ys.join(','));
        }
        return bad;
      });
      check(wrapped.length === 0, 'Operation rows wrapped at 1440px: ' + JSON.stringify(wrapped));
    `)
  } finally { resize(1280, 800) }
})

test('each tool page fits 390px in both themes, with the tabs and the sheet inside the screen', () => {
  for (const theme of ['light', 'dark']) {
    resize(390, 844)
    browser(`${helpers}
      for (const path of ['/admin/tools/vectra-axi', '/admin/tools/vectra-axi?tab=access', '/admin/tools/ssh-axi?sheet=edit-bastion-01', '/admin/tools/kubernetes-axi?tab=limits']) {
        await page.open(base + path);
        await page.wait('nav.tabs');
        if (await page.eval(() => document.documentElement.dataset.theme !== ${JSON.stringify(theme)})) {
          await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
          await page.wait('html[data-theme="${theme}"]');
          await page.wait('nav.tabs');
        }
        check(await fitsWidth(), path + ' overflows 390px in ${theme}');
        check(await page.eval(() => [...document.querySelectorAll('nav.tabs a')].every(a => { const r = a.getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth; })), path + ' has a tab outside the screen in ${theme}');
        check(await page.eval(() => [...document.querySelectorAll('dialog.sheet[open]')].every(d => d.getBoundingClientRect().right <= innerWidth)), path + ' has a sheet wider than the screen in ${theme}');
      }
    `)
    resize(1280, 800)
  }
})

// Proposal section 2.5, Tables: one pattern on every list, and below the container breakpoint each row is a stacked card that names its columns.
const tablePattern = `
  const tables = () => page.eval(() => [...document.querySelectorAll('main table.tbl')].filter(t => t.getClientRects().length).map(t => {
    const rows = [...t.tBodies[0].rows], cells = rows.flatMap(r => [...r.cells])
    return {
      label: t.getAttribute('aria-label'), width: t.getBoundingClientRect().right <= innerWidth, header: getComputedStyle(t.tHead).position,
      cards: rows.every(r => getComputedStyle(r).display === 'flex'),
      named: cells.filter(c => c.dataset.label).every(c => getComputedStyle(c, '::before').content === JSON.stringify(c.dataset.label + ' ')),
      unnamed: cells.filter(c => c.tagName === 'TD' && c.cellIndex > 0 && !c.dataset.label && !c.classList.contains('actions-cell') && c.textContent.trim()).length,
      titled: rows.every(r => getComputedStyle(r.cells[0], '::before').content === 'none' && r.cells[0].getBoundingClientRect().width >= r.getBoundingClientRect().width - 40),
      numbers: cells.filter(c => c.classList.contains('num')).map(c => getComputedStyle(c).textAlign),
      actions: rows.map(r => [...r.cells].findIndex(c => c.classList.contains('actions-cell'))).filter(i => i >= 0).every((i, n) => i === rows[n].cells.length - 1),
    }
  }));
`

test('at desktop width the lists share one table pattern: numbers right, actions last, a real link in the first cell, no stacked cards', () => {
  browser(`${helpers}${tablePattern}
    for (const path of ['/admin/users', '/admin/roles', '/admin/tools', '/admin/tools/vectra-axi', '/admin/tools/vectra-axi?tab=access', '/admin/tools/ssh-axi']) {
      await page.open(base + path);
      await page.wait('main table.tbl');
      for (const t of await tables()) {
        check(t.header !== 'absolute' && !t.cards, path + ' ' + t.label + ' is stacked at desktop width');
        check(t.numbers.every(a => a === 'right') && t.actions, path + ' ' + t.label + ' breaks the table pattern: ' + JSON.stringify(t));
      }
      check(await page.eval(() => [...document.querySelectorAll('main table.tbl a.row-link')].every(a => a.closest('tr').cells[0].contains(a))), path + ' has a detail link outside its first cell');
      check(await page.eval(() => [...document.querySelectorAll('main table.access-grid tr')].every(r => getComputedStyle(r.cells[0]).position === 'sticky')), path + ' scrolls the role column away');
    }
  `)
})

test('at 390px every list is stacked cards that name their columns, in both themes', () => {
  for (const theme of ['light', 'dark']) {
    resize(390, 844)
    browser(`${helpers}${tablePattern}
      for (const path of ['/admin/users', '/admin/roles', '/admin/tools', '/admin/audit', '/admin/users/maya', '/admin/roles/soc-analyst?tab=people', '/admin/tools/vectra-axi', '/admin/tools/vectra-axi?tab=access', '/admin/tools/ssh-axi', '/admin/tools/kubernetes-axi?tab=limits']) {
        await page.open(base + path);
        await page.wait('main');
        if (await page.eval(() => document.documentElement.dataset.theme !== ${JSON.stringify(theme)})) {
          await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
          await page.wait('html[data-theme="${theme}"]');
        }
        await page.wait('main table.tbl');
        check(await fitsWidth(), path + ' overflows 390px in ${theme}');
        for (const t of await tables()) check(t.width && t.header === 'absolute' && t.cards && t.named && t.unnamed === 0 && t.titled, path + ' ' + t.label + ' is not stacked cards in ${theme}: ' + JSON.stringify(t));
      }
    `)
    resize(1280, 800)
  }
})

// Proposal section 2.5, Filters: one row on every list, search left, selects that look like selects, the count right and Clear once a filter is set.
const filterRow = `
  const lists = ['/admin/users', '/admin/roles', '/admin/tools', '/admin/audit', '/admin/roles/soc-analyst', '/admin/roles/soc-analyst?tab=people'];
  const filtersReady = () => page.wait('main form.filter-row [data-hide-on-hydrate][hidden]');
  const row = () => page.eval(() => {
    const f = document.querySelector('main form.filter-row'), shown = e => e.getClientRects().length > 0;
    const parts = [...f.querySelectorAll('input:not([type=hidden]), select, button, a, .count-note')].filter(shown);
    const box = e => e.getBoundingClientRect(), search = f.querySelector('input[type=search]'), count = f.querySelector('.count-note');
    return {
      method: f.method, first: parts[0] === search, last: parts.at(-1) === count,
      countRight: shown(count) && parts.filter(e => e !== count && box(e).top === box(count).top).every(e => box(e).right <= box(count).left),
      selects: [...f.querySelectorAll('select')].every(s => getComputedStyle(s).appearance !== 'none' || getComputedStyle(s).backgroundImage !== 'none'),
      inside: parts.every(e => box(e).left >= 0 && box(e).right <= innerWidth),
      clear: shown(f.querySelector('[data-filter-clear]') ?? document.createElement('i')),
    };
  });
`

test('every list has the same filter row at desktop width, and a filter set by GET shows Clear and narrows the list', () => {
  browser(`${helpers}${filterRow}
    for (const path of lists) {
      await page.open(base + path);
      await page.wait('main form.filter-row');
      const r = await row();
      check(r.method === 'get' && r.first && r.last && r.countRight && r.selects && r.inside && !r.clear, path + ' has a different filter row: ' + JSON.stringify(r));
    }
    await page.open(base + '/admin/roles');
    await hydrated();
    await page.fill('main form.filter-row input[name=q]', 'read');
    await page.press('Enter');
    await page.wait('main form.filter-row [data-filter-clear]');
    const searched = await page.eval(() => [location.search, document.querySelector('main form.filter-row .count-note').textContent.trim()]);
    check(JSON.stringify(searched) === q(['?q=read', '1 of 2 roles']), 'Searching roles did not narrow the list by its address: ' + JSON.stringify(searched));
    check(JSON.stringify((await rows('Roles and tool grants')).map(r => r[0].split(' ')[0])) === q(['Readers']), 'Wrong roles: ' + JSON.stringify(await rows('Roles and tool grants')));
    await page.open(base + '/admin/tools');
    await filtersReady();
    await page.eval(() => { const s = document.querySelector('main form.filter-row select[name=show]'); s.value = 'attention'; s.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.wait('main form.filter-row [data-filter-clear]');
    check(await page.eval(() => location.search === '?show=attention'), 'Choosing Needs attention did not submit the form by GET: ' + await page.eval(() => location.search));
    await page.click('main form.filter-row [data-filter-clear]');
    await page.wait('main form.filter-row:not(:has([data-filter-clear]))');
    check(await page.eval(() => location.pathname === '/admin/tools' && location.search === ''), 'Clear did not return to the whole list');
    await page.open(base + '/admin/roles/soc-analyst');
    await hydrated();
    await page.fill('main form.filter-row input[name=q]', 'vectra');
    await page.wait('main form.filter-row [data-filter-clear]:not([hidden])');
    check(await page.eval(() => /^1 of \\d+ tools shown$/.test(document.querySelector('[data-tools-shown]').textContent.trim())), 'The role Access tab did not filter as you type');
  `)
})

test('the filter row fits 390px on every list in both themes', () => {
  for (const theme of ['light', 'dark']) {
    resize(390, 844)
    browser(`${helpers}${filterRow}
      for (const path of lists) {
        await page.open(base + path);
        await page.wait('main form.filter-row');
        if (await page.eval(() => document.documentElement.dataset.theme !== ${JSON.stringify(theme)})) {
          await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
          await page.wait('html[data-theme="${theme}"]');
        }
        const r = await row();
        check(await fitsWidth() && r.first && r.last && r.inside, path + ' filter row does not fit 390px in ${theme}: ' + JSON.stringify(r));
      }
    `)
    resize(1280, 800)
  }
})

test('a check sent while the page reloads runs on the new page, a started or unprovable one is never repeated, and any other error fails at once', () => {
  browser(`
    await page.open(base + '/admin/tools/vectra-axi');
    const first = await page.eval(() => { setTimeout(() => location.reload(), 200); return performance.timeOrigin; });
    let reloaded = false;
    for (const until = Date.now() + 5000; !reloaded && Date.now() < until;) reloaded = await page.eval(() => performance.timeOrigin) !== first;
    check(reloaded, 'The page never reloaded, so nothing was checked');
    const refused = message => message.startsWith('The page navigated while a check ran') && message.includes('Execution context was destroyed');
    await page.eval(() => { localStorage.setItem('runs', '0'); });
    const started = await page.eval(() => { localStorage.setItem('runs', String(Number(localStorage.getItem('runs')) + 1)); setTimeout(() => location.reload(), 300); return new Promise(resolve => setTimeout(resolve, 30000)); }).then(() => 'resolved', e => e.message);
    check(refused(started), 'A check that started before the reload was not refused: ' + started);
    check(await page.eval(() => localStorage.getItem('runs')) === '1', 'A check that started before the reload ran again');
    const cleared = await page.eval(() => { localStorage.setItem('runs', String(Number(localStorage.getItem('runs')) + 1)); sessionStorage.clear(); setTimeout(() => location.reload(), 300); return new Promise(resolve => setTimeout(resolve, 30000)); }).then(() => 'resolved', e => e.message);
    check(refused(cleared), 'A check whose mark was cleared was not refused: ' + cleared);
    check(await page.eval(() => localStorage.getItem('runs')) === '2', 'A check whose mark was cleared ran again');
    const at = Date.now(), thrown = await page.eval(() => { localStorage.setItem('runs', String(Number(localStorage.getItem('runs')) + 1)); throw new Error('synthetic failure'); }).then(() => '', e => e.message);
    check(thrown.includes('synthetic failure') && !thrown.startsWith('The page navigated') && Date.now() - at < 1000 && await page.eval(() => localStorage.getItem('runs')) === '3', 'Another error was retried: ' + thrown);
    check(await page.eval('function () { return 7 }()') === 7 && await page.eval('[1, 2].length // a trailing comment') === 2 && await page.eval('() => 5') === 5, 'An IIFE, a commented expression or a function string was wrapped wrongly');
    await page.eval(() => localStorage.removeItem('runs'));
  `)
})

// The pages of this fixture have a menu of every kind, each on the last row of its list, so the menu and layout every page shares are measured here.
const menus: [path: string, button: string, width?: 390 | 1440][] = [
  ['/admin/tools/vectra-axi', 'summary[aria-label="More actions for production"]'],
  ['/admin/tools/ssh-axi', 'summary[aria-label="More actions for build-02"]'],
  ['/admin/settings/sign-in/idp-entra?tab=rules', 'summary[aria-label="Rule actions"]'],
  ['/admin/users/maya', 'summary[aria-label="More actions"]'],
  ['/admin/roles/readers', 'summary[aria-label="More role actions"]'],
  ['/admin/audit', '.audit-toolbar details > summary'],
  ['/admin/roles', 'summary[aria-label="Learn"]'],
  ['/admin/roles', '.astryx-app-shell-sidenav .side-foot summary', 1440],
  ['/admin/roles', '[data-testid="mobile-nav-toggle"]', 390],
]
// page.click only sends a click, and a person's press also moves the pointer down, so `press` goes through the browser's own input.
const devtools = (tab: string) => `
  const socket = new WebSocket(${JSON.stringify(tab)});
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  let sent = 0;
  const send = (method, params = {}) => new Promise(resolve => {
    const id = ++sent;
    socket.addEventListener('message', function answer(e) { if (JSON.parse(e.data).id === id) { socket.removeEventListener('message', answer); resolve(); } });
    socket.send(JSON.stringify({ id, method, params }));
  });
  const press = async selector => {
    const [x, y] = await inPage(s => { const r = document.querySelector(s).getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; }, selector);
    for (const type of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
  };
`
const menuHelpers = `
  // Module scripts have run once the page has loaded.
  const loaded = async () => { while (!(await page.eval(() => document.readyState === 'complete'))) await page.wait(50); };
  const inPage = (fn, ...args) => page.eval('(' + fn + ')(' + args.map(a => JSON.stringify(a)).join(', ') + ')');
  const isOpen = button => inPage(b => document.querySelector(b).parentElement.open, button);
  const focusOn = button => inPage(b => document.activeElement === document.querySelector(b), button);
  const whatIsWrong = (button, needsView) => inPage((b, needsView) => {
    const panel = document.querySelector(b).nextElementSibling, box = panel.getBoundingClientRect(), wrong = [];
    if (box.left < 0 || box.right > innerWidth || needsView && (box.top < 0 || box.bottom > innerHeight)) wrong.push('outside the screen: ' + [box.left, box.top, box.right, box.bottom].map(Math.round) + ' in ' + innerWidth + 'x' + innerHeight);
    const items = [...panel.querySelectorAll('a, button, p')].filter(e => e.checkVisibility());
    if (!items.length) wrong.push('no items');
    for (const item of items) {
      if (needsView) panel.scrollTop += Math.max(0, item.getBoundingClientRect().bottom - panel.getBoundingClientRect().bottom + 2);
      else item.scrollIntoView({ block: 'center' });
      const r = item.getBoundingClientRect(), hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      if (!item.contains(hit)) wrong.push('covered or cut off: ' + item.textContent.trim().slice(0, 40));
    }
    panel.scrollTop = 0;
    return wrong.join('. ');
  }, button, needsView);
`

for (const [width, height] of [[1440, 900], [390, 844]] as const) test(`each menu at ${width}px opens inside the screen above everything, and Escape or a press elsewhere closes it`, async () => {
  resize(width, height)
  try {
    browser("await page.open(base + '/admin/roles');")
    const tab = await browserTarget('/admin/roles')
    browser(`${helpers}${menuHelpers}
      ${devtools(tab)}
      const failures = [];
      for (const [path, button, only] of ${JSON.stringify(menus)}) {
        if (only && only !== ${width}) continue;
        await page.open(base + path);
        await loaded();
        const problem = text => failures.push(path + ' ' + button + ': ' + text);
        await page.click(button);
        const wrong = await whatIsWrong(button, true);
        if (wrong) problem(wrong);
        await page.press('Escape');
        if (await isOpen(button)) problem('Escape left it open');
        else if (!(await focusOn(button))) problem('Escape did not return focus to its button');
        if (!(await isOpen(button))) await page.click(button);
        await inPage(() => scrollTo(0, 0));
        await press('.crumbs [aria-current=page]');
        if (await isOpen(button)) problem('a press elsewhere left it open');
      }
      socket.close();
      check(!failures.length, failures.join(String.fromCharCode(10)));
    `)
  } finally { resize(1280, 800) }
})

test('without popover, as in Firefox 120 to 124, a press under an open menu reaches its control and closes the menu', async () => {
  browser("await page.open(base + '/admin/roles');")
  const tab = await browserTarget('/admin/roles')
  browser(`${helpers}${menuHelpers}
    ${devtools(tab)}
    // The browser applies this to each page it loads while the socket is open.
    await send('Page.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', { source: 'delete HTMLElement.prototype.popover' });
    await page.open(base + '/admin/tools/ssh-axi');
    await loaded();
    check(await page.eval(() => !('popover' in HTMLElement.prototype)), 'The page still has popover');
    const [first, second] = ['bastion-01', 'build-02'].map(host => 'summary[aria-label="More actions for ' + host + '"]');
    const top = () => inPage(b => document.querySelector(b).getBoundingClientRect().top, second);
    const before = await top();
    await press(first);
    check(await isOpen(first) && await top() > before, 'The first menu did not open in the page above the second button');
    await press(second);
    const open = [await isOpen(first), await isOpen(second)];
    await press('.crumbs [aria-current=page]');
    const left = await isOpen(second);
    socket.close();
    check(open.join() === 'false,true', 'After a press on the second button, the menus are open: ' + open);
    check(!left, 'A press elsewhere left the menu open');
  `)
})

test('a menu works by keyboard: Enter opens it, Tab goes through its items, and leaving it closes it', () => {
  browser(`${helpers}${menuHelpers}
    await page.open(base + '/admin/tools/ssh-axi');
    await loaded();
    const button = 'summary[aria-label="More actions for build-02"]';
    await inPage(b => document.querySelector(b).focus(), button);
    await page.press('Enter');
    check(await isOpen(button), 'Enter did not open the menu');
    const items = await inPage(b => [...document.querySelector(b).nextElementSibling.querySelectorAll('a, button')].map(e => e.textContent.trim()), button);
    for (const item of items) { await page.press('Tab'); check(await focused() === item, 'Tab reached ' + await focused() + ' instead of ' + item); }
    await page.press('Tab');
    check(!(await isOpen(button)), 'Leaving the menu with Tab left it open');
  `)
})

test('Tab past the last focusable menu item in the document closes the menu, while a non-Tab blur keeps it open', () => {
  browser(`${helpers}${menuHelpers}
    await page.open(base + '/admin/tools/vectra-axi');
    await loaded();
    const button = await page.eval(() => { const buttons = [...document.querySelectorAll('table.tbl summary[aria-label^="More actions for "]')]; return 'summary[aria-label="' + buttons.at(-1).getAttribute('aria-label') + '"]'; });
    await inPage(b => document.querySelector(b).focus(), button);
    await page.press('Enter');
    check(await isOpen(button), 'Enter did not open the last row menu');
    const items = await inPage(b => [...document.querySelector(b).nextElementSibling.querySelectorAll('a, button')].map(e => e.textContent.trim()), button);
    check(items.length === 3, 'Expected 3 menu items, got: ' + JSON.stringify(items));
    for (const item of items) { await page.press('Tab'); check(await focused() === item, 'Tab reached ' + await focused() + ' instead of ' + item); }
    await page.press('Tab');
    check(!(await isOpen(button)), 'Tab past the last item in the document left the menu open');
    await inPage(b => document.querySelector(b).focus(), button);
    await page.press('Enter');
    check(await isOpen(button), 'Enter did not reopen the menu');
    await inPage(b => { const item = document.querySelector(b).nextElementSibling.querySelector('button'); item.dispatchEvent(new FocusEvent('focusout', { bubbles: true, relatedTarget: null })); }, button);
    check(await isOpen(button), 'A non-Tab focusout closed the open menu');
  `)
})

test('the account menu inside the phone Navigation menu opens on top, and Escape closes one menu at a time', () => {
  resize(390, 844)
  try {
    browser(`${helpers}${menuHelpers}
      await page.open(base + '/admin/roles');
      await loaded();
      const navigation = '[data-testid="mobile-nav-toggle"]', account = '.frame-mobile-nav .side-foot summary';
      await page.click(navigation);
      const widths = await inPage(b => [document.querySelector(b).nextElementSibling.offsetWidth + 'px', getComputedStyle(document.documentElement).getPropertyValue('--side-w')], navigation);
      check(widths[0] === widths[1], 'Navigation is ' + widths[0] + ' wide, not as wide as the sidebar, ' + widths[1]);
      await page.click(account);
      const wrong = await whatIsWrong(account, true);
      check(!wrong, wrong);
      await page.press('Escape');
      check(!(await isOpen(account)) && await isOpen(navigation) && await focusOn(account), 'Escape did not close only the account menu');
      await page.press('Escape');
      check(!(await isOpen(navigation)) && await focusOn(navigation), 'Escape did not close Navigation');
    `)
  } finally { resize(1280, 800) }
})

for (const [width, height] of [[1440, 900], [390, 844]] as const) test(`before scripts load, every item of each menu can be reached at ${width}px`, () => {
  resize(width, height)
  try {
    browser(`${helpers}${menuHelpers}
      const failures = [];
      for (const [path, button, only] of ${JSON.stringify(menus)}) {
        if (only && only !== ${width}) continue;
        await page.open(base + path);
        await loaded();
        // A parsed copy of the served page runs no scripts, so this is the page as it is before they load.
        await inPage(async path => { document.body.replaceWith(document.adoptNode(new DOMParser().parseFromString(await (await fetch(path)).text(), 'text/html').body)) }, path);
        await page.click(button);
        const wrong = await isOpen(button) ? await whatIsWrong(button, false) : 'it did not open';
        if (wrong) failures.push(path + ' ' + button + ': ' + wrong);
      }
      check(!failures.length, failures.join(String.fromCharCode(10)));
    `)
  } finally { resize(1280, 800) }
})

for (const [width, height] of [[1440, 900], [390, 844]] as const) {
  test(`the custom range fields of the audit log are as tall as the search field at ${width}px`, () => {
    resize(width, height)
    try {
      browser(`
        await page.open(base + '/admin/audit?range=custom');
        await page.wait('#audit-from');
        const heights = await page.eval(() => ['[name=requestId]', '#audit-from', '#audit-to'].map(s => Math.round(document.querySelector('.audit-toolbar ' + s).closest('.astryx-text-input').getBoundingClientRect().height)));
        check(heights[0] > 0 && heights.every(h => h === heights[0]), 'Wrong field heights (search, from, to): ' + heights);
      `)
    } finally { resize(1280, 800) }
  })

  test(`the settings and the setup steps of a provider with a long issuer fit the screen at ${width}px`, () => {
    resize(width, height)
    try {
      browser(`${helpers}
        for (const [path, part] of [['idp-entra?tab=settings', '[name=tenantId]'], ['idp-oidc', '.vsteps']]) {
          await page.open(base + '/admin/settings/sign-in/' + path);
          await page.wait(part);
          check(await fitsWidth(), path + ' is ' + await page.eval(() => document.documentElement.scrollWidth) + 'px wide');
        }
        // A card cuts off what is wider, so the page alone does not show it.
        const cut = await page.eval(() => [...document.querySelectorAll('.vstep > div')].filter(step => step.scrollWidth > step.clientWidth).map(step => step.querySelector('strong').textContent));
        check(!cut.length, 'Cut off in the setup steps: ' + cut);
      `)
    } finally { resize(1280, 800) }
  })
}

test('a card that ends with its heading row keeps room under it', () => {
  browser(`
    await page.open(base + '/admin/tools/vectra-axi?tab=limits');
    await page.wait('form[action$="/restrict-commands"]');
    const room = await page.eval(() => { const form = document.querySelector('form[action$="/restrict-commands"]'); return Math.round(form.closest('.card').getBoundingClientRect().bottom - form.querySelector('button').getBoundingClientRect().bottom); });
    check(room >= 12, 'Restrict commands ends ' + room + 'px from its card');
  `)
})

test('the fields of a sheet and of a connection form keep their distance', () => {
  browser(`${helpers}
    const failures = [];
    for (const [path, form] of [['/admin/users?sheet=add-user', '#sheet-add-user .sheet-body'], ['/admin/tools/vectra-axi?sheet=add-instance', '#sheet-add-instance .sheet-body'], ['/admin/tools/vectra-axi/instances/production', '[data-credential-editor]']]) {
      await page.open(base + path);
      await page.wait(form);
      const near = await page.eval('(' + (form => {
        const root = document.querySelector(form);
        for (const d of root.querySelectorAll('details')) d.open = true;
        const fields = [...root.querySelectorAll('.field')].filter(e => e.checkVisibility() && !e.parentElement.closest('.field')).map(e => [e.querySelector('label').textContent.trim(), e.getBoundingClientRect()]);
        return fields.length < 2 ? ['fewer than two fields'] : fields.slice(1).flatMap(([label, box], i) => { const [above, over] = fields[i], gap = Math.round(box.top - over.bottom); return box.top > over.top && gap < 8 ? [label + ' is ' + gap + 'px under ' + above] : []; });
      }) + ')(' + q(form) + ')');
      if (near.length) failures.push(path + ': ' + near.join(', '));
    }
    check(!failures.length, failures.join('. '));
  `)
})

for (const theme of ['light', 'dark'] as const) test(`the ${theme} theme button shows that it is chosen`, () => {
  browser(`
    await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
    await page.wait('html[data-theme="${theme}"]');
    const [chosen, ...others] = await page.eval(() => [...document.querySelectorAll('.frame-controls-header form[action="/theme"] button')].sort((a, b) => (b.value === '${theme}') - (a.value === '${theme}')).map(b => { const s = getComputedStyle(b); return s.borderTopWidth + ' ' + s.borderTopColor; }));
    const text = await page.eval(() => getComputedStyle(document.body).color);
    check(chosen === '1px ' + text && others.every(o => o !== chosen), 'The chosen button has the outline ' + chosen + ', the others ' + others.join(' and '));
  `)
})
