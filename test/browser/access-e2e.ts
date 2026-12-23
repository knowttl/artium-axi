import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { clientBundle, useAdminBrowser } from './harness.mjs'

// The local-user acceptance case for the role model, in the trial.
// An administrator works only through the admin pages, and the person calls through the real CLI with a session from their own password.
// Expected behaviour comes from the proposal: section 2.3 (the requested demonstration), 2.1 (levels, locks, a tool turned off), 2.2 (denied messages, Check a call, the Account page) and 2.4 (Raw API).
// The expected error codes and sentences are the ones docs/errors.md and the proposal's denied-message table give.
// Each journey sets the access, locks and switches it starts from, so the journeys pass in any order.
const { browser, fixture, resize } = useAdminBrowser('access-e2e', 'access-e2e')
const bundle = clientBundle()
const homes = mkdtempSync(join(tmpdir(), 'artium-access-e2e-cli-'))
const submit = ['submit', 'url', '--url', 'https://example.com/synthetic', '--environment-id', '160', '--execute', '--confirm', 'synthetic']
const submitText = submit.join(' ')
const rawRead = ['raw', 'get', '--path', '/api/v1/t1/tags']
const rawWrite = ['raw', 'write', '--method', 'POST', '--path', '/api/v1/t1/tags', '--body-file', '-']

/** A person's own CLI, with its own configuration folder, talking to the fixture over HTTPS. */
function personCli(name: string) {
  const home = join(homes, name)
  mkdirSync(home, { mode: 0o700 })
  const { base, ca } = fixture()
  const env = { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, 'cfg'), ARTIUM_AXI_URL: base, ARTIUM_AXI_CA_FILE: ca }
  const run = (args: string[], input?: string) => {
    const result = spawnSync(process.execPath, [bundle, ...args], { env, input, encoding: 'utf8', timeout: 60_000 })
    assert.equal(result.error, undefined)
    return { status: result.status, out: result.stdout + result.stderr }
  }
  const passwordFile = (password: string) => { const file = join(home, `password-${password.length}-${Date.now()}`); writeFileSync(file, password, { mode: 0o600 }); return file }
  return {
    run,
    login(username: string, password: string) { return run(['login', '--username', username, '--password-file', passwordFile(password)]) },
    passwd(password: string) { return run(['passwd', '--password-file', passwordFile(password)]) },
  }
}
/** The fields of the error the CLI prints. */
function refusal(out: string) {
  const field = (name: string) => JSON.parse(new RegExp(`^  ${name}: (.*)$`, 'm').exec(out)?.[1] ?? 'null') as string | null
  return { code: field('code'), message: field('message'), next: field('next') }
}
const succeeds = (result: { status: number | null, out: string }) => assert.equal(result.status, 0, result.out)

const helpers = `
  const q = value => JSON.stringify(value);
  const post = async (path, body) => { const status = await page.eval('fetch(' + q(path) + ', { method: "POST", headers: { "content-type": "application/json" }, body: ' + q(JSON.stringify(body)) + ' }).then(r => r.status)'); check(status === 200, path + ' answered ' + status); };
  // Calls the person started. Runs with no person are the fixture's background connection checks.
  const runs = async person => page.eval('fetch("/test/runs").then(r => r.json()).then(b => b.runs.filter(r => r.user === ' + q(person) + '))');
  const start = async () => {
    for (const name of ['production', 'lab', 'eu-prod']) await post('/test/instance', { tool: 'hybrid-axi', name });
    await post('/test/instance', { tool: 'tenable-axi', name: 'scanner' });
    for (const tool of ['hybrid-axi', 'tenable-axi']) await post('/test/tool', { tool, enabled: true });
    await post('/test/role-member', { userId: 'synthetic-noor', roleId: 'night-shift' });
    await post('/test/role-member', { userId: 'synthetic-development-user', roleId: null });
    await post('/test/person', { userId: 'synthetic-noor', disabled: false });
  };
  const rows = () => page.eval(() => [...document.querySelectorAll('[data-access-row]')].map(r => [...r.children].map(c => c.innerText.replace(/\\s+/g, ' ').trim())));
  // What the shared confirmation shows once the access preview has loaded. Confirm stays disabled until then.
  const previewed = async () => {
    await page.wait('#confirmation[open] [data-confirm-button]:enabled');
    return page.eval(() => document.querySelector('#confirmation [data-access-effect]').innerText.replace(/\\s+/g, ' ').trim());
  };
  const focusInDialog = () => page.eval(() => document.getElementById('confirmation').contains(document.activeElement));
  const press = async label => page.eval('Promise.resolve().then(() => [...document.querySelectorAll("form[data-api] fieldset:enabled button[type=submit]")].find(b => b.textContent.trim() === ' + q(label) + ').click())');
  const confirm = async () => {
    await page.wait('#confirmation[open] [data-confirm-button]:enabled');
    await page.click('#confirmation [data-confirm-button]');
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
  const ask = async (person, target, call, fields = {}) => {
    await page.open(base + '/admin/users/' + person);
    await page.wait('#check-a-call');
    await page.eval('Promise.resolve().then(() => (' + ((target, call, fields) => {
      const form = document.getElementById('check-a-call');
      form.elements.target.value = [...form.elements.target.options].find(o => o.textContent === target).value;
      form.elements.call.value = call;
      for (const [name, value] of Object.entries(fields)) form.elements[name].value = value;
      [...form.querySelectorAll('button')].find(b => b.textContent.trim() === 'Check').click();
    }) + ')(' + q(target) + ',' + q(call) + ',' + q(fields) + '))');
    await page.wait('#check-answer');
    return page.eval(() => ({ text: document.getElementById('check-answer').innerText, sentence: document.querySelector('#check-answer input').value }));
  };
  const signIn = async (username, password) => {
    await page.open(base + '/account');
    if (await page.eval(() => !!document.querySelector('form[action="/logout"]'))) {
      await page.eval(() => document.querySelector('form[action="/logout"]').submit());
      await page.wait('[name=username]');
    } else await page.open(base + '/login');
    await page.fill('[name=username]', username);
    await page.fill('[name=password]', password);
    await page.click('button');
  };
`

test('the requested demonstration with a local user: the role editor, the person\'s role and table, the real CLI calls and Check a call agree', () => {
  browser(`${helpers}
    await start();
    await post('/test/role-access', { roleId: 'soc-analyst', tools: { 'hybrid-axi': { instances: { production: 'read', lab: 'read', 'eu-prod': 'read' } } } });
    await post('/test/role-member', { userId: 'synthetic-noor', roleId: 'soc-analyst' });

    await page.open(base + '/admin/roles/soc-analyst');
    await page.wait('[data-tool="hybrid-axi"] [data-tool-toggle]:not([hidden])');
    await page.eval(() => { if (document.querySelector('#tool-hybrid-axi-body').hidden) document.querySelector('[data-tool="hybrid-axi"] [data-tool-toggle]').click(); });
    const choose = (instance, level) => page.eval('Promise.resolve().then(() => (' + ((instance, level) => {
      const row = [...document.querySelectorAll('[data-tool="hybrid-axi"] [data-target]')].find(r => r.querySelector('strong').textContent === instance);
      row.querySelector('input[type=radio][value="' + level + '"]').click();
    }) + ')(' + q(instance) + ',' + q(level) + '))');
    await choose('production', 'write'); await choose('eu-prod', 'none');
    await page.click('#review-and-save');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    const review = await page.eval(() => document.querySelector('[data-review-content]').innerText);
    for (const text of ['2 access changes', 'Hybrid Analysis production', 'Hybrid Analysis eu-prod', '1 person affected', 'Noor Haddad'])
      check(review.includes(text), 'The review does not say ' + text + ': ' + review);
    check(!review.includes('Hybrid Analysis lab'), 'The review lists lab, which did not change: ' + review);
    await page.click('[data-review-save]');
    await page.wait('.toast');
    check(await page.eval(() => document.querySelector('.toast').textContent.startsWith('SOC Analyst saved')), 'No saved message');
  `)
  browser(`${helpers}
    await page.open(base + '/admin/users?sheet=add-user');
    await page.wait('#sheet-add-user[open] [name=displayName]');
    await page.fill('#sheet-add-user [name=displayName]', 'Lee Tanaka');
    await page.fill('#sheet-add-user [name=username]', 'lee.tanaka');
    await page.fill('#sheet-add-user [name=temporaryPassword]', 'CANARY-temporary-password');
    await page.click('#sheet-add-user .sheet-foot button[type=submit]');
    await confirm();
    for (let i = 0; i < 100 && !(await page.eval(() => document.body.innerText.includes('Lee Tanaka'))); i++) await page.wait(100);
    check(await page.eval(() => document.body.innerText.includes('Lee Tanaka')), 'The new user is not listed: ' + await page.eval(() => document.body.innerText.slice(0, 3000)));
    await page.open(base + '/admin/users?q=lee.tanaka');
    await page.wait('a.row-link');
  `)
  browser(`${helpers}
    await page.open(base + '/admin/users?q=lee.tanaka');
    await page.wait('a.row-link');
    const person = await page.eval(() => [...document.querySelectorAll('a.row-link')].find(a => a.textContent.trim() === 'Lee Tanaka').getAttribute('href'));
    await page.open(base + person);
    await page.wait('#change-role-opener');
    check(JSON.stringify(await rows()) === '[]', 'A person with no role has access: ' + JSON.stringify(await rows()));
    await page.click('#change-role-opener');
    await page.wait('#sheet-change-role[open]');
    await page.click('#sheet-change-role input[name=role][value=soc-analyst]');
    await page.eval(() => [...document.querySelectorAll('#sheet-change-role button')].find(b => b.textContent.trim() === 'Show what changes').click());
    await page.wait('#change-role-preview');
    await page.wait('#sheet-change-role .sheet-foot button[type=submit]:not(:disabled)');
    const preview = await page.eval(() => [...document.querySelectorAll('#sheet-change-role li')].map(li => li.innerText.trim()));
    check(JSON.stringify(preview) === JSON.stringify(['Hybrid Analysis lab: No access → Read only', 'Hybrid Analysis production: No access → Read/write']), 'Wrong preview: ' + JSON.stringify(preview));
    await page.click('#sheet-change-role .sheet-foot button[type=submit]');
    await confirm();
    await page.wait('#sheet-change-role:not([open])');
    for (let i = 0; i < 50 && !(await page.eval(() => document.body.innerText.includes('Role changed.'))); i++) await page.wait(100);
    const table = (await rows()).map(r => [r[1], r[2], r[4]]);
    check(JSON.stringify(table) === JSON.stringify([['lab', 'Read only', 'From role SOC Analyst.'], ['production', 'Read/write', 'From role SOC Analyst.']]),
      'The table does not give each instance with its reason: ' + JSON.stringify(await rows()));
  `)

  const lee = personCli('lee')
  assert.equal(refusal(lee.login('lee.tanaka', 'CANARY-temporary-password').out).code, 'PASSWORD_CHANGE_REQUIRED')
  succeeds(lee.passwd('CANARY-lee-password'))
  succeeds(lee.login('lee.tanaka', 'CANARY-lee-password'))
  succeeds(lee.run(['--instance', 'production', 'hybrid-axi', ...submit]))
  assert.deepEqual(refusal(lee.run(['--instance', 'lab', 'hybrid-axi', ...submit]).out), {
    code: 'READ_ONLY_ACCESS', message: 'Your role gives Read only on this instance.', next: 'Ask an administrator for Read/write on this instance through your role.',
  })
  const hidden = refusal(lee.run(['--instance', 'eu-prod', 'hybrid-axi', ...submit]).out)
  assert.equal(hidden.code, 'INSTANCE_NOT_FOUND')
  assert.deepEqual(hidden, refusal(lee.run(['--instance', 'no-such-instance', 'hybrid-axi', ...submit]).out))

  browser(`${helpers}
    await page.open(base + '/admin/users?q=lee.tanaka');
    await page.wait('a.row-link');
    const lee = await page.eval(() => [...document.querySelectorAll('a.row-link')].find(a => a.textContent.trim() === 'Lee Tanaka').getAttribute('href').slice('/admin/users/'.length));
    const before = await runs(lee);
    let a = await ask(lee, 'Hybrid Analysis: production', 'exact-command', { command: ${JSON.stringify(submitText)} });
    check(a.text.includes('Allowed'), 'The change on production was not allowed: ' + a.text);
    a = await ask(lee, 'Hybrid Analysis: lab', 'exact-command', { command: ${JSON.stringify(submitText)} });
    check(a.text.includes('Denied') && a.sentence.includes('Your role gives Read only on this instance. Ask an administrator for Read/write on this instance through your role.'), 'The change on lab: ' + a.sentence);
    a = await ask(lee, 'Hybrid Analysis: eu-prod', 'exact-command', { command: ${JSON.stringify(submitText)} });
    check(a.text.includes('Denied') && a.text.includes('The role gives no access here'), 'The change on eu-prod: ' + a.text);
    check(JSON.stringify(await runs(lee)) === JSON.stringify(before), 'Check a call ran something: ' + JSON.stringify([before, await runs(lee)]));
  `)
})

test('Raw API: the role\'s checkbox off denies a raw call, on allows raw reads and listed raw changes on Read/write, and Read only keeps raw changes out', () => {
  browser(`${helpers}
    await start();
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'tenable-axi': { rawApi: false, instances: { scanner: 'write' } } } });
  `)
  const noor = personCli('noor-raw')
  succeeds(noor.login('noor.haddad', 'CANARY-local-password'))
  assert.equal(refusal(noor.run(['--instance', 'scanner', 'tenable-axi', ...rawRead]).out).code, 'RAW_API_DENIED')
  assert.equal(refusal(noor.run(['--instance', 'scanner', 'tenable-axi', ...rawWrite], '{}').out).code, 'RAW_API_DENIED')
  browser(`${helpers}
    const before = await runs('synthetic-noor');
    const a = await ask('synthetic-noor', 'Tenable One: scanner', 'raw-request', { method: 'GET', path: '/api/v1/t1/tags' });
    check(a.text.includes('Denied'), 'A raw read with the checkbox off was not denied: ' + a.text);
    check(JSON.stringify(await runs('synthetic-noor')) === JSON.stringify(before), 'Check a call ran something: ' + JSON.stringify([before, await runs('synthetic-noor')]));

    await page.open(base + '/admin/roles/night-shift');
    await page.wait('[data-tool="tenable-axi"] [data-tool-toggle]:not([hidden])');
    await page.eval(() => { if (document.querySelector('#tool-tenable-axi-body').hidden) document.querySelector('[data-tool="tenable-axi"] [data-tool-toggle]').click(); });
    await page.click('input[name="raw.tenable-axi"]');
    await page.click('#review-and-save');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    const review = await page.eval(() => document.querySelector('[data-review-content]').innerText);
    check(review.includes('raw API calls') && review.includes('Noor Haddad'), 'The review does not name the Raw API change for Noor: ' + review);
    await page.click('[data-review-save]');
    await page.wait('.toast');
  `)
  succeeds(noor.run(['--instance', 'scanner', 'tenable-axi', ...rawRead]))
  succeeds(noor.run(['--instance', 'scanner', 'tenable-axi', ...rawWrite], '{}'))
  browser(`${helpers}
    const before = await runs('synthetic-noor');
    let a = await ask('synthetic-noor', 'Tenable One: scanner', 'raw-request', { method: 'GET', path: '/api/v1/t1/tags' });
    check(a.text.includes('Allowed'), 'A raw read with the checkbox on was not allowed: ' + a.text);
    a = await ask('synthetic-noor', 'Tenable One: scanner', 'raw-request', { method: 'POST', path: '/api/v1/t1/tags' });
    check(a.text.includes('Allowed'), 'A listed raw change on Read/write was not allowed: ' + a.text);
    check(JSON.stringify(await runs('synthetic-noor')) === JSON.stringify(before), 'Check a call ran something: ' + JSON.stringify([before, await runs('synthetic-noor')]));
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'tenable-axi': { rawApi: true, instances: { scanner: 'read' } } } });
    a = await ask('synthetic-noor', 'Tenable One: scanner', 'raw-request', { method: 'POST', path: '/api/v1/t1/tags' });
    check(a.text.includes('Denied') && a.sentence.includes('Your role gives Read only on this instance.'), 'A raw change on Read only: ' + a.sentence);
  `)
  succeeds(noor.run(['--instance', 'scanner', 'tenable-axi', ...rawRead]))
  assert.equal(refusal(noor.run(['--instance', 'scanner', 'tenable-axi', ...rawWrite], '{}').out).code, 'READ_ONLY_ACCESS')
})

test('a locked instance denies a change on Read/write, with the lock as the reason in the table, in Check a call and in the CLI', () => {
  browser(`${helpers}
    await start();
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write' } } } });
    await post('/test/instance', { tool: 'hybrid-axi', name: 'production', locked: true });
    await page.open(base + '/admin/users/synthetic-noor');
    await page.wait('#effective-access-title');
    const table = (await rows()).map(r => [r[1], r[2], r[4]]);
    check(table.length === 1 && table[0][0] === 'production' && table[0][1] === 'Read only' && table[0][2].includes('locked read only for everyone'), 'The table does not give the lock as the reason: ' + JSON.stringify(await rows()));
    const before = await runs('synthetic-noor');
    const a = await ask('synthetic-noor', 'Hybrid Analysis: production', 'exact-command', { command: ${JSON.stringify(submitText)} });
    check(a.text.includes('Denied') && a.text.includes('The instance lock, which applies to everyone') && a.sentence.includes('A role change will not help.'), 'Check a call on the locked instance: ' + a.text);
    check(JSON.stringify(await runs('synthetic-noor')) === JSON.stringify(before), 'Check a call ran something: ' + JSON.stringify([before, await runs('synthetic-noor')]));
  `)
  const noor = personCli('noor-lock')
  succeeds(noor.login('noor.haddad', 'CANARY-local-password'))
  const locked = refusal(noor.run(['--instance', 'production', 'hybrid-axi', ...submit]).out)
  assert.equal(locked.code, 'FLAG_BLOCKED')
  assert.match(locked.message!, /locked read only/)
  assert.equal(locked.next, 'Ask an administrator. A role change will not help.')
  succeeds(noor.run(['--instance', 'production', 'hybrid-axi', 'quota']))
})

test('a tool turned off denies everything for that tool, with that reason in the table, in Check a call and in the CLI', () => {
  browser(`${helpers}
    await start();
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write', lab: 'read' } } } });
    await post('/test/tool', { tool: 'hybrid-axi', enabled: false });
    await page.open(base + '/admin/users/synthetic-noor');
    await page.wait('#effective-access-title');
    const table = (await rows()).map(r => [r[1], r[2], r[4]]);
    check(table.length === 2 && table.every(r => r[2].includes('turned off')), 'The table does not give the tool turned off as the reason: ' + JSON.stringify(await rows()));
    const before = await runs('synthetic-noor');
    for (const [target, call] of [['Hybrid Analysis: production', 'change'], ['Hybrid Analysis: lab', 'read']]) {
      const a = await ask('synthetic-noor', target, call);
      check(a.text.includes('Denied') && a.text.includes('The tool is turned off'), 'Check a call with the tool off: ' + a.text);
    }
    check(JSON.stringify(await runs('synthetic-noor')) === JSON.stringify(before), 'Check a call ran something: ' + JSON.stringify([before, await runs('synthetic-noor')]));
  `)
  const noor = personCli('noor-off')
  succeeds(noor.login('noor.haddad', 'CANARY-local-password'))
  for (const [instance, args] of [['production', submit], ['lab', ['quota']]] as const)
    assert.deepEqual(refusal(noor.run(['--instance', instance, 'hybrid-axi', ...args]).out), { code: 'TOOL_DISABLED', message: 'The tool is disabled.', next: 'Ask the administrator to enable the tool.' })
})

test('the Account page shows the signed-in local user their own role and what they can use, and never names an instance their role does not give', () => {
  try {
    browser(`${helpers}
      await start();
      await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write', lab: 'read' } } } });
      await signIn('noor.haddad', 'CANARY-local-password');
      await page.wait('#your-access-title');
      check((await page.eval(() => document.querySelector('[aria-labelledby=your-access-title]').innerText)).includes('From your role, Night Shift.'), 'The Account page does not name the role');
      const listed = await page.eval(() => [...document.querySelector('[aria-labelledby=your-access-title]').querySelectorAll('tbody tr')].map(r => r.innerText.replace(/\\s+/g, ' ').trim()));
      check(listed.length === 2 && listed[0].includes('lab') && listed[0].includes('Read only') && listed[0].includes('artium-axi --instance lab hybrid-axi')
        && listed[1].includes('production') && listed[1].includes('Read/write') && listed[1].includes('artium-axi --instance production hybrid-axi'), 'Wrong Account access: ' + JSON.stringify(listed));
      check(await page.eval(() => !document.documentElement.outerHTML.includes('eu-prod')), 'The Account page names eu-prod');
    `)
  } finally {
    browser(`${helpers}
      await signIn('synthetic-user', 'CANARY-browser-password');
      await page.wait('nav[aria-label=Administration]');
    `)
  }
})

// Proposal sections 6.3 and 7.3: during the trial every admin edit works, and a change that can alter access is saved with its preview's fingerprint.
// The shared confirmation previews the change, so the Add user sheet is not refused with ACCESS_PREVIEW_REQUIRED.
test('the Add user sheet creates a local user in the trial, and its confirmation says plainly that nobody\'s access changes', () => {
  browser(`${helpers}
    await start();
    await page.open(base + '/admin/users?sheet=add-user');
    await page.wait('#sheet-add-user[open] [name=displayName]');
    await page.fill('#sheet-add-user [name=displayName]', 'Tessa Brandt');
    await page.fill('#sheet-add-user [name=username]', 'tessa.brandt');
    await page.fill('#sheet-add-user [name=temporaryPassword]', 'CANARY-temporary-password');
    await page.click('#sheet-add-user .sheet-foot button[type=submit]');
    const shown = await previewed();
    check(shown === 'Nobody’s access changes now.', 'The confirmation does not say that nobody is affected: ' + shown);
    await confirm();
    for (let i = 0; i < 100 && !(await page.eval(() => document.body.innerText.includes('Tessa Brandt') || document.body.innerText.includes('(ACCESS_PREVIEW_REQUIRED)'))); i++) await page.wait(100);
    check(!(await page.eval(() => document.body.innerText.includes('(ACCESS_PREVIEW_REQUIRED)'))), 'The sheet saved without a preview and was refused with ACCESS_PREVIEW_REQUIRED');
    await page.open(base + '/admin/users?q=tessa.brandt');
    check(await page.eval(() => [...document.querySelectorAll('a.row-link')].some(a => a.textContent.trim() === 'Tessa Brandt')), 'The new local user is not listed');
  `)
})

// Proposal line 921 and the council's suggestion on line 925: lock, limit and on or off changes preview the people affected in their confirmation.
test('disabling a person shows the access they lose in the confirmation, and enabling them shows it coming back', () => {
  browser(`${helpers}
    await start();
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write', lab: 'read' } } } });
    await page.open(base + '/admin/users/synthetic-noor');
    await page.wait('form[data-access-preview] fieldset:enabled');
    await press('Disable…');
    check(await focusInDialog(), 'Focus left the confirmation while the preview loads');
    let shown = await previewed();
    for (const text of ['1 person affected', 'Noor Haddad', 'lose access to Hybrid Analysis lab', 'lose access to Hybrid Analysis production'])
      check(shown.includes(text), 'The disable confirmation does not say ' + text + ': ' + shown);
    await confirm();
    await page.wait('form[data-access-preview] fieldset:enabled');
    for (let i = 0; i < 50 && !(await page.eval(() => [...document.querySelectorAll('button')].some(b => b.textContent.trim() === 'Enable…'))); i++) await page.wait(100);
    await press('Enable…');
    shown = await previewed();
    for (const text of ['1 person affected', 'gain read/write on Hybrid Analysis production', 'gain read access to Hybrid Analysis lab'])
      check(shown.includes(text), 'The enable confirmation does not say ' + text + ': ' + shown);
    await confirm();
    for (let i = 0; i < 50 && !(await page.eval(() => [...document.querySelectorAll('button')].some(b => b.textContent.trim() === 'Disable…'))); i++) await page.wait(100);
    check(await page.eval(() => [...document.querySelectorAll('button')].some(b => b.textContent.trim() === 'Disable…')), 'Noor Haddad was not enabled again');
  `)
})

test('turning an instance off names the people affected in its confirmation, readable at 390px', () => {
  try {
    browser(`${helpers}
      await start();
      await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write' } } } });
      await post('/test/role-access', { roleId: 'soc-analyst', tools: {} });
      await page.open(base + '/admin/tools/hybrid-axi/instances/production');
      await page.wait('form[data-access-preview] fieldset:enabled [role=switch]');
      await page.click('form[data-access-preview] [role=switch]');
      const shown = await previewed();
      for (const text of ['1 person affected', 'lose access to Hybrid Analysis production', 'Noor Haddad noor.haddad'])
        check(shown.includes(text), 'The turn-off confirmation does not say ' + text + ': ' + shown);
      check(!shown.includes('hybrid-axi'), 'The confirmation names the tool by its id: ' + shown);
      await page.eval(() => document.querySelector('#confirmation [data-confirm-cancel]').click());
    `)
    resize(390, 844)
    browser(`${helpers}
      await page.open(base + '/admin/tools/hybrid-axi/instances/production');
      await page.wait('form[data-access-preview] fieldset:enabled [role=switch]');
      await page.click('form[data-access-preview] [role=switch]');
      await previewed();
      const fits = await page.eval(() => { const d = document.getElementById('confirmation'), r = d.getBoundingClientRect(); return r.left >= 0 && r.right <= window.innerWidth && d.scrollWidth <= d.clientWidth; });
      check(fits, 'The confirmation does not fit at 390px');
      await confirm();
      for (let i = 0; i < 50 && !(await page.eval(() => document.querySelector('[role=switch]')?.getAttribute('aria-checked') === 'false')); i++) await page.wait(100);
      check(await page.eval(() => fetch('/v1/admin/tools/hybrid-axi/instances/production').then(r => r.json()).then(i => i.enabled === false)), 'The instance was not turned off');
    `)
  } finally { resize(1280, 800) }
})

test('when the people a change affects change after its preview, the confirmation shows the new effect and the save waits for a second confirmation', () => {
  browser(`${helpers}
    await start();
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write' } } } });
    await post('/test/role-access', { roleId: 'soc-analyst', tools: {} });
    await page.open(base + '/admin/tools/hybrid-axi/instances/production');
    await page.wait('form[data-access-preview] fieldset:enabled [role=switch]');
    await page.click('form[data-access-preview] [role=switch]');
    let shown = await previewed();
    check(shown.includes('1 person affected'), 'The first preview: ' + shown);
    // Another administrator puts someone else on the role before this one confirms.
    await post('/test/role-member', { userId: 'synthetic-development-user', roleId: 'night-shift' });
    await page.click('#confirmation [data-confirm-button]');
    await page.wait('#confirmation[open] [data-access-stale]:not([hidden])');
    shown = await previewed();
    check(shown.includes('2 people affected'), 'The confirmation does not show the new effect: ' + shown);
    check(await focusInDialog(), 'Focus left the confirmation after the effect changed');
    check(await page.eval(() => fetch('/v1/admin/tools/hybrid-axi/instances/production').then(r => r.json()).then(i => i.enabled === true)), 'The save went through on the old preview');
    await confirm();
    for (let i = 0; i < 50 && !(await page.eval(() => document.querySelector('[role=switch]')?.getAttribute('aria-checked') === 'false')); i++) await page.wait(100);
    check(await page.eval(() => fetch('/v1/admin/tools/hybrid-axi/instances/production').then(r => r.json()).then(i => i.enabled === false)), 'The second confirmation did not save');
    await post('/test/role-member', { userId: 'synthetic-development-user', roleId: null });
  `)
})

// Proposal line 129: in shadow the old model still decides, so a save confirms exactly as it did before previews: no preview request, no effect, nothing that can block it.
test('in shadow, Add user and turning an instance off open the plain confirmation without a preview, and save', () => {
  try {
    browser(`${helpers}
      await start();
      await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write' } } } });
      await post('/test/access-model', { model: 'shadow' });
      const previews = () => page.eval(() => performance.getEntriesByType('resource').filter(e => e.name.includes('/preview/')).length);
      // A save in shadow reloads the page as soon as it is confirmed, so a check that the reload interrupts runs again on the new page.
      const settled = async fn => { for (let i = 0; ; i++) { try { return await page.eval(fn); } catch (e) { if (i > 20 || !String(e.message).includes('Execution context was destroyed')) throw e; await page.wait(100); } } };
      const confirmSaved = async () => {
        await page.click('#confirmation [data-confirm-button]');
        for (let i = 0; i < 50; i++) {
          if (await settled(() => document.querySelector('#reauth-dialog')?.open === true)) {
            await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
            await page.click('#reauth-dialog button[type=submit]');
            break;
          }
          if (!(await settled(() => document.querySelector('#confirmation')?.open === true))) break;
          await page.wait(100);
        }
      };
      const plain = async () => {
        await page.wait('#confirmation[open] [data-confirm-button]:enabled');
        return page.eval(() => document.querySelector('#confirmation [data-access-effect]').hidden);
      };
      await page.open(base + '/admin/users?sheet=add-user');
      await page.wait('#sheet-add-user[open] [name=displayName]');
      check(await page.eval(() => !document.querySelector('form[data-access-preview]')), 'A form on the people page previews access in shadow');
      await page.fill('#sheet-add-user [name=displayName]', 'Mara Lind');
      await page.fill('#sheet-add-user [name=username]', 'mara.lind');
      await page.fill('#sheet-add-user [name=temporaryPassword]', 'CANARY-temporary-password');
      await page.click('#sheet-add-user .sheet-foot button[type=submit]');
      check(await plain(), 'The Add user confirmation shows an access effect in shadow');
      check(await previews() === 0, 'Add user requested a preview in shadow');
      await confirmSaved();
      const listed = () => page.eval(() => [...document.querySelectorAll('a.row-link')].some(a => a.textContent.trim() === 'Mara Lind'));
      for (let i = 0; i < 20; i++) { await page.wait(250); await page.open(base + '/admin/users?q=mara.lind'); if (await listed()) break; }
      check(await listed(), 'The new user was not saved in shadow');

      await page.open(base + '/admin/tools/hybrid-axi/instances/production');
      await page.wait('form[data-api] fieldset:enabled [role=switch]');
      check(await page.eval(() => !document.querySelector('form[data-access-preview]')), 'A form on the instance page previews access in shadow');
      await page.click('form[data-api] fieldset:enabled [role=switch]');
      check(await plain(), 'The turn-off confirmation shows an access effect in shadow');
      check(await previews() === 0, 'Turning the instance off requested a preview in shadow');
      await confirmSaved();
      for (let i = 0; i < 50 && !(await settled(() => fetch('/v1/admin/tools/hybrid-axi/instances/production').then(r => r.json()).then(i => i.enabled === false))); i++) await page.wait(100);
      check(await page.eval(() => fetch('/v1/admin/tools/hybrid-axi/instances/production').then(r => r.json()).then(i => i.enabled === false)), 'The instance was not turned off in shadow');
    `)
  } finally { browser(`${helpers} await post('/test/access-model', { model: 'trial' }); await post('/test/instance', { tool: 'hybrid-axi', name: 'production' });`) }
})

// Proposal line 127: while the trial is paused every access screen shows what is enforced, with what the role gives beside it.
test('while the trial is paused, the confirmation says its effect is what the role gives and that the old model decides', () => {
  try {
    browser(`${helpers}
      await start();
      await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write' } } } });
      await post('/test/access-model', { model: 'trial-paused' });
      await page.open(base + '/admin/users/synthetic-noor');
      await page.wait('form[data-access-preview] fieldset:enabled');
      await press('Disable…');
      const shown = await previewed();
      check(shown.startsWith('This is what the role gives. While the trial is paused, the old model decides from its copy.'), 'The paused confirmation is not labelled: ' + shown);
      check(shown.includes('lose access to Hybrid Analysis production'), 'The paused confirmation does not show the effect: ' + shown);
      await page.eval(() => document.querySelector('#confirmation [data-confirm-cancel]').click());
    `)
  } finally { browser(`${helpers} await post('/test/access-model', { model: 'trial' });`) }
})

test('cancelling the confirmation while its preview is still loading releases the form at once, and the late answer shows nothing', () => {
  browser(`${helpers}
    await start();
    await post('/test/role-access', { roleId: 'night-shift', tools: { 'hybrid-axi': { instances: { production: 'write' } } } });
    await page.open(base + '/admin/users/synthetic-noor');
    await page.wait('form[data-access-preview] fieldset:enabled');
    // The preview answers only when the journey releases it, as a slow server would, and like fetch it gives up when its signal aborts.
    await page.eval(() => {
      const real = window.fetch; window.lateAnswers = [];
      window.fetch = (url, init) => !String(url).includes('/preview/') ? real(url, init) : new Promise((resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('The operation was aborted.', 'AbortError')));
        window.lateAnswers.push(() => resolve(new Response(JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'Late preview failure.', next: 'Try again.' } }), { status: 500, headers: { 'content-type': 'application/json' } })));
      });
    });
    await press('Disable…');
    await page.wait('#confirmation[open] [data-access-checking]');
    await page.eval(() => document.querySelector('#confirmation [data-confirm-cancel]').click());
    for (let i = 0; i < 20 && await page.eval(() => !!document.querySelector('form[data-submit-pending]')); i++) await page.wait(50);
    check(await page.eval(() => !document.querySelector('form[data-submit-pending]')), 'The form stays pending after the confirmation was cancelled');
    check(await page.eval(() => [...document.querySelectorAll('button')].some(b => b.textContent.trim() === 'Disable…' && !b.disabled)), 'Disable stays disabled after the confirmation was cancelled');
    await page.eval(() => window.lateAnswers.forEach(answer => answer()));
    await page.wait(500);
    check(await page.eval(() => !document.body.innerText.includes('Late preview failure')), 'The cancelled preview reported its late failure');
    check(await page.eval(() => !document.getElementById('confirmation').open && !document.getElementById('reauth-dialog')?.open), 'A dialog opened for the cancelled preview');
  `)
})

// Proposal line 825: adding a sudo account to a host shows a preview naming the people who gain sudo.
test('saving a sudo account on a host whose role gives sudo names the people who gain it in the confirmation, and confirming saves it', () => {
  browser(`${helpers}
    await start();
    await post('/test/ssh-sudo-binding-removed', {});
    await post('/test/role-access', { roleId: 'night-shift', tools: {}, sshHosts: { 'bastion-01': { sudo: true } } });
    await page.open(base + '/admin/tools/ssh-axi?sheet=accounts-bastion-01');
    const form = 'form[action="/v1/admin/ssh/binding"]:has(input[name=host][value="bastion-01"])';
    await page.wait(form + '[data-access-preview] fieldset:enabled');
    await page.eval('Promise.resolve().then(() => (' + (form => {
      const f = document.querySelector(form);
      f.querySelector('input[name=sudo]').click();
      f.elements.username.value = 'synthetic-root';
      f.elements.credential.value = 'ssh-sudo-key';
      [...f.querySelectorAll('button[type=submit]')].find(b => b.textContent.trim() === 'Save account').click();
    }) + ')(' + q(form) + '))');
    const shown = await previewed();
    for (const text of ['1 person affected', 'gain sudo on SSH bastion-01', 'Noor Haddad noor.haddad'])
      check(shown.includes(text), 'The sudo account confirmation does not say ' + text + ': ' + shown);
    await confirm();
    let bindings = [];
    for (let i = 0; i < 50 && !bindings.some(b => b.sudo); i++) { await page.wait(100); bindings = await page.eval(() => fetch('/v1/admin/ssh/hosts').then(r => r.json()).then(h => h.bindings)); }
    check(bindings.some(b => b.host === 'bastion-01' && b.sudo && b.username === 'synthetic-root'), 'The sudo account was not saved: ' + JSON.stringify(bindings));
  `)
})
