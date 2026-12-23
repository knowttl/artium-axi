import assert from 'node:assert/strict'
import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

// The move to the new access model end to end on the fixture (proposal sections 2.2 and 7.3): decide the card, set the backup directory, start the trial, see the bar, go back, resume and finish.

const { browser, chrome, served } = useAdminBrowser('access-migration', { ARTIUM_BROWSER_FIXTURE: 'access-migration' })
const confirm = (verb: string) => `
  await page.wait('#confirmation[open]');
  check(await page.eval(() => document.querySelector('#confirmation [data-confirm-button]').textContent.trim()) === ${JSON.stringify(verb)}, 'Wrong confirm verb, expected ${verb}');
  await page.click('#confirmation button[value=confirmed]');`
const noOverflow = `check(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'The page scrolls sideways at ' + await page.eval(() => innerWidth) + 'px');`

test('an administrator decides the card, starts the trial, goes back with the loss list, resumes and finishes', async () => {
  const backups = served.backupDirectory
  assert.ok(backups, 'The fixture did not report its backup directory')
  browser(`
    await page.open(base + '/admin/access-migration');
    await page.wait('fieldset[data-hydration-gate]:enabled');
    check(await page.eval(() => document.querySelector('#start-trial').disabled), 'Start the trial is enabled before anything is decided');
    const reason = await page.eval(() => document.getElementById(document.querySelector('#start-trial').getAttribute('aria-describedby')).textContent);
    check(reason.includes('needs a decision') && reason.includes('No backup directory is set.'), 'Missing blockers beside Start the trial: ' + reason);
    await page.fill('form[action="/v1/admin/access-migration/backup-directory"] [name=directory]', ${JSON.stringify(backups)});
    await page.click('form[action="/v1/admin/access-migration/backup-directory"] button[type=submit]');
    ${confirm('Save directory')}
    await page.wait('form[action="/v1/admin/access-migration/backup-directory"] [name=directory][value="${backups}"]');
  `)
  browser(`
    check(await page.eval(() => [...document.querySelectorAll('section.migration-card h2')].map(h => h.textContent).includes('Kubernetes logs sessions')), 'No Kubernetes logs card');
    check(await page.eval(() => !document.querySelector('section.migration-card .option.chosen')), 'A choice was made before the admin decided');
    const verb = await page.eval(() => { const v = getComputedStyle(document.querySelector('section.migration-card .option .migration-loss')), around = getComputedStyle(document.querySelector('section.migration-card .option .migration-loss').parentElement); return { display: v.display, own: v.color, around: around.color } });
    check(verb.display === 'inline', 'The loss verb breaks its sentence onto its own line');
    check(verb.own !== verb.around, 'The loss verb has the colour of the sentence around it');
    await page.click('section.migration-card form input[name=choice][value=off] ~ button[type=submit]');
    ${confirm('Accept the loss')}
    await page.wait('section.migration-card .option.chosen');
    check(await page.eval(() => document.querySelector('section.migration-card .badge').textContent) === 'Off for everyone', 'The card is not decided');
    await page.wait('a#start-trial');
    await page.click('a#start-trial');
    await page.wait('#sheet-start-trial[open]');
    check(await page.eval(() => document.querySelector('#sheet-start-trial').textContent.includes(${JSON.stringify(backups)})), 'The sheet does not name the backup directory');
    await page.click('#sheet-start-trial button[type=submit]');
    ${confirm('Start the trial')}
    await page.wait('a#go-back');
  `)
  browser(`
    await page.open(base + '/admin/users');
    await page.wait('[data-access-trial=trial]');
    check(await page.eval(() => [...document.querySelectorAll('[data-access-trial] a')].map(a => a.getAttribute('href')).join() === '/admin/access-migration'), 'The bar should only link to the migration page');
    check(await page.eval(() => !document.querySelector('[data-access-trial] button, [data-access-trial] form')), 'The bar carries an action');
    await page.eval(async () => { const r = await fetch('/test/lower-role', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }); if (!r.ok) throw new Error('lower-role failed') });
  `)
  // Keyboard only from here: Tab to Go back, Enter opens the sheet, Escape closes it and focus returns, then Enter on the submit and the confirm.
  browser(`
    await page.open(base + '/admin/access-migration');
    await page.wait('a#go-back');
    await page.eval(() => document.querySelector('#main').focus?.());
    for (let i = 0; i < 80 && await page.eval(() => document.activeElement?.id) !== 'go-back'; i++) await page.press('Tab');
    check(await page.eval(() => document.activeElement?.id) === 'go-back', 'Go back cannot be reached with Tab');
    await page.press('Enter');
    await page.wait('#sheet-go-back[open]');
    const people = await page.eval(() => document.querySelector('#sheet-go-back [aria-label="Who loses access"]')?.textContent ?? '');
    check(people.includes('synthetic-member') && people.includes('synthetic-user') && /loses read\\b.* on Gitea ga/.test(people), 'Go back does not list the losses: ' + people);
    await page.press('Escape');
    await page.wait('#sheet-go-back:not([open])');
    check(await page.eval(() => document.activeElement?.id) === 'go-back', 'Focus did not return to Go back');
    await page.press('Enter');
    await page.wait('#sheet-go-back[open]');
    for (let i = 0; i < 20 && await page.eval(() => document.activeElement?.textContent?.trim()) !== 'Go back'; i++) await page.press('Tab');
    check(await page.eval(() => document.activeElement?.closest('#sheet-go-back') && document.activeElement.type === 'submit'), 'The Go back submit cannot be reached with Tab');
    await page.press('Enter');
    await page.wait('#confirmation[open]');
    for (let i = 0; i < 4 && await page.eval(() => document.activeElement?.hasAttribute('data-confirm-button')) !== true; i++) await page.press('Tab');
    await page.press('Enter');
    await page.wait('a#resume');
    check(await page.eval(() => document.querySelector('main').textContent.includes('2 people have less than their role gives until you resume.')), 'The paused state does not say who has less');
  `)
  browser(`
    await page.wait('[data-access-trial=trial-paused]');
    await page.click('a#resume');
    await page.wait('#sheet-resume[open]');
    const back = await page.eval(() => document.querySelector('#sheet-resume [aria-label="Who gets access back"]')?.textContent ?? '');
    check(/gets back read\\b.* on Gitea ga/.test(back), 'Resume does not list who gets access back: ' + back);
    await page.click('#sheet-resume button[type=submit]');
    ${confirm('Resume the trial')}
    await page.wait('a#finish');
    await page.click('a#finish');
    await page.wait('#sheet-finish[open]');
    const finish = await page.eval(() => document.querySelector('#sheet-finish').textContent);
    check(finish.includes('This cannot be undone.') && finish.includes('A restore is an outage'), 'Finish does not say what it costs');
    await page.click('#sheet-finish button[type=submit]');
    ${confirm('Finish the move')}
    await page.wait('main .banner-success');
    check(await page.eval(() => document.querySelector('main .banner-success').textContent.includes('The move is finished')), 'Not finished');
    check(await page.eval(() => !document.querySelector('[data-access-trial]')), 'The trial bar stays after finishing');
  `)
})

test('the migration pages fit 390px and read in both themes', () => {
  for (const theme of ['light', 'dark']) {
    browser(`
      await page.open(base + '/admin/access-migration');
      await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
      await page.wait('html[data-theme="${theme}"]');
    `)
    chrome(['resize', '390', '844'])
    try {
      browser(`
        for (const path of ['/admin/access-migration', '/admin/access-migration/needs-review', '/admin/access-restore']) {
          await page.open(base + path);
          await page.wait('html[data-astryx-theme="${theme}"]');
          ${noOverflow}
          const [fg, bg] = await page.eval(() => { const s = getComputedStyle(document.querySelector('main h1')); return [s.color, getComputedStyle(document.body).backgroundColor] });
          check(fg !== bg, 'The heading has the page colour in ${theme}');
        }
      `)
    } finally { chrome(['resize', '1280', '900']) }
  }
})
