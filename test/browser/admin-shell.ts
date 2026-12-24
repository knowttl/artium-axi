import { execFileSync } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { on, once } from 'node:events'
import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

const { adminInstanceSchema, errorResponseSchema, githubDeviceRoutes } =
  await import(new URL('../../dist/src/shared/api.js', import.meta.url).href)

const { browser, browserTarget } = useAdminBrowser('smoke')

test('local password sign-in opens the administration overview', () => {
  browser(`
    check(await page.eval(() => location.pathname === '/admin'), 'Expected the signed-in overview');
  `)
  for (const [theme, expected] of [
    ['light', ['rgb(255, 255, 255)', 'rgb(142, 142, 151)', '1px']],
    ['dark', ['rgb(38, 38, 38)', 'rgb(119, 119, 127)', '1px']],
  ] as const) {
    browser(`
      await page.click('.frame-controls-header form[action="/theme"] button[value="${theme}"]');
      await page.wait('html[data-theme="${theme}"]');
      await page.open(base + '/admin/users');
      await page.wait('html[data-theme="${theme}"][data-astryx-theme]');
      const actual = await page.eval(() => {
        const input = document.querySelector('form[action="/admin/users"] input[name=q]');
        const style = getComputedStyle(input.closest('.astryx-text-input'));
        return [style.backgroundColor, style.borderTopColor, style.borderTopWidth];
      });
      const expected = ${JSON.stringify(expected)};
      check(JSON.stringify(actual) === JSON.stringify(expected),
        'Wrong People search surface or border in ${theme} mode: ' + actual + '; expected ' + expected);
    `)
  }
})

test('activating Review and save on a clean role access form neither submits nor opens the review', () => {
  browser(`
    await page.open(base + '/admin/roles/synthetic-role');
    await page.wait('form[data-role-editor] fieldset[data-hydration-gate]:not([disabled])');
    const { submitted, reviewOpen, confirmationOpen } = await page.eval(async () => {
      const form = document.querySelector('form[data-role-editor]');
      let submitted = false;
      form.addEventListener('submit', () => { submitted = true; }, { once: true });
      const save = form.querySelector('#review-and-save');
      if (save.getAttribute('aria-disabled') !== 'true') throw new Error('Clean Review and save is not marked disabled');
      save.click();
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return { submitted, reviewOpen: !!document.querySelector('#sheet-review[open]'), confirmationOpen: !!document.querySelector('#confirmation[open]') };
    });
    check(!submitted && !reviewOpen && !confirmationOpen, 'Clean Review and save: form submitted ' + submitted + ', review opened ' + reviewOpen + ', confirmation opened ' + confirmationOpen);
  `)
})

test('administrators can disable and re-enable token creation', () => {
  browser(`
    await page.open(base + '/admin/tokens');
    check(await page.eval(() => document.querySelector('[name=mintingEnabled]').checked), 'Minting is not enabled by default');
    await page.click('[name=mintingEnabled]');
    await page.fill('[name=maxLifetimeHours]', '2');
    await page.fill('[name=ssoWindowDays]', '3.5');
    await page.click('form[action="/v1/admin/token-settings"] button[type=submit]');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=maxLifetimeHours][value="2"]');
    await page.open(base + '/account');
    check(await page.eval(() => !document.querySelector('form[action="/v1/account/tokens"]')), 'Minting remained available');
    await page.open(base + '/admin/tokens');
    check(await page.eval(() => !document.querySelector('[name=mintingEnabled]').checked), 'Disabled setting was not saved');
    check(await page.eval(() => document.querySelector('[name=ssoWindowDays]').value === '3.5'), 'SSO sign-in window was not saved in days');
    await page.click('[name=mintingEnabled]');
    await page.click('form[action="/v1/admin/token-settings"] button[type=submit]');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('[name=mintingEnabled][checked]');
    await page.open(base + '/account');
    check(await page.eval(() => !!document.querySelector('form[action="/v1/account/tokens"]')), 'Minting did not become available');
  `)
})

test('a connection check runs the synthetic Vectra tool and shows a passing result', () => {
  browser(`
    ${createInstance}
    const trusted = await page.eval(async () => (await fetch('/test/trust-ca', { method: 'POST' })).ok);
    check(trusted, 'Could not install the loopback fixture CA');
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-browser-smoke' });
    await page.click('form[data-test-tool] button');
    await page.wait('[data-test-result]:not(:empty)');
    check(await page.eval(() => document.querySelector('[data-test-result]').textContent === 'Test passed.'), 'The synthetic tool run did not pass');
  `)
})

const createInstance = `
    const createInstance = async (tool, value, name = 'default') => {
      await page.open(base + '/admin/tools/' + tool);
      const status = await page.eval('async () => (' + (async (tool, value, name) => {
        const form = document.querySelector('form[action="/v1/admin/tools/' + tool + '/instances"]');
        const body = { name, description: '', value, expectedToolRevision: Number(form.elements.expectedToolRevision.value), _csrf: form.elements._csrf.value };
        const send = (url, extra) => fetch(url, { method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ ...body, ...extra }) });
        const preview = await send(form.action + '/preview/post', {});
        if (preview.status !== 200) return preview.status;
        return (await send(form.action, { _confirm: form.dataset.confirmToken, accessFingerprint: (await preview.json()).fingerprint })).status;
      }).toString() + ')(...' + JSON.stringify([tool, value, name]) + ')');
      if (status !== 200) throw new Error('Could not create the ' + tool + ' instance: ' + status);
      await page.open(base + '/admin/tools/' + tool + '/instances/' + name);
    };
`

const validConnectionSuccess = { status: 'ok', checkedAt: 1_700_000_000_000, credentialRevision: 1, errorCode: null }
const invalidConnectionPayloads = [
  ['out-of-range checkedAt', { ...validConnectionSuccess, checkedAt: 9007199254740991 }],
  ['negative out-of-range checkedAt', { ...validConnectionSuccess, checkedAt: -9007199254740991 }],
  ['non-number checkedAt', { ...validConnectionSuccess, checkedAt: '1700000000000' }],
  ['invalid credentialRevision', { ...validConnectionSuccess, credentialRevision: null }],
  ['invalid errorCode', { ...validConnectionSuccess, errorCode: 'TOOL_FAILED' }],
] as const

test('malformed connection-test responses never report success in direct and save-and-test flows', () => {
  const saveAndTestPayloads = [invalidConnectionPayloads[0], invalidConnectionPayloads[3]] as const
  browser(`
    ${createInstance}
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-validation-token' }, 'validation');
    await page.wait('fieldset[data-hydration-gate]:not([disabled])');
    const invalidPayloads = ${JSON.stringify(invalidConnectionPayloads)};
    const saveAndTestPayloads = ${JSON.stringify(saveAndTestPayloads)};
    const testPath = '/v1/admin/tools/vectra-axi/instances/validation/test';
    const savePath = '/v1/admin/tools/vectra-axi/instances/validation/credential';

    await page.eval('() => (' + (testPath => {
      window.__pageErrors = [];
      window.addEventListener('error', e => window.__pageErrors.push(String(e.message)));
      window.addEventListener('unhandledrejection', e => window.__pageErrors.push(String(e.reason)));
      const orig = window.fetch.bind(window);
      window.fetch = async (url, opts) => url === testPath ? Response.json(window.__testPayload) : orig(url, opts);
    }).toString() + ')(' + JSON.stringify(testPath) + ')');

    for (const [label, payload] of invalidPayloads) {
      await page.eval('() => (' + (p => {
        window.__testPayload = p;
        document.querySelector('[data-toast-region] .toast-error')?.remove();
      }).toString() + ')(' + JSON.stringify(payload) + ')');
      await page.click('form[data-test-tool] button');
      await page.wait('[data-toast-region] .toast-error');
      const result = await page.eval(() => ({
        note: document.querySelector('[data-test-result]')?.textContent ?? '',
        toast: document.querySelector('[data-toast-region] .toast-error')?.textContent ?? '',
        errors: window.__pageErrors,
      }));
      check(result.note !== 'Test passed.', 'Direct test reported success for ' + label + ': ' + JSON.stringify(result));
      check(result.toast.includes('Request could not complete.'), 'Direct test missing error toast for ' + label + ': ' + JSON.stringify(result));
      check(result.errors.length === 0, 'Direct test threw uncaught error for ' + label + ': ' + JSON.stringify(result.errors));
    }

    for (const [label, payload] of saveAndTestPayloads) {
      await page.wait('fieldset[data-hydration-gate]:not([disabled]) [data-save-and-test]');
      await page.eval('() => (' + ((p, savePath, testPath) => {
        const orig = window.fetch.bind(window);
        window.fetch = async (url, opts) => {
          if (url === savePath) return Response.json({ normalizations: [] });
          if (url === testPath) return Response.json(p);
          return orig(url, opts);
        };
      }).toString() + ')(...' + JSON.stringify([payload, savePath, testPath]) + ')');
      await page.fill('form[data-save-tool] [data-profile-field=token]', 'CANARY-validation-token');
      await page.click('form[data-save-tool] button[type=submit]');
      await page.wait('#confirmation[open]');
      await page.eval(() => document.documentElement.setAttribute('data-test-reloading', ''));
      await page.click('#confirmation button[value=confirmed]');
      await page.wait('html:not([data-test-reloading]) [data-test-result]:not(:empty)');
      const note = await page.eval(() => document.querySelector('[data-test-result]')?.textContent ?? '');
      check(note === 'Saved. Test could not complete. Run Test connection again.', 'Save-and-test reported wrong result for ' + label + ': ' + note);
    }

    await page.wait('fieldset[data-hydration-gate]:not([disabled]) [data-save-and-test]');
    await page.eval('() => (' + ((savePath, testPath) => {
      const orig = window.fetch.bind(window);
      window.fetch = async (url, opts) => {
        if (url === savePath) return Response.json({ normalizations: [] });
        if (url === testPath) return Response.json({ error: { code: 'TOOL_FAILED', message: 'Tool failed.', next: 'Check it.' } }, { status: 503 });
        return orig(url, opts);
      };
    }).toString() + ')(...' + JSON.stringify([savePath, testPath]) + ')');
    await page.fill('form[data-save-tool] [data-profile-field=token]', 'CANARY-validation-token');
    await page.click('form[data-save-tool] button[type=submit]');
    await page.wait('#confirmation[open]');
    await page.eval(() => document.documentElement.setAttribute('data-test-reloading', ''));
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('html:not([data-test-reloading]) [data-test-result]:not(:empty)');
    const failed = await page.eval(() => ({ sentence: document.querySelector('[data-test-result] [data-message-text]')?.textContent ?? '', detail: document.querySelector('[data-test-result] [data-message-detail]')?.textContent ?? '' }));
    check(failed.sentence.startsWith('Saved. Test failed.') && !failed.sentence.includes('TOOL_FAILED') && failed.detail.includes('TOOL_FAILED'), 'Save-and-test failure puts the error code in the sentence: ' + JSON.stringify(failed));
  `)
})

test('malformed and failing certificate retest responses never report success or log to console', () => {
  const retestPayloads = [invalidConnectionPayloads[0], invalidConnectionPayloads[4]] as const
  const inspection = {
    inspectionId: '00000000-0000-4000-8000-000000000565',
    hostname: 'controller.example',
    reason: 'Self-signed test certificate.',
    warnings: [],
    previousFingerprints: [],
    trustMode: null,
    rotation: false,
    pinRequired: true,
    verificationError: 'DEPTH_ZERO_SELF_SIGNED_CERT',
    anchor: { subject: 'CN=controller.example', issuer: 'CN=controller.example', subjectAlternativeNames: 'DNS:controller.example', matchesHostname: true, validFrom: '2026-01-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z', expired: false, notYetValid: false, keyType: 'ec', keyBits: 256, signatureAlgorithm: 'ecdsa-with-SHA256', selfSigned: true, ca: false, fingerprint: 'aa'.repeat(32) },
    chain: [{ subject: 'CN=controller.example', issuer: 'CN=controller.example', subjectAlternativeNames: 'DNS:controller.example', matchesHostname: true, validFrom: '2026-01-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z', expired: false, notYetValid: false, keyType: 'ec', keyBits: 256, signatureAlgorithm: 'ecdsa-with-SHA256', selfSigned: true, ca: false, fingerprint: 'aa'.repeat(32) }],
  }
  browser(`
    ${createInstance}
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-retest-token' }, 'retest-validation');
    await page.wait('fieldset[data-hydration-gate]:not([disabled])');
    const retestPayloads = ${JSON.stringify(retestPayloads)};
    const testPath = '/v1/admin/tools/vectra-axi/instances/retest-validation/test';
    const inspectPath = '/v1/admin/tools/vectra-axi/instances/retest-validation/certificates/inspect';
    const trustPath = '/v1/admin/tools/vectra-axi/instances/retest-validation/certificates/trust';
    const inspection = ${JSON.stringify(inspection)};

    const triggerRetest = async (mode, payload) => {
      await page.wait('fieldset[data-hydration-gate]:not([disabled])');
      await page.eval('() => (' + ((mode, p, testPath, inspectPath, trustPath, inspection) => {
        sessionStorage.setItem('__canaryConsole', '[]');
        for (const fn of ['error', 'warn', 'log', 'info', 'debug']) {
          const origLog = console[fn].bind(console);
          console[fn] = (...args) => {
            const list = JSON.parse(sessionStorage.getItem('__canaryConsole') || '[]');
            list.push([fn, ...args.map(String)]);
            sessionStorage.setItem('__canaryConsole', JSON.stringify(list));
            origLog(...args);
          };
        }
        const orig = window.fetch.bind(window);
        window.fetch = async (url, opts) => {
          if (url === testPath && (!opts?.headers || opts.headers['X-Artium-Retest'] !== '1')) {
            return Response.json({ error: { code: 'UPSTREAM_TLS_FAILED', message: 'TLS failed.', next: 'Inspect.', diagnostic: { stage: 'TLS', message: 'Details unavailable.' } } }, { status: 503 });
          }
          if (url === inspectPath) return Response.json(inspection);
          if (url === trustPath) return Response.json({});
          if (url === testPath && opts?.headers?.['X-Artium-Retest'] === '1') {
            if (mode === 'json') return Response.json(p);
            if (mode === 'reject') return Promise.reject(new Error('CANARY-retest-reject'));
            if (mode === 'nonjson') return new Response('CANARY-retest-nonjson', { status: 200 });
            if (mode === 'error') return Response.json({ error: { code: 'TOOL_FAILED', message: 'CANARY-retest-message', next: 'CANARY-retest-next', diagnostic: { stage: 'tool run', message: 'CANARY-retest-diagnostic' } } }, { status: 503 });
          }
          return orig(url, opts);
        };
      }).toString() + ')(...' + JSON.stringify([mode, payload, testPath, inspectPath, trustPath, inspection]) + ')');
      await page.click('form[data-test-tool] button');
      await page.wait('[data-inspect-certificate]:not([hidden])');
      await page.click('[data-inspect-certificate] button');
      await page.wait('#certificate-inspection[open] [data-trust-certificate]');
      await page.click('[data-trust-certificate] [name=confirmedFingerprint]');
      await page.eval(() => document.documentElement.setAttribute('data-test-reloading', ''));
      await page.click('[data-trust-certificate] button[type=submit]');
      await page.wait('html:not([data-test-reloading]) [data-test-result]:not(:empty)');
      return page.eval(() => ({
        note: document.querySelector('[data-test-result]')?.textContent ?? '',
        sentence: document.querySelector('[data-test-result] [data-message-text]')?.textContent ?? '',
        detail: document.querySelector('[data-test-result] [data-message-detail]')?.textContent ?? '',
        body: document.body.innerText,
        consoleCalls: JSON.parse(sessionStorage.getItem('__canaryConsole') || '[]'),
        storage: JSON.stringify(Object.entries(sessionStorage)),
      }));
    };

    for (const [label, payload] of retestPayloads) {
      const outcome = await triggerRetest('json', payload);
      check(outcome.note.includes('response did not match the connection-test format.'), 'Retest reported wrong result for ' + label + ': ' + outcome.note);
      check(!outcome.note.includes('Connected'), 'Retest reported Connected for ' + label + ': ' + outcome.note);
    }

    for (const mode of ['reject', 'nonjson', 'error']) {
      const outcome = await triggerRetest(mode, null);
      check(outcome.consoleCalls.length === 0, 'Retest ' + mode + ' wrote to console: ' + JSON.stringify(outcome.consoleCalls));
      check(!outcome.note.includes('CANARY-retest') && !outcome.body.includes('CANARY-retest') && !outcome.storage.includes('CANARY-retest'),
        'Retest ' + mode + ' leaked canary: ' + JSON.stringify(outcome));
      if (mode === 'error') check(outcome.sentence.startsWith('Connection test:') && !outcome.sentence.includes('TOOL_FAILED') && outcome.detail.includes('TOOL_FAILED'), 'Retest failure puts the error code in the sentence: ' + JSON.stringify(outcome));
    }
  `)
})

function selectPendingPem(selector: string, content: string) {
  const selection = `(() => {
      const [selector, content] = ${JSON.stringify([selector, content])};
      const pending = new Promise(resolve => { window.finishPemRead = resolve; });
      const read = File.prototype.text;
      File.prototype.text = async function () { await pending; return read.call(this); };
      const transfer = new DataTransfer();
      transfer.items.add(new File([content], 'synthetic.pem'));
      const input = document.querySelector(selector);
      input.files = transfer.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    })()`
  return `await page.eval(${JSON.stringify(selection)});`
}

function syntheticCertificate() {
  const directory = mkdtempSync(join(tmpdir(), 'artium-credential-'))
  try {
    const certificate = execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
      '-nodes', '-subj', '/CN=synthetic', '-days', '1', '-keyout', 'key.pem'], { cwd: directory, stdio: 'pipe', encoding: 'utf8' })
    return { certificate, key: readFileSync(join(directory, 'key.pem'), 'utf8') }
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}

test('a selected combined PEM can supply the key and fingerprint while Save waits for its read', () => {
  const { certificate, key } = syntheticCertificate()
  const fingerprint = new X509Certificate(certificate).fingerprint256.replaceAll(':', '').toLowerCase()
  browser(`
    await page.open(base + '/admin/tools/az-axi?sheet=add-instance');
    await page.wait('fieldset[data-hydration-gate]:not([disabled]) [name=name]');
    await page.fill('[name=name]', 'certificate');
    await page.eval(() => {
      const auth = document.querySelector('[data-profile-field=auth]');
      auth.value = '"certificate"';
      auth.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await page.fill('[data-profile-field=tenantId]', '11111111-1111-4111-8111-111111111111');
    await page.fill('[data-profile-field=clientId]', '22222222-2222-4222-8222-222222222222');
    await page.click('[data-save-and-test]');
    ${selectPendingPem('[data-certificate-file]', certificate + key)}
    await page.click('form[data-save-tool] button[type=submit]');
    check(await page.eval(() => Boolean(document.querySelector('form[data-submit-pending]'))), 'Native validation blocked Save while the selected PEM was loading');
    await page.eval(() => window.finishPemRead());
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('a[href="/admin/tools/az-axi/instances/certificate"]');
    await page.open(base + '/admin/tools/az-axi/instances/certificate');
    check(await page.eval(() => document.querySelector('[data-profile-field=thumbprintSha256]').value) === ${JSON.stringify(fingerprint)}, 'The saved fingerprint did not match the selected certificate');
  `)
})

test('a TLS override edited after Save stays out of the pending credential update', () => {
  const { certificate } = syntheticCertificate()
  const fingerprint = new X509Certificate(certificate).fingerprint256.replaceAll(':', '')
  browser(`
    ${createInstance}
    await createInstance('unifi-axi', { origin: 'https://controller.example', apiKey: 'CANARY-original',
      tls: { trustedCertificatePem: ${JSON.stringify(certificate)}, peerFingerprintSha256: ${JSON.stringify(fingerprint)}, connectAddress: '127.0.0.1' } });
    await page.wait('fieldset[data-hydration-gate]:not([disabled]) [data-save-and-test]');
    await page.fill('[data-profile-field=origin]', 'https://replacement.example');
    await page.fill('[data-profile-field=apiKey]', 'CANARY-replacement');
    await page.click('details:has([data-tls-file]) > summary');
    await page.fill('[data-profile-field="tls.peerFingerprintSha256"]', ${JSON.stringify(fingerprint)});
    await page.click('[data-save-and-test]');
    ${selectPendingPem('[data-tls-file="tls.trustedCertificatePem"]', certificate)}
    await page.click('form[data-save-tool] button[type=submit]');
    await page.wait('form[data-submit-pending]');
    await page.fill('[data-profile-field="tls.connectAddress"]', '127.0.0.2');
    await page.eval(() => window.finishPemRead());
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => document.querySelector('[data-profile-field=origin]').value) === 'https://replacement.example', 'The endpoint change was not saved');
    check(await page.eval(() => document.querySelector('[data-profile-field="tls.connectAddress"]').value) === '', 'An override edited after Save was included in the update');
  `)
})

test('an empty optional CA upload leaves the saved CA in place when Save waits for the read', () => {
  const { certificate: ca } = syntheticCertificate()
  browser(`
    ${createInstance}
    await createInstance('ldap-axi', { url: 'ldaps://directory.example', auth: 'simple', bindDn: 'cn=reader,dc=example', bindPassword: 'CANARY-original', caFile: ${JSON.stringify(ca)} });
    await page.wait('fieldset[data-hydration-gate]:not([disabled]) [data-save-and-test]');
    await page.click('details:has([data-tls-file="caFile"]) > summary');
    await page.fill('[data-profile-field=bindPassword]', 'CANARY-replacement');
    await page.click('[data-save-and-test]');
    ${selectPendingPem('[data-tls-file="caFile"]', '')}
    await page.click('form[data-save-tool] button[type=submit]');
    await page.wait('form[data-submit-pending]');
    await page.eval(() => window.finishPemRead());
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => Array.from(document.querySelectorAll('details > pre')).some(pre => pre.textContent.trim() === ${JSON.stringify(ca.trim())})), 'The saved CA was lost');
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

test('a created token stays in its one-time dialog without a document event', () => {
  browser(`
    ${createInstance}
    await createInstance('vectra-axi', { kind: 'qux', apiVersion: '2.5', origin: base, auth: 'token', token: 'CANARY-token-scope' }, 'token-scope');
    await page.open(base + '/admin/tools/vectra-axi');
    await page.click('form:has([name=enabled]) button');
    await page.wait('#confirmation[open]'); await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[action="/v1/admin/tools/vectra-axi"] [name=enabled][value=false]');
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

const githubPath = '/admin/tools/gh-axi'
const startGithub = (instance = 'default') => `
  await page.fill('[data-connect-github] [name=instance]', ${JSON.stringify(instance)});
  await page.fill('[data-connect-github] [name=origin]', base);
  await page.click('[data-connect-github] button[type=submit]');
  await page.wait('#confirmation[open]');
  await page.click('#confirmation button[value=confirmed]');
  await page.wait('[data-github-authorization]:not([hidden])');
  check(await page.eval(() => document.querySelector('[data-github-code]').textContent === 'ABCD-EFGH'
    && document.querySelector('[data-github-link]').href === location.origin + '/login/device'), 'The code or link was not shown');
`

const readSavedGithub = `
  console.log(JSON.stringify(await page.eval(async () => {
    const response = await fetch('/v1/admin/tools/gh-axi/instances/default', { headers: { Accept: 'application/json' } });
    if (!response.ok) throw new Error('Could not read the saved GitHub instance: ' + response.status);
    return response.json();
  })));
`

test('GitHub cancellation invalidates the pending poll and preserves the saved account', () => {
  const saved = adminInstanceSchema.parse(JSON.parse(browser(`
    await page.open(base + '${githubPath}');
    check(await page.eval(async () => (await fetch('/test/trust-ca', { method: 'POST' })).ok
      && (await fetch('/test/github-deny', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ denied: false }) })).ok), 'Could not configure the GitHub fixture');
    ${startGithub()}
    await page.wait('a[href="${githubPath}/instances/default"]');
    await page.open(base + '${githubPath}/instances/default');
    await page.wait('[data-connect-github] [name=expectedRevision][value="1"]');
    ${readSavedGithub}
  `)))
  const lateResponse = githubDeviceRoutes.poll.response.parse({ status: 'connected', credential: {
    ...saved, revision: saved.revision + 1, metadata: { ...saved.metadata, login: 'synthetic-replacement' },
  } })
  const afterCancel = adminInstanceSchema.parse(JSON.parse(browser(`
    await page.eval(() => {
      const send = window.fetch.bind(window);
      let poll;
      let releasePoll;
      window.fetch = async (url, options) => {
        if (url === '/v1/admin/tools/gh-axi/device/poll') {
          poll = options;
          document.body.dataset.pollHeld = 'true';
          return new Promise(resolve => { releasePoll = resolve; });
        }
        const response = await send(url, options);
        if (url === '/v1/admin/tools/gh-axi/device/cancel') {
          const replay = await send('/v1/admin/tools/gh-axi/device/poll', poll);
          document.body.dataset.cancelledPoll = replay.status + ':' + (await replay.json()).error?.code;
          releasePoll(Response.json(${JSON.stringify(lateResponse)}));
        }
        return response;
      };
    });
    await page.click('[data-connect-github] button[type=submit]');
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('body[data-poll-held=true]');
    await page.click('[data-cancel-github]');
    await page.wait('[data-connect-github] button[type=submit]:not(:disabled)');
    check(await page.eval(() => document.body.dataset.cancelledPoll === '404:NOT_FOUND'), 'The server accepted the cancelled poll');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent.includes('Connection cancelled.')), 'Cancellation was not confirmed');
    ${readSavedGithub}
  `)))
  assert.deepEqual([afterCancel.id, afterCancel.revision, afterCancel.metadata.login], [saved.id, 1, 'synthetic-machine'])
})

test('GitHub polling retries after recent authentication and shows the provider denial guidance', () => {
  const responses = JSON.parse(browser(`
    await page.open(base + '${githubPath}');
    await page.eval(async () => {
      const send = window.fetch.bind(window);
      const csrf = document.querySelector('[data-connect-github] [name=_csrf]').value;
      const reauth = await send('/v1/auth/reauth', { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ _csrf: csrf, password: 'CANARY-browser-password' }) });
      if (!reauth.ok) throw new Error('Could not refresh recent authentication: ' + reauth.status);
      const advance = async advanceMs => {
        const response = await send('/test/clock', { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ advanceMs }) });
        if (!response.ok) throw new Error('Could not advance the server clock');
      };
      await advance(840_000);
      for (const endpoint of ['/test/trust-ca', '/test/github-deny']) {
        if (!(await send(endpoint, { method: 'POST' })).ok) throw new Error('Could not configure the GitHub fixture');
      }
      const responses = document.githubPollResponses = [];
      window.fetch = async (url, options) => {
        if (url !== '/v1/admin/tools/gh-axi/device/poll') return send(url, options);
        if (responses.length === 0) await advance(120_000);
        const response = await send(url, options);
        responses.push({ status: response.status, body: await response.clone().json() });
        return response;
      };
    });
    ${startGithub('reauth')}
    await page.wait('#reauth-dialog[open]');
    await page.fill('#reauth-dialog [name=password]', 'CANARY-browser-password');
    await page.click('#reauth-dialog button:not([type=button])');
    await page.wait('[data-cancel-github][aria-disabled=true]');
    await page.wait('[data-connect-github] button[type=submit]:not(:disabled)');
    check(await page.eval(() => document.querySelector('[data-github-status]').textContent.startsWith('Connection stopped.')), 'The connection did not stop');
    check(await page.eval(() => document.body.innerText.includes('Start a new connection, or use a personal access token or GitHub App.')), 'The provider recovery guidance was missing');
    console.log(JSON.stringify(await page.eval(() => document.githubPollResponses)));
  `)) as { status: number, body: unknown }[]
  assert.deepEqual(responses.map(({ status, body }) => [status, errorResponseSchema.parse(body).error.code]),
    [[401, 'REAUTH_REQUIRED'], [503, 'UPSTREAM_AUTH_FAILED']])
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

test('GitHub Connect unlocks at expiry and sends no later poll', async () => {
  browser(`
    await page.open(base + '${githubPath}');
    await page.eval(() => {
      const send = window.fetch.bind(window);
      const submit = document.querySelector('[data-connect-github] button[type=submit]');
      let deadline;
      let polls = 0;
      new MutationObserver(() => {
        if (deadline && !submit.disabled) document.body.dataset.githubUnlockDelay ??= String(Date.now() - deadline);
      }).observe(submit, { attributes: true, attributeFilter: ['disabled'] });
      window.fetch = async (url, options) => {
        if (url === '/v1/admin/tools/gh-axi/device') {
          deadline = Date.now() + 5000;
          return Response.json({ connectionId: '00000000-0000-4000-8000-000000000001', userCode: 'ABCD-EFGH',
            verificationUri: location.origin + '/login/device', expiresAt: deadline, interval: 1 });
        }
        if (url === '/v1/admin/tools/gh-axi/device/poll') {
          document.body.dataset.githubPolls = String(++polls);
          return Response.json({ status: 'pending', interval: 30 });
        }
        return send(url, options);
      };
    });
    ${startGithub('expiry')}
    await page.wait('body[data-github-polls="1"]');
    check(await page.eval(() => document.querySelector('[data-connect-github] button[type=submit]').disabled), 'Connect enabled before expiry');
  `)
  const socket = new WebSocket(await browserTarget(githubPath))
  try {
    await once(socket, 'open', { signal: AbortSignal.timeout(5000) })
    const events = on(socket, 'message', { signal: AbortSignal.timeout(5000) })
    socket.send(JSON.stringify({ id: 1, method: 'Emulation.setVirtualTimePolicy', params: { policy: 'advance', budget: 35_001 } }))
    for await (const [event] of events) {
      const message = JSON.parse(event.data)
      assert.equal(message.error, undefined)
      if (message.method === 'Emulation.virtualTimeBudgetExpired') break
    }
    browser(`
      check(await page.eval(() => document.body.dataset.githubPolls) === '1', 'The browser polled GitHub after expiry');
      check(await page.eval(() => {
        const delay = Number(document.body.dataset.githubUnlockDelay);
        return delay >= 0 && delay < 2000 && !document.querySelector('[data-connect-github] button[type=submit]').disabled;
      }), 'Connect did not unlock at the fixture deadline');
      check(await page.eval(() => document.querySelector('[data-github-status]').textContent === 'Code expired. Start a new connection.'), 'The expiry message was missing');
    `)
  } finally { socket.close() }
})
