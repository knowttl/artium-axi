import { execFileSync } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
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
        const body = { name, description: '', value, expectedToolRevision: Number(form.elements.expectedToolRevision.value),
          _csrf: form.elements._csrf.value, _confirm: form.dataset.confirmToken };
        const response = await fetch(form.action, { method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) });
        return response.status;
      }).toString() + ')(...' + JSON.stringify([tool, value, name]) + ')');
      if (status !== 200) throw new Error('Could not create the ' + tool + ' instance: ' + status);
      await page.open(base + '/admin/tools/' + tool + '/instances/' + name);
    };
`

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
    await page.click('form[data-save-tool] button');
    check(await page.eval(() => document.documentElement.hasAttribute('data-submit-pending')), 'Native validation blocked Save while the selected PEM was loading');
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
    await page.click('form[data-save-tool] button');
    await page.wait('html[data-submit-pending]');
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
    await page.click('form[data-save-tool] button');
    await page.wait('html[data-submit-pending]');
    await page.eval(() => window.finishPemRead());
    await page.wait('#confirmation[open]');
    await page.click('#confirmation button[value=confirmed]');
    await page.wait('form[data-save-tool] [name=expectedRevision][value="2"]');
    check(await page.eval(() => Array.from(document.querySelectorAll('details > pre')).some(pre => pre.textContent.trim() === ${JSON.stringify(ca.trim())})), 'The saved CA was lost');
  `)
})
